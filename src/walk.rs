//! The tree walk.
//!
//! Rules, each of which exists because breaking it gave a wrong inventory
//! somewhere:
//!
//! - A root that is a symbolic link is refused, with a message that names
//!   its target. The walk never follows links, so below such a root it would
//!   read nothing and report a complete scan of nothing.
//! - Below the root, symbolic links are counted and not followed.
//! - Devices, sockets and pipes are counted and not opened.
//! - A folder whose list only a cloud store holds is recorded as not read: to
//!   list it would fetch it.
//! - A folder that cannot be listed, or a file that cannot be read, is
//!   recorded with the reason and the walk goes on. Only a root that cannot
//!   be read at all is an error.
//! - Entries are visited in sorted order, so two runs over the same tree
//!   produce the same output.
//! - Nothing is skipped by default. Hidden folders are walked: that is where
//!   SSH and OpenPGP keys live.

use crate::error::{Error, Result};
use crate::fsio::{is_away, left_by_icloud, AWAY};
use crate::glob::IgnoreSet;
use crate::limits::{hit, Limits};
use crate::model::ScanFacts;
use std::cmp::Ordering;
use std::path::{Path, PathBuf};

/// The name of the ignore file read from a root folder.
pub const IGNORE_FILE: &str = ".cbomignore";

/// Options of a walk.
#[derive(Debug, Clone)]
pub struct WalkOptions {
    /// Enter sub-folders
    pub recursive: bool,
    /// Stay on the root's file system
    pub one_file_system: bool,
    /// Patterns of paths to leave out
    pub ignore: IgnoreSet,
    /// Resolved output paths, excluded without counting as ignored input.
    pub output_files: Vec<PathBuf>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            recursive: true,
            one_file_system: false,
            ignore: IgnoreSet::new(),
            output_files: Vec::new(),
        }
    }
}

/// One file handed to the visitor.
#[derive(Debug, Clone)]
pub struct Entry {
    /// The path to open
    pub abs: PathBuf,
    /// The path relative to the root, with `/` separators
    pub rel: String,
    /// Whether it is a disk of this computer, not a file. Only one that is
    /// named as a root is visited; in a folder a device is passed over
    pub device: bool,
    /// The real path of the folder that was named. A file whose open handle
    /// lies elsewhere was reached through a link that took the place of a
    /// folder in the meantime.
    pub inside: Option<PathBuf>,
}

/// Which of two files a walk visits first, by their paths below its root: the
/// files that lie in a folder come before those of the folders in it.
#[must_use]
pub fn order(one: &str, other: &str) -> Ordering {
    let (mut one, mut other) = (one.split('/').peekable(), other.split('/').peekable());
    while let (Some(name), Some(beside)) = (one.next(), other.next()) {
        let in_folders = (one.peek().is_some(), other.peek().is_some());
        let which = in_folders.0.cmp(&in_folders.1).then(name.cmp(beside));
        if which.is_ne() {
            return which;
        }
    }
    Ordering::Equal
}

/// The real path of a root that is no link itself, as the system names it for
/// an open file in it. On Linux the open folder says it: a file system that
/// does not tell capital letters from small ones has other letters in the name
/// than those that were typed. `meta` is what was looked at. The last step
/// could have become a link since then, and that one is not followed.
fn real_root(root: &Path, meta: &std::fs::Metadata) -> Option<PathBuf> {
    #[cfg(target_os = "linux")]
    if let Ok(folder) = std::fs::File::open(root) {
        use std::os::{fd::AsRawFd, unix::fs::MetadataExt};
        let is_the_same = folder
            .metadata()
            .is_ok_and(|now| (now.dev(), now.ino()) == (meta.dev(), meta.ino()));
        let handle = format!("/proc/self/fd/{}", folder.as_raw_fd());
        if let (true, Ok(path)) = (is_the_same, std::fs::read_link(handle)) {
            return Some(path);
        }
    }
    let _ = meta;
    match (root.parent(), root.file_name()) {
        (Some(parent), Some(name)) => {
            let parent = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            Some(parent.canonicalize().ok()?.join(name))
        }
        _ => root.canonicalize().ok(),
    }
}

/// Whether the system shows a whole disk or a partition at this place.
#[cfg(unix)]
fn is_block_device(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::FileTypeExt;
    meta.file_type().is_block_device()
}

#[cfg(not(unix))]
fn is_block_device(_meta: &std::fs::Metadata) -> bool {
    false
}

/// The refusal for a scan root that is a symbolic link; `None` when `path`
/// is not one.
#[must_use]
pub fn symlink_root_refusal(path: &Path) -> Option<String> {
    let clean: PathBuf = path.components().collect();
    let path = clean.as_path();
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.file_type().is_symlink() {
        return None;
    }
    let target = std::fs::canonicalize(path)
        .or_else(|_| std::fs::read_link(path))
        .map_or_else(|_| "its target".to_string(), |t| t.display().to_string());
    Some(format!(
        "{} is a symbolic link to {target}; the scan does not follow links: scan {target} instead",
        path.display()
    ))
}

#[cfg(unix)]
fn device_of(meta: &std::fs::Metadata) -> Option<u64> {
    use std::os::unix::fs::MetadataExt;
    Some(meta.dev())
}

#[cfg(not(unix))]
fn device_of(_meta: &std::fs::Metadata) -> Option<u64> {
    None
}

/// Escape invalid bytes and literal backslashes so the display is unambiguous.
#[cfg(unix)]
pub(crate) fn display_path(name: &std::ffi::OsStr) -> String {
    use std::fmt::Write as _;
    use std::os::unix::ffi::OsStrExt;
    let mut shown = String::new();
    for chunk in name.as_bytes().utf8_chunks() {
        for c in chunk.valid().chars() {
            if c == '\\' {
                shown.push_str("\\\\");
            } else {
                shown.push(c);
            }
        }
        for b in chunk.invalid() {
            let _ = write!(shown, "\\x{b:02X}");
        }
    }
    shown
}

#[cfg(not(unix))]
pub(crate) fn display_path(name: &std::ffi::OsStr) -> String {
    name.to_string_lossy().into_owned()
}

fn join_rel(parent: &str, name: &str) -> String {
    if parent.is_empty() {
        name.to_string()
    } else {
        format!("{parent}/{name}")
    }
}

/// A folder that is still to be listed.
struct Folder {
    abs: PathBuf,
    /// Its path below the root, as outputs show it
    rel: String,
    /// The same path as ignore patterns see it
    named: String,
    depth: u32,
}

/// Whether the watch ends the scan here. Why is recorded, so that the result
/// says that it is not whole.
pub(crate) fn ended(limits: &Limits, facts: &mut ScanFacts) -> bool {
    let why = limits.watch.ends(Some(facts.files_examined));
    if let Some(why) = why {
        facts.limits_hit.insert(why.to_string());
    }
    why.is_some()
}

/// Walk `root` and hand every regular file to `visit`, in sorted order.
///
/// `visit` returns `false` to stop the walk. Skipped and unreadable entries
/// are recorded in `facts`.
///
/// # Errors
///
/// When `root` is a symbolic link, does not exist, or is a folder that
/// cannot be listed.
pub fn walk(
    root: &Path,
    options: &WalkOptions,
    limits: &Limits,
    facts: &mut ScanFacts,
    visit: &mut dyn FnMut(&Entry, &mut ScanFacts) -> bool,
) -> Result<()> {
    let clean: PathBuf = root.components().collect();
    let root = clean.as_path();
    if let Some(refusal) = symlink_root_refusal(root) {
        return Err(Error::Refused(refusal));
    }
    let neither = || {
        let root = root.display();
        Error::Refused(format!("{root} is neither a file nor a folder nor a disk"))
    };
    if crate::destination::is_nul(root) {
        return Err(neither());
    }
    let root_meta = std::fs::symlink_metadata(root).map_err(|e| Error::io(root, e))?;
    let device = is_block_device(&root_meta);
    if root_meta.is_file() || device {
        let name = root
            .file_name()
            .map(display_path)
            .unwrap_or_else(|| root.display().to_string());
        let entry = Entry {
            abs: root.to_path_buf(),
            rel: name,
            device,
            inside: None,
        };
        visit(&entry, facts);
        return Ok(());
    }
    if !root_meta.is_dir() {
        return Err(neither());
    }
    if is_away(&root_meta) {
        return Err(Error::Refused(format!("{}: {AWAY}", root.display())));
    }
    let root_device = device_of(&root_meta);
    let inside = real_root(root, &root_meta);
    // Depth-first with an explicit stack: a deep tree cannot overflow the
    // call stack.
    let mut stack = vec![Folder {
        abs: root.to_path_buf(),
        rel: String::new(),
        named: String::new(),
        depth: 0,
    }];
    let mut files_seen: u64 = 0;
    while let Some(folder) = stack.pop() {
        if ended(limits, facts) {
            return Ok(());
        }
        let Folder {
            abs: dir,
            rel: rel_dir,
            named: named_dir,
            depth,
        } = folder;
        let listing = match std::fs::read_dir(&dir) {
            Ok(listing) => listing,
            Err(e) if rel_dir.is_empty() => return Err(Error::io(&dir, e)),
            Err(e) => {
                facts.add_unreadable(&rel_dir, true, e.to_string(), limits.max_unreadable_listed);
                continue;
            }
        };
        let mut names: Vec<std::ffi::OsString> = Vec::new();
        for item in listing {
            match item {
                Ok(item) => names.push(item.file_name()),
                Err(e) => {
                    // What follows a failed entry is not known.
                    let shown = if rel_dir.is_empty() {
                        "."
                    } else {
                        rel_dir.as_str()
                    };
                    facts.add_unreadable(
                        shown,
                        true,
                        format!("listing stopped: {e}"),
                        limits.max_unreadable_listed,
                    );
                    break;
                }
            }
        }
        names.sort();
        let outputs_here: Vec<_> = if options.output_files.is_empty() {
            Vec::new()
        } else {
            // Without its real path it is not known whether a report is
            // written here, so the folder is not read.
            let canonical = match dir.canonicalize() {
                Ok(canonical) => canonical,
                Err(e) if rel_dir.is_empty() => return Err(Error::io(&dir, e)),
                Err(e) => {
                    facts.add_unreadable(
                        &rel_dir,
                        true,
                        e.to_string(),
                        limits.max_unreadable_listed,
                    );
                    continue;
                }
            };
            options
                .output_files
                .iter()
                .filter(|p| p.parent() == Some(canonical.as_path()))
                .filter_map(|p| p.file_name())
                .collect()
        };
        let mut sub_folders: Vec<Folder> = Vec::new();
        for name in names {
            let abs = dir.join(&name);
            let rel = join_rel(&rel_dir, &display_path(&name));
            // A pattern is written for the name itself, not for the way an
            // output shows it.
            let named = join_rel(&named_dir, &name.to_string_lossy());
            let meta = match std::fs::symlink_metadata(&abs) {
                Ok(meta) => meta,
                Err(e) => {
                    facts.add_unreadable(&rel, false, e.to_string(), limits.max_unreadable_listed);
                    continue;
                }
            };
            let kind = meta.file_type();
            if kind.is_symlink() {
                facts.links_skipped = facts.links_skipped.saturating_add(1);
                continue;
            }
            if kind.is_dir() {
                if options.ignore.is_ignored(&named, true) {
                    facts.ignored = facts.ignored.saturating_add(1);
                    continue;
                }
                if !options.recursive {
                    continue;
                }
                if options.one_file_system && device_of(&meta) != root_device {
                    facts.other_filesystems_skipped =
                        facts.other_filesystems_skipped.saturating_add(1);
                    continue;
                }
                if depth + 1 > limits.max_depth {
                    facts.limits_hit.insert(hit::DEPTH.to_string());
                    continue;
                }
                if is_away(&meta) {
                    facts.add_unreadable(
                        &rel,
                        true,
                        AWAY.to_string(),
                        limits.max_unreadable_listed,
                    );
                    continue;
                }
                sub_folders.push(Folder {
                    abs,
                    rel,
                    named,
                    depth: depth + 1,
                });
                continue;
            }
            if !kind.is_file() {
                facts.special_skipped = facts.special_skipped.saturating_add(1);
                continue;
            }
            if outputs_here.contains(&name.as_os_str()) {
                continue;
            }
            if options.ignore.is_ignored(&named, false) {
                facts.ignored = facts.ignored.saturating_add(1);
                continue;
            }
            if files_seen >= limits.max_files {
                facts.limits_hit.insert(hit::FILES.to_string());
                return Ok(());
            }
            if ended(limits, facts) {
                return Ok(());
            }
            files_seen += 1;
            if let Some(taken) = left_by_icloud(&abs, &meta) {
                if options
                    .ignore
                    .is_ignored(&join_rel(&named_dir, &taken), false)
                {
                    facts.ignored = facts.ignored.saturating_add(1);
                } else {
                    let shown = display_path(std::ffi::OsStr::new(&taken));
                    facts.add_unreadable(
                        &join_rel(&rel_dir, &shown),
                        false,
                        AWAY.to_string(),
                        limits.max_unreadable_listed,
                    );
                }
                continue;
            }
            let entry = Entry {
                abs,
                rel,
                device: false,
                inside: inside.clone(),
            };
            if !visit(&entry, facts) {
                return Ok(());
            }
        }
        // Pushed in reverse, so that folders are entered in sorted order.
        stack.extend(sub_folders.into_iter().rev());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn collect(root: &Path, options: &WalkOptions, limits: &Limits) -> (Vec<String>, ScanFacts) {
        let mut facts = ScanFacts::default();
        let mut seen = Vec::new();
        walk(root, options, limits, &mut facts, &mut |e, _| {
            seen.push(e.rel.clone());
            true
        })
        .unwrap();
        (seen, facts)
    }

    fn tree() -> tempfile::TempDir {
        let dir = tempfile::TempDir::new().unwrap();
        let r = dir.path();
        std::fs::create_dir_all(r.join("b/deep")).unwrap();
        std::fs::create_dir_all(r.join(".ssh")).unwrap();
        std::fs::write(r.join("z.txt"), b"z").unwrap();
        std::fs::write(r.join("a.txt"), b"a").unwrap();
        std::fs::write(r.join("b/m.txt"), b"m").unwrap();
        std::fs::write(r.join("b/deep/k.pem"), b"k").unwrap();
        std::fs::write(r.join(".ssh/id_rsa"), b"key").unwrap();
        dir
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_folder_is_named_as_the_system_names_it_and_a_later_link_is_not_followed() {
        let top = tempfile::tempdir().unwrap();
        let real = top.path().canonicalize().unwrap();
        for folder in ["a/b", "elsewhere"] {
            std::fs::create_dir_all(real.join(folder)).unwrap();
        }
        let link = |to: &str, name: &str| {
            std::os::unix::fs::symlink(real.join(to), real.join(name)).unwrap();
        };
        let meta = |name: &str| std::fs::symlink_metadata(real.join(name)).unwrap();
        // A link on the way to the folder is followed.
        link("a", "way");
        let through = real.join("way/b");
        assert_eq!(real_root(&through, &meta("way/b")), Some(real.join("a/b")));
        // The folder was looked at, and then a link took its place.
        let looked_at = meta("a/b");
        std::fs::rename(real.join("a/b"), real.join("a/gone")).unwrap();
        link("elsewhere", "a/b");
        let named = real_root(&real.join("a/b"), &looked_at);
        assert_eq!(named, Some(real.join("a/b")));
    }

    /// Up to macOS 13 iCloud Drive takes a file away and leaves a small
    /// property list, `.NAME.icloud`. A copy of the folder has it too.
    #[test]
    fn a_file_that_icloud_has_taken_away_is_named() {
        let dir = tree();
        let at = |name: &str| dir.path().join(name);
        let left = b"bplist00\xd3\x01\x02\x03\x04\x05\x06\x5cNSURLNameKey\x5aserver.key";
        std::fs::write(at("b/.server.key.icloud"), left).unwrap();
        // Not one of them: files of text, one of which begins like a property
        // list, another property list, and one with no name.
        let config = b"bplist00\nssl_protocols TLSv1;\n";
        std::fs::write(at("b/.nginx.conf.icloud"), config).unwrap();
        std::fs::write(at("b/.other.icloud"), b"bplist00\xd1\x01\x02\x51a\x51b").unwrap();
        std::fs::write(at("b/.notes.icloud"), b"my notes").unwrap();
        std::fs::write(at("b/.icloud"), b"bplist00").unwrap();
        let options = WalkOptions::default();
        let (seen, facts) = collect(dir.path(), &options, &Limits::default());
        assert!(
            !seen.iter().any(|name| name.contains("server.key")),
            "{seen:?}"
        );
        for name in ["nginx.conf", "other", "notes"] {
            assert!(seen.contains(&format!("b/.{name}.icloud")), "{seen:?}");
        }
        assert!(seen.contains(&"b/.icloud".to_string()));
        assert_eq!(facts.unreadable_total, 1);
        assert_eq!(facts.unreadable[0].path, "b/server.key");
        assert_eq!(facts.unreadable[0].reason, AWAY);
        // It is left out like the file itself.
        let mut ignore = IgnoreSet::new();
        ignore.add("*.key").unwrap();
        let options = WalkOptions {
            ignore,
            ..WalkOptions::default()
        };
        let (_, facts) = collect(dir.path(), &options, &Limits::default());
        assert_eq!((facts.unreadable_total, facts.ignored), (0, 1));
    }

    #[test]
    fn files_come_in_sorted_order_and_hidden_folders_are_walked() {
        let dir = tree();
        let (seen, facts) = collect(dir.path(), &WalkOptions::default(), &Limits::default());
        assert_eq!(
            seen,
            vec!["a.txt", "z.txt", ".ssh/id_rsa", "b/m.txt", "b/deep/k.pem"]
        );
        assert!(!facts.is_incomplete());
    }

    /// Files that are handed over without a folder are read in this order.
    #[test]
    fn the_order_of_two_paths_is_that_of_a_walk() {
        let dir = tree();
        for name in ["b/deep-er/1", "b/deep.txt", "b/deep/er/1", "b-c/1", "b.c"] {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, b"x").unwrap();
        }
        let (walked, _) = collect(dir.path(), &WalkOptions::default(), &Limits::default());
        assert_eq!(walked.len(), 10);
        for one in 0..10 {
            for other in 0..10 {
                let (first, second) = (&walked[one], &walked[other]);
                assert_eq!(order(first, second), one.cmp(&other), "{first} {second}");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_pattern_matches_the_name_and_not_the_way_it_is_shown() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::TempDir::new().unwrap();
        for name in [&b"a\\b.pem"[..], b"keep.txt"] {
            std::fs::write(dir.path().join(std::ffi::OsStr::from_bytes(name)), b"x").unwrap();
        }
        // The file system of macOS takes no name that is not UTF-8.
        let damaged = dir.path().join(std::ffi::OsStr::from_bytes(b"caf\xe9.pem"));
        let made = std::fs::write(damaged, b"x").is_ok();
        assert!(made || cfg!(target_os = "macos"));
        let sub = dir.path().join(std::ffi::OsStr::from_bytes(b"d\\e"));
        std::fs::create_dir(&sub).unwrap();
        std::fs::write(sub.join("x.key"), b"x").unwrap();
        let mut ignore = IgnoreSet::new();
        for pattern in [r"a\\b.pem", "caf?.pem", r"d\\e/*.key"] {
            ignore.add(pattern).unwrap();
        }
        let options = WalkOptions {
            ignore,
            ..WalkOptions::default()
        };
        let (seen, facts) = collect(dir.path(), &options, &Limits::default());
        assert_eq!(seen, vec!["keep.txt"]);
        assert_eq!(facts.ignored, 2 + u64::from(made));
    }

    #[test]
    fn two_walks_give_the_same_order() {
        let dir = tree();
        let a = collect(dir.path(), &WalkOptions::default(), &Limits::default()).0;
        let b = collect(dir.path(), &WalkOptions::default(), &Limits::default()).0;
        assert_eq!(a, b);
    }

    #[test]
    fn not_recursive_stays_in_the_root() {
        let dir = tree();
        let options = WalkOptions {
            recursive: false,
            ..WalkOptions::default()
        };
        let (seen, _) = collect(dir.path(), &options, &Limits::default());
        assert_eq!(seen, vec!["a.txt", "z.txt"]);
    }

    #[test]
    fn ignored_paths_are_left_out_and_counted() {
        let dir = tree();
        let mut options = WalkOptions::default();
        options.ignore.add("b/").unwrap();
        options.ignore.add("z.txt").unwrap();
        let (seen, facts) = collect(dir.path(), &options, &Limits::default());
        assert_eq!(seen, vec!["a.txt", ".ssh/id_rsa"]);
        assert_eq!(facts.ignored, 2);
        assert!(facts.is_incomplete());
    }

    #[test]
    fn the_file_limit_stops_the_walk_and_is_recorded() {
        let dir = tree();
        let limits = Limits {
            max_files: 2,
            ..Limits::default()
        };
        let (seen, facts) = collect(dir.path(), &WalkOptions::default(), &limits);
        assert_eq!(seen.len(), 2);
        assert!(facts.limits_hit.contains(hit::FILES));
    }

    #[test]
    fn the_depth_limit_is_recorded() {
        let dir = tree();
        let limits = Limits {
            max_depth: 1,
            ..Limits::default()
        };
        let (seen, facts) = collect(dir.path(), &WalkOptions::default(), &limits);
        assert!(seen.contains(&"b/m.txt".to_string()));
        assert!(!seen.contains(&"b/deep/k.pem".to_string()));
        assert!(facts.limits_hit.contains(hit::DEPTH));
    }

    #[test]
    fn a_root_that_is_a_file_is_visited_by_its_name() {
        let dir = tree();
        let (seen, _) = collect(
            &dir.path().join("b/m.txt"),
            &WalkOptions::default(),
            &Limits::default(),
        );
        assert_eq!(seen, vec!["m.txt"]);
    }

    #[test]
    fn a_missing_root_is_an_error() {
        let dir = tree();
        let mut facts = ScanFacts::default();
        let result = walk(
            &dir.path().join("nope"),
            &WalkOptions::default(),
            &Limits::default(),
            &mut facts,
            &mut |_, _| true,
        );
        assert!(matches!(result, Err(Error::Io { .. })));
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_refused_with_trailing_slashes_or_dot_components() {
        let dir = tree();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(dir.path().join("b"), &link).unwrap();
        for suffix in ["/", "//", "/.", "/././"] {
            let name = format!("{}{suffix}", link.display());
            assert!(symlink_root_refusal(Path::new(&name)).is_some(), "{suffix}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_root_that_is_a_link_is_refused_with_its_target() {
        let dir = tree();
        let link = dir.path().join("link-to-b");
        std::os::unix::fs::symlink(dir.path().join("b"), &link).unwrap();
        let mut facts = ScanFacts::default();
        let result = walk(
            &link,
            &WalkOptions::default(),
            &Limits::default(),
            &mut facts,
            &mut |_, _| true,
        );
        let Err(Error::Refused(message)) = result else {
            panic!("a link root must be refused")
        };
        assert!(message.contains("symbolic link"));
        assert!(message.contains("scan "));
    }

    #[cfg(unix)]
    #[test]
    fn links_below_the_root_are_counted_and_not_followed() {
        let dir = tree();
        let outside = tempfile::TempDir::new().unwrap();
        std::fs::write(outside.path().join("secret.pem"), b"s").unwrap();
        std::os::unix::fs::symlink(outside.path(), dir.path().join("escape")).unwrap();
        std::os::unix::fs::symlink(dir.path().join("a.txt"), dir.path().join("alias")).unwrap();
        let (seen, facts) = collect(dir.path(), &WalkOptions::default(), &Limits::default());
        assert!(!seen
            .iter()
            .any(|p| p.contains("secret") || p.contains("alias")));
        assert_eq!(facts.links_skipped, 2);
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_that_cannot_be_listed_is_recorded_and_the_walk_goes_on() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tree();
        let locked = dir.path().join("b");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root can list anything: the test only holds for an ordinary user.
        let is_root = std::fs::read_dir(&locked).is_ok();
        let (seen, facts) = collect(dir.path(), &WalkOptions::default(), &Limits::default());
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        if is_root {
            return;
        }
        assert!(seen.contains(&"a.txt".to_string()));
        assert!(seen.contains(&".ssh/id_rsa".to_string()));
        assert_eq!(facts.unreadable_total, 1);
        assert!(facts.unreadable[0].folder);
        assert_eq!(facts.unreadable[0].path, "b");
        assert!(facts.is_incomplete());
    }
}
