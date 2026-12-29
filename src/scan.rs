//! The scan: walk the roots, hand every file to the readers, assess what was
//! found.

mod images;

use crate::about::{repository, system};
use crate::archive::{self, Budget};
use crate::assess;
use crate::error::{Error, Result};
use crate::fsio::{self, FileView, ReadAt};
use crate::glob::IgnoreSet;
use crate::limits::{hit, Limits};
use crate::model::{Asset, Inventory, Relation, ScanFacts, Unread};
use crate::readers::{self, x509::rfc3339, Ctx};
use crate::walk::{self, WalkOptions, IGNORE_FILE};
use std::collections::{BTreeSet, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::io::Read;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

/// The largest ignore file read.
const MAX_IGNORE_FILE: u64 = 1024 * 1024;

/// How many finds are held for each entry that a scan may keep. The same thing
/// is found in many places, and equal finds are put together later.
const HELD_FOR_AN_ENTRY: usize = 10;

/// What there is room for in the result of a scan. Many files that each hold a
/// little could fill the memory together.
struct Room {
    /// The most different entries
    most: usize,
    /// The different entries so far, each as a hash of its identifier
    known: HashSet<u64>,
    hasher: RandomState,
    /// Set when there was no room for a find. The scan ends then
    full: Arc<AtomicBool>,
    /// Set when a find was left out here or in a file with too many, so that
    /// one that was kept may point at it
    gaps: bool,
}

impl Room {
    fn new(most: usize) -> Self {
        Self {
            most,
            known: HashSet::new(),
            hasher: RandomState::new(),
            full: Arc::default(),
            gaps: false,
        }
    }

    /// The most finds that are held at one time.
    fn most_held(&self) -> usize {
        self.most.saturating_mul(HELD_FOR_AN_ENTRY)
    }

    /// Leave out of the finds of one file what there is no room for. So many
    /// are `held` already. Returns whether there was room for all.
    fn fit(&mut self, held: usize, assets: &mut Vec<Asset>, relations: &mut Vec<Relation>) -> bool {
        let all = assets.len() + relations.len();
        let mut left = self.most_held().saturating_sub(held);
        assets.retain(|asset| {
            let id = self.hasher.hash_one(&asset.bom_ref);
            let fits = left > 0 && (self.known.len() < self.most || self.known.contains(&id));
            if fits {
                self.known.insert(id);
                left -= 1;
            }
            fits
        });
        relations.truncate(left);
        let whole = assets.len() + relations.len() == all;
        if !whole {
            self.full.store(true, Ordering::Relaxed);
            self.gaps = true;
        }
        whole
    }
}

/// What is already recorded of one file, so that the readers and the archive
/// reader do not count it twice.
#[derive(Debug, Clone, Copy, Default)]
struct Recorded {
    partly_read: bool,
    unreadable: bool,
}

/// Where the readers' results of one scan root are gathered.
struct Gathered<'a> {
    facts: &'a mut ScanFacts,
    assets: &'a mut Vec<Asset>,
    relations: &'a mut Vec<Relation>,
    room: &'a mut Room,
    unreadable_cap: usize,
    /// Told of each file that holds something: its number, its path, and what
    /// was found in it
    holds: &'a mut dyn FnMut(u64, &str, &[Asset]),
}

impl Gathered<'_> {
    /// Hand one file to the readers and keep what they find. A defect in a
    /// reader must not end the scan: the file is recorded and the next one
    /// is read.
    fn read(&mut self, view: &mut FileView, cx: &Ctx<'_>) -> Recorded {
        let location = view.rel().to_string();
        let mut recorded = Recorded::default();
        // How far the scan is, also inside an archive. Where it has to end is
        // asked by the walk and by the archive.
        let _ = cx.limits.watch.ends(Some(self.facts.files_examined));
        let outcome = catch_unwind(AssertUnwindSafe(|| readers::read_file(view, cx)));
        match outcome {
            Ok((mut found, error)) => {
                if let Some(e) = error {
                    self.unreadable(&location, &e, &mut recorded);
                }
                if found.partly_read {
                    self.partly_read(&location, &mut recorded);
                }
                if found.calls_read {
                    self.facts.code_files = self.facts.code_files.saturating_add(1);
                }
                if found.packages_read {
                    self.facts.package_files = self.facts.package_files.saturating_add(1);
                }
                if found.is_a_list {
                    self.facts.lists = self.facts.lists.saturating_add(1);
                    if self.facts.list_files.len() < 5 {
                        self.facts.list_files.push(location.clone());
                    }
                }
                if let Some(language) = found.code_not_read {
                    let count = self
                        .facts
                        .code_not_read
                        .entry(language.to_string())
                        .or_insert(0);
                    *count = count.saturating_add(1);
                }
                let empty = found.is_empty();
                if !empty {
                    self.facts.files_with_assets = self.facts.files_with_assets.saturating_add(1);
                    (self.holds)(self.facts.files_examined, &location, &found.assets);
                }
                // The tables that tell of a program without names are finds. A
                // library that a file names says nothing about its settings.
                let why = found.not_understood;
                let no_other = empty || found.assets.iter().all(readers::packages::is_from_package);
                if let Some(why) = why.filter(|why| no_other || *why == Unread::Nameless) {
                    self.facts
                        .add_not_understood(&location, why, self.unreadable_cap);
                }
                if found.program_read {
                    self.facts.program_files = self.facts.program_files.saturating_add(1);
                }
                if let Some(kind) = found.not_taken_apart {
                    let kinds = &mut self.facts.programs_not_read;
                    let count = kinds.entry(kind.to_string()).or_insert(0);
                    *count = count.saturating_add(1);
                }
                let held = self.assets.len() + self.relations.len();
                self.room.gaps |= found.cut;
                if !self.room.fit(held, &mut found.assets, &mut found.relations) {
                    self.facts.limits_hit.insert(hit::ENTRIES.to_string());
                    self.partly_read(&location, &mut recorded);
                }
                self.assets.append(&mut found.assets);
                self.relations.append(&mut found.relations);
                // An archive or a disk image of a kind this tool does not open
                // is counted: what is inside it was not examined. One that the
                // deep search looks through is not, when that was asked for.
                let searched = |kind: &&str| cx.limits.deep && archive::is_searched_deep(kind);
                let kind = found.not_opened.or_else(|| archive::closed(view));
                let known = !empty
                    || kind.is_some()
                    || found.partly_read
                    || found.program_read
                    || found.is_a_list
                    || found.not_taken_apart.is_some();
                if !known
                    && !cx.limits.deep
                    && !view.head().is_empty()
                    && !readers::is_text(view.head())
                    && !archive::detect(view).is_ok_and(|kind| kind.is_some())
                {
                    self.facts.binary_not_searched =
                        self.facts.binary_not_searched.saturating_add(1);
                }
                if let Some(kind) = kind.filter(|kind| !searched(kind)) {
                    let count = self.facts.not_opened.entry(kind.to_string()).or_insert(0);
                    *count = count.saturating_add(1);
                }
            }
            Err(_) => {
                self.facts.internal_errors = self.facts.internal_errors.saturating_add(1);
                self.facts.add_unreadable(
                    &location,
                    false,
                    "internal error while reading this file".to_string(),
                    self.unreadable_cap,
                );
            }
        }
        recorded
    }

    /// Keep what names the operating system, where there is room for it.
    fn system(&mut self, found: Option<Asset>) {
        let Some(found) = found else { return };
        if self.assets.len() + self.relations.len() < self.room.most_held() {
            self.assets.push(found);
        } else {
            self.room.full.store(true, Ordering::Relaxed);
            self.facts.limits_hit.insert(hit::ENTRIES.to_string());
        }
    }

    /// Record that a file was read only in part, once.
    fn partly_read(&mut self, location: &str, recorded: &mut Recorded) {
        if !recorded.partly_read {
            recorded.partly_read = true;
            self.facts.add_partly_read(location, self.unreadable_cap);
        }
    }

    /// Record that a file could not be read, once.
    fn unreadable(&mut self, location: &str, error: &Error, recorded: &mut Recorded) {
        if !recorded.unreadable {
            recorded.unreadable = true;
            self.facts
                .add_unreadable(location, false, error.reason(), self.unreadable_cap);
        }
    }

    /// Hand every file inside an archive to the readers, and open the
    /// archives found in it in turn, to the depth the limits allow.
    fn read_archive(
        &mut self,
        mut input: Input<'_>,
        kind: archive::Kind,
        depth: u32,
        budget: &mut Budget,
        cx: &Ctx<'_>,
        mut recorded: Recorded,
    ) -> Option<images::Layer> {
        let limits = cx.limits;
        if depth > limits.archive_max_depth {
            self.facts.limits_hit.insert(hit::ARCHIVE_DEPTH.to_string());
            return None;
        }
        let outer = match &input {
            Input::File(view) => view.rel().to_string(),
            Input::Passing(location, _) => (*location).to_string(),
        };
        let mut hits: BTreeSet<String> = BTreeSet::new();
        let mut inside = Inside {
            gathered: self,
            cx,
            outer: &outer,
            kind,
            depth,
            directory: images::Directory::default(),
            layer: (kind == archive::Kind::Tar).then(images::Layer::default),
        };
        let listed = catch_unwind(AssertUnwindSafe(|| match &mut input {
            Input::File(view) => {
                archive::entries(view, kind, limits, budget, &mut hits, &mut inside)
            }
            Input::Passing(name, content) => Ok(archive::passing(
                kind,
                name,
                *content,
                limits,
                budget,
                &mut hits,
                &mut inside,
            )),
        }));
        let Inside {
            directory, layer, ..
        } = inside;
        match listed {
            Ok(Ok(true)) => {}
            Ok(Ok(false)) => self.partly_read(&outer, &mut recorded),
            Ok(Err(e)) => self.unreadable(&outer, &e, &mut recorded),
            Err(_) => {
                self.facts.internal_errors = self.facts.internal_errors.saturating_add(1);
                self.facts.add_unreadable(
                    &outer,
                    false,
                    "internal error while opening this archive".to_string(),
                    self.unreadable_cap,
                );
            }
        }
        self.facts.limits_hit.extend(hits);
        self.facts.images = self.facts.images.saturating_add(directory.images());
        for list in directory.finish(self.assets) {
            // An image at the top is the archive itself.
            if !list.contains('/') {
                self.partly_read(&outer, &mut recorded);
                continue;
            }
            let location = format!("{outer}!/{list}");
            if !self.facts.partly_read_files.contains(&location) {
                self.partly_read(&location, &mut Recorded::default());
            }
        }
        layer
    }
}

/// An archive to open.
enum Input<'a> {
    /// A file on disk, or one held in memory
    File(&'a mut FileView),
    /// One that passes by, and its location
    Passing(&'a str, &'a mut dyn Read),
}

/// Takes the files out of one archive.
struct Inside<'i, 'g, 'c> {
    gathered: &'i mut Gathered<'g>,
    cx: &'i Ctx<'c>,
    outer: &'i str,
    kind: archive::Kind,
    depth: u32,
    /// The images in this archive
    directory: images::Directory,
    /// The files of this archive, when it can be the layer of an image
    layer: Option<images::Layer>,
}

impl Inside<'_, '_, '_> {
    /// Whether this archive holds files with names of their own, and not one
    /// packed file.
    fn holds_files(&self) -> bool {
        use archive::Kind::{Compress, Gzip, Zstandard};
        !matches!(self.kind, Gzip | Zstandard | Compress)
    }

    /// Record a file that could not be read. It counts among the files, like
    /// one on a disk that nobody may open.
    fn not_read(&mut self, name: &str, error: &Error) {
        let facts = &mut self.gathered.facts;
        facts.files_examined = facts.files_examined.saturating_add(1);
        let location = format!("{}!/{name}", self.outer);
        self.gathered
            .unreadable(&location, error, &mut Recorded::default());
    }

    /// Open an archive that was found in this one.
    fn open(
        &mut self,
        name: &str,
        input: Input<'_>,
        kind: archive::Kind,
        budget: &mut Budget,
        recorded: Recorded,
    ) {
        use archive::Kind::{Compress, Cpio, Gzip, Tar, Zstandard};
        // A packed tar or cpio file is one archive, not two.
        let packed = matches!(self.kind, Gzip | Zstandard | Compress) && matches!(kind, Tar | Cpio);
        let depth = self.depth + u32::from(!packed);
        let first = self.gathered.assets.len();
        let child = self
            .gathered
            .read_archive(input, kind, depth, budget, self.cx, recorded);
        if matches!(self.kind, Gzip | Zstandard) {
            self.layer = child;
            return;
        }
        if let Some(layer) = &mut self.layer {
            layer.record(name, first..self.gathered.assets.len(), false);
        }
        if let Some(child) = child {
            self.directory.layer(name, child);
        }
    }

    /// Hand one file to the readers, and open it when it is an archive.
    /// Returns how many bytes were read of one that is not held in memory.
    fn examine(&mut self, name: &str, mut inner: FileView, budget: &mut Budget) -> u64 {
        if self.holds_files() {
            self.directory.look(name, &mut inner);
        }
        let gathered = &mut *self.gathered;
        let first = gathered.assets.len();
        // A tar file is an image or a layer of one. A volume of a disk image
        // has a root of its own.
        let disk = self.kind == archive::Kind::Disk;
        let (root, path) = match name.rsplit_once("!/") {
            Some((volume, path)) if disk => (format!("{}!/{volume}", self.outer), path),
            _ => (self.outer.to_string(), name),
        };
        if (disk || self.layer.is_some()) && system::is_place(path) {
            let location = inner.rel().to_string();
            if let Ok(Some(content)) = inner.full(self.cx.limits.max_file_bytes) {
                let found = system::read(path, content, &location).map(|system| {
                    if disk {
                        system.with(system::ROOT, root)
                    } else {
                        system
                    }
                });
                gathered.system(found);
            }
        }
        gathered.facts.files_examined = gathered.facts.files_examined.saturating_add(1);
        let mut recorded = gathered.read(&mut inner, self.cx);
        if let Some(layer) = &mut self.layer {
            layer.record(name, first..gathered.assets.len(), inner.size() == 0);
        }
        let kind = archive::detect(&mut inner).unwrap_or_else(|e| {
            gathered.unreadable(inner.rel(), &e, &mut recorded);
            None
        });
        if let Some(kind) = kind {
            self.open(name, Input::File(&mut inner), kind, budget, recorded);
        }
        let read = inner.bytes_read();
        let facts = &mut self.gathered.facts;
        facts.bytes_read = facts.bytes_read.saturating_add(read);
        read
    }
}

impl archive::Visitor for Inside<'_, '_, '_> {
    fn file(&mut self, name: &str, content: Vec<u8>, budget: &mut Budget) {
        use archive::Kind::{Gzip, Zstandard};
        if matches!(self.kind, Gzip | Zstandard) && images::empty_tar(&content) {
            self.layer = Some(images::Layer::default());
        }
        let location = format!("{}!/{name}", self.outer);
        let held = budget.hold(content.len() as u64, self.cx.limits);
        let inner = FileView::from_bytes(&location, content, self.cx.limits);
        self.examine(name, inner, budget);
        budget.large = budget.large.saturating_add(held);
    }

    fn placed(&mut self, name: &str, content: Rc<dyn ReadAt>, budget: &mut Budget) {
        let location = format!("{}!/{name}", self.outer);
        match FileView::over(&location, content, self.cx.limits) {
            Ok(inner) => {
                let read = self.examine(name, inner, budget);
                budget.bytes = budget.bytes.saturating_sub(read);
            }
            Err(e) => self.not_read(name, &e),
        }
    }

    fn passed_over(&mut self, link: bool) {
        let facts = &mut self.gathered.facts;
        let count = if link {
            &mut facts.links_skipped
        } else {
            &mut facts.special_skipped
        };
        *count = count.saturating_add(1);
    }

    fn closed(&mut self, name: Option<&str>, kind: &str) {
        let not_opened = &mut self.gathered.facts.not_opened;
        let count = not_opened.entry(kind.to_string()).or_insert(0);
        *count = count.saturating_add(1);
        if let Some(name) = name {
            let location = format!("{}!/{name}", self.outer);
            let recorded = &mut Recorded::default();
            self.gathered.partly_read(&location, recorded);
        }
    }

    fn damaged(&mut self, name: &str) {
        let error = Error::invalid("disk image", "this file is damaged in it");
        self.not_read(name, &error);
    }

    fn large(&mut self, name: &str, content: &mut dyn Read, budget: &mut Budget) -> bool {
        let most = archive::CLOSED_START;
        let mut start = Vec::with_capacity(most);
        if content.take(most as u64).read_to_end(&mut start).is_err() {
            return false;
        }
        if let Some(layer) = &mut self.layer {
            let none = self.gathered.assets.len();
            layer.record(name, none..none, false);
        }
        // Counted like every archive of a kind that is not opened.
        if let Some(kind) = archive::closed_start(name, &start) {
            let count = self.gathered.facts.not_opened.entry(kind.to_string());
            let count = count.or_insert(0);
            *count = count.saturating_add(1);
            if self.holds_files() {
                self.directory.layer(name, images::Layer::default());
            }
            return true;
        }
        use archive::Kind::{Cpio, Gzip, Tar, Zstandard};
        let Some(kind @ (Tar | Cpio | Gzip | Zstandard)) = archive::kind(&start) else {
            return false;
        };
        let facts = &mut self.gathered.facts;
        facts.files_examined = facts.files_examined.saturating_add(1);
        let location = format!("{}!/{name}", self.outer);
        let mut all = start.as_slice().chain(content);
        let input = Input::Passing(&location, &mut all);
        self.open(name, input, kind, budget, Recorded::default());
        true
    }
}

/// How to scan.
#[derive(Debug, Clone)]
pub struct ScanOptions {
    /// Enter sub-folders
    pub recursive: bool,
    /// Stay on each root's file system
    pub one_file_system: bool,
    /// Ignore patterns from the command line
    pub ignore: Vec<String>,
    /// Absolute report paths with resolved parent directories.
    pub output_files: Vec<PathBuf>,
    /// Read `.cbomignore` from each root folder
    pub use_ignore_file: bool,
    /// Look inside archives (ZIP, tar, gzip, Zstandard and more)
    pub archives: bool,
    /// Read the address, the branch and the commit of a git repository at the
    /// top of a scanned folder
    pub repository: bool,
    /// The bounds
    pub limits: Limits,
    /// The time of the scan in seconds since 1970. Certificates are judged
    /// expired or valid against it, and it is the timestamp of the outputs.
    pub now_unix: i64,
}

impl ScanOptions {
    /// The default options at a given time.
    #[must_use]
    pub fn at(now_unix: i64) -> Self {
        Self {
            recursive: true,
            one_file_system: false,
            ignore: Vec::new(),
            output_files: Vec::new(),
            use_ignore_file: true,
            archives: true,
            repository: true,
            limits: Limits::default(),
            now_unix,
        }
    }
}

/// The current time in seconds since 1970.
#[must_use]
pub fn now_unix() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or(0)
}

/// A path of Windows, with `/`, without the prefix that `canonicalize` puts
/// before it for long paths: `//?/C:/x` is `C:/x`, and `//?/UNC/server/x` is
/// `//server/x`.
#[cfg(any(windows, test))]
fn without_prefix(text: &str) -> String {
    let Some(rest) = text.strip_prefix("//?/") else {
        return text.to_string();
    };
    match (rest.strip_prefix("UNC/"), rest.as_bytes()) {
        (Some(share), _) => format!("//{share}"),
        (None, [letter, b':', ..]) if letter.is_ascii_alphabetic() => rest.to_string(),
        _ => text.to_string(),
    }
}

/// How a root is shown in outputs: as the user wrote it, with `/`
/// separators and no trailing slash.
fn root_label(root: &Path) -> String {
    let text = walk::display_path(root.as_os_str());
    #[cfg(windows)]
    let text = without_prefix(&text.replace('\\', "/"));
    let trimmed = text.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// The last folders above the files of a root, each with a slash behind it:
/// the root itself, or the folder of a root that is a file, and two more.
fn folders_above(root: &Path) -> String {
    let whole = std::fs::canonicalize(root).unwrap_or_else(|_| root.to_path_buf());
    let folder = if whole.is_dir() {
        Some(whole.as_path())
    } else {
        whole.parent()
    };
    let names: Vec<String> = folder
        .into_iter()
        .flat_map(Path::components)
        .filter_map(|part| match part {
            std::path::Component::Normal(name) => Some(walk::display_path(name)),
            _ => None,
        })
        .collect();
    let first = names.len().saturating_sub(3);
    names
        .iter()
        .skip(first)
        .map(|name| format!("{name}/"))
        .collect()
}

/// The ignore set of one root: the command-line patterns and, when the root
/// is a folder with a `.cbomignore`, the patterns of that file.
fn ignore_set(root: &Path, options: &ScanOptions, inventory: &mut Inventory) -> Result<IgnoreSet> {
    let mut set = IgnoreSet::new();
    for pattern in &options.ignore {
        // Windows writes a path with `\`, and so does its command line. In an
        // ignore file, which goes with the files from system to system, `/`
        // is the only way.
        if cfg!(windows) {
            set.add(&pattern.replace('\\', "/"))?;
        } else {
            set.add(pattern)?;
        }
    }
    if options.use_ignore_file {
        let path = root.join(IGNORE_FILE);
        // Only a regular file is read: an ignore file that is a link could
        // point anywhere.
        let regular = std::fs::symlink_metadata(&path).is_ok_and(|m| m.is_file());
        if regular {
            let bytes = fsio::read_document(&path, MAX_IGNORE_FILE)?;
            let text = readers::ignore_text(&bytes)
                .map_err(|why| Error::Usage(format!("{}: {why}", path.display())))?;
            let problems = set.add_text(&text);
            if let Some(first) = problems.first() {
                return Err(Error::Usage(format!("{}: {first}", path.display())));
            }
        }
    }
    for pattern in set.patterns() {
        if !inventory.scan.ignore_patterns.contains(&pattern) {
            inventory.scan.ignore_patterns.push(pattern);
        }
    }
    Ok(set)
}

/// Scan the roots and return the assessed inventory.
///
/// A file that cannot be read, or that makes a reader fail, is recorded in
/// the scan facts and the scan goes on.
///
/// # Errors
///
/// When a root is a symbolic link, does not exist or cannot be listed, or
/// when an ignore pattern is malformed.
pub fn scan(roots: &[PathBuf], options: &ScanOptions) -> Result<Inventory> {
    scan_with(None, roots, options)
}

/// A file that is handed to [`scan_given`].
#[derive(Debug, Clone)]
pub struct Given {
    /// Its path below the folder that is scanned, with `/` between the folders.
    /// The name of a folder that could not be opened ends with `/`
    pub name: String,
    /// Its content, or the reason why it could not be opened
    pub content: std::result::Result<Rc<dyn ReadAt>, String>,
}

impl Given {
    /// A file whose content is in memory.
    #[must_use]
    pub fn held(name: &str, content: Vec<u8>) -> Self {
        Self {
            name: name.to_string(),
            content: Ok(fsio::in_memory(content)),
        }
    }
}

/// Scan files that no folder of this computer holds, such as those that a page
/// in a browser was given. They are read like the files of a folder with the
/// name `label`. The patterns of [`ScanOptions::ignore`] are not looked at: who
/// calls this chooses the files.
///
/// `holds` is told of each file in which something was found, also inside an
/// archive: how many files were read up to this one, its path, and what is in
/// it. An entry of the inventory names only so many of its places.
pub fn scan_given(
    label: &str,
    mut files: Vec<Given>,
    options: &ScanOptions,
    holds: &mut dyn FnMut(u64, &str, &[Asset]),
) -> Inventory {
    let room = Room::new(options.limits.max_entries);
    let watch = options
        .limits
        .watch
        .or_when(Arc::clone(&room.full), hit::ENTRIES);
    let limits = &Limits {
        watch,
        ..options.limits.clone()
    };
    let cx = Ctx {
        limits,
        now_unix: options.now_unix,
    };
    let mut inventory = Inventory::new(limits.max_occurrences);
    let mut facts = ScanFacts {
        started: rfc3339(options.now_unix).unwrap_or_default(),
        roots: vec![label.to_string()],
        ..ScanFacts::default()
    };
    note_options(options, &mut facts);
    let mut held = Held::new(room);
    let names: HashSet<PathBuf> = files.iter().map(|file| (&file.name).into()).collect();
    files.sort_by(|one, other| walk::order(&one.name, &other.name));
    let mut seen = 0;
    for Given { name, content } in files {
        if let (Some(folder), Err(why)) = (name.strip_suffix('/'), &content) {
            facts.add_unreadable(folder, true, why.clone(), limits.max_unreadable_listed);
            continue;
        }
        if seen >= limits.max_files {
            facts.limits_hit.insert(hit::FILES.to_string());
            break;
        }
        if walk::ended(limits, &mut facts) {
            break;
        }
        seen += 1;
        facts.files_examined = facts.files_examined.saturating_add(1);
        let over = |content| FileView::over(&name, content, limits).map_err(|e| e.reason());
        match content.and_then(over) {
            Ok(mut view) => {
                view.lies_at(format!("{label}/{name}"));
                let place = Place {
                    name: &name,
                    path: Path::new(&name),
                    is_file: &|path| names.contains(path),
                };
                let results = (&mut facts, &mut inventory);
                held.file(&place, &mut view, options.archives, &cx, results, holds);
            }
            Err(why) => facts.add_unreadable(&name, false, why, limits.max_unreadable_listed),
        }
    }
    inventory.scan = facts;
    held.end_of_root(&mut inventory, limits.max_unreadable_listed);
    held.finish(&mut inventory, options);
    inventory
}

/// What the running Linux system shows: the libraries that programs have
/// loaded, and what the kernel and the processor offer.
///
/// It has to be looked at before the process is restricted
/// ([`crate::sandbox::enter`]): a restricted process is shown nothing of the
/// others.
#[cfg(target_os = "linux")]
#[must_use]
pub fn running_system(options: &ScanOptions) -> Inventory {
    let mut inventory = Inventory::new(options.limits.max_occurrences);
    crate::readers::program::running::collect(Path::new("/proc"), &mut inventory);
    inventory
}

/// Where a file lies.
struct Place<'a> {
    /// Its path below the root
    name: &'a str,
    /// Its path for those who look for the files beside it
    path: &'a Path,
    /// Whether there is a file at such a path
    is_file: &'a dyn Fn(&Path) -> bool,
}

/// What a scan holds from one file to the next.
struct Held {
    room: Room,
    /// What says which system a folder holds
    systems: Vec<Asset>,
    assets: Vec<Asset>,
    relations: Vec<Relation>,
    folders: images::Folders,
}

impl Held {
    fn new(room: Room) -> Self {
        Self {
            room,
            systems: Vec::new(),
            assets: Vec::new(),
            relations: Vec::new(),
            folders: images::Folders::default(),
        }
    }

    /// Read one file, and the files inside it when it is an archive: they are
    /// read as if they lay on disk.
    fn file(
        &mut self,
        place: &Place<'_>,
        view: &mut FileView,
        archives: bool,
        cx: &Ctx<'_>,
        (facts, inventory): (&mut ScanFacts, &mut Inventory),
        holds: &mut dyn FnMut(u64, &str, &[Asset]),
    ) {
        let location = view.rel().to_string();
        let mut gathered = Gathered {
            facts,
            assets: &mut self.assets,
            relations: &mut self.relations,
            room: &mut self.room,
            unreadable_cap: cx.limits.max_unreadable_listed,
            holds,
        };
        if system::is_place(place.name) {
            if let Ok(Some(content)) = view.full(cx.limits.max_file_bytes) {
                let found = system::read(place.name, content, &location);
                gathered.system(found);
            }
        }
        let mut recorded = gathered.read(view, cx);
        if archives {
            let kind = archive::detect(view).unwrap_or_else(|e| {
                gathered.unreadable(&location, &e, &mut recorded);
                None
            });
            let layer = kind.and_then(|kind| {
                let mut budget = Budget::of_size(cx.limits, view.size());
                gathered.read_archive(Input::File(view), kind, 1, &mut budget, cx, recorded)
            });
            self.folders.file(place.path, place.is_file, view, layer);
        }
        let read = &mut gathered.facts.bytes_read;
        *read = read.saturating_add(view.bytes_read());
        let held = self.assets.len() + self.relations.len();
        if self.folders.is_empty() && held > self.room.most_held() / 2 {
            self.put_into(inventory);
        }
    }

    /// The end of a root: the images that are folders in it get their marks, and
    /// what was held goes into the inventory.
    fn end_of_root(&mut self, inventory: &mut Inventory, unreadable_cap: usize) {
        for list in std::mem::take(&mut self.folders).finish(&mut self.assets) {
            inventory.scan.add_partly_read(&list, unreadable_cap);
        }
        self.put_into(inventory);
    }

    /// Put the finds that were held into the inventory, where equal ones become
    /// one entry. What says which system a folder holds is kept apart.
    fn put_into(&mut self, inventory: &mut Inventory) {
        for asset in self.assets.drain(..) {
            if system::is_mark(&asset) {
                self.systems.push(asset);
            } else {
                inventory.insert(asset);
            }
        }
        for relation in self.relations.drain(..) {
            inventory.relate(relation);
        }
    }

    /// The end of a scan: what was found is put together and judged.
    fn finish(self, inventory: &mut Inventory, options: &ScanOptions) {
        if self.room.gaps {
            inventory.forget_missing();
        }
        inventory.finish();
        inventory.scan.systems = system::collect(self.systems);
        // Encrypted data and signatures are linked to the keys they name.
        crate::link::link(inventory);
        crate::hybrids::add_parts(inventory);
        crate::seen::complete(inventory);
        assess::assess(inventory);
        inventory.scan.finished = rfc3339(options.now_unix).unwrap_or_default();
    }
}

/// Write down how a scan was made.
fn note_options(options: &ScanOptions, noted: &mut ScanFacts) {
    let limits = &options.limits;
    let mut note = |name: &str, value: String| {
        noted.options.insert(name.to_string(), value);
    };
    note("recursive", options.recursive.to_string());
    note("oneFileSystem", options.one_file_system.to_string());
    note("archives", options.archives.to_string());
    note("deep", limits.deep.to_string());
    if !limits.programs {
        note("programs", "false".to_string());
    }
    if !limits.functions.is_empty() {
        note("functions", limits.functions.len().to_string());
    }
    if !limits.code {
        note("code", "false".to_string());
    }
}

/// Like [`scan`], added to what is known already (see `running_system`). With
/// that there need not be a root.
///
/// # Errors
///
/// As for [`scan`].
pub fn scan_with(
    known: Option<Inventory>,
    roots: &[PathBuf],
    options: &ScanOptions,
) -> Result<Inventory> {
    if roots.is_empty() && known.is_none() {
        return Err(Error::Usage("no path to scan was given".to_string()));
    }
    let room = Room::new(options.limits.max_entries);
    // Asked by the walk and by the archives before each file.
    let full = Arc::clone(&room.full);
    let watch = options.limits.watch.or_when(full, hit::ENTRIES);
    let limits = &Limits {
        watch,
        ..options.limits.clone()
    };
    let mut inventory = known.unwrap_or_else(|| Inventory::new(limits.max_occurrences));
    let known_roots = std::mem::take(&mut inventory.scan.roots);
    inventory.scan.started = rfc3339(options.now_unix).unwrap_or_default();
    inventory.scan.roots = roots.iter().map(|r| root_label(r)).collect();
    inventory.scan.roots.extend(known_roots);
    note_options(options, &mut inventory.scan);
    let cx = Ctx {
        limits,
        now_unix: options.now_unix,
    };
    let many = roots.len() > 1;
    let mut held = Held::new(room);
    for root in roots {
        if let Some(message) = walk::symlink_root_refusal(root) {
            return Err(Error::Refused(message));
        }
        let label = root_label(root);
        if options.repository {
            let found = repository::read(root, &label);
            inventory.scan.repositories.extend(found);
        }
        let above = folders_above(root);
        let ignore = ignore_set(root, options, &mut inventory)?;
        let walk_options = WalkOptions {
            recursive: options.recursive,
            one_file_system: options.one_file_system,
            ignore,
            output_files: options.output_files.clone(),
        };
        // The inventory is filled from inside the walk's callback; the scan
        // facts are handed in by the walk.
        let unreadable_cap = limits.max_unreadable_listed;
        let mut scan_facts = std::mem::take(&mut inventory.scan);
        walk::walk(
            root,
            &walk_options,
            limits,
            &mut scan_facts,
            &mut |entry, facts| {
                let location = if many {
                    if entry.rel == label.rsplit('/').next().unwrap_or(&label) && !root.is_dir() {
                        label.clone()
                    } else {
                        format!("{label}/{}", entry.rel)
                    }
                } else {
                    entry.rel.clone()
                };
                facts.files_examined = facts.files_examined.saturating_add(1);
                let opened = if entry.device {
                    FileView::open_device(&entry.abs, &location, limits)
                } else {
                    FileView::open(&entry.abs, &location, limits)
                };
                let mut view = match opened {
                    Ok(Some(view)) if !view.lies_in(entry.inside.as_deref()) => {
                        let why =
                            "a folder above it became a link to another place during the scan";
                        facts.add_unreadable(&location, false, why.to_string(), unreadable_cap);
                        return true;
                    }
                    Ok(Some(mut view)) => {
                        view.lies_at(format!("{above}{}", entry.rel));
                        view
                    }
                    // Became a link or a special file since it was listed.
                    Ok(None) => {
                        facts.special_skipped = facts.special_skipped.saturating_add(1);
                        return true;
                    }
                    Err(e) => {
                        facts.add_unreadable(&location, false, e.reason(), unreadable_cap);
                        return true;
                    }
                };
                let place = Place {
                    name: &entry.rel,
                    path: &entry.abs,
                    is_file: &|path| path.symlink_metadata().is_ok_and(|m| m.is_file()),
                };
                let results = (facts, &mut inventory);
                held.file(
                    &place,
                    &mut view,
                    options.archives,
                    &cx,
                    results,
                    &mut |_, _, _| {},
                );
                true
            },
        )?;
        inventory.scan = scan_facts;
        held.end_of_root(&mut inventory, unreadable_cap);
    }
    held.finish(&mut inventory, options);
    Ok(inventory)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `canonicalize` gives a path on Windows with the prefix for long paths.
    /// The server for AI agents names its folders so.
    #[test]
    fn a_root_is_named_without_the_prefix_for_long_paths() {
        for (path, name) in [
            ("//?/C:/nginx", "C:/nginx"),
            ("//?/c:", "c:"),
            ("//?/UNC/server/share/x", "//server/share/x"),
            ("//?/Volume{0a}/x", "//?/Volume{0a}/x"),
            ("//server/share", "//server/share"),
            ("C:/nginx", "C:/nginx"),
            (".", "."),
        ] {
            assert_eq!(without_prefix(path), name);
        }
    }

    /// An OpenSSH public key line whose key bytes are filler.
    fn key_line() -> String {
        key_of(0x33)
    }

    /// The same with another filler: another key for each.
    fn key_of(filler: u8) -> String {
        use base64::Engine;
        let mut blob = Vec::new();
        blob.extend(11u32.to_be_bytes());
        blob.extend(b"ssh-ed25519");
        blob.extend(32u32.to_be_bytes());
        blob.extend([filler; 32]);
        format!(
            "ssh-ed25519 {} test@host\n",
            base64::engine::general_purpose::STANDARD.encode(blob)
        )
    }

    fn options() -> ScanOptions {
        ScanOptions::at(1_800_000_000)
    }

    fn places(inv: &Inventory) -> Vec<String> {
        let mut all: Vec<String> = inv
            .assets()
            .filter(|a| a.name == "Ed25519 public key")
            .flat_map(|a| a.occurrences.iter().map(|o| o.location.clone()))
            .collect();
        all.sort();
        all
    }

    #[test]
    fn a_zip_with_a_launcher_exposes_the_same_keys() {
        let dir = tempfile::tempdir().unwrap();
        let zip = crate::archive::testing::zip_stored(&[("a.pub", key_line().as_bytes())]);
        let file = dir.path().join("app.pyz");
        std::fs::write(
            &file,
            [b"#!/usr/bin/env python3\n".as_slice(), &zip].concat(),
        )
        .unwrap();
        let inv = scan(&[file], &options()).unwrap();
        assert_eq!(places(&inv), vec!["app.pyz!/a.pub"]);
        assert!(!inv.scan.is_incomplete());
    }

    /// What is found, with each place of it.
    fn all_places(inv: &Inventory) -> Vec<String> {
        let mut all: Vec<String> = inv
            .assets()
            .flat_map(|a| a.occurrences.iter().map(move |o| (a, o)))
            .map(|(a, o)| format!("{} {} {:?}", a.name, o.location, o.line))
            .collect();
        all.sort();
        all
    }

    /// A page in a browser has no folder: it has names and contents.
    #[test]
    fn files_that_are_given_are_read_like_those_of_a_folder() {
        let dir = tempfile::tempdir().unwrap();
        let zip = crate::archive::testing::zip_stored(&[("in/a.pub", key_line().as_bytes())]);
        let files = [
            ("src/a/b.py", b"import hashlib\nhashlib.md5(b'')\n".to_vec()),
            ("src/a.py", b"import hashlib\nhashlib.md5(b'')\n".to_vec()),
            ("app.pyz", zip),
            (".ssh/config", b"Host a\nCiphers 3des-cbc\n".to_vec()),
            ("etc/os-release", b"ID=debian\nVERSION_ID=\"13\"\n".to_vec()),
            ("notes.zip", b"PK\x03\x04 is no archive".to_vec()),
            ("empty", Vec::new()),
        ];
        for (name, content) in &files {
            let path = dir.path().join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, content).unwrap();
        }
        let on_disk = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        let files = files.map(|(name, content)| Given::held(name, content));
        let given = scan_given("site", files.to_vec(), &options(), &mut |_, _, _| {});
        assert_eq!(given.scan.roots, ["site"]);
        for name in ["app.pyz!/in/a.pub", "src/a.py", ".ssh/config"] {
            assert!(all_places(&on_disk).iter().any(|at| at.contains(name)));
        }
        assert_eq!(all_places(&given), all_places(&on_disk));
        assert_eq!(given.scan.systems.len(), 1);
        let facts = |inv: &Inventory| {
            let scan = &inv.scan;
            (
                (scan.files_examined, scan.bytes_read, scan.code_files),
                (scan.files_with_assets, scan.is_incomplete()),
                (scan.systems.len(), scan.started.clone()),
                (scan.unreadable.len(), scan.partly_read_files.clone()),
            )
        };
        assert_eq!(facts(&given), facts(&on_disk));
        // Of many places of one thing the first ones are listed.
        let mut options = options();
        options.limits.max_occurrences = 1;
        let on_disk = scan(&[dir.path().to_path_buf()], &options).unwrap();
        let given = scan_given("site", files.to_vec(), &options, &mut |_, _, _| {});
        assert_eq!(all_places(&given), all_places(&on_disk));
    }

    /// The limits hold for files that are given, too.
    #[test]
    fn a_scan_of_given_files_ends_at_its_limits() {
        let mut options = options();
        // Ed25519 itself, and two of the keys.
        options.limits.max_entries = 3;
        let files = (1..=5).map(|n| Given::held(&format!("{n}.pub"), key_of(n).into_bytes()));
        let inv = scan_given("site", files.collect(), &options, &mut |_, _, _| {});
        assert!(inv.scan.limits_hit.contains(hit::ENTRIES));
        assert_eq!((places(&inv).len(), inv.scan.files_examined), (2, 3));
    }

    /// The files are counted that are given, not those inside an archive.
    #[test]
    fn a_scan_of_given_files_reads_as_many_as_it_may() {
        let mut options = options();
        let key = key_line().into_bytes();
        let zip = [("1", &b""[..]), ("2", b""), ("a.pub", &key)];
        let zip = crate::archive::testing::zip_stored(&zip);
        let files = [("a.zip", zip), ("b.pub", key.clone()), ("c.pub", key)];
        let files = files.map(|(name, content)| Given::held(name, content));
        let all = ["a.zip!/a.pub", "b.pub", "c.pub"];
        for most in 1..=3 {
            options.limits.max_files = most as u64;
            let inv = scan_given("site", files.to_vec(), &options, &mut |_, _, _| {});
            assert_eq!(places(&inv), all[..most]);
            assert_eq!(inv.scan.limits_hit.contains(hit::FILES), most < 3);
        }
    }

    /// A browser is not always allowed to open what is in a folder. A folder
    /// does not count as a file.
    #[test]
    fn what_could_not_be_opened_is_said() {
        let closed = |name: &str| Given {
            name: name.to_string(),
            content: Err("no permission".to_string()),
        };
        let mut files = vec![closed("ssl/private/"), closed("b.key")];
        files.push(Given::held("c.pub", key_line().into_bytes()));
        let mut options = options();
        options.limits.max_files = 2;
        let inv = scan_given("etc", files, &options, &mut |_, _, _| {});
        assert_eq!((places(&inv).len(), inv.scan.files_examined), (1, 2));
        let closed = (inv.scan.unreadable_total, inv.scan.unreadable_folders);
        assert_eq!(closed, (2, 1));
        assert!(inv.scan.is_incomplete() && inv.scan.limits_hit.is_empty());
        let said = inv.scan.unreadable.iter();
        let said: Vec<_> = said
            .map(|one| (&*one.path, one.folder, &*one.reason))
            .collect();
        let why = "no permission";
        assert_eq!(said, [("b.key", false, why), ("ssl/private", true, why)]);
    }

    /// A file that is damaged in a disk image counts among the files, like one
    /// on a disk that nobody may open.
    #[test]
    fn a_damaged_file_of_a_disk_image_counts_as_a_file() {
        let key = key_line().into_bytes();
        let files = ["a.pub", "b.pub", "c.pub"].map(|name| (name, &*key));
        let mut image = crate::archive::volume_of(&files);
        // The second file has no type any more, in the 12th inode of the table.
        image[3 * 1024 + 11 * 128..][..2].fill(0);
        let files = vec![Given::held("disk.img", image)];
        let inv = scan_given("disk.img", files, &options(), &mut |_, _, _| {});
        assert_eq!(places(&inv), ["disk.img!/a.pub", "disk.img!/c.pub"]);
        assert_eq!(inv.scan.unreadable[0].path, "disk.img!/b.pub");
        assert_eq!((inv.scan.files_examined, inv.scan.unreadable_total), (4, 1));
    }

    /// A page shows each file as it is read, and which of them hold something.
    #[test]
    fn it_is_told_which_of_the_given_files_hold_something() {
        let key = key_line().into_bytes();
        let zip = crate::archive::testing::zip_stored(&[("empty", b""), ("a.pub", &key)]);
        let files = [
            ("3.pub", key.clone()),
            ("1.zip", zip),
            ("2.txt", b"no".to_vec()),
        ];
        let files = files.map(|(name, content)| Given::held(name, content));
        let mut told = Vec::new();
        let mut inside: Vec<BTreeSet<String>> = Vec::new();
        let inv = scan_given(
            "site",
            files.to_vec(),
            &options(),
            &mut |number, path, found| {
                told.push((number, path.to_string()));
                inside.push(found.iter().map(|asset| asset.bom_ref.clone()).collect());
            },
        );
        assert_eq!(inv.scan.files_examined, 5);
        let want = [(3, "1.zip!/a.pub"), (5, "3.pub")];
        assert_eq!(told, want.map(|(number, path)| (number, path.to_string())));
        // The same key is in both: the inventory has it once.
        let all: BTreeSet<_> = inv.assets().map(|asset| asset.bom_ref.clone()).collect();
        assert_eq!(inside, [all.clone(), all]);
    }

    /// A tar archive in which each entry has the type that is given. The target
    /// of a link stands behind a `>` in its name.
    fn tar_of_types(entries: &[(&str, u8, &[u8])]) -> Vec<u8> {
        let mut file = Vec::new();
        for (name, kind, data) in entries {
            let (name, target) = name.split_once('>').unwrap_or((name, ""));
            let mut one = crate::archive::testing::tar(&[(name, data)]);
            one[156] = *kind;
            one[157..157 + target.len()].copy_from_slice(target.as_bytes());
            // The end of the archive follows the last entry.
            file.extend_from_slice(&one[..one.len() - 1024]);
        }
        file.resize(file.len() + 1024, 0);
        file
    }

    /// A ZIP archive with the types of Unix that are given.
    fn zip_of_types(entries: &[(&str, u16, &[u8])], made_by: u8) -> Vec<u8> {
        let plain: Vec<(&str, &[u8])> = entries.iter().map(|(n, _, d)| (*n, *d)).collect();
        let mut file = crate::archive::testing::zip_stored(&plain);
        let mut at = 0;
        for (_, mode, _) in entries {
            at += file[at..]
                .windows(4)
                .position(|w| w == b"PK\x01\x02")
                .unwrap();
            file[at + 5] = made_by;
            file[at + 40..at + 42].copy_from_slice(&mode.to_le_bytes());
            at += 4;
        }
        file
    }

    /// A few odd bytes in front of a key do not keep OpenSSL from reading it,
    /// and a file that is no text and no known form is counted.
    #[test]
    fn odd_bytes_do_not_hide_a_key_and_a_file_without_a_zero_byte_is_counted() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: &[u8]| {
            std::fs::write(dir.path().join(name), content).unwrap();
        };
        let key = b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n";
        write("a.txt", &[&b"\x89\r\n\x1a\n"[..], key].concat());
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert_eq!(inv.scan.binary_not_searched, 0);
        assert!(inv
            .assets()
            .any(|asset| asset.name.contains("PEM block PUBLIC KEY")));
        write("a.txt", b"\x89\r\n\x1a\n\x01\x02\xff\xfe\xfd");
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert_eq!((inv.len(), inv.scan.binary_not_searched), (0, 1));
    }

    /// Files that are known by the folder they lie in: the same is found when
    /// the scan begins above that folder, at it, or at the file.
    #[test]
    fn a_scan_can_begin_at_a_folder_that_says_what_its_files_are_or_at_a_file() {
        let command = "openssl enc -des3 -in /a -out /b\n";
        let files = [
            (
                "home/.ssh/config",
                "Host a\n Ciphers 3des-cbc\n".to_string(),
            ),
            (
                "etc/ssh/sshd_config.d/50-a.conf",
                "Ciphers 3des-cbc\n".into(),
            ),
            ("etc/cron.d/backup", format!("5 * * * * root {command}")),
            ("var/spool/cron/someone", format!("5 * * * * {command}")),
            (
                "etc/rsyslog.d/a.conf",
                "module(load=\"imtcp\" StreamDriver.Name=\"gtls\" StreamDriver.Mode=\"1\" \
                 gnutlsPriorityString=\"NORMAL:+3DES-CBC\")\n"
                    .into(),
            ),
            (
                "etc/pam.d/passwd",
                "password sufficient pam_unix.so md5 shadow\n".into(),
            ),
            (
                "etc/hostapd/wlan0.conf",
                "wpa=1\nwpa_key_mgmt=WPA-PSK\nwpa_pairwise=TKIP\n".into(),
            ),
            (
                "etc/systemd/system/a.service.d/override.conf",
                format!("[Service]\nExecStart=/usr/bin/{command}"),
            ),
            ("etc/crypto-policies/config", "OF-THIS-SITE\n".into()),
            ("etc/ntp/keys", "1 MD5 FILLERFILLER\n".into()),
            (
                "etc/proftpd/tls.conf",
                "TLSEngine on\nTLSProtocol TLSv1\n".into(),
            ),
            (
                "var/lib/dpkg/status",
                "Package: libssl3\nStatus: install ok installed\nSource: openssl (3.0.2-1)\n\
                 Version: 3.0.2-1\n\n"
                    .into(),
            ),
            (
                "work/requirements/base.txt",
                "pycryptodome==3.20.0\n".into(),
            ),
        ];
        let names = |inv: &Inventory| {
            let mut names: Vec<String> = inv.assets().map(|a| a.name.clone()).collect();
            names.sort();
            names
        };
        for (path, text) in files {
            let dir = tempfile::tempdir().unwrap();
            let file = dir.path().join(path);
            let folder = file.parent().unwrap();
            std::fs::create_dir_all(folder).unwrap();
            std::fs::write(&file, &text).unwrap();
            let whole = names(&scan(&[dir.path().to_path_buf()], &options()).unwrap());
            assert!(!whole.is_empty(), "{path}");
            for start in [folder.to_path_buf(), file.clone()] {
                let inv = scan(std::slice::from_ref(&start), &options()).unwrap();
                assert_eq!(names(&inv), whole, "{path} from {}", start.display());
                // What lies above the start stands in no entry.
                let name = path.rsplit('/').next().unwrap();
                for place in inv.assets().flat_map(|asset| &asset.occurrences) {
                    assert_eq!(place.location, name, "{path}");
                }
                let folder = path.rsplit('/').nth(1).unwrap();
                assert!(!format!("{:?}", inv.assets().collect::<Vec<_>>())
                    .contains(&format!("{folder}/")));
            }
            // The same file in a folder that says nothing.
            if path.contains("cron") {
                let other = dir.path().join("x");
                std::fs::create_dir_all(&other).unwrap();
                std::fs::write(other.join("notes"), &text).unwrap();
                assert!(names(&scan(&[other], &options()).unwrap()).is_empty());
            }
        }
    }

    /// Without the deep search the inside of a binary file is not looked at,
    /// and the scan says how many there are.
    #[test]
    fn binary_files_that_are_not_searched_are_counted() {
        let dir = tempfile::tempdir().unwrap();
        let write = |name: &str, content: &[u8]| {
            std::fs::write(dir.path().join(name), content).unwrap();
        };
        write("data.bin", &[&[7u8, 0, 1, 2][..], &[0xA5; 5000]].concat());
        write("picture.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01");
        // What is a text, has a reader or is opened is not among them.
        write("notes.txt", b"nothing here\n");
        write("empty", b"");
        write("a.pub", key_line().as_bytes());
        let zip = crate::archive::testing::zip_stored(&[("a.txt", b"a"), ("b.bin", b"\0\x01")]);
        write("a.zip", &zip);
        let mut options = options();
        let paths = [dir.path().to_path_buf()];
        let inv = scan(&paths, &options).unwrap();
        assert_eq!(inv.scan.binary_not_searched, 3);
        assert!(!inv.scan.is_incomplete());
        options.limits.deep = true;
        let inv = scan(&paths, &options).unwrap();
        assert_eq!(inv.scan.binary_not_searched, 0);
    }

    #[test]
    fn links_and_devices_in_an_archive_are_counted_and_not_read() {
        let key = key_line();
        let key = key.as_bytes();
        let long = [key, &[b'#'; 5000]].concat();
        let count = |name: &str, archive: Vec<u8>| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), archive).unwrap();
            let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
            assert!(!inv.scan.is_incomplete(), "{name}: {:?}", inv.scan);
            (
                places(&inv),
                inv.scan.links_skipped,
                inv.scan.special_skipped,
            )
        };
        // A link of tar has its target in the header. A second name of a file
        // (`1`) and a folder (`5`) are nothing that was passed over.
        let types = [
            ("a.pub", b'0', key),
            ("again.pub>a.pub", b'1', b"".as_slice()),
            ("link.pub", b'2', b""),
            ("tty", b'3', b""),
            ("disk", b'4', b""),
            ("folder/", b'5', b""),
            ("pipe", b'6', b""),
        ];
        let found = vec!["a.tar!/a.pub".to_string()];
        assert_eq!(count("a.tar", tar_of_types(&types)), (found, 1, 3));
        // In a ZIP archive the target is the content.
        let types = [
            ("a.pub", 0o100_644, key),
            ("link.pub", 0o120_777, b"a.pub".as_slice()),
            ("pipe", 0o010_644, b""),
            ("socket", 0o140_755, b""),
            ("no-type.pub", 0, key),
            // No path is that long: this is a file, whatever the type says.
            ("long.pub", 0o120_777, &long),
        ];
        let found = |names: &[&str]| -> Vec<String> {
            names.iter().map(|name| format!("a.zip!/{name}")).collect()
        };
        for made_by in [3, 19] {
            assert_eq!(
                count("a.zip", zip_of_types(&types, made_by)),
                (found(&["a.pub", "long.pub", "no-type.pub"]), 1, 2)
            );
        }
        // Written on another system, the same bytes say something else.
        let linked = [("a.pub", 0o120_777, key)];
        assert_eq!(
            count("a.zip", zip_of_types(&linked, 0)),
            (found(&["a.pub"]), 0, 0)
        );
    }

    #[test]
    fn a_hard_link_to_a_file_that_is_not_in_the_tar_archive_is_counted() {
        let key = key_line();
        let key = key.as_bytes();
        let count = |name: &str, archive: Vec<u8>| {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), archive).unwrap();
            let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
            assert_eq!(inv.scan.special_skipped, 0);
            (
                places(&inv).len(),
                inv.scan.links_skipped,
                inv.scan.is_incomplete(),
            )
        };
        let none: &[u8] = b"";
        let file = ("a.pub", b'0', key);
        for (types, links) in [
            // Another file of the system, and one that is named but not there.
            (vec![("x>/etc/shadow", b'1', none), file], 1),
            (vec![file, ("x>b.pub", b'1', none), ("y>b", b'1', none)], 2),
            (vec![file, ("x>", b'1', none)], 1),
            // The file stands there, before the link or behind it, written the
            // same way or with the folder in front.
            (vec![file, ("x>a.pub", b'1', none)], 0),
            (vec![("x>a.pub", b'1', none), file], 0),
            (vec![file, ("x>./a.pub", b'1', none)], 0),
            (vec![file, ("x>/a.pub", b'1', none)], 0),
            // A link to a link, and one to a symbolic link, which is counted.
            (vec![file, ("x>a.pub", b'1', none), ("y>x", b'1', none)], 0),
            (vec![("y>x", b'1', none), ("x>a.pub", b'1', none), file], 0),
            (vec![file, ("s>q", b'2', none), ("x>s", b'1', none)], 1),
        ] {
            let archive = tar_of_types(&types);
            let gzip = crate::archive::testing::gzip(None, &archive);
            let nested = crate::archive::testing::zip_stored(&[("in.tar", &archive)]);
            assert_eq!(count("a.tar", archive), (1, links, false), "{types:?}");
            assert_eq!(count("a.tgz", gzip), (1, links, false), "{types:?}");
            assert_eq!(count("a.zip", nested), (1, links, false), "{types:?}");
        }
        // The format of pax lets a link have the content of its file.
        let own = [("x>gone", b'1', key)];
        assert_eq!(count("a.tar", tar_of_types(&own)), (1, 0, false));
        // An archive that is cut off is incomplete, and its links count too.
        let mut cut = tar_of_types(&[file, ("x>gone", b'1', none)]);
        cut.truncate(cut.len() - 1024);
        assert_eq!(count("a.tar", cut), (1, 1, true));
    }

    #[test]
    fn the_long_target_of_a_hard_link_in_a_tar_archive_is_read() {
        let key = key_line();
        let long = format!("{}/a.pub", "folder".repeat(30));
        let record = |key: &str, value: &str| {
            let rest = format!(" {key}={value}\n");
            let length = (rest.len()..)
                .find(|n| n.to_string().len() + rest.len() == *n)
                .unwrap();
            format!("{length}{rest}").into_bytes()
        };
        let links = |target: &str| {
            let gnu = [
                ("L", b'L', long.as_bytes()),
                ("cut", b'0', key.as_bytes()),
                ("K", b'K', target.as_bytes()),
                ("x>cut", b'1', b"".as_slice()),
            ];
            let path = record("path", &long);
            let link = record("linkpath", target);
            let pax = [
                ("p", b'x', path.as_slice()),
                ("cut", b'0', key.as_bytes()),
                ("p", b'x', link.as_slice()),
                ("x>cut", b'1', b""),
            ];
            [gnu, pax].map(|types| {
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join("a.tar"), tar_of_types(&types)).unwrap();
                let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
                assert_eq!(places(&inv), [format!("a.tar!/{long}")]);
                inv.scan.links_skipped
            })
        };
        assert_eq!(links(&long), [0, 0]);
        assert_eq!(links(&long.replace("a.pub", "b.pub")), [1, 1]);
    }

    #[test]
    fn a_key_inside_archives_is_found_with_the_path_through_them() {
        use crate::archive::testing::{gzip, tar, zip_deflated, zip_stored};
        let dir = tempfile::TempDir::new().unwrap();
        let key = key_line();
        std::fs::write(
            dir.path().join("app.jar"),
            zip_deflated(&[("META-INF/id.pub", key.as_bytes()), ("a.txt", b"x")]),
        )
        .unwrap();
        let inner_tar = tar(&[("etc/ssh/id.pub", key.as_bytes())]);
        std::fs::write(dir.path().join("backup.tgz"), gzip(None, &inner_tar)).unwrap();
        let inner_zip = zip_stored(&[("deep/id.pub", key.as_bytes())]);
        std::fs::write(
            dir.path().join("outer.zip"),
            zip_stored(&[("inner.zip", &inner_zip)]),
        )
        .unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert_eq!(
            places(&inv),
            vec![
                "app.jar!/META-INF/id.pub",
                "backup.tgz!/backup.tar!/etc/ssh/id.pub",
                "outer.zip!/inner.zip!/deep/id.pub",
            ]
        );
        // The same key in three places is one asset.
        assert_eq!(
            inv.assets()
                .filter(|a| a.name == "Ed25519 public key")
                .count(),
            1
        );
        assert!(!inv.scan.is_incomplete(), "{:?}", inv.scan.limits_hit);
        assert_eq!(inv.scan.options["archives"], "true");
        // Files on disk and files inside archives are both counted.
        assert_eq!(inv.scan.files_examined, 3 + 2 + 1 + 1 + 1 + 1);
        // With archives off, nothing inside them is read.
        let mut off = options();
        off.archives = false;
        let inv = scan(&[dir.path().to_path_buf()], &off).unwrap();
        assert!(places(&inv).is_empty());
        assert_eq!(inv.scan.files_examined, 3);
    }

    /// Also where the image passes by because it is too large to be held.
    #[test]
    fn a_disk_image_is_counted_on_disk_and_in_an_archive() {
        use crate::archive::testing::{gzip, tar, zstandard};
        let mut image = vec![0u8; 40_000];
        image[32_769..32_774].copy_from_slice(b"CD001");
        let dir = tempfile::tempdir().unwrap();
        let all = tar(&[("a/disk.iso", &image)]);
        for (name, content) in [
            ("disk.iso", image),
            ("all.tar.gz", gzip(None, &all)),
            ("all.tar.zst", zstandard(&all)),
            ("all.tar", all),
        ] {
            std::fs::write(dir.path().join(name), content).unwrap();
        }
        for most in [20_000, 1_000_000] {
            let mut options = options();
            options.limits.archive_max_entry_bytes = most;
            options.limits.archive_max_large_bytes = most;
            let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
            assert_eq!(inv.scan.not_opened["ISO 9660 disk image"], 4, "{most}");
            assert!(inv.scan.is_cut_short());
        }
    }

    /// Limits so small that nearly everything is larger than what is held as a
    /// rule, with room for `large` bytes of it.
    fn narrow(large: u64) -> ScanOptions {
        let mut options = options();
        options.limits.max_file_bytes = 1_000;
        options.limits.archive_max_entry_bytes = 1_000;
        options.limits.archive_max_large_bytes = large;
        options
    }

    /// Also where a package, or what is in it, is too large to be held as a
    /// rule, on disk and in another archive.
    #[test]
    fn a_package_is_opened_whatever_its_size() {
        use crate::archive::testing::{debian, filler, gzip, tar, zstandard};
        use crate::archive::{cpio_file, rpm_package};
        let (key, tool) = (key_line(), filler(12_000));
        let files = [
            ("usr/bin/tool", tool.as_slice()),
            ("etc/ssh/id.pub", key.as_bytes()),
        ];
        let (cpio, all) = (cpio_file(&files), tar(&files));
        let control = gzip(None, &tar(&[("control", b"Package: filler\n")]));
        let start = [cpio_file(&files[..1]), vec![0; 512], gzip(None, &cpio)].concat();
        for (name, data) in [
            ("a.rpm", rpm_package(&gzip(None, &cpio))),
            ("b.rpm", rpm_package(&zstandard(&cpio))),
            (
                "a.deb",
                debian(&[
                    ("control.tar.gz", &control),
                    ("data.tar.gz", &gzip(None, &all)),
                ]),
            ),
            (
                "b.deb",
                debian(&[
                    ("control.tar.gz", &control),
                    ("data.tar.zst", &zstandard(&all)),
                ]),
            ),
            ("c.deb", debian(&[("data.tar", &all), ("_gpgorigin", b"x")])),
            ("a.cpio", cpio),
            ("initrd.img", start),
        ] {
            let outer = tar(&[(name, &data)]);
            for (on_disk, content) in [
                (name, data.clone()),
                ("outer.tar.gz", gzip(None, &outer)),
                ("outer.tar", outer),
            ] {
                let dir = tempfile::tempdir().unwrap();
                std::fs::write(dir.path().join(on_disk), content).unwrap();
                let held = scan(&[dir.path().to_path_buf()], &options()).unwrap();
                assert_eq!(places(&held).len(), 1, "{name} in {on_disk}");
                assert!(places(&held)[0].ends_with("!/etc/ssh/id.pub"));
                assert!(!held.scan.is_incomplete(), "{name} in {on_disk}");
                let passed = scan(&[dir.path().to_path_buf()], &narrow(60_000)).unwrap();
                assert_eq!(places(&held), places(&passed), "{name} in {on_disk}");
                assert_eq!(held.scan.files_examined, passed.scan.files_examined);
                assert!(!passed.scan.is_incomplete(), "{:?}", passed.scan);
            }
        }
    }

    /// The tables of a program are read where they stand, also in one that is
    /// larger than what is held as a rule: in an archive as beside it.
    #[test]
    fn a_large_program_in_an_archive_is_read_like_one_on_disk() {
        use crate::archive::testing::{debian, gzip, tar, zip_deflated, zip_stored, zstandard};
        use crate::archive::{cpio_file, rpm_package};
        let program = crate::readers::program::calling(&["MD5_Init", "EVP_aes_256_gcm"]);
        assert!(program.len() > 8_000);
        let file = [("usr/bin/tool", program.as_slice())];
        let (all, java) = (tar(&file), zip_stored(&file));
        // A layer whose parts are packed one by one, so that each can be
        // fetched alone (eStargz).
        let parts: Vec<u8> = all
            .chunks(3_000)
            .flat_map(|part| gzip(None, part))
            .collect();
        let package = |file: &[(&str, &[u8])]| rpm_package(&gzip(None, &cpio_file(file)));
        for (name, content) in [
            ("tool", program.clone()),
            ("tool.gz", gzip(None, &program)),
            ("tool.zst", zstandard(&program)),
            ("a.tar", all.clone()),
            ("a.tar.gz", gzip(None, &all)),
            ("parts.tar.gz", parts.clone()),
            ("a.tar.zst", zstandard(&all)),
            ("a.jar", java.clone()),
            ("b.jar", zip_deflated(&file)),
            ("a.rpm", package(&file)),
            ("java.rpm", package(&[("usr/share/java/app.jar", &java)])),
            (
                "a.deb",
                debian(&[
                    ("control.tar", &tar(&[("md5sums", b"")])),
                    ("data.tar", &all),
                ]),
            ),
            ("image.tar", tar(&[("blobs/sha256/one", &parts)])),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), content).unwrap();
            let inv = scan(&[dir.path().to_path_buf()], &narrow(60_000)).unwrap();
            let mut names: Vec<&str> = inv
                .assets()
                .filter(|asset| matches!(asset.kind, crate::model::AssetKind::Algorithm(_)))
                .map(|asset| asset.name.as_str())
                .collect();
            names.sort_unstable();
            assert_eq!(names, ["AES-256-GCM", "MD5"], "{name}");
            assert!(!inv.scan.is_incomplete(), "{name}: {:?}", inv.scan);
        }
    }

    /// What is held at one time has a bound, with the archives around it.
    #[test]
    fn archives_inside_one_another_share_the_room_for_large_files() {
        use crate::archive::testing::{tar, zip_stored};
        let lines = |length: usize| {
            let mut text = key_line();
            text.push('\n');
            while text.len() < length {
                text.push_str("# a line that says nothing\n");
            }
            text.into_bytes()
        };
        let inner = zip_stored(&[("authorized_keys", &lines(25_000))]);
        let outer = tar(&[("one.zip", &inner), ("authorized_keys", &lines(45_000))]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.tar"), outer).unwrap();
        let both = ["a.tar!/authorized_keys", "a.tar!/one.zip!/authorized_keys"];
        let of = |room: u64| {
            let mut options = narrow(room);
            options.limits.max_file_bytes = 60_000;
            scan(&[dir.path().to_path_buf()], &options).unwrap()
        };
        let inv = of(60_000);
        assert_eq!(places(&inv), both);
        assert!(inv.scan.limits_hit.is_empty(), "{:?}", inv.scan.limits_hit);
        // The file in the ZIP file is too much beside it, and that is said.
        // Behind it there is as much room as before.
        let inv = of(50_000);
        assert_eq!(places(&inv), both[..1]);
        assert!(inv.scan.limits_hit.contains(hit::ARCHIVE_BYTES));
        assert!(inv
            .scan
            .partly_read_files
            .contains(&"a.tar!/one.zip".to_string()));
    }

    #[test]
    fn each_volume_of_a_disk_image_says_its_own_system() {
        use crate::archive::testing::tar;
        let disk = crate::archive::two_systems();
        for (name, content) in [
            ("old.img", disk.clone()),
            ("a.tar", tar(&[("b.img", &disk)])),
        ] {
            let dir = tempfile::tempdir().unwrap();
            std::fs::write(dir.path().join(name), content).unwrap();
            let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
            let named: Vec<_> = inv
                .scan
                .systems
                .iter()
                .map(|system| (system.name.as_str(), system.version.as_deref()))
                .collect();
            // The file below usr/lib counts, though the other volume has one
            // below etc.
            assert_eq!(
                named,
                [("New System", Some("44")), ("Old System", Some("5.11"))],
                "{name}"
            );
            let place = inv.scan.systems[1].places[0].clone();
            assert!(place.ends_with("!/partition 1!/etc/os-release"), "{place}");
            // The mark that went through the scan is no asset.
            assert!(inv.is_empty());
        }
    }

    #[test]
    fn the_registry_of_windows_is_read_in_an_archive_or_named() {
        use crate::archive::testing::{gzip, tar};
        let hives = crate::readers::winreg::examples();
        let mut hives = hives.into_iter().filter(|hive| hive.0 == "SOFTWARE");
        let mut hive = hives.next().unwrap().1;
        // Room at its end, as in a hive that was larger once.
        hive.resize(40_000, 0);
        // Changes that are only in its log: its two numbers differ.
        let mut open = hive.clone();
        open[4] ^= 1;
        let all = tar(&[("config/SOFTWARE", &hive), ("config/open", &open)]);
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("all.tar.gz"), gzip(None, &all)).unwrap();
        let of = |most: u64| {
            let mut options = options();
            options.limits.archive_max_entry_bytes = most;
            options.limits.archive_max_large_bytes = most;
            scan(&[dir.path().to_path_buf()], &options).unwrap()
        };
        let read_in = |inv: &Inventory, place: &str| {
            let mut places = inv.assets().flat_map(|a| a.occurrences.iter());
            places.any(|o| o.location == place && o.offset.is_some())
        };
        let inv = of(1_000_000);
        for name in ["SOFTWARE", "open"] {
            let place = format!("all.tar.gz!/all.tar!/config/{name}");
            assert!(read_in(&inv, &place), "{place}");
            assert_eq!(inv.scan.partly_read_files.contains(&place), name == "open");
        }
        let open = "Windows registry changes that are only in a log";
        assert_eq!(inv.scan.not_opened.get(open), Some(&1));
        assert_eq!(inv.scan.not_opened.len(), 1);
        // Too large to be held.
        let inv = of(20_000);
        assert_eq!(inv.assets().count(), 0);
        assert_eq!(inv.scan.not_opened["Windows registry hive"], 2);
        assert!(inv.scan.is_cut_short());
    }

    #[test]
    fn archives_nested_too_deep_and_too_large_are_recorded() {
        use crate::archive::testing::zip_stored;
        let dir = tempfile::TempDir::new().unwrap();
        let key = key_line();
        let mut archive = zip_stored(&[("id.pub", key.as_bytes())]);
        for _ in 0..4 {
            archive = zip_stored(&[("next.zip", &archive)]);
        }
        std::fs::write(dir.path().join("deep.zip"), &archive).unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        // Five levels: the limit is three.
        assert!(places(&inv).is_empty());
        assert!(inv
            .scan
            .limits_hit
            .contains(crate::limits::hit::ARCHIVE_DEPTH));
        assert!(inv.scan.is_incomplete());
        let mut small = options();
        small.limits.archive_max_total_bytes = 10;
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(
            dir.path().join("a.zip"),
            zip_stored(&[("id.pub", key.as_bytes())]),
        )
        .unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &small).unwrap();
        assert!(places(&inv).is_empty());
        assert!(inv
            .scan
            .limits_hit
            .contains(crate::limits::hit::ARCHIVE_BYTES));
        assert_eq!(inv.scan.partly_read, 1);
    }

    #[test]
    fn an_empty_folder_gives_an_empty_inventory() {
        let dir = tempfile::TempDir::new().unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert!(inv.is_empty());
        assert_eq!(inv.scan.files_examined, 0);
        assert!(!inv.scan.is_incomplete());
        assert_eq!(inv.scan.started, "2027-01-15T08:00:00Z");
    }

    #[test]
    fn a_key_file_is_found_assessed_and_located_relative_to_the_root() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::create_dir_all(dir.path().join(".ssh")).unwrap();
        std::fs::write(dir.path().join(".ssh/id_ed25519.pub"), key_line()).unwrap();
        std::fs::write(dir.path().join("notes.txt"), "nothing here\n").unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert_eq!(inv.scan.files_examined, 2);
        assert_eq!(inv.scan.files_with_assets, 1);
        let key = inv
            .assets()
            .find(|a| a.name == "Ed25519 public key")
            .unwrap();
        assert_eq!(key.occurrences[0].location, ".ssh/id_ed25519.pub");
        assert_eq!(key.occurrences[0].line, Some(1));
        assert!(inv.findings.iter().any(|f| f.rule == "quantum/signature"));
        assert!(inv.dangling_references().is_empty());
        // No absolute path of the scanned tree is in the inventory.
        let root = dir.path().to_string_lossy().into_owned();
        assert!(!format!("{:?}", inv.assets().collect::<Vec<_>>()).contains(&root));
    }

    #[test]
    fn the_same_key_in_two_files_is_one_asset_in_two_places() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.pub"), key_line()).unwrap();
        std::fs::write(dir.path().join("authorized_keys"), key_line()).unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        let keys: Vec<_> = inv
            .assets()
            .filter(|a| a.name == "Ed25519 public key")
            .collect();
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].occurrences.len(), 2);
    }

    #[test]
    fn two_scans_of_the_same_tree_give_the_same_inventory() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.pub"), key_line()).unwrap();
        let a = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        let b = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert_eq!(
            format!("{:?}", a.assets().collect::<Vec<_>>()),
            format!("{:?}", b.assets().collect::<Vec<_>>())
        );
        assert_eq!(a.findings, b.findings);
    }

    #[test]
    fn ignore_files_decode_marks_and_lone_returns_or_stop_the_scan() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("a.pub"), key_line()).unwrap();
        let rules = "\u{feff}a.pub\rother";
        for data in [
            rules.as_bytes().to_vec(),
            rules.encode_utf16().flat_map(u16::to_le_bytes).collect(),
        ] {
            std::fs::write(dir.path().join(IGNORE_FILE), data).unwrap();
            let inv = scan(&[dir.path().into()], &options()).unwrap();
            assert_eq!(inv.scan.ignored, 1);
            assert!(inv.is_empty());
        }
        std::fs::write(dir.path().join(IGNORE_FILE), [0x80, 0xff]).unwrap();
        assert!(scan(&[dir.path().into()], &options()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn damaged_names_and_literal_escapes_do_not_share_a_place() {
        use std::os::unix::ffi::OsStrExt;
        let dir = tempfile::tempdir().unwrap();
        let write = |name| {
            std::fs::write(
                dir.path().join(std::ffi::OsStr::from_bytes(name)),
                key_line(),
            )
        };
        write(br"a\xff").unwrap();
        // The file system of macOS takes no name that is not UTF-8.
        let damaged = [b"a\xff", b"a\xfe"];
        let made = damaged.iter().filter(|name| write(**name).is_ok()).count();
        assert!(made == damaged.len() || cfg!(target_os = "macos"));
        let inv = scan(&[dir.path().into()], &options()).unwrap();
        let distinct: BTreeSet<_> = places(&inv).into_iter().collect();
        assert_eq!(distinct.len(), 1 + made);
        assert!(distinct.iter().all(|s| !s.contains('\u{fffd}')));
    }

    #[test]
    fn an_ignore_file_in_the_root_is_obeyed_and_recorded() {
        let dir = tempfile::TempDir::new().unwrap();
        std::fs::write(dir.path().join("a.pub"), key_line()).unwrap();
        std::fs::write(dir.path().join(IGNORE_FILE), "# test\n*.pub\n").unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert!(inv.is_empty());
        assert_eq!(inv.scan.ignored, 1);
        assert_eq!(inv.scan.ignore_patterns, vec!["*.pub".to_string()]);
        assert!(inv.scan.is_incomplete());
        // Switched off: the file is scanned.
        let mut o = options();
        o.use_ignore_file = false;
        let inv = scan(&[dir.path().to_path_buf()], &o).unwrap();
        assert!(!inv.is_empty());
    }

    #[test]
    fn a_malformed_ignore_pattern_stops_the_scan_before_it_starts() {
        let dir = tempfile::TempDir::new().unwrap();
        let mut o = options();
        o.ignore = vec!["[unclosed".to_string()];
        assert!(matches!(
            scan(&[dir.path().to_path_buf()], &o),
            Err(Error::Usage(_))
        ));
    }

    #[test]
    fn several_roots_are_told_apart_in_locations() {
        let a = tempfile::TempDir::new().unwrap();
        let b = tempfile::TempDir::new().unwrap();
        std::fs::write(a.path().join("k.pub"), key_line()).unwrap();
        std::fs::write(b.path().join("k.pub"), key_line()).unwrap();
        let inv = scan(
            &[a.path().to_path_buf(), b.path().to_path_buf()],
            &options(),
        )
        .unwrap();
        let key = inv
            .assets()
            .find(|x| x.name == "Ed25519 public key")
            .unwrap();
        assert_eq!(key.occurrences.len(), 2);
        assert_ne!(key.occurrences[0].location, key.occurrences[1].location);
        assert!(key
            .occurrences
            .iter()
            .all(|o| o.location.ends_with("/k.pub")));
    }

    #[test]
    fn no_roots_is_a_usage_error() {
        assert!(matches!(scan(&[], &options()), Err(Error::Usage(_))));
    }

    #[cfg(unix)]
    #[test]
    fn a_file_that_cannot_be_read_is_recorded_and_the_scan_goes_on() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let locked = dir.path().join("locked.pem");
        std::fs::write(&locked, "x").unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        std::fs::write(dir.path().join("z.pub"), key_line()).unwrap();
        let readable_anyway = std::fs::read(&locked).is_ok();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o644)).unwrap();
        if readable_anyway {
            return;
        }
        assert_eq!(inv.scan.unreadable_total, 1);
        assert_eq!(inv.scan.unreadable[0].path, "locked.pem");
        assert!(inv.assets().any(|a| a.name == "Ed25519 public key"));
        assert!(inv.scan.is_incomplete());
    }

    #[test]
    fn an_archive_that_is_not_read_whole_is_one_file_read_in_part() {
        let dir = tempfile::TempDir::new().unwrap();
        // Cut off inside the directory: neither the container reader nor the
        // archive reader can read it.
        let mut zip = crate::archive::testing::zip_stored(&[("a.pub", key_line().as_bytes())]);
        zip.truncate(zip.len() - 30);
        std::fs::write(dir.path().join("cut.zip"), zip).unwrap();
        let inv = scan(&[dir.path().to_path_buf()], &options()).unwrap();
        assert_eq!(inv.scan.partly_read, 1);
        assert_eq!(inv.scan.partly_read_files, vec!["cut.zip".to_string()]);
    }

    #[test]
    fn a_scan_whose_time_is_over_says_so_and_is_not_whole() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..5 {
            std::fs::write(dir.path().join(format!("{n}.conf")), "ssl_protocols TLSv1;").unwrap();
        }
        let mut options = ScanOptions::at(1_800_000_000);
        options.limits.watch = crate::limits::Watch::for_seconds(0);
        let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
        assert!(inv.scan.files_examined < 5);
        assert!(inv.scan.is_incomplete());
        assert_eq!(
            inv.scan.limits_hit.iter().collect::<Vec<_>>(),
            [crate::limits::hit::TIME]
        );
        options.limits.watch = crate::limits::Watch::for_seconds(3600);
        let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
        assert_eq!(inv.scan.files_examined, 5);
        assert!(!inv.scan.is_incomplete());
    }

    /// Small files that each hold a few keys could fill the memory together. A
    /// scan keeps as many different entries as its limit says, ends there, and
    /// says so. What it keeps does not point at what it left out.
    #[test]
    fn a_scan_keeps_as_many_entries_as_its_limit_says_and_ends_there() {
        let dir = tempfile::tempdir().unwrap();
        for n in 0..10u8 {
            let keys: String = (0..4).map(|key| key_of(n * 4 + key)).collect();
            std::fs::write(dir.path().join(format!("{n}.pub")), keys).unwrap();
        }
        let root = [dir.path().to_path_buf()];
        let mut options = options();
        // Forty keys and their algorithm.
        assert_eq!(scan(&root, &options).unwrap().len(), 41);
        for (most, kept, all) in [
            (1, 1, false),
            (2, 2, false),
            (7, 7, false),
            (40, 40, false),
            (41, 41, true),
            (100, 41, true),
        ] {
            options.limits.max_entries = most;
            let inv = scan(&root, &options).unwrap();
            assert_eq!(inv.len(), kept, "{most}");
            assert_eq!(inv.scan.limits_hit.contains(hit::ENTRIES), !all, "{most}");
            assert_eq!(inv.scan.is_incomplete(), !all, "{most}");
            assert_eq!(inv.scan.partly_read, u64::from(!all), "{most}");
            assert_eq!(inv.scan.files_examined == 10, most >= 40, "{most}");
            assert!(inv.dangling_references().is_empty(), "{most}");
        }
    }

    /// The files of an archive count too, and the scan ends inside it.
    #[test]
    fn the_files_of_an_archive_count_for_the_most_entries() {
        let keys: Vec<(String, String)> = (0..50u8)
            .map(|n| (format!("{n:02}.pub"), key_of(n)))
            .collect();
        let files: Vec<(&str, &[u8])> = keys
            .iter()
            .map(|(name, key)| (name.as_str(), key.as_bytes()))
            .collect();
        let dir = tempfile::tempdir().unwrap();
        for (name, packed) in [
            ("a.tar", crate::archive::testing::tar(&files)),
            ("a.zip", crate::archive::testing::zip_stored(&files)),
        ] {
            let path = dir.path().join(name);
            std::fs::write(&path, packed).unwrap();
            let mut options = options();
            options.limits.max_entries = 10;
            let inv = scan(&[path], &options).unwrap();
            assert_eq!(inv.len(), 10, "{name}");
            assert!(inv.scan.limits_hit.contains(hit::ENTRIES), "{name}");
            assert!(inv.scan.files_examined < 15, "{name}");
            assert!(inv.dangling_references().is_empty(), "{name}");
        }
    }

    /// The same key in many files is one entry. On the disk that is no reason
    /// to end; in one archive all of its finds are held until its end, so
    /// there is a bound for them as well.
    #[test]
    fn a_key_in_many_files_is_one_entry_and_does_not_fill_the_memory() {
        let dir = tempfile::tempdir().unwrap();
        let names: Vec<String> = (0..60).map(|n| format!("{n:02}.pub")).collect();
        let key = key_line();
        for name in &names {
            std::fs::write(dir.path().join(name), &key).unwrap();
        }
        let mut options = options();
        options.limits.max_entries = 2;
        let inv = scan(&[dir.path().to_path_buf()], &options).unwrap();
        assert_eq!((inv.len(), inv.scan.files_examined), (2, 60));
        assert!(!inv.scan.is_incomplete());
        assert_eq!(places(&inv).len(), 60);

        let files: Vec<(&str, &[u8])> = names
            .iter()
            .map(|name| (name.as_str(), key.as_bytes()))
            .collect();
        let path = dir.path().join("a.tar");
        std::fs::write(&path, crate::archive::testing::tar(&files)).unwrap();
        let inv = scan(&[path], &options).unwrap();
        assert_eq!(inv.len(), 2);
        assert!(inv.scan.limits_hit.contains(hit::ENTRIES));
        assert!(inv.scan.files_examined < 60);
    }

    /// What names the system of an image is held until the end of the archive
    /// as well.
    #[test]
    fn a_system_that_is_named_over_and_over_does_not_fill_the_memory() {
        let named: (&str, &[u8]) = ("etc/os-release", b"NAME=\"Arch Linux\"\nID=arch\n");
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.tar");
        std::fs::write(&path, crate::archive::testing::tar(&[named; 100])).unwrap();
        let mut options = options();
        let inv = scan(std::slice::from_ref(&path), &options).unwrap();
        assert_eq!(
            (inv.scan.systems.len(), inv.scan.is_incomplete()),
            (1, false)
        );
        options.limits.max_entries = 2;
        let inv = scan(&[path], &options).unwrap();
        assert!(inv.scan.limits_hit.contains(hit::ENTRIES));
        assert!(inv.scan.files_examined < 100);
    }
}
