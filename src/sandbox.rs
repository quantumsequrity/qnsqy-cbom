//! A second line of defence: the process gives up what a scan does not need.
//!
//! A scan reads files that someone else wrote, with parsers for many
//! formats. Should one of them have a defect that a crafted file can use,
//! the damage is bounded by what the process may do. Before the first file
//! is read, the process therefore gives up, where the system can enforce
//! it, the rights a scan has no use for:
//!
//! - writing or creating files anywhere but in the folders of the outputs
//!   named on the command line, and in what lies below those folders (the
//!   kernel grants a right for a folder and everything in it);
//! - running other programs;
//! - opening or accepting TCP connections;
//! - sending signals to processes outside, and connecting to their abstract
//!   sockets.
//!
//! It keeps the right to read, which is its work.
//!
//! An output that is written into the scanned folder, into a folder above
//! it or into one below it leaves scanned files writable for the process:
//! the right covers the whole folder of the output. To have the scanned
//! files protected by the restriction as well, write the outputs to a
//! folder beside the scanned one. [`overlaps`] tells the cases apart, and
//! a scan with `--sandbox require` says when it holds.
//!
//! On Linux this is done with Landlock, which came with kernel 5.13. Files
//! are restricted from the first version of its interface, TCP connections
//! from version 4, signals and abstract sockets from version 6 (the kernel
//! documentation, "Landlock: unprivileged access control"). An older
//! kernel enforces what it knows, and the status says "partly". Network
//! traffic other than TCP is not restricted: the kernel can restrict UDP
//! from version 10 of the interface, which the library used here does not
//! reach yet. Other systems have no such restriction in this tool, and the
//! status says so.
//!
//! The restriction is a second line of defence. It does not make a defect
//! harmless, it does not stop a process that may read a file from reading
//! it, and it is not a claim that the tool has no defect.

use crate::error::{Error, Result};
use std::path::PathBuf;

/// What was asked for on the command line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Restrict the process as far as the system can
    Auto,
    /// Do not restrict it
    Off,
    /// Restrict it in full, or stop
    Require,
}

impl Mode {
    /// The mode for a word given on the command line.
    #[must_use]
    pub fn parse(word: &str) -> Option<Self> {
        match word.to_ascii_lowercase().as_str() {
            "auto" => Some(Self::Auto),
            "off" | "none" => Some(Self::Off),
            "require" | "required" => Some(Self::Require),
            _ => None,
        }
    }
}

/// How far the restriction is in force.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Status {
    /// Every restriction this tool asks for is in force
    Full {
        /// The version of the kernel interface in use
        abi: i32,
    },
    /// Some are in force: the kernel is older than the newest of them
    Partial {
        /// The version of the kernel interface in use
        abi: i32,
    },
    /// None is in force, and why
    None(String),
    /// Turned off on the command line
    Off,
}

impl Status {
    /// Whether every restriction asked for is in force.
    #[must_use]
    pub fn is_full(&self) -> bool {
        matches!(self, Self::Full { .. })
    }

    /// Whether writing files is restricted: true for every kernel that has
    /// Landlock at all.
    #[must_use]
    pub fn restricts_files(&self) -> bool {
        matches!(self, Self::Full { .. } | Self::Partial { .. })
    }

    /// The status in one sentence.
    #[must_use]
    pub fn text(&self) -> String {
        match self {
            Self::Full { abi } => format!(
                "in force (Landlock, interface version {abi}): no writing outside the output folders, no running of \
                 programs, no TCP connection, no signal to other processes"
            ),
            Self::Partial { abi } => format!(
                "partly in force (Landlock, interface version {abi}): this kernel is older than some of the \
                 restrictions. Writing outside the output folders and running programs are refused; TCP connections \
                 from version 4, signals from version 6"
            ),
            Self::None(reason) => format!("not in force: {reason}"),
            Self::Off => "turned off".to_string(),
        }
    }
}

/// `readable` are the folders that may be read, `None` for everything.
#[cfg(target_os = "linux")]
fn restrict(
    readable: Option<&[PathBuf]>,
    writable: &[PathBuf],
) -> std::result::Result<Status, String> {
    use landlock::{
        Access, AccessFs, AccessNet, BitFlags, LandlockStatus, PathBeneath, PathFd, Ruleset,
        RulesetAttr, RulesetCreatedAttr, RulesetStatus, Scope, ABI,
    };
    // The newest interface this code was written and tested for. A kernel
    // that is older enforces the part it knows.
    let abi = ABI::V6;
    let read: BitFlags<AccessFs> = AccessFs::ReadFile | AccessFs::ReadDir;
    // What writing an output needs: a temporary file in the folder of the
    // output, written, then put in place under its name.
    let write: BitFlags<AccessFs> =
        AccessFs::WriteFile | AccessFs::MakeReg | AccessFs::RemoveFile | AccessFs::Truncate;
    let text = |e: &dyn std::fmt::Display| e.to_string();
    let mut ruleset = Ruleset::default()
        .handle_access(AccessFs::from_all(abi))
        .map_err(|e| text(&e))?
        .handle_access(AccessNet::from_all(abi))
        .map_err(|e| text(&e))?
        .scope(Scope::from_all(abi))
        .map_err(|e| text(&e))?
        .create()
        .map_err(|e| text(&e))?;
    let everything = [PathBuf::from("/")];
    for folder in readable.unwrap_or(&everything) {
        let folder = PathFd::new(folder).map_err(|e| text(&e))?;
        ruleset = ruleset
            .add_rule(PathBeneath::new(folder, read))
            .map_err(|e| text(&e))?;
    }
    for folder in writable {
        // A folder that does not exist, or a path that is no folder, cannot
        // be written to with or without the restriction: the write reports
        // it. A rule for a file would only make the kernel's answer read as
        // "partly in force".
        if !folder.is_dir() {
            continue;
        }
        if let Ok(fd) = PathFd::new(folder) {
            ruleset = ruleset
                .add_rule(PathBeneath::new(fd, write))
                .map_err(|e| text(&e))?;
        }
    }
    let status = ruleset.restrict_self().map_err(|e| text(&e))?;
    let abi = match status.landlock {
        LandlockStatus::Available { effective_abi, .. } => effective_abi as i32,
        LandlockStatus::NotEnabled => {
            return Ok(Status::None(
                "Landlock is built into this kernel but not turned on".to_string(),
            ))
        }
        _ => return Ok(Status::None("this kernel has no Landlock".to_string())),
    };
    Ok(if status.ruleset == RulesetStatus::FullyEnforced {
        Status::Full { abi }
    } else if status.ruleset == RulesetStatus::PartiallyEnforced {
        Status::Partial { abi }
    } else {
        Status::None("the kernel enforced none of the restrictions".to_string())
    })
}

#[cfg(not(target_os = "linux"))]
fn restrict(
    _readable: Option<&[PathBuf]>,
    _writable: &[PathBuf],
) -> std::result::Result<Status, String> {
    Err("this tool has no restriction for this system (it has one for Linux)".to_string())
}

/// Give up what a scan does not need. `writable` are the folders in which
/// outputs will be written. The restriction lasts for the life of the
/// process and cannot be taken back.
///
/// # Errors
///
/// With [`Mode::Require`], when the restriction is not in force in full.
pub fn enter(mode: Mode, writable: &[PathBuf]) -> Result<Status> {
    enter_with(mode, None, writable)
}

/// Like [`enter`], and reading is refused as well, but in the folders
/// `readable` and below them. For a process that reads what someone else
/// names, after it was started. What it needs from other places it has to
/// read before.
///
/// # Errors
///
/// As for [`enter`].
pub fn enter_for(mode: Mode, readable: &[PathBuf], writable: &[PathBuf]) -> Result<Status> {
    enter_with(mode, Some(readable), writable)
}

fn enter_with(mode: Mode, readable: Option<&[PathBuf]>, writable: &[PathBuf]) -> Result<Status> {
    if mode == Mode::Off {
        return Ok(Status::Off);
    }
    let status = restrict(readable, writable).unwrap_or_else(Status::None);
    if mode == Mode::Require && !status.is_full() {
        return Err(Error::Refused(format!(
            "--sandbox require: the restriction is {}",
            status.text()
        )));
    }
    Ok(status)
}

/// The folder an output file will be written in.
#[must_use]
pub fn folder_of(output: &std::path::Path) -> PathBuf {
    match output.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

/// Whether a folder that stays writable and a scanned path share files: one
/// of them lies in the other, or they are the same. The kernel grants the
/// right to write for a folder and everything below it, so then the
/// restriction does not keep the process from changing scanned files.
///
/// Paths are compared as the system resolves them, links followed. A path
/// that cannot be resolved (it does not exist) is not counted.
#[must_use]
pub fn overlaps(writable: &[PathBuf], scanned: &[PathBuf]) -> bool {
    let folders: Vec<PathBuf> = writable
        .iter()
        .filter_map(|folder| std::fs::canonicalize(folder).ok())
        .collect();
    scanned
        .iter()
        .filter_map(|path| std::fs::canonicalize(path).ok())
        .any(|path| {
            folders
                .iter()
                .any(|folder| path.starts_with(folder) || folder.starts_with(&path))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn modes_by_word_and_the_folder_of_an_output() {
        assert_eq!(Mode::parse("auto"), Some(Mode::Auto));
        assert_eq!(Mode::parse("OFF"), Some(Mode::Off));
        assert_eq!(Mode::parse("require"), Some(Mode::Require));
        assert_eq!(Mode::parse("maybe"), None);
        assert_eq!(enter(Mode::Off, &[]).unwrap(), Status::Off);
        assert_eq!(
            folder_of(std::path::Path::new("out.json")),
            PathBuf::from(".")
        );
        assert_eq!(
            folder_of(std::path::Path::new("a/b/out.json")),
            PathBuf::from("a/b")
        );
        assert_eq!(
            folder_of(std::path::Path::new("/out.json")),
            PathBuf::from("/")
        );
        assert!(Status::Full { abi: 6 }.text().contains("in force"));
        assert!(Status::None("no Landlock".to_string())
            .text()
            .starts_with("not in force"));
        assert!(!Status::Partial { abi: 3 }.is_full());
        assert!(Status::Partial { abi: 3 }.restricts_files());
    }

    #[test]
    fn an_output_folder_that_shares_files_with_what_is_scanned_is_told_apart() {
        let top = tempfile::tempdir().unwrap();
        let scanned = top.path().join("scanned");
        let beside = top.path().join("out");
        let inner = scanned.join("inner");
        let above = top.path().to_path_buf();
        std::fs::create_dir_all(&inner).unwrap();
        std::fs::create_dir_all(&beside).unwrap();
        let one = std::slice::from_ref::<PathBuf>;
        // The output in the scanned folder, above it, or below it.
        assert!(overlaps(one(&scanned), one(&scanned)));
        assert!(overlaps(one(&above), one(&inner)));
        assert!(overlaps(one(&inner), one(&scanned)));
        // Beside it.
        assert!(!overlaps(one(&beside), one(&scanned)));
        assert!(!overlaps(one(&beside), &[inner.clone(), scanned.clone()]));
        // A folder that does not exist shares nothing, and nor does none.
        assert!(!overlaps(&[top.path().join("missing")], one(&scanned)));
        assert!(!overlaps(&[], one(&beside)));
    }

    /// A path that is no folder gets no rule: the restriction is entered
    /// without it, and stays in force in full.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_writable_path_that_is_no_folder_does_not_blur_the_status() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("a-file");
        std::fs::write(&file, b"x").unwrap();
        let with_file = std::thread::spawn(move || enter(Mode::Auto, &[file]).unwrap())
            .join()
            .unwrap();
        let without = std::thread::spawn(|| enter(Mode::Auto, &[]).unwrap())
            .join()
            .unwrap();
        assert_eq!(with_file, without);
    }

    /// Reading ends at the folders that were named, also through a link that
    /// leads out of them, and a folder for the outputs alone is not read.
    #[cfg(target_os = "linux")]
    #[test]
    fn reading_can_be_restricted_to_some_folders() {
        let top = tempfile::tempdir().unwrap();
        let [inside, outside, out] = ["inside", "outside", "out"].map(|name| {
            let folder = top.path().join(name);
            std::fs::create_dir_all(folder.join("below")).unwrap();
            std::fs::write(folder.join("below/file"), b"content").unwrap();
            folder
        });
        std::os::unix::fs::symlink(outside.join("below/file"), inside.join("link")).unwrap();
        std::thread::spawn(move || {
            let status = enter_for(
                Mode::Auto,
                std::slice::from_ref(&inside),
                std::slice::from_ref(&out),
            )
            .unwrap();
            if !status.restricts_files() {
                eprintln!("sandbox not available on this system: {}", status.text());
                return;
            }
            assert_eq!(
                std::fs::read(inside.join("below/file")).unwrap(),
                b"content"
            );
            assert_eq!(std::fs::read_dir(&inside).unwrap().count(), 2);
            for refused in [
                outside.join("below/file"),
                inside.join("link"),
                out.join("below/file"),
                PathBuf::from("/etc/passwd"),
            ] {
                let error = std::fs::read(&refused).unwrap_err();
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            }
            assert!(std::fs::read_dir(&outside).is_err());
            assert!(std::fs::write(inside.join("new"), b"x").is_err());
            std::fs::write(out.join("new"), b"x").unwrap();
        })
        .join()
        .unwrap();
    }

    /// The restriction holds for the thread that enters it and for what
    /// that thread starts. The test enters it in a thread of its own, so the
    /// other tests, and the removal of the test's folders, are not touched.
    #[cfg(target_os = "linux")]
    #[test]
    fn after_entering_only_the_output_folder_can_be_written() {
        let allowed = tempfile::tempdir().unwrap();
        let other = tempfile::tempdir().unwrap();
        let existing = other.path().join("existing.txt");
        std::fs::write(&existing, b"was here").unwrap();
        let (allowed_path, other_path) = (allowed.path().to_path_buf(), other.path().to_path_buf());
        std::thread::spawn(move || restricted(&allowed_path, &other_path, &existing))
            .join()
            .unwrap();
    }

    #[cfg(target_os = "linux")]
    fn restricted(allowed: &std::path::Path, other: &std::path::Path, existing: &std::path::Path) {
        let status = enter(Mode::Auto, &[allowed.to_path_buf()]).unwrap();
        if !status.restricts_files() {
            // A kernel without Landlock: nothing to check here.
            eprintln!("sandbox not available on this system: {}", status.text());
            return;
        }
        // The output folder can be written, and a file put in place in it.
        let temp = allowed.join("out.tmp");
        std::fs::write(&temp, b"result").unwrap();
        std::fs::rename(&temp, allowed.join("out.json")).unwrap();
        // Another folder cannot: not a new file, not a change to one.
        let refused = std::fs::write(other.join("new.txt"), b"x").unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        let refused = std::fs::OpenOptions::new()
            .append(true)
            .open(existing)
            .unwrap_err();
        assert_eq!(refused.kind(), std::io::ErrorKind::PermissionDenied);
        assert!(std::fs::remove_file(existing).is_err());
        // Reading stays possible everywhere.
        assert_eq!(std::fs::read(existing).unwrap(), b"was here");
        // No program can be run.
        let run = std::process::Command::new("/bin/true").status();
        assert!(run.is_err(), "{run:?}");
        // With every restriction in force, "require" is met.
        if status.is_full() {
            assert!(enter(Mode::Require, &[]).is_ok());
        }
    }
}
