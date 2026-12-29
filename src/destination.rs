//! Where a result goes.
//!
//! The name given with `--output` or `--write` can stand for a file, a pipe,
//! a device or standard output. A result takes the place of a normal file
//! only, and only when the caller says so:
//!
//! * `-` is standard output, and so are the names that the system has for it
//!   (`/dev/stdout`).
//! * A pipe or a character device (`/dev/null`) is written into, and stays
//!   what it is. It is opened before the process gives up its rights.
//! * `NUL` is where Windows throws away what it is given.
//! * A symbolic link is followed, as `cp` and the shell do: the file that it
//!   leads to is written, and the link stays. A link that leads nowhere is
//!   refused, as `cp` does.
//! * A folder, a socket and a block device (a disk) are refused.

use crate::error::{Error, Result};
use crate::fsio;
use std::fs::{File, Metadata};
use std::io::Write;
use std::path::{Path, PathBuf};

/// Whether large and small letters are the same in the names of files. macOS
/// can have a disk where they are not. There it costs a second name that
/// differs in its letters only, and never a file.
pub(crate) const LETTERS_ALIKE: bool = cfg!(any(windows, target_os = "macos"));

/// One place for a result.
#[derive(Debug)]
pub struct Destination {
    /// The name as it was given, for messages
    name: PathBuf,
    place: Place,
    /// The whole result beside its file, once [`Destination::prepare`] was
    /// called
    ready: Option<fsio::OutputFile>,
}

#[derive(Debug)]
enum Place {
    StandardOutput,
    StandardError,
    /// `NUL` of Windows
    Nowhere,
    /// A pipe or a character device: open once [`Destination::open`] was
    /// called
    Into(Option<File>),
    /// A normal file or a new one, by the path behind every link, and whether
    /// one that exists is replaced
    File(PathBuf, bool),
}

/// The names of this process's own streams. They lead to whatever the stream
/// was sent to, a file too, and that file is not one to replace.
fn stream(name: &Path) -> Option<Place> {
    match name.to_str()? {
        "-" => Some(Place::StandardOutput),
        "/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1" if cfg!(unix) => {
            Some(Place::StandardOutput)
        }
        "/dev/stderr" | "/dev/fd/2" | "/proc/self/fd/2" if cfg!(unix) => Some(Place::StandardError),
        _ => is_nul(name).then_some(Place::Nowhere),
    }
}

/// Whether a name stands for the device of Windows that throws everything
/// away, as `/dev/null` does elsewhere. The system tells nothing about it as
/// it does about a file.
pub(crate) fn is_nul(name: &Path) -> bool {
    cfg!(windows) && names_nul(name.to_str().unwrap_or_default())
}

/// Whether this is a name of that device.
fn names_nul(name: &str) -> bool {
    let name = name.replace('/', r"\");
    let name = name.strip_prefix(r"\\.\").unwrap_or(&name);
    name.eq_ignore_ascii_case("nul")
}

/// What stands in the way of writing to something that is no normal file.
/// `None` for a pipe and a character device, which are written into.
fn refusal(meta: &Metadata) -> Option<&'static str> {
    if meta.is_dir() {
        return Some("is a folder; name an output file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::FileTypeExt;
        let kind = meta.file_type();
        if kind.is_fifo() || kind.is_char_device() {
            return None;
        }
        if kind.is_block_device() {
            return Some(
                "is a block device, a disk or a part of one, and a result would destroy what it holds; name an \
                 output file",
            );
        }
        if kind.is_socket() {
            return Some("is a socket; name a file, a pipe or a character device");
        }
    }
    Some("is no normal file; name an output file")
}

/// Whether two descriptions are of the same file.
fn same(a: &Metadata, b: &Metadata) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        a.dev() == b.dev() && a.ino() == b.ino()
    }
    #[cfg(not(unix))]
    {
        a.len() == b.len() && a.modified().ok() == b.modified().ok()
    }
}

/// Write a result into something that takes bytes. Behind a standard stream a
/// reader that has seen enough (`| head`) is no error. Anything else that
/// keeps a part of the result back is one, also a named pipe whose reader
/// goes away: the result was meant to arrive there whole.
fn write_into(to: &mut impl Write, bytes: &[u8], name: &Path, standard: bool) -> Result<()> {
    let end: &[u8] = if bytes.ends_with(b"\n") { b"" } else { b"\n" };
    let written = to
        .write_all(bytes)
        .and_then(|()| to.write_all(end))
        .and_then(|()| to.flush());
    match written {
        Err(e) if standard && e.kind() == std::io::ErrorKind::BrokenPipe => Ok(()),
        written => written.map_err(|e| Error::io(name, e)),
    }
}

impl Destination {
    /// Standard output, where no name was given.
    #[must_use]
    pub fn standard_output() -> Self {
        Self {
            name: PathBuf::from("standard output"),
            place: Place::StandardOutput,
            ready: None,
        }
    }

    /// The place that a name stands for. Nothing is opened, created or
    /// changed.
    ///
    /// # Errors
    ///
    /// When a file exists and `replace` is false, and when a result cannot go
    /// where the name leads.
    pub fn of(name: &Path, replace: bool) -> Result<Self> {
        let refused = |why: &str| Err(Error::Refused(format!("{} {why}", name.display())));
        if let Some(place) = stream(name) {
            let name = match place {
                Place::StandardOutput => PathBuf::from("standard output"),
                _ => name.to_path_buf(),
            };
            return Ok(Self {
                name,
                place,
                ready: None,
            });
        }
        if name.file_name().is_none() {
            return Err(Error::Usage(format!(
                "{} is not a file name",
                name.display()
            )));
        }
        let to = |place| {
            Ok(Self {
                name: name.to_path_buf(),
                place,
                ready: None,
            })
        };
        let entry = match std::fs::symlink_metadata(name) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return to(Place::File(name.to_path_buf(), false));
            }
            Err(e) => return Err(Error::io(name, e)),
        };
        let link = entry.file_type().is_symlink();
        // The system follows the link, under its own rules: Linux refuses a
        // link that another user left in a folder open to everyone.
        let meta = if link {
            match std::fs::metadata(name) {
                Ok(meta) => meta,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                    return refused(
                        "is a symbolic link to a file that does not exist; name the file itself",
                    );
                }
                Err(e) => return Err(Error::io(name, e)),
            }
        } else {
            entry
        };
        if !meta.is_file() {
            return match refusal(&meta) {
                Some(why) => refused(why),
                None => to(Place::Into(None)),
            };
        }
        if !replace {
            return refused("already exists; pass --force to replace it");
        }
        if !link {
            return to(Place::File(name.to_path_buf(), true));
        }
        let path = name.canonicalize().map_err(|e| Error::io(name, e))?;
        let there = std::fs::symlink_metadata(&path).map_err(|e| Error::io(&path, e))?;
        if !there.is_file() || !same(&there, &meta) {
            return refused("leads to another file than a moment ago; name the file itself");
        }
        to(Place::File(path, true))
    }

    /// Whether the result goes to standard output.
    #[must_use]
    pub fn is_standard_output(&self) -> bool {
        matches!(self.place, Place::StandardOutput)
    }

    /// The name as it was given.
    #[must_use]
    pub fn name(&self) -> &Path {
        &self.name
    }

    /// The file that is written, by the path behind every link at its end.
    #[must_use]
    pub fn file(&self) -> Option<&Path> {
        match &self.place {
            Place::File(path, _) => Some(path),
            _ => None,
        }
    }

    /// One path for one place, to tell two names of it.
    ///
    /// # Errors
    ///
    /// When the folder of a file cannot be found.
    pub fn resolved(&self) -> Result<PathBuf> {
        match &self.place {
            Place::StandardOutput => Ok(PathBuf::from("-")),
            Place::StandardError => Ok(PathBuf::from("-2")),
            Place::Nowhere => Ok(PathBuf::from("NUL")),
            Place::Into(_) => self
                .name
                .canonicalize()
                .map_err(|e| Error::io(&self.name, e)),
            // Windows and macOS find a file under any letters, large or
            // small. The name that it has tells that two names are one file.
            Place::File(path, true) if LETTERS_ALIKE => {
                path.canonicalize().map_err(|e| Error::io(path, e))
            }
            Place::File(path, _) => {
                let folder = crate::sandbox::folder_of(path);
                let folder = folder.canonicalize().map_err(|e| Error::io(&folder, e))?;
                Ok(folder.join(path.file_name().unwrap_or_default()))
            }
        }
    }

    /// Whether the result would take the place of this file, also when it has
    /// another name there: a hard link is a second name of the same file.
    /// Other systems than Unix do not tell that, and there the answer is no.
    #[must_use]
    pub fn replaces(&self, file: &Metadata) -> bool {
        cfg!(unix)
            && matches!(&self.place, Place::File(path, _)
                if std::fs::metadata(path).is_ok_and(|there| same(&there, file)))
    }

    /// Open a pipe or a device. A pipe waits here for its reader. It is done
    /// before the process gives up its rights, so that no right to write in
    /// the folder of a device is kept.
    ///
    /// # Errors
    ///
    /// When it cannot be opened, or is something else by now.
    pub fn open(&mut self) -> Result<()> {
        let Place::Into(open) = &mut self.place else {
            return Ok(());
        };
        let mut options = std::fs::OpenOptions::new();
        // Neither created nor emptied: a normal file that stands there by now
        // is turned away as it is.
        options.write(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.custom_flags(libc::O_NOCTTY);
        }
        let file = options
            .open(&self.name)
            .map_err(|e| Error::io(&self.name, e))?;
        let meta = file.metadata().map_err(|e| Error::io(&self.name, e))?;
        if meta.is_file() || refusal(&meta).is_some() {
            return Err(Error::Refused(format!(
                "{} is something else than a moment ago",
                self.name.display()
            )));
        }
        *open = Some(file);
        Ok(())
    }

    /// Write the whole result beside the file that it is for, which stays as
    /// it is until [`Destination::write`]. For a stream nothing is done.
    ///
    /// # Errors
    ///
    /// When it cannot be written in full. Nothing is left of it then.
    pub fn prepare(&mut self, bytes: &[u8]) -> Result<()> {
        if let Place::File(path, replace) = &self.place {
            let mut file = fsio::OutputFile::create(path, *replace)?;
            file.write_all(bytes)?;
            file.finish()?;
            self.ready = Some(file);
        }
        Ok(())
    }

    /// Write the result: into a stream, or as a whole file in one step. What
    /// was prepared is put in place.
    ///
    /// # Errors
    ///
    /// When it cannot be written in full.
    pub fn write(&mut self, bytes: &[u8]) -> Result<()> {
        match &mut self.place {
            Place::StandardOutput => {
                write_into(&mut std::io::stdout().lock(), bytes, &self.name, true)
            }
            Place::StandardError => {
                write_into(&mut std::io::stderr().lock(), bytes, &self.name, true)
            }
            Place::Into(Some(file)) => write_into(file, bytes, &self.name, false),
            Place::Into(None) => Err(Error::Internal("the output was not opened".to_string())),
            Place::Nowhere => Ok(()),
            Place::File(path, replace) => match self.ready.take() {
                Some(file) => file.commit(),
                None => fsio::write_file(path, bytes, *replace),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Write to a name, as a command does.
    fn write(name: &Path, bytes: &[u8], replace: bool) -> Result<()> {
        let mut to = Destination::of(name, replace)?;
        to.open()?;
        to.write(bytes)
    }

    fn why(result: Result<()>) -> String {
        result.unwrap_err().to_string()
    }

    #[test]
    fn a_file_is_replaced_only_when_asked() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = dir.path().join("out.json");
        write(&name, b"one", false).unwrap();
        assert!(why(write(&name, b"two", false)).contains("pass --force"));
        assert_eq!(std::fs::read(&name).unwrap(), b"one");
        write(&name, b"two", true).unwrap();
        assert_eq!(std::fs::read(&name).unwrap(), b"two");
        assert!(why(write(dir.path(), b"x", true)).contains("is a folder"));
        assert!(Destination::of(Path::new(".."), true).is_err());
    }

    /// Windows takes `/` for `\` in front of a device too.
    #[test]
    fn the_names_of_the_device_that_throws_away() {
        for name in ["NUL", "nul", r"\\.\NUL", "//./nul", r"\\./Nul"] {
            assert!(names_nul(name), "{name}");
        }
        for name in ["", "null", "a/nul", r".\a\nul.x", "//./nul/a", "/dev/null"] {
            assert!(!names_nul(name), "{name}");
        }
    }

    #[test]
    fn the_names_of_standard_output() {
        for name in ["-", "/dev/stdout", "/dev/fd/1", "/proc/self/fd/1"] {
            if name != "-" && !cfg!(unix) {
                continue;
            }
            let to = Destination::of(Path::new(name), false).unwrap();
            assert!(to.is_standard_output(), "{name}");
            assert_eq!(to.file(), None);
            assert_eq!(to.resolved().unwrap(), Path::new("-"));
        }
        // A file of that name is reached by its folder.
        let dir = tempfile::TempDir::new().unwrap();
        let name = dir.path().join("-");
        write(&name, b"x", false).unwrap();
        assert_eq!(std::fs::read(&name).unwrap(), b"x");
    }

    #[test]
    fn what_a_stream_does_not_take_is_an_error() {
        struct Full(std::io::ErrorKind);
        impl Write for Full {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(self.0.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let name = Path::new("standard output");
        let mut full = Full(std::io::ErrorKind::StorageFull);
        assert!(write_into(&mut full, b"x", name, true).is_err());
        let mut closed = Full(std::io::ErrorKind::BrokenPipe);
        assert!(write_into(&mut closed, b"x", name, true).is_ok());
        assert!(write_into(&mut closed, b"x", name, false).is_err());
        let mut out = Vec::new();
        write_into(&mut out, b"x", name, true).unwrap();
        write_into(&mut out, b"y\n", name, false).unwrap();
        assert_eq!(out, b"x\ny\n");
    }

    #[cfg(unix)]
    fn made(program: &str, arguments: &[&std::ffi::OsStr]) -> bool {
        std::process::Command::new(program)
            .args(arguments)
            .status()
            .is_ok_and(|status| status.success())
    }

    #[cfg(unix)]
    #[test]
    fn a_link_is_followed_and_stays() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::TempDir::new().unwrap();
        let folder = dir.path().join("there");
        std::fs::create_dir(&folder).unwrap();
        let file = folder.join("result.json");
        std::fs::write(&file, b"old").unwrap();
        let (one, two) = (dir.path().join("one"), dir.path().join("two"));
        symlink("there/result.json", &one).unwrap();
        symlink("one", &two).unwrap();
        assert!(why(write(&two, b"new", false)).contains("already exists"));
        assert_eq!(std::fs::read(&file).unwrap(), b"old");
        write(&two, b"new", true).unwrap();
        assert_eq!(std::fs::read(&file).unwrap(), b"new");
        for link in [&one, &two] {
            assert!(std::fs::symlink_metadata(link).unwrap().is_symlink());
        }
        // Nothing is left behind, beside the file or beside the link.
        assert_eq!(std::fs::read_dir(&folder).unwrap().count(), 1);
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 3);
        // Both names are one place, and its folder is the one of the file.
        let place = |name: &Path| Destination::of(name, true).unwrap().resolved().unwrap();
        assert_eq!(place(&two), place(&file));
        // A link that leads nowhere, to itself or to a folder.
        let nowhere = dir.path().join("nowhere");
        symlink("missing.json", &nowhere).unwrap();
        for replace in [false, true] {
            assert!(why(write(&nowhere, b"x", replace)).contains("does not exist"));
        }
        assert!(!dir.path().join("missing.json").exists());
        let round = dir.path().join("round");
        symlink("round", &round).unwrap();
        assert!(write(&round, b"x", true).is_err());
        let to_folder = dir.path().join("to-folder");
        symlink("there", &to_folder).unwrap();
        assert!(why(write(&to_folder, b"x", true)).contains("is a folder"));
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_and_a_device_are_written_into_and_stay() {
        use std::os::unix::fs::FileTypeExt;
        let dir = tempfile::TempDir::new().unwrap();
        let null = dir.path().join("null");
        std::os::unix::fs::symlink("/dev/null", &null).unwrap();
        for replace in [false, true] {
            write(&null, b"x", replace).unwrap();
            write(Path::new("/dev/null"), b"x", replace).unwrap();
        }
        assert!(std::fs::symlink_metadata(&null).unwrap().is_symlink());
        assert!(std::fs::metadata("/dev/null")
            .unwrap()
            .file_type()
            .is_char_device());
        if Path::new("/dev/full").exists() {
            assert!(write(Path::new("/dev/full"), b"x", true).is_err());
        }
        let pipe = dir.path().join("pipe");
        if !made("mkfifo", &[pipe.as_os_str()]) {
            return;
        }
        let reader = std::thread::spawn({
            let pipe = pipe.clone();
            move || std::fs::read(pipe).unwrap()
        });
        write(&pipe, b"result", true).unwrap();
        assert_eq!(reader.join().unwrap(), b"result\n");
        assert!(std::fs::symlink_metadata(&pipe)
            .unwrap()
            .file_type()
            .is_fifo());
        // No temporary file stands beside them.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
        // A file that took the place of the pipe meanwhile is not touched.
        let mut to = Destination::of(&pipe, true).unwrap();
        std::fs::remove_file(&pipe).unwrap();
        std::fs::write(&pipe, b"a file").unwrap();
        assert!(to.open().is_err());
        assert_eq!(std::fs::read(&pipe).unwrap(), b"a file");
    }

    #[cfg(unix)]
    #[test]
    fn a_socket_and_a_disk_are_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let name = dir.path().join("socket");
        let _socket = std::os::unix::net::UnixListener::bind(&name).unwrap();
        for replace in [false, true] {
            assert!(why(write(&name, b"x", replace)).contains("is a socket"));
        }
        assert!(name.exists());
        // A disk that this computer has, if any: only looked at.
        let disk = std::fs::read_dir("/dev").ok().and_then(|entries| {
            entries.flatten().map(|entry| entry.path()).find(|path| {
                use std::os::unix::fs::FileTypeExt;
                std::fs::metadata(path).is_ok_and(|m| m.file_type().is_block_device())
            })
        });
        if let Some(disk) = disk {
            let refused = Destination::of(&disk, true).unwrap_err().to_string();
            assert!(refused.contains("is a block device"), "{refused}");
        }
    }
}
