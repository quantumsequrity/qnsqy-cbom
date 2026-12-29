//! Safe file access.
//!
//! Reading: only regular files are opened, read-only, never through a
//! symbolic link, and every read has a bound. Buffers that held file content
//! are cleared when they are dropped, because the files this tool reads
//! include private keys.
//!
//! Writing: an output file is first written under a temporary name in the
//! same folder, with owner-only permissions, and then put in place in one
//! step. An existing file is replaced only when the caller says so, and
//! nothing but a normal file is ever replaced: not a link, a pipe, a device
//! or a folder. What a name given by the user leads to is found out in
//! [`crate::destination`].

use crate::error::{Error, Result};
use crate::limits::Limits;
use std::fs::{File, Metadata, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::rc::Rc;
use zeroize::Zeroizing;

/// Why a file or a folder is not read whose content only a cloud store holds.
pub const AWAY: &str = "its content is not on this computer, only in a cloud store; a scan \
                        does not fetch it";

/// Whether the content of a file, or the list of a folder, is kept by a cloud
/// store (OneDrive, iCloud Drive) and not by this computer. Reading it would
/// fetch it, and a scan uses no network.
#[must_use]
pub fn is_away(meta: &Metadata) -> bool {
    marked_away(marks(meta))
}

/// The largest property list that iCloud Drive leaves in the place of a file.
const MAX_LEFT_BY_ICLOUD: u64 = 4096;

/// The name of the file that iCloud Drive has taken away, when this is what it
/// left there. Up to macOS 13 that is a small property list, `.NAME.icloud`,
/// and a copy of the folder has it too. Later systems mark the file itself
/// ([`is_away`]).
#[must_use]
pub fn left_by_icloud(path: &Path, meta: &Metadata) -> Option<String> {
    let name = path.file_name()?.to_str()?;
    let taken = name.strip_prefix('.')?.strip_suffix(".icloud")?;
    if taken.is_empty() || meta.len() > MAX_LEFT_BY_ICLOUD {
        return None;
    }
    let (file, _) = open_regular(path).ok()??;
    let mut list = Vec::new();
    file.take(MAX_LEFT_BY_ICLOUD).read_to_end(&mut list).ok()?;
    // Anybody can write the first eight bytes in front of a text. The list of
    // iCloud Drive holds the name of the file under this key.
    let named = list.windows(13).any(|part| part == b"\x5cNSURLNameKey");
    (named && list.starts_with(b"bplist00")).then(|| taken.to_string())
}

/// The marks that the system keeps with a file. Linux has none that say where
/// the content is.
#[cfg(windows)]
fn marks(meta: &Metadata) -> u32 {
    std::os::windows::fs::MetadataExt::file_attributes(meta)
}

#[cfg(target_os = "macos")]
fn marks(meta: &Metadata) -> u32 {
    std::os::macos::fs::MetadataExt::st_flags(meta)
}

#[cfg(not(any(windows, target_os = "macos")))]
fn marks(_meta: &Metadata) -> u32 {
    0
}

/// Whether one of these marks says that the content is elsewhere.
fn marked_away(marks: u32) -> bool {
    let away = if cfg!(windows) {
        // FILE_ATTRIBUTE_OFFLINE, _RECALL_ON_OPEN and _RECALL_ON_DATA_ACCESS
        0x0000_1000 | 0x0004_0000 | 0x0040_0000
    } else if cfg!(target_os = "macos") {
        // SF_DATALESS
        0x4000_0000
    } else {
        0
    };
    marks & away != 0
}

/// Open a regular file for reading without following a symbolic link.
///
/// Returns `None` when the path is a symbolic link or is not a regular file
/// (a folder, a device, a socket, a pipe).
///
/// # Errors
///
/// When the file cannot be opened or examined, and when its content is not on
/// this computer.
pub fn open_regular(path: &Path) -> Result<Option<(File, Metadata)>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if cfg!(target_os = "macos")
            && std::fs::symlink_metadata(path).is_ok_and(|meta| is_away(&meta))
        {
            return Err(Error::io(path, std::io::Error::other(AWAY)));
        }
        // O_NOFOLLOW: a symbolic link is refused (ELOOP), not followed.
        // O_NONBLOCK: opening a pipe returns at once instead of waiting for
        // a writer; the type check below then turns it away.
        let file = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(path)
        {
            Ok(file) => file,
            Err(e) if e.raw_os_error() == Some(libc::ELOOP) => return Ok(None),
            Err(e) => return Err(Error::io(path, e)),
        };
        // The type is read from the open file, not from the path, so it is
        // the type of what was opened.
        let meta = file.metadata().map_err(|e| Error::io(path, e))?;
        if !meta.is_file() {
            return Ok(None);
        }
        Ok(Some((file, meta)))
    }
    #[cfg(not(unix))]
    {
        let link_meta = std::fs::symlink_metadata(path).map_err(|e| Error::io(path, e))?;
        if !link_meta.is_file() {
            return Ok(None);
        }
        if is_away(&link_meta) {
            return Err(Error::io(path, std::io::Error::other(AWAY)));
        }
        let file = File::open(path).map_err(|e| Error::io(path, e))?;
        let meta = file.metadata().map_err(|e| Error::io(path, e))?;
        if !meta.is_file() {
            return Ok(None);
        }
        Ok(Some((file, meta)))
    }
}

/// Bytes that can be read at any place, without holding them all: a file on
/// disk, or a file that lies inside a disk image.
pub trait ReadAt: std::fmt::Debug {
    /// How many bytes there are.
    fn size(&self) -> u64;

    /// Read into `out` what is there from `offset` on. Returns how much that
    /// was: less than fits only at the end.
    ///
    /// # Errors
    ///
    /// When the place cannot be read.
    fn read_at(&self, offset: u64, out: &mut [u8]) -> std::io::Result<usize>;
}

/// An open file that is read at any place.
#[derive(Debug)]
struct Opened {
    file: File,
    size: u64,
}

impl ReadAt for Opened {
    fn size(&self) -> u64 {
        self.size
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        let mut file = &self.file;
        file.seek(SeekFrom::Start(offset))?;
        let mut read = 0;
        while let Some(rest) = out.get_mut(read..).filter(|rest| !rest.is_empty()) {
            match file.read(rest) {
                Ok(0) => break,
                Ok(n) => read += n,
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(e) => return Err(e),
            }
        }
        Ok(read)
    }
}

/// Bytes that are held in memory.
#[derive(Debug)]
struct InMemory(Rc<Zeroizing<Vec<u8>>>);

impl ReadAt for InMemory {
    fn size(&self) -> u64 {
        self.0.len() as u64
    }

    fn read_at(&self, offset: u64, out: &mut [u8]) -> std::io::Result<usize> {
        let from = usize::try_from(offset).unwrap_or(usize::MAX);
        let there = self.0.get(from..).unwrap_or_default();
        let length = there.len().min(out.len());
        if let (Some(to), Some(bytes)) = (out.get_mut(..length), there.get(..length)) {
            to.copy_from_slice(bytes);
        }
        Ok(length)
    }
}

/// Bytes in memory, to be read at any place.
#[must_use]
pub fn in_memory(bytes: Vec<u8>) -> Rc<dyn ReadAt> {
    Rc::new(InMemory(Rc::new(Zeroizing::new(bytes))))
}

#[derive(Debug)]
enum Source {
    /// An open file and its path (for error messages)
    File(File, PathBuf),
    /// A file that lies inside another one, and its path
    Inside(Rc<dyn ReadAt>, PathBuf),
    /// Bytes already in memory (a member of an archive)
    Memory,
}

impl Source {
    /// Read `length` bytes from `offset` and put them behind what `out`
    /// holds. The caller has reserved the room, so that no copy of file
    /// content is left behind when a buffer grows.
    fn read(&mut self, offset: u64, length: u64, out: &mut Vec<u8>) -> Result<()> {
        match self {
            Self::File(file, path) => {
                file.seek(SeekFrom::Start(offset))
                    .map_err(|e| Error::io(path, e))?;
                file.take(length)
                    .read_to_end(out)
                    .map_err(|e| Error::io(path, e))?;
            }
            Self::Inside(content, path) => {
                let had = out.len();
                let length = usize::try_from(length).unwrap_or(usize::MAX);
                out.resize(had.saturating_add(length), 0);
                let to = out.get_mut(had..).unwrap_or_default();
                let read = content.read_at(offset, to);
                out.truncate(had.saturating_add(*read.as_ref().unwrap_or(&0)));
                read.map_err(|e| Error::io(path, e))?;
            }
            Self::Memory => {}
        }
        Ok(())
    }
}

/// One file as the readers see it: its name, its size, its first bytes, and
/// bounded access to the rest.
#[derive(Debug)]
pub struct FileView {
    rel: String,
    /// The path with the last folders above the start of the scan
    place: Option<String>,
    name: String,
    ext: String,
    size: u64,
    /// The bytes read from the start of the file so far
    data: Rc<Zeroizing<Vec<u8>>>,
    /// Whether `data` holds the whole file
    complete: bool,
    head_len: usize,
    source: Source,
    bytes_read: u64,
}

impl FileView {
    /// Open a file and read its head.
    ///
    /// `rel` is the path shown in every output. Returns `None` when the path
    /// is a symbolic link or not a regular file.
    ///
    /// # Errors
    ///
    /// When the file cannot be opened or read.
    pub fn open(abs: &Path, rel: &str, limits: &Limits) -> Result<Option<Self>> {
        let Some((mut file, meta)) = open_regular(abs)? else {
            return Ok(None);
        };
        let size = meta.len();
        let want = usize::try_from(size.min(limits.head_bytes as u64)).unwrap_or(limits.head_bytes);
        let mut data = Zeroizing::new(Vec::with_capacity(want));
        (&mut file)
            .take(want as u64)
            .read_to_end(&mut data)
            .map_err(|e| Error::io(abs, e))?;
        let complete = (data.len() as u64) >= size;
        let bytes_read = data.len() as u64;
        let head_len = data.len();
        let (name, ext) = name_and_extension(rel);
        Ok(Some(Self {
            rel: rel.to_string(),
            place: None,
            name,
            ext,
            size,
            data: Rc::new(data),
            complete,
            head_len,
            source: Source::File(file, abs.to_path_buf()),
            bytes_read,
        }))
    }

    /// Whether the open file lies in this folder, as the system says of the
    /// handle and not of the name. A name is followed step by step each time
    /// it is used, and whoever owns a folder can put a link in its place
    /// between two looks. Where the system does not tell, the answer is yes.
    #[must_use]
    pub fn lies_in(&self, folder: Option<&Path>) -> bool {
        #[cfg(target_os = "linux")]
        if let (Source::File(file, _), Some(folder)) = (&self.source, folder) {
            use std::os::fd::AsRawFd;
            let handle = format!("/proc/self/fd/{}", file.as_raw_fd());
            return std::fs::read_link(handle).map_or(true, |real| real.starts_with(folder));
        }
        let _ = folder;
        true
    }

    /// Open a whole disk or partition that the system shows as a device. It is
    /// opened for reading only. Returns `None` when the path is no such
    /// device.
    ///
    /// # Errors
    ///
    /// When it cannot be opened or read.
    #[cfg(unix)]
    pub fn open_device(abs: &Path, rel: &str, limits: &Limits) -> Result<Option<Self>> {
        use std::os::unix::fs::{FileTypeExt, OpenOptionsExt};
        let failed = |e| Error::io(abs, e);
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(abs)
            .map_err(failed)?;
        if !file
            .metadata()
            .map_err(failed)?
            .file_type()
            .is_block_device()
        {
            return Ok(None);
        }
        // What the system says of a device has no size.
        let size = file.seek(SeekFrom::End(0)).map_err(failed)?;
        let content = Rc::new(Opened { file, size });
        Self::over(rel, content, limits).map(Some)
    }

    /// Devices of other systems are not opened.
    ///
    /// # Errors
    ///
    /// None.
    #[cfg(not(unix))]
    pub fn open_device(_abs: &Path, _rel: &str, _limits: &Limits) -> Result<Option<Self>> {
        Ok(None)
    }

    /// A view over a file that lies inside another one and can be read at any
    /// place, such as a file in a disk image. It is read like one on disk.
    ///
    /// # Errors
    ///
    /// When its first bytes cannot be read.
    pub(crate) fn over(rel: &str, content: Rc<dyn ReadAt>, limits: &Limits) -> Result<Self> {
        let size = content.size();
        let want = usize::try_from(size).map_or(limits.head_bytes, |n| n.min(limits.head_bytes));
        let mut data = Zeroizing::new(Vec::with_capacity(want));
        let mut source = Source::Inside(content, PathBuf::from(rel));
        source.read(0, want as u64, &mut data)?;
        let (name, ext) = name_and_extension(rel);
        let head_len = data.len();
        Ok(Self {
            rel: rel.to_string(),
            place: None,
            name,
            ext,
            size,
            complete: head_len as u64 >= size,
            head_len,
            bytes_read: head_len as u64,
            data: Rc::new(data),
            source,
        })
    }

    /// The content of this file, to be read at any place while the view is
    /// used for something else.
    ///
    /// # Errors
    ///
    /// When the file cannot be opened a second time.
    pub(crate) fn shared(&self) -> Result<Rc<dyn ReadAt>> {
        Ok(match &self.source {
            Source::File(file, path) => Rc::new(Opened {
                file: file.try_clone().map_err(|e| Error::io(path, e))?,
                size: self.size,
            }),
            Source::Inside(content, _) => Rc::clone(content),
            Source::Memory => Rc::new(InMemory(Rc::clone(&self.data))),
        })
    }

    /// A view over bytes already in memory, such as a member of an archive.
    #[must_use]
    pub fn from_bytes(rel: &str, bytes: Vec<u8>, limits: &Limits) -> Self {
        let (name, ext) = name_and_extension(rel);
        let size = bytes.len() as u64;
        let head_len = bytes.len().min(limits.head_bytes);
        Self {
            rel: rel.to_string(),
            place: None,
            name,
            ext,
            size,
            data: Rc::new(Zeroizing::new(bytes)),
            complete: true,
            head_len,
            source: Source::Memory,
            bytes_read: 0,
        }
    }

    /// The path shown in outputs.
    #[must_use]
    pub fn rel(&self) -> &str {
        &self.rel
    }

    /// The path with the last folders above the start of the scan, for the
    /// readers that know a file by the folder it lies in (`.ssh/config`,
    /// `cron.d/backup`): a scan can begin at such a file, or at its folder.
    /// No output shows it; they have [`FileView::rel`].
    #[must_use]
    pub fn place(&self) -> &str {
        self.place.as_deref().unwrap_or(&self.rel)
    }

    /// Say where the file lies, for [`FileView::place`].
    pub fn lies_at(&mut self, place: String) {
        self.place = Some(place);
    }

    /// The file name in lower case, to compare it with names that are known.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The file name as it is written, for the name of an asset.
    #[must_use]
    pub fn written_name(&self) -> &str {
        last_part(&self.rel)
    }

    /// The extension in lower case, without the dot; empty when there is
    /// none.
    #[must_use]
    pub fn ext(&self) -> &str {
        &self.ext
    }

    /// The size of the file in bytes.
    #[must_use]
    pub fn size(&self) -> u64 {
        self.size
    }

    /// The first bytes of the file (at most `Limits::head_bytes`).
    #[must_use]
    pub fn head(&self) -> &[u8] {
        self.data.get(..self.head_len).unwrap_or(&[])
    }

    /// Bytes read from the file so far, for the scan's totals.
    #[must_use]
    pub fn bytes_read(&self) -> u64 {
        self.bytes_read
    }

    /// The whole file, when it is no larger than `cap`. `None` for a larger
    /// file: the caller then works from the head and tail and records the
    /// file as partly read.
    ///
    /// # Errors
    ///
    /// When the rest of the file cannot be read.
    pub fn full(&mut self, cap: u64) -> Result<Option<&[u8]>> {
        if self.size > cap {
            return Ok(None);
        }
        if !self.complete {
            if !matches!(self.source, Source::Memory) {
                let have = self.data.len() as u64;
                let rest = self.size.saturating_sub(have);
                // Reserve first, so that growing the buffer never leaves an
                // uncleared copy of file content behind.
                let extra = usize::try_from(rest).unwrap_or(0);
                let mut whole = Zeroizing::new(Vec::with_capacity(self.data.len() + extra));
                whole.extend_from_slice(&self.data);
                let before = whole.len();
                self.source.read(have, rest, &mut whole)?;
                self.bytes_read = self
                    .bytes_read
                    .saturating_add((whole.len() - before) as u64);
                self.data = Rc::new(whole);
            }
            self.complete = true;
        }
        Ok(Some(self.data.as_slice()))
    }

    /// The last `n` bytes of the file (fewer when the file is smaller).
    ///
    /// # Errors
    ///
    /// When the file cannot be read.
    pub fn tail(&mut self, n: usize) -> Result<Zeroizing<Vec<u8>>> {
        let n64 = n as u64;
        let start = self.size.saturating_sub(n64);
        let len = usize::try_from(self.size - start).unwrap_or(n);
        self.read_at(start, len)
    }

    /// Up to `len` bytes starting at `offset`.
    ///
    /// # Errors
    ///
    /// When the file cannot be read.
    pub fn read_at(&mut self, offset: u64, len: usize) -> Result<Zeroizing<Vec<u8>>> {
        if offset >= self.size || len == 0 {
            return Ok(Zeroizing::new(Vec::new()));
        }
        let end = offset.saturating_add(len as u64).min(self.size);
        // No more is reserved than the file can give. The length often
        // comes from a field of the file itself, and a small file that
        // states a size of gigabytes must not be able to make the tool ask
        // for that much memory (the buffer is cleared in full when it is
        // dropped, so every reserved byte would also be written).
        let wanted = usize::try_from(end - offset).unwrap_or(len).min(len);
        let mut out = Zeroizing::new(Vec::with_capacity(wanted));
        // Served from memory when the bytes are already there.
        if end <= self.data.len() as u64 {
            let from = usize::try_from(offset).unwrap_or(usize::MAX);
            let to = usize::try_from(end).unwrap_or(usize::MAX);
            if let Some(slice) = self.data.get(from..to) {
                out.extend_from_slice(slice);
            }
            return Ok(out);
        }
        self.source.read(offset, end - offset, &mut out)?;
        self.bytes_read = self.bytes_read.saturating_add(out.len() as u64);
        Ok(out)
    }
}

/// The part of a path behind its last folder.
fn last_part(rel: &str) -> &str {
    rel.rsplit(['/', '\\']).next().unwrap_or(rel)
}

/// The lower-case file name and extension of a path written with `/`.
fn name_and_extension(rel: &str) -> (String, String) {
    let name = last_part(rel).to_lowercase();
    let ext = match name.rfind('.') {
        Some(dot) if dot > 0 => name.get(dot + 1..).unwrap_or("").to_string(),
        _ => String::new(),
    };
    (name, ext)
}

/// The refusal to put a file in the place of something that is none.
fn no_file(dest: &Path) -> Error {
    Error::Refused(format!(
        "{} is no normal file, and only a normal file is replaced",
        dest.display()
    ))
}

/// An output file being written. The content goes to a temporary file beside
/// the destination; [`OutputFile::commit`] puts it in place. Dropping it
/// without a commit removes the temporary file.
#[derive(Debug)]
pub struct OutputFile {
    file: Option<File>,
    temp: PathBuf,
    dest: PathBuf,
    overwrite: bool,
}

impl OutputFile {
    /// Start writing `dest`.
    ///
    /// # Errors
    ///
    /// When `dest` exists and `overwrite` is false, when it is something else
    /// than a normal file, or when the temporary file cannot be created.
    pub fn create(dest: &Path, overwrite: bool) -> Result<Self> {
        match std::fs::symlink_metadata(dest) {
            Ok(meta) if meta.is_dir() => {
                return Err(Error::Refused(format!(
                    "{} is a folder; name an output file",
                    dest.display()
                )));
            }
            Ok(_) if !overwrite => {
                return Err(Error::Refused(format!(
                    "{} already exists; pass --force to replace it",
                    dest.display()
                )));
            }
            Ok(meta) if !meta.is_file() => return Err(no_file(dest)),
            _ => {}
        }
        let folder = match dest.parent() {
            Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
            _ => PathBuf::from("."),
        };
        let base = dest
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .ok_or_else(|| Error::Usage(format!("{} is not a file name", dest.display())))?;
        let mut last_error = None;
        for attempt in 0u32..16 {
            let temp = folder.join(format!(".{base}.{}.{attempt}.tmp", std::process::id()));
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
            }
            match options.open(&temp) {
                Ok(file) => {
                    return Ok(Self {
                        file: Some(file),
                        temp,
                        dest: dest.to_path_buf(),
                        overwrite,
                    })
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    last_error = Some(e);
                }
                Err(e) => return Err(Error::io(&temp, e)),
            }
        }
        Err(Error::io(
            dest,
            last_error.unwrap_or_else(|| std::io::Error::other("no temporary name was free")),
        ))
    }

    /// Write bytes to the file.
    ///
    /// # Errors
    ///
    /// When the write fails.
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<()> {
        match &mut self.file {
            Some(file) => file.write_all(bytes).map_err(|e| Error::io(&self.temp, e)),
            None => Err(Error::Internal("output file already closed".to_string())),
        }
    }

    /// Flush the content to disk and close the temporary file. The
    /// destination stays as it is until [`OutputFile::commit`].
    ///
    /// # Errors
    ///
    /// When the content cannot be flushed.
    pub fn finish(&mut self) -> Result<()> {
        if let Some(file) = self.file.take() {
            file.sync_all().map_err(|e| Error::io(&self.temp, e))?;
        }
        Ok(())
    }

    /// Flush the content to disk and put the file in place.
    ///
    /// # Errors
    ///
    /// When the content cannot be flushed, or when the destination appeared
    /// in the meantime and `overwrite` is false.
    pub fn commit(mut self) -> Result<()> {
        self.finish()?;
        if self.overwrite {
            // Rename replaces the destination in one step, whatever it is:
            // so look once more at what stands there now.
            if std::fs::symlink_metadata(&self.dest).is_ok_and(|meta| !meta.is_file()) {
                return Err(no_file(&self.dest));
            }
            std::fs::rename(&self.temp, &self.dest).map_err(|e| Error::io(&self.dest, e))?;
        } else {
            // A hard link fails when the destination exists, so two runs
            // cannot both believe they created the file.
            match std::fs::hard_link(&self.temp, &self.dest) {
                Ok(()) => {
                    let _ = std::fs::remove_file(&self.temp);
                }
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    return Err(Error::Refused(format!(
                        "{} already exists; pass --force to replace it",
                        self.dest.display()
                    )));
                }
                Err(_) => {
                    // A file system without hard links: check, then rename.
                    if std::fs::symlink_metadata(&self.dest).is_ok() {
                        return Err(Error::Refused(format!(
                            "{} already exists; pass --force to replace it",
                            self.dest.display()
                        )));
                    }
                    std::fs::rename(&self.temp, &self.dest)
                        .map_err(|e| Error::io(&self.dest, e))?;
                }
            }
        }
        // Nothing is left to clean up.
        self.temp = PathBuf::new();
        Ok(())
    }
}

impl Drop for OutputFile {
    fn drop(&mut self) {
        if !self.temp.as_os_str().is_empty() {
            let _ = std::fs::remove_file(&self.temp);
        }
    }
}

/// Write `bytes` to a new file at `dest` in one step.
///
/// # Errors
///
/// See [`OutputFile::create`] and [`OutputFile::commit`].
pub fn write_file(dest: &Path, bytes: &[u8], overwrite: bool) -> Result<()> {
    let mut out = OutputFile::create(dest, overwrite)?;
    out.write_all(bytes)?;
    out.commit()
}

/// Read a whole input document (an SBOM, a CBOM, a policy file) of at most
/// `cap` bytes. Unlike scanned files, a document named on the command line
/// may be reached through a symbolic link: the user chose it.
///
/// # Errors
///
/// When the file cannot be read or is larger than `cap`.
pub fn read_document(path: &Path, cap: u64) -> Result<Vec<u8>> {
    if std::fs::metadata(path).is_ok_and(|meta| is_away(&meta)) {
        return Err(Error::io(path, std::io::Error::other(AWAY)));
    }
    let file = File::open(path).map_err(|e| Error::io(path, e))?;
    let meta = file.metadata().map_err(|e| Error::io(path, e))?;
    if !meta.is_file() {
        return Err(Error::Refused(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    if meta.len() > cap {
        return Err(Error::Refused(format!(
            "{} is {} bytes; the limit for an input document is {} bytes",
            path.display(),
            meta.len(),
            cap
        )));
    }
    let mut data = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    file.take(cap.saturating_add(1))
        .read_to_end(&mut data)
        .map_err(|e| Error::io(path, e))?;
    if data.len() as u64 > cap {
        return Err(Error::Refused(format!(
            "{} grew past the limit of {} bytes while it was read",
            path.display(),
            cap
        )));
    }
    Ok(data)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What Windows and macOS keep with a file: first those whose content is
    /// elsewhere, then such as every computer has.
    #[test]
    fn the_marks_of_a_file_that_is_elsewhere() {
        let (away, here): (&[u32], &[u32]) = if cfg!(windows) {
            // OneDrive, only in the cloud; a folder of a store; the mark of
            // `attrib +O`. Then: an ordinary file, one of OneDrive that is
            // here, one that is always kept here; compressed, encrypted,
            // sparse, left out of the index; a file of the system.
            (
                &[0x0050_1620, 0x0040_0010, 0x0004_0010, 0x1020],
                &[
                    0x20,
                    0x0420,
                    0x0008_0420,
                    0x0820,
                    0x4020,
                    0x0220,
                    0x2020,
                    0x26,
                ],
            )
        } else if cfg!(target_os = "macos") {
            // Compressed, hidden, protected and linked files of the system
            // are here.
            (
                &[0x4000_0000, 0x4000_0020],
                &[0, 0x20, 0x8000, 0x0008_0000, 0x0010_0000, 0x0080_0000],
            )
        } else {
            (&[], &[0, u32::MAX])
        };
        for marks in away {
            assert!(marked_away(*marks), "{marks:#x}");
        }
        for marks in here {
            assert!(!marked_away(*marks), "{marks:#x}");
        }
    }

    fn limits() -> Limits {
        Limits {
            head_bytes: 8,
            ..Limits::default()
        }
    }

    #[test]
    fn head_is_bounded_and_full_reads_the_rest() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("Data.BIN");
        std::fs::write(&path, b"0123456789abcdef").unwrap();
        let mut view = FileView::open(&path, "sub/Data.BIN", &limits())
            .unwrap()
            .unwrap();
        assert_eq!(view.head(), b"01234567");
        assert_eq!(view.size(), 16);
        assert_eq!(view.name(), "data.bin");
        assert_eq!(view.written_name(), "Data.BIN");
        assert_eq!(view.ext(), "bin");
        assert_eq!(view.full(1024).unwrap().unwrap(), b"0123456789abcdef");
        assert_eq!(view.bytes_read(), 16);
        // The head keeps its length after the whole file was read.
        assert_eq!(view.head(), b"01234567");
    }

    #[test]
    fn full_declines_a_file_over_the_cap() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("big");
        std::fs::write(&path, vec![7u8; 100]).unwrap();
        let mut view = FileView::open(&path, "big", &limits()).unwrap().unwrap();
        assert!(view.full(50).unwrap().is_none());
        assert_eq!(view.ext(), "");
    }

    #[test]
    fn tail_and_read_at_are_bounded_by_the_file() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("f");
        std::fs::write(&path, b"0123456789abcdef").unwrap();
        let mut view = FileView::open(&path, "f", &limits()).unwrap().unwrap();
        assert_eq!(view.tail(4).unwrap().as_slice(), b"cdef");
        assert_eq!(view.tail(400).unwrap().as_slice(), b"0123456789abcdef");
        assert_eq!(view.read_at(2, 3).unwrap().as_slice(), b"234");
        assert_eq!(view.read_at(14, 30).unwrap().as_slice(), b"ef");
        assert!(view.read_at(99, 5).unwrap().is_empty());
        // A length far beyond the file (a size that a crafted file states
        // about itself) reserves no more memory than the file has bytes.
        let far = view.read_at(14, usize::MAX / 2).unwrap();
        assert_eq!(far.as_slice(), b"ef");
        assert!(far.capacity() <= 16, "{}", far.capacity());
        let mut memory = FileView::from_bytes("m", b"0123456789".to_vec(), &limits());
        let far = memory.read_at(8, usize::MAX / 2).unwrap();
        assert_eq!(far.as_slice(), b"89");
        assert!(far.capacity() <= 16, "{}", far.capacity());
    }

    #[test]
    fn memory_views_serve_every_read_from_memory() {
        let mut view = FileView::from_bytes("a.zip!/k.pem", b"hello world".to_vec(), &limits());
        assert_eq!(view.head(), b"hello wo");
        assert_eq!(view.full(1024).unwrap().unwrap(), b"hello world");
        assert_eq!(view.tail(5).unwrap().as_slice(), b"world");
        assert_eq!(view.name(), "k.pem");
        assert_eq!(view.bytes_read(), 0);
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_is_not_opened() {
        let dir = tempfile::TempDir::new().unwrap();
        let target = dir.path().join("target");
        std::fs::write(&target, b"secret").unwrap();
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&target, &link).unwrap();
        assert!(FileView::open(&link, "link", &limits()).unwrap().is_none());
        assert!(open_regular(&link).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_folder_is_not_opened() {
        let dir = tempfile::TempDir::new().unwrap();
        assert!(open_regular(dir.path()).unwrap().is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_pipe_is_not_opened_and_does_not_block() {
        let dir = tempfile::TempDir::new().unwrap();
        let pipe = dir.path().join("pipe");
        let made = std::process::Command::new("mkfifo").arg(&pipe).status();
        if !matches!(made, Ok(s) if s.success()) {
            // No mkfifo on this machine: nothing to test.
            return;
        }
        // Without O_NONBLOCK this call would wait for a writer forever.
        assert!(open_regular(&pipe).unwrap().is_none());
    }

    #[test]
    fn a_dotfile_has_no_extension() {
        assert_eq!(
            name_and_extension(".bashrc"),
            (".bashrc".to_string(), String::new())
        );
        assert_eq!(
            name_and_extension("a/b/ID_RSA.PUB"),
            ("id_rsa.pub".to_string(), "pub".to_string())
        );
    }

    #[test]
    fn output_is_created_new_and_not_replaced_without_force() {
        let dir = tempfile::TempDir::new().unwrap();
        let dest = dir.path().join("out.json");
        write_file(&dest, b"one", false).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");
        let refused = write_file(&dest, b"two", false);
        assert!(matches!(refused, Err(Error::Refused(_))));
        assert_eq!(std::fs::read(&dest).unwrap(), b"one");
        write_file(&dest, b"three", true).unwrap();
        assert_eq!(std::fs::read(&dest).unwrap(), b"three");
        // No temporary file is left behind.
        let left: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(left, vec!["out.json".to_string()]);
    }

    #[cfg(unix)]
    #[test]
    fn output_has_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::TempDir::new().unwrap();
        let dest = dir.path().join("out.json");
        write_file(&dest, b"x", false).unwrap();
        let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn only_a_normal_file_is_replaced() {
        let dir = tempfile::TempDir::new().unwrap();
        let victim = dir.path().join("victim");
        std::fs::write(&victim, b"keep me").unwrap();
        let dest = dir.path().join("out.json");
        std::os::unix::fs::symlink(&victim, &dest).unwrap();
        // A link, with force or without: neither it nor its target changes.
        for overwrite in [false, true] {
            assert!(write_file(&dest, b"new", overwrite).is_err());
            assert_eq!(std::fs::read(&victim).unwrap(), b"keep me");
            assert!(std::fs::symlink_metadata(&dest).unwrap().is_symlink());
        }
        // A link that takes the place of the file while the result is
        // written, and a socket.
        let late = dir.path().join("late.json");
        std::fs::write(&late, b"old").unwrap();
        let mut out = OutputFile::create(&late, true).unwrap();
        out.write_all(b"new").unwrap();
        std::fs::remove_file(&late).unwrap();
        std::os::unix::fs::symlink(&victim, &late).unwrap();
        assert!(out.commit().is_err());
        assert!(std::fs::symlink_metadata(&late).unwrap().is_symlink());
        let socket = dir.path().join("socket");
        let _bound = std::os::unix::net::UnixListener::bind(&socket).unwrap();
        assert!(write_file(&socket, b"new", true).is_err());
        // No temporary file is left behind.
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 4);
    }

    #[test]
    fn an_abandoned_output_leaves_nothing() {
        let dir = tempfile::TempDir::new().unwrap();
        let dest = dir.path().join("out.json");
        {
            let mut out = OutputFile::create(&dest, false).unwrap();
            out.write_all(b"partial").unwrap();
        }
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
    }

    #[test]
    fn a_document_over_the_cap_is_refused() {
        let dir = tempfile::TempDir::new().unwrap();
        let path = dir.path().join("doc.json");
        std::fs::write(&path, vec![b'x'; 64]).unwrap();
        assert!(read_document(&path, 10).is_err());
        assert_eq!(read_document(&path, 64).unwrap().len(), 64);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn a_file_behind_a_folder_that_became_a_link_does_not_lie_in_the_root() {
        let top = tempfile::tempdir().unwrap();
        let top = top.path().canonicalize().unwrap();
        for folder in ["root/a", "root2", "outside"] {
            std::fs::create_dir_all(top.join(folder)).unwrap();
            std::fs::write(top.join(folder).join("f"), b"x").unwrap();
        }
        std::os::unix::fs::symlink(top.join("outside"), top.join("root/b")).unwrap();
        std::os::unix::fs::symlink(top.join("root2"), top.join("root/c")).unwrap();
        let limits = Limits::default();
        let root = top.join("root");
        let lies = |name: &str| {
            let view = FileView::open(&root.join(name), name, &limits);
            view.unwrap().unwrap().lies_in(Some(&root))
        };
        assert!(lies("a/f"));
        // The links stand for folders that were exchanged after the listing.
        assert!(!lies("b/f"));
        assert!(!lies("c/f"));
        // A file that is taken away while it is read lay there.
        let view = FileView::open(&root.join("a/f"), "f", &limits)
            .unwrap()
            .unwrap();
        std::fs::remove_file(root.join("a/f")).unwrap();
        assert!(view.lies_in(Some(&root)) && view.lies_in(None));
    }
}
