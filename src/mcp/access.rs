//! Which files a request may name.

use super::answers::Refusal;
use crate::error::{Error, Result};
use crate::output::Format;
use std::path::{Path, PathBuf};

/// The endings of the files that `save_result` writes, as its description and
/// its refusal name them: those that `Format::from_file_name` knows.
macro_rules! endings {
    () => {
        ".cdx.json, .cbom.json, .cdx or another .json (CycloneDX), .spdx.json or .spdx (SPDX 2.3), \
         .jsonld or .spdx-3.0.1.json (SPDX 3.0.1), .sarif or .sarif.json, .md, .csv, .html or .htm, \
         .jsonl or .ndjson, or .txt."
    };
}
pub(super) use endings;

/// The longest path that a request may name, in bytes.
const LONGEST_PATH: usize = 4096;
/// The longest name of a file that is written, in bytes.
const LONGEST_NAME: usize = 120;

/// What every answer says when no folder was allowed.
pub(super) const NO_FOLDER: &str = "No folder was allowed when this server was started \
     (--root FOLDER), so it can read no file.";

/// Said of a path that is neither a file nor a folder.
pub(super) const NO_FILE: &str = "This is a pipe, a device or the like, so it was not read.";

/// The folders that may be read, and the one that may be written to.
#[derive(Debug, Default)]
pub struct Access {
    roots: Vec<PathBuf>,
    write_to: Option<PathBuf>,
}

impl Access {
    /// Look the folders up, with every link in them followed.
    ///
    /// # Errors
    ///
    /// When one of them does not exist or is no folder.
    pub fn new(roots: &[PathBuf], write_to: Option<&Path>) -> Result<Self> {
        let folder = |option: &str, path: &Path| {
            let real = std::fs::canonicalize(path).map_err(|e| Error::io(path, e))?;
            if real.is_dir() {
                Ok(real)
            } else {
                Err(Error::Usage(format!(
                    "{option} {}: this is not a folder",
                    path.display()
                )))
            }
        };
        let mut real = Vec::new();
        for root in roots {
            let root = folder("--root", root)?;
            if !real.contains(&root) {
                real.push(root);
            }
        }
        Ok(Self {
            roots: real,
            write_to: write_to
                .map(|path| folder("--write-to", path))
                .transpose()?,
        })
    }

    /// The folders that may be read.
    #[must_use]
    pub fn roots(&self) -> &[PathBuf] {
        &self.roots
    }

    /// The folder that may be written to, if there is one.
    #[must_use]
    pub fn writable(&self) -> &[PathBuf] {
        self.write_to.as_slice()
    }

    /// The file or folder that a request names. Every link in the path was
    /// followed before it is compared with the folders that are allowed.
    ///
    /// The words are the same for a path outside and for one that does not
    /// exist: an answer does not say what is on the rest of the disk.
    pub(super) fn path(&self, asked: &str) -> std::result::Result<PathBuf, Refusal> {
        if self.roots.is_empty() {
            return Err(Refusal::new("Nothing was read."));
        }
        if asked.is_empty() || asked.len() > LONGEST_PATH || asked.contains('\0') {
            return Err(Refusal::new("The path is empty, too long or no path."));
        }
        let inside = |path: &Path| {
            std::fs::canonicalize(path)
                .ok()
                .filter(|real| self.roots.iter().any(|root| real.starts_with(root)))
        };
        let asked = Path::new(asked);
        let mut found: Vec<PathBuf> = if asked.is_absolute() {
            inside(asked).into_iter().collect()
        } else {
            self.roots
                .iter()
                .filter_map(|root| inside(&root.join(asked)))
                .collect()
        };
        found.dedup();
        match (found.pop(), found.is_empty()) {
            (Some(path), true) if path.is_file() || path.is_dir() => Ok(path),
            // A disk among the files holds what lies outside the folders too.
            (Some(_), true) => Err(Refusal::new(NO_FILE)),
            (Some(_), false) => Err(Refusal::new(
                "This path is in more than one of the folders that this server may read. Give \
                 the whole path; describe_build lists the folders.",
            )),
            (None, _) => Err(Refusal::new(
                "There is no such file or folder in the folders that this server may read (a \
                 link that leads out of them is not followed). describe_build lists them.",
            )),
        }
    }

    /// The file that a result is written to, and its format. Only a plain
    /// name in the folder that was allowed is taken.
    pub(super) fn file(&self, name: &str) -> std::result::Result<(PathBuf, Format), Refusal> {
        let Some(folder) = &self.write_to else {
            return Err(Refusal::new(
                "No folder to write to was allowed when this server was started.",
            ));
        };
        let plain = !name.is_empty()
            && name.len() <= LONGEST_NAME
            && !name.starts_with(['.', '-'])
            && name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if is_device(name) {
            return Err(Refusal::new(
                "Windows keeps this name for a device. Take another name for the file.",
            ));
        }
        let format = Format::from_file_name(name).filter(|_| plain);
        format
            .map(|format| (folder.join(name), format))
            .ok_or_else(|| {
                Refusal::new(concat!(
                    "The file has to be a plain name of letters, digits, dots, dashes and \
                     underscores, without a folder, and its ending says the format: ",
                    endings!()
                ))
            })
    }
}

/// Whether Windows gives this name to a device, whatever ending it has: what
/// is written there is gone. Such a name is refused on every system, because
/// a folder can be shared.
fn is_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).to_ascii_uppercase();
    match stem.as_bytes() {
        b"CON" | b"PRN" | b"AUX" | b"NUL" => true,
        [b'C', b'O', b'M', number] | [b'L', b'P', b'T', number] => number.is_ascii_digit(),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn a_path_is_compared_after_its_links_were_followed() {
        use std::os::unix::fs::symlink;
        let top = tempfile::tempdir().unwrap();
        let top = std::fs::canonicalize(top.path()).unwrap();
        for file in [
            "one/a/key.pem",
            "one/both",
            "two/both",
            "one-more/secret",
            "outside/secret",
        ] {
            let file = top.join(file);
            std::fs::create_dir_all(file.parent().unwrap()).unwrap();
            std::fs::write(file, b"x").unwrap();
        }
        symlink(top.join("outside"), top.join("one/link")).unwrap();
        symlink(top.join("outside/secret"), top.join("one/file")).unwrap();
        symlink("a/key.pem", top.join("one/near")).unwrap();
        symlink(top.join("two"), top.join("linked-root")).unwrap();
        let access = Access::new(
            &[top.join("one"), top.join("linked-root"), top.join("one")],
            None,
        )
        .unwrap();
        assert_eq!(access.roots(), [top.join("one"), top.join("two")]);
        let words = |asked: &str| access.path(asked).unwrap_err().says;
        let whole = |path: &str| top.join(path).to_str().unwrap().to_string();

        assert_eq!(access.path("a/key.pem").unwrap(), top.join("one/a/key.pem"));
        assert_eq!(access.path("near").unwrap(), top.join("one/a/key.pem"));
        assert_eq!(
            access.path(&whole("two/both")).unwrap(),
            top.join("two/both")
        );
        assert_eq!(
            access.path(&whole("linked-root/both")).unwrap(),
            top.join("two/both")
        );
        // The same name in both: the caller has to say which one.
        assert!(words("both").contains("more than one"));
        assert!(words(".").contains("more than one"));

        // A system may take no path of this length for a socket.
        if let Ok(_socket) = std::os::unix::net::UnixListener::bind(top.join("one/socket")) {
            assert_eq!(words("socket"), NO_FILE);
        }

        let not_there = words("no-such-file");
        for outside in [
            "link/secret",
            "link",
            "file",
            "../outside/secret",
            "a/../../outside/secret",
            &whole("outside/secret"),
            &whole("one/link/secret"),
            // The name begins like that of a folder that is allowed.
            &whole("one-more/secret"),
            "/etc/passwd",
            "/",
        ] {
            assert_eq!(words(outside), not_there, "{outside}");
        }
        for wrong in ["", "a\0b", &"a/".repeat(LONGEST_PATH)] {
            assert!(words(wrong).contains("no path"));
        }
    }

    #[test]
    fn without_a_folder_nothing_is_read_and_a_wrong_folder_is_refused() {
        let top = tempfile::tempdir().unwrap();
        let file = top.path().join("file");
        std::fs::write(&file, b"x").unwrap();
        let none = Access::new(&[], None).unwrap();
        assert!(none.path(file.to_str().unwrap()).is_err());
        assert!(none.file("a.md").is_err());
        assert!(Access::new(std::slice::from_ref(&file), None).is_err());
        assert!(Access::new(&[], Some(&file)).is_err());
        assert!(Access::new(&[top.path().join("no-such")], None).is_err());
    }

    #[test]
    fn a_result_is_written_under_a_plain_name_only() {
        let top = tempfile::tempdir().unwrap();
        let access = Access::new(&[], Some(top.path())).unwrap();
        let real = std::fs::canonicalize(top.path()).unwrap();
        assert_eq!(
            access.file("a.cdx.json").unwrap(),
            (real.join("a.cdx.json"), Format::CycloneDx)
        );
        assert_eq!(access.file("b_1.sarif").unwrap().1, Format::Sarif);
        for wrong in [
            "",
            "../a.json",
            "/tmp/a.json",
            "a/b.json",
            "a\\b.json",
            ".a.json",
            "-a.json",
            "a.exe",
            "a",
            "a.json\n",
            "a b.json",
            "a\u{202e}.json",
            // Windows gives these names to devices, whatever follows.
            "NUL.json",
            "con.md",
            "Aux.cdx.json",
            "PRN.html",
            "com1.csv",
            "LPT9.spdx.json",
            &format!("{}.json", "a".repeat(200)),
        ] {
            assert!(access.file(wrong).is_err(), "{wrong:?}");
        }
        for right in [
            "console.json",
            "null.md",
            "com.csv",
            "com10.csv",
            "a.nul.json",
        ] {
            assert!(access.file(right).is_ok(), "{right}");
        }
    }
}
