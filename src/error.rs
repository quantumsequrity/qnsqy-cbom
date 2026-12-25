//! Errors, and the exit code each one maps to.
//!
//! Error messages name the path and the operating system's reason. They
//! never contain file content.

use std::fmt;
use std::path::{Path, PathBuf};

/// The result type of this crate.
pub type Result<T> = std::result::Result<T, Error>;

/// What can go wrong.
#[derive(Debug)]
pub enum Error {
    /// A file or folder could not be read or written
    Io {
        /// The path
        path: PathBuf,
        /// The operating system's error
        source: std::io::Error,
    },
    /// The command line or an option value is wrong
    Usage(String),
    /// A safety rule stopped the action (a symbolic link where a file was
    /// expected, an output that would overwrite a file, a signed document)
    Refused(String),
    /// An input document could not be understood
    Invalid {
        /// What was being read
        what: String,
        /// Why it could not be read
        detail: String,
    },
    /// A document does not meet its schema
    Validation {
        /// What was checked
        what: String,
        /// The errors, one per line, each with its place in the document
        errors: Vec<String>,
    },
    /// A defect in this tool
    Internal(String),
}

impl Error {
    /// An input or output error at a path.
    #[must_use]
    pub fn io(path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// An input document that could not be understood.
    #[must_use]
    pub fn invalid(what: impl Into<String>, detail: impl Into<String>) -> Self {
        Self::Invalid {
            what: what.into(),
            detail: detail.into(),
        }
    }

    /// The process exit code for this error.
    #[must_use]
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::Usage(_) => exit::USAGE,
            Self::Validation { .. } => exit::INVALID,
            Self::Io { .. } | Self::Refused(_) | Self::Invalid { .. } => exit::IO,
            Self::Internal(_) => exit::INTERNAL,
        }
    }

    /// The operating system's reason without the path, for lists that print
    /// the path beside it.
    #[must_use]
    pub fn reason(&self) -> String {
        match self {
            Self::Io { source, .. } => source.to_string(),
            other => other.to_string(),
        }
    }
}

/// Whether a character is a mark that changes the direction or the lines of
/// the text around it, or that nobody sees. A name with one can look like
/// another name, or carry a text that only a program reads (the tags of
/// Unicode). The two joiners and the selectors of a form stay: the writing of
/// several languages needs them.
pub(crate) fn turns_text(c: char) -> bool {
    matches!(c, '\u{ad}' | '\u{61c}' | '\u{180e}' | '\u{200b}' | '\u{200e}' | '\u{200f}'
        | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}'
        | '\u{fff9}'..='\u{fffb}' | '\u{e0000}'..='\u{e007f}')
}

/// Escape untrusted fields before interpolating them in a terminal line.
pub(crate) fn terminal(value: &str) -> std::borrow::Cow<'_, str> {
    let unsafe_char = |c: char| c.is_control() || turns_text(c);
    if !value.contains(unsafe_char) {
        return value.into();
    }
    let mut result = String::with_capacity(value.len());
    for c in value.chars() {
        if unsafe_char(c) {
            result.extend(c.escape_default());
        } else {
            result.push(c);
        }
    }
    result.into()
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, source } => write!(
                f,
                "{}: {}",
                terminal(&path.display().to_string()),
                terminal(&source.to_string())
            ),
            Self::Usage(m) => f.write_str(&terminal(m)),
            Self::Refused(m) => write!(f, "refused: {}", terminal(m)),
            Self::Invalid { what, detail } => write!(f, "{}: {}", terminal(what), terminal(detail)),
            Self::Validation { what, errors } => {
                write!(
                    f,
                    "{} does not meet its schema ({} error",
                    terminal(what),
                    errors.len()
                )?;
                if errors.len() != 1 {
                    f.write_str("s")?;
                }
                f.write_str(")")?;
                for e in errors.iter().take(50) {
                    write!(f, "\n  {}", terminal(e))?;
                }
                if errors.len() > 50 {
                    write!(f, "\n  ... and {} more", errors.len() - 50)?;
                }
                Ok(())
            }
            Self::Internal(m) => write!(f, "internal error: {}", terminal(m)),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            _ => None,
        }
    }
}

/// Process exit codes.
pub mod exit {
    /// Success, and no finding at or above the chosen threshold
    pub const OK: u8 = 0;
    /// A finding at or above the chosen threshold, a baseline that was
    /// exceeded, or a policy that an asset fails
    pub const FINDINGS: u8 = 1;
    /// Wrong usage
    pub const USAGE: u8 = 2;
    /// The scan was incomplete and `--strict` was given
    pub const INCOMPLETE: u8 = 3;
    /// A document does not meet its schema
    pub const INVALID: u8 = 4;
    /// An input or output error, or an action a safety rule refused
    pub const IO: u8 = 5;
    /// A defect in this tool
    pub const INTERNAL: u8 = 70;
}

#[cfg(test)]
mod tests {
    use super::terminal;

    #[test]
    fn a_name_cannot_hide_a_part_of_itself() {
        for hidden in [
            '\u{200b}',
            '\u{ad}',
            '\u{2060}',
            '\u{feff}',
            '\u{e0041}',
            '\u{202e}',
        ] {
            let shown = terminal(&format!("a{hidden}b")).into_owned();
            assert!(!shown.contains(hidden) && shown.contains("\\u{"), "{shown}");
        }
        // What the writing of a language needs stays.
        for name in ["می\u{200c}خواهم", "👩\u{200d}💻", "Schlüssel"] {
            assert_eq!(terminal(name), name);
        }
    }
}
