//! Which library holds an algorithm that was found in a file, and which one
//! only calls it.
//!
//! A file that is a known library has an entry of its own. What it holds is
//! implemented by it, and what it takes from another library is used by it.
//! The same is true of a library that is built into a program, as far as its
//! own functions and texts are concerned. A program has no entry: what was
//! scanned depends on what the program names.

use super::{known, shown, How, Tables};
use crate::model::Found;

/// The entries of libraries that stand for a file or for a part of it.
#[derive(Debug, Default)]
pub(super) struct Holders {
    /// The file itself, when it is a library
    pub file: Option<String>,
    /// The libraries that are built in: their names, and their entries
    pub built_in: Vec<(&'static str, String)>,
}

impl Holders {
    /// Link an entry with the libraries that hold it or call it. Returns
    /// whether it was found in what has no entry of its own.
    pub(super) fn link(&self, how: How, library: Option<&str>, to: &str, out: &mut Found) -> bool {
        match how {
            How::Own | How::Text | How::Table | How::Stated => {
                let mut fitting = self.built_in.iter().filter(|(name, _)| {
                    how == How::Own && library.is_some_and(|of| known::has_functions_of(name, of))
                        || how == How::Text && known::has_functions_of(name, known::OPENSSL)
                });
                // Of two libraries that both have such functions it is not
                // known which one holds this one.
                let built_in = fitting
                    .next()
                    .filter(|_| fitting.next().is_none())
                    .map(|(_, entry)| entry);
                for from in self.file.iter().chain(built_in) {
                    out.implements(from, to);
                }
                self.file.is_none() && built_in.is_none()
            }
            How::Imported | How::Called => {
                if let Some(file) = &self.file {
                    out.uses(file, to);
                }
                self.file.is_none()
            }
            // The name alone says neither.
            How::Listed => true,
        }
    }
}

/// The known library that a file is: by the name that it gives itself, which
/// the programs that are linked with it have, else by the name of the file.
///
/// A file without the format of a program is none, whatever its name: there
/// are manual pages, settings and caches that are named after a library.
pub(super) fn itself(rel: &str, tables: &Tables) -> Option<(String, known::Linked)> {
    if tables.kind.is_empty() {
        return None;
    }
    let file = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    [tables.own_name.as_deref(), Some(file)]
        .into_iter()
        .flatten()
        .find_map(|name| {
            let linked = known::library(name)?;
            let file = name.rsplit(['/', '\\']).next().unwrap_or(name);
            Some((shown(file, 100), linked))
        })
}
