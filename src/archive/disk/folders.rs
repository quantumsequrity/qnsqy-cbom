//! The folders of an image that are still to be read.
//!
//! An image can name very many folders in very little room, and a path can be
//! long. So the folders in one folder share the path of that one, and all that
//! waits is counted against what may be held of the image.

use super::{join, Out, NUMBER};
use std::collections::HashSet;
use std::rc::Rc;

/// What a folder that waits needs beside its name.
const EACH: usize = 96;

/// A folder that is still to be read.
struct Waiting<T> {
    /// The path of the folder it is in
    above: Rc<str>,
    name: Box<str>,
    depth: u32,
    what: T,
}

/// A folder that is read now.
pub(super) struct Folder<T> {
    pub path: Rc<str>,
    depth: u32,
    /// Where the file system has it
    pub what: T,
}

/// The folders that wait. The one that was found last comes first.
pub(super) struct Folders<T> {
    waiting: Vec<Waiting<T>>,
    /// The folders that were met, by a number of the file system: each one is
    /// read once
    met: HashSet<u64>,
}

impl<T> Folders<T> {
    pub(super) fn none() -> Self {
        Self {
            waiting: Vec::new(),
            met: HashSet::new(),
        }
    }

    /// None but the folder at the top.
    pub(super) fn from_top(number: u64, what: T) -> Self {
        let mut folders = Self::none();
        folders.met.insert(number);
        folders.begin(what);
        folders
    }

    /// Let the folder at the top of a tree wait.
    pub(super) fn begin(&mut self, what: T) {
        self.waiting.push(Waiting {
            above: Rc::from(""),
            name: Box::from(""),
            depth: 0,
            what,
        });
    }

    /// The next one to read.
    pub(super) fn next(&mut self, out: &mut Out<'_>) -> Option<Folder<T>> {
        let one = self.waiting.pop()?;
        if one.depth > 0 {
            out.let_go(EACH + one.name.len());
            // It was the last one in the folder above.
            if Rc::strong_count(&one.above) == 1 {
                out.let_go(one.above.len());
            }
        }
        Some(Folder {
            path: join(&one.above, &one.name).into(),
            depth: one.depth,
            what: one.what,
        })
    }

    /// Whether the folder with this number is met for the first time. `None`
    /// when no more can be held.
    pub(super) fn is_new(&mut self, number: u64, out: &mut Out<'_>) -> Option<bool> {
        out.is_new(&mut self.met, number)
    }

    /// Let a folder wait that is in another one. `false` when no more can be
    /// held.
    pub(super) fn wait(
        &mut self,
        above: &Folder<T>,
        name: &str,
        what: T,
        out: &mut Out<'_>,
    ) -> bool {
        let shared = match Rc::strong_count(&above.path) {
            1 => above.path.len(),
            _ => 0,
        };
        if !out.hold(EACH + name.len() + shared) {
            return false;
        }
        self.waiting.push(Waiting {
            above: Rc::clone(&above.path),
            name: name.into(),
            depth: above.depth.saturating_add(1),
            what,
        });
        true
    }

    /// The same for a folder with a number of its own, which has only one
    /// place. When it was met before, the tables lead in a circle or name it
    /// twice: then the image counts as read in part. One that is too deep is
    /// left out, and the limit is recorded.
    pub(super) fn add(
        &mut self,
        above: &Folder<T>,
        name: &str,
        number: u64,
        what: T,
        out: &mut Out<'_>,
    ) -> bool {
        if !above.may_enter(out) {
            return true;
        }
        match self.is_new(number, out) {
            Some(true) => self.wait(above, name, what, out),
            Some(false) => {
                out.whole = false;
                true
            }
            None => false,
        }
    }

    /// Let go of the numbers that were met, when no folder waits any more. The
    /// one of the folder at the top was never counted.
    pub(super) fn end(self, out: &mut Out<'_>) {
        out.let_go(self.met.len().saturating_sub(1) * NUMBER);
    }
}

impl<T> Folder<T> {
    pub(super) fn is_top(&self) -> bool {
        self.depth == 0
    }

    /// Whether the folders in this one may be followed; if not, that limit is
    /// recorded.
    pub(super) fn may_enter(&self, out: &mut Out<'_>) -> bool {
        out.may_enter(self.depth.saturating_add(1))
    }
}
