//! Where the files of an archive go, and how much of them is held in memory.
//!
//! As a rule a file of up to [`Limits::archive_max_entry_bytes`] is held. A
//! larger one that is an archive passes by, from the front to the back. Any
//! other is held where there is room for it: all large ones that are held at
//! one time, the archives around a file with it, share
//! [`Limits::archive_max_large_bytes`].

use std::collections::BTreeSet;
use std::io::Read;

use zeroize::Zeroizing;

use super::closed::is_text;
use super::passing::Blocks;
use super::{grow, kind, not_opened, Budget, Kind, Visitor, CLOSED_START};
use crate::limits::{hit, Limits};

/// What is still allowed for one archive, and where its files go.
pub(super) struct Out<'a> {
    pub limits: &'a Limits,
    pub budget: &'a mut Budget,
    pub hits: &'a mut BTreeSet<String>,
    pub visit: &'a mut dyn Visitor,
}

/// What is left to do after an entry was offered to the budget.
pub(super) enum Take {
    /// Unpack up to this many bytes
    Go(u64),
    /// Skip this entry
    Skip,
    /// Stop reading the archive
    Stop,
}

/// Offer an entry of a size that is known, or else one of `0` bytes.
pub(super) fn take(
    stated_size: u64,
    limits: &Limits,
    budget: &mut Budget,
    hits: &mut BTreeSet<String>,
) -> Take {
    if let Some(why) = limits.watch.ends(None) {
        hits.insert(why.to_string());
        return Take::Stop;
    }
    if budget.entries == 0 {
        hits.insert(hit::ARCHIVE_ENTRIES.to_string());
        return Take::Stop;
    }
    budget.entries -= 1;
    let usual = limits.archive_max_entry_bytes;
    let most = if stated_size > usual {
        budget.large
    } else {
        usual
    };
    if stated_size > most {
        hits.insert(hit::ARCHIVE_BYTES.to_string());
        return Take::Skip;
    }
    if budget.bytes == 0 {
        hits.insert(hit::ARCHIVE_BYTES.to_string());
        return Take::Stop;
    }
    Take::Go(most.min(budget.bytes))
}

/// Whether an archive of this kind is read while it passes by.
pub(super) fn passes_by(kind: Option<Kind>) -> bool {
    matches!(
        kind,
        Some(Kind::Tar | Kind::Cpio | Kind::Gzip | Kind::Zstandard)
    )
}

/// Whether there is something to be had from a packed file of which more comes
/// out than is held as a rule: an archive passes by, and what is no text is
/// held where there is room. Of a large text only the start would be read.
pub(super) fn goes_on(content: &[u8], limits: &Limits, budget: &Budget) -> bool {
    let room = budget.large.min(budget.bytes);
    passes_by(kind(content)) || room > limits.archive_max_entry_bytes && !is_text(content)
}

/// Read a file whole. Room for all of it is made when a usual size of it has
/// come, whatever the archive says of it.
fn whole(from: &mut dyn Read, size: u64, usual: u64) -> Option<Zeroizing<Vec<u8>>> {
    let mut body = Zeroizing::new(Vec::new());
    for most in [size.min(usual), size] {
        if body.len() as u64 == size {
            break;
        }
        let mut more = Zeroizing::new(Vec::with_capacity(usize::try_from(most).ok()?));
        more.extend_from_slice(&body);
        body = more;
        let missing = most.saturating_sub(body.len() as u64);
        Read::take(&mut *from, missing)
            .read_to_end(&mut body)
            .ok()?;
        if body.len() as u64 != most {
            return None;
        }
    }
    Some(body)
}

/// A content of which nobody knows how long it is. Until its end it is held in
/// pieces, so that the memory holds it once. A buffer that grows is copied, and
/// for a while there are two of it.
pub(super) struct Pieces {
    /// Those that are full
    full: Vec<Zeroizing<Vec<u8>>>,
    last: Zeroizing<Vec<u8>>,
    /// The size of one piece: what a file may have as a rule
    each: usize,
}

impl Pieces {
    pub(super) fn new(limits: &Limits) -> Self {
        let each = usize::try_from(limits.archive_max_entry_bytes).unwrap_or(usize::MAX);
        Self {
            full: Vec::new(),
            last: Zeroizing::default(),
            each: each.max(1),
        }
    }

    pub(super) fn len(&self) -> usize {
        self.full.len() * self.each + self.last.len()
    }

    /// The first piece, which is all of it up to a usual size.
    pub(super) fn start(&self) -> &[u8] {
        self.full.first().unwrap_or(&self.last)
    }

    pub(super) fn add(&mut self, mut more: &[u8]) {
        while !more.is_empty() {
            let room = self.each.saturating_sub(self.last.len());
            if room == 0 {
                let next = Zeroizing::new(Vec::with_capacity(self.each));
                self.full.push(std::mem::replace(&mut self.last, next));
                continue;
            }
            let (now, later) = more.split_at(more.len().min(room));
            let needed = self.last.len() + now.len();
            if needed > self.last.capacity() {
                let twice = self.last.capacity().saturating_mul(2);
                grow(&mut self.last, twice.clamp(needed, self.each));
            }
            self.last.extend_from_slice(now);
            more = later;
        }
    }

    /// All of it in one. The pieces are let go one by one on the way.
    pub(super) fn whole(self) -> Zeroizing<Vec<u8>> {
        if self.full.is_empty() {
            return self.last;
        }
        let mut all = Zeroizing::new(Vec::with_capacity(self.len()));
        for piece in self.full.into_iter().chain([self.last]) {
            all.extend_from_slice(&piece);
        }
        all
    }
}

impl Out<'_> {
    /// Hand on the file that has `size` bytes from `at` on. Returns whether all
    /// of it was read, and `None` where the archive ends: a limit was reached,
    /// or it is cut off there.
    pub(super) fn file(
        &mut self,
        name: &str,
        data: &mut dyn Blocks,
        at: u64,
        size: u64,
    ) -> Option<bool> {
        let usual = self.limits.archive_max_entry_bytes;
        if size > usual && self.budget.entries > 0 {
            let start = usize::try_from(size).unwrap_or(usize::MAX);
            let start = data.up_to(at, start.min(CLOSED_START));
            let by = passes_by(kind(start)) || not_opened(start).is_some();
            if by || size > self.budget.large {
                let done = self
                    .visit
                    .large(name, &mut data.part(at, size), self.budget);
                if done {
                    self.budget.entries = self.budget.entries.saturating_sub(1);
                    return Some(true);
                }
                // It is gone by.
                let next = take(u64::MAX, self.limits, self.budget, self.hits);
                return (!matches!(next, Take::Stop)).then_some(false);
            }
        }
        match take(size, self.limits, self.budget, self.hits) {
            Take::Go(allowed) if size <= allowed => {
                let mut body = whole(&mut data.part(at, size), size, usual)?;
                self.budget.bytes = self.budget.bytes.saturating_sub(size);
                self.visit
                    .file(name, std::mem::take(&mut *body), self.budget);
                Some(true)
            }
            Take::Go(_) | Take::Skip => {
                self.hits.insert(hit::ARCHIVE_BYTES.to_string());
                Some(false)
            }
            Take::Stop => None,
        }
    }

    /// The same for everything from `at` to the end of the archive.
    pub(super) fn rest(&mut self, name: &str, data: &mut dyn Blocks, at: u64) -> Option<bool> {
        if let Some(size) = data.size() {
            return self.file(name, data, at, size.checked_sub(at)?);
        }
        if let Take::Stop = take(0, self.limits, self.budget, self.hits) {
            return None;
        }
        let start = Zeroizing::new(data.up_to(at, CLOSED_START).to_vec());
        let by = passes_by(kind(&start)) || not_opened(&start).is_some();
        let from = at.saturating_add(start.len() as u64);
        let mut behind = data.part(from, u64::MAX - from);
        Some(self.open_end(name, start, &mut behind, by))
    }

    /// Hand on a content of which nobody knows how long it is, and `start` is
    /// its first bytes. It passes `by`, or is held as far as there is room.
    /// Returns whether all of it was read.
    pub(super) fn open_end(
        &mut self,
        name: &str,
        start: Zeroizing<Vec<u8>>,
        content: &mut dyn Read,
        by: bool,
    ) -> bool {
        if by {
            let mut all = start.as_slice().chain(content);
            return self.visit.large(name, &mut all, self.budget);
        }
        let mut most = self.limits.archive_max_entry_bytes;
        if !is_text(&start) {
            most = most.max(self.budget.large);
        }
        let most = most.min(self.budget.bytes);
        let mut held = Pieces::new(self.limits);
        held.add(&start);
        drop(start);
        let mut piece = Zeroizing::new(vec![0u8; 64 * 1024]);
        let mut n = 0;
        loop {
            if (held.len() + n) as u64 > most {
                self.hits.insert(hit::ARCHIVE_BYTES.to_string());
                self.budget.bytes = self.budget.bytes.saturating_sub(most);
                return false;
            }
            held.add(piece.get(..n).unwrap_or_default());
            n = match content.read(&mut piece) {
                Ok(more @ 1..) => more,
                _ => break,
            };
        }
        self.budget.bytes = self.budget.bytes.saturating_sub(held.len() as u64);
        self.visit
            .file(name, std::mem::take(&mut *held.whole()), self.budget);
        true
    }
}
