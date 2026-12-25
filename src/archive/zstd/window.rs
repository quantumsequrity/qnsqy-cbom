//! The last bytes that were unpacked. A match repeats some of them.

use zeroize::Zeroizing;

use super::MOST_BLOCK;

/// A ring that holds the window of a frame and one block more. It grows with
/// what is really unpacked, not with what a frame states. A block is never
/// larger than the window.
pub(super) struct Window {
    bytes: Zeroizing<Vec<u8>>,
    /// Where the ring closes in this frame
    ring: usize,
    /// How far a match may go back
    size: usize,
    /// The most bytes of a block
    block: usize,
    /// The place of the next byte
    at: usize,
    /// The bytes of this frame
    pub(super) total: u64,
}

impl Window {
    pub(super) fn new() -> Self {
        Self {
            bytes: Zeroizing::new(Vec::new()),
            ring: 0,
            size: 0,
            block: 0,
            at: 0,
            total: 0,
        }
    }

    /// Start a frame. What an earlier one left is out of reach.
    pub(super) fn start(&mut self, size: usize) {
        self.size = size;
        self.block = size.min(MOST_BLOCK);
        self.ring = size.saturating_add(self.block);
        self.at = 0;
        self.total = 0;
    }

    /// Have room for one more block.
    pub(super) fn make_room(&mut self) {
        let needed = self.at.saturating_add(self.block).min(self.ring);
        if self.bytes.len() < needed {
            let size = self.bytes.len().saturating_mul(2).max(needed);
            let mut larger = Zeroizing::new(vec![0u8; size.min(self.ring)]);
            if let Some(start) = larger.get_mut(..self.bytes.len()) {
                start.copy_from_slice(&self.bytes);
            }
            self.bytes = larger;
        }
    }

    /// Go on by some bytes that stand in one piece.
    #[inline]
    fn advance(&mut self, count: usize) {
        self.at += count;
        if self.at >= self.ring {
            self.at = 0;
        }
        self.total += count as u64;
    }

    /// Add bytes.
    #[inline]
    pub(super) fn push(&mut self, bytes: &[u8]) -> Option<()> {
        let mut left = bytes;
        while !left.is_empty() {
            let count = left.len().min(self.ring - self.at);
            let (now, later) = left.split_at_checked(count)?;
            let end = self.at + count;
            self.bytes.get_mut(self.at..end)?.copy_from_slice(now);
            self.advance(count);
            left = later;
        }
        Some(())
    }

    /// Add one byte, many times.
    pub(super) fn fill(&mut self, byte: u8, count: usize) -> Option<()> {
        let mut left = count;
        while left > 0 {
            let count = left.min(self.ring - self.at);
            let end = self.at + count;
            self.bytes.get_mut(self.at..end)?.fill(byte);
            self.advance(count);
            left -= count;
        }
        Some(())
    }

    /// Add again `count` bytes from `distance` bytes before. The two may
    /// overlap: then the bytes just added are repeated. `None` when the
    /// distance goes back before the window or the start of the frame.
    #[inline]
    pub(super) fn repeat(&mut self, distance: u64, count: usize) -> Option<()> {
        let mut distance = usize::try_from(distance)
            .ok()
            .filter(|d| (1..=self.size).contains(d) && *d as u64 <= self.total)?;
        let mut left = count;
        while left > 0 {
            let from = match self.at.checked_sub(distance) {
                Some(from) => from,
                None => (self.at + self.ring).checked_sub(distance)?,
            };
            let count = left
                .min(distance)
                .min(self.ring - from)
                .min(self.ring - self.at);
            if from.max(self.at) + count > self.bytes.len() {
                return None;
            }
            self.bytes.copy_within(from..from + count, self.at);
            self.advance(count);
            left -= count;
            if count == distance && left > 0 {
                // What was copied now stands twice, one behind the other.
                distance *= 2;
            }
        }
        Some(())
    }

    /// How much memory the ring takes.
    #[cfg(test)]
    pub(super) fn held(&self) -> usize {
        self.bytes.len()
    }

    /// The last `count` bytes, in two pieces where the ring closes.
    pub(super) fn last(&self, count: usize) -> (&[u8], &[u8]) {
        let piece = |from: usize, to: usize| self.bytes.get(from..to).unwrap_or_default();
        match self.at.checked_sub(count) {
            Some(from) => (piece(from, self.at), &[]),
            None => {
                let before = (self.at + self.ring).saturating_sub(count);
                (piece(before, self.ring), piece(0, self.at))
            }
        }
    }
}
