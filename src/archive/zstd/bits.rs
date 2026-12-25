//! The two ways in which Zstandard reads bits: tables are described from the
//! front, and everything else is read from the end.

/// Reads bits from the front, the lowest bit of each byte first.
pub(super) struct Forward<'a> {
    data: &'a [u8],
    /// Bits that were read
    at: usize,
}

impl<'a> Forward<'a> {
    pub(super) fn new(data: &'a [u8]) -> Self {
        Self { data, at: 0 }
    }

    /// The next bits, at most 16, which stay to be read. Behind the end
    /// stand zeros.
    pub(super) fn peek(&self, count: u32) -> u32 {
        let rest = self.data.get(self.at / 8..).unwrap_or_default();
        let word = rest
            .iter()
            .take(4)
            .rev()
            .fold(0, |word, byte| word << 8 | u32::from(*byte));
        word >> (self.at % 8) & ((1 << count.min(16)) - 1)
    }

    /// Go on by some bits. `None` when the data ends before.
    pub(super) fn skip(&mut self, count: u32) -> Option<()> {
        self.at = self.at.checked_add(usize::try_from(count).ok()?)?;
        (self.bytes() <= self.data.len()).then_some(())
    }

    pub(super) fn read(&mut self, count: u32) -> Option<u32> {
        let value = self.peek(count);
        self.skip(count)?;
        Some(value)
    }

    /// How many bytes were begun.
    pub(super) fn bytes(&self) -> usize {
        self.at.div_ceil(8)
    }
}

/// Reads bits from the end. Above the first bit to read stands a one, and
/// above that zeros to the end of the byte.
pub(super) struct Backward<'a> {
    /// What is not yet held
    data: &'a [u8],
    /// The lowest `count` bits are still to be read, from the top
    held: u64,
    count: u32,
    /// More bits were read than there are
    over: bool,
}

impl<'a> Backward<'a> {
    /// `None` when the mark at the end is not there.
    pub(super) fn new(data: &'a [u8]) -> Option<Self> {
        let (last, data) = data.split_last()?;
        Some(Self {
            data,
            held: u64::from(*last),
            count: last.checked_ilog2()?,
            over: false,
        })
    }

    /// Hold at least 56 bits, or all there are.
    #[inline]
    fn fill(&mut self) {
        let word = self
            .data
            .len()
            .checked_sub(8)
            .and_then(|at| self.data.get(at..))
            .and_then(|end| <[u8; 8]>::try_from(end).ok());
        let bytes = (63 - self.count.min(63)) / 8;
        if let (Some(word), 1..) = (word, bytes) {
            self.held = self.held << (8 * bytes) | u64::from_le_bytes(word) >> (64 - 8 * bytes);
            self.count += 8 * bytes;
            let left = self.data.len() - bytes as usize;
            self.data = self.data.get(..left).unwrap_or_default();
            return;
        }
        while self.count <= 55 {
            let Some((last, data)) = self.data.split_last() else {
                return;
            };
            self.held = self.held << 8 | u64::from(*last);
            self.count += 8;
            self.data = data;
        }
    }

    /// The next bits, at most 56, which stay to be read. Behind the end
    /// stand zeros.
    #[inline]
    pub(super) fn peek(&mut self, wanted: u32) -> u64 {
        if self.count < wanted {
            self.fill();
        }
        let bits = if self.count >= wanted {
            self.held >> (self.count - wanted)
        } else {
            self.held << (wanted - self.count)
        };
        bits & ((1 << wanted) - 1)
    }

    #[inline]
    pub(super) fn skip(&mut self, count: u32) {
        self.over |= self.count < count;
        self.count = self.count.saturating_sub(count);
    }

    #[inline]
    pub(super) fn read(&mut self, count: u32) -> u64 {
        let value = self.peek(count);
        self.skip(count);
        value
    }

    /// Whether more was read than there was.
    #[inline]
    pub(super) fn is_over(&self) -> bool {
        self.over
    }

    /// Whether everything was read, and nothing behind it.
    pub(super) fn is_done(&self) -> bool {
        !self.over && self.count == 0 && self.data.is_empty()
    }
}
