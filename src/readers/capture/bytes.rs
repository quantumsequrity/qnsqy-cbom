//! Taking numbers and lists from the front of a piece of a message.

/// What is left of a message. Every method returns `None` where the message
/// is too short, and then nothing more can be taken from it.
#[derive(Clone, Copy)]
pub(super) struct Rest<'a>(pub &'a [u8]);

impl<'a> Rest<'a> {
    pub fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    /// A number of up to four bytes, the most significant one first.
    fn number(&mut self, len: usize) -> Option<u32> {
        Some(
            self.take(len)?
                .iter()
                .fold(0u32, |sum, byte| (sum << 8) | u32::from(*byte)),
        )
    }

    pub fn u8(&mut self) -> Option<u8> {
        self.number(1).and_then(|n| u8::try_from(n).ok())
    }

    pub fn u16(&mut self) -> Option<u16> {
        self.number(2).and_then(|n| u16::try_from(n).ok())
    }

    pub fn u24(&mut self) -> Option<usize> {
        self.number(3).and_then(|n| usize::try_from(n).ok())
    }

    pub fn u32(&mut self) -> Option<u32> {
        self.number(4)
    }

    /// A list with its length in front, in as many bytes as given.
    pub fn list(&mut self, length_bytes: usize) -> Option<Rest<'a>> {
        let len = usize::try_from(self.number(length_bytes)?).ok()?;
        self.take(len).map(Rest)
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The result of reading the start of a stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Read<T> {
    /// The stream can still become one
    More,
    /// It is something else
    No,
    /// What was read
    Done(T),
}

/// The size of a number in bits, without the zeros in front.
pub(super) fn bits(number: &[u8]) -> u32 {
    let start = number.iter().position(|byte| *byte != 0);
    let Some(number) = start.and_then(|start| number.get(start..)) else {
        return 0;
    };
    let first = number.first().map_or(0, |byte| byte.leading_zeros());
    u32::try_from(number.len())
        .unwrap_or(u32::MAX / 8)
        .saturating_mul(8)
        .saturating_sub(first)
}
