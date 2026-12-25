//! The two codes of Zstandard: finite state entropy (RFC 8878, 4.1) and
//! Huffman (4.2).

use super::bits::{Backward, Forward};

/// The largest table of states has 2^9 rows (3.1.1.3.2.1).
const ROWS: usize = 512;
/// The longest Huffman code has 11 bits (4.2.1).
const LONGEST: u32 = 11;
const CODES: usize = 1 << LONGEST;
/// The most symbols of a table of states: the codes for the lengths of
/// matches go to 52.
const SYMBOLS: usize = 64;

/// What a state stands for, and how the next one is found.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Row {
    pub(super) symbol: u8,
    pub(super) bits: u8,
    base: u16,
}

impl Row {
    /// The state that follows.
    #[inline]
    pub(super) fn next(self, bits: &mut Backward<'_>) -> usize {
        // At most 9 bits.
        let more = usize::try_from(bits.read(u32::from(self.bits))).unwrap_or(0);
        usize::from(self.base) + more
    }
}

/// A table of states.
pub(super) struct States {
    rows: Box<[Row; ROWS]>,
    /// The table has 2^`log` rows
    pub(super) log: u32,
}

impl States {
    pub(super) fn new() -> Self {
        Self {
            rows: Box::new([Row::default(); ROWS]),
            log: 0,
        }
    }

    #[inline]
    pub(super) fn row(&self, state: usize) -> Row {
        self.rows.get(state % ROWS).copied().unwrap_or_default()
    }

    /// The first state.
    pub(super) fn start(&self, bits: &mut Backward<'_>) -> usize {
        usize::try_from(bits.read(self.log)).unwrap_or(0)
    }

    /// One symbol for everything.
    pub(super) fn set_one(&mut self, symbol: u8) {
        self.log = 0;
        if let Some(row) = self.rows.first_mut() {
            *row = Row {
                symbol,
                bits: 0,
                base: 0,
            };
        }
    }

    /// Lay out the table for the points of each symbol, which add up to
    /// 2^`log`. A symbol with -1 has "less than one" (4.1.1).
    pub(super) fn set(&mut self, points: &[i16], log: u32) -> Option<()> {
        let size = 1usize.checked_shl(log).filter(|size| *size <= ROWS)?;
        let sum: i32 = points.iter().map(|p| i32::from(p.abs())).sum();
        if log < 5 || usize::try_from(sum) != Ok(size) || points.len() > SYMBOLS {
            return None;
        }
        let rows = self.rows.get_mut(..size)?;
        // The number of the next state of each symbol, in their order.
        let mut next = [0u16; SYMBOLS];
        // The symbols with less than one stand at the end, backward.
        let mut high = size;
        for ((symbol, points), next) in (0u8..).zip(points).zip(&mut next) {
            *next = points.unsigned_abs();
            if *points < 0 {
                high = high.checked_sub(1)?;
                rows.get_mut(high)?.symbol = symbol;
            }
        }
        // The step is odd, so every place comes once. With a symbol to be
        // placed there is a place below `high`.
        let step = (size >> 1) + (size >> 3) + 3;
        let mut at = 0;
        for (symbol, points) in (0u8..).zip(points) {
            for _ in 0..*points {
                rows.get_mut(at)?.symbol = symbol;
                at = (at + step) % size;
                while at >= high {
                    at = (at + step) % size;
                }
            }
        }
        for row in rows {
            let next = next.get_mut(usize::from(row.symbol))?;
            let bits = log.checked_sub(next.checked_ilog2()?)?;
            row.bits = u8::try_from(bits).ok()?;
            row.base = u16::try_from((usize::from(*next) << bits).checked_sub(size)?).ok()?;
            *next += 1;
        }
        self.log = log;
        Some(())
    }

    /// Read the description of a table (4.1.1). Returns its length in bytes.
    pub(super) fn describe(
        &mut self,
        data: &[u8],
        most_log: u32,
        most_symbol: usize,
    ) -> Option<usize> {
        let mut bits = Forward::new(data);
        let log = bits.read(4)? + 5;
        if log > most_log || most_symbol >= SYMBOLS {
            return None;
        }
        let mut points = [0i16; SYMBOLS];
        let mut symbol = 0;
        let mut left = 1u32 << log;
        while left > 0 {
            if symbol > most_symbol {
                return None;
            }
            // A value from 0 to `left` + 1. The smallest ones take one bit
            // less, as many as the full width has to spare.
            let width = (left + 1).ilog2() + 1;
            let spare = (1 << width) - 1 - (left + 1);
            let half = 1 << (width - 1);
            let long = bits.peek(width);
            let value = if long % half < spare {
                bits.skip(width - 1)?;
                long % half
            } else {
                bits.skip(width)?;
                if long >= half {
                    long - spare
                } else {
                    long
                }
            };
            let value = i16::try_from(value).ok()? - 1;
            *points.get_mut(symbol)? = value;
            symbol += 1;
            left = left.checked_sub(u32::from(value.unsigned_abs()))?;
            // Behind a zero stands how many more zeros follow.
            let mut more = if value == 0 { 3 } else { 0 };
            while more == 3 && symbol <= most_symbol {
                more = bits.read(2)?;
                symbol += more as usize;
            }
        }
        self.set(points.get(..symbol)?, log)?;
        Some(bits.bytes())
    }
}

/// A Huffman code for bytes.
pub(super) struct Huffman {
    /// For each value of the next bits the byte, and above it the length of
    /// its code
    rows: Box<[u16; CODES]>,
    /// The length of the longest code, 0 when there is no code yet
    longest: u32,
    /// The table for the weights
    states: States,
}

impl Huffman {
    pub(super) fn new() -> Self {
        Self {
            rows: Box::new([0; CODES]),
            longest: 0,
            states: States::new(),
        }
    }

    pub(super) fn forget(&mut self) {
        self.longest = 0;
    }

    pub(super) fn is_set(&self) -> bool {
        self.longest > 0
    }

    /// Read the description of a code (4.2.1). Returns its length in bytes.
    pub(super) fn describe(&mut self, data: &[u8]) -> Option<usize> {
        self.longest = 0;
        let first = usize::from(*data.first()?);
        let mut weights = [0u8; 256];
        let (count, length) = if first >= 128 {
            // Two weights in a byte.
            let count = first - 127;
            let length = count.div_ceil(2);
            let bytes = data.get(1..=length)?;
            let halves = bytes.iter().flat_map(|b| [b >> 4, b & 15]);
            for (weight, half) in weights.iter_mut().zip(halves.take(count)) {
                *weight = half;
            }
            (count, length)
        } else {
            let packed = data.get(1..=first)?;
            (self.weights(packed, &mut weights)?, first)
        };
        self.set(&mut weights, count)?;
        Some(1 + length)
    }

    /// Weights that are packed themselves, with two states that take turns
    /// (4.2.1.2). Returns how many there are.
    fn weights(&mut self, packed: &[u8], weights: &mut [u8; 256]) -> Option<usize> {
        let at = self.states.describe(packed, 6, 11)?;
        let mut bits = Backward::new(packed.get(at..)?)?;
        let mut now = self.states.start(&mut bits);
        let mut other = self.states.start(&mut bits);
        if bits.is_over() {
            return None;
        }
        // At most 255: the last weight is not stated.
        for at in 0..254 {
            let row = self.states.row(now);
            *weights.get_mut(at)? = row.symbol;
            now = row.next(&mut bits);
            std::mem::swap(&mut now, &mut other);
            if bits.is_over() {
                // The other state still holds one.
                *weights.get_mut(at + 1)? = self.states.row(now).symbol;
                return Some(at + 2);
            }
        }
        None
    }

    /// Give each byte its code (4.2.1.3). The weight of the last byte fills
    /// the sum up to the next power of two.
    fn set(&mut self, weights: &mut [u8; 256], count: usize) -> Option<()> {
        let mut sum = 0u32;
        // How many of the rows the bytes of each weight take.
        let mut taken = [0usize; LONGEST as usize + 1];
        for weight in weights.iter().take(count).filter(|w| **w > 0) {
            let rows = 1usize << (weight - 1).min(15);
            *taken.get_mut(usize::from(*weight))? += rows;
            sum += u32::try_from(rows).ok()?;
        }
        let longest = sum.checked_ilog2()? + 1;
        let rest = (1u32 << longest) - sum;
        if longest > LONGEST || !rest.is_power_of_two() {
            return None;
        }
        let last = rest.ilog2() + 1;
        *weights.get_mut(count)? = u8::try_from(last).ok()?;
        *taken.get_mut(usize::try_from(last).ok()?)? += usize::try_from(rest).ok()?;
        // The least of all has weight 1.
        if taken.get(1) == Some(&0) {
            return None;
        }
        // The lowest weights come first, and in each the lowest bytes.
        let mut at = 0;
        for place in &mut taken {
            at += std::mem::replace(place, at);
        }
        for (byte, weight) in (0u16..).zip(weights.iter()).filter(|(_, w)| **w > 0) {
            let place = taken.get_mut(usize::from(*weight))?;
            let end = *place + (1 << (weight - 1));
            let length = u16::try_from(longest).ok()? + 1 - u16::from(*weight);
            self.rows.get_mut(*place..end)?.fill(length << 8 | byte);
            *place = end;
        }
        self.longest = longest;
        Some(())
    }

    /// Read one stream: as many bytes as `out` has, and nothing may be left
    /// (4.2.2).
    pub(super) fn unpack(&self, stream: &[u8], out: &mut [u8]) -> Option<()> {
        let mut bits = Backward::new(stream)?;
        for byte in out {
            // The bits are fewer than the rows.
            let at = bits.peek(self.longest) as usize;
            let [symbol, length] = self.rows.get(at % CODES)?.to_le_bytes();
            *byte = symbol;
            bits.skip(u32::from(length));
        }
        bits.is_done().then_some(())
    }
}
