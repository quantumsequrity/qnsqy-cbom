//! The check value of a frame: XXH64 with the seed 0 (RFC 8878, 3.1.1, and
//! the xxHash specification, version 0.2.0, "XXH64 Algorithm Description").

const PRIME_1: u64 = 0x9E37_79B1_85EB_CA87;
const PRIME_2: u64 = 0xC2B2_AE3D_27D4_EB4F;
const PRIME_3: u64 = 0x1656_67B1_9E37_79F9;
const PRIME_4: u64 = 0x85EB_CA77_C2B2_AE63;
const PRIME_5: u64 = 0x27D4_EB2F_1656_67C5;

/// Bytes that are taken in at once
const STRIPE: usize = 32;

pub(super) struct Checksum {
    lanes: [u64; 4],
    /// The start of a stripe that is not whole yet
    held: [u8; STRIPE],
    filled: usize,
    total: u64,
}

fn round(lane: u64, word: u64) -> u64 {
    lane.wrapping_add(word.wrapping_mul(PRIME_2))
        .rotate_left(31)
        .wrapping_mul(PRIME_1)
}

fn word(bytes: &[u8]) -> u64 {
    <[u8; 8]>::try_from(bytes).map_or(0, u64::from_le_bytes)
}

impl Checksum {
    pub(super) fn new() -> Self {
        Self {
            lanes: [
                PRIME_1.wrapping_add(PRIME_2),
                PRIME_2,
                0,
                0u64.wrapping_sub(PRIME_1),
            ],
            held: [0; STRIPE],
            filled: 0,
            total: 0,
        }
    }

    fn stripe(lanes: &mut [u64; 4], stripe: &[u8]) {
        for (lane, bytes) in lanes.iter_mut().zip(stripe.as_chunks::<8>().0) {
            *lane = round(*lane, word(bytes));
        }
    }

    pub(super) fn add(&mut self, bytes: &[u8]) {
        self.total = self.total.wrapping_add(bytes.len() as u64);
        let mut rest = bytes;
        if self.filled > 0 {
            let count = rest.len().min(STRIPE - self.filled);
            let (now, later) = rest.split_at(count);
            for (to, from) in self.held.iter_mut().skip(self.filled).zip(now) {
                *to = *from;
            }
            self.filled += count;
            rest = later;
            if self.filled < STRIPE {
                return;
            }
            Self::stripe(&mut self.lanes, &self.held);
            self.filled = 0;
        }
        let (stripes, rest) = rest.as_chunks::<STRIPE>();
        for stripe in stripes {
            Self::stripe(&mut self.lanes, stripe);
        }
        for (to, from) in self.held.iter_mut().zip(rest) {
            *to = *from;
        }
        self.filled = rest.len();
    }

    pub(super) fn value(&self) -> u64 {
        let mut sum = if self.total < STRIPE as u64 {
            PRIME_5
        } else {
            let sum = self
                .lanes
                .iter()
                .zip([1, 7, 12, 18])
                .fold(0u64, |sum, (lane, by)| {
                    sum.wrapping_add(lane.rotate_left(by))
                });
            self.lanes.iter().fold(sum, |sum, lane| {
                (sum ^ round(0, *lane))
                    .wrapping_mul(PRIME_1)
                    .wrapping_add(PRIME_4)
            })
        };
        sum = sum.wrapping_add(self.total);
        let rest = self.held.get(..self.filled).unwrap_or_default();
        let (words, mut rest) = rest.as_chunks::<8>();
        for bytes in words {
            sum = (sum ^ round(0, word(bytes)))
                .rotate_left(27)
                .wrapping_mul(PRIME_1)
                .wrapping_add(PRIME_4);
        }
        if let Some((half, later)) = rest.split_first_chunk::<4>() {
            sum = (sum ^ u64::from(u32::from_le_bytes(*half)).wrapping_mul(PRIME_1))
                .rotate_left(23)
                .wrapping_mul(PRIME_2)
                .wrapping_add(PRIME_3);
            rest = later;
        }
        for byte in rest {
            sum = (sum ^ u64::from(*byte).wrapping_mul(PRIME_5))
                .rotate_left(11)
                .wrapping_mul(PRIME_1);
        }
        sum = (sum ^ sum >> 33).wrapping_mul(PRIME_2);
        sum = (sum ^ sum >> 29).wrapping_mul(PRIME_3);
        sum ^ sum >> 32
    }
}
