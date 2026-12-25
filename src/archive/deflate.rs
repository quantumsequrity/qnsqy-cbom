//! Raw DEFLATE (RFC 1951), unpacked in steps, with a count of its blocks.
//!
//! A stream is a row of blocks. The codes of a block are built before anything
//! comes out of it, and a block may hold nothing: the shortest one has ten bits.
//! What is packed can be packed again, so a file of a few kilobytes can lead to
//! millions of them. How much comes out of a stream is held to a limit by
//! whoever reads it; here the number of its blocks is.

use super::BlockCount;
use miniz_oxide::inflate::core::{decompress, inflate_flags, DecompressorOxide};
use miniz_oxide::inflate::TINFLStatus;
use zeroize::Zeroizing;

/// How far back a repetition can go (3.2.5).
const WINDOW: usize = 32 * 1024;

/// How far a stream is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stream {
    /// It goes on
    Open,
    /// Its last block is unpacked
    Ended,
    /// It goes on behind the bytes that were given
    Waits,
    /// No more blocks are allowed
    TooMany,
    Damaged,
}

/// Unpacks one stream after the other.
pub(super) struct Deflate {
    decoder: Box<DecompressorOxide>,
    /// What came out last. It is written in a circle
    window: Zeroizing<Vec<u8>>,
    at: usize,
    /// Whether a block was begun and is not done
    inside: bool,
    /// Where in the window that begins which came out and was not taken, and
    /// where it ends
    ready: (usize, usize),
    /// Whether the stream has two bytes in front and a sum behind it (RFC 1950)
    zlib: bool,
}

impl Deflate {
    pub(super) fn new() -> Self {
        Self {
            decoder: Box::default(),
            window: Zeroizing::new(vec![0; WINDOW]),
            at: 0,
            inside: false,
            ready: (0, 0),
            zlib: false,
        }
    }

    /// Begin another stream.
    pub(super) fn start(&mut self) {
        self.decoder.init();
        self.at = 0;
        self.inside = false;
        self.ready = (0, 0);
        self.zlib = false;
    }

    /// Begin a stream of zlib. One whose sum is wrong is damaged.
    pub(super) fn start_zlib(&mut self) {
        self.start();
        self.zlib = true;
    }

    /// Unpack the next piece of a stream from the start of `input`, when all
    /// that came out before was taken. A step ends with a block at the latest.
    /// Returns how many bytes of the input it took.
    pub(super) fn step(&mut self, input: &[u8], blocks: &BlockCount) -> (usize, Stream) {
        if !self.inside && !blocks.take() {
            return (0, Stream::TooMany);
        }
        let form = match self.zlib {
            true => inflate_flags::TINFL_FLAG_PARSE_ZLIB_HEADER,
            false => inflate_flags::TINFL_FLAG_IGNORE_ADLER32,
        };
        let flags = form
            | inflate_flags::TINFL_FLAG_HAS_MORE_INPUT
            | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY;
        let (status, used, made) =
            decompress(&mut self.decoder, input, &mut self.window, self.at, flags);
        self.inside = status != TINFLStatus::BlockBoundary;
        self.ready = (self.at, self.at + made);
        self.at = (self.at + made) % WINDOW;
        let stream = match status {
            TINFLStatus::Done => Stream::Ended,
            TINFLStatus::BlockBoundary | TINFLStatus::HasMoreOutput => Stream::Open,
            TINFLStatus::NeedsMoreInput => Stream::Waits,
            _ => Stream::Damaged,
        };
        (used, stream)
    }

    /// Whether something came out that was not taken yet.
    pub(super) fn is_ready(&self) -> bool {
        self.ready.0 < self.ready.1
    }

    /// Take what came out, at most `most` bytes.
    pub(super) fn take(&mut self, most: usize) -> &[u8] {
        let (from, end) = self.ready;
        let to = end.min(from.saturating_add(most));
        self.ready.0 = to;
        self.window.get(from..to).unwrap_or_default()
    }
}

impl Drop for Deflate {
    fn drop(&mut self) {
        // The window clears itself. The decoder has the last packed bytes.
        *self.decoder = DecompressorOxide::new();
        std::hint::black_box(&self.decoder);
    }
}

/// Unpack a stream that looks back into what stands in front of it: a block of
/// a cabinet file. It is written into `out` from `at` on and has to fill what is
/// there. Returns how many bytes came out, and whether they are all.
pub(super) fn behind(
    stream: &[u8],
    out: &mut [u8],
    at: usize,
    decoder: &mut DecompressorOxide,
    blocks: &BlockCount,
) -> (usize, bool) {
    let flags = inflate_flags::TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF
        | inflate_flags::TINFL_FLAG_STOP_ON_BLOCK_BOUNDARY;
    decoder.init();
    let mut rest = stream;
    let mut to = at;
    while blocks.take() {
        let (status, used, made) = decompress(decoder, rest, out, to, flags);
        to += made;
        rest = rest.get(used..).unwrap_or_default();
        if status != TINFLStatus::BlockBoundary {
            return (to - at, status == TINFLStatus::Done && to == out.len());
        }
    }
    (to - at, false)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Bits as they stand in a stream: the first one lowest in its byte.
    fn packed(bits: &[bool]) -> Vec<u8> {
        let byte = |bits: &[bool]| {
            let set = bits.iter().enumerate().filter(|(_, bit)| **bit);
            set.map(|(nth, _)| 1u8 << nth).sum()
        };
        bits.chunks(8).map(byte).collect()
    }

    /// A stream of so many empty blocks, each with the fixed codes: the three
    /// bits in front, and the seven of the code that ends it.
    pub(crate) fn empty_blocks(count: usize) -> Vec<u8> {
        let block = |nth| {
            let mut bits = [false; 10];
            (bits[0], bits[1]) = (nth == count, true);
            bits
        };
        packed(&(1..=count).flat_map(block).collect::<Vec<bool>>())
    }

    fn run(data: &[u8], blocks: &BlockCount) -> (Vec<u8>, usize, Stream) {
        run_on(&mut Deflate::new(), data, blocks)
    }

    fn run_on(deflate: &mut Deflate, data: &[u8], blocks: &BlockCount) -> (Vec<u8>, usize, Stream) {
        let (mut out, mut at) = (Vec::new(), 0);
        loop {
            let (used, stream) = deflate.step(&data[at..], blocks);
            at += used;
            out.extend_from_slice(deflate.take(usize::MAX));
            if stream != Stream::Open {
                return (out, at, stream);
            }
        }
    }

    #[test]
    fn a_stream_gives_what_was_packed_and_says_where_it_ends() {
        let numbers = (0..75_000u32).flat_map(|n| (n / 7).to_le_bytes());
        let much: Vec<u8> = numbers.collect();
        for (what, content) in [("nothing", &[][..]), ("little", b"abc"), ("much", &much)] {
            for level in [0, 1, 6, 10] {
                let mut stream = miniz_oxide::deflate::compress_to_vec(content, level);
                let length = stream.len();
                stream.extend(b"something else");
                let blocks = BlockCount::new(1000);
                let (out, used, state) = run(&stream, &blocks);
                assert!(out == content, "{what}, level {level}");
                assert_eq!((used, state), (length, Stream::Ended), "{what}");
                assert!(blocks.left() < 1000 && !blocks.is_over());
                let cut = run(&stream[..length - 1], &BlockCount::new(1000));
                assert_eq!(cut.2, Stream::Waits, "{what}, level {level}");
            }
        }
        // The type of a block that does not exist.
        let wrong = run(&[0b111, 0, 0], &BlockCount::new(10));
        assert_eq!(wrong.2, Stream::Damaged);
    }

    #[test]
    fn a_stream_of_zlib_has_the_right_sum() {
        let content = b"the same words, the same words, the same words".repeat(2000);
        let sound = miniz_oxide::deflate::compress_to_vec_zlib(&content, 6);
        let read = |stream: &[u8]| {
            let mut deflate = Deflate::new();
            deflate.start_zlib();
            run_on(&mut deflate, stream, &BlockCount::new(100))
        };
        assert!(read(&sound) == (content, sound.len(), Stream::Ended));
        for at in [0, 1, sound.len() - 1] {
            let mut wrong = sound.clone();
            wrong[at] ^= 1;
            assert_eq!(read(&wrong).2, Stream::Damaged, "{at}");
        }
        assert_eq!(read(&sound[..sound.len() - 1]).2, Stream::Waits);
    }

    /// As a file that passes by gives it: in pieces, and to someone who takes
    /// little at a time.
    #[test]
    fn a_stream_can_come_and_go_in_small_pieces() {
        let content = b"the same words, the same words, the same words".repeat(2000);
        let stream = miniz_oxide::deflate::compress_to_vec(&content, 6);
        for (given, taken) in [(1, 7), (3, 4096), (1000, 1)] {
            let mut deflate = Deflate::new();
            let blocks = BlockCount::new(100);
            let (mut out, mut at) = (Vec::new(), 0);
            loop {
                let end = stream.len().min(at + given);
                let (used, state) = deflate.step(&stream[at..end], &blocks);
                at += used;
                while deflate.is_ready() {
                    let piece = deflate.take(taken);
                    assert!((1..=taken).contains(&piece.len()));
                    out.extend_from_slice(piece);
                }
                match state {
                    Stream::Ended => break,
                    Stream::Waits => assert!(at < stream.len()),
                    state => assert_eq!(state, Stream::Open),
                }
            }
            assert!(out == content && at == stream.len(), "{given}, {taken}");
        }
    }

    #[test]
    fn blocks_are_counted() {
        let data = empty_blocks(5000);
        assert_eq!(data.len(), 6250);
        let enough = BlockCount::new(5000);
        assert_eq!(run(&data, &enough), (Vec::new(), 6250, Stream::Ended));
        assert!(enough.left() == 0 && !enough.is_over());
        let fewer = BlockCount::new(4999);
        assert_eq!(run(&data, &fewer).2, Stream::TooMany);
        assert!(fewer.is_over());
        // The same for a stream that is written behind another one.
        let mut decoder = DecompressorOxide::new();
        for (allowed, all) in [(5000, true), (4999, false)] {
            let blocks = BlockCount::new(allowed);
            let read = behind(&data, &mut [], 0, &mut decoder, &blocks);
            assert_eq!((read, blocks.is_over()), ((0, all), !all));
        }
    }

    #[test]
    fn a_stream_behind_another_one_looks_back_into_it() {
        // One block with the fixed codes: a repetition of 3 bytes from 3 bytes
        // before (the codes 0000001 and 00010), and its end.
        let mut bits = [false; 22];
        for nth in [0, 1, 9, 13] {
            bits[nth] = true;
        }
        let stream = packed(&bits);
        let mut out = *b"abc...";
        let mut decoder = DecompressorOxide::new();
        let read = behind(&stream, &mut out, 3, &mut decoder, &BlockCount::new(9));
        assert_eq!((read, &out), ((3, true), b"abcabc"));
        // Nothing stands in front of it.
        let read = behind(&stream, &mut out, 0, &mut decoder, &BlockCount::new(9));
        assert!(!read.1);
        // There is room for more than comes out.
        let mut out = *b"abc.....";
        let read = behind(&stream, &mut out, 3, &mut decoder, &BlockCount::new(9));
        assert_eq!(read, (3, false));
    }
}
