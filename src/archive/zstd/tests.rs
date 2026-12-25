use super::*;
use crate::robustness::Sequence;
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// The first 300 bytes of [`sample`], packed by `zstd -1`, version 1.6.0.
const FAST: &str = "\
KLUv/QRIlQQAkokZFqAVNgcE3VoC70YaCH2S3/L/f+jXKRj0VyFOVYbnhdUgJ3gTbaX3+2NhNYgL\
q0Fb6YnP6VRlrPQ0hFX5yLgK8fs7CIABHRQCn4DLAp2qDH3O+4wh6PdHB9DRAXTEX4WpVj+eBwy2\
DwB+Q4COBPB32GIw8cOniRHaM5LJ6sAT3DYqAxnOOOFxFMc0XRAaTzNAQ0pw";
/// The first 1500 bytes, packed by `zstd -19`.
const BEST: &str = "\
KLUv/QRo/QwAUsgWEbDrBAmFRbTp2qoWSpKEBAd0uQ3BB+fgl4bgLx/8/+e1MU9gBEq/hNb0bUjd\
EdDOwUjXtkHZEPyxUOblCVtCwj25SdfILZ29bAzObe3caNi3Iciku5plaaIWBYC3qDHbgoKksNcY\
IERgFHNmGyCGcEISNa0BsQlateUL3lXxwOfjhf+2ViDRGJU0SNvRjyEoNYxmXlvzQWNesHUQ8UKz\
Levao/8Bywxh2VjJhIVNRi0qqu9H8ZgUzPDYisoJGdCFNoXYmArhbDR1RTgLP3BlygmnSUl/4sZI\
kALsPb0o6oh3VQg5qf2aP1DiTSzcxbIAeAlAPNzIFmi2V5YjpZjhgRJgaTyqJmcVzjBs+2w63PRs\
PSTYKA56Nh9zptkFojipyAWD1qZ7mgbaWVQuvnAq1xdbJP4jPD2D7h9DHxeInLIX/6yE6JjI8eIH\
LoCgKHeHPwy6rXzS/WIB/FMvhYK1s3aC5QaZEv3Kziv/UQmg5pAxbVLx06t0+NoGGUN+kqXb63Fp\
hpXktL4OYH8WjN8klDoShfJKpMHKKjCdGlzlX5I=";

/// Words in an order that follows from a fixed sequence of numbers.
fn sample(length: usize) -> Vec<u8> {
    const WORDS: &str = "key size of the block window offset match length literal table state \
                         frame check value byte stream zero";
    let words: Vec<&str> = WORDS.split_whitespace().collect();
    let (mut state, mut text) = (1u64, Vec::new());
    while text.len() < length {
        state = (state * 1_103_515_245 + 12_345) & 0x7FFF_FFFF;
        text.extend(words[(state >> 16) as usize % words.len()].bytes());
        text.push(if state >> 20 & 7 == 0 { b'\n' } else { b' ' });
    }
    text.truncate(length);
    text
}

/// For the test with damaged files.
pub(crate) fn examples() -> Vec<(&'static str, Vec<u8>)> {
    let files = crate::archive::testing::tar(&[("a.txt", &sample(700)), ("b.txt", b"b")]);
    vec![
        ("few.zst", STANDARD.decode(FAST).unwrap()),
        ("words.zst", STANDARD.decode(BEST).unwrap()),
        ("files.tar.zst", stored(&files)),
    ]
}

/// Reads a file that may hold `most` bytes and a million blocks.
fn reader(from: &mut dyn Read, most: u64) -> Zstandard<'_> {
    Zstandard::new(from, most, BlockCount::new(1_000_000))
}

/// What a file holds, and whether it was read whole.
fn unpack(packed: &[u8]) -> (Vec<u8>, bool) {
    let mut from = packed;
    let mut frames = reader(&mut from, 64 * 1024 * 1024);
    let mut content = Vec::new();
    let read = frames.read_to_end(&mut content);
    assert_eq!(read.is_err(), frames.damaged);
    (content, frames.whole)
}

fn damaged(packed: &[u8]) -> bool {
    !unpack(packed).1
}

/// A frame without a check value, with a window of 128 KiB.
fn frame(blocks: &[(u32, &[u8], usize)]) -> Vec<u8> {
    let mut file = [MAGIC.as_slice(), &[0, 7 << 3]].concat();
    for (at, (kind, content, size)) in blocks.iter().enumerate() {
        let last = u32::from(at + 1 == blocks.len());
        let head = u32::try_from(*size).unwrap() << 3 | kind << 1 | last;
        file.extend_from_slice(&head.to_le_bytes()[..3]);
        file.extend_from_slice(content);
    }
    file
}

/// A frame with one compressed block.
fn compressed(block: &[u8]) -> Vec<u8> {
    frame(&[(2, block, block.len())])
}

#[test]
fn files_of_the_real_program_are_unpacked() {
    let (fast, best) = (
        STANDARD.decode(FAST).unwrap(),
        STANDARD.decode(BEST).unwrap(),
    );
    assert_eq!(unpack(&fast), (sample(300), true));
    assert_eq!(unpack(&best), (sample(1500), true));
    // Frames stand one behind the other, with others between that may hold
    // anything.
    let skipped = [&[0x5A, 0x2A, 0x4D, 0x18, 3, 0, 0, 0], b"any".as_slice()].concat();
    let row = [skipped.as_slice(), &fast, &skipped, &best, &skipped].concat();
    assert!(is(&row) && !is(&skipped));
    let both = [sample(300), sample(1500)].concat();
    assert_eq!(unpack(&row), (both.clone(), true));
    // Cut anywhere, a file is not whole, and what it gives is right.
    for end in 0..row.len() {
        let (content, whole) = unpack(&row[..end]);
        let at_a_frame = [
            0,
            11,
            11 + fast.len(),
            22 + fast.len(),
            22 + fast.len() + best.len(),
        ];
        assert_eq!(whole, at_a_frame.contains(&end), "{end}");
        assert!(both.starts_with(&content), "{end}");
    }
    // An empty file, packed.
    let empty = [
        0x28, 0xB5, 0x2F, 0xFD, 0x24, 0, 1, 0, 0, 0x99, 0xE9, 0xD8, 0x51,
    ];
    assert_eq!(unpack(&empty), (Vec::new(), true));
}

/// Reads the files of the real program from a folder: each `*.zst` belongs to
/// the `*.raw` with the same first part of the name.
#[test]
#[ignore = "needs a folder with files, named in QNSQY_ZSTD_FILES"]
fn a_folder_of_files_is_unpacked() {
    let folder = std::path::PathBuf::from(std::env::var_os("QNSQY_ZSTD_FILES").unwrap());
    let mut files = 0;
    for entry in std::fs::read_dir(&folder).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "zst") {
            continue;
        }
        let name = path.file_name().unwrap().to_str().unwrap();
        let raw = std::fs::read(folder.join(format!("{}.raw", name.split('.').next().unwrap())));
        let (raw, file) = (raw.unwrap(), std::fs::read(&path).unwrap());
        let (content, whole) = unpack(&file);
        assert!(whole && content == raw, "{name}");
        files += 1;
    }
    assert!(files > 0, "the folder holds no files");
}

#[test]
fn a_changed_file_never_gives_other_content_as_whole() {
    let best = STANDARD.decode(BEST).unwrap();
    let content = sample(1500);
    for at in 0..best.len() {
        for bit in 0..8 {
            let mut changed = best.clone();
            changed[at] ^= 1 << bit;
            let (read, whole) = unpack(&changed);
            // The check value catches what the structure does not. Bit 4 of
            // the flags has no meaning (3.1.1.1.1.3), and without bit 2 there
            // is no check value: then four bytes too many follow.
            assert!(!whole || read == content, "byte {at}, bit {bit}");
        }
    }
    let mut seq = Sequence(0x2545_F491_4F6C_DD1D);
    let fast = STANDARD.decode(FAST).unwrap();
    for _ in 0..20_000 {
        let source = if seq.below(2) == 0 { &fast } else { &best };
        let mut changed = source.clone();
        for _ in 0..=seq.below(6) {
            let at = seq.below(changed.len());
            changed[at] = seq.below(256) as u8;
        }
        // Without its check value the tables are all there is to go by.
        if seq.below(2) == 0 {
            changed[4] &= !4;
            changed.truncate(changed.len() - 4);
        }
        assert!(unpack(&changed).0.len() <= 1 << 20);
    }
}

#[test]
fn blocks_that_are_stored_or_one_byte_many_times() {
    let content = sample(1000);
    let file = frame(&[
        (0, &content, 1000),
        (1, b"z", 70_000),
        (0, b"", 0),
        (0, b"end", 3),
    ]);
    let expected = [content.as_slice(), &[b'z'; 70_000], b"end"].concat();
    assert_eq!(unpack(&file), (expected, true));
    // The largest block, one byte more, and the kind that does not exist.
    assert!(!damaged(&frame(&[(1, b"z", MOST_BLOCK)])));
    assert!(damaged(&frame(&[(1, b"z", MOST_BLOCK + 1)])));
    assert!(damaged(&frame(&[(3, b"z", 1)])));
    let stored = stored(&sample(300_000));
    assert_eq!(unpack(&stored), (sample(300_000), true));
    // A file that goes on with something else.
    assert_eq!(
        unpack(&[stored, b"more".to_vec()].concat()),
        (sample(300_000), false)
    );
}

#[test]
fn a_header_is_read_in_all_its_forms() {
    let head = |rest: &[u8]| header(&[MAGIC.as_slice(), rest].concat());
    let of = |window, content, checksum, dictionary, length| {
        Some(Header {
            window,
            content,
            checksum,
            dictionary,
            length,
        })
    };
    assert_eq!(head(&[0, 0]), of(1024, None, false, 0, 6));
    assert_eq!(head(&[4, 7 << 3 | 3]), of(180_224, None, true, 0, 6));
    assert_eq!(head(&[0x20, 9]), of(9, Some(9), false, 0, 6));
    assert_eq!(head(&[0x60, 1, 1]), of(513, Some(513), false, 0, 7));
    assert_eq!(
        head(&[0xA0, 1, 0, 1, 0]),
        of(65_537, Some(65_537), false, 0, 9)
    );
    assert_eq!(
        head(&[0xC1, 0, 5, 1, 0, 0, 0, 0, 0, 0, 0]),
        of(1024, Some(1), false, 5, 15)
    );
    assert_eq!(head(&[2, 0, 1, 2]), of(1024, None, false, 513, 8));
    assert_eq!(
        head(&[0x23, 1, 2, 3, 4, 7]),
        of(7, Some(7), false, 0x0403_0201, 10)
    );
    // The largest window that can be stated.
    assert_eq!(
        head(&[0, 255]),
        of((1 << 41) + 7 * (1 << 38), None, false, 0, 6)
    );
    // The reserved bit, the reserved sizes, and headers cut short.
    assert_eq!(head(&[8, 0]), None);
    for low in [0xFE, 0xFF] {
        assert_eq!(
            head(&[0xC0, 0, low, 255, 255, 255, 255, 255, 255, 255]),
            None
        );
    }
    for cut in [
        &[][..],
        &[0],
        &[0x20],
        &[0x60, 1],
        &[2, 0, 1],
        &[0xA0, 1, 0, 1],
    ] {
        assert_eq!(head(cut), None, "{cut:?}");
    }
    // A dictionary has a number. The number 0 stands for none.
    assert!(needs_dictionary(&[0x28, 0xB5, 0x2F, 0xFD, 1, 0, 9]));
    assert!(!needs_dictionary(&[0x28, 0xB5, 0x2F, 0xFD, 1, 0, 0]));
    assert!(damaged(&[0x28, 0xB5, 0x2F, 0xFD, 1, 0, 9, 1, 0, 0]));
}

#[test]
fn a_window_is_not_believed() {
    // 128 MiB is held, when there is so much. One byte of it costs nothing.
    let mut file = frame(&[(0, b"x", 1)]);
    file[5] = 17 << 3;
    let (mut from, mut content) = (file.as_slice(), Vec::new());
    let mut frames = reader(&mut from, 100);
    frames.read_to_end(&mut content).unwrap();
    assert!(frames.whole && content == b"x");
    assert!(frames.blocks.window.held() <= 2 * MOST_BLOCK);
    // More than that is a limit, not damage.
    for window in [17 << 3 | 1, 255] {
        file[5] = window;
        let (mut from, mut content) = (file.as_slice(), Vec::new());
        let mut frames = reader(&mut from, 100);
        frames.read_to_end(&mut content).unwrap();
        assert!(frames.too_large && !frames.whole && content.is_empty());
    }
    // The size of the content is held to.
    let sized = |size: u8| [MAGIC.as_slice(), &[0x20, size, 3 << 3 | 1, 0, 0], b"abc"].concat();
    assert_eq!(unpack(&sized(3)), (b"abc".to_vec(), true));
    assert!(damaged(&sized(2)) && damaged(&sized(4)));
    // Such a small file asks for little memory.
    let file = sized(3);
    let mut from = file.as_slice();
    let mut frames = reader(&mut from, 100);
    frames.read_to_end(&mut Vec::new()).unwrap();
    assert!(frames.whole && frames.blocks.window.held() <= 6);
}

/// Three literals and one repetition: all lengths have one code each.
fn one_match(literals: &[u8], offset: u8, more: &[u8]) -> Vec<u8> {
    let count = u8::try_from(literals.len()).unwrap();
    // Literals as they are; one sequence; one symbol for each kind of code.
    [&[count << 3], literals, &[1, 0x54, count, offset, 6], more].concat()
}

#[test]
fn a_match_goes_back_to_the_start_of_the_frame_and_no_further() {
    // The code 2 with the bits 10 is the value 6, which goes back 3.
    let good = compressed(&one_match(b"abc", 2, &[0b110]));
    assert_eq!(unpack(&good), (b"abcabcabcabc".to_vec(), true));
    // The value 7 goes back 4: before the start.
    assert!(damaged(&compressed(&one_match(b"abc", 2, &[0b111]))));
    // The same after another block with one byte is good.
    let block = one_match(b"abc", 2, &[0b111]);
    let two = frame(&[(0, b"x", 1), (2, &block, block.len())]);
    assert_eq!(unpack(&two), (b"xabcxabcxabcx".to_vec(), true));
    // What another frame holds cannot be reached.
    let row = [frame(&[(0, b"x", 1)]), compressed(&block)].concat();
    assert_eq!(unpack(&row), (b"x".to_vec(), false));
    // The window is the limit, whatever is still held: 1 KiB here.
    for (window, whole) in [(0, false), (1 << 3, true)] {
        // The code 10 with ten bits more: 1024 + 27 goes back 1048.
        let far = one_match(b"abc", 10, &[27, 0b100]);
        let mut file = frame(&[(1, b"y", 1024), (1, b"y", 1024), (2, &far, far.len())]);
        file[5] = window;
        assert_eq!(!damaged(&file), whole);
    }
    // The first distance of a frame is 1, the others are 4 and 8.
    let repeated = compressed(&one_match(b"abc", 0, &[1]));
    assert_eq!(unpack(&repeated), (b"abcccccccccc".to_vec(), true));
    assert!(damaged(&compressed(&one_match(b"abc", 1, &[0b10]))));
    // Without literals the third one is the first less 1: nothing.
    let none = one_match(b"", 1, &[0b11]);
    assert!(damaged(&frame(&[(0, b"xyz", 3), (2, &none, none.len())])));
    // Too many bits, too few, and an end without its mark.
    for more in [&[0b1110][..], &[0b11], &[0], &[]] {
        assert!(
            damaged(&compressed(&one_match(b"abc", 2, more))),
            "{more:?}"
        );
    }
}

#[test]
fn distances_are_kept_in_the_order_of_their_use() {
    // The table in the description of the format.
    let mut kept = [1, 4, 8];
    for (value, literals, after) in [
        (1114, 11, [1111, 1, 4]),
        (1, 22, [1111, 1, 4]),
        (2225, 22, [2222, 1111, 1]),
        (1114, 111, [1111, 2222, 1111]),
        (3336, 33, [3333, 1111, 2222]),
        (2, 22, [1111, 3333, 2222]),
        (3, 33, [2222, 1111, 3333]),
        (3, 0, [2221, 2222, 1111]),
        (1, 0, [2222, 2221, 1111]),
    ] {
        let used = distance(&mut kept, value, literals == 0);
        assert_eq!((used, kept), (Some(after[0]), after), "{value}");
    }
}

/// The two sizes of the literals take five bytes. A number of 32 bits does not
/// hold them both.
#[test]
fn sizes_of_eighteen_bits_are_read_on_every_system() {
    // Two bytes of one bit each, in four streams of 512 bytes and the bit that
    // ends them.
    let stream: Vec<u8> = (0..512u32)
        .map(|at| (at * 7 % 251) as u8)
        .chain([1])
        .collect();
    let part: Vec<u8> = (0..4096)
        .rev()
        .map(|bit| stream[bit / 8] >> (bit % 8) & 1)
        .collect();
    let size = (513u16).to_le_bytes();
    let packed = [&[0x80, 0x10][..], &size, &size, &size, &stream.repeat(4)].concat();
    let sizes = 0b1110 | (4 * 4096) << 4 | (packed.len() as u64) << 22;
    assert!(sizes > u64::from(u32::MAX));
    let block = [&sizes.to_le_bytes()[..5], &packed, &[0]].concat();
    assert_eq!(unpack(&compressed(&block)), (part.repeat(4), true));
}

#[test]
fn literals_and_tables_that_do_not_add_up_are_damage() {
    // More literals than there are, than a block may hold, and a tree that
    // was never described.
    for block in [
        &[31 << 3, 1, 2][..],
        &[0x0D, 0xFF, 0xFF, b'x', 0],
        &[0b11 | 5 << 4, 0x40, 0, 1, 0],
        // No sequences, but something behind them.
        &[0, 0, 0],
        // A repeated table before there was one, and a reserved bit.
        &[1 << 3, b'a', 1, 0xC0, 1],
        &[1 << 3, b'a', 1, 0x55, 0, 0, 0, 1],
        // Codes that do not exist: 36, 32 and 53.
        &[0, 1, 0x54, 36, 0, 0, 1],
        &[0, 1, 0x54, 0, 32, 0, 1],
        &[0, 1, 0x54, 0, 0, 53, 1],
        &[],
    ] {
        assert!(damaged(&compressed(block)), "{block:?}");
    }
    let mut states = States::new();
    // Points that are too many, too few, or for too many symbols.
    assert!(states.set(&[16, 16], 5).is_some());
    assert!(states.set(&[-1; 32], 5).is_some());
    assert!(states.set(&[16, 17], 5).is_none());
    assert!(states.set(&[16, 15], 5).is_none());
    assert!(states.set(&[1; 65], 6).is_none());
    assert!(states.set(&[512, 512], 10).is_none());
    // A table that is too large, and one that never ends.
    assert!(states.describe(&[0x0F, 0, 0], 9, 35).is_none());
    let endless = [&[0x10, 0xFE], [0xFF; 200].as_slice()].concat();
    assert!(states.describe(&endless, 9, 35).is_none());
    let mut code = Huffman::new();
    // Weights stated one by one: 1 and the last one, 1 and 2 with 1, none.
    assert_eq!(code.describe(&[128, 0x10]), Some(2));
    assert_eq!(code.describe(&[129, 0x21]), Some(2));
    for tree in [
        &[128, 0][..],
        &[129, 0x22],
        &[128, 0xC0],
        &[128],
        &[2, 0, 0],
        &[],
    ] {
        assert_eq!(code.describe(tree), None, "{tree:?}");
        assert!(!code.is_set());
    }
}

#[test]
fn bombs_end_at_the_limit() {
    let most = 1_000_000;
    let run = |file: &[u8]| {
        let (mut from, mut content) = (file, Vec::new());
        let mut frames = reader(&mut from, most);
        let _ = frames.read_to_end(&mut content);
        assert!(content.len() as u64 <= most);
        (content.len(), frames.whole, frames.too_large)
    };
    // One byte many times, in one frame and in many.
    let large = frame(&vec![(1, b"0".as_slice(), MOST_BLOCK); 50_000]);
    assert_eq!(run(&large), (1_000_000, false, true));
    let small = frame(&[(1, b"0", 100_000)]);
    assert_eq!(run(&small.repeat(10)), (1_000_000, true, false));
    assert_eq!(run(&small.repeat(11)), (1_000_000, false, true));
    // Very many frames and blocks that hold nothing.
    assert_eq!(
        run(&frame(&[(0, b"", 0)]).repeat(100_000)),
        (0, true, false)
    );
    assert_eq!(
        run(&frame(&vec![(0, b"".as_slice(), 0); 300_000])),
        (0, true, false)
    );
    let skipped = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0];
    assert_eq!(run(&skipped.repeat(100_000)), (0, true, false));
    // One that says it has 4 GiB.
    assert_eq!(
        run(&[0x50, 0x2A, 0x4D, 0x18, 255, 255, 255, 255, 1]),
        (0, false, false)
    );
}

#[test]
fn what_holds_nothing_is_counted() {
    let run = |file: &[u8], most| {
        let (mut from, mut content) = (file, Vec::new());
        let count = BlockCount::new(most);
        let mut frames = Zstandard::new(&mut from, 1000, count.clone());
        frames.read_to_end(&mut content).unwrap();
        assert_eq!(frames.whole, !frames.too_large);
        assert_eq!(frames.too_large, count.is_over());
        (content.len(), frames.whole)
    };
    let nothing: (u32, &[u8], usize) = (0, b"", 0);
    // One for the frame, and one for each of its blocks.
    let blocks = frame(&[vec![nothing; 999], vec![(0, b"end", 3)]].concat());
    assert_eq!(run(&blocks, 1001), (3, true));
    assert_eq!(run(&blocks, 1000), (0, false));
    let skipped = [0x50, 0x2A, 0x4D, 0x18, 0, 0, 0, 0].repeat(1000);
    assert_eq!(run(&skipped, 1000), (0, true));
    assert_eq!(run(&skipped, 999), (0, false));
}

#[test]
fn the_ring_closes_without_a_trace() {
    // A small window, so that it closes often, against a plain list.
    let mut seq = Sequence(99);
    let mut window = Window::new();
    let size = 5_000;
    window.start(size);
    let mut plain: Vec<u8> = Vec::new();
    for _ in 0..2_000 {
        window.make_room();
        let before = plain.len();
        // A block is at most as large as the window.
        while plain.len() - before < size {
            let count = (1 + seq.below(3_000)).min(before + size - plain.len());
            match seq.below(3) {
                0 => {
                    let bytes: Vec<u8> = (0..count).map(|_| seq.below(256) as u8).collect();
                    window.push(&bytes).unwrap();
                    plain.extend(bytes);
                }
                1 => {
                    window.fill(7, count).unwrap();
                    plain.resize(plain.len() + count, 7);
                }
                _ if !plain.is_empty() => {
                    let distance = 1 + seq.below(plain.len().min(size));
                    window.repeat(distance as u64, count).unwrap();
                    for _ in 0..count {
                        plain.push(plain[plain.len() - distance]);
                    }
                }
                _ => {}
            }
        }
        let made = plain.len() - before;
        let (start, rest) = window.last(made);
        assert!([start, rest].concat() == plain[before..]);
    }
    assert!(window.repeat(size as u64 + 1, 1).is_none());
    assert!(window.repeat(0, 1).is_none());
}

#[test]
fn the_check_value_does_not_depend_on_the_pieces() {
    let bytes = sample(1_000);
    let value = |pieces: usize| {
        let mut sum = Checksum::new();
        for piece in bytes.chunks(pieces) {
            sum.add(piece);
        }
        sum.value()
    };
    let whole = value(1_000);
    assert!((1..200).all(|pieces| value(pieces) == whole));
    // The value of nothing, as `zstd` writes it for an empty file.
    assert_eq!(Checksum::new().value() & 0xFFFF_FFFF, 0x51D8_E999);
}
