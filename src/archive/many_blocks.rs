//! Packed data with very many blocks that hold nothing. A file of a few
//! kilobytes can lead to millions of them when it is packed more than once.

use super::testing::{gzip, gzip_of, tar, zip_with};
use super::*;

/// Opens the archives that are in an archive, as a scan does.
struct Opens {
    limits: Limits,
    /// The files that are no archive, with their sizes
    files: Vec<(String, usize)>,
    hits: BTreeSet<String>,
    whole: bool,
}

impl Visitor for Opens {
    fn file(&mut self, name: &str, content: Vec<u8>, budget: &mut Budget) {
        let Some(kind) = kind(&content) else {
            self.files.push((name.to_string(), content.len()));
            return;
        };
        let (limits, mut hits) = (self.limits.clone(), BTreeSet::new());
        let mut view = FileView::from_bytes(name, content, &limits);
        self.whole &= entries(&mut view, kind, &limits, budget, &mut hits, self).unwrap();
        self.hits.extend(hits);
    }

    fn large(&mut self, name: &str, content: &mut dyn Read, budget: &mut Budget) -> bool {
        let mut start = Vec::new();
        content.take(512).read_to_end(&mut start).unwrap();
        let (limits, mut hits) = (self.limits.clone(), BTreeSet::new());
        let kind = kind(&start).unwrap();
        let mut all = start.as_slice().chain(content);
        self.whole &= passing(kind, name, &mut all, &limits, budget, &mut hits, self);
        self.hits.extend(hits);
        true
    }
}

/// What a file on disk gives, and what is left of its budget.
fn read(name: &str, file: Vec<u8>) -> (Opens, Budget) {
    let mut seen = Opens {
        limits: Limits::default(),
        files: Vec::new(),
        hits: BTreeSet::new(),
        whole: true,
    };
    let mut budget = Budget::of_size(&seen.limits, file.len() as u64);
    seen.file(name, file, &mut budget);
    (seen, budget)
}

/// Whether the reading ended at the limit, and said so.
fn is_cut(seen: &Opens, budget: &Budget) -> bool {
    let over = budget.blocks.is_over();
    let said = seen.hits == BTreeSet::from([hit::ARCHIVE_BYTES.to_string()]);
    assert_eq!((said, !seen.whole), (over, over));
    over
}

#[test]
fn blocks_without_content_end_at_a_limit() {
    let (few, budget) = read("few.gz", gzip_of(None, &empty_blocks(1000)));
    assert_eq!(few.files, [("few".to_string(), 0)]);
    assert!(!is_cut(&few, &budget));
    let many = empty_blocks(300_000);
    let packed = gzip_of(None, &many);
    let twice = gzip(None, &packed);
    assert!(twice.len() < 1500, "{}", twice.len());
    for (what, file) in [
        ("by themselves", packed),
        ("in a packed file", twice),
        (
            "in a ZIP file",
            zip_with(&[("a", b"")], 8, |_| many.clone()),
        ),
    ] {
        let (seen, budget) = read("a.gz", file);
        assert!(is_cut(&seen, &budget), "{what}");
        assert!(seen.files.is_empty(), "{what}");
    }
}

#[test]
fn everything_in_an_archive_shares_one_count() {
    let part = gzip_of(None, &empty_blocks(30_000));
    let mut files = vec![("part.gz", part.as_slice()); 5];
    files.push(("id.pub", b"key"));
    let (seen, budget) = read("all.tar.gz", gzip(None, &tar(&files)));
    assert!(is_cut(&seen, &budget));
    // There are 100,000 for a small file. What is not packed is still read.
    let names: Vec<&str> = seen.files.iter().map(|(name, _)| name.as_str()).collect();
    assert_eq!(names, ["part", "part", "part", "id.pub"]);
}

/// A program that writes a log line by line ends a block with each of them.
#[test]
fn a_log_that_is_written_line_by_line_is_read_whole() {
    use miniz_oxide::deflate::core::{create_comp_flags_from_zip_params, CompressorOxide};
    use miniz_oxide::MZFlush;
    const LINES: u32 = 80_000;
    let flags = create_comp_flags_from_zip_params(6, 0, 0);
    let mut packer = CompressorOxide::new(flags);
    let (mut stream, mut size) = (Vec::new(), 0);
    let mut room = [0; 1024];
    for n in 1..=LINES {
        let line = format!("{:08x} {n}\n", n.wrapping_mul(2_654_435_761));
        let flush = match n {
            LINES => MZFlush::Finish,
            _ => MZFlush::Sync,
        };
        let line = line.as_bytes();
        let step = miniz_oxide::deflate::stream::deflate(&mut packer, line, &mut room, flush);
        assert_eq!(step.bytes_consumed, line.len());
        stream.extend_from_slice(&room[..step.bytes_written]);
        size += line.len();
    }
    let file = gzip_of(None, &stream);
    let before = Budget::of_size(&Limits::default(), file.len() as u64);
    let (seen, budget) = read("log.gz", file);
    assert!(!is_cut(&seen, &budget));
    assert_eq!(seen.files, [("log".to_string(), size)]);
    let used = before.blocks.left() - budget.blocks.left();
    assert!(used > 150_000, "{used} blocks");
}

/// A cabinet file whose folders all lead to the same block, each with a file.
fn cabinet(folders: u16, stream: &[u8]) -> Vec<u8> {
    let count = u32::from(folders);
    let files = 36 + 8 * count;
    let mut out = b"MSCF".to_vec();
    out.resize(36, 0);
    out[16..20].copy_from_slice(&files.to_le_bytes());
    out[26..28].copy_from_slice(&folders.to_le_bytes());
    out[28..30].copy_from_slice(&folders.to_le_bytes());
    for _ in 0..folders {
        out.extend((files + 18 * count).to_le_bytes());
        // One block, packed with DEFLATE.
        out.extend([1, 0, 1, 0]);
    }
    for folder in 0..folders {
        out.extend([0; 8]);
        out.extend(folder.to_le_bytes());
        out.extend(*b"\0\0\0\0\0\0a\0");
    }
    out.extend([0; 4]);
    out.extend(u16::try_from(stream.len() + 2).unwrap().to_le_bytes());
    out.extend(*b"\0\0CK");
    out.extend(stream);
    out
}

#[test]
fn folders_of_a_cabinet_that_share_a_block_are_counted() {
    let block = empty_blocks(10_000);
    let (few, budget) = read("few.cab", cabinet(5, &block));
    assert!(!is_cut(&few, &budget));
    assert_eq!(few.files.len(), 5);
    let (many, budget) = read("many.cab", cabinet(50, &block));
    assert!(is_cut(&many, &budget));
}

/// A damaged file, and one that only begins like a large archive, take as long
/// as others do.
#[test]
fn what_is_unpacked_for_nothing_is_counted() {
    let zeros = gzip(None, &vec![0; 1 << 20]);
    let cut = &zeros[..zeros.len() - 12];
    let (seen, budget) = read("cut.tar", tar(&[("cut.gz", cut); 70]));
    assert!(!seen.whole && seen.files.is_empty() && budget.bytes == 0);
    assert!(seen.hits.contains(hit::ARCHIVE_BYTES));

    let mut start = tar(&[("id.pub", b"key")]);
    start.truncate(1024);
    start.extend([b'x'; 512]);
    start.resize(33 << 20, 0);
    let file = gzip(None, &start);
    let before = Budget::of_size(&Limits::default(), file.len() as u64);
    let (seen, budget) = read("a.tar.gz", file);
    assert_eq!(seen.files, [("id.pub".to_string(), 3)]);
    assert!(!seen.whole);
    assert!(budget.bytes <= before.bytes - (32 << 20));
}
