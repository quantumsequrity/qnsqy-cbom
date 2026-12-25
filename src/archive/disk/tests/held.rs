//! What is held of an image that is made to need much. The bytes that the
//! reader counts are looked at, not the memory of the process.

use super::build::{self, FILE, FIRST, FOLDER, ROOT};
use super::folders::Folders;
use super::*;

/// What was held at most while an image was read, and what the reading gave.
fn most_held(image: Vec<u8>) -> (usize, Seen) {
    let room = usize::try_from((image.len() as u64 / 4).clamp(HELD.0, HELD.1)).unwrap();
    LEAST_ROOM.set(room);
    let seen = seen_with(image, &Limits::default());
    (room - LEAST_ROOM.get(), seen)
}

/// A volume with one folder in the other, `deep` of them, each with a name of
/// 255 bytes that are no text. In the last one are `many` folders, and in the
/// last of these a file.
fn deep_and_wide(deep: u32, many: u32, name: impl Fn(u32) -> Vec<u8>) -> Vec<u8> {
    const BLOCK: usize = 4096;
    let long = [0xFFu8; 255];
    let mut nodes = Vec::new();
    let mut contents = Vec::new();
    let number = |depth: u32| if depth == 0 { ROOT } else { FIRST - 1 + depth };
    for depth in 0..deep {
        let own = (number(depth), number(depth.saturating_sub(1)));
        let next = [(number(depth + 1), 2, &long[..])];
        nodes.push((number(depth), FOLDER, 3, contents.len()));
        contents.push(build::folder(BLOCK, own, next));
    }
    let first = number(deep) + 1;
    let names: Vec<Vec<u8>> = (0..many).map(&name).collect();
    let entries = names.iter().zip(first..).map(|(n, at)| (at, 2, &n[..]));
    let own = (number(deep), number(deep - 1));
    nodes.push((number(deep), FOLDER, 3, contents.len()));
    contents.push(build::folder(BLOCK, own, entries));
    // The empty folders share one block.
    for at in first..first + many - 1 {
        nodes.push((at, FOLDER, 2, contents.len()));
    }
    contents.push(build::folder(BLOCK, own, []));
    let last = first + many - 1;
    nodes.push((last, FOLDER, 2, contents.len()));
    let file = [(last + 1, 1, &b"file"[..])];
    contents.push(build::folder(BLOCK, (last, number(deep)), file));
    nodes.push((last + 1, FILE, 1, contents.len()));
    contents.push(b"content".to_vec());
    build::ext(BLOCK, &nodes, &contents, false)
}

#[test]
fn folders_that_wait_share_the_path_of_the_one_above() {
    let image = deep_and_wide(62, 20_000, |n| format!("{n:x}").into_bytes());
    assert!(image.len() < 4 << 20);
    let (held, seen) = most_held(image);
    assert!(seen.whole && seen.closed.is_empty(), "{:?}", seen.hits);
    // With a path of its own for each it was more than a gigabyte.
    assert!(held > 20_000 * 100, "{held}");
    assert!(held < 20_000 * 140 + 64 * 8 * 1024, "{held}");
    // The path is shown as it always was: the last 2,000 characters of it.
    let folder = vec!["\\xFF".repeat(255); 62].join("/");
    let path = format!("{folder}/4e1f/file");
    let shown = format!("...{}", &path[path.len() - 2000..]);
    let names: Vec<&String> = seen.files.keys().collect();
    assert_eq!(names, [&shown]);
    assert_eq!(seen.files[&shown], b"content");
}

/// More names than may be held of an image of this size.
#[test]
fn too_many_folders_are_a_limit_that_is_said() {
    // Each byte is shown with four characters, as it is no text.
    let name = |n: u32| {
        let mut name = vec![0xFF; 255];
        // Two bits of the number for each of the first eight.
        for (nth, byte) in name.iter_mut().enumerate().take(8) {
            *byte -= (n >> (2 * nth) & 3) as u8;
        }
        name
    };
    let image = deep_and_wide(2, 45_000, name);
    assert!(image.len() < 20 << 20);
    let (held, seen) = most_held(image);
    assert!(held <= 48 << 20 && held > 47 << 20, "{held}");
    assert_eq!(
        seen.hits,
        BTreeSet::from([hit::ARCHIVE_ENTRIES.to_string()])
    );
    assert!(!seen.whole);
    assert!(seen.damaged.is_empty());
}

/// Every file system lets its folders wait in the same list.
#[test]
fn what_was_held_for_a_folder_is_let_go() {
    let limits = Limits::default();
    let mut budget = Budget::new(&limits);
    let (mut hits, mut seen) = (BTreeSet::new(), Seen::default());
    let mut out = Out {
        limits: &limits,
        budget: &mut budget,
        hits: &mut hits,
        visit: &mut seen,
        work: 1 << 30,
        room: 1 << 20,
        place: String::new(),
        whole: true,
    };
    let mut folders = Folders::from_top(1, 1u64);
    let top = folders.next(&mut out).unwrap();
    assert!(top.is_top() && top.path.is_empty());
    let long = "a".repeat(1000);
    assert!(folders.add(&top, &long, 2, 2, &mut out));
    drop(top);
    let above = folders.next(&mut out).unwrap();
    assert_eq!((&*above.path, above.what), (&*long, 2));
    // What was met stays, and nothing else.
    assert_eq!(out.room, (1 << 20) - NUMBER);
    for number in 3..1003 {
        assert!(folders.add(&above, &number.to_string(), number, number, &mut out));
    }
    let held = (1 << 20) - out.room;
    assert!((1000 * 128..1000 * 132 + 2000).contains(&held), "{held}");
    // One that was met before has two places, or lies in itself.
    assert!(out.whole);
    assert!(folders.add(&above, "again", 2, 2, &mut out));
    assert!(!out.whole);
    drop(above);
    let last = folders.next(&mut out).unwrap();
    assert_eq!(*last.path, format!("{long}/1002"));
    while folders.next(&mut out).is_some() {}
    assert_eq!(out.room, (1 << 20) - 1001 * NUMBER);
    // A volume of FAT is gone through twice.
    folders.end(&mut out);
    assert_eq!(out.room, 1 << 20);
    assert!(out.hits.is_empty());
}

/// Each block that is asked for last is there, and beside it no more than some
/// megabytes of others.
#[test]
fn a_cache_holds_few_large_blocks_and_many_small_ones() {
    for (places, size, wanted) in [
        (40, 1024, 16),
        (18, 2 << 20, 16),
        (4, 20 << 20, 2),
        (3, 40 << 20, 1),
    ] {
        let cache = Cache::new(16);
        for place in 0..places {
            let made = cache.get(u64::from(place), || Ok(Zeroizing::new(vec![place; size])));
            assert_eq!(made.unwrap()[size - 1], place);
        }
        assert_eq!(cache.held.borrow().len(), wanted, "{size}");
        // The last one is there without being made again.
        let again = cache.get(u64::from(places - 1), || Err(cut()));
        assert!(again.is_ok());
    }
}
