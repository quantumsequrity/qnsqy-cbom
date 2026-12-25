//! Blocks of an image that are packed one by one.

use super::super::unpack::{Blocks, Method};
use super::*;
use crate::archive::{empty_blocks, BlockCount};

/// What is packed in a block of an image can itself be made of very many blocks
/// that hold nothing.
#[test]
fn blocks_in_a_block_of_an_image_are_counted() {
    let deflate = empty_blocks(1000);
    // The sum over nothing is 1.
    let zlib = [&[0x78, 0x9C][..], &deflate, &[0, 0, 0, 1]].concat();
    // A frame and its blocks, the last of which has a mark.
    let mut zstandard = vec![0x28, 0xB5, 0x2F, 0xFD, 0, 0];
    zstandard.extend([0; 3 * 998]);
    zstandard.extend([1, 0, 0]);
    for (method, packed) in [
        (Method::Deflate, deflate),
        (Method::Zlib, zlib),
        (Method::Zstandard, zstandard),
    ] {
        let size = packed.len();
        let disk: Disk = Rc::new(Small(Zeroizing::new(packed)));
        for (allowed, sound) in [(1000, true), (999, false)] {
            let blocks = Blocks::new(&disk, BlockCount::new(allowed));
            let read = blocks.get(method, 0, size, 4096);
            assert_eq!(read.is_ok(), sound, "{method:?}, {allowed}");
            assert_eq!(blocks.used_up(), !sound, "{method:?}, {allowed}");
        }
    }
}
