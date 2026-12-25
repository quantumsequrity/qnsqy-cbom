//! Blocks of an image that are packed one by one.

use super::super::{append, zstd::Zstandard, BlockCount, Inflater, Unpacked};
use super::{exactly, Cache, Disk, Shared};
use std::cell::{Cell, RefCell};
use std::io::{self, Read};
use std::rc::Rc;
use zeroize::Zeroizing;

/// How a block is packed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Method {
    /// A bare stream of DEFLATE (RFC 1951)
    Deflate,
    /// The same as zlib writes it: with two bytes in front and a sum behind it
    /// (RFC 1950)
    Zlib,
    Zstandard,
}

/// How many blocks are kept unpacked. A file is read from the front to the
/// back most of the time, and small files share a block.
const HELD: usize = 16;

/// Unpacks the blocks of one image. Those that were used last are kept, and
/// what is unpacked in all is held to a limit.
pub(super) struct Blocks {
    pub disk: Disk,
    inflater: RefCell<Inflater>,
    held: Cache,
    left: Cell<u64>,
    /// A block of an image can itself be made of many blocks of DEFLATE or
    /// Zstandard
    parts: BlockCount,
}

impl std::fmt::Debug for Blocks {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "packed blocks of {:?}", self.disk)
    }
}

impl Blocks {
    pub(super) fn new(disk: &Disk, parts: BlockCount) -> Self {
        Self {
            disk: Rc::clone(disk),
            inflater: RefCell::new(Inflater::new()),
            held: Cache::new(HELD),
            left: Cell::new(disk.size().saturating_mul(20).max(2 << 30)),
            parts,
        }
    }

    /// Whether as much was unpacked as one image may ask for.
    pub(super) fn used_up(&self) -> bool {
        self.left.get() == 0
    }

    /// The block of `size` packed bytes at `at`, which unpacks to `most` bytes
    /// at the most. Bytes behind its end are passed over.
    pub(super) fn get(
        &self,
        method: Method,
        at: u64,
        size: usize,
        most: usize,
    ) -> io::Result<Shared> {
        self.held.get(at, || {
            // A block that unpacks to nothing costs something too.
            let Some(left) = self.left.get().checked_sub(1024) else {
                self.left.set(0);
                return Err(io::Error::other(
                    "the limit for what is unpacked of one image was reached",
                ));
            };
            let packed = exactly(&*self.disk, at, size)?;
            let mut out = Zeroizing::new(Vec::new());
            let mut inflater = self.inflater.borrow_mut();
            let limit = most as u64;
            let sound = match method {
                Method::Deflate => is_whole(&inflater.run(&packed, &mut out, limit, &self.parts)),
                Method::Zlib => is_whole(&inflater.run_zlib(&packed, &mut out, limit, &self.parts)),
                Method::Zstandard => decompress(&packed, &mut out, most, &self.parts),
            };
            let is_over = self.parts.is_over();
            self.left.set(match is_over {
                true => 0,
                false => left.saturating_sub(out.len() as u64),
            });
            if sound && !is_over {
                Ok(out)
            } else {
                Err(damaged())
            }
        })
    }
}

fn is_whole(outcome: &Unpacked) -> bool {
    matches!(outcome, Unpacked::Whole(_))
}

/// Unpack one frame of Zstandard. It is done at its end, or when the block is
/// full: what is behind it belongs to something else.
fn decompress(
    packed: &[u8],
    out: &mut Zeroizing<Vec<u8>>,
    most: usize,
    parts: &BlockCount,
) -> bool {
    let mut from = packed;
    let mut frame = Zstandard::new(&mut from, most as u64, parts.clone());
    let mut piece = Zeroizing::new(vec![0u8; 64 * 1024]);
    while out.len() < most {
        let room = piece.len().min(most - out.len());
        match frame.read(piece.get_mut(..room).unwrap_or_default()) {
            Ok(0) => break,
            Ok(read) => append(out, piece.get(..read).unwrap_or_default()),
            Err(_) => return false,
        }
    }
    true
}

pub(super) fn damaged() -> io::Error {
    io::Error::new(
        io::ErrorKind::InvalidData,
        "a packed block of the disk image is damaged",
    )
}
