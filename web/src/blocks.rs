//! A file in blocks. A question to the browser takes about a millisecond,
//! however small the piece is, and an archive with thousands of files is read
//! in very many small pieces. So whole blocks are asked for, and the last ones
//! are kept.

use std::cell::RefCell;
use std::io;

/// How much is asked for at one time.
pub const BLOCK: u64 = 256 * 1024;
/// How many blocks of a file are kept.
pub const KEPT: usize = 16;

/// The blocks of one file that were read last.
#[derive(Debug)]
pub struct Blocks {
    size: u64,
    /// The number of a block and its bytes, the one that was used last at the end
    kept: RefCell<Vec<(u64, Vec<u8>)>>,
}

impl Blocks {
    /// The blocks of a file of this size.
    pub fn of(size: u64) -> Self {
        Self {
            size,
            kept: RefCell::new(Vec::new()),
        }
    }

    /// Read into `out` what is there from `offset` on. Returns how much that
    /// was: less than fits only at the end. `ask` reads from the file itself.
    ///
    /// # Errors
    ///
    /// Those of `ask`.
    pub fn read_at(
        &self,
        offset: u64,
        out: &mut [u8],
        ask: impl Fn(u64, &mut [u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let there = self.size.saturating_sub(offset).min(out.len() as u64);
        let out = out
            .get_mut(..usize::try_from(there).unwrap_or(0))
            .unwrap_or_default();
        if there >= BLOCK {
            return ask(offset, out);
        }
        let mut done = 0;
        while let Some(left) = out.get_mut(done..).filter(|left| !left.is_empty()) {
            let read = self.part_of_block(offset + done as u64, left, &ask)?;
            if read == 0 {
                break;
            }
            done += read;
        }
        Ok(done)
    }

    /// What the block that holds this place has of it.
    fn part_of_block(
        &self,
        place: u64,
        out: &mut [u8],
        ask: &impl Fn(u64, &mut [u8]) -> io::Result<usize>,
    ) -> io::Result<usize> {
        let number = place / BLOCK;
        let mut kept = self.kept.borrow_mut();
        let block = match kept.iter().position(|(one, _)| *one == number) {
            Some(at) => kept.remove(at),
            None => {
                let start = number * BLOCK;
                let length = usize::try_from((self.size - start).min(BLOCK)).unwrap_or(0);
                let mut bytes = vec![0; length];
                let read = ask(start, &mut bytes)?;
                bytes.truncate(read);
                if kept.len() >= KEPT {
                    kept.remove(0);
                }
                (number, bytes)
            }
        };
        let from = usize::try_from(place % BLOCK).unwrap_or(0);
        let held = block.1.get(from..).unwrap_or_default();
        let read = held.len().min(out.len());
        for (to, byte) in out.iter_mut().zip(held) {
            *to = *byte;
        }
        kept.push(block);
        Ok(read)
    }
}

/// The largest file that is read together with others.
pub const SMALL: u64 = 64 * 1024;
/// The most files that are read together.
pub const TOGETHER: usize = 1000;

/// Small files are read as if they stood in one large file, one after the
/// other: so one question to the browser brings many of them. This says for the
/// size of each file in which of these rows it stands, and where in it. A large
/// file stands in none, and an empty one is never asked for.
pub fn rows(sizes: impl Iterator<Item = u64>) -> Vec<Option<(usize, u64)>> {
    let (mut row, mut files, mut end) = (0, 0, 0);
    let place = |size: u64| {
        if !(1..=SMALL).contains(&size) {
            return None;
        }
        if files == TOGETHER {
            (row, files, end) = (row + 1, 0, 0);
        }
        let start = end;
        files += 1;
        end += size;
        Some((row, start))
    };
    sizes.map(place).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    /// A file in which each byte tells its place, and which counts what it is
    /// asked for.
    struct Counted {
        size: u64,
        questions: Cell<u32>,
    }

    impl Counted {
        fn of(size: u64) -> (Self, Blocks) {
            let file = Self {
                size,
                questions: Cell::new(0),
            };
            (file, Blocks::of(size))
        }

        fn byte(at: u64) -> u8 {
            (at % 251) as u8
        }

        fn ask(&self, offset: u64, out: &mut [u8]) -> io::Result<usize> {
            self.questions.set(self.questions.get() + 1);
            let there = self.size.saturating_sub(offset).min(out.len() as u64) as usize;
            for (place, to) in out.iter_mut().take(there).enumerate() {
                *to = Self::byte(offset + place as u64);
            }
            Ok(there)
        }

        fn read(&self, blocks: &Blocks, offset: u64, length: usize) -> Vec<u8> {
            let mut out = vec![0xFF; length];
            let read = blocks
                .read_at(offset, &mut out, |at, to| self.ask(at, to))
                .unwrap();
            out.truncate(read);
            out
        }
    }

    #[test]
    fn small_pieces_beside_each_other_are_one_question() {
        let (file, blocks) = Counted::of(10 * BLOCK);
        for piece in 0..1000 {
            assert_eq!(file.read(&blocks, piece * 30, 30).len(), 30);
        }
        assert_eq!(file.questions.get(), 1);
    }

    #[test]
    fn every_piece_is_what_the_file_holds() {
        let size = 3 * BLOCK + 77;
        let (file, blocks) = Counted::of(size);
        for offset in [
            0,
            1,
            29,
            BLOCK - 1,
            BLOCK,
            2 * BLOCK - 40,
            size - 5,
            size,
            size + 9,
        ] {
            for length in [0, 1, 4, 80, 65536, BLOCK as usize, 2 * BLOCK as usize + 3] {
                let end = (offset + length as u64).min(size);
                let there: Vec<u8> = (offset..end).map(Counted::byte).collect();
                assert_eq!(
                    file.read(&blocks, offset, length),
                    there,
                    "{length} at {offset}"
                );
            }
        }
        assert!(file.read(&blocks, u64::MAX, 10).is_empty());
    }

    #[test]
    fn a_large_piece_is_asked_for_as_it_is() {
        let (file, blocks) = Counted::of(40 * BLOCK);
        file.read(&blocks, 5, 30 * BLOCK as usize);
        assert_eq!(file.questions.get(), 1);
        assert!(blocks.kept.borrow().is_empty());
    }

    #[test]
    fn the_blocks_that_were_used_last_are_kept() {
        let (file, blocks) = Counted::of(100 * BLOCK);
        for number in 0..KEPT as u64 {
            file.read(&blocks, number * BLOCK, 4);
        }
        // The first one is used again, so the second is the one that goes.
        file.read(&blocks, 0, 4);
        file.read(&blocks, 50 * BLOCK, 4);
        assert_eq!(blocks.kept.borrow().len(), KEPT);
        let asked = file.questions.get();
        file.read(&blocks, 9, 4);
        assert_eq!(file.questions.get(), asked);
        file.read(&blocks, BLOCK, 4);
        assert_eq!(file.questions.get(), asked + 1);
    }

    #[test]
    fn small_files_stand_in_a_row() {
        let some = rows([10, 0, SMALL, SMALL + 1, 3, 4].into_iter());
        let at = |start| Some((0, start));
        let want = [at(0), None, at(10), None, at(SMALL + 10), at(SMALL + 13)];
        assert_eq!(some, want);
        let many = rows(std::iter::repeat_n(2, TOGETHER * 2 + 1));
        assert_eq!(many[TOGETHER - 1], Some((0, TOGETHER as u64 * 2 - 2)));
        assert_eq!(many[TOGETHER], Some((1, 0)));
        assert_eq!(many[TOGETHER * 2], Some((2, 0)));
        assert!(rows(std::iter::empty()).is_empty());
    }

    #[test]
    fn what_failed_is_not_kept() {
        let blocks = Blocks::of(100);
        let mut out = [0; 4];
        let failed = blocks.read_at(0, &mut out, |_, _| Err(io::Error::other("gone")));
        assert_eq!(failed.unwrap_err().to_string(), "gone");
        let (file, _) = Counted::of(100);
        let read = blocks.read_at(0, &mut out, |at, to| file.ask(at, to));
        assert_eq!((read.unwrap(), out), (4, [0, 1, 2, 3]));
    }
}
