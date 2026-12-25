//! Firmware as text: Intel HEX and Motorola S-records. Each line holds an
//! address, some bytes for it and a sum by which a damaged line is known.
//!
//! The lines are those of the manual pages srec_intel(5) and
//! srec_motorola(5) of the SRecord package. The bytes are put in the order
//! of their addresses; the place of a find is then its address in the memory
//! and the line of the file that holds it.

use std::ops::Range;

/// How many bytes stand for addresses that the file leaves out: enough that
/// nothing goes on over the gap. Memory that was never written holds FF.
const GAP: u64 = 64;
/// How many lines at the start are looked at to know the form.
const FIRST_LINES: usize = 4;
/// How many remarks at the start are passed over for that.
const MOST_REMARKS: usize = 200;

/// One line that is right.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Record {
    /// Bytes for an address; in Intel HEX for one that counts from the last
    /// base. The bytes begin at this byte of the line.
    Data(u64, usize),
    /// A base for the addresses that follow, and whether the addresses go
    /// round within 64 KiB of it
    Base(u64, bool),
    /// How many lines with bytes there are
    Count(u64),
    /// The last line
    End,
    /// A name, or the address at which the program starts
    Other,
}

/// What a file is, for the reader of its report.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Form {
    /// Lines that begin with `:`
    IntelHex,
    /// Lines that begin with `S` and a digit
    SRecords,
}

impl Form {
    /// Its name.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::IntelHex => "Intel HEX",
            Self::SRecords => "Motorola S-records",
        }
    }
}

/// A piece of the memory: from this byte of [`Memory::bytes`] on, this
/// address and this line of the file.
#[derive(Debug, Clone, Copy)]
struct Piece {
    at: usize,
    address: u64,
    line: u32,
}

/// The memory that a file describes.
#[derive(Debug)]
pub struct Memory {
    /// Its form
    pub form: Form,
    /// The bytes, in the order of their addresses
    pub bytes: Vec<u8>,
    /// Whether a line is damaged, two lines hold different bytes for one
    /// address, lines are missing, or the last line is
    pub damaged: bool,
    pieces: Vec<Piece>,
}

/// The bytes that a line writes as hexadecimal digits.
fn digits(line: &[u8]) -> Option<Vec<u8>> {
    let value = |digit: &u8| char::from(*digit).to_digit(16);
    if !line.len().is_multiple_of(2) {
        return None;
    }
    line.as_chunks::<2>()
        .0
        .iter()
        .map(|[high, low]| u8::try_from(value(high)? << 4 | value(low)?).ok())
        .collect()
}

fn number(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .fold(0, |sum, byte| sum << 8 | u64::from(*byte))
}

/// Read one line; `None` for one that is not right. The bytes of the line
/// come with it.
fn record(line: &[u8]) -> Option<(Form, Record, Vec<u8>)> {
    let sum = |bytes: &[u8]| bytes.iter().fold(0u8, |sum, byte| sum.wrapping_add(*byte));
    if let Some(rest) = line.strip_prefix(b":") {
        // The length, an address of 16 bits, the type, the bytes, the sum.
        let bytes = digits(rest)?;
        let length = usize::from(*bytes.first()?);
        if bytes.len() != length + 5 || sum(&bytes) != 0 {
            return None;
        }
        let address = number(bytes.get(1..3)?);
        let content = number(bytes.get(4..4 + length)?);
        let record = match (*bytes.get(3)?, length) {
            (0, _) => Record::Data(address, 4),
            (1, 0) => Record::End,
            (2, 2) => Record::Base(content << 4, true),
            (4, 2) => Record::Base(content << 16, false),
            (3 | 5, 4) => Record::Other,
            _ => return None,
        };
        return Some((Form::IntelHex, record, bytes));
    }
    let (kind, rest) = line.strip_prefix(b"S")?.split_first()?;
    // The length of what follows, the address, the bytes, the sum.
    let bytes = digits(rest)?;
    if bytes.len() != usize::from(*bytes.first()?) + 1 || sum(&bytes) != 0xFF {
        return None;
    }
    let size = match kind {
        b'0' | b'1' | b'5' | b'9' => 2,
        b'2' | b'6' | b'8' => 3,
        b'3' | b'7' => 4,
        _ => return None,
    };
    let address = number(bytes.get(1..1 + size)?);
    // Behind the address stands at least the sum.
    bytes.get(1 + size)?;
    let record = match kind {
        b'1'..=b'3' => Record::Data(address, 1 + size),
        b'5' | b'6' => Record::Count(address),
        b'7'..=b'9' => Record::End,
        _ => Record::Other,
    };
    Some((Form::SRecords, record, bytes))
}

fn lines(data: &[u8]) -> impl Iterator<Item = (u32, &[u8])> {
    data.split(|byte| matches!(byte, b'\n' | b'\r'))
        .scan((1u32, 0usize), move |(line, at), text| {
            // CR LF ends one line, not two.
            let mine = *line;
            let end = at.saturating_add(text.len());
            let pair = data.get(end..end.saturating_add(2)) == Some(b"\r\n");
            if !pair {
                *line = line.saturating_add(1);
            }
            *at = end.saturating_add(1);
            Some((mine, text.trim_ascii()))
        })
        .filter(|(_, text)| !text.is_empty())
}

/// Whether a file is one of these forms: one of its first lines is right, its
/// sum included, and the first one begins like one. Remarks and a table of
/// symbols can stand before them.
#[must_use]
pub fn form(head: &[u8]) -> Option<Form> {
    let mut symbols = Symbols::default();
    let mut left = FIRST_LINES;
    for (at, (_, line)) in lines(head).enumerate() {
        if symbols.hold(line) {
            continue;
        }
        if left == FIRST_LINES {
            // Most texts end here, with their first line or behind the
            // remarks at their start.
            if remark(line) && at < MOST_REMARKS {
                continue;
            }
            if !matches!(line.first(), Some(b':' | b'S')) {
                return None;
            }
        }
        if let Some((form, ..)) = record(line) {
            return Some(form);
        }
        left -= 1;
        if left == 0 {
            return None;
        }
    }
    // A table that is longer than the part that was looked at.
    (symbols.open && symbols.names > 0 && symbols.fit).then_some(Form::SRecords)
}

/// The table of symbols in front of S-records, between two lines that begin
/// with `$$` (srec_motorola(5), and the target `symbolsrec` of GNU objcopy):
/// a name and an address in each line.
#[derive(Default)]
struct Symbols {
    open: bool,
    names: usize,
    /// Whether every line in it was a name with an address
    fit: bool,
}

impl Symbols {
    /// Whether a line belongs to the table.
    fn hold(&mut self, line: &[u8]) -> bool {
        if line.starts_with(b"$$") {
            if !self.open {
                (self.names, self.fit) = (0, true);
            }
            self.open = !self.open;
            return true;
        }
        if self.open {
            let mut words = line
                .split(u8::is_ascii_whitespace)
                .filter(|w| !w.is_empty());
            let (_, address, end) = (words.next(), words.next(), words.next());
            let address = address.and_then(|word| word.strip_prefix(b"$"));
            self.names += 1;
            self.fit &= end.is_none()
                && address.is_some_and(|a| !a.is_empty() && a.iter().all(u8::is_ascii_hexdigit));
            // What is no table ends with the first line that does not fit.
            self.open = self.fit;
        }
        self.open
    }
}

/// Whether a line is a remark, which some tools write between the others.
fn remark(line: &[u8]) -> bool {
    line.starts_with(b"#") || line.starts_with(b";") || line.starts_with(b"//")
}

impl Memory {
    /// Read a whole file. `None` when it is of neither form.
    #[must_use]
    pub fn read(data: &[u8], most: u64) -> Option<Self> {
        let form = form(data)?;
        let mut memory = Self {
            form,
            bytes: Vec::new(),
            damaged: false,
            pieces: Vec::new(),
        };
        // The bytes in the order of the file, and which of them belong where.
        let mut held: Vec<u8> = Vec::new();
        let mut parts: Vec<(u64, u32, Range<usize>)> = Vec::new();
        let mut base = (0, false);
        let mut ended = false;
        // Lines with bytes since the last count.
        let mut counted = 0u64;
        let mut symbols = Symbols::default();
        for (line, text) in lines(data) {
            if form == Form::SRecords && symbols.hold(text) {
                continue;
            }
            let Some((_, record, bytes)) = record(text).filter(|(found, ..)| *found == form) else {
                memory.damaged |= !remark(text);
                continue;
            };
            ended = false;
            match record {
                Record::Data(offset, from) => {
                    counted += 1;
                    let content = bytes.get(from..bytes.len() - 1).unwrap_or(&[]);
                    let (start, round) = base;
                    // How many bytes there are before the address goes round.
                    let room = match form {
                        Form::IntelHex if round => 0x1_0000 - offset,
                        _ => 0x1_0000_0000u64.saturating_sub(start + offset),
                    };
                    let room = usize::try_from(room).unwrap_or(usize::MAX);
                    let (now, later) = content.split_at(content.len().min(room));
                    for (address, bytes) in [
                        (start + offset, now),
                        (if round { start } else { 0 }, later),
                    ] {
                        if !bytes.is_empty() {
                            let at = held.len();
                            held.extend(bytes);
                            parts.push((address, line, at..held.len()));
                        }
                    }
                }
                Record::Base(address, round) => base = (address, round),
                Record::Count(count) => {
                    memory.damaged |= count != counted;
                    counted = 0;
                }
                Record::End => {
                    ended = true;
                    base = (0, false);
                    counted = 0;
                }
                Record::Other => {}
            }
        }
        memory.damaged |= !ended;
        parts.sort_by_key(|(address, ..)| *address);
        // The address behind the last byte that was put.
        let mut end = None;
        for (address, line, range) in parts {
            let content = held.get(range).unwrap_or(&[]);
            let last = end.unwrap_or(address);
            // Bytes for an address that has some already must be the same.
            let twice = usize::try_from(last.saturating_sub(address)).unwrap_or(usize::MAX);
            let twice = twice.min(content.len());
            let (again, new) = content.split_at(twice);
            if twice > 0 {
                let from = memory
                    .bytes
                    .len()
                    .saturating_sub(usize::try_from(last - address).unwrap_or(usize::MAX));
                memory.damaged |= memory.bytes.get(from..from + twice) != Some(again);
            }
            if new.is_empty() {
                continue;
            }
            let gap = usize::try_from(address.saturating_sub(last).min(GAP)).unwrap_or(0);
            if (memory.bytes.len() + gap + new.len()) as u64 > most {
                memory.damaged = true;
                break;
            }
            memory.bytes.resize(memory.bytes.len() + gap, 0xFF);
            let start = address.max(last);
            memory.pieces.push(Piece {
                at: memory.bytes.len(),
                address: start,
                line,
            });
            memory.bytes.extend(new);
            end = Some(start + new.len() as u64);
        }
        Some(memory)
    }

    /// The address of a byte, and the line of the file that holds it.
    #[must_use]
    pub fn place(&self, at: u64) -> Option<(u64, u32)> {
        let at = usize::try_from(at).ok()?;
        let index = self.pieces.partition_point(|piece| piece.at <= at);
        let piece = self.pieces.get(index.checked_sub(1)?)?;
        Some((piece.address + (at - piece.at) as u64, piece.line))
    }

    /// Where the text of a line begins, when the bytes are taken for a text:
    /// behind the last byte in it that is no character of a text.
    #[must_use]
    pub fn line(&self, line: u32) -> Option<u64> {
        let before = usize::try_from(line.checked_sub(1)?).ok()?;
        let mut start = 0;
        let text = self
            .bytes
            .split(|byte| *byte == b'\n')
            .enumerate()
            .find_map(|(number, text)| {
                if number == before {
                    return Some(text);
                }
                start += text.len() + 1;
                None
            })?;
        let other = |byte: &u8| !matches!(byte, b'\t' | b'\r' | b' '..=b'~');
        let skip = text.iter().rposition(other).map_or(0, |last| last + 1);
        u64::try_from(start + skip).ok()
    }
}

/// The lines of such a file, for tests: 16 bytes in each.
#[cfg(test)]
pub(crate) fn written(form: Form, parts: &[(u32, &[u8])]) -> String {
    let hex = |bytes: &[u8]| bytes.iter().map(|b| format!("{b:02X}")).collect::<String>();
    let sum = |bytes: &[u8]| bytes.iter().fold(0u8, |sum, b| sum.wrapping_add(*b));
    let mut text = String::new();
    for (address, bytes) in parts {
        for (step, piece) in bytes.chunks(16).enumerate() {
            let address = (address + 16 * step as u32).to_be_bytes();
            let mut line = Vec::new();
            match form {
                Form::IntelHex => {
                    let base = [2, 0, 0, 4, address[0], address[1]];
                    if step == 0 || address[2..] == [0, 0] {
                        let end = 0u8.wrapping_sub(sum(&base));
                        text.push_str(&format!(":{}{end:02X}\n", hex(&base)));
                    }
                    line.push(piece.len() as u8);
                    line.extend(&address[2..]);
                    line.push(0);
                    line.extend(piece);
                    let end = 0u8.wrapping_sub(sum(&line));
                    text.push_str(&format!(":{}{end:02X}\n", hex(&line)));
                }
                Form::SRecords => {
                    line.push(piece.len() as u8 + 5);
                    line.extend(address);
                    line.extend(piece);
                    text.push_str(&format!("S3{}{:02X}\n", hex(&line), !sum(&line)));
                }
            }
        }
    }
    text.push_str(match form {
        Form::IntelHex => ":00000001FF\n",
        Form::SRecords => "S70500000000FA\n",
    });
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    fn read(text: &str) -> Memory {
        Memory::read(text.as_bytes(), 1 << 20).unwrap()
    }

    #[test]
    fn repair_formats_a_second_intel_hex_starts_at_base_zero() {
        let memory = read(":020000040800F2\n:00000001FF\n:0100C7000038\n:00000001FF\n");
        assert_eq!(memory.place(0), Some((0xc7, 3)));
        assert!(!memory.damaged);
        assert!(read(":020000040800F2\n:00000001FF\n:0100C7000038\n").damaged);
    }

    #[test]
    fn the_examples_of_the_manual_pages_are_read() {
        let memory = read(":0D00000048656C6C6F2C20576F726C640AA1\n:00000001FF\n");
        assert_eq!(memory.bytes, b"Hello, World\n");
        assert!(!memory.damaged);
        assert_eq!(memory.place(7), Some((7, 1)));
        for (start, end) in [
            ("S110000048656C6C6F2C20576F726C640A9D", "S9030000FC"),
            ("S21100000048656C6C6F2C20576F726C640A9C", "S804000000FB"),
            ("S3120000000048656C6C6F2C20576F726C640A9B", "S70500000000FA"),
        ] {
            let memory = read(&format!(
                "S00600004844521B\r\n{start}\r\nS5030001FB\r\n{end}\r\n"
            ));
            assert_eq!(memory.bytes, b"Hello, World\n", "{start}");
            assert!(!memory.damaged, "{start}");
            assert_eq!(memory.place(0), Some((0, 2)));
        }
    }

    #[test]
    fn bytes_stand_in_the_order_of_their_addresses() {
        for form in [Form::IntelHex, Form::SRecords] {
            let long: Vec<u8> = (0..40).collect();
            let text = written(
                form,
                &[
                    (0x0801_0000, b"second"),
                    (0x0800_FFF0, &long[..16]),
                    (0x20, b"a"),
                ],
            );
            let memory = read(&text);
            assert!(!memory.damaged);
            assert_eq!(memory.bytes[0], b'a');
            assert_eq!(memory.place(0).unwrap().0, 0x20);
            // A gap of FF, then the two parts without one.
            assert_eq!(memory.bytes[1..65], [0xFF; 64]);
            assert_eq!(memory.bytes[65..81], long[..16]);
            assert_eq!(&memory.bytes[81..], b"second");
            assert_eq!(memory.place(65).unwrap().0, 0x0800_FFF0);
            assert_eq!(memory.place(83).unwrap().0, 0x0801_0002);
        }
        // The base of 20 bits: an address goes round within its 64 KiB.
        let memory = read(
            ":020000021000EC\n:02FFFF004142 7D\n:00000001FF\n"
                .replace(' ', "")
                .as_str(),
        );
        assert_eq!(memory.place(0).unwrap().0, 0x1_0000);
        assert_eq!(memory.bytes[0], 0x42);
        assert_eq!(memory.place(65).unwrap().0, 0x1_FFFF);
    }

    #[test]
    fn a_damaged_file_is_said_to_be_damaged() {
        let whole = written(Form::SRecords, &[(0, &[7u8; 64])]);
        let broken = whole.replacen("07070707", "07070708", 1);
        assert!(read(&broken).damaged);
        // The line whose sum is wrong is left out as a whole.
        assert_eq!(read(&broken).bytes.len(), 48);
        // The end is missing, or a line that a count tells of.
        assert!(read(whole.rsplit_once("S7").unwrap().0).damaged);
        assert!(read("S1050000414274\nS5030002FA\nS9030000FC\n").damaged);
        // Two lines for one address, with the same bytes and with others.
        let same = "S1050000414277\nS1050000414277\nS9030000FC\n";
        assert!(!read(same).damaged);
        assert_eq!(read(same).bytes, b"AB");
        assert!(read("S1050000414277\nS1050000414376\nS9030000FC\n").damaged);
        // More than the limit allows.
        assert!(Memory::read(whole.as_bytes(), 20).unwrap().damaged);
    }

    #[test]
    fn remarks_and_a_table_of_symbols_can_stand_first() {
        let bytes = [7u8; 40];
        for form in [Form::IntelHex, Form::SRecords] {
            let text = written(form, &[(0x0800_0000, &bytes)]);
            for before in ["; made by a tool\n", "# one\n\n# two\n", "// x\r\n"] {
                let memory = read(&format!("{before}{text}"));
                assert_eq!(memory.bytes, bytes);
                assert!(!memory.damaged, "{before}");
            }
        }
        let records = written(Form::SRecords, &[(0, &bytes)]);
        let table = "$$ a.srec\n  _start $0\n  _end $28\n$$ \n";
        let memory = read(&format!("{table}{records}"));
        assert!(memory.bytes == bytes && !memory.damaged);
        // A table that goes on beyond the part that is looked at first.
        let long = format!("$$ a\n{}", "  name_of_one $1F\n".repeat(5_000));
        assert_eq!(form(long.as_bytes()), Some(Form::SRecords));
        assert!(Memory::read(long.as_bytes(), 1 << 20).is_some_and(|m| m.damaged));
        // Texts that begin in the same way and hold no record.
        for text in [
            "# a script\nset -e\n",
            "# only remarks\n# and more\n",
            "$$ a\nnot a table\nS00600004844521B\n",
            "$$\n$$\nplain\n",
            "$$\n",
            "; x\n:label\nmov a, b\n",
        ] {
            assert_eq!(super::form(text.as_bytes()), None, "{text}");
        }
        let many = "# x\n".repeat(100_000);
        assert_eq!(super::form(many.as_bytes()), None);
    }

    #[test]
    fn other_texts_are_neither() {
        for text in [
            "",
            ":",
            "S",
            "S1",
            ":0:\n* ^From.*\n",
            "S1 is the first road\n",
            ":00000001FE\n",
            "S9030000FD\n",
            "notes\n:00000001FF\n",
            ":ZZ\n",
        ] {
            assert_eq!(form(text.as_bytes()), None, "{text}");
        }
        assert_eq!(form(b":00000001FF"), Some(Form::IntelHex));
        assert_eq!(form(b"\r\n S9030000FC \r\n"), Some(Form::SRecords));
    }
}
