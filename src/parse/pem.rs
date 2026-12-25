//! PEM blocks (RFC 7468), wherever they appear in a text.
//!
//! A block can stand in a text in three ways, and each is read its own way.
//!
//! 1. Plain. A line that, without what wraps it, is exactly a BEGIN marker:
//!    a line of a `.pem` file or of a YAML block, the first line of a string
//!    of source code that runs over lines. What wraps a line is taken off it:
//!    indentation, CRLF line ends, quotes, brackets, commas, a joining
//!    operator beside a quote and a comment after it, a YAML list dash, and
//!    what stands before a marker. A mark that stands before the marker and
//!    before the line after it too (`// `, `# `, `REM `, `+` or `-` of a diff,
//!    `> ` of a mail) is taken off every line, and so is the number of the
//!    line where the numbers go on counting (`cat -n`). Line breaks written as
//!    `\n` are line breaks. Every base64 character on the lines up to the END marker is
//!    key text, a `+` alone on its line too: RFC 7468 lets a parser take lines
//!    of any length. The END marker ends the block wherever it stands on its
//!    line, and the next BEGIN marker may follow it at once. A block that lost
//!    its line breaks, or has spaces for them, is read on its one line.
//! 2. Pieces in strings. The BEGIN marker ends a line of a string of source
//!    code that ends on the same line: a quote follows its closing dashes,
//!    directly or after a line break written as `\n` (`"-----BEGIN X-----\n"
//!    +`), or the quote right before the marker opens a string that goes on
//!    after a written line break and ends on that line (a JSON value on one
//!    line). The text is built from string pieces, so only what stands inside
//!    the strings is key text, and the code around them adds nothing: a call,
//!    an assignment, a joining operator on its line or alone on its own line,
//!    a named line end, a comment, brackets. Such a marker alone is only
//!    quoted, in a sentence, a `grep` line or the constant of a parser, and it
//!    gives nothing. It starts a block when the text of the pieces after it
//!    begins like the thing that its label names (`start_of`), whatever the
//!    length of a piece, or when the two header lines of an encrypted key
//!    follow it. For a label that no reader of this tool knows, it takes a
//!    whole block with at least 64 characters of base64 text. When the pieces
//!    cannot be told apart from the code (base64 text of 16 characters or more
//!    that looks encoded outside the strings, a string that does not end on
//!    its line, an escape that is not read, a piece that is no PEM text, code
//!    between two pieces of a line that does more than join them, the END
//!    marker outside the strings), the block is not put together: it holds no
//!    data, and it says why.
//! 3. The net. A BEGIN marker and a later END marker of the same label, of
//!    which neither way made a block, are reported as one block that is not
//!    read when text between them begins like the thing that the label names
//!    (for a label of no reader: when at least 64 characters of base64 text
//!    stand there). The text around it is in a form this reader does not put
//!    together (`<br>` after each line, `%n`, `\x0a`, `&#10;`).
//!
//! The line given for a block is the line of the file: a line break written
//! as `\n` does not count.
//!
//! Each line is read once from left to right, so the time grows with the
//! length of the text, whatever the number of blocks or strings on a line.

use super::lineno::LineNumber;
use super::standin;
use crate::limits::Limits;
use base64::engine::general_purpose::{GeneralPurpose, GeneralPurposeConfig};
use base64::engine::DecodePaddingMode;
use base64::{alphabet, Engine};
use zeroize::Zeroizing;

/// Base64 that accepts input with or without padding.
const LENIENT: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new().with_decode_padding_mode(DecodePaddingMode::Indifferent),
);

/// As [`LENIENT`], for a text whose end is not known.
const RUN: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

/// The largest block body, in base64 characters, that is decoded.
const MAX_BODY_CHARS: usize = 32 * 1024 * 1024;

/// Why the text of a block written in string pieces was not put together.
pub const NOT_PUT_TOGETHER: &str =
    "the block is written in source code in a way this tool does not put together";

/// Why a block that only the net found was not read.
pub const FORM_NOT_READ: &str =
    "the text around the block is in a form this tool does not put together";

/// The length from which a run of base64 text is looked at: words of code and
/// of prose are shorter.
const EVIDENCE: usize = 16;

/// The base64 text between two markers of a label that no reader of this tool
/// knows, that makes them a block.
const NET_TEXT: usize = 64;

/// The labels whose body is a DER structure that this tool reads.
const DER_LABELS: [&str; 21] = [
    "ANY PRIVATE KEY",
    "CERTIFICATE",
    "CERTIFICATE REQUEST",
    "CMS",
    "DH PARAMETERS",
    "DSA PARAMETERS",
    "DSA PRIVATE KEY",
    "EC PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "NEW CERTIFICATE REQUEST",
    "PKCS #7 SIGNED DATA",
    "PKCS7",
    "PRIVATE KEY",
    "PUBLIC KEY",
    "RSA PRIVATE KEY",
    "RSA PUBLIC KEY",
    "TRUSTED CERTIFICATE",
    "X.509 CERTIFICATE",
    "X509 CERTIFICATE",
    "X509 CRL",
    "X9.42 DH PARAMETERS",
];

/// What the start of a body says about the label above it. A marker in quotes
/// is only a mention until the text after it begins like the thing that its
/// label names: a word, a hash or an alphabet does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Start {
    /// It begins like the thing that the label names
    Fits,
    /// It begins like something else
    Differs,
    /// The text is too short to tell
    Short,
    /// No reader of this tool knows the label
    NoReader,
}

/// Compare the start of a body, given as base64 text, with its label.
fn start_of(label: &str, text: &str) -> Start {
    let mut head = String::with_capacity(32);
    head.extend(
        text.chars()
            .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '/'))
            .take(32),
    );
    head.truncate(head.len() / 4 * 4);
    let head = Zeroizing::new(head);
    let bytes = Zeroizing::new(LENIENT.decode(head.as_bytes()).unwrap_or_default());
    let known = |start: &[u8]| {
        if bytes.starts_with(start) {
            Start::Fits
        } else if start.starts_with(&bytes) {
            Start::Short
        } else {
            Start::Differs
        }
    };
    match label {
        "OPENSSH PRIVATE KEY" => known(b"openssh-key-v1\0"),
        "AGE ENCRYPTED FILE" => known(b"age-encryption.org/"),
        "SSH SIGNATURE" => known(b"SSHSIG"),
        "EC PARAMETERS" if bytes.first() == Some(&0x06) => Start::Fits,
        "EC PARAMETERS" => der_start(&bytes),
        _ if DER_LABELS.contains(&label) => der_start(&bytes),
        _ if label.starts_with("PGP ") => packet_start(label, &bytes),
        _ => Start::NoReader,
    }
}

/// Whether bytes begin like a DER structure of this kind: a SEQUENCE whose
/// first member is a SEQUENCE, an INTEGER or an OBJECT IDENTIFIER. That holds
/// for every structure under the labels of `DER_LABELS`.
fn der_start(bytes: &[u8]) -> Start {
    let (tag, length) = (bytes.first(), bytes.get(1));
    if tag.is_some_and(|tag| *tag != 0x30) {
        return Start::Differs;
    }
    let header = match length {
        None => return Start::Short,
        Some(0x81..=0x84) => usize::from(length.copied().unwrap_or(0) & 0x7f).saturating_add(2),
        Some(0..=0x80) => 2,
        Some(_) => return Start::Differs,
    };
    match bytes.get(header) {
        None => Start::Short,
        Some(0x02 | 0x06 | 0x30) => Start::Fits,
        Some(_) => Start::Differs,
    }
}

/// Whether bytes begin like the first OpenPGP packet under a label (RFC 9580,
/// 4.2 and 6.2): a packet of the right type whose first byte is one that the
/// type has.
fn packet_start(label: &str, bytes: &[u8]) -> Start {
    let (Some(&first), Some(&second)) = (bytes.first(), bytes.get(1)) else {
        return Start::Short;
    };
    if first & 0x80 == 0 {
        return Start::Differs;
    }
    let (tag, body) = if first & 0x40 != 0 {
        let lengths = match second {
            192..=223 => 2,
            255 => 5,
            _ => 1,
        };
        (first & 0x3f, 1 + lengths)
    } else {
        let lengths = [1, 2, 4, 0].get(usize::from(first & 3)).copied();
        ((first >> 2) & 0x0f, 1 + lengths.unwrap_or(0))
    };
    let fits = match label {
        "PGP PUBLIC KEY BLOCK" => matches!(tag, 6 | 14),
        "PGP PRIVATE KEY BLOCK" => matches!(tag, 5 | 7),
        "PGP SIGNATURE" => tag == 2,
        _ => matches!(tag, 1..=4 | 8 | 11 | 18 | 20),
    };
    if !fits {
        return Start::Differs;
    }
    // The first byte of the body: the format of literal data (5.9), the
    // algorithm of compressed data (5.6), else the version of the packet.
    match (tag, bytes.get(body)) {
        (_, None) => Start::Short,
        (11, Some(b'b' | b't' | b'u' | b'm' | b'l'))
        | (8, Some(0..=3))
        | (18 | 20, Some(1 | 2))
        | (1..=7 | 14, Some(2..=6)) => Start::Fits,
        _ => Start::Differs,
    }
}

/// One PEM block.
#[derive(Debug)]
pub struct PemBlock {
    /// The label between `-----BEGIN ` and `-----`, in upper case
    pub label: String,
    /// The line of the BEGIN marker, starting at 1
    pub line: u32,
    /// Header fields between the BEGIN line and the body (`Proc-Type`,
    /// `DEK-Info`, `Version`, `Comment`), names in lower case
    pub headers: Vec<(String, String)>,
    /// The decoded body. Empty when the body is not valid base64, or when
    /// its text was not put together.
    pub data: Zeroizing<Vec<u8>>,
    /// Whether the body decoded
    pub decoded: bool,
    /// Whether the END marker was found
    pub closed: bool,
    /// Why the text of the block was not put together, when it was not. The
    /// block then holds no data, and nothing may be read from it.
    pub not_read: Option<&'static str>,
    /// What stands between the markers in the place of a key, when that is
    /// all: dots, a name in brackets, a variable of a template, the start of
    /// a key with a mark that the rest was left out, or nothing. It counts for
    /// a block that could not be read.
    pub stands_in: Option<&'static str>,
}

impl PemBlock {
    /// The value of a header field.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
}

/// What a scan for PEM blocks found.
#[derive(Debug, Default)]
pub struct PemScan {
    /// The blocks, in order
    pub blocks: Vec<PemBlock>,
    /// Set when a limit stopped the scan before the end of the text
    pub partly_read: bool,
}

/// Whether a text may hold a PEM block. A cheap check for readers to decide
/// whether a file is theirs.
#[must_use]
pub fn may_contain(text: &[u8]) -> bool {
    find(text, b"-----BEGIN ").is_some()
}

/// Find `needle` in `hay`. Every reader looks for its marks in every file, so
/// this looks at many places at once, for the first and the last byte of the
/// needle, and compares the rest only where both stand.
#[must_use]
pub fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    find_with(hay, needle, |_| 0, |a, b| a == b)
}

/// The same without regard to the case of ASCII letters.
#[must_use]
pub fn find_ignoring_case(hay: &[u8], needle: &[u8]) -> Option<usize> {
    // Both cases of a letter differ in this bit alone.
    let either = |byte: u8| u8::from(byte.is_ascii_alphabetic()) << 5;
    find_with(hay, needle, either, <[u8]>::eq_ignore_ascii_case)
}

/// How many places are looked at in one step.
const STEP: usize = 64;

/// `either` gives the bits of a byte of the needle that may differ.
fn find_with(
    hay: &[u8],
    needle: &[u8],
    either: impl Fn(u8) -> u8,
    same: impl Fn(&[u8], &[u8]) -> bool,
) -> Option<usize> {
    let (&first, &last) = (needle.first()?, needle.last()?);
    let (first_bits, last_bits) = (either(first), either(last));
    let (first, last) = (first | first_bits, last | last_bits);
    // The places at which the needle can begin, and beside each of them the
    // byte that would be its last one.
    let ends = hay.get(needle.len().checked_sub(1)?..)?;
    let starts = hay.get(..ends.len())?;
    let hit =
        |(start, end): (&u8, &u8)| (*start | first_bits == first) & (*end | last_bits == last);
    let mut from = 0usize;
    for (some, their_ends) in starts.chunks(STEP).zip(ends.chunks(STEP)) {
        // Without a way out of the middle, so that it is done in one go.
        let any = some
            .iter()
            .zip(their_ends)
            .fold(0u8, |any, pair| any | u8::from(hit(pair)));
        if any != 0 {
            for (index, pair) in some.iter().zip(their_ends).enumerate() {
                let at = from + index;
                if hit(pair) && same(hay.get(at..at + needle.len())?, needle) {
                    return Some(at);
                }
            }
        }
        from += STEP;
    }
    None
}

/// Decode base64 text, ignoring everything that is not a base64 character.
#[must_use]
pub fn decode_base64(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    decode_with(&LENIENT, text)
}

/// Decode base64 text that was cut out of a longer text. What stands behind
/// the value may have been taken for a part of it, so what is left over in
/// its last characters proves nothing.
#[must_use]
pub fn decode_base64_run(text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let whole = if text.len() % 4 == 1 {
        text.get(..text.len() - 1)?
    } else {
        text
    };
    decode_with(&RUN, whole)
}

fn decode_with(engine: &GeneralPurpose, text: &str) -> Option<Zeroizing<Vec<u8>>> {
    let mut clean = Zeroizing::new(String::with_capacity(text.len()));
    for c in text.chars() {
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' {
            clean.push(c);
        } else if c == '-' {
            // URL-safe alphabet, seen in keys copied from web tokens.
            clean.push('+');
        } else if c == '_' {
            clean.push('/');
        }
    }
    if clean.is_empty() {
        return None;
    }
    engine.decode(clean.as_bytes()).ok().map(Zeroizing::new)
}

/// Every PEM block of a text.
#[must_use]
pub fn scan(text: &[u8], limits: &Limits) -> PemScan {
    // Line breaks written as backslash-n inside a quoted string count as line
    // breaks, so a key stored in a JSON or environment file is read.
    let escaped = find(text, b"\\n").is_some() && may_contain(text);
    let mut reader = Reader {
        limits,
        escaped,
        out: PemScan::default(),
        open: None,
        net: None,
        made: Vec::new(),
        in_comment: false,
        line_no: 0,
        real: 0,
        order: Vec::new(),
        breaks: Breaks::default(),
        after_marker: None,
        full: false,
    };
    for raw in text.split(|b| *b == b'\n') {
        reader.raw_line(raw);
        if reader.full {
            break;
        }
    }
    reader.end()
}

/// A scan in progress.
struct Reader<'a> {
    limits: &'a Limits,
    /// Whether `\n` written in the text counts as a line break
    escaped: bool,
    out: PemScan,
    /// The block that is open, or the quoted marker that may start one
    open: Option<Open>,
    /// The last BEGIN marker, which the net watches
    net: Option<Net>,
    /// The lines at which a plain block or a block of pieces starts, in order
    made: Vec<u32>,
    /// Whether the last line of a block of pieces ended in a `/* */` comment
    in_comment: bool,
    /// The number of the last line read. A line break written as `\n` counts
    /// as a line here: this number tells the blocks apart and keeps their
    /// order.
    line_no: u32,
    /// The number of the last line read as the file has it. This is the line
    /// that is given for a block.
    real: u32,
    /// For each block given so far, the place that it has in the order
    order: Vec<u32>,
    /// The line breaks written as `\n` on the line that is read, counted from
    /// its start
    breaks: Breaks,
    /// Set when the next part of the line starts right after the string of a
    /// BEGIN marker: the call before that string, if there is one
    after_marker: Option<Option<String>>,
    /// Set when a limit stopped the scan
    full: bool,
}

impl Reader<'_> {
    /// One line of the text, as its real line breaks cut it. The line is read
    /// in parts, from left to right: a part ends where the way of reading
    /// changes (a marker outside the strings of a block of pieces).
    fn raw_line(&mut self, raw: &[u8]) {
        let first = self.line_no.saturating_add(1);
        self.real = self.real.saturating_add(1);
        if first as usize > self.limits.text_max_lines {
            self.stop();
            return;
        }
        self.breaks = Breaks::default();
        self.after_marker = None;
        match std::str::from_utf8(raw) {
            Ok(text) => {
                let mut from = 0usize;
                let mut again = false;
                while let Some(next) = self.part(text, from, first) {
                    // A part that ends where it started has changed the way
                    // of reading; a second one in a row would read nothing.
                    if self.full || (next <= from && again) {
                        break;
                    }
                    again = next <= from;
                    from = next.max(from);
                }
                self.net_line(text, first);
            }
            // A line that is not text starts nothing. In a block of pieces it
            // may hold a piece that cannot be read: the block is not put
            // together.
            Err(_) if self.in_pieces() => self.unsure(),
            Err(_) => self.plain_lines(raw, first),
        }
        let breaks = if self.escaped {
            written_breaks(raw, raw.len())
        } else {
            0
        };
        self.line_no = first.saturating_add(breaks);
        if self.line_no as usize > self.limits.text_max_lines {
            self.stop();
        }
    }

    /// One part of a line, from byte `from` on. `first` is the number of the
    /// line. Returns where the next part starts, or `None` when the line is
    /// read to its end.
    fn part(&mut self, text: &str, from: usize, first: u32) -> Option<usize> {
        if self.in_pieces() {
            return self.pieces_line(text, from, first);
        }
        if let Some(begin) = begin_at(text, from) {
            if let Some((quote, close)) = begin.string {
                // The marker ends a line of a string: pieces in strings. A
                // block that was open was never closed.
                self.close_open(false);
                let line = first.saturating_add(self.breaks_at(text, begin.at));
                let before = text.get(..begin.at).unwrap_or_default().trim_start();
                let comment = COMMENTS.into_iter().find(|mark| before.starts_with(mark));
                self.start_pieces(begin.label, line, quote, comment);
                // The rest of the marker's string is its first piece: the
                // written line break, and in a value on one line the body.
                let rest = Piece {
                    text: text.get(begin.end..close).unwrap_or_default(),
                    quote,
                    start: begin.end,
                    gap: "",
                };
                let line = first.saturating_add(self.breaks_at(text, begin.end));
                self.piece(&rest, line);
                // The code after this string joins it to the next piece.
                let call = call_name(text.get(..begin.at).unwrap_or_default());
                self.after_marker = Some(call.map(str::to_string));
                return (!self.full).then(|| close.saturating_add(quote.len_utf8()));
            }
            if let Some(end) = self.block_on_one_line(text, &begin, first) {
                return (!self.full).then_some(end);
            }
        }
        let line = first.saturating_add(self.breaks_at(text, from));
        self.plain_lines(text.as_bytes().get(from..).unwrap_or_default(), line);
        None
    }

    /// A whole block on one line, its line breaks lost or made into spaces, as
    /// in a variable of the environment: between its two markers stand only
    /// base64 text and white space, and the text begins like the thing that
    /// the label names. Returns where the block ends.
    fn block_on_one_line(&mut self, text: &str, begin: &Begin<'_>, first: u32) -> Option<usize> {
        let rest = text.get(begin.end..)?;
        let stop = rest.find("-----END ")?;
        let end = marker_at(text, begin.end.saturating_add(stop))?;
        let body = rest.get(..stop)?;
        let label = begin.label.to_ascii_uppercase();
        let plain = body
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"+/= \t\r".contains(&b));
        if !end.label.eq_ignore_ascii_case(&label)
            || !plain
            || start_of(&label, body) != Start::Fits
        {
            return None;
        }
        self.close_open(false);
        if self.out.blocks.len() >= self.limits.pem_max_blocks {
            self.stop();
            return Some(end.end);
        }
        let line = first.saturating_add(self.breaks_at(text, begin.at));
        let mut open = Open::new(&label, line, self.real, Form::Plain);
        open.note(body);
        open.push(body);
        self.made.push(line);
        self.give(line, open.finish(true));
        Some(end.end)
    }

    /// Add a block. `order` is its place among the blocks of the text.
    fn give(&mut self, order: u32, block: PemBlock) {
        self.order.push(order);
        self.out.blocks.push(block);
    }

    /// Lines read plain: a line of the text as its written line breaks cut
    /// it. `first` is the number of the first of them.
    fn plain_lines(&mut self, raw: &[u8], first: u32) {
        let owned: Zeroizing<Vec<u8>>;
        let bytes: &[u8] = if self.escaped && raw.contains(&b'\\') {
            owned = Zeroizing::new(unescape_newlines(raw));
            owned.as_slice()
        } else {
            raw
        };
        let mut line_no = first;
        for line in bytes.split(|b| *b == b'\n') {
            if line_no as usize > self.limits.text_max_lines {
                self.stop();
                return;
            }
            // A line that is not text ends nothing and starts nothing; a
            // block that was open stays open, and fails to decode later if
            // the bytes were part of it.
            let read = std::str::from_utf8(line);
            if let (Err(_), Some(open)) = (&read, self.open.as_mut()) {
                open.not_text = true;
            }
            if let Ok(line) = read {
                for part in between_blocks(line) {
                    self.plain_line(part, line_no);
                    if self.full {
                        return;
                    }
                }
            }
            line_no = line_no.saturating_add(1);
        }
    }

    /// One line read plain: a marker, a header, or a line of the body of a
    /// plain block.
    fn plain_line(&mut self, whole: &str, line_no: u32) {
        let line = match self.open.as_mut() {
            Some(open) if matches!(open.form, Form::Plain) => open.without_prefix(whole),
            _ => whole,
        };
        let raw = line.trim_matches(|c: char| c.is_whitespace());
        let wrapped = trim_wrapping(line);
        if let Some((label, body)) = begin_of_plain(wrapped) {
            // A BEGIN inside an open block: the open block was never closed.
            self.close_open(false);
            if self.out.blocks.len() >= self.limits.pem_max_blocks {
                self.stop();
                return;
            }
            let mut open = Open::new(label, line_no, self.real, Form::Plain);
            open.prefix = prefix_of(whole);
            open.lead = lead_of(whole);
            if !body.is_empty() {
                open.in_headers = false;
                open.note(body);
                open.push(body);
            }
            self.open = Some(open);
            self.made.push(line_no);
            return;
        }
        let Some(open) = self
            .open
            .as_mut()
            .filter(|open| matches!(open.form, Form::Plain))
        else {
            return;
        };
        if let Some(before) = before_end(line, &open.label) {
            // The END marker of the block, whatever stands behind it on the
            // line. Key text may stand before it.
            open.note(before);
            let text = trim_wrapping(before);
            if base64_text(text) && text.bytes().any(|b| b.is_ascii_alphanumeric()) {
                open.push(text);
            }
            self.close_open(true);
            return;
        }
        if marker(wrapped, "-----END ").is_some() {
            self.close_open(false);
            return;
        }
        if open.in_headers {
            // A header line is taken as it stands, so that a value in quotes
            // keeps them (`Comment: "a key"`).
            if !holds_marker(raw) {
                if let Some(field) = header_field(raw.trim_end_matches('\\').trim_end()) {
                    open.headers.push(field);
                    return;
                }
            }
            if wrapped.is_empty() {
                // A blank line ends the headers (RFC 1421).
                if !open.headers.is_empty() {
                    open.in_headers = false;
                }
                return;
            }
            if let Some(field) = header_field(wrapped) {
                open.headers.push(field);
                return;
            }
            open.in_headers = false;
        }
        if wrapped.len() == 5 && wrapped.starts_with('=') {
            // The CRC-24 line of OpenPGP armor: not part of the data.
            return;
        }
        open.note(raw);
        open.push(wrapped);
    }

    /// A part of a line of a block of pieces, from byte `from` on. Returns
    /// where the next part starts: at a marker outside the strings.
    fn pieces_line(&mut self, text: &str, from: usize, first: u32) -> Option<usize> {
        let Some((quote, label, comment)) = self.pieces_state() else {
            return Some(from);
        };
        // Code that is commented out, each line with the mark of the line of
        // the BEGIN marker: what stands behind the mark is read.
        let from = match comment {
            Some(mark) if from == 0 => {
                let code = text.trim_start();
                let mark = if code.starts_with(mark) {
                    mark.len()
                } else {
                    0
                };
                text.len().saturating_sub(code.len()).saturating_add(mark)
            }
            _ => from,
        };
        let rest = text.get(from..).unwrap_or_default();
        let tokens = tokenize(rest, quote, &label, self.in_comment);
        // The code before the first piece of a line is how the line starts;
        // after the string of a BEGIN marker, or after a piece, it has to
        // join two pieces.
        let (mut call, mut between) = match self.after_marker.take() {
            Some(call) => (call, true),
            None => (None, false),
        };
        // The pieces and the base64 text outside them, in the order in which
        // they stand: such text says that the code around the strings is not
        // understood, for the block that is open where it stands.
        let mut stray = tokens.stray.iter().copied().peekable();
        for piece in &tokens.pieces {
            while stray.next_if(|&at| at < piece.start).is_some() {
                self.unsure();
            }
            if !between {
                call = call_name(piece.gap).map(str::to_string);
                between = true;
            } else if !joins(piece.gap, call.as_deref()) {
                self.unsure();
            }
            let at = from.saturating_add(piece.start);
            let line = first.saturating_add(self.breaks_at(text, at));
            self.piece(piece, line);
            if self.full {
                return None;
            }
        }
        if stray.next().is_some() || tokens.open_string {
            self.unsure();
        }
        match tokens.stop {
            // A BEGIN marker outside the strings: the block that is open was
            // never closed, and the next part starts at the marker.
            Some(m) if m.begin => {
                self.close_open(false);
                Some(from.saturating_add(m.at))
            }
            // The END marker of the block outside its strings ends it, and
            // says that the code around the strings is not understood.
            Some(m) => {
                self.unsure();
                self.close_open(true);
                Some(from.saturating_add(m.end))
            }
            None => {
                if self.in_pieces() {
                    self.in_comment = tokens.in_comment;
                }
                None
            }
        }
    }

    /// One string piece: its lines of PEM text. `line` is the number of the
    /// line where it starts.
    fn piece(&mut self, piece: &Piece<'_>, line: u32) {
        let read = piece_lines(piece.text, |text, breaks| {
            self.line_of_pieces(text, line.saturating_add(breaks), piece.quote);
        });
        if !read {
            self.unsure();
        }
    }

    /// One line of PEM text from a string piece in `quote`.
    fn line_of_pieces(&mut self, text: &str, line_no: u32, quote: char) {
        if self.full {
            return;
        }
        // White space around a line of PEM text is no part of it (a JSON
        // value with its lines indented).
        let text = text.trim_matches(|c: char| c.is_whitespace());
        if let Some(label) = marker(text, "-----BEGIN ") {
            let comment = self.pieces_state().and_then(|(_, _, comment)| comment);
            self.close_open(false);
            self.start_pieces(label, line_no, quote, comment);
            return;
        }
        let Some(open) = self.open.as_mut() else {
            // A piece outside a block is code.
            return;
        };
        let Form::Pieces(state) = &mut open.form else {
            return;
        };
        if let Some(label) = marker(text, "-----END ") {
            // For a label that no reader knows, a whole block with enough
            // text is the evidence.
            let complete = label.eq_ignore_ascii_case(&open.label)
                && (state.evidence
                    || (state.text >= NET_TEXT
                        && start_of(&open.label, &open.body) == Start::NoReader));
            if complete {
                self.evidence();
            }
            // Without evidence the marker was only quoted, and gives nothing.
            self.close_open(complete);
            return;
        }
        if text.is_empty() {
            // A blank line ends the headers (RFC 1421).
            if open.in_headers && !open.headers.is_empty() {
                open.in_headers = false;
            }
            return;
        }
        if open.in_headers {
            if let Some(field) = header_field(text) {
                // The two lines of a key under the old encryption of OpenSSL
                // (RFC 1421, 4.6.1.1 and 4.6.1.3) say that this is one.
                let encrypted = (field.0 == "proc-type" && field.1.contains("ENCRYPTED"))
                    || (field.0 == "dek-info" && field.1.contains(','));
                open.headers.push(field);
                if encrypted {
                    self.evidence();
                }
                return;
            }
            open.in_headers = false;
        }
        if text.len() == 5 && text.starts_with('=') {
            // The CRC-24 line of OpenPGP armor: not part of the data.
            return;
        }
        // A short piece in another quote than the block's may be part of a
        // comment: only a whole line of base64 text is taken from it.
        let long = text.len() >= EVIDENCE;
        if base64_text(text) && (state.quote == quote || long) {
            state.text = state.text.saturating_add(text.len());
            let waiting = !state.evidence;
            open.note(text);
            open.push(text);
            if waiting {
                match start_of(&open.label, &open.body) {
                    Start::Fits => self.evidence(),
                    // Words, a hash, an alphabet: the marker was only quoted.
                    Start::Differs => self.open = None,
                    Start::Short | Start::NoReader => {}
                }
            }
            return;
        }
        // Text that is no PEM text. Before any evidence the marker was only
        // quoted; after it, the pieces are not understood.
        if state.evidence {
            state.other_text = true;
            open.note(text);
        } else {
            self.open = None;
        }
    }

    /// Starts a block of pieces at a marker that ends a string in `quote`.
    /// It is a candidate until its evidence comes.
    fn start_pieces(
        &mut self,
        label: &str,
        line_no: u32,
        quote: char,
        comment: Option<&'static str>,
    ) {
        if self.out.blocks.len() >= self.limits.pem_max_blocks {
            self.stop();
            return;
        }
        let state = Pieces {
            quote,
            comment,
            evidence: false,
            text: 0,
            unsure: false,
            other_text: false,
        };
        self.open = Some(Open::new(label, line_no, self.real, Form::Pieces(state)));
        self.in_comment = false;
    }

    /// The block of pieces that is open has its evidence: it is a block.
    fn evidence(&mut self) {
        if let Some(Open {
            line,
            form: Form::Pieces(state),
            ..
        }) = self.open.as_mut()
        {
            if !state.evidence {
                state.evidence = true;
                self.made.push(*line);
            }
        }
    }

    /// The pieces of the block that is open cannot be told apart from the
    /// code around them.
    fn unsure(&mut self) {
        if let Some(Open {
            form: Form::Pieces(state),
            ..
        }) = self.open.as_mut()
        {
            state.unsure = true;
        }
    }

    /// Whether a block of pieces, or a quoted marker, is open.
    fn in_pieces(&self) -> bool {
        matches!(
            self.open,
            Some(Open {
                form: Form::Pieces(_),
                ..
            })
        )
    }

    /// The quote, the label and the comment mark of the block of pieces that
    /// is open.
    fn pieces_state(&self) -> Option<(char, String, Option<&'static str>)> {
        match &self.open {
            Some(Open {
                label,
                form: Form::Pieces(state),
                ..
            }) => Some((state.quote, label.clone(), state.comment)),
            _ => None,
        }
    }

    /// Ends the block that is open. A quoted marker without evidence gives
    /// nothing.
    fn close_open(&mut self, closed: bool) {
        let Some(open) = self.open.take() else {
            return;
        };
        if let Form::Pieces(state) = &open.form {
            if !state.evidence {
                return;
            }
        }
        let order = open.line;
        self.give(order, open.finish(closed));
    }

    /// The net, on one line: markers and the base64 text between them.
    fn net_line(&mut self, text: &str, first: u32) {
        let mut from = 0usize;
        let mut breaks = Breaks::default();
        for m in markers(text) {
            if let Some(net) = self.net.as_mut() {
                net.watch(text.get(from..m.at).unwrap_or_default());
            }
            from = m.end;
            if m.begin {
                let written = if self.escaped {
                    breaks.before(text.as_bytes(), m.at)
                } else {
                    0
                };
                let line = first.saturating_add(written);
                self.net = Some(Net {
                    label: m.label.to_ascii_uppercase(),
                    line,
                    real: self.real,
                    text: 0,
                    fits: false,
                    dots: false,
                    most: 0,
                });
                continue;
            }
            let ends = self
                .net
                .as_ref()
                .is_some_and(|net| m.label.eq_ignore_ascii_case(&net.label));
            if !ends {
                continue;
            }
            if let Some(net) = self.net.take() {
                // Text that begins like the thing its label names is evidence
                // at any length: an Ed25519 key has 60 characters.
                let whole = net.text >= NET_TEXT && start_of(&net.label, "") == Start::NoReader;
                if (net.fits || whole) && self.made.binary_search(&net.line).is_err() {
                    self.push_net(net);
                    if self.full {
                        return;
                    }
                }
            }
        }
        if let Some(net) = self.net.as_mut() {
            net.watch(text.get(from..).unwrap_or_default());
        }
    }

    /// A block that only the net found: reported, and not read.
    fn push_net(&mut self, net: Net) {
        if self.out.blocks.len() >= self.limits.pem_max_blocks {
            self.stop();
            return;
        }
        let block = PemBlock {
            label: net.label,
            line: net.real,
            headers: Vec::new(),
            data: Zeroizing::new(Vec::new()),
            decoded: false,
            closed: true,
            not_read: Some(FORM_NOT_READ),
            stands_in: (net.dots && net.text <= net.most).then_some(standin::EXCERPT),
        };
        self.give(net.line, block);
    }

    /// The number of line breaks written as `\n` before byte `at` of the line
    /// that is read, when they count as line breaks. The places asked for
    /// grow from the start of the line to its end.
    fn breaks_at(&mut self, text: &str, at: usize) -> u32 {
        if self.escaped {
            self.breaks.before(text.as_bytes(), at)
        } else {
            0
        }
    }

    fn stop(&mut self) {
        self.out.partly_read = true;
        self.full = true;
    }

    /// The end of the text. The net reports a block when it comes to the END
    /// marker, after blocks that start later: the blocks are given in the
    /// order of their lines.
    fn end(mut self) -> PemScan {
        self.close_open(false);
        let mut blocks: Vec<(u32, PemBlock)> = self
            .order
            .into_iter()
            .zip(std::mem::take(&mut self.out.blocks))
            .collect();
        blocks.sort_by_key(|(order, _)| *order);
        self.out.blocks = blocks.into_iter().map(|(_, block)| block).collect();
        self.out
    }
}

/// A block that is open.
struct Open {
    label: String,
    /// Its place among the blocks of the text
    line: u32,
    /// The line of the file where it starts
    real: u32,
    /// What stands before the BEGIN marker on its line and may stand before
    /// every line of the block: the mark of a comment, of a change in a diff
    /// or of a quoted mail. Kept while the lines have it.
    prefix: Option<String>,
    /// What stands before the BEGIN marker on its line, whatever it is: a
    /// number in it is that of the line when the next line goes on counting
    lead: Zeroizing<String>,
    number: Option<LineNumber>,
    /// Another number stands before a line than the one that comes next:
    /// lines are missing, or do not belong to the block
    miscounted: bool,
    headers: Vec<(String, String)>,
    body: Zeroizing<String>,
    /// The lines between the markers as they stand there, without header
    /// fields: the start of them, as far as a placeholder may go
    lines: Zeroizing<String>,
    /// Whether a line between the markers is no text
    not_text: bool,
    in_headers: bool,
    oversize: bool,
    form: Form,
}

/// How an open block stands in the text.
enum Form {
    /// Plain lines
    Plain,
    /// String pieces of source code
    Pieces(Pieces),
}

/// What is known of a block of pieces.
struct Pieces {
    /// The quote that ended the string of the BEGIN marker
    quote: char,
    /// The mark of the comment in which the BEGIN marker stands: the lines
    /// that follow may be commented out in the same way
    comment: Option<&'static str>,
    /// Whether the evidence that this is a block came: its text begins like
    /// the thing that its label names
    evidence: bool,
    /// The base64 text read from the pieces, in characters
    text: usize,
    /// Whether a line could not be read as pieces and code
    unsure: bool,
    /// Whether a piece is no PEM text
    other_text: bool,
}

impl Open {
    fn new(label: &str, line: u32, real: u32, form: Form) -> Self {
        Open {
            label: label.to_ascii_uppercase(),
            line,
            real,
            prefix: None,
            lead: Zeroizing::new(String::new()),
            number: None,
            miscounted: false,
            headers: Vec::new(),
            body: Zeroizing::new(String::new()),
            lines: Zeroizing::new(String::new()),
            not_text: false,
            in_headers: true,
            oversize: false,
            form,
        }
    }

    /// A line of the block without what stood before the BEGIN marker. Only a
    /// prefix that the first line after the marker has too counts: `+` and
    /// `/` are base64 characters, and a line may start with them. The digits
    /// of a number are base64 characters too: it counts when the first line
    /// after the marker has the number that comes next.
    fn without_prefix<'t>(&mut self, line: &'t str) -> &'t str {
        if self.number.is_some() {
            return self.without_number(line);
        }
        if let Some(prefix) = &self.prefix {
            let text = line.trim_start();
            if let Some(rest) = text.strip_prefix(prefix.as_str()) {
                return rest;
            }
            if text.trim_end() == prefix.trim_end() {
                return "";
            }
        }
        if self.in_headers && self.headers.is_empty() && self.body.is_empty() {
            self.prefix = None;
            self.number = LineNumber::before(self.lead.as_bytes(), line.as_bytes(), 1, 10);
            if self.number.is_some() {
                return self.without_number(line);
            }
        }
        line
    }

    /// A line of a listing without its number. A line that has none goes on
    /// with the one before it.
    fn without_number<'t>(&mut self, line: &'t str) -> &'t str {
        let Some(number) = self.number.as_mut() else {
            return line;
        };
        let at = number.skip(line.as_bytes());
        if at.is_none() {
            self.miscounted |= number.behind(line.as_bytes()).is_some();
        }
        line.get(at.unwrap_or(0)..).unwrap_or(line)
    }

    /// Adds a line of base64 text to the body.
    fn push(&mut self, text: &str) {
        if self.body.len().saturating_add(text.len()) > MAX_BODY_CHARS {
            self.oversize = true;
            return;
        }
        self.body.push_str(text);
    }

    /// Keeps a line as it stands, for the question whether a placeholder
    /// stands there. More than one can have is not kept.
    fn note(&mut self, line: &str) {
        if self.lines.len() <= standin::MAX_TEXT {
            let room = standin::MAX_TEXT.saturating_add(1);
            let end = (0..=line.len().min(room))
                .rev()
                .find(|at| line.is_char_boundary(*at));
            self.lines
                .push_str(line.get(..end.unwrap_or(0)).unwrap_or_default());
            self.lines.push('\n');
        }
    }

    /// What stands between the markers when no key does. `apart` says that
    /// the code around the pieces of the block is not understood.
    fn stands_in(&self, closed: bool, apart: bool) -> Option<&'static str> {
        let whole = closed && !apart && !self.not_text && !self.oversize && !self.miscounted;
        // Text of a key that was not kept as a line would look like nothing.
        let kept = self.body.is_empty() || !self.lines.trim().is_empty();
        (whole && kept)
            .then(|| standin::stands_in(&self.label, &self.lines))
            .flatten()
    }

    fn finish(self, closed: bool) -> PemBlock {
        let (apart, other_text) = match &self.form {
            Form::Pieces(state) => (state.unsure, state.other_text),
            Form::Plain => (false, false),
        };
        let unsure = apart || other_text;
        let stands_in = self.stands_in(closed, apart);
        let decoded = if self.oversize || unsure || self.miscounted {
            None
        } else {
            decode_base64(&self.body)
        };
        PemBlock {
            label: self.label,
            line: self.real,
            headers: self.headers,
            decoded: decoded.is_some(),
            data: decoded.unwrap_or_else(|| Zeroizing::new(Vec::new())),
            closed,
            not_read: if self.miscounted {
                Some(FORM_NOT_READ)
            } else {
                unsure.then_some(NOT_PUT_TOGETHER)
            },
            stands_in,
        }
    }
}

/// The last BEGIN marker, as the net watches it.
struct Net {
    label: String,
    /// Its place among the blocks of the text
    line: u32,
    /// The line of the file where it stands
    real: u32,
    /// The base64 text since the marker, in characters
    text: usize,
    /// Whether some of that text begins like the thing that the label names,
    /// or a line of a key under the old encryption of OpenSSL stands there
    fits: bool,
    /// Whether dots between the markers say that something was left out
    dots: bool,
    /// The most text that the start of a key has beside such dots
    most: usize,
}

impl Net {
    /// Look at text that follows the marker.
    fn watch(&mut self, text: &str) {
        self.fits |= text.contains("Proc-Type: 4,ENCRYPTED") || text.contains("DEK-Info: ");
        self.dots |= standin::dots_in(text);
        let mut from = None;
        for (at, b) in text.bytes().chain(std::iter::once(b' ')).enumerate() {
            if b.is_ascii_alphanumeric() || b == b'+' || b == b'/' {
                from.get_or_insert(at);
                continue;
            }
            let Some(run) = from.take().and_then(|start| text.get(start..at)) else {
                continue;
            };
            if run.len() < EVIDENCE {
                continue;
            }
            self.text = self.text.saturating_add(run.len());
            // The end of an escape may stand before the text: `%nMIIB`,
            // `\x0aMIIB`, `\u000aMIIB`.
            if self.most == 0 {
                self.most = standin::most_of(&self.label, run);
            }
            self.fits = self.fits
                || (0..=5).any(|skip| {
                    run.get(skip..)
                        .is_some_and(|text| start_of(&self.label, text) == Start::Fits)
                });
        }
    }
}

/// A BEGIN or END marker on a line.
struct Marker<'a> {
    /// Where it starts and where it ends
    at: usize,
    end: usize,
    begin: bool,
    label: &'a str,
}

/// Every BEGIN and END marker of a line, in order, wherever it stands.
fn markers(text: &str) -> Vec<Marker<'_>> {
    let mut out = Vec::new();
    let mut search = 0usize;
    while let Some(found) = text.get(search..).and_then(|rest| rest.find("-----")) {
        let at = search.saturating_add(found);
        match marker_at(text, at) {
            Some(m) => {
                search = m.end;
                out.push(m);
            }
            None => search = at.saturating_add(1),
        }
    }
    out
}

/// The BEGIN or END marker that starts at byte `at` of a line, if one does.
fn marker_at(text: &str, at: usize) -> Option<Marker<'_>> {
    let tail = text.get(at..)?;
    let (start, begin) = if tail.starts_with("-----BEGIN ") {
        ("-----BEGIN ", true)
    } else if tail.starts_with("-----END ") {
        ("-----END ", false)
    } else {
        return None;
    };
    let (label, end) = label_and_end(text, at.saturating_add(start.len()))?;
    Some(Marker {
        at,
        end,
        begin,
        label,
    })
}

/// The longest label, in characters.
const MAX_LABEL: usize = 64;

/// The label of a marker whose label starts at byte `at`, after
/// `-----BEGIN ` or `-----END `, and where the marker ends. The closing
/// dashes are looked for no further than the longest label.
fn label_and_end(text: &str, at: usize) -> Option<(&str, usize)> {
    let rest = text.get(at..)?;
    let window = rest
        .as_bytes()
        .get(..rest.len().min(MAX_LABEL.saturating_add(5)))?;
    let close = find(window, b"-----")?;
    let label = rest.get(..close)?;
    is_label(label).then_some((label, at.saturating_add(close).saturating_add(5)))
}

/// A BEGIN marker, with the string of source code it ends a line of.
struct Begin<'a> {
    at: usize,
    /// Where its closing dashes end
    end: usize,
    label: &'a str,
    /// When the marker ends a line of a string that ends on this line: the
    /// quote of the string, and where its closing quote stands
    string: Option<(char, usize)>,
}

/// The first BEGIN marker of a line at byte `from` or after it.
///
/// It ends a line of a string of source code when a quote follows its
/// closing dashes, directly or after line breaks written as `\n` or `\r`
/// (`"-----BEGIN X-----\n" +`), or when the quote right before it opens a
/// string that goes on after a written line break and ends on this line
/// (`"-----BEGIN X-----\nMIIB...\n" +`, a JSON value on one line).
fn begin_at(text: &str, from: usize) -> Option<Begin<'_>> {
    let mut search = from;
    let m = loop {
        let found = text.get(search..)?.find("-----BEGIN ")?;
        let at = search.saturating_add(found);
        match marker_at(text, at) {
            Some(m) => break m,
            None => search = at.saturating_add(1),
        }
    };
    let rest = text.get(m.end..).unwrap_or_default();
    let mut after = rest;
    let mut broken = false;
    loop {
        if let Some(next) = after.strip_prefix("\\n") {
            broken = true;
            after = next;
        } else if let Some(next) = after.strip_prefix("\\r") {
            after = next;
        } else {
            break;
        }
    }
    let skipped = rest.len().saturating_sub(after.len());
    let string = match after.chars().next().filter(|c| QUOTES.contains(c)) {
        Some(quote) => Some((quote, m.end.saturating_add(skipped))),
        None if broken => opening_quote(text, m.at).and_then(|quote| {
            closing_quote(rest, quote).map(|close| (quote, m.end.saturating_add(close)))
        }),
        None => None,
    };
    Some(Begin {
        at: m.at,
        end: m.end,
        label: m.label,
        string,
    })
}

/// The quote right before byte `at` of a line, when no backslash escapes it.
fn opening_quote(text: &str, at: usize) -> Option<char> {
    let before = text.get(..at)?;
    let quote = before.chars().next_back().filter(|c| QUOTES.contains(c))?;
    let slashes = before
        .get(..before.len().saturating_sub(quote.len_utf8()))?
        .bytes()
        .rev()
        .take_while(|&b| b == b'\\')
        .count();
    (slashes % 2 == 0).then_some(quote)
}

/// Where the first `quote` of `text` stands that no backslash escapes.
fn closing_quote(text: &str, quote: char) -> Option<usize> {
    let mut chars = text.char_indices();
    while let Some((at, c)) = chars.next() {
        if c == '\\' {
            chars.next();
        } else if c == quote {
            return Some(at);
        }
    }
    None
}

/// The label of a BEGIN or END line, when `line` is one: the marker and
/// nothing else.
fn marker<'a>(line: &'a str, start: &str) -> Option<&'a str> {
    line.strip_prefix(start)?
        .strip_suffix("-----")
        .filter(|label| is_label(label))
}

/// The BEGIN marker of a plain block and the key text behind it on its line.
/// The marker stands alone, or the first line of the body follows it at once
/// and begins like the thing that the label names.
fn begin_of_plain(line: &str) -> Option<(&str, &str)> {
    if let Some(label) = marker(line, "-----BEGIN ") {
        return Some((label, ""));
    }
    let begin = marker_at(line, 0).filter(|m| m.begin)?;
    let body = line.get(begin.end..)?.trim();
    let label = begin.label.to_ascii_uppercase();
    (base64_text(body) && start_of(&label, body) == Start::Fits).then_some((begin.label, body))
}

/// What stands before a BEGIN marker on its line and may stand before every
/// line of the block: `// `, `# `, `REM `, `+`, `-`, `> `.
fn prefix_of(line: &str) -> Option<String> {
    let line = line.trim_start();
    let before = line.get(..line.find("-----BEGIN ")?)?;
    let usable = !before.trim().is_empty() && before.len() <= 16 && !before.contains(QUOTES);
    usable.then(|| before.to_string())
}

/// The longest text before a BEGIN marker in which a number is looked for.
const MAX_LEAD: usize = 128;

/// What stands before a BEGIN marker on its line, when a number may be in it.
fn lead_of(line: &str) -> Zeroizing<String> {
    let before = line
        .find("-----BEGIN ")
        .and_then(|at| line.get(..at))
        .filter(|lead| lead.len() <= MAX_LEAD && lead.bytes().any(|b| b.is_ascii_digit()));
    Zeroizing::new(before.unwrap_or_default().to_string())
}

/// What stands on a line before the END marker of `label`, when the line has
/// that marker.
fn before_end<'a>(line: &'a str, label: &str) -> Option<&'a str> {
    let mut search = 0usize;
    while let Some(found) = line.get(search..).and_then(|rest| rest.find("-----END ")) {
        let at = search.saturating_add(found);
        if marker_at(line, at).is_some_and(|m| m.label.eq_ignore_ascii_case(label)) {
            return line.get(..at);
        }
        search = at.saturating_add(1);
    }
    None
}

/// The parts of a line in which one block follows another without a line
/// break, as when a file that does not end in one is put before another:
/// `-----END CERTIFICATE----------BEGIN CERTIFICATE-----`.
fn between_blocks(line: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut from, mut search) = (0usize, 0usize);
    while let Some(found) = line.get(search..).and_then(|rest| rest.find("-----END ")) {
        let at = search.saturating_add(found);
        let Some(end) = marker_at(line, at) else {
            search = at.saturating_add(1);
            continue;
        };
        search = end.end;
        let next = line.get(end.end..).unwrap_or_default().trim_start();
        if next.starts_with("-----BEGIN ") {
            out.extend(line.get(from..end.end));
            from = end.end;
        }
    }
    out.extend(line.get(from..));
    out
}

/// Whether `label` can stand between `-----BEGIN ` and `-----`.
fn is_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= MAX_LABEL
        && !label.contains("-----")
        && label
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '-' | '.' | '#' | '_'))
}

/// Whether a line holds the start of a BEGIN or END marker anywhere.
fn holds_marker(line: &str) -> bool {
    line.contains("-----BEGIN ") || line.contains("-----END ")
}

/// A `Name: value` header line. Base64 lines never contain `:`, so a line
/// with a colon before any space is a header. A name followed by two colons
/// is a path in source code (`std::cout`), not a header.
fn header_field(line: &str) -> Option<(String, String)> {
    let (name, value) = line.split_once(':')?;
    if name.is_empty()
        || name.len() > 40
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        || value.starts_with(':')
    {
        return None;
    }
    Some((name.to_ascii_lowercase(), value.trim().to_string()))
}

/// Whether a line is base64 text: letters, digits, `+` and `/`, then at
/// most two `=`. The padding alone is base64 text too, since source code
/// may cut the text anywhere.
fn base64_text(line: &str) -> bool {
    let data = line.trim_end_matches('=');
    let padding = line.len().saturating_sub(data.len());
    padding <= 2
        && !line.is_empty()
        && data
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/')
}

/// Whether base64 text looks encoded rather than like a word or a name: it
/// holds a digit, a `+`, a `/` or padding (`=`), or it is 40 characters or
/// more. The usual lines of a PEM body (64 characters) always pass.
fn looks_encoded(text: &str) -> bool {
    text.len() >= 40
        || text
            .bytes()
            .any(|b| b.is_ascii_digit() || matches!(b, b'+' | b'/' | b'='))
}

/// A running count of the line breaks written as `\n` on a line, counted as
/// `unescape_newlines` makes them.
#[derive(Default)]
struct Breaks {
    /// The byte up to which the line is counted
    at: usize,
    count: u32,
}

impl Breaks {
    /// The number of written line breaks before byte `end`. Each call asks
    /// for a place at or after the place of the call before.
    fn before(&mut self, raw: &[u8], end: usize) -> u32 {
        while self.at < end {
            match (raw.get(self.at), raw.get(self.at.saturating_add(1))) {
                (Some(b'\\'), Some(b'n')) => {
                    self.count = self.count.saturating_add(1);
                    self.at = self.at.saturating_add(2);
                }
                (Some(b'\\'), Some(b'r')) => self.at = self.at.saturating_add(2),
                (Some(_), _) => self.at = self.at.saturating_add(1),
                (None, _) => break,
            }
        }
        self.count
    }
}

/// The number of line breaks written as `\n` in `raw` before byte `end`.
fn written_breaks(raw: &[u8], end: usize) -> u32 {
    Breaks::default().before(raw, end)
}

/// The marks that comment out one line of source code.
const COMMENTS: [&str; 5] = ["//", "#", "--", ";", "*"];

/// The quotes of a string in source code.
const QUOTES: [char; 3] = ['"', '\'', '`'];

/// Operators that join quoted pieces of text in source code, the longer
/// before the shorter they begin with.
const JOINING: [&str; 6] = ["||", "++", "..", "+", ".", "&"];

/// A string piece on a line of source code.
struct Piece<'a> {
    /// What stands between the quotes, escapes as written
    text: &'a str,
    /// The quote of the string
    quote: char,
    /// Where the text starts on the line
    start: usize,
    /// The code before the piece: from the piece before it on the line, or
    /// from the start of the part of the line that is read
    gap: &'a str,
}

/// The name of the last call in `code` (`append` in `sb.append(`), if it
/// holds one.
fn call_name(code: &str) -> Option<&str> {
    let before = code.get(..code.rfind('(')?)?;
    let name = before.trim_end_matches(|c: char| c.is_ascii_alphanumeric() || c == '_');
    let name = before.get(name.len()..)?;
    (!name.is_empty()).then_some(name)
}

/// Whether the code between two pieces of one line only joins them: no end
/// of a statement (`;`, `&&`, `?`, a `:` that is not `::`) and no call but
/// one of `call`, the call before the first piece of the line (`.append("a")
/// .append("b")`). A piece of another statement, or text that a call makes
/// when the program runs, is no part of the key.
fn joins(gap: &str, call: Option<&str>) -> bool {
    if gap.contains(';') || gap.contains("&&") || gap.contains('?') {
        return false;
    }
    if gap.replace("::", "").contains(':') {
        return false;
    }
    let mut rest = gap;
    while let Some(at) = rest.find('(') {
        let name = call_name(rest.get(..=at).unwrap_or_default());
        if name.is_some() && name != call {
            return false;
        }
        rest = rest.get(at.saturating_add(1)..).unwrap_or_default();
    }
    true
}

/// What a part of a line of a block of pieces holds.
struct Tokens<'a> {
    /// The strings that end on the line, in order
    pieces: Vec<Piece<'a>>,
    /// Where each run of base64 text of 16 characters or more that looks
    /// encoded starts, when it stands in no piece: in code, in a comment, or
    /// in a string that does not end on the line
    stray: Vec<usize>,
    /// A string in the quote of the block does not end on the line
    open_string: bool,
    /// The marker outside the pieces where the part ends: a BEGIN marker, or
    /// the END marker of the block's label
    stop: Option<Marker<'a>>,
    /// The line ends inside a `/* */` comment
    in_comment: bool,
}

/// Where the reading of a line of a block of pieces stands.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Place {
    /// In code, where a string or a comment may start
    Code,
    /// In a `/* */` comment
    Block,
    /// In a comment or a string that runs to the end of the line
    Rest,
}

/// The strings of a part of a line of a block of pieces, up to the first
/// marker that stands outside them. A string runs from a quote to the next
/// same quote that no backslash escapes, and it ends on its line: one rule
/// for every language. A comment (`//`, `/* */` over one line or more, `#`
/// or `--` at the start or after white space) holds no string. A string that
/// does not end on its line holds no piece: in the quote of the block it is
/// not understood, and in another quote it may be a comment (`'` starts one
/// in Visual Basic). What stands in no piece is never key text, and base64
/// text there is kept as stray. `quote` and `label` are those of the block;
/// `in_comment` says whether the line starts inside a `/* */` comment.
fn tokenize<'a>(line: &'a str, quote: char, label: &str, in_comment: bool) -> Tokens<'a> {
    let mut out = Tokens {
        pieces: Vec::new(),
        stray: Vec::new(),
        open_string: false,
        stop: None,
        in_comment: false,
    };
    let mut place = if in_comment {
        Place::Block
    } else {
        Place::Code
    };
    let mut run: Option<usize> = None;
    let mut after_space = true;
    let mut at = 0usize;
    // Where the code before the next piece starts.
    let mut gap = 0usize;
    while let Some(c) = line.get(at..).and_then(|rest| rest.chars().next()) {
        let width = c.len_utf8();
        let next = line
            .get(at.saturating_add(width)..)
            .and_then(|rest| rest.chars().next());
        if c == '-' {
            let stop =
                marker_at(line, at).filter(|m| m.begin || m.label.eq_ignore_ascii_case(label));
            if stop.is_some() {
                end_run(&mut run, at, line, &mut out.stray);
                out.stop = stop;
                return out;
            }
        }
        match place {
            Place::Code if QUOTES.contains(&c) => {
                end_run(&mut run, at, line, &mut out.stray);
                let start = at.saturating_add(width);
                let rest = line.get(start..).unwrap_or_default();
                match closing_quote(rest, c) {
                    Some(len) => {
                        out.pieces.push(Piece {
                            text: rest.get(..len).unwrap_or_default(),
                            quote: c,
                            start,
                            gap: line.get(gap..at).unwrap_or_default(),
                        });
                        at = start.saturating_add(len).saturating_add(width);
                        gap = at;
                        after_space = false;
                    }
                    None => {
                        out.open_string |= c == quote;
                        place = Place::Rest;
                        at = start;
                    }
                }
                continue;
            }
            Place::Code if c == '/' && next == Some('*') => {
                end_run(&mut run, at, line, &mut out.stray);
                place = Place::Block;
                at = at.saturating_add(2);
                continue;
            }
            Place::Code => {
                let line_comment = (c == '/' && next == Some('/'))
                    || (after_space && (c == '#' || (c == '-' && next == Some('-'))));
                if line_comment {
                    place = Place::Rest;
                }
                after_space = c.is_whitespace();
            }
            Place::Block if c == '*' && next == Some('/') => {
                end_run(&mut run, at, line, &mut out.stray);
                place = Place::Code;
                after_space = true;
                at = at.saturating_add(2);
                continue;
            }
            Place::Block | Place::Rest => {}
        }
        if c.is_ascii_alphanumeric() || c == '+' || c == '/' {
            run.get_or_insert(at);
        } else {
            end_run(&mut run, at, line, &mut out.stray);
        }
        at = at.saturating_add(width);
    }
    end_run(&mut run, at, line, &mut out.stray);
    out.in_comment = place == Place::Block;
    out
}

/// Ends a run of base64 text at byte `at` of `line`, and keeps where it
/// started when it is 16 characters or more and looks encoded. A name in
/// code or a word in a comment (`privateKeyBuilder`, `KeyPairGenerator`) is
/// no base64 text.
fn end_run(run: &mut Option<usize>, at: usize, line: &str, stray: &mut Vec<usize>) {
    if let Some(start) = run.take() {
        let text = line.get(start..at).unwrap_or_default();
        if text.len() >= EVIDENCE && looks_encoded(text) {
            stray.push(start);
        }
    }
}

/// Calls `each` with every line of PEM text in a string piece, and the
/// number of written line breaks before it in the piece. The text is cut at
/// each written line break (`\n`); a written carriage return (`\r`) is
/// dropped, a written tab (`\t`) is a tab, and an escaped quote, backslash or
/// slash stands for itself. A piece without a line break at its end gives
/// its last line too, and a piece that ends in one gives no empty line after
/// it. Returns `false` at an escape of another kind: what it stands for is
/// not read here.
fn piece_lines(text: &str, mut each: impl FnMut(&str, u32)) -> bool {
    let mut line = Zeroizing::new(String::new());
    let mut breaks = 0u32;
    let mut chars = text.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            line.push(c);
            continue;
        }
        match chars.next() {
            Some('n') => {
                each(&line, breaks);
                line.clear();
                breaks = breaks.saturating_add(1);
            }
            Some('r') => {}
            Some('t') => line.push('\t'),
            // Some writers of JSON write `+` as `\u002B`.
            Some('u') => {
                let mut code = 0u32;
                for _ in 0..4 {
                    let Some(digit) = chars.next().and_then(|c| c.to_digit(16)) else {
                        return false;
                    };
                    code = code * 16 + digit;
                }
                match char::from_u32(code) {
                    Some('\n') => {
                        each(&line, breaks);
                        line.clear();
                    }
                    Some('\r') => {}
                    Some(c) if !c.is_control() => line.push(c),
                    _ => return false,
                }
            }
            Some(escaped @ ('"' | '\'' | '`' | '\\' | '/')) => line.push(escaped),
            _ => return false,
        }
    }
    if !line.is_empty() {
        each(&line, breaks);
    }
    true
}

/// An operator that joins quoted pieces of text in source code, taken off
/// the end or the start of a line: `"..." +`, `+ "..."`, `"..." .`,
/// `"...") +`. It is taken off only where it stands beside a quote, a place
/// where no character of a PEM body can stand. A line that is an operator
/// alone is cleared only when the line held a quote (`" +`, left when a line
/// break written inside the string was unescaped). Without a quote it stays
/// in the body: a `+` is a base64 character, and taking it away could make a
/// broken body decode.
fn strip_joining(s: &str, quoted: bool) -> &str {
    for operator in JOINING {
        if let Some(rest) = s.strip_suffix(operator) {
            let inner = rest.trim_end();
            let closed = inner.trim_end_matches([')', ']', '}', ',', ';']).trim_end();
            if closed.ends_with(QUOTES) || (closed.is_empty() && quoted) {
                return inner;
            }
        }
        if let Some(rest) = s.strip_prefix(operator) {
            let inner = rest.trim_start();
            let open = inner.trim_start_matches(['(', '[', '{']).trim_start();
            if open.starts_with(QUOTES) {
                return inner;
            }
        }
    }
    s
}

/// A line without the comment that follows the closing quote of a string in
/// source code: `"..." + // first line`, `"..." /* note */`, `'...'  # note`.
/// White space must stand between the quote and the comment, so a string
/// whose text starts with `//` (base64 can) is not cut.
fn cut_comment(s: &str) -> &str {
    for (at, c) in s.char_indices() {
        if !QUOTES.contains(&c) {
            continue;
        }
        let Some(after) = s.get(at.saturating_add(c.len_utf8())..) else {
            continue;
        };
        let rest = after.trim_start_matches(|c: char| {
            c.is_whitespace() || matches!(c, '+' | '.' | '&' | '|' | ',' | ';' | ')' | ']' | '}')
        });
        let between = after.get(..after.len().saturating_sub(rest.len()));
        let spaced = between.is_some_and(|b| b.contains(char::is_whitespace));
        if spaced && (rest.starts_with("//") || rest.starts_with("/*") || rest.starts_with('#')) {
            return s.get(..s.len().saturating_sub(rest.len())).unwrap_or(s);
        }
    }
    s
}

/// A line without the things that wrap PEM text inside other files: spaces,
/// a trailing carriage return, quotes, a trailing comma, semicolon, bracket,
/// backslash or `#`, an opening bracket, the operator that joins quoted lines
/// in source code and a comment after it, a YAML list dash, and whatever
/// stands before a BEGIN or END marker on its line. It is used for plain
/// lines only: the lines of a block of pieces are read by `tokenize`.
fn trim_wrapping(line: &str) -> &str {
    let quoted = line.contains(QUOTES);
    let mut s = cut_comment(line.trim_matches(|c: char| c.is_whitespace()));
    loop {
        let before = s.len();
        s = s.trim_end_matches([',', ';', ')', ']', '}', '#', '"', '\'', '`', '\\']);
        s = s.trim_start_matches(['(', '[', '{']);
        if let Some(rest) = s.strip_prefix('-') {
            // A YAML list dash. A dash that a space follows never starts a
            // base64 line or a marker.
            if rest.starts_with(|c: char| c.is_whitespace()) {
                s = rest;
            }
        }
        s = s.trim_start_matches(QUOTES);
        s = s.trim_matches(|c: char| c.is_whitespace());
        s = strip_joining(s, quoted);
        if s.len() == before {
            break;
        }
    }
    // A key, a name or a quoting mark before the marker on the same line:
    // `"private_key": "-----BEGIN PRIVATE KEY-----`, `> -----END CERTIFICATE-----`.
    let first_marker = [s.find("-----BEGIN "), s.find("-----END ")]
        .into_iter()
        .flatten()
        .min();
    if let Some(at) = first_marker {
        if at > 0 {
            return s.get(at..).unwrap_or(s);
        }
    }
    s
}

/// A copy of `text` in which the two characters backslash and `n` are a line
/// break (and backslash-r is dropped).
fn unescape_newlines(text: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut i = 0usize;
    while let Some(&b) = text.get(i) {
        if b == b'\\' {
            match text.get(i + 1) {
                Some(b'n') => {
                    out.push(b'\n');
                    i += 2;
                    continue;
                }
                Some(b'r') => {
                    i += 2;
                    continue;
                }
                _ => {}
            }
        }
        out.push(b);
        i += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn limits() -> Limits {
        Limits::default()
    }

    const BODY: &str = "MAgCAQQFBgcICQ==";
    const BYTES: [u8; 10] = [0x30, 8, 2, 1, 4, 5, 6, 7, 8, 9];

    #[test]
    fn a_needle_is_found_at_every_place_and_in_either_case() {
        let slow = |hay: &[u8], needle: &[u8], same: fn(&[u8], &[u8]) -> bool| {
            hay.windows(needle.len())
                .position(|part| same(part, needle))
        };
        // Bytes that differ from a letter in the bit of its case alone.
        let signs = b"aAbB@`[{\n\x80\xE1";
        let mut n = 7u32;
        let mut next = |most: usize| {
            n = n.wrapping_mul(1_103_515_245).wrapping_add(12_345);
            (n >> 16) as usize % most
        };
        for _ in 0..20_000 {
            let hay: Vec<u8> = (0..next(200)).map(|_| signs[next(signs.len())]).collect();
            let needle: Vec<u8> = (0..=next(5)).map(|_| signs[next(signs.len())]).collect();
            assert_eq!(find(&hay, &needle), slow(&hay, &needle, |a, b| a == b));
            assert_eq!(
                find_ignoring_case(&hay, &needle),
                slow(&hay, &needle, <[u8]>::eq_ignore_ascii_case),
                "{hay:?} {needle:?}"
            );
        }
        for len in [1, 2, 63, 64, 65, 129] {
            for at in 0..200 {
                let needle = [b"x".repeat(len - 1), b"y".to_vec()].concat();
                let hay = [b" ".repeat(at), needle.clone(), b" y".to_vec()].concat();
                assert_eq!(find(&hay, &needle), Some(at));
                assert_eq!(
                    find_ignoring_case(&hay, &needle.to_ascii_uppercase()),
                    Some(at)
                );
                assert_eq!(find(&hay[..at + len - 1], &needle), None);
            }
        }
        assert_eq!(find(b"abc", b""), None);
        assert_eq!(find(b"", b"a"), None);
        assert_eq!(find_ignoring_case(b"ab", b"abc"), None);
    }

    #[test]
    fn a_plain_block_is_read_with_its_line() {
        let text =
            format!("junk\n-----BEGIN CERTIFICATE-----\n{BODY}\n-----END CERTIFICATE-----\n");
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1);
        let b = &scan.blocks[0];
        assert_eq!(b.label, "CERTIFICATE");
        assert_eq!(b.line, 2);
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
    }

    /// A body of 91 bytes that begins like a public key (no real key), in
    /// lines of 48 characters.
    fn key_lines() -> (Vec<u8>, Vec<String>) {
        let mut der = vec![0x30, 0x59, 0x30, 0x13, 0x06];
        der.extend((0u8..86).map(|i| i.wrapping_mul(37)));
        let text = LENIENT.encode(&der);
        let lines = text
            .as_bytes()
            .chunks(48)
            .map(|line| String::from_utf8(line.to_vec()).unwrap())
            .collect();
        (der, lines)
    }

    /// The one block of a text, which holds the body of `key_lines`.
    fn holds_the_key(text: &str, line: u32) {
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        let block = &found.blocks[0];
        assert_eq!(block.data.as_slice(), key_lines().0, "{text}");
        assert_eq!((block.line, block.not_read), (line, None), "{text}");
    }

    #[test]
    fn a_block_behind_the_marks_of_a_comment_a_diff_or_a_mail_is_read() {
        let (_, body) = key_lines();
        for mark in [
            "// ", "//", "# ", "-- ", "REM ", " * ", "; ", "+", "-", "> ", ">> ", "+  ",
        ] {
            let mut text = format!("first\n{mark}-----BEGIN PUBLIC KEY-----\n");
            for line in &body {
                text.push_str(&format!("{mark}{line}\n"));
            }
            text.push_str(&format!("{mark}-----END PUBLIC KEY-----\n"));
            holds_the_key(&text, 2);
            // The marker alone has the mark: nothing is taken off the body.
            let text = format!(
                "{mark}-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                body.join("\n")
            );
            holds_the_key(&text, 1);
        }
        // Lines of a body that start with the characters of the mark keep
        // them when the first line does not have it.
        let text = format!(
            "+-----BEGIN PUBLIC KEY-----\n{}\n+/+/\n-----END PUBLIC KEY-----\n",
            body[0]
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks[0].data.len(), 36 + 3);
        // Headers behind the mark are headers.
        let text = "# -----BEGIN RSA PRIVATE KEY-----\n# Proc-Type: 4,ENCRYPTED\n\
                    # DEK-Info: AES-128-CBC,00\n#\n# MAgCAQQF\n# -----END RSA PRIVATE KEY-----\n";
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks[0].header("dek-info"), Some("AES-128-CBC,00"));
        assert_eq!(found.blocks[0].data.len(), 6);
    }

    /// A text with a number before every line, the first one `from`.
    fn listing(text: &str, from: usize, number: impl Fn(usize) -> String) -> String {
        text.lines()
            .enumerate()
            .map(|(at, line)| format!("{}{line}\n", number(from + at)))
            .collect()
    }

    #[test]
    fn the_numbers_of_a_listing_are_no_part_of_a_key() {
        let (_, body) = key_lines();
        let text = format!(
            "first\n-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            body.join("\n")
        );
        // Of one digit, two and three, and where a digit is added.
        for from in [1, 6, 7, 8, 9, 10, 97, 98, 99, 4711] {
            holds_the_key(&listing(&text, from, |n| format!("{n:6}\t")), 2);
            holds_the_key(&listing(&text, from, |n| format!("{n}: ")), 2);
            holds_the_key(&listing(&text, from, |n| format!("{n}:")), 2);
            holds_the_key(&listing(&text, from, |n| format!("{n:>4} | ")), 2);
            holds_the_key(&listing(&text, from, |n| format!("{n:4} \u{2502} ")), 2);
            holds_the_key(&listing(&text, from, |n| format!("[{n}] ")), 2);
            holds_the_key(&listing(&text, from, |n| format!("a/key1.pem:{n}:")), 2);
        }
        // `grep -n -A 9 BEGIN`: a colon on the line that it found, and a dash
        // on those behind it.
        let found = listing(&text, 1, |n| {
            format!("{n}{}", if n == 2 { ':' } else { '-' })
        });
        holds_the_key(&found, 2);
        // A shell script, with its numbers. A line that is too long for the
        // page goes on under itself.
        let script = format!(
            "KEY=\"-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\"\n",
            body.join("\n")
        );
        holds_the_key(&listing(&script, 9, |n| format!("{n:6}\t")), 1);
        let cut = format!("{}\n{}", &body[0][..20], &body[0][20..]);
        let long = listing(&text, 1, |n| format!("{n} ")).replacen(&body[0], &cut, 1);
        holds_the_key(&long, 2);
        // The empty line behind the headers, which `nl` gives no number.
        let label = "RSA PRIVATE KEY";
        let text = format!(
            "     1\t-----BEGIN {label}-----\n     2\tProc-Type: 4,ENCRYPTED\n     \
             3\tDEK-Info: AES-128-CBC,00\n       \n     4\tMAgCAQQF\n     5\t-----END {label}-----\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks[0].header("dek-info"), Some("AES-128-CBC,00"));
        assert_eq!(found.blocks[0].data.len(), 6);
    }

    #[test]
    fn a_listing_with_another_number_is_not_put_together() {
        let (key, body) = key_lines();
        let text = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            body.join("\n")
        );
        // A line is missing, or stands there twice.
        for (at, other) in [(3, 7), (3, 2), (4, 9)] {
            let number = |n: usize| format!("{}\t", if n == at { other } else { n });
            let found = scan(listing(&text, 1, number).as_bytes(), &limits());
            assert_eq!(found.blocks.len(), 1);
            let block = &found.blocks[0];
            assert!(!block.decoded && block.data.is_empty());
            assert_eq!(block.not_read, Some(FORM_NOT_READ));
        }
        // Numbers that do not count on, alone or with the key, are no key.
        for number in ["7\t", "2 "] {
            let text = text.replacen(&body[1], &format!("{number}{}", body[1]), 1);
            let found = scan(text.as_bytes(), &limits());
            assert_ne!(found.blocks[0].data.as_slice(), key.as_slice());
        }
    }

    #[test]
    fn a_block_ends_at_its_end_marker_wherever_that_stands_on_a_line() {
        let (_, body) = key_lines();
        let begin = "-----BEGIN PUBLIC KEY-----";
        let end = "-----END PUBLIC KEY-----";
        let key = body.join("\n");
        for after in ["", "]]></key>", "</pre> text", " # note", "\\", "'))"] {
            holds_the_key(&format!("{begin}\n{key}\n{end}{after}\nmore\n"), 1);
        }
        // Key text on the line of a marker.
        holds_the_key(&format!("{begin}\n{key}{end}\n"), 1);
        holds_the_key(&format!("{begin}{key}\n{end}\n"), 1);
        // All of it on one line, its line breaks lost or made into spaces.
        holds_the_key(&format!("KEY={begin}{}{end}\n", body.concat()), 1);
        holds_the_key(&format!("a\nKEY=\"{begin} {} {end}\"\n", body.join(" ")), 2);
        // Words between two markers on one line are no key.
        for words in [
            "your key here",
            "MIIB...",
            "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789",
        ] {
            let text = format!("{begin} {words} {end}\n");
            assert!(scan(text.as_bytes(), &limits()).blocks.is_empty(), "{text}");
        }
    }

    #[test]
    fn blocks_without_a_line_break_between_them_are_all_read() {
        // Files put one behind the other, of which one ends without a line
        // break.
        let (der, body) = key_lines();
        let block = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----",
            body.join("\n")
        );
        for between in ["", " ", "\t"] {
            let text = [block.as_str(); 3].join(between);
            let found = scan(text.as_bytes(), &limits());
            let lines: Vec<u32> = found.blocks.iter().map(|b| b.line).collect();
            assert_eq!(lines, [1, 5, 9]);
            for block in &found.blocks {
                assert!(block.closed);
                assert_eq!(block.data.as_slice(), der);
            }
        }
    }

    #[test]
    fn a_line_is_the_line_of_the_file_and_not_one_of_a_written_line_break() {
        let (_, body) = key_lines();
        let value = format!(
            "-----BEGIN PUBLIC KEY-----\\n{}\\n-----END PUBLIC KEY-----\\n",
            body.join("\\n")
        );
        let text = format!(
            "{{\"path\": \"C:\\\\new\\\\names\\n\\n\\n\",\n\"a\": \"{value}\", \"b\": \"{value}\",\n\"c\": \"{value}\"}}\n"
        );
        let found = scan(text.as_bytes(), &limits());
        let lines: Vec<u32> = found.blocks.iter().map(|b| b.line).collect();
        assert_eq!(lines, [2, 2, 3]);
        assert!(found
            .blocks
            .iter()
            .all(|b| b.decoded && b.not_read.is_none()));
        // A block that only the net finds has the line of its marker too.
        let text = format!(
            "a\\nb\\nc\n<p>-----BEGIN PUBLIC KEY-----<br>{}<br>-----END PUBLIC KEY-----</p>\n",
            body.join("<br>")
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks[0].line, 2);
        assert_eq!(found.blocks[0].not_read, Some(FORM_NOT_READ));
    }

    #[test]
    fn a_quoted_marker_is_a_mention_until_its_text_begins_like_its_label() {
        let sha = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
        let alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        for (label, words) in [
            ("PRIVATE KEY", "PKCS8PrivateKeyInfo"),
            ("PUBLIC KEY", sha),
            ("PUBLIC KEY", alphabet),
            ("CERTIFICATE", "aGVsbG8sIHdvcmxkIGFuZCBtb3JlIHRleHQ="),
            ("OPENSSH PRIVATE KEY", "OpenSshPrivateKeyReader2"),
            ("OPENSSH PRIVATE KEY", "MIIEpAIBAAKCAQEA0000"),
            ("PGP PUBLIC KEY BLOCK", "OpenPgpPublicKeyBlock1"),
            ("PGP MESSAGE", "MIIEpAIBAAKCAQEA0000"),
            ("AGE ENCRYPTED FILE", "AgeEncryptedFileHeader1"),
        ] {
            for text in [
                format!("a = \"-----BEGIN {label}-----\" +\n  \"{words}\" +\n  \"-----END {label}-----\"\n"),
                format!("a = \"-----BEGIN {label}-----\"; b = \"{words}\";\n"),
                format!("`-----BEGIN {label}-----` `{words}` `-----END {label}-----`\n"),
                format!("see -----BEGIN {label}----- and {words} and {words} -----END {label}-----\n"),
            ] {
                assert!(scan(text.as_bytes(), &limits()).blocks.is_empty(), "{text}");
            }
        }
        // The same markers over text that begins as it has to.
        for (label, start) in [
            ("OPENSSH PRIVATE KEY", &b"openssh-key-v1\0abcdef"[..]),
            ("AGE ENCRYPTED FILE", b"age-encryption.org/v1\n-> X"),
            ("PGP PUBLIC KEY BLOCK", &[0x99, 1, 13, 4, 1, 1, 1, 1, 1]),
            ("PGP PUBLIC KEY BLOCK", &[0xC6, 0x33, 6, 1, 1, 1, 1, 1, 1]),
            ("PGP PRIVATE KEY BLOCK", &[0x95, 1, 13, 4, 1, 1, 1, 1, 1]),
            ("PGP SIGNATURE", &[0xC2, 0x75, 4, 0, 1, 1, 1, 1, 1]),
            ("PGP MESSAGE", &[0xD2, 0xC0, 9, 1, 9, 9, 9, 9, 9]),
            ("PKCS7", &[0x30, 0x80, 6, 9, 1, 1, 1, 1, 1]),
            ("EC PARAMETERS", &[6, 8, 42, 134, 72, 206, 61, 3, 1, 7]),
        ] {
            let text = format!(
                "a = \"-----BEGIN {label}-----\" +\n  \"{}\" +\n  \"-----END {label}-----\"\n",
                LENIENT.encode(start)
            );
            let found = scan(text.as_bytes(), &limits());
            assert_eq!(found.blocks.len(), 1, "{text}");
            assert_eq!(found.blocks[0].data.as_slice(), start);
        }
        // A label of no reader needs a whole block with enough text.
        let whole = |text: &str| {
            format!("a = \"-----BEGIN OTHER KEY-----\" +\n  \"{text}\" +\n  \"-----END OTHER KEY-----\"\n")
        };
        assert_eq!(scan(whole(sha).as_bytes(), &limits()).blocks.len(), 1);
        assert!(scan(whole(&sha[..40]).as_bytes(), &limits())
            .blocks
            .is_empty());
    }

    #[test]
    fn a_key_in_short_pieces_without_an_end_is_not_passed_over() {
        let (_, body) = key_lines();
        for size in [5, 8, 12, 15] {
            let all = body.concat();
            let pieces: Vec<String> = all
                .as_bytes()
                .chunks(size)
                .map(|piece| format!("\"{}\"", std::str::from_utf8(piece).unwrap()))
                .collect();
            holds_the_key(
                &format!(
                    "k = (\"-----BEGIN PUBLIC KEY-----\\n\"\n  {})\n",
                    pieces.join("\n  ")
                ),
                1,
            );
        }
        // Code that is commented out as a whole.
        let lines: String = body
            .iter()
            .map(|line| format!("#   \"{line}\\n\"\n"))
            .collect();
        holds_the_key(
            &format!("# k = (\"-----BEGIN PUBLIC KEY-----\\n\"\n{lines}#   \"-----END PUBLIC KEY-----\")\n"),
            1,
        );
    }

    #[test]
    fn characters_that_json_writes_as_a_code_are_read() {
        let (_, body) = key_lines();
        let text = format!(
            "{{\"key\": \"-----BEGIN PUBLIC KEY-----\\n{}\\n-----END PUBLIC KEY-----\"}}\n",
            body.join("\\n")
        );
        assert!(text.contains(['+', '/']));
        let written = text.replace('+', "\\u002B").replace('/', "\\u002f");
        holds_the_key(&written, 1);
        // Something that is no code stays a form that is not read.
        let broken = text.replace(['+', '/'], "\\u00zz");
        let found = scan(broken.as_bytes(), &limits());
        assert!(found.blocks.iter().all(|b| b.not_read.is_some()));
        assert_eq!(found.blocks.len(), 1);
    }

    #[test]
    fn a_long_line_of_markers_takes_time_in_step_with_its_length() {
        let time = |count: usize| {
            let started = crate::worktime::used();
            for unit in [
                "-----END X----------BEGIN X-----",
                "-----BEGIN PUBLIC KEY----- MFkw -----END X-----",
                "-----BEGIN PUBLIC KEY----- MFkw ",
                "\"-----BEGIN PUBLIC KEY-----\" \"MF\" ",
                "MFkwMFkwMFkwMFkw ",
            ] {
                let text = format!("-----BEGIN PUBLIC KEY-----<{}\n", unit.repeat(count));
                let _ = scan(text.as_bytes(), &limits());
            }
            crate::worktime::used() - started
        };
        let (short, long) = (time(2_000), time(16_000));
        // Eight times the text. With work that grows by the square of the
        // length it is 64 times the time.
        assert!(
            long < short * 30 + std::time::Duration::from_millis(200),
            "{short:?} {long:?}"
        );
    }

    #[test]
    fn several_blocks_and_crlf() {
        let text = format!(
            "-----BEGIN PUBLIC KEY-----\r\n{BODY}\r\n-----END PUBLIC KEY-----\r\n\
             -----BEGIN EC PRIVATE KEY-----\r\n{BODY}\r\n-----END EC PRIVATE KEY-----\r\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        let labels: Vec<&str> = scan.blocks.iter().map(|b| b.label.as_str()).collect();
        assert_eq!(labels, vec!["PUBLIC KEY", "EC PRIVATE KEY"]);
        assert!(scan.blocks.iter().all(|b| b.decoded && b.closed));
        assert_eq!(scan.blocks[1].line, 4);
    }

    #[test]
    fn headers_of_a_legacy_encrypted_key_are_kept() {
        let text = format!(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n{BODY}\n-----END RSA PRIVATE KEY-----\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        let b = &scan.blocks[0];
        assert_eq!(b.header("proc-type"), Some("4,ENCRYPTED"));
        assert_eq!(
            b.header("dek-info"),
            Some("AES-256-CBC,00112233445566778899AABBCCDDEEFF")
        );
        assert_eq!(b.data.as_slice(), &BYTES);
    }

    #[test]
    fn a_block_inside_a_json_string_with_escaped_line_breaks() {
        let text = format!(
            "{{\n  \"type\": \"service_account\",\n  \"private_key\": \"-----BEGIN PRIVATE KEY-----\\n{BODY}\\n-----END PRIVATE KEY-----\\n\",\n  \"x\": 1\n}}\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1);
        assert_eq!(scan.blocks[0].label, "PRIVATE KEY");
        assert_eq!(scan.blocks[0].data.as_slice(), &BYTES);
    }

    #[test]
    fn an_indented_block_in_yaml() {
        let text = format!(
            "tls:\n  cert: |\n    -----BEGIN CERTIFICATE-----\n    {BODY}\n    -----END CERTIFICATE-----\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1);
        assert_eq!(scan.blocks[0].line, 3);
        assert!(scan.blocks[0].decoded);
    }

    #[test]
    fn a_block_without_an_end_is_reported_as_not_closed() {
        let text = format!("-----BEGIN CERTIFICATE-----\n{BODY}\n");
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1);
        assert!(!scan.blocks[0].closed);
    }

    #[test]
    fn a_body_that_is_not_base64_does_not_decode() {
        let text = "-----BEGIN CERTIFICATE-----\n!!!! ****\n-----END CERTIFICATE-----\n";
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1);
        assert!(!scan.blocks[0].decoded);
        assert!(scan.blocks[0].data.is_empty());
    }

    #[test]
    fn the_block_limit_stops_the_scan() {
        let one = format!("-----BEGIN CMS-----\n{BODY}\n-----END CMS-----\n");
        let text = one.repeat(5);
        let limits = Limits {
            pem_max_blocks: 3,
            ..Limits::default()
        };
        let scan = scan(text.as_bytes(), &limits);
        assert_eq!(scan.blocks.len(), 3);
        assert!(scan.partly_read);
    }

    #[test]
    fn text_that_only_mentions_begin_is_not_a_block() {
        let first = scan(b"see the -----BEGIN marker in the docs\n", &limits());
        assert!(first.blocks.is_empty());
        let second = scan(b"-----BEGIN -----\n", &limits());
        assert!(second.blocks.is_empty());
    }

    #[test]
    fn the_checksum_line_of_openpgp_armor_is_not_data() {
        let text = format!(
            "-----BEGIN PGP MESSAGE-----\nVersion: Test\n\n{BODY}\n=AbCd\n-----END PGP MESSAGE-----\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks[0].data.as_slice(), &BYTES);
        assert_eq!(scan.blocks[0].header("version"), Some("Test"));
    }

    #[test]
    fn base64_is_decoded_with_or_without_padding() {
        assert_eq!(decode_base64("AAEC").unwrap().as_slice(), &[0, 1, 2]);
        assert_eq!(decode_base64("AAE=").unwrap().as_slice(), &[0, 1]);
        assert_eq!(decode_base64("AAE").unwrap().as_slice(), &[0, 1]);
        assert_eq!(decode_base64("A A\nE C").unwrap().as_slice(), &[0, 1, 2]);
        assert!(decode_base64("").is_none());
        assert!(decode_base64("A").is_none());
    }

    /// `BODY` in two pieces, as source code splits it over two lines.
    const FIRST: &str = "MAgCAQQF";
    const SECOND: &str = "BgcICQ==";

    /// The one block of `text` decoded to `BYTES` and closed.
    fn reads_the_body(text: &str) {
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1, "{text}");
        let b = &scan.blocks[0];
        assert!(b.decoded, "not decoded: {text}");
        assert!(b.closed, "not closed: {text}");
        assert_eq!(b.data.as_slice(), &BYTES, "{text}");
    }

    #[test]
    fn a_key_written_as_quoted_lines_of_source_code_is_read() {
        // Go: a written line break inside each piece, `+` at the end.
        reads_the_body(&format!(
            "const key = \"-----BEGIN CERTIFICATE-----\\n\" +\n\t\"{FIRST}\\n\" +\n\t\"{SECOND}\\n\" +\n\t\"-----END CERTIFICATE-----\\n\"\n"
        ));
        // Java: `+` at the start of the line.
        reads_the_body(&format!(
            "String key = \"-----BEGIN CERTIFICATE-----\\n\"\n    + \"{FIRST}\\n\"\n    + \"{SECOND}\\n\"\n    + \"-----END CERTIFICATE-----\\n\";\n"
        ));
        // PHP: the dot, no written line breaks.
        reads_the_body(&format!(
            "$key = '-----BEGIN CERTIFICATE-----' .\n  '{FIRST}' .\n  '{SECOND}' .\n  '-----END CERTIFICATE-----';\n"
        ));
    }

    #[test]
    fn letters_before_the_quote_of_a_string_are_not_part_of_the_key() {
        // `b` is a base64 character: kept, it would shift the whole body and
        // hide the END line.
        for prefix in ["b", "r", "f", "u", "@", "rb", "Br", "U", "L", "u8", "$"] {
            // Python: pieces side by side in brackets.
            reads_the_body(&format!(
                "KEY = (\n    {prefix}\"-----BEGIN CERTIFICATE-----\"\n    {prefix}\"{FIRST}\"\n    {prefix}\"{SECOND}\"\n    {prefix}\"-----END CERTIFICATE-----\"\n)\n"
            ));
            // With written line breaks and `+` at the end.
            reads_the_body(&format!(
                "key = {prefix}\"-----BEGIN CERTIFICATE-----\\n\" +\n    {prefix}\"{FIRST}\\n\" +\n    {prefix}\"{SECOND}\\n\" +\n    {prefix}\"-----END CERTIFICATE-----\\n\"\n"
            ));
            // `+` at the start of the line.
            reads_the_body(&format!(
                "key = {prefix}\"-----BEGIN CERTIFICATE-----\"\n    + {prefix}\"{FIRST}\"\n    + {prefix}\"{SECOND}\"\n    + {prefix}\"-----END CERTIFICATE-----\";\n"
            ));
        }
    }

    #[test]
    fn a_short_piece_before_a_closing_quote_is_not_taken_for_letters() {
        // The first string ends in `Rb`, a pair that Python also writes
        // before a string. Here it is part of the body.
        let text = format!(
            "k := \"-----BEGIN CMS-----\\n{BARE}Rb\" +\n\t\"cdAA\\n-----END CMS-----\\n\"\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        assert_eq!(scan.blocks.len(), 1);
        assert!(scan.blocks[0].decoded && scan.blocks[0].closed);
        let want = decode_base64(&format!("{BARE}RbcdAA")).unwrap();
        assert_eq!(scan.blocks[0].data.as_slice(), want.as_slice());
    }

    #[test]
    fn a_comment_after_the_joining_operator_is_not_part_of_the_key() {
        reads_the_body(&format!(
            "key := \"-----BEGIN CERTIFICATE-----\\n\" + // the marker\n\t\"{FIRST}\\n\" + /* first half */\n\t\"{SECOND}\\n\" +  // the \"second\" half\n\t\"-----END CERTIFICATE-----\\n\" // end\n"
        ));
        reads_the_body(&format!(
            "KEY = (\"-----BEGIN CERTIFICATE-----\"  # marker\n       \"{FIRST}\"  # first\n       \"{SECOND}\",  # second\n       \"-----END CERTIFICATE-----\")  # end\n"
        ));
    }

    #[test]
    fn a_piece_whose_text_starts_with_two_slashes_is_not_a_comment() {
        // Base64 can start a line with `//`; no space stands before it.
        let text = format!(
            "k = (\"-----BEGIN CMS-----\"\n     \"MAgC\"\n     \"//8A{BARE}\"\n     \"-----END CMS-----\")\n"
        );
        let scan = scan(text.as_bytes(), &limits());
        assert!(scan.blocks[0].decoded && scan.blocks[0].closed);
        let want = decode_base64(&format!("MAgC//8A{BARE}")).unwrap();
        assert_eq!(scan.blocks[0].data.as_slice(), want.as_slice());
    }

    #[test]
    fn an_opening_bracket_at_the_start_of_a_line_is_not_part_of_the_key() {
        reads_the_body(&format!(
            "pem = (\"-----BEGIN CERTIFICATE-----\\n\"\n       (\"{FIRST}\\n\")\n       \"{SECOND}\\n\"\n       (\"-----END CERTIFICATE-----\"))\n"
        ));
        // A bracket between the closing quote and the operator.
        reads_the_body(&format!(
            "String pem = (\"-----BEGIN CERTIFICATE-----\") +\n    (\"{FIRST}\") +\n    (\"{SECOND}\") +\n    (\"-----END CERTIFICATE-----\");\n"
        ));
        reads_the_body(&format!(
            "String pem = (\"-----BEGIN CERTIFICATE-----\\n\") +\n    (\"{FIRST}\\n\") +\n    (\"{SECOND}\\n\") +\n    (\"-----END CERTIFICATE-----\\n\");\n"
        ));
    }

    #[test]
    fn the_end_line_is_found_behind_what_stands_before_it_like_the_begin_line() {
        // A certificate quoted in a reply to a mail.
        reads_the_body(&format!(
            "> -----BEGIN CERTIFICATE-----\n> {BODY}\n> -----END CERTIFICATE-----\n"
        ));
        // A list of lines in JavaScript or Python.
        reads_the_body(&format!(
            "lines = [\"-----BEGIN CERTIFICATE-----\",\n  \"{BODY}\",\n  \"-----END CERTIFICATE-----\"];\n"
        ));
        // A raw string of Rust.
        reads_the_body(&format!(
            "const KEY: &str = r#\"-----BEGIN CERTIFICATE-----\n{BODY}\n-----END CERTIFICATE-----\"#;\n"
        ));
        // A list in YAML.
        reads_the_body(&format!(
            "cert:\n  - -----BEGIN CERTIFICATE-----\n  - {BODY}\n  - -----END CERTIFICATE-----\n"
        ));
    }

    #[test]
    fn a_key_written_as_visual_basic_lines_is_read() {
        // Code follows the closing quote of every line, the marker lines too.
        reads_the_body(&format!(
            "key = \"-----BEGIN CERTIFICATE-----\" & vbCrLf & _\n      \"{FIRST}\" & vbCrLf & _\n      \"{SECOND}\" & vbCrLf & _\n      \"-----END CERTIFICATE-----\"\n"
        ));
        reads_the_body(&format!(
            "Dim key As String = \"-----BEGIN CERTIFICATE-----\" & Environment.NewLine & _\n    \"{FIRST}\" & Environment.NewLine & _\n    \"{SECOND}\" & Environment.NewLine & _\n    \"-----END CERTIFICATE-----\" & Environment.NewLine\n"
        ));
    }

    #[test]
    fn a_key_written_as_builder_calls_is_read() {
        // One call for each line, with a written line break in each piece.
        reads_the_body(&format!(
            "StringBuilder sb = new StringBuilder();\nsb.append(\"-----BEGIN CERTIFICATE-----\\n\");\nsb.append(\"{FIRST}\\n\");\nsb.append(\"{SECOND}\\n\");\nsb.append(\"-----END CERTIFICATE-----\\n\");\n"
        ));
        // Pieces added to a variable, without written line breaks.
        reads_the_body(&format!(
            "key = \"-----BEGIN CERTIFICATE-----\"\nkey += \"{FIRST}\"\nkey += \"{SECOND}\"\nkey += \"-----END CERTIFICATE-----\"\n"
        ));
        // Several pieces on one line, without written line breaks.
        reads_the_body(&format!(
            "key = \"-----BEGIN CERTIFICATE-----\" +\n  \"MAgC\" + \"AQQF\" + \"{SECOND}\" +\n  \"-----END CERTIFICATE-----\"\n"
        ));
    }

    #[test]
    fn a_key_written_to_a_stream_line_by_line_is_read() {
        reads_the_body(&format!(
            "std::cout << \"-----BEGIN CERTIFICATE-----\" << std::endl;\nstd::cout << \"{FIRST}\" << std::endl;\nstd::cout << \"{SECOND}\" << std::endl;\nstd::cout << \"-----END CERTIFICATE-----\" << std::endl;\n"
        ));
    }

    #[test]
    fn the_headers_of_a_key_written_as_quoted_lines_of_source_code_are_kept() {
        // A piece that holds only a written line break is the blank line
        // that ends the headers.
        let text = format!(
            "key := \"-----BEGIN RSA PRIVATE KEY-----\\n\" +\n\t\"Proc-Type: 4,ENCRYPTED\\n\" +\n\t\"DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\\n\" +\n\t\"\\n\" +\n\t\"{BODY}\\n\" +\n\t\"-----END RSA PRIVATE KEY-----\\n\"\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1);
        let b = &found.blocks[0];
        assert_eq!(b.header("proc-type"), Some("4,ENCRYPTED"));
        assert_eq!(
            b.header("dek-info"),
            Some("AES-256-CBC,00112233445566778899AABBCCDDEEFF")
        );
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
    }

    #[test]
    fn text_that_mentions_a_marker_followed_by_words_is_not_a_block() {
        let first = scan(
            b"the line -----BEGIN CERTIFICATE----- starts a block\n",
            &limits(),
        );
        assert!(first.blocks.is_empty());
        let text = format!("-----BEGIN CERTIFICATE----- and more words\n{BODY}\n");
        let second = scan(text.as_bytes(), &limits());
        assert!(second.blocks.is_empty());
    }

    #[test]
    fn a_header_value_in_quotes_is_kept_with_its_quotes() {
        let text = format!(
            "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: \"1024-bit RSA, converted from OpenSSH\"\n\n{BODY}\n=AbCd\n-----END PGP PUBLIC KEY BLOCK-----\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1);
        let b = &found.blocks[0];
        assert_eq!(
            b.header("comment"),
            Some("\"1024-bit RSA, converted from OpenSSH\"")
        );
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
        // The same inside a string of source code that runs over lines: the
        // header line is not taken for code.
        let text = format!(
            "const KEY: &str = r#\"-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: \"a key\"\n\n{BODY}\n-----END PGP PUBLIC KEY BLOCK-----\"#;\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1);
        let b = &found.blocks[0];
        assert_eq!(b.header("comment"), Some("\"a key\""));
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
    }

    #[test]
    fn a_wrong_guess_about_a_string_never_hides_the_end_or_the_next_block() {
        // A comment of a kind not known here holds a lone quote of the
        // block: that line is not understood, so the first block is not put
        // together, but its END line still ends it and the second block is
        // read in full.
        let one =
            format!("    \"{FIRST}\" & vbCrLf & _ REM a \"quote\n    \"{SECOND}\" & vbCrLf & _\n");
        let two = format!("    \"{FIRST}\" & vbCrLf & _\n    \"{SECOND}\" & vbCrLf & _\n");
        let text = format!(
            "a = \"-----BEGIN CERTIFICATE-----\" & vbCrLf & _\n{one}    \"-----END CERTIFICATE-----\"\nb = \"-----BEGIN CERTIFICATE-----\" & vbCrLf & _\n{two}    \"-----END CERTIFICATE-----\"\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 2, "{text}");
        let a = &found.blocks[0];
        assert!(a.closed && !a.decoded && a.data.is_empty());
        let b = &found.blocks[1];
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
        assert_eq!(b.line, 5);
    }

    /// `text` holds no block.
    fn no_block(text: &str) {
        let found = scan(text.as_bytes(), &limits());
        let blocks: Vec<(&str, u32)> = found
            .blocks
            .iter()
            .map(|b| (b.label.as_str(), b.line))
            .collect();
        assert!(blocks.is_empty(), "{text}\n{blocks:?}");
    }

    /// Base64 text of 22 characters: longer than a word of code.
    const BARE: &str = "MAgCAQQFBgcICQoLDA0ODw";

    /// The lines of a block of `label` around the base64 text of 96 filler
    /// bytes, in lines of 48 characters.
    fn filler_lines(label: &str) -> Vec<String> {
        use base64::Engine;
        // Bytes that begin like a DER structure.
        let bytes: Vec<u8> = [0x30, 0x5E, 0x30].into_iter().chain(3u8..96).collect();
        let body = base64::engine::general_purpose::STANDARD.encode(bytes);
        let mut lines = vec![format!("-----BEGIN {label}-----")];
        lines.extend(
            body.as_bytes()
                .chunks(48)
                .map(|c| String::from_utf8_lossy(c).into_owned()),
        );
        lines.push(format!("-----END {label}-----"));
        lines
    }

    #[test]
    fn a_marker_quoted_in_a_sentence_is_no_block() {
        no_block("Look for \"-----BEGIN PRIVATE KEY-----\" in your files.\n");
        no_block(
            "# Keys\n\nLook for \"-----BEGIN PRIVATE KEY-----\" in your files.\nThen remove them.\n\nMore text here.\n",
        );
        no_block(
            "The file starts with `-----BEGIN CERTIFICATE-----` and ends with `-----END CERTIFICATE-----`.\n",
        );
        no_block(
            "| Label | Marker |\n|---|---|\n| certificate | `-----BEGIN CERTIFICATE-----` |\n| key | `-----BEGIN PRIVATE KEY-----` |\n| public key | `-----BEGIN PUBLIC KEY-----` |\n",
        );
        no_block(
            "Replace \"-----BEGIN CERTIFICATE-----\" ... \"-----END CERTIFICATE-----\" with your own certificate.\n",
        );
        // A label that names an algorithm, then a line that decodes as base64.
        no_block(
            "Keys start with \"-----BEGIN ML-DSA-65 PRIVATE KEY-----\" in that format.\nKeep this file safe.\n",
        );
        no_block(
            "A public key file begins with \"-----BEGIN ML-KEM-768 PUBLIC KEY-----\" here.\nThis holds the encapsulation key.\n",
        );
        // Header lines after the sentence.
        no_block(
            "An old key starts with \"-----BEGIN RSA PRIVATE KEY-----\" and two header lines:\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,0011223344556677\n\nThen the base64 body follows x x\n",
        );
    }

    #[test]
    fn a_marker_quoted_in_a_script_or_in_a_parser_is_no_block() {
        no_block("#!/bin/sh\nset -eu\ngrep -r \"-----BEGIN PRIVATE KEY-----\" .\necho done\n");
        no_block(
            "if head -1 \"$1\" | grep -q \"-----BEGIN OPENSSH PRIVATE KEY-----\"; then\n  echo \"an OpenSSH key\"\nfi\n",
        );
        no_block(
            "BEGIN = \"-----BEGIN CERTIFICATE-----\"\nEND = \"-----END CERTIFICATE-----\"\n\n\ndef blocks(text):\n    out, cur = [], None\n    for line in text.splitlines():\n        if line.strip() == \"-----BEGIN PRIVATE KEY-----\":\n            cur = []\n        elif line.strip() == \"-----END PRIVATE KEY-----\":\n            out.append(\"\".join(cur))\n            cur = None\n    return out\n",
        );
        no_block(
            "const certHeader = \"-----BEGIN CERTIFICATE-----\"\n\nfunc IsKey(data []byte) bool {\n\tif bytes.HasPrefix(data, []byte(\"-----BEGIN PRIVATE KEY-----\")) {\n\t\treturn true\n\t}\n\treturn bytes.Contains(data, []byte(\"-----BEGIN RSA PRIVATE KEY-----\")) && len(data) > 64\n}\n",
        );
        no_block(
            "static const char *BEGIN_KEY = \"-----BEGIN PRIVATE KEY-----\";\n\nint is_key(const char *s) {\n    if (strncmp(s, \"-----BEGIN PRIVATE KEY-----\", 27) == 0) {\n        return 1;\n    }\n    return strstr(s, \"-----BEGIN EC PRIVATE KEY-----\") != NULL;\n}\n",
        );
        no_block(
            "pub fn is_certificate(line: &str) -> bool {\n    line == \"-----BEGIN CERTIFICATE-----\" || line.starts_with(\"-----BEGIN X509 CERTIFICATE-----\")\n}\n\npub fn is_end(line: &str) -> bool {\n    matches!(line, \"-----END CERTIFICATE-----\" | \"-----END X509 CERTIFICATE-----\")\n}\n",
        );
        // Many quoted markers, each on its line and all on one line.
        no_block(&"x = \"-----BEGIN PRIVATE KEY-----\" + y\n".repeat(2000));
        no_block(&format!(
            "{}\n",
            ["\"-----BEGIN PRIVATE KEY-----\""; 2000].join(" ")
        ));
    }

    #[test]
    fn a_quoted_marker_never_hides_the_next_block() {
        let text = format!(
            "Look for \"-----BEGIN PRIVATE KEY-----\" in your files.\n\n-----BEGIN CERTIFICATE-----\n{BODY}\n-----END CERTIFICATE-----\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        let b = &found.blocks[0];
        assert_eq!((b.label.as_str(), b.line), ("CERTIFICATE", 3));
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
    }

    #[test]
    fn a_quoted_marker_starts_a_block_only_with_base64_text_after_it() {
        // A piece of 16 characters or more: a block, even without its END.
        let text = format!("key = \"-----BEGIN CERTIFICATE-----\" +\n      \"{BODY}\"\n");
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        assert!(!found.blocks[0].closed);
        assert_eq!(found.blocks[0].data.as_slice(), &BYTES);
        // Shorter pieces: a block when the END marker follows them.
        let text = format!(
            "key = \"-----BEGIN CMS-----\" +\n      \"{FIRST}\" +\n      \"{SECOND}\" +\n      \"-----END CMS-----\"\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        assert!(found.blocks[0].closed);
        assert_eq!(found.blocks[0].data.as_slice(), &BYTES);
        // Without the END marker too: the text begins like the thing that the
        // label names.
        let text =
            format!("key = \"-----BEGIN CMS-----\" +\n      \"{FIRST}\" +\n      \"{SECOND}\"\n");
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        assert!(!found.blocks[0].closed);
        assert_eq!(found.blocks[0].data.as_slice(), &BYTES);
        // Text that begins like something else is no evidence.
        no_block(
            "key = \"-----BEGIN CMS-----\" +\n      \"AAEC\" +\n      \"-----END CMS-----\"\n",
        );
        // Many short pieces, 64 characters or more before the END marker,
        // are a body whatever letters they hold when no reader knows the label.
        let text = format!(
            "k = \"-----BEGIN OTHER KEY-----\" +\n{}\"-----END OTHER KEY-----\";\n",
            "\"QUFB\"+".repeat(16)
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        assert!(found.blocks[0].decoded && found.blocks[0].closed);
        assert_eq!(found.blocks[0].data.as_slice(), [b'A'; 48].as_slice());
        // Text that is no base64 before them: the marker was only quoted.
        no_block(&format!(
            "say(\"-----BEGIN CERTIFICATE-----\")\nsay(\"the body follows\")\nsay(\"{BODY}\")\nsay(\"-----END CERTIFICATE-----\")\n"
        ));
        // Short words in quotes between two quoted markers are no body.
        no_block(
            "Look for \"-----BEGIN PRIVATE KEY-----\" first.\nAnswer \"yes\" or \"no\", then \"maybe\", \"never\" or \"always\".\nIt ends with \"-----END PRIVATE KEY-----\" in the file.\n",
        );
        // A name of 16 letters or more in quotes is no evidence either.
        no_block(
            "static final String BEGIN = \"-----BEGIN PRIVATE KEY-----\";\nstatic final String PROVIDER = \"BouncyCastleProvider\";\nstatic final String FACTORY = \"SecretKeyFactorySpi\";\n",
        );
    }

    #[test]
    fn a_long_name_in_code_or_a_word_in_a_comment_is_no_base64_text() {
        reads_the_body(&format!(
            "privateKeyBuilder.append(\"-----BEGIN CMS-----\\n\");\nprivateKeyBuilder.append(\"{FIRST}\\n\"); // made by KeyPairGenerator\nprivateKeyBuilder.append(System.lineSeparator());\nprivateKeyBuilder.append(\"{SECOND}\\n\");\nprivateKeyBuilder.append(\"-----END CMS-----\\n\");\n"
        ));
    }

    #[test]
    fn a_string_of_another_statement_on_a_line_is_no_part_of_the_key() {
        let begin = "sb.append(\"-----BEGIN CMS-----\\n\");";
        let end = "sb.append(\"-----END CMS-----\\n\");";
        for (first, line) in [
            (
                begin.to_string(),
                format!("sb.append(\"{SECOND}\\n\"); log.debug(\"ok\");"),
            ),
            (
                begin.to_string(),
                format!("sb.append(\"{SECOND}\\n\") && log(\"ok\");"),
            ),
            (
                begin.to_string(),
                format!("sb.append(\"{SECOND}\\n\" + String.valueOf(\"AA\"));"),
            ),
            (
                begin.to_string(),
                format!("key += ok ? \"{SECOND}\" : \"AAAA\";"),
            ),
            (
                "sb.append(\"-----BEGIN CMS-----\\n\"); log(\"ok\");".to_string(),
                format!("sb.append(\"{SECOND}\\n\");"),
            ),
        ] {
            let text = format!("{first}\nsb.append(\"{BARE}\\n\");\n{line}\n{end}\n");
            let found = scan(text.as_bytes(), &limits());
            assert_eq!(found.blocks.len(), 1, "{text}");
            let b = &found.blocks[0];
            assert!(b.closed && !b.decoded && b.data.is_empty(), "{text}");
            assert!(b.not_read.is_some(), "{text}");
        }
        // Calls of one name, one after the other, join their pieces.
        reads_the_body(&format!(
            "{begin}\nsb.append(\"{FIRST}\").append(\"{SECOND}\\n\");\n{end}\n"
        ));
    }

    #[test]
    fn a_key_cut_into_pieces_of_one_character_is_read() {
        // The padding stands alone in its pieces.
        let pieces: String = BODY.chars().map(|c| format!("\"{c}\"+")).collect();
        reads_the_body(&format!(
            "k = \"-----BEGIN CMS-----\" +\n{pieces}\n\"-----END CMS-----\";\n"
        ));
    }

    #[test]
    fn the_string_of_the_marker_may_hold_the_first_lines_of_the_body() {
        // The marker's string goes on after a written line break and ends on
        // its line: what follows is code, a `+` alone on its line too.
        let text = format!(
            "String key = \"-----BEGIN CMS-----\\n{FIRST}\\n\"\n    +\n    \"{SECOND}\\n\"\n    + \"-----END CMS-----\\n\";\n"
        );
        reads_the_body(&text);
        // Lines indented inside the string, with spaces or a written tab.
        reads_the_body(&format!(
            "{{\"cert\": \"-----BEGIN CMS-----\\n    {FIRST}\\n\\t{SECOND}\\n    -----END CMS-----\\n\"}}\n"
        ));
        // Two values on one line, each a whole block.
        let one = format!("-----BEGIN CMS-----\\n{BODY}\\n-----END CMS-----\\n");
        let found = scan(
            format!("{{\"a\": \"{one}\", \"b\": \"{one}\"}}\n").as_bytes(),
            &limits(),
        );
        assert_eq!(found.blocks.len(), 2);
        assert!(found
            .blocks
            .iter()
            .all(|b| b.decoded && b.closed && b.data.as_slice() == BYTES));
        // An escaped quote before the marker opens no string: the block is
        // read plain, as before (a JSON value inside a JSON string).
        let text = format!(
            "{{\"c\": \"{{\\\"key\\\": \\\"-----BEGIN CMS-----\\\\n{BODY}\\\\n-----END CMS-----\\\\n\\\"}}\"}}\n"
        );
        reads_the_body(&text);
    }

    #[test]
    fn a_marker_outside_the_strings_ends_a_block_of_pieces_as_not_read() {
        // The END marker in a comment line before the real one.
        let text = format!(
            "String key = \"-----BEGIN CMS-----\\n\" +\n    \"{BARE}\\n\" +\n    // \"-----END CMS-----\\n\" +\n    \"{FIRST}\\n\" +\n    \"-----END CMS-----\\n\";\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        let b = &found.blocks[0];
        assert!(b.closed && !b.decoded && b.data.is_empty());
        assert_eq!(b.not_read, Some(NOT_PUT_TOGETHER));
        // Shell lines whose strings stand after `--`, a comment in other
        // languages: the base64 text there is not passed over.
        let text = format!(
            "printf -- \"%s\\n\" \"-----BEGIN CMS-----\" >> k\n{}printf -- \"%s\\n\" \"-----END CMS-----\" >> k\n",
            format!("printf -- \"%s\\n\" \"{BARE}\" >> k\n").repeat(3)
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        let b = &found.blocks[0];
        assert!(!b.decoded && b.data.is_empty());
        // The line break written in `"%s\n"` before the marker is no line of
        // the file.
        assert_eq!((b.line, b.not_read), (1, Some(FORM_NOT_READ)));
    }

    #[test]
    fn a_joining_operator_alone_on_its_line_adds_nothing_to_the_key() {
        let text = format!(
            "String key =\n    \"-----BEGIN CERTIFICATE-----\\n\"\n    + \"{FIRST}\\n\"\n    +\n    \"{SECOND}\\n\"\n    + \"-----END CERTIFICATE-----\\n\";\n"
        );
        reads_the_body(&text);
        assert_eq!(scan(text.as_bytes(), &limits()).blocks[0].line, 2);
        reads_the_body(&format!(
            "String key =\n    \"-----BEGIN CERTIFICATE-----\"\n    + \"{FIRST}\"\n    +\n    \"{SECOND}\"\n    + \"-----END CERTIFICATE-----\";\n"
        ));
    }

    #[test]
    fn a_line_of_code_between_the_pieces_adds_nothing_to_the_key() {
        for between in ["out << std::endl;", "out << std::flush;", "out.flush();"] {
            reads_the_body(&format!(
                "out << \"-----BEGIN CERTIFICATE-----\" << std::endl;\nout << \"{FIRST}\" << std::endl;\n{between}\nout << \"{SECOND}\" << std::endl;\nout << \"-----END CERTIFICATE-----\" << std::endl;\n"
            ));
        }
        reads_the_body(&format!(
            "String key = \"-----BEGIN CERTIFICATE-----\\n\" +\n    \"{FIRST}\\n\" +\n    // the second half\n    System.lineSeparator() +\n    \"{SECOND}\\n\" +\n    \"-----END CERTIFICATE-----\\n\";\n"
        ));
        reads_the_body(&format!(
            "sb.append(\"-----BEGIN CERTIFICATE-----\");\nsb.append(\"{FIRST}\");\nsb.append(System.lineSeparator());\nsb.append(\"{SECOND}\");\nsb.append(\"-----END CERTIFICATE-----\");\n"
        ));
        // A comment over two lines that holds quotes.
        reads_the_body(&format!(
            "String key = \"-----BEGIN CERTIFICATE-----\\n\" +\n    \"{FIRST}\\n\" + /* the \"second\"\n    half */ \"{SECOND}\\n\" +\n    \"-----END CERTIFICATE-----\\n\";\n"
        ));
    }

    #[test]
    fn base64_text_outside_the_strings_is_not_put_together() {
        // A body line without quotes between quoted lines: the block is
        // found, and its text is not put together around that line.
        for text in [
            format!(
                "String key =\n    \"-----BEGIN CERTIFICATE-----\\n\" +\n    \"{FIRST}\\n\" +\n    {BARE} +\n    \"{SECOND}\\n\" +\n    \"-----END CERTIFICATE-----\\n\";\n"
            ),
            format!(
                "key = \"-----BEGIN CERTIFICATE-----\" & vbCrLf & _\n      \"{FIRST}\" & vbCrLf & _\n{BARE}\n      \"{SECOND}\" & vbCrLf & _\n      \"-----END CERTIFICATE-----\"\n"
            ),
        ] {
            let found = scan(text.as_bytes(), &limits());
            assert_eq!(found.blocks.len(), 1, "{text}");
            let b = &found.blocks[0];
            assert_eq!(b.label, "CERTIFICATE");
            assert!(b.closed, "{text}");
            assert!(!b.decoded && b.data.is_empty(), "{text}");
        }
    }

    #[test]
    fn a_string_of_the_block_that_does_not_end_on_its_line_is_not_put_together() {
        let text = format!(
            "key = (\"-----BEGIN CERTIFICATE-----\"\n       \"{FIRST}\"\n       \"{BARE}\n       \"{SECOND}\"\n       \"-----END CERTIFICATE-----\")\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        assert!(!found.blocks[0].decoded && found.blocks[0].data.is_empty());
    }

    #[test]
    fn a_piece_with_an_escape_that_is_not_read_is_not_put_together() {
        for escape in ["\\b", "\\x0a", "\\u0007", "\\012"] {
            let text = format!(
                "key = \"-----BEGIN CERTIFICATE-----\" +\n      \"{BARE}\" +\n      \"{FIRST}{escape}\" +\n      \"{SECOND}\" +\n      \"-----END CERTIFICATE-----\"\n"
            );
            let found = scan(text.as_bytes(), &limits());
            assert_eq!(found.blocks.len(), 1, "{text}");
            let b = &found.blocks[0];
            assert!(b.closed && !b.decoded && b.data.is_empty(), "{text}");
            assert_eq!(b.not_read, Some(NOT_PUT_TOGETHER), "{text}");
        }
    }

    #[test]
    fn a_string_of_another_quote_that_does_not_end_is_taken_for_a_comment() {
        // Visual Basic: `'` starts a comment, and the comment holds quotes.
        reads_the_body(&format!(
            "key = \"-----BEGIN CERTIFICATE-----\" & vbCrLf & _ ' the \"first\" line\n      \"{FIRST}\" & vbCrLf & _ ' the next\n      \"{SECOND}\" & vbCrLf & _\n      \"-----END CERTIFICATE-----\"\n"
        ));
    }

    #[test]
    fn a_plus_sign_alone_on_a_line_of_a_plain_block_is_key_text() {
        // RFC 7468 lets a parser take lines of any length: the `+` is read
        // as part of the body, as the file holds it.
        let text = "-----BEGIN CMS-----\nAAEC\n+\nAwQ\n-----END CMS-----\n";
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1);
        let b = &found.blocks[0];
        assert!(b.decoded && b.closed);
        assert_eq!(
            b.data.as_slice(),
            decode_base64("AAEC+AwQ").unwrap().as_slice()
        );
        // A `+` that is data at the end of a quoted piece also stays.
        let text = format!("k := \"-----BEGIN CMS-----\" +\n\t\"{BARE}AA+\" +\n\t\"/w==\" +\n\t\"-----END CMS-----\"\n");
        let quoted = scan(text.as_bytes(), &limits());
        assert!(quoted.blocks[0].decoded && quoted.blocks[0].closed);
        let want = decode_base64(&format!("{BARE}AA+/w==")).unwrap();
        assert_eq!(quoted.blocks[0].data.as_slice(), want.as_slice());
    }

    #[test]
    fn a_header_value_written_in_a_string_keeps_its_quotes() {
        let text = format!(
            "String key = \"-----BEGIN RSA PRIVATE KEY-----\\n\" +\n    \"Proc-Type: 4,ENCRYPTED\\n\" +\n    \"DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\\n\" +\n    \"Comment: \\\"a key\\\"\\n\" +\n    \"\\n\" +\n    \"{BODY}\\n\" +\n    \"-----END RSA PRIVATE KEY-----\\n\";\n"
        );
        let found = scan(text.as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 1, "{text}");
        let b = &found.blocks[0];
        assert_eq!(b.header("comment"), Some("\"a key\""));
        assert_eq!(
            b.header("dek-info"),
            Some("AES-128-CBC,00112233445566778899AABBCCDDEEFF")
        );
        assert!(b.decoded && b.closed);
        assert_eq!(b.data.as_slice(), &BYTES);
    }

    #[test]
    fn two_blocks_packed_on_one_line_are_both_read() {
        let one =
            format!("\"-----BEGIN CERTIFICATE-----\" + \"{BODY}\" + \"-----END CERTIFICATE-----\"");
        let found = scan(format!("KEYS = {one} + {one}\n").as_bytes(), &limits());
        assert_eq!(found.blocks.len(), 2);
        assert!(found
            .blocks
            .iter()
            .all(|b| b.decoded && b.closed && b.data.as_slice() == BYTES));
    }

    #[test]
    fn a_block_in_a_form_that_is_not_put_together_is_one_block_not_read() {
        // Each line ends in markup or in an escape that is not taken for a
        // line break: the markers are there, and the text between them is
        // not put together.
        let lines = filler_lines("PUBLIC KEY");
        let html = format!("<p>{}</p>\n", lines.join("<br>\n"));
        let printf: String = lines
            .iter()
            .map(|l| format!("System.out.printf(\"{l}%n\");\n"))
            .collect();
        let hex = format!(
            "const char *k =\n{};\n",
            lines
                .iter()
                .map(|l| format!("  \"{l}\\x0a\"\n"))
                .collect::<String>()
        );
        let xml = format!(
            "<key>{}</key>\n",
            lines
                .iter()
                .map(|l| format!("{l}&#10;"))
                .collect::<String>()
        );
        for (text, line) in [(html, 1), (printf, 1), (hex, 2), (xml, 1)] {
            let found = scan(text.as_bytes(), &limits());
            assert_eq!(found.blocks.len(), 1, "{text}");
            let b = &found.blocks[0];
            assert_eq!((b.label.as_str(), b.line), ("PUBLIC KEY", line), "{text}");
            assert!(!b.decoded && b.data.is_empty(), "{text}");
        }
    }

    #[test]
    fn a_marker_split_over_two_strings_is_not_found() {
        let lines = filler_lines("PRIVATE KEY");
        let mut text = String::from("const key = \"-----BEGIN \" + \"PRIVATE KEY-----\\n\" +\n");
        for l in &lines[1..] {
            text.push_str(&format!("  \"{l}\\n\" +\n"));
        }
        no_block(&text);
    }

    #[test]
    fn a_mark_is_found_where_it_first_stands() {
        for (hay, needle, at) in [
            (&b"abc"[..], &b"abc"[..], Some(0)),
            (b"xxabc", b"abc", Some(2)),
            // Runs of the first byte, and a start that is broken off.
            (b"-------BEGIN ", b"-----BEGIN ", Some(2)),
            (b"ababac", b"abac", Some(2)),
            (b"aaaaab", b"aab", Some(3)),
            (b"ab", b"abc", None),
            (b"ababab", b"abc", None),
            (b"", b"a", None),
            (b"abc", b"", None),
            (b"abc", b"c", Some(2)),
        ] {
            assert_eq!(find(hay, needle), at, "{hay:?} {needle:?}");
            assert_eq!(find_ignoring_case(hay, needle), at);
        }
        assert_eq!(find_ignoring_case(b"x IN dnsKEY 1", b"DNSKEY"), Some(5));
        assert_eq!(find(b"x IN dnsKEY 1", b"DNSKEY"), None);
        // The same answers as the plain search, on text made of few letters.
        let mut state = 7u32;
        for _ in 0..2000 {
            let mut byte = || {
                state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
                b'a' + ((state >> 16) % 3) as u8
            };
            let hay: Vec<u8> = (0..40).map(|_| byte()).collect();
            let needle: Vec<u8> = (0..3).map(|_| byte()).collect();
            let plain = hay.windows(3).position(|w| w == needle);
            assert_eq!(find(&hay, &needle), plain);
        }
    }
}
