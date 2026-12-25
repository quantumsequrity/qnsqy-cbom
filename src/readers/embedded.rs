//! Keys and certificates that lie inside a text file in an encoded form.
//!
//! Four forms are read. The first is base64 of a whole PEM text:
//!
//! A Kubernetes Secret, a Helm values file, a CI variable file or a JSON
//! configuration often holds a certificate or a private key as one base64
//! string of the whole PEM text. The PEM reader does not see it: the file
//! has no `-----BEGIN` line. This reader looks for the base64 of that line,
//! decodes the string, and hands the PEM text to the PEM reader. Text may
//! stand before the line in what was encoded, so its base64 has three
//! possible forms.
//!
//! The place of such a find is written `file!/embedded-pem-N`, the way a
//! file inside an archive is written.
//!
//! The second form is bare base64 of DER, with no PEM lines around it: the
//! certificate in SAML metadata and in an XML signature, a value of an LDIF
//! file, the data of a configuration profile, a key in a YAML, JSON or
//! environment file (`NAME=MIIB...`). A DER structure starts with its tag
//! and its length, so its base64 starts with `M` and its first characters
//! say how long it is. That many characters are decoded and handed to the
//! readers of binary formats. A find is written `file!/embedded-der-N`. What
//! another reader has already found in the file (the body of a PEM block, a
//! certificate of a JWK) is not reported a second time.
//!
//! The third form is DER written as hexadecimal numbers: `3082...`,
//! `30 82`, `30:82`, `0x30, 0x82`, `\x30\x82`. A find is written
//! `file!/embedded-hex-N`.
//!
//! The fourth form is a PEM text in the encoding of a web address
//! (`-----BEGIN%20CERTIFICATE-----%0A...`), as proxies hand a client's
//! certificate on.
//!
//! The text of one value may be broken over lines, with a mark or the number
//! of the line before each, and over the strings of source code. In every form
//! a find counts only when the reader of the format reads what was decoded.
//!
//! The content of a public key may have any value. A number or a word of the
//! text around it that is taken for a part of it gives another key, and no
//! reader notices. So what is put together has to look like one text: lines of
//! one length, or groups of one length, and numbers that go on counting. A
//! text that would give a key and does not look like that gives none, and the
//! file is said to be read in part.

use super::{keys, pemfile, winreg, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{Asset, AssetKind, Found};
use crate::parse::lineno::LineNumber;
use crate::parse::looks_like_text;
use crate::parse::pem::{decode_base64_run, find};
use std::collections::BTreeSet;
use std::ops::Range;
use zeroize::Zeroizing;

/// What this reader looks for.
pub const ABOUT: &str =
    "Keys and certificates in an encoded form inside a text file: base64 of PEM \
     (Kubernetes Secrets, configuration and variable files), bare base64 of DER (SAML \
     metadata, XML signatures, LDIF, configuration profiles), DER as hexadecimal numbers, and \
     PEM in the encoding of web addresses";

/// The base64 of `-----BEGIN `, by how many bytes of the encoded text stand
/// before it in its group of three: the characters that are the same
/// whatever stands around it, and characters that fill up the first group.
const MARKS: [(&[u8], &str, usize); 3] = [
    (b"LS0tLS1CRUdJTi", "", 0),
    (b"0tLS0tQkVHSU4g", "AC", 1),
    (b"tLS0tLUJFR0lOI", "AAA", 2),
];
/// The largest base64 string decoded.
const MAX_ENCODED: usize = 2 * 1024 * 1024;
/// The most strings decoded from one file.
const MAX_BLOCKS: usize = 200;
/// The smallest DER structure looked for, in bytes: a public key of 32
/// bytes in its `SubjectPublicKeyInfo` is 44.
const MIN_DER: usize = 40;
/// The most places in one file at which a DER structure is tried.
const MAX_CANDIDATES: usize = 5_000;
/// The most characters looked at for all the strings of one file together: a
/// text can claim many long structures that overlap.
const MAX_WORK: usize = 64 * 1024 * 1024;
/// The longest code between two strings of one value, or two numbers.
const MAX_JOINT: usize = 256;
/// The letters that stand before the quote of a string and say what kind of
/// string it is, as in `b"..."`.
const STRING_KINDS: &[u8] = b"bBrRfFuUL@$";
/// The longest mark before the lines of a value.
const MAX_MARK: usize = 32;
/// The longest text before a value on its line in which a number is looked
/// for.
const MAX_LEAD: usize = 128;
/// From this length on, characters behind a value are no word and no number.
const WORD: usize = 16;
/// The longest group that a value is written in, several on a line. Longer
/// ones are the columns of a table.
const GROUP: usize = 40;

fn is_base64(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'-' | b'_')
}

fn is_quote(byte: u8) -> bool {
    matches!(byte, b'"' | b'\'' | b'`')
}

/// What stands on the line before `start`, when that is at most `most` bytes.
fn line_before(data: &[u8], start: usize, most: usize) -> Option<&[u8]> {
    let from = start.saturating_sub(most);
    let near = data.get(from..start)?;
    match near.iter().rposition(|b| *b == b'\n') {
        Some(at) => near.get(at + 1..),
        None if from == 0 => Some(near),
        None => None,
    }
}

/// Whether a character is the sign of a comment, a diff, a mail or a list, or
/// a quote.
fn is_mark(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || is_quote(byte)
        || matches!(
            byte,
            b'/' | b'*' | b'#' | b'>' | b';' | b'|' | b'%' | b'!' | b'-' | b'+'
        )
}

/// What stands on the line before a value when it is only a mark: the sign
/// of a comment, a diff, a mail or a list, and quotes.
fn mark_before(data: &[u8], start: usize) -> &[u8] {
    line_before(data, start, MAX_MARK)
        .filter(|line| line.iter().all(|b| is_mark(*b)))
        .unwrap_or(&[])
}

/// What breaks up the text of a value between two of its runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Break {
    /// The strings of source code, joined: what stands in them is all text
    /// of the value
    Joined,
    /// White space on a line, or a sign between two numbers
    Blank,
    /// The end of a line, or of one string of a list
    Line,
}

/// What stands between two characters of a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Joint {
    /// A character of the text, written as a code
    Is(char),
    Break(Break),
}

const LINE: Joint = Joint::Break(Break::Line);
const BLANK: Joint = Joint::Break(Break::Blank);

/// The characters that JSON, XML and web addresses write as a code, and
/// written line breaks: the code in lower case, and what it stands for.
const CODES: [(&[u8], Joint); 25] = [
    (b"\\\\n", LINE),
    (b"\\\\r", LINE),
    (b"\\n", LINE),
    (b"\\r", LINE),
    (b"\\t", BLANK),
    (b"\\/", Joint::Is('/')),
    (b"\\u002b", Joint::Is('+')),
    (b"\\u002f", Joint::Is('/')),
    (b"\\x2b", Joint::Is('+')),
    (b"\\x2f", Joint::Is('/')),
    (b"%2b", Joint::Is('+')),
    (b"%2f", Joint::Is('/')),
    (b"%0a", LINE),
    (b"%0d", LINE),
    (b"%20", BLANK),
    (b"&#10;", LINE),
    (b"&#13;", LINE),
    (b"&#xa;", LINE),
    (b"&#xd;", LINE),
    (b"&#x0a;", LINE),
    (b"&#x0d;", LINE),
    (b"&#43;", Joint::Is('+')),
    (b"&#x2b;", Joint::Is('+')),
    (b"&#47;", Joint::Is('/')),
    (b"&#x2f;", Joint::Is('/')),
];

/// Whether a backslash stands here with which a line goes on. Only the
/// backslash is taken: what stands before the next line is taken off behind
/// the line break.
fn goes_on(rest: &[u8]) -> bool {
    rest.starts_with(b"\\\n") || rest.starts_with(b"\\\r\n")
}

/// What stands before the lines of a value behind its first.
enum Lead<'a> {
    /// The sign of a comment, a diff, a mail or a list. A line may lack it.
    Mark(&'a [u8]),
    /// The number of the line. A line on which the numbers do not go on does
    /// not belong to the value.
    Number(LineNumber),
}

/// How the text of a value is put together.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Way {
    /// Only what is one value by its form: numbers of lines are taken off,
    /// and words and numbers of the text around it do not become a part of it
    Strict,
    /// As the strict way, where the bytes before the value are no number of
    /// the line
    WithoutNumbers,
    /// Every character that could belong to it. Such a text gives no key: it
    /// tells that something stands here that was not read.
    Loose,
}

/// A value that the text around it breaks up.
struct Value<'a> {
    data: &'a [u8],
    /// Where the value starts, or the string that it starts in
    start: usize,
    quote: Option<u8>,
    /// What stands before that on its line, when it is short
    own: Option<&'a [u8]>,
    way: Way,
    /// Known once the first line has ended
    lead: Option<Lead<'a>>,
    /// Every line behind the first starts with what stands before the value
    /// on the first
    repeats: bool,
    /// Every line behind the first starts with the first word before it
    same_first: bool,
}

impl<'a> Value<'a> {
    fn new(data: &'a [u8], at: usize, way: Way) -> Self {
        let before = data.get(..at).unwrap_or(&[]);
        let quote = before.last().copied().filter(|b| is_quote(*b));
        let start = if quote.is_some() {
            let before = before.get(..at.saturating_sub(1)).unwrap_or(&[]);
            let kinds = before.iter().rev().take(2);
            let kinds = kinds.take_while(|b| STRING_KINDS.contains(b)).count();
            before.len() - kinds
        } else {
            at
        };
        Self {
            data,
            start,
            quote,
            own: line_before(data, start, MAX_LEAD),
            way,
            lead: None,
            repeats: true,
            same_first: true,
        }
    }

    /// How much of the line that starts at `at` stands before the text of the
    /// value, or nothing when that line does not belong to it. `bytes` are
    /// those on the first line of a dump, which may write the place of each
    /// line before it.
    fn next_line(&mut self, at: usize, bytes: Option<u32>) -> Option<usize> {
        let rest = self.data.get(at..).unwrap_or(&[]);
        let near = rest.get(..MAX_LEAD).unwrap_or(rest);
        let line = near.split(|b| *b == b'\n').next().unwrap_or(near);
        if self.lead.is_none() {
            if self.way == Way::Strict && line.trim_ascii().is_empty() {
                return Some(0);
            }
            self.lead = Some(self.lead_of(line, bytes));
        }
        self.repeats &= self.own.is_some_and(|own| line.starts_with(own));
        let word = |text: &'a [u8]| text.split(u8::is_ascii_whitespace).find(|w| !w.is_empty());
        self.same_first &= self
            .own
            .and_then(word)
            .is_some_and(|own| word(line) == Some(own));
        match self.lead.as_mut()? {
            Lead::Mark(mark) => {
                let bare = mark.trim_ascii_end();
                Some(if line.starts_with(mark) {
                    mark.len()
                } else if line.starts_with(bare) {
                    bare.len()
                } else {
                    0
                })
            }
            Lead::Number(number) => number.skip(line),
        }
    }

    /// What stands before the lines, by the first and the one behind it.
    fn lead_of(&self, line: &[u8], bytes: Option<u32>) -> Lead<'a> {
        let number = self
            .own
            .filter(|_| self.way == Way::Strict)
            .and_then(|own| {
                LineNumber::before(own, line, 1, 10).or_else(|| {
                    let bytes = bytes?;
                    [16, 10, 8]
                        .into_iter()
                        .find_map(|radix| LineNumber::before(own, line, bytes, radix))
                })
            });
        match number {
            Some(number) => Lead::Number(number),
            None => Lead::Mark(mark_before(self.data, self.start)),
        }
    }

    /// The lines behind the first on which the numbers went on counting.
    fn counted(&self) -> u32 {
        match &self.lead {
            Some(Lead::Number(number)) => number.counted,
            _ => 0,
        }
    }

    /// Whether the same characters stand before every line of the value and
    /// may be a part of it or not (`ab` before the bytes of a dump).
    fn is_repeated(&self) -> bool {
        self.repeats
            && matches!(self.lead, Some(Lead::Mark(_)))
            && self.own.is_some_and(|own| !own.iter().all(|b| is_mark(*b)))
    }

    /// Whether a name or other text stands before the value on its first
    /// line, so that this line may hold less of the value than the others.
    fn is_named(&self) -> bool {
        let Some(own) = self.own else {
            return true;
        };
        let own = match &self.lead {
            Some(Lead::Number(number)) => number.behind(own).unwrap_or(own),
            _ => own,
        };
        !own.iter().all(|b| is_mark(*b))
    }

    /// Whether the first line of a dump is as long as the others only with the
    /// number before the value: `width` digits, of which `held` are the
    /// value's. That number is one of a column, unless the line above shows
    /// that the value starts inside a longer dump. Several numbers before it
    /// are a column where every line starts with the same one.
    fn is_in_a_column(&self, held: usize, width: usize) -> bool {
        let Some(own) = self.own else {
            return false;
        };
        let of_a_dump = |b: &u8| {
            b.is_ascii_hexdigit()
                || b.is_ascii_whitespace()
                || matches!(*b, b':' | b',' | b'-' | b'+' | b'_')
        };
        // The numbers right before the end of a text, and their digits.
        let numbers = |text: &[u8]| {
            let from = text
                .iter()
                .rposition(|b| !of_a_dump(b))
                .map_or(0, |at| at + 1);
            let text = text.get(from..).unwrap_or(&[]);
            let words = text.split(|b| !b.is_ascii_hexdigit()).map(<[u8]>::len);
            words
                .filter(|length| *length > 0)
                .fold((0usize, 0usize), |(n, all), length| (n + 1, all + length))
        };
        let above = (self.start - own.len()).checked_sub(1).and_then(|end| {
            let near = self.data.get(end.saturating_sub(GROUP * MAX_LEAD)..end)?;
            near.rsplit(|b| *b == b'\n').next()
        });
        let (count, digits) = numbers(own);
        digits + held == width
            && (count == 1 || self.same_first)
            && !above.is_some_and(|line| line.iter().all(of_a_dump) && numbers(line).1 == width)
    }

    /// What breaks up base64 text at `at`: its length, and the character that
    /// it stands for when it is a written one.
    fn joint(&mut self, at: usize) -> Option<(usize, Joint)> {
        let rest = self.data.get(at..)?;
        let byte = *rest.first()?;
        if byte == b'\n' {
            return self.next_line(at + 1, None).map(|lead| (1 + lead, LINE));
        }
        if byte.is_ascii_whitespace() {
            return Some((1, BLANK));
        }
        if self.quote == Some(byte) {
            return self.between_strings(at, byte);
        }
        if goes_on(rest) {
            return Some((1, LINE));
        }
        CODES.iter().find_map(|(code, stands_for)| {
            rest.get(..code.len())
                .filter(|text| text.eq_ignore_ascii_case(code))
                .map(|_| (code.len(), *stands_for))
        })
    }

    /// The code between two strings of one value, from the quote at `start`
    /// that closes the first to behind the quote that opens the next: white
    /// space, a joining operator, brackets, a line that goes on, a comment.
    fn between_strings(&mut self, start: usize, quote: u8) -> Option<(usize, Joint)> {
        let rest = self.data.get(start..)?;
        let mut kind = Break::Joined;
        let mut at = 1usize;
        while at < MAX_JOINT {
            let here = rest.get(at..)?;
            let byte = *here.first()?;
            // A comment that is longer joins nothing.
            let near = here.get(..MAX_JOINT).unwrap_or(here);
            at += if byte == quote {
                return Some((at + 1, Joint::Break(kind)));
            } else if here.get(1) == Some(&quote) && STRING_KINDS.contains(&byte) {
                1
            } else if here.starts_with(b"//") || byte == b'#' {
                near.iter().position(|b| *b == b'\n')?
            } else if here.starts_with(b"/*") {
                find(near, b"*/")? + 2
            } else if byte == b'\n' {
                1 + self.next_line(start + at + 1, None)?
            } else if byte.is_ascii_whitespace()
                || matches!(byte, b'+' | b'.' | b'&' | b'_' | b',' | b'\\' | b'(' | b')')
            {
                if byte == b',' {
                    kind = Break::Line;
                }
                1
            } else {
                return None;
            };
        }
        None
    }

    /// What breaks up a hexadecimal text at `at`, behind `bytes` bytes of it.
    fn hex_joint(&mut self, at: usize, bytes: usize) -> Option<(usize, Break)> {
        let rest = self.data.get(at..)?;
        let byte = *rest.first()?;
        if byte == b'\n' {
            let lead = self.next_line(at + 1, u32::try_from(bytes).ok())?;
            return Some((1 + lead, Break::Line));
        }
        if is_quote(byte) {
            return Some((1, Break::Joined));
        }
        if byte.is_ascii_whitespace() || matches!(byte, b':' | b',' | b'-' | b'+' | b'_') {
            return Some((1, Break::Blank));
        }
        // A comment that is longer joins nothing.
        let near = rest.get(..=MAX_JOINT).unwrap_or(rest);
        if rest.starts_with(b"//") {
            let end = near.iter().position(|b| *b == b'\n')?;
            return Some((end, Break::Blank));
        }
        if rest.starts_with(b"/*") {
            return find(near, b"*/").map(|end| (end + 2, Break::Blank));
        }
        if goes_on(rest) {
            return Some((1, Break::Line));
        }
        [
            (&b"\\n"[..], Break::Line),
            (b"\\r", Break::Line),
            (b"(byte)", Break::Joined),
            (b"(char)", Break::Joined),
        ]
        .into_iter()
        .find(|(text, _)| rest.starts_with(text))
        .map(|(text, kind)| (text.len(), kind))
    }
}

/// Characters of a value with nothing between them.
#[derive(Debug, Clone, Copy)]
struct Run {
    length: usize,
    /// What stands before it
    after: Break,
}

/// Whether the runs of a text are one value that was broken up. A value that
/// was cut, with a word, a number or another value behind it, looks the same
/// but for its lines: those of one text have one length, except the last,
/// and the first where a name stands before it (`named`).
///
/// `exact` says that the value ends where its last run ends, and `more` that
/// another word follows on that line.
fn one_value(runs: &[Run], exact: bool, more: bool, named: bool) -> bool {
    let Some((first, others)) = runs.split_first() else {
        return true;
    };
    let Some((last, middle)) = others.split_last() else {
        return true;
    };
    if others.iter().all(|run| run.after == Break::Joined) {
        return last.length >= WORD || exact;
    }
    let Some(width) = middle.first().map(|run| run.length) else {
        // Two runs do not show how the text was broken up.
        return exact && !more;
    };
    let one_line = others.iter().all(|run| run.after != Break::Line);
    let one_group = others.iter().all(|run| run.after != Break::Blank);
    let first_fits = first.length == width || (first.length < width && (named || one_line));
    let last_fits =
        last.length == width || (last.length < width && (last.length >= WORD || (exact && !more)));
    middle.iter().all(|run| run.length == width)
        && first_fits
        && last_fits
        && (one_line || one_group || width <= GROUP)
}

/// Adds characters to the runs of a value.
fn add_run(runs: &mut Vec<Run>, gap: Option<Break>, length: usize) {
    match (gap, runs.last_mut()) {
        (None, Some(run)) => run.length += length,
        _ => runs.push(Run {
            length,
            after: gap.unwrap_or(Break::Joined),
        }),
    }
}

/// Whether other words follow on the line behind the end of a value.
fn more_on_the_line(rest: &[u8]) -> bool {
    let text = rest.iter().find(|b| !matches!(**b, b' ' | b'\t'));
    rest.first().is_some_and(|b| matches!(*b, b' ' | b'\t'))
        && text.is_some_and(u8::is_ascii_alphanumeric)
}

/// Whether the last run of base64 text ends a value: behind the name of the
/// next entry stands a colon or an equals sign, and behind a word of a
/// sentence other signs.
fn can_end(rest: &[u8], quote: Option<u8>) -> bool {
    let padding = rest.iter().take_while(|b| **b == b'=').count();
    let rest = rest.get(padding..).unwrap_or(&[]);
    match rest.first() {
        None => true,
        Some(b) if b.is_ascii_whitespace() => {
            let sign = rest.iter().find(|b| !matches!(**b, b' ' | b'\t'));
            padding > 0 || !sign.is_some_and(|b| matches!(*b, b'=' | b':'))
        }
        Some(b) if is_quote(*b) => padding != 1 || quote == Some(*b),
        // The point that ends a sentence, and a typographic quote.
        Some(b'.') => rest.get(1).is_none_or(u8::is_ascii_whitespace),
        Some(b) => b"<>&\\,;)]}%|*#-".contains(b) || !b.is_ascii(),
    }
}

/// Text taken out of what surrounds it.
struct Taken {
    text: Zeroizing<String>,
    /// Where the text ends in the file.
    end: usize,
    /// It is one value by its form.
    whole: bool,
}

/// Add a character to a text that may be a key. A text that grows is copied
/// by this function, so that no copy of it stays behind in the memory; and it
/// starts small, because a file can hold very many short ones.
fn push(text: &mut Zeroizing<String>, c: char) {
    if text.len() + c.len_utf8() > text.capacity() {
        let mut larger = Zeroizing::new(String::with_capacity((text.capacity() * 2).max(1024)));
        larger.push_str(text);
        *text = larger;
    }
    text.push(c);
}

/// The same for the bytes of a value.
fn push_byte(bytes: &mut Zeroizing<Vec<u8>>, byte: u8) {
    if bytes.len() == bytes.capacity() {
        let mut larger = Zeroizing::new(Vec::with_capacity((bytes.capacity() * 2).max(1024)));
        larger.extend_from_slice(bytes);
        *bytes = larger;
    }
    bytes.push(byte);
}

/// The base64 text that starts at `start`, at most `wanted` characters of
/// it, without what breaks it up. A text is in one alphabet: the standard
/// one, or the one of web addresses.
fn base64_text(data: &[u8], start: usize, wanted: usize, way: Way) -> Taken {
    let mut value = Value::new(data, start, way);
    let mut text = Zeroizing::new(String::new());
    let mut web: Option<bool> = None;
    let mut runs: Vec<Run> = Vec::new();
    let mut gap: Option<Break> = None;
    let mut at = start;
    let mut end = start;
    while text.len() < wanted {
        let rest = data.get(at..).unwrap_or(&[]);
        let Some(&byte) = rest.first() else { break };
        let (length, joint) = if is_base64(byte) {
            (1, Joint::Is(char::from(byte)))
        } else {
            match value.joint(at) {
                Some(found) => found,
                None => break,
            }
        };
        match joint {
            Joint::Break(kind) => {
                // The next string or line of a list is a value of its own.
                let next = rest.get(length..).unwrap_or(&[]);
                if next.starts_with(MARKS[0].0) {
                    break;
                }
                gap = Some(gap.map_or(kind, |have| have.max(kind)));
            }
            Joint::Is(c) => {
                if !c.is_ascii_alphanumeric() {
                    let of_web = matches!(c, '-' | '_');
                    if web.is_some_and(|known| known != of_web) || rest.starts_with(b"-----") {
                        break;
                    }
                    web = Some(of_web);
                }
                if gap.is_some() && way != Way::Loose && starts_another(rest, &text) {
                    break;
                }
                add_run(&mut runs, gap.take(), 1);
                push(&mut text, c);
                end = at + length;
            }
        }
        at += length;
    }
    let mut whole = true;
    if way != Way::Loose && runs.len() > 1 && text.len() == wanted {
        // The last run to its end, as far as that shows that it is too long.
        let taken = runs.last().map_or(0, |run| run.length);
        let longest = runs.iter().map(|run| run.length).max().unwrap_or(0);
        let mut length = taken;
        let mut behind = end;
        while length <= longest {
            let rest = data.get(behind..).unwrap_or(&[]);
            let step = match rest.first() {
                Some(_) if rest.starts_with(b"-----") => break,
                Some(b) if is_base64(*b) => 1,
                Some(b'\\' | b'%' | b'&') => match value.joint(behind) {
                    Some((step, Joint::Is(_))) => step,
                    _ => break,
                },
                _ => break,
            };
            length += 1;
            behind += step;
        }
        if let Some(last) = runs.last_mut() {
            last.length = length;
        }
        let rest = data.get(behind..).unwrap_or(&[]);
        whole = can_end(rest, value.quote)
            && one_value(
                &runs,
                length == taken,
                more_on_the_line(rest),
                value.is_named(),
            );
    }
    Taken { text, end, whole }
}

/// How long a structure is by its first bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Length {
    Known(usize),
    /// The length is left open (BER), as in a CMS message made as a stream.
    Open,
}

/// The length of the structure that starts with these bytes: a SEQUENCE
/// whose content starts with a SEQUENCE, a number or an identifier, as
/// every key, certificate and message does.
fn der_length(bytes: &[u8]) -> Option<Length> {
    if bytes.first() != Some(&0x30) {
        return None;
    }
    let long = |count: usize, least: usize| {
        let length = bytes
            .get(2..2 + count)?
            .iter()
            .fold(0usize, |n, b| n << 8 | usize::from(*b));
        (length >= least).then_some((2 + count, length))
    };
    let (header, length) = match *bytes.get(1)? {
        short @ 0..=0x7F => (2, usize::from(short)),
        0x80 => {
            // The identifier of a CMS content type (1.2.840.113549.1.7).
            let cms = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x07];
            return (bytes.get(2..12)? == cms).then_some(Length::Open);
        }
        0x81 => long(1, 0x80)?,
        0x82 => long(2, 0x100)?,
        0x83 => long(3, 0x1_0000)?,
        _ => return None,
    };
    let total = header + length;
    let inside = matches!(*bytes.get(header)?, 0x30 | 0x02 | 0x06 | 0x0A);
    (inside && total >= MIN_DER).then_some(Length::Known(total))
}

/// What stands in the structure that starts with these bytes, behind its tag
/// and its length.
fn inside(bytes: &[u8]) -> &[u8] {
    let header = match bytes.get(1) {
        Some(0x81) => 3,
        Some(0x82) => 4,
        Some(0x83) => 5,
        _ => 2,
    };
    bytes.get(header..).unwrap_or(&[])
}

/// Whether these bytes start a public key. Its content is a long number or a
/// string of bytes that may have any value, so nothing in it shows that
/// something else was put into it.
fn is_public_key(bytes: &[u8]) -> bool {
    der_length(bytes).is_some()
        && matches!(
            inside(bytes),
            [0x30, 0..=0x7F, 0x06, ..] | [0x02, 0x21..=0x7F | 0x81..=0x83, ..]
        )
}

/// Whether these bytes start a key, a certificate or a message, more surely
/// than by a length alone.
fn starts_a_structure(bytes: &[u8]) -> bool {
    let known = |tag: &u8| matches!(*tag, 0x30 | 0x02 | 0x06 | 0xA0);
    der_length(bytes).is_some()
        && match inside(bytes) {
            [0x02, 0x01, 0..=3, ..] | [0x02, 0x81..=0x83, ..] | [0x06, ..] => true,
            [0x30, 0x81, _, tag, ..]
            | [0x30, 0x82, _, _, tag, ..]
            | [0x30, 0x26..=0x7F, tag, ..]
            | [0x30, _, tag @ 0x06, ..] => known(tag),
            _ => false,
        }
}

/// The bytes of a public key before the RSA key inside it, which starts like
/// a structure of its own.
const BEFORE_INNER_KEY: usize = 24;

/// Whether the base64 text `rest` is the next value of a list, behind a
/// public key that was cut.
fn starts_another(rest: &[u8], text: &str) -> bool {
    let first = |text: &str| decode_base64_run(text.get(..16)?);
    rest.first() == Some(&b'M')
        && text.len() * 3 != BEFORE_INNER_KEY * 4
        && first(text).is_some_and(|bytes| is_public_key(&bytes))
        && rest
            .get(..16)
            .and_then(|run| std::str::from_utf8(run).ok())
            .and_then(first)
            .is_some_and(|bytes| starts_a_structure(&bytes))
}

/// The structure whose base64 starts here, and where its text ends.
fn base64_der(
    data: &[u8],
    start: usize,
    way: Way,
    work: &mut usize,
) -> Option<(Zeroizing<Vec<u8>>, usize)> {
    let first = decode_base64_run(&base64_text(data, start, 16, way).text)?;
    let length = der_length(&first)?;
    let wanted = match length {
        Length::Known(total) => (total * 4).div_ceil(3),
        Length::Open => MAX_ENCODED,
    };
    if wanted > MAX_ENCODED {
        return None;
    }
    let mut taken = base64_text(data, start, wanted, way);
    *work += taken.end.saturating_sub(start);
    let mut decoded = decode_base64_run(&taken.text)?;
    let total = match length {
        Length::Known(total) => total,
        Length::Open => {
            let (_, rest) = crate::parse::ber::parse(&decoded, 64)?;
            decoded.len() - rest.len()
        }
    };
    if decoded.len() < total {
        return None;
    }
    decoded.truncate(total);
    if length == Length::Open {
        taken = base64_text(data, start, (total * 4).div_ceil(3), way);
    }
    taken.whole.then_some((decoded, taken.end))
}

/// How source code marks a hexadecimal number.
const HEX_PREFIXES: [&[u8]; 6] = [b"0x", b"0X", b"\\x", b"\\X", b"&H", b"&h"];

/// Whether a hexadecimal text can start here, and the mark before it.
fn hex_start(data: &[u8], start: usize) -> Option<Option<&[u8]>> {
    let before = data.get(..start)?;
    let prefix = HEX_PREFIXES.iter().find(|p| before.ends_with(p)).copied();
    let free = before.last().is_none_or(|b| !b.is_ascii_alphanumeric());
    (prefix.is_some() || free).then_some(prefix)
}

fn hex_digit(byte: Option<&u8>) -> Option<u8> {
    byte.and_then(|b| char::from(*b).to_digit(16))
        .and_then(|value| u8::try_from(value).ok())
}

/// The digits on one line of a hexadecimal text.
#[derive(Default)]
struct Row {
    digits: usize,
    /// Where the last digits with nothing between them stand
    last: std::ops::Range<usize>,
}

/// Whether the lines of a hexadecimal text hold equally many digits, as those
/// of one value do. The last may hold fewer, and so may the first where a
/// name stands before it. Lines that each end in the next number of a count
/// are a listing with its numbers behind the lines.
fn even_rows(data: &[u8], rows: &[Row], value: &Value<'_>) -> bool {
    let Some((last, full)) = rows.split_last() else {
        return true;
    };
    let Some((first, middle)) = full.split_first() else {
        return true;
    };
    let named = value.is_named();
    let width = middle.first().unwrap_or(first).digits;
    let even = middle.iter().all(|row| row.digits == width)
        && (first.digits == width
            || (named && first.digits < width && !value.is_in_a_column(first.digits, width)))
        && (last.digits <= width || (named && middle.is_empty()));
    let number = |row: &Row, radix: u32| {
        let digits = std::str::from_utf8(data.get(row.last.clone())?).ok()?;
        u64::from_str_radix(digits, radix).ok()
    };
    let goes_on = |pair: &[Row], radix: u32| match pair {
        [one, next] => number(one, radix)
            .and_then(|n| n.checked_add(1))
            .is_some_and(|n| number(next, radix) == Some(n)),
        _ => false,
    };
    let counts = |radix: u32| full.len() > 1 && full.windows(2).all(|pair| goes_on(pair, radix));
    even && !counts(10) && !counts(16)
}

/// The bytes of a hexadecimal text.
struct Bytes {
    bytes: Zeroizing<Vec<u8>>,
    /// Where the text ends in the file.
    end: usize,
    /// It is one value by its form.
    whole: bool,
    /// The lines behind the first that had the next number of a listing.
    counted: u32,
}

/// The bytes that hexadecimal numbers from `start` on stand for, at most
/// `wanted` of them, and where the text ends. The mark of a number stands
/// before each (`0x30, 0x82`) or only before the first (`0x3082`).
fn hex_bytes(data: &[u8], start: usize, prefix: Option<&[u8]>, wanted: usize, way: Way) -> Bytes {
    let mut out = Zeroizing::new(Vec::new());
    let mut each = prefix.map_or(Some(false), |_| None);
    let mut value = Value::new(data, start - prefix.map_or(0, <[u8]>::len), way);
    let mut runs: Vec<Run> = Vec::new();
    let mut rows: Vec<Row> = Vec::new();
    let mut gap: Option<Break> = None;
    let mut at = start;
    let mut end = start;
    'bytes: while out.len() < wanted {
        let Some(high) = hex_digit(data.get(at)) else {
            break;
        };
        let digits = match hex_digit(data.get(at + 1)) {
            Some(low) => {
                push_byte(&mut out, high << 4 | low);
                2
            }
            // `0x5` is a number of one digit.
            None if each == Some(true) => {
                push_byte(&mut out, high);
                1
            }
            None => break,
        };
        if rows.is_empty() || gap == Some(Break::Line) {
            rows.push(Row::default());
        }
        if let Some(row) = rows.last_mut() {
            let from = match gap {
                None if row.digits > 0 => row.last.start,
                _ => at,
            };
            row.digits += digits;
            row.last = from..at + digits;
        }
        add_run(&mut runs, gap.take(), digits);
        at += digits;
        end = at;
        let limit = at + MAX_JOINT;
        // Strings that are joined hold only text of the value; those of a
        // list are like its lines.
        let (mut quoted, mut list) = (false, false);
        loop {
            let rest = data.get(at..).unwrap_or(&[]);
            if let Some(p) = prefix.filter(|p| each != Some(false) && rest.starts_with(p)) {
                each = Some(true);
                at += p.len();
                break;
            }
            if each != Some(true) && hex_digit(rest.first()).is_some() {
                each = Some(false);
                break;
            }
            match value.hex_joint(at, out.len()) {
                Some((step, kind)) if at + step <= limit => {
                    quoted |= rest.first().is_some_and(|b| is_quote(*b));
                    list |= rest.first() == Some(&b',');
                    gap = Some(gap.map_or(kind, |have| have.max(kind)));
                    at += step.max(1);
                }
                _ => break 'bytes,
            }
        }
        if quoted && !list {
            gap = Some(Break::Joined);
        }
        if way != Way::Loose
            && gap == Some(Break::Line)
            && out.len() != BEFORE_INNER_KEY
            && data.get(at) == Some(&b'3')
            && is_public_key(&out)
            && starts_a_structure(&hex_bytes(data, at, prefix, 12, Way::Loose).bytes)
        {
            // The next value of a list.
            break;
        }
    }
    let mut whole = true;
    if way != Way::Loose && each != Some(true) && runs.len() > 1 && out.len() == wanted {
        let taken = runs.last().map_or(0, |run| run.length);
        let longest = runs.iter().map(|run| run.length).max().unwrap_or(0);
        let rest = data.get(end..).unwrap_or(&[]);
        let digits = rest.iter().take(longest + 1);
        let digits = digits.take_while(|b| b.is_ascii_hexdigit()).count();
        if let Some(last) = runs.last_mut() {
            last.length = taken + digits;
        }
        if let Some(last) = rows.last_mut() {
            last.digits += digits;
        }
        let rest = rest.get(digits..).unwrap_or(&[]);
        whole = !rest.first().is_some_and(u8::is_ascii_alphanumeric)
            && !value.is_repeated()
            && even_rows(data, &rows, &value)
            && one_value(&runs, digits == 0, more_on_the_line(rest), value.is_named());
    }
    Bytes {
        bytes: out,
        end,
        whole,
        counted: value.counted(),
    }
}

/// The structure whose hexadecimal text starts here, and where that ends.
fn hex_der(
    data: &[u8],
    start: usize,
    way: Way,
    work: &mut usize,
) -> Option<(Zeroizing<Vec<u8>>, usize)> {
    let prefix = hex_start(data, start)?;
    let first = hex_bytes(data, start, prefix, 12, way).bytes;
    let Length::Known(total) = der_length(&first)? else {
        return None;
    };
    if total > MAX_ENCODED {
        return None;
    }
    let mut taken = hex_bytes(data, start, prefix, total, way);
    *work += taken.end.saturating_sub(start);
    if way == Way::Strict && taken.bytes.len() < total && taken.counted == 1 {
        // A byte before the value and one at the start of the next line that
        // seemed to be the numbers of two lines.
        taken = hex_bytes(data, start, prefix, total, Way::WithoutNumbers);
        *work += taken.end.saturating_sub(start);
    }
    (taken.bytes.len() == total && taken.whole).then_some((taken.bytes, taken.end))
}

/// The PEM blocks of a text that the PEM reader has an entry for, read or said
/// as not read: where each starts and where it ends.
fn blocks_with_an_entry(data: &[u8], rel: &str, out: &Found) -> Vec<(usize, usize)> {
    let lines: BTreeSet<usize> = out
        .assets
        .iter()
        .flat_map(|asset| &asset.occurrences)
        .filter(|o| {
            let context = o.context.as_deref().unwrap_or("");
            o.location == rel && context.starts_with("PEM block ")
        })
        .filter_map(|o| usize::try_from(o.line?).ok())
        .collect();
    let mut blocks = Vec::new();
    if lines.is_empty() {
        return blocks;
    }
    let mut open: Option<usize> = None;
    let (mut from, mut line) = (0usize, 1usize);
    while let Some(found) = data.get(from..).and_then(|rest| find(rest, b"-----")) {
        let at = from + found;
        let passed = data.get(from..at).unwrap_or(&[]);
        line += passed.iter().filter(|b| **b == b'\n').count();
        let rest = data.get(at..).unwrap_or(&[]);
        if rest.starts_with(b"-----BEGIN ") {
            open = lines.contains(&line).then_some(at);
        } else if rest.starts_with(b"-----END ") {
            blocks.extend(open.take().map(|start| (start, at)));
        }
        from = at + 1;
    }
    blocks
}

/// Keys and certificates stored as bare DER, in base64 or in hexadecimal
/// numbers.
///
/// Nothing is read in the `parts`, which another reader has counted.
fn bare_der(
    data: &[u8],
    parts: &[Range<usize>],
    rel: &str,
    cx: &Ctx<'_>,
    out: &mut Found,
    limits: &mut Spent,
) {
    let mut index = 0usize;
    let mut candidates = 0usize;
    let mut finds = [0usize; 2];
    let blocks = blocks_with_an_entry(data, rel, out);
    // The line that `index` stands in.
    let mut line = 1usize;
    while let Some(&byte) = data.get(index) {
        let start = index;
        let here = line;
        index += 1;
        if byte == b'\n' {
            line += 1;
        }
        // Only the first character of a text can start a structure. A sign
        // before it may be the mark of a comment or of a diff.
        let base64 = byte == b'M'
            && (start
                .checked_sub(1)
                .and_then(|before| data.get(before))
                .is_none_or(|b| !is_base64(*b))
                || !mark_before(data, start).is_empty());
        let hex = byte == b'3' && data.get(index) == Some(&b'0');
        if !base64 && !hex {
            continue;
        }
        let part = parts.get(parts.partition_point(|part| part.end <= start));
        if part.is_some_and(|part| part.contains(&start)) {
            continue;
        }
        let put_together = if base64 { base64_der } else { hex_der };
        let mut read = put_together(data, start, Way::Strict, &mut limits.work);
        let sure = read.is_some();
        if !sure && !out.partly_read {
            read = put_together(data, start, Way::Loose, &mut limits.work);
        }
        if limits.work > MAX_WORK {
            out.partly_read = true;
            return;
        }
        let Some((der, end)) = read else {
            continue;
        };
        // The body of a PEM block and of an S/MIME message is base64 of DER
        // too, and its reader has read these bytes.
        let known = keys::structure_mark(&der).is_some_and(|mark| out.was_read(mark));
        let before = blocks.partition_point(|(from, _)| *from <= start);
        let in_a_block = before
            .checked_sub(1)
            .and_then(|last| blocks.get(last))
            .is_some_and(|(_, end)| start < *end);
        if known && in_a_block {
            continue;
        }
        if candidates >= MAX_CANDIDATES || limits.blocks >= MAX_BLOCKS {
            out.partly_read = true;
            return;
        }
        candidates += 1;
        let (count, form) = if base64 {
            (&mut finds[0], "der")
        } else {
            (&mut finds[1], "hex")
        };
        let inner = format!("{rel}!/embedded-{form}-{}", *count + 1);
        let mut sub = FileView::from_bytes(&inner, der.to_vec(), cx.limits);
        let (mut found, _) = super::read_file(&mut sub, cx);
        // What was read elsewhere in this file is known, like a certificate
        // that stands in it twice. A second copy of a secret is said.
        if known && !found.assets.iter().any(|a| a.same_secret.is_some()) {
            continue;
        }
        // Nothing read, or what another reader has already found here: the
        // key of a certificate stands in the text of the certificate, and
        // there it may start with a line. An algorithm says nothing new
        // about a key that is known.
        let is_algorithm = |a: &Asset| matches!(a.kind, AssetKind::Algorithm(_));
        let only_algorithms = found.assets.iter().all(is_algorithm);
        let new = found.assets.iter().any(|a| {
            (only_algorithms || !is_algorithm(a))
                && !out.assets.iter().any(|have| have.bom_ref == a.bom_ref)
        });
        if !new {
            continue;
        }
        if !sure {
            // It may be a key with something else in it: not one that is
            // named, and not one to be silent about, unless it stands in a
            // block that the PEM reader has read or said to be not read.
            out.partly_read |= !in_a_block;
            continue;
        }
        *count += 1;
        limits.blocks += 1;
        for asset in &mut found.assets {
            asset
                .properties
                .entry("embedded.outerLine".to_string())
                .or_insert_with(|| here.to_string());
        }
        out.absorb(found);
        // Go on after the string.
        let next = end.max(index);
        line += data
            .get(index..next)
            .map_or(0, |skipped| skipped.iter().filter(|b| **b == b'\n').count());
        index = next;
    }
}

/// What the search of one file has used up.
#[derive(Default)]
struct Spent {
    blocks: usize,
    work: usize,
}

/// Hand a PEM text that was decoded at `start` to the PEM reader.
fn decoded_pem(
    pem: &[u8],
    data: &[u8],
    start: usize,
    rel: &str,
    cx: &Ctx<'_>,
    out: &mut Found,
    spent: &mut Spent,
) -> Result<()> {
    spent.blocks += 1;
    let inner = format!("{rel}!/embedded-pem-{}", spent.blocks);
    let mut sub = FileView::from_bytes(&inner, pem.to_vec(), cx.limits);
    let before = out.assets.len();
    pemfile::read(&mut sub, cx, out)?;
    // Say where in the outer file the string stands.
    let line = data.get(..start).map_or(1, |before| {
        before.iter().filter(|b| **b == b'\n').count() + 1
    });
    for asset in out.assets.iter_mut().skip(before) {
        asset
            .properties
            .entry("embedded.outerLine".to_string())
            .or_insert_with(|| line.to_string());
    }
    Ok(())
}

/// The part of decoded bytes that is text. What stood behind the value and was
/// taken for a part of it decodes to something else.
fn text_part(bytes: &[u8]) -> &[u8] {
    let valid = match std::str::from_utf8(bytes) {
        Ok(_) => bytes.len(),
        Err(e) => e.valid_up_to(),
    };
    let end = bytes
        .iter()
        .take(valid)
        .position(|b| b.is_ascii_control() && !matches!(b, b'\n' | b'\r' | b'\t' | 0x0C))
        .unwrap_or(valid);
    bytes.get(..end).unwrap_or(bytes)
}

/// Where the last END marker of a PEM text ends.
fn last_end(pem: &[u8]) -> Option<usize> {
    let mark = b"-----END ";
    let at = pem.windows(mark.len()).rposition(|text| text == mark)? + mark.len();
    let close = find(pem.get(at..)?, b"-----")?;
    Some(at + close + 5)
}

/// PEM texts stored as base64.
fn base64_pem(
    data: &[u8],
    rel: &str,
    cx: &Ctx<'_>,
    out: &mut Found,
    spent: &mut Spent,
) -> Result<()> {
    let mut starts: Vec<(usize, &str, usize)> = Vec::new();
    for (mark, lead, before) in MARKS {
        let mut from = 0usize;
        while let Some(at) = data.get(from..).and_then(|rest| find(rest, mark)) {
            starts.push((from + at, lead, before));
            from += at + mark.len();
        }
    }
    starts.sort_unstable();
    let mut done = 0usize;
    for (start, lead, before) in starts {
        if start < done {
            continue;
        }
        if spent.blocks >= MAX_BLOCKS || spent.work > MAX_WORK {
            out.partly_read = true;
            break;
        }
        let taken = base64_text(data, start, MAX_ENCODED, Way::Strict);
        spent.work += taken.end - start;
        if taken.text.len() >= MAX_ENCODED {
            out.partly_read = true;
        }
        let mut text = Zeroizing::new(String::with_capacity(lead.len() + taken.text.len()));
        text.push_str(lead);
        text.push_str(&taken.text);
        let Some(decoded) = decode_base64_run(&text) else {
            continue;
        };
        let pem = text_part(decoded.get(before..).unwrap_or(&[]));
        if !pem.starts_with(b"-----BEGIN ") {
            continue;
        }
        // What stands behind the last END marker may belong to the next
        // value.
        let length = last_end(pem).unwrap_or(pem.len());
        let used = ((before + length) * 4)
            .div_ceil(3)
            .saturating_sub(lead.len());
        done = base64_text(data, start, used, Way::Strict).end;
        let pem = pem.get(..length).unwrap_or(pem);
        decoded_pem(pem, data, start, rel, cx, out, spent)?;
    }
    Ok(())
}

/// PEM texts in the encoding of web addresses.
fn percent_pem(
    data: &[u8],
    rel: &str,
    cx: &Ctx<'_>,
    out: &mut Found,
    spent: &mut Spent,
) -> Result<()> {
    let mark = b"-----BEGIN";
    let mut from = 0usize;
    while let Some(found) = data.get(from..).and_then(|rest| find(rest, mark)) {
        let start = from + found;
        let mut at = start + mark.len();
        from = at;
        // A space is written as `%20`, or as a plus in a form.
        let form = data.get(at) == Some(&b'+');
        if !form && data.get(at..at + 3) != Some(b"%20") {
            continue;
        }
        if spent.blocks >= MAX_BLOCKS {
            out.partly_read = true;
            break;
        }
        let mut pem = Zeroizing::new(mark.to_vec());
        while let Some(&byte) = data.get(at) {
            let (length, stands_for) = match byte {
                b'%' => match (hex_digit(data.get(at + 1)), hex_digit(data.get(at + 2))) {
                    (Some(high), Some(low)) => (3, high << 4 | low),
                    _ => break,
                },
                b'+' if form => (1, b' '),
                b if b.is_ascii_alphanumeric() || b"+/=-_.~*:@!$(),".contains(&b) => (1, b),
                _ => break,
            };
            if pem.len() >= MAX_ENCODED {
                out.partly_read = true;
                break;
            }
            pem.push(stands_for);
            at += length;
        }
        from = at;
        decoded_pem(&pem, data, start, rel, cx, out, spent)?;
    }
    Ok(())
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let is_export = view.ext().eq_ignore_ascii_case("reg");
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let parts = if is_export {
        winreg::forbidden_parts(data)
    } else {
        Vec::new()
    };
    let mut spent = Spent::default();
    base64_pem(data, &rel, cx, out, &mut spent)?;
    percent_pem(data, &rel, cx, out, &mut spent)?;
    bare_der(data, &parts, &rel, cx, out, &mut spent);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    /// A PEM block around filler bytes: the label is real, the content is
    /// not a key.
    fn pem(label: &str) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode([0x5Au8; 48])
        )
    }

    #[test]
    fn a_kubernetes_secret_gives_its_key_at_a_place_inside_the_file() {
        let secret = format!(
            "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\ndata:\n  tls.key: {}\n",
            STANDARD.encode(pem("EC PRIVATE KEY"))
        );
        let found = scan("k8s/secret.yaml", &secret);
        assert!(!found.assets.is_empty());
        let key = found
            .assets
            .iter()
            .find(|a| a.name.ends_with("private key"))
            .unwrap();
        assert_eq!(
            key.occurrences[0].location,
            "k8s/secret.yaml!/embedded-pem-1"
        );
        assert_eq!(key.properties["embedded.outerLine"], "5");
    }

    /// The `SubjectPublicKeyInfo` of an RSA key made of filler bytes.
    fn rsa_public_key() -> Vec<u8> {
        let mut n = vec![0xC3u8; 256];
        n[255] = 0x01;
        crate::readers::keys::rsa_from_magnitudes(&n, &[1, 0, 1])
            .unwrap()
            .spki
            .unwrap()
    }

    /// The `SubjectPublicKeyInfo` of an Ed25519 key made of filler bytes.
    fn ed25519_public_key() -> Vec<u8> {
        use crate::model::{AlgorithmSpec, Curve, Family};
        crate::readers::keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            "1.3.101.112",
            &[7u8; 32],
        )
        .spki
        .unwrap()
    }

    fn public_keys(found: &Found) -> usize {
        found
            .assets
            .iter()
            .filter(|a| a.name.ends_with("public key"))
            .count()
    }

    #[test]
    fn a_bare_base64_structure_is_found_where_it_stands() {
        let text = format!(
            "server:\n  name: example\n  key_der: {}\n  port: 443\n",
            STANDARD.encode(rsa_public_key())
        );
        let found = scan("config.yaml", &text);
        let key = found
            .assets
            .iter()
            .find(|a| a.name.ends_with("public key"))
            .unwrap();
        assert!(key.name.contains("RSA-2048"), "{}", key.name);
        assert_eq!(key.occurrences[0].location, "config.yaml!/embedded-der-1");
        assert_eq!(key.properties["embedded.outerLine"], "3");
        assert!(!found.partly_read);
    }

    #[test]
    fn a_wrapped_value_and_a_short_structure_are_read() {
        // As an LDIF file wraps a long value: a line break and a space.
        let encoded = STANDARD.encode(rsa_public_key());
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(60)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let ldif = format!(
            "dn: cn=test\nkey:: {}\nmail: someone@example.org\n",
            lines.join("\n ")
        );
        assert_eq!(public_keys(&scan("user.ldif", &ldif)), 1);
        // An element of XML that holds a key of 44 bytes, then a second key.
        let xml = format!(
            "<KeyInfo><Key>{}</Key><Key>{}</Key></KeyInfo>\n",
            STANDARD.encode(ed25519_public_key()),
            STANDARD.encode(rsa_public_key())
        );
        let found = scan("metadata.xml", &xml);
        assert_eq!(public_keys(&found), 2);
        let places: std::collections::BTreeSet<&str> = found
            .assets
            .iter()
            .flat_map(|a| a.occurrences.iter().map(|o| o.location.as_str()))
            .collect();
        assert!(places.contains("metadata.xml!/embedded-der-1"));
        assert!(places.contains("metadata.xml!/embedded-der-2"));
    }

    #[test]
    fn encrypted_pem_and_its_base64_body_are_one_occurrence() {
        use crate::parse::derw;
        let alg = derw::sequence(&[&derw::oid("1.2.840.113549.1.12.1.3").unwrap()]);
        let raw = derw::sequence(&[&alg, &derw::element(0x04, &[9; 64])]);
        let text = format!(
            "-----BEGIN ENCRYPTED PRIVATE KEY-----\n{}\n-----END ENCRYPTED PRIVATE KEY-----\n",
            STANDARD.encode(raw)
        );
        let limits = Limits::default();
        let mut view = FileView::from_bytes("t.pem", text.into_bytes(), &limits);
        let (found, err) = super::super::read_file(
            &mut view,
            &Ctx {
                limits: &limits,
                now_unix: 0,
            },
        );
        assert!(err.is_none());
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.same_secret.is_some())
                .count(),
            1
        );
    }

    #[test]
    fn what_another_reader_has_found_is_not_reported_twice() {
        // The body of a PEM block is base64 of DER, and the PEM reader has
        // read it.
        let text = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            STANDARD.encode(rsa_public_key())
        );
        let limits = Limits::default();
        let mut view = FileView::from_bytes("key.pem", text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        pemfile::read(&mut view, &cx, &mut out).unwrap();
        let before = out.assets.len();
        assert!(before > 0);
        read(&mut view, &cx, &mut out).unwrap();
        assert_eq!(out.assets.len(), before);
    }

    /// A CMS message with one signature, by RSA over the hash that is named.
    fn signed_message(hash: &str) -> Vec<u8> {
        use crate::parse::derw;
        let alg = |oid: &str| derw::sequence(&[&derw::oid(oid).unwrap(), &derw::element(5, &[])]);
        let one = derw::element(2, &[1]);
        let signer = derw::sequence(&[
            &one,
            &derw::sequence(&[&derw::sequence(&[]), &one]),
            &alg(hash),
            &alg("1.2.840.113549.1.1.1"),
            &derw::element(4, &[0x42; 64]),
        ]);
        let data = derw::sequence(&[
            &one,
            &derw::element(0x31, &alg(hash)),
            &derw::sequence(&[&derw::oid("1.2.840.113549.1.7.1").unwrap()]),
            &derw::element(0x31, &signer),
        ]);
        derw::sequence(&[
            &derw::oid("1.2.840.113549.1.7.2").unwrap(),
            &derw::element(0xA0, &data),
        ])
    }

    const SHA1: &str = "1.3.14.3.2.26";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";

    /// The names and places of the entries of one kind that all readers
    /// together give for a file.
    fn all_readers(name: &str, text: &str, start: &str) -> Vec<(String, String, Option<u32>)> {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let (found, error) = super::super::read_file(&mut view, &cx);
        assert!(error.is_none());
        found
            .assets
            .iter()
            .filter(|a| a.name.starts_with(start))
            .map(|a| {
                let place = &a.occurrences[0];
                (a.name.clone(), place.location.clone(), place.line)
            })
            .collect()
    }

    fn entry(name: &str, place: &str, line: Option<u32>) -> (String, String, Option<u32>) {
        (name.to_string(), place.to_string(), line)
    }

    #[test]
    fn a_time_stamp_and_an_answer_of_ocsp_in_bare_base64_are_read_once() {
        use crate::readers::signify::tests::judged;
        const BY_SHA1: &str = "OCSP response signature (RSA-PKCS1-1.5-SHA-1)";
        const BY_SHA256: &str = "CMS signature (RSA-PKCS1-1.5-SHA-256)";
        let stamp = crate::readers::cms::tests::time_stamp_over(SHA1);
        let answer = crate::readers::ocsp::tests::an_answer();
        for (der, name) in [(stamp, BY_SHA256), (answer, BY_SHA1)] {
            // The same entries as for the bytes alone.
            let (bare, _) = judged("a.bin", &der);
            let text = format!("staple: {}\n", STANDARD.encode(&der));
            assert_eq!(judged("a.yaml", text.as_bytes()), (bare, false));
            let place = "a.yaml!/embedded-der-1";
            let entries = all_readers("a.yaml", &text, name);
            assert_eq!(entries.len(), 1, "{entries:?}");
            assert_eq!((&*entries[0].0, &*entries[0].1), (name, place));
            // Cut off in the middle it gives no entry with a wrong content.
            let short = &text[..text.len() / 2];
            assert!(all_readers("a.yaml", short, name).is_empty());
        }
    }

    #[test]
    fn the_body_of_a_mail_that_the_cms_reader_has_read_is_not_a_second_find() {
        const BY_SHA1: &str = "CMS signature (RSA-PKCS1-1.5-SHA-1)";
        const BY_SHA256: &str = "CMS signature (RSA-PKCS1-1.5-SHA-256)";
        let mail = format!(
            "Content-Type: application/pkcs7-mime\nContent-Transfer-Encoding: base64\n\n{}\n",
            STANDARD.encode(signed_message(SHA1))
        );
        let name = "mail/message.eml";
        assert_eq!(
            all_readers(name, &mail, "CMS"),
            [entry(BY_SHA1, name, Some(4))]
        );
        // The same text with nothing read before: the structure is found.
        let alone = scan(name, &mail);
        let inside = |a: &&Asset| a.occurrences[0].location == "mail/message.eml!/embedded-der-1";
        assert_eq!(
            alone.assets.iter().filter(inside).count(),
            alone.assets.len()
        );
        assert!(alone.assets.iter().any(|a| a.name == BY_SHA1));
        // Another message in the text of the mail is another find.
        let two = format!("{mail}\nx: {}\n", STANDARD.encode(signed_message(SHA256)));
        assert_eq!(
            all_readers(name, &two, "CMS"),
            [
                entry(BY_SHA1, name, Some(4)),
                entry(BY_SHA256, "mail/message.eml!/embedded-der-1", None)
            ]
        );
    }

    #[test]
    fn the_body_of_a_block_that_the_pem_reader_has_read_is_not_a_second_find() {
        const BY_SHA1: &str = "CMS signature (RSA-PKCS1-1.5-SHA-1)";
        const BY_SHA256: &str = "CMS signature (RSA-PKCS1-1.5-SHA-256)";
        let message = STANDARD.encode(signed_message(SHA1));
        let lines: Vec<&str> = (0..message.len())
            .step_by(64)
            .map(|at| &message[at..message.len().min(at + 64)])
            .collect();
        for (before, between) in [("\n", "\n"), ("\n\n", "\n"), (" ", " "), ("\n  ", "\n  ")] {
            let text = format!(
                "-----BEGIN PKCS7-----{before}{}{between}-----END PKCS7-----\n",
                lines.join(between)
            );
            assert_eq!(
                all_readers("signed.p7s", &text, "CMS"),
                [entry(BY_SHA1, "signed.p7s", Some(1))],
                "{text}"
            );
        }
        // A message that stands beside such a block on its line is another
        // find, and so is one on a line of its own.
        let block = format!("-----BEGIN PKCS7-----\\n{message}\\n-----END PKCS7-----\\n");
        let other = STANDARD.encode(signed_message(SHA256));
        for between in [", ", ",\n"] {
            let text = format!("{{\"a\": \"{block}\"{between}\"b\": \"{other}\"}}\n");
            assert_eq!(
                all_readers("mails.json", &text, "CMS"),
                [
                    entry(BY_SHA1, "mails.json", Some(1)),
                    entry(BY_SHA256, "mails.json!/embedded-der-1", None)
                ],
                "{text}"
            );
        }
    }

    #[test]
    fn a_secret_key_is_one_find_in_its_block_and_a_second_where_it_stands_again() {
        use crate::parse::derw;
        const KEY: &str = "private key (encrypted key, type not read)";
        let alg = derw::sequence(&[&derw::oid("1.2.840.113549.1.12.1.3").unwrap()]);
        let key = derw::sequence(&[&alg, &derw::element(0x04, &[9; 64])]);
        let body = STANDARD.encode(key);
        for between in ["\n", "\n\n", " "] {
            let block = format!(
                "-----BEGIN ENCRYPTED PRIVATE KEY-----{between}{body}{between}-----END ENCRYPTED \
                 PRIVATE KEY-----\n"
            );
            assert_eq!(
                all_readers("key.pem", &block, "private key"),
                [entry(KEY, "key.pem", Some(1))],
                "{block}"
            );
            let twice = format!("{block}copy: {body}\n");
            assert_eq!(
                all_readers("key.pem", &twice, "private key"),
                [
                    entry(KEY, "key.pem", Some(1)),
                    entry(KEY, "key.pem!/embedded-der-1", None)
                ],
                "{twice}"
            );
        }
    }

    #[test]
    fn the_line_of_a_find_counts_the_lines_of_the_finds_before_it() {
        let encoded = STANDARD.encode(rsa_public_key());
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(60)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        // A wrapped value of seven lines from line 2, then a second key.
        let text = format!(
            "first:\n {}\nsecond: {}\n",
            lines.join("\n "),
            STANDARD.encode(ed25519_public_key())
        );
        let found = scan("two.txt", &text);
        let line_of = |part: &str| {
            found
                .assets
                .iter()
                .find(|a| a.name.contains(part) && a.name.ends_with("public key"))
                .map(|a| a.properties["embedded.outerLine"].clone())
                .unwrap()
        };
        assert_eq!(line_of("RSA"), "2");
        assert_eq!(line_of("Ed25519"), (2 + lines.len()).to_string());
    }

    #[test]
    fn words_and_cut_values_are_left_alone() {
        assert!(scan(
            "notes.txt",
            "MAKE the release. MIIB is how a certificate starts.\n"
        )
        .is_empty());
        assert!(scan(
            "notes.txt",
            "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A and no more\n"
        )
        .is_empty());
        let whole = STANDARD.encode(rsa_public_key());
        assert!(scan("cut.txt", &whole[..200]).is_empty());
        // Base64 of bytes that are no structure.
        assert!(scan("data.txt", &STANDARD.encode([0x30u8; 300])).is_empty());
    }

    /// Public keys of filler bytes whose content may have any value.
    fn open_keys() -> Vec<Vec<u8>> {
        let mut keys = vec![rsa_public_key(), ed25519_public_key()];
        for (name, oid, length) in [
            ("ML-KEM-768", "2.16.840.1.101.3.4.4.2", 1184),
            ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312),
        ] {
            let spec = crate::knowledge::names::parse(name).unwrap();
            let bytes: Vec<u8> = (0..length).map(|i: u32| (i * 7 % 251) as u8).collect();
            let facts = crate::readers::keys::raw_public_key(spec, oid, &bytes);
            keys.push(facts.spki.unwrap());
        }
        keys
    }

    /// The identities of the public keys that are found.
    fn identities(found: &Found) -> Vec<&str> {
        let keys = found.assets.iter();
        let keys = keys.filter(|a| a.name.ends_with("public key"));
        keys.map(|a| a.bom_ref.as_str()).collect()
    }

    /// The identity of a key that stands alone on one line.
    fn identity(der: &[u8]) -> String {
        let found = scan("one.txt", &STANDARD.encode(der));
        assert_eq!(identities(&found).len(), 1);
        identities(&found)[0].to_string()
    }

    fn hex(der: &[u8]) -> String {
        der.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The forms in which a key stands on several lines of a text.
    fn on_lines(der: &[u8]) -> Vec<String> {
        let base64 = STANDARD.encode(der);
        let bytes: Vec<String> = der.iter().map(|b| format!("{b:02x}")).collect();
        let rows = |row: usize, between: &str| -> String {
            let rows: Vec<String> = bytes.chunks(row).map(|r| r.join(between)).collect();
            rows.join("\n")
        };
        let pairs: Vec<String> = bytes.chunks(2).map(|r| r.concat()).collect();
        let pairs: Vec<String> = pairs.chunks(8).map(|r| r.join(" ")).collect();
        vec![
            wrapped(&base64, 64, "\n"),
            wrapped(&base64, 76, "\n"),
            wrapped(&base64, 40, "\n"),
            wrapped(&hex(der), 60, "\n"),
            rows(16, " "),
            rows(16, ":"),
            pairs.join("\n"),
            rows(8, " "),
        ]
    }

    /// A text with something before every line.
    fn before_lines(text: &str, before: impl Fn(usize) -> String) -> String {
        text.lines()
            .enumerate()
            .map(|(at, line)| format!("{}{line}\n", before(at)))
            .collect()
    }

    #[test]
    fn the_numbers_of_a_listing_make_no_other_key() {
        for der in open_keys() {
            let key = identity(&der);
            for text in on_lines(&der) {
                assert_eq!(identities(&scan("a.txt", &text)), [&key], "{text}");
                for from in [1usize, 8, 9, 10, 29, 47, 98, 99, 100, 1009] {
                    let numbered = [
                        before_lines(&text, |at| format!("{:6}\t", from + at)),
                        before_lines(&text, |at| format!("{}: ", from + at)),
                        before_lines(&text, |at| format!("{:>5} | ", from + at)),
                        before_lines(&text, |at| format!("key.txt:{}:", from + at)),
                    ];
                    for text in numbered {
                        let found = scan("a.txt", &text);
                        assert_eq!(identities(&found), [&key], "{text}");
                        assert!(!found.partly_read, "{text}");
                    }
                }
            }
            // The place of each line of a dump, in the three forms of `od`
            // and in that of a network tool.
            let bytes: Vec<String> = der.iter().map(|b| format!("{b:02x}")).collect();
            for place in [
                |at: usize| format!("{at:04x}   "),
                |at: usize| format!("{at:07o} "),
                |at: usize| format!("{at:07} "),
                |at: usize| format!("{at:08x}: "),
            ] {
                let rows = bytes.chunks(16).enumerate();
                let rows = rows.map(|(row, r)| format!("{}{}\n", place(row * 16), r.join(" ")));
                let text: String = rows.collect();
                assert_eq!(identities(&scan("a.txt", &text)), [&key], "{text}");
            }
        }
    }

    #[test]
    fn other_text_between_the_lines_of_a_key_makes_no_other_key() {
        for der in open_keys() {
            let key = identity(&der);
            let base64 = STANDARD.encode(&der);
            let base64 = base64.trim_end_matches('=');
            for (at, text) in on_lines(&der).into_iter().enumerate() {
                let lines: Vec<&str> = text.lines().collect();
                if lines.len() == 1 {
                    continue;
                }
                let (head, tail) = lines.split_at(1);
                let (head, tail) = (head.join("\n"), tail.join("\n"));
                let hostile = [
                    before_lines(&text, |_| "INFO ".to_string()),
                    before_lines(&text, |_| "ab ".to_string()),
                    // `sed =`, a number at the end of each line, and that of
                    // a page between two lines.
                    before_lines(&text, |at| format!("{}\n", at + 1)),
                    text.replace('\n', " 7\n"),
                    format!("{head}\n\n12\n\n{tail}\n"),
                    // Numbers that do not go on counting.
                    before_lines(&text, |at| format!("{}\t", 10 + at * 2)),
                    before_lines(&text, |at| format!("10 {} ", 12 + at * 3)),
                    // Numbers that count on, behind the lines.
                    text.lines()
                        .enumerate()
                        .map(|(at, line)| format!("{line} {}\n", 17 + at))
                        .collect(),
                ];
                for text in hostile {
                    let found = scan("a.txt", &text);
                    assert!(identities(&found).is_empty(), "{at} {text}");
                }
            }
            // A value that was cut, and what stands behind it.
            let cut = &base64[..base64.len() - 4];
            for text in [
                format!("{cut}\nHere it ends\n"),
                format!("{cut} Here it ends\n"),
                format!("{cut}\nnext: 1\n"),
                format!("{cut}\nNEXT=1\n"),
                format!("{cut}\nnext = 1\n"),
                format!("a: {}\ndescription\n", &base64[..base64.len() - 2]),
                format!("[\"{cut}\", \"certificates\"]\n"),
                format!("{cut}\tMIIBIjANBgkqhkiG\n"),
            ] {
                let found = scan("a.txt", &text);
                assert!(identities(&found).is_empty(), "{text}");
                assert!(found.partly_read, "{text}");
            }
            // The next value of a list is whole, and read.
            for text in [
                format!("[\"{cut}\", \"{base64}\"]\n"),
                format!("{cut}\n{base64}\n"),
                format!("- {cut}\n- {base64}\n"),
                format!("{cut}\t{base64}\n"),
            ] {
                let found = scan("a.txt", &text);
                assert_eq!(identities(&found), [&key], "{text}");
                assert!(found.partly_read, "{text}");
            }
        }
        // A table of keys that shows only the start of each.
        let start = &STANDARD.encode(rsa_public_key())[..80];
        let found = scan("a.txt", &format!("{start}\n").repeat(9));
        assert!(identities(&found).is_empty() && found.partly_read);
        // Two keys side by side.
        let one = wrapped(&STANDARD.encode(rsa_public_key()), 64, "\n");
        let text: String = one.lines().map(|l| format!("{l}\t{l}\n")).collect();
        let found = scan("a.txt", &text);
        assert!(identities(&found).is_empty() && found.partly_read);
        // Numbers behind the lines are said too, and so are words.
        for (before, after) in [("INFO ", ""), ("", " 7"), ("9\n", "")] {
            let text: String = one
                .lines()
                .map(|l| format!("{before}{l}{after}\n"))
                .collect();
            assert!(scan("a.txt", &text).partly_read, "{text}");
        }
    }

    #[test]
    fn a_block_that_the_pem_reader_has_read_is_not_said_to_be_read_in_part() {
        // Every reader reads the file, the one of PEM text before this one.
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 0,
        };
        let scan = |name: &str, text: &str| {
            let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
            crate::readers::read_file(&mut view, &cx).0
        };
        for der in open_keys() {
            let key = identity(&der);
            let body = wrapped(&STANDARD.encode(&der), 64, "\n");
            let block = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
            // The mark of a comment in a batch file is written in letters.
            let text = before_lines(&block, |_| "REM ".to_string());
            let found = scan("a.bat", &text);
            assert_eq!(identities(&found), [&key], "{text}");
            assert!(!found.partly_read, "{text}");
            // The same lines without a block, and behind the end of one.
            let bare = before_lines(&body, |_| "REM ".to_string());
            let found = scan("a.bat", &format!("{text}{bare}"));
            assert_eq!(identities(&found), [&key], "{text}");
        }
        let body = wrapped(&STANDARD.encode(rsa_public_key()), 64, "\n");
        let block = format!("-----BEGIN PUBLIC KEY-----\n{body}\n-----END PUBLIC KEY-----\n");
        let bare = before_lines(&body, |_| "REM ".to_string());
        assert!(scan("a.bat", &format!("{block}{bare}")).partly_read);
    }

    #[test]
    fn a_key_that_starts_inside_a_line_of_a_longer_dump_is_read() {
        for der in open_keys() {
            let key = identity(&der);
            for before in [16usize, 20, 33] {
                // Bytes that start no structure, then the key, then more.
                let mut whole = vec![0x5a; before];
                whole.extend(&der);
                whole.extend([0x5a; 21]);
                let rows: Vec<String> = whole
                    .chunks(16)
                    .map(|row| row.iter().map(|b| format!("{b:02x} ")).collect())
                    .collect();
                let found = scan("a.txt", &rows.join("\n"));
                assert_eq!(identities(&found), [&key], "{before} {rows:?}");
            }
            // The first line of a dump may also be a column of numbers beside
            // one that starts there: no key, and said.
            let mut whole = vec![0x5a; 1];
            whole.extend(&der);
            let rows: Vec<String> = whole
                .chunks(17)
                .map(|row| row.iter().map(|b| format!("{b:02x} ")).collect())
                .collect();
            let found = scan("a.txt", &rows.join("\n"));
            assert!(
                identities(&found).is_empty() && found.partly_read,
                "{rows:?}"
            );
        }
    }

    #[test]
    fn a_key_in_groups_or_behind_a_name_is_still_read() {
        for der in open_keys() {
            let key = identity(&der);
            let base64 = STANDARD.encode(&der);
            let (short, rest) = base64.split_at(37);
            for text in [
                wrapped(&base64, 4, " "),
                wrapped(&base64, 8, " "),
                wrapped(&base64, 64, " "),
                wrapped(&wrapped(&base64, 4, " "), 40, "\n"),
                wrapped(&base64, 64, "\n\n"),
                wrapped(&base64, 64, " \\\n  "),
                wrapped(&base64, 64, "&#13;\n"),
                wrapped(&base64, 64, "\\n"),
                format!("userCertificate:: {short}\n {}\n", wrapped(rest, 76, "\n ")),
                format!("key: {short} {}\n", wrapped(rest, 76, " ")),
                format!("k = \"{short}\" +\n  \"{rest}\";\n"),
                format!("k = [\n  \"{}\"\n]\n", wrapped(&base64, 64, "\",\n  \"")),
                format!("The key is {}.\n", wrapped(&base64, 64, "\n")),
                format!("  9  k = \"{short}\" +\n 10    \"{rest}\";\n 11  x\n"),
            ] {
                let found = scan("a.txt", &text);
                assert_eq!(identities(&found), [&key], "{text}");
                assert!(!found.partly_read, "{text}");
            }
        }
    }

    #[test]
    fn several_strings_are_numbered() {
        let text = format!(
            "{{\"a\": \"{}\", \"b\": \"{}\"}}\n",
            STANDARD.encode(pem("PRIVATE KEY")),
            STANDARD.encode(pem("RSA PRIVATE KEY"))
        );
        let found = scan("config.json", &text);
        let places: std::collections::BTreeSet<&str> = found
            .assets
            .iter()
            .flat_map(|a| a.occurrences.iter().map(|o| o.location.as_str()))
            .collect();
        assert!(places.contains("config.json!/embedded-pem-1"));
        assert!(places.contains("config.json!/embedded-pem-2"));
    }

    #[test]
    fn base64_of_other_text_is_left_alone_and_a_block_inside_a_longer_one_is_read() {
        assert!(scan("a.txt", &STANDARD.encode("-----BEGINNING of a story")).is_empty());
        // Three bytes stand before the block in what was encoded.
        let inside = scan(
            "a.txt",
            &format!("AAAA{}", STANDARD.encode(pem("PRIVATE KEY"))),
        );
        assert_eq!(
            inside.assets,
            scan("a.txt", &STANDARD.encode(pem("PRIVATE KEY"))).assets
        );
        assert_eq!(inside.assets.len(), 1);
        assert!(scan("a.txt", "LS0tLS1CRUdJTi").is_empty());
        assert!(scan("a.txt", "nothing here").is_empty());
    }

    /// A certificate-like public key in PEM.
    fn key_pem() -> String {
        let body = STANDARD.encode(rsa_public_key());
        let lines: Vec<&str> = body
            .as_bytes()
            .chunks(64)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            lines.join("\n")
        )
    }

    /// The places at which the key of `rsa_public_key` was read.
    fn places(name: &str, text: &str) -> Vec<String> {
        let found = scan(name, text);
        assert!(!found.partly_read, "{text}");
        found
            .assets
            .iter()
            .filter(|a| a.name == "RSA-2048 public key")
            .map(|a| {
                format!(
                    "{} {}",
                    a.occurrences[0].location, a.properties["embedded.outerLine"]
                )
            })
            .collect()
    }

    fn wrapped(text: &str, width: usize, between: &str) -> String {
        let lines: Vec<&str> = text
            .as_bytes()
            .chunks(width)
            .map(|line| std::str::from_utf8(line).unwrap())
            .collect();
        lines.join(between)
    }

    #[test]
    fn the_marks_are_the_base64_of_a_begin_line() {
        for (mark, lead, before) in MARKS {
            for around in [0x00u8, 0x41, 0xFF] {
                let mut text = vec![around; before];
                text.extend_from_slice(b"-----BEGIN ");
                text.extend([around; 3]);
                let encoded = STANDARD.encode(&text);
                assert_eq!(
                    find(encoded.as_bytes(), mark),
                    Some(lead.len()),
                    "{encoded}"
                );
            }
            // The first group filled up gives the same text.
            let filled = format!("{lead}{}", std::str::from_utf8(mark).unwrap());
            let decoded = decode_base64_run(filled.get(..12).unwrap()).unwrap();
            assert!(decoded.get(before..).unwrap().starts_with(b"-----BE"));
        }
    }

    #[test]
    fn base64_of_pem_is_found_behind_a_name_and_wherever_the_pem_starts() {
        let want = ["a.env!/embedded-pem-1 1"];
        for before in [
            "",
            "\n",
            "\n\n",
            "# a note\n",
            "kind: Config\ndata:\n  key: |\n",
        ] {
            let encoded = STANDARD.encode(format!("{before}{}", key_pem()));
            for text in [
                format!("KEY={encoded}\n"),
                format!("KEY=\"{encoded}\"\n"),
                format!("key: {encoded}\n"),
                format!("KEY={}\nNEXT=1\n", encoded.trim_end_matches('=')),
            ] {
                assert_eq!(places("a.env", &text), want, "{text}");
            }
        }
        // Several values, one below the other, with nothing after them that
        // ends a base64 text.
        let one = STANDARD.encode(key_pem());
        let one = one.trim_end_matches('=');
        assert_eq!(
            places("a.yaml", &format!("keys:\n- {one}\n- {one}\n- {one}\n")),
            [
                "a.yaml!/embedded-pem-1 2",
                "a.yaml!/embedded-pem-2 3",
                "a.yaml!/embedded-pem-3 4"
            ]
        );
    }

    #[test]
    fn what_stands_behind_a_value_does_not_hide_it() {
        let one = STANDARD.encode(key_pem());
        let one = one.trim_end_matches('=');
        // A list in one line, and words that are base64 text too.
        assert_eq!(
            places("a.json", &format!("[\"{one}\", \"{one}\"]\n")),
            ["a.json!/embedded-pem-1 1", "a.json!/embedded-pem-2 1"]
        );
        for behind in [
            "A",
            "AB",
            "ABC",
            "ABCD",
            "\nnext line of words\n",
            " and more",
        ] {
            assert_eq!(
                places("a.txt", &format!("{one}{behind}")),
                ["a.txt!/embedded-pem-1 1"],
                "{behind}"
            );
        }
    }

    #[test]
    fn a_value_broken_over_lines_and_strings_is_put_together() {
        let pem = STANDARD.encode(key_pem());
        let der = STANDARD.encode(rsa_public_key());
        for (value, form) in [(&pem, "pem"), (&der, "der")] {
            let want = [format!("a.txt!/embedded-{form}-1 2")];
            for text in [
                format!("first\n{}\n", wrapped(value, 76, "\n")),
                format!("first\n{}\r\n", wrapped(value, 64, "\r\n")),
                format!("first\n// {}\n", wrapped(value, 64, "\n// ")),
                format!("first\n//{}\n", wrapped(value, 64, "\n//")),
                format!("first\n+{}\n", wrapped(value, 64, "\n+")),
                format!("first\n#   {}\n#\n", wrapped(value, 64, "\n#   ")),
                format!("first\nk = \"{}\";\n", wrapped(value, 64, "\" +\n    \"")),
                format!("first\nk = (b\"{}\")\n", wrapped(value, 60, "\"\n     b\"")),
                format!("first\nk = @\"{}\";\n", wrapped(value, 60, "\"\n + @\"")),
                format!("first\n$k = '{}';\n", wrapped(value, 64, "' .\n '")),
                format!(
                    "first\nk = \"{}\";\n",
                    wrapped(value, 64, "\" + // part\n    \"")
                ),
                format!("first\n{{\"k\": \"{}\"}}\n", wrapped(value, 64, "\\n")),
                format!("first\n{{\"k\": \"{}\"}}\n", value.replace('/', "\\/")),
                format!("first\n{{\"k\": \"{}\"}}\n", value.replace('+', "\\u002B")),
                format!("first\n<k>{}</k>\n", wrapped(value, 64, "&#13;\n")),
                format!(
                    "first\nk={}&x=1\n",
                    value.replace('+', "%2B").replace('/', "%2F")
                ),
            ] {
                assert_eq!(places("a.txt", &text), want, "{text}");
            }
        }
    }

    #[test]
    fn base64_of_der_is_found_in_both_alphabets_and_behind_an_equals_sign() {
        let der = rsa_public_key();
        let standard = STANDARD.encode(&der);
        let web = standard.replace('+', "-").replace('/', "_");
        for text in [&standard, &web] {
            let bare = text.trim_end_matches('=');
            for line in [
                format!("KEY={text}\n"),
                format!("KEY={bare}\n"),
                format!("KEY={bare}\nMIIB\n"),
                format!("key: '{bare}'\n"),
                format!("data:application/x-key;base64,{text}\n"),
            ] {
                assert_eq!(
                    places("a.env", &line),
                    ["a.env!/embedded-der-1 1"],
                    "{line}"
                );
            }
        }
        // The middle of a longer text is no start.
        assert!(places("a.env", &format!("KEY=AAAA{standard}\n")).is_empty());
        // A structure that lost a part of its text gives nothing.
        assert!(places("a.env", &format!("KEY={}\n", &standard[..200])).is_empty());
    }

    #[test]
    fn der_in_hexadecimal_numbers_is_found_in_the_forms_of_source_code() {
        for der in [rsa_public_key(), ed25519_public_key()] {
            let name = if der.len() == 44 {
                "Ed25519 public key"
            } else {
                "RSA-2048 public key"
            };
            let hex: Vec<String> = der.iter().map(|b| format!("{b:02x}")).collect();
            let each = |before: &str, between: &str| {
                let all: Vec<String> = hex.iter().map(|h| format!("{before}{h}")).collect();
                all.join(between)
            };
            let c_lines: Vec<String> = hex
                .chunks(12)
                .map(|row| format!("  0x{},", row.join(", 0x")))
                .collect();
            for text in [
                format!("key={}\n", hex.concat()),
                format!("key = \"{}\"\n", hex.concat().to_uppercase()),
                format!("key: 0x{}\n", hex.concat()),
                format!("X'{}'\n", hex.concat()),
                format!("'\\x{}'\n", hex.concat()),
                format!("{}\n", hex.join(" ")),
                format!("{}\n", hex.join(":")),
                format!("{}\n", hex.join("-").to_uppercase()),
                format!("{}\n", wrapped(&hex.concat(), 64, "\n")),
                format!("k = \"{}\";\n", wrapped(&hex.concat(), 64, "\" +\n  \"")),
                format!("unsigned char k[] = {{\n{}\n}};\n", c_lines.join("\n")),
                format!(
                    "unsigned char k[] = {{\n{}\n}};\n",
                    c_lines.join(" /* row */\n").replace("0x0", "0x")
                ),
                format!("byte[] k = {{ {} }};\n", each("(byte)0x", ", ")),
                format!("k = b\"{}\"\n", each("\\x", "")),
                format!("k = Array({})\n", each("&H", ", ")),
            ] {
                let found = scan("a.txt", &text);
                assert!(
                    found.assets.iter().any(|a| a.name == name),
                    "{name}: {text}"
                );
                assert!(!found.partly_read);
                assert!(found
                    .assets
                    .iter()
                    .filter(|a| a.name == name)
                    .all(|a| a.occurrences[0].location == "a.txt!/embedded-hex-1"));
            }
            // Numbers that are cut, and numbers inside a longer one.
            for text in [
                hex.concat()[..80].to_string(),
                format!("ab{}", hex.concat()),
                hex.concat().replace("30", "31"),
            ] {
                assert!(scan("a.txt", &text).assets.is_empty(), "{text}");
            }
        }
    }

    #[test]
    fn a_pem_text_in_the_encoding_of_a_web_address_is_read() {
        let pem = key_pem();
        let percent: String = pem
            .chars()
            .map(|c| match c {
                '\n' => "%0A".to_string(),
                ' ' => "%20".to_string(),
                '+' => "%2B".to_string(),
                '/' => "%2F".to_string(),
                '=' => "%3d".to_string(),
                c => c.to_string(),
            })
            .collect();
        for text in [
            format!("ssl-client-cert: {percent}\n"),
            format!("Hash=ab;Cert=\"{percent}\";Subject=\"\"\n"),
            format!("cert={percent}&next=1\n"),
            format!("cert={}\n", percent.replace("%20", "+")),
        ] {
            assert_eq!(
                places("a.txt", &text),
                ["a.txt!/embedded-pem-1 1"],
                "{text}"
            );
        }
        assert!(scan("a.txt", "see -----BEGIN%20 and -----BEGIN+\n")
            .assets
            .is_empty());
    }

    #[test]
    fn many_overlapping_claims_do_not_take_time_without_end() {
        // Each group claims a structure of 65,000 bytes or more. What ends the
        // search is the limit of the work for one file, and that is said.
        // The last two texts are many short values, each looked at by itself.
        for (unit, limited) in [
            ("MIL96DCB\n", true),
            ("3082fde83081 ", true),
            ("MIMBAAAwgg\n", true),
            ("LS0tLS1CRUdJTi\n", false),
            ("30831f0000g\n", false),
        ] {
            let text = unit.repeat(4 * 1024 * 1024 / unit.len());
            let started = crate::worktime::used();
            let found = scan("a.txt", &text);
            let took = crate::worktime::used() - started;
            assert!(took.as_secs() < 60, "{unit} {took:?}");
            assert!(found.assets.iter().all(|a| !a.name.contains("key")));
            assert_eq!(found.partly_read, limited, "{unit}");
        }
    }
}
