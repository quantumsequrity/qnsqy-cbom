//! Encrypted PDF documents (ISO 32000-1, section 7.6).
//!
//! The trailer of the file names the encryption dictionary, which is not
//! encrypted itself. It says who opens the document, by a password or with
//! the key of a certificate, and what each part of it is encrypted with: its
//! streams (pages, pictures, fonts), its strings (title, notes, the content
//! of forms) and its attachments. Any of these may be left in the clear.
//!
//! The strings with which a password could be tried are stepped over.
//!
//! Sources: ISO 32000-1 for all but version 5, whose keys have 256 bits. How
//! that one makes its key is taken from what programs do that open such files
//! (`QPDF_encryption.cc` of qpdf, `crypto.js` of pdf.js and, for certificates,
//! `PublicKeySecurityHandler.java` of PDFBox), because ISO 32000-2 is not
//! public.

use super::Container;
use crate::model::{
    AlgorithmSpec, Asset, Basis, Family, Found, Function, HashAlg, Mode, Occurrence,
};
use crate::parse::pem::find;
use crate::parse::shown;
use crate::readers::{cms, Ctx};
use std::collections::BTreeMap;

/// How deep values may stand in one another. This dictionary has four levels.
const MAX_DEPTH: u32 = 16;
/// The most values that are read for one dictionary.
const MAX_VALUES: u32 = 20_000;
/// How many objects of one file are looked up.
const MAX_LOOKUPS: u32 = 16;
/// How many mentions of an entry or of an object are looked at that turn out
/// to be something else.
const MAX_MENTIONS: usize = 64;
/// How far back the start of a line is looked for.
const MAX_LINE: usize = 1024;
/// The most lists of recipients that are read.
const MAX_LISTS: usize = 64;

// ------------------------------------------------------- the syntax of PDF

/// White space (section 7.2.2).
fn is_space(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | 0x0C | b'\r' | b' ')
}

fn is_delimiter(byte: u8) -> bool {
    matches!(
        byte,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

/// Whether a name or a word ends before this byte.
fn ends_a_word(next: Option<&u8>) -> bool {
    next.is_none_or(|next| is_space(*next) || is_delimiter(*next))
}

fn digits(word: &[u8]) -> Option<u32> {
    std::str::from_utf8(word).ok()?.parse().ok()
}

/// A value (section 7.3), as far as this reader needs it.
#[derive(Debug, Clone, PartialEq)]
enum Value {
    /// `null`, which is the same as an entry that is not there
    Nothing,
    Flag(bool),
    Number(u32),
    Name(String),
    /// A string: where it begins and where it ends. It is not copied here,
    /// for some of them are made from the password.
    Text(usize, usize),
    List(Vec<Value>),
    Entries(Entries),
    /// The object with this number and generation holds the value
    Reference(u32, u32),
    /// A number of another kind, an entry that stands twice, or damage
    Unclear,
}

type Entries = BTreeMap<String, Value>;

impl Value {
    fn number(&self) -> Option<u32> {
        match self {
            Self::Number(number) => Some(*number),
            _ => None,
        }
    }
}

struct Cursor<'a> {
    data: &'a [u8],
    at: usize,
    /// How many values may still be read
    left: u32,
}

impl<'a> Cursor<'a> {
    fn new(data: &'a [u8], at: usize) -> Self {
        Self {
            data,
            at,
            left: MAX_VALUES,
        }
    }

    fn rest(&self) -> &'a [u8] {
        self.data.get(self.at..).unwrap_or_default()
    }

    /// Go over white space and comments, which run to the end of a line.
    fn skip(&mut self) {
        loop {
            let rest = self.rest();
            let spaces = rest.iter().take_while(|b| is_space(**b)).count();
            self.at += spaces;
            if rest.get(spaces) != Some(&b'%') {
                return;
            }
            let comment = self.rest();
            let end = comment.iter().position(|b| matches!(b, b'\r' | b'\n'));
            self.at += end.unwrap_or(comment.len());
        }
    }

    /// The signs up to the next white space or delimiter.
    fn word(&mut self) -> &'a [u8] {
        let rest = self.rest();
        let ends = |b: &u8| is_space(*b) || is_delimiter(*b);
        let len = rest.iter().position(ends).unwrap_or(rest.len());
        self.at += len;
        rest.get(..len).unwrap_or_default()
    }

    fn number(&mut self) -> Option<u32> {
        self.skip();
        digits(self.word())
    }

    /// A name, from its `/`. Any sign may be written as `#` and two
    /// hexadecimal digits.
    fn name(&mut self) -> String {
        self.at += 1;
        let mut name = Vec::new();
        let mut rest = self.word();
        while let Some((&first, after)) = rest.split_first() {
            let written = after.get(..2).filter(|_| first == b'#').and_then(|two| {
                let two = std::str::from_utf8(two).ok()?;
                u8::from_str_radix(two, 16).ok()
            });
            name.push(written.unwrap_or(first));
            rest = match written {
                Some(_) => after.get(2..).unwrap_or_default(),
                None => after,
            };
        }
        String::from_utf8_lossy(&name).into_owned()
    }

    /// The next value. `None` where the data ends too early, or where it is
    /// not written as the standard has it.
    fn value(&mut self, depth: u32) -> Option<Value> {
        let inner = depth.checked_sub(1)?;
        self.left = self.left.checked_sub(1)?;
        self.skip();
        let start = self.at;
        match self.rest() {
            [b'/', ..] => Some(Value::Name(self.name())),
            [b'(', ..] => {
                self.at += literal_length(self.rest())?;
                Some(Value::Text(start, self.at))
            }
            [b'<', b'<', ..] => self.entries(inner).map(Value::Entries),
            [b'<', rest @ ..] => {
                self.at += rest.iter().position(|b| *b == b'>')? + 2;
                Some(Value::Text(start, self.at))
            }
            [b'[', ..] => {
                self.at += 1;
                let mut items = Vec::new();
                loop {
                    self.skip();
                    if self.rest().starts_with(b"]") {
                        self.at += 1;
                        return Some(Value::List(items));
                    }
                    items.push(self.value(inner)?);
                }
            }
            _ => self.plain(),
        }
    }

    /// A number, a word, or a reference: two numbers and an `R`.
    fn plain(&mut self) -> Option<Value> {
        Some(match self.word() {
            b"" => return None,
            b"null" => Value::Nothing,
            b"true" => Value::Flag(true),
            b"false" => Value::Flag(false),
            word => {
                let Some(number) = digits(word) else {
                    return Some(Value::Unclear);
                };
                let behind = self.at;
                if let Some(generation) = self.number() {
                    self.skip();
                    if self.word() == b"R" {
                        return Some(Value::Reference(number, generation));
                    }
                }
                self.at = behind;
                Value::Number(number)
            }
        })
    }

    /// A dictionary, from its `<<` to its `>>`.
    fn entries(&mut self, depth: u32) -> Option<Entries> {
        self.at += 2;
        let mut entries = Entries::new();
        loop {
            self.skip();
            match self.rest() {
                [b'>', b'>', ..] => {
                    self.at += 2;
                    return Some(entries);
                }
                [b'/', ..] => {}
                _ => return None,
            }
            let name = self.name();
            let mut value = self.value(depth)?;
            // "Multiple entries in the same dictionary shall not have the
            // same key" (section 7.3.7): neither of the two counts.
            if entries.get(&name).is_some_and(|held| *held != value) {
                value = Value::Unclear;
            }
            entries.insert(name, value);
        }
    }
}

/// How long the string in parentheses is that `text` starts with.
fn literal_length(text: &[u8]) -> Option<usize> {
    let mut depth = 0u32;
    let mut escaped = false;
    for (at, byte) in text.iter().enumerate() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = true,
            b'(' => depth += 1,
            b')' => depth = depth.checked_sub(1)?,
            _ => {}
        }
        if depth == 0 {
            return Some(at + 1);
        }
    }
    None
}

/// The bytes that a string stands for (section 7.3.4).
fn bytes_of(text: &[u8]) -> Option<Vec<u8>> {
    match text {
        [b'<', inner @ .., b'>'] => {
            let digit = |sign: &u8| char::from(*sign).to_digit(16);
            let mut signs = inner.iter().filter(|b| !is_space(**b));
            let mut out = Vec::with_capacity(inner.len() / 2 + 1);
            while let Some(first) = signs.next() {
                // The last digit may be left out: it is a 0 then.
                let second = signs.next().map_or(Some(0), digit)?;
                out.push(u8::try_from(digit(first)? * 16 + second).ok()?);
            }
            Some(out)
        }
        [b'(', inner @ .., b')'] => Some(literal(inner)),
        _ => None,
    }
}

/// The bytes that stand between the parentheses of a string.
fn literal(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(rest.len());
    // The end of a line is one sign, also where it is written with two.
    let behind_the_line = |rest: &mut &[u8]| {
        if let [b'\n', after @ ..] = *rest {
            *rest = after;
        }
    };
    while let Some((&first, after)) = rest.split_first() {
        rest = after;
        if first == b'\r' {
            behind_the_line(&mut rest);
            out.push(b'\n');
            continue;
        }
        if first != b'\\' {
            out.push(first);
            continue;
        }
        let Some((&second, after)) = rest.split_first() else {
            break;
        };
        rest = after;
        out.push(match second {
            b'n' => b'\n',
            b'r' => b'\r',
            b't' => b'\t',
            b'b' => 0x08,
            b'f' => 0x0C,
            // The string goes on in the next line.
            b'\n' => continue,
            b'\r' => {
                behind_the_line(&mut rest);
                continue;
            }
            b'0'..=b'7' => {
                // Up to three octal digits; what is too much is dropped.
                let mut code = second - b'0';
                for _ in 0..2 {
                    let [digit @ b'0'..=b'7', after @ ..] = rest else {
                        break;
                    };
                    code = code.wrapping_mul(8).wrapping_add(digit - b'0');
                    rest = after;
                }
                code
            }
            other => other,
        });
    }
    out
}

/// Whether a `%` before it in its line makes a comment of it. One in a string
/// does not.
fn in_a_comment(data: &[u8], at: usize) -> bool {
    let from = at.saturating_sub(MAX_LINE);
    let before = data.get(from..at).unwrap_or_default();
    let mut lines = before.rsplit(|b| matches!(b, b'\r' | b'\n'));
    let mut depth = 0u32;
    let mut escaped = false;
    for byte in lines.next().unwrap_or_default() {
        match byte {
            _ if escaped => escaped = false,
            b'\\' => escaped = depth > 0,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            b'%' if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

// ------------------------------------------------------ the parts of a file

/// Where `words` stand for the last time before `end`.
fn last_before(data: &[u8], end: usize, words: &[u8]) -> Option<usize> {
    let before = data.get(..end)?;
    before.windows(words.len()).rposition(|part| part == words)
}

const TRAILER: &[u8] = b"trailer";
const OBJECT: &[u8] = b"obj";

/// The dictionary of a trailer, which begins behind `at`. In a file with fast
/// web view there is a second one at the end, which says nothing: the one
/// that counts names the root of the document.
fn trailer_behind(data: &[u8], at: usize) -> Option<Entries> {
    match Cursor::new(data, at).value(MAX_DEPTH)? {
        Value::Entries(entries) if entries.contains_key("Root") => Some(entries),
        _ => None,
    }
}

/// The newest trailer: behind the last `startxref` stands where its
/// cross-reference section begins. That is a table with the trailer behind
/// it, or a stream whose dictionary is the trailer (sections 7.5.5 and
/// 7.5.8). `None` where that place is not right.
fn newest_trailer(data: &[u8]) -> Option<Entries> {
    const MARK: &[u8] = b"startxref";
    let mark = last_before(data, data.len(), MARK)?;
    let section = Cursor::new(data, mark + MARK.len()).number()?;
    let mut cursor = Cursor::new(data, usize::try_from(section).ok()?);
    cursor.skip();
    if cursor.rest().starts_with(b"xref") {
        cursor.at += find(cursor.rest(), TRAILER)? + TRAILER.len();
    } else {
        cursor.number()?;
        cursor.number()?;
        cursor.skip();
        if cursor.word() != OBJECT {
            return None;
        }
    }
    trailer_behind(data, cursor.at)
}

/// The last trailer that can be read whole, where the file does not say, or
/// says wrongly, where it stands.
fn last_trailer(data: &[u8]) -> Option<Entries> {
    const STREAM: &[u8] = b"/XRef";
    let mut table = last_before(data, data.len(), TRAILER);
    let mut stream = last_before(data, data.len(), STREAM);
    for _ in 0..MAX_MENTIONS {
        let at = table.max(stream)?;
        let start = if table == Some(at) {
            table = last_before(data, at, TRAILER);
            at + TRAILER.len()
        } else {
            stream = last_before(data, at, STREAM);
            last_before(data, at, OBJECT)? + OBJECT.len()
        };
        if !in_a_comment(data, at) {
            if let Some(trailer) = trailer_behind(data, start) {
                return Some(trailer);
            }
        }
    }
    None
}

/// The last mention of the entry in the file, where no trailer can be read.
/// The words of a page may speak of it too, so a mention counts only where it
/// leads to an encryption dictionary, or where one begins that breaks off or
/// is too deep to be read.
fn last_mention(data: &[u8]) -> Option<Value> {
    const NAME: &[u8] = b"/Encrypt";
    let is_one = |value: &Value| match value {
        Value::Entries(entries) => entries.contains_key("Filter"),
        _ => false,
    };
    let mut end = data.len();
    let mut led_nowhere = Vec::new();
    for _ in 0..MAX_MENTIONS {
        let at = last_before(data, end, NAME)?;
        let behind = at + NAME.len();
        // The name has to end there: `/EncryptMetadata`, an entry of the
        // encryption dictionary, is another one.
        if ends_a_word(data.get(behind)) && !in_a_comment(data, at) {
            let mut cursor = Cursor::new(data, behind);
            cursor.skip();
            let begins = matches!(cursor.rest(), [b'<', b'<', ..] | [b'[', ..]);
            let value = cursor.value(MAX_DEPTH);
            let broken_off = cursor.rest().is_empty();
            match value {
                Some(Value::Reference(number, generation)) => {
                    let named = (number, generation);
                    if !led_nowhere.contains(&named) {
                        if object(data, number, generation).is_some_and(|held| is_one(&held)) {
                            return Some(Value::Reference(number, generation));
                        }
                        led_nowhere.push(named);
                        // Each look goes through the whole file.
                        if led_nowhere.len() >= MAX_LOOKUPS as usize {
                            return None;
                        }
                    }
                }
                Some(value) if is_one(&value) => return Some(value),
                None if begins => return Some(Value::Unclear),
                _ if broken_off => return Some(Value::Unclear),
                _ => {}
            }
        }
        end = at;
    }
    None
}

/// The encryption dictionary, or where it stands: `Nothing` when the document
/// is not encrypted. `None` when the end of the file, which would say it, is
/// not there.
fn encryption_of(data: &[u8]) -> Option<Value> {
    match newest_trailer(data).or_else(|| last_trailer(data)) {
        Some(mut trailer) => Some(trailer.remove("Encrypt").unwrap_or(Value::Nothing)),
        None => last_mention(data),
    }
}

/// The two numbers before the word `obj`: the number and the generation of
/// an object.
fn numbers_before(data: &[u8], at: usize) -> Option<(u32, u32)> {
    let mut before = data.get(..at)?;
    let mut number = || {
        let end = before.iter().rposition(|b| !is_space(*b))? + 1;
        let word = before.get(..end)?;
        let other = word.iter().rposition(|b| !b.is_ascii_digit());
        let start = other.map_or(0, |other| other + 1);
        before = word.get(..start)?;
        digits(word.get(start..)?)
    };
    let generation = number()?;
    Some((number()?, generation))
}

/// The value of an object. Its last copy counts: "the most recent copy of
/// each object shall be the one accessed" (section 7.5.6), and what is newer
/// stands further down.
fn object(data: &[u8], number: u32, generation: u32) -> Option<Value> {
    let mut end = data.len();
    let mut commented = 0usize;
    while commented < MAX_MENTIONS {
        let at = last_before(data, end, OBJECT)?;
        if numbers_before(data, at) == Some((number, generation)) {
            if !in_a_comment(data, at) {
                return Cursor::new(data, at + OBJECT.len()).value(MAX_DEPTH);
            }
            commented += 1;
        }
        end = at;
    }
    None
}

/// Whether a stream names a crypt filter of its own, which goes before what
/// holds for all streams: one of its filters has the name `Crypt` then
/// (section 7.4.10).
fn a_stream_has_its_own(data: &[u8]) -> bool {
    const NAME: &[u8] = b"/Crypt";
    let mut from = 0usize;
    while let Some(position) = data.get(from..).and_then(|rest| find(rest, NAME)) {
        from += position + NAME.len();
        if ends_a_word(data.get(from)) {
            return true;
        }
    }
    false
}

// ------------------------------------------------ the encryption dictionary

/// Who opens the document.
enum Handler {
    /// The standard one, with a password
    Password,
    /// One for certificates, by its name
    Certificates(String),
    /// A program of another maker
    Other(String),
    NotRead,
}

/// What is done with one part of the document.
#[derive(Debug, Clone, PartialEq)]
enum Part {
    Open,
    Cipher(AlgorithmSpec, Basis),
    /// Why it was not read
    NotRead(String),
}

impl Part {
    /// A cipher, and the size of its key where the file states one.
    fn cipher(spec: AlgorithmSpec, bits: Option<u32>) -> Self {
        let basis = match bits {
            Some(_) => Basis::Read,
            None => Basis::FamilyOnly,
        };
        Self::Cipher(spec.maybe_bits(bits), basis)
    }

    fn rc4(bits: Option<u32>) -> Self {
        Self::cipher(AlgorithmSpec::new(Family::Rc4), bits)
    }

    fn aes(bits: Option<u32>) -> Self {
        Self::cipher(AlgorithmSpec::new(Family::Aes).mode(Mode::Cbc), bits)
    }

    fn words(&self) -> String {
        match self {
            Self::Open => "not encrypted".to_string(),
            Self::Cipher(spec, _) => spec.name(),
            Self::NotRead(_) => "not read".to_string(),
        }
    }
}

/// The streams, the strings and the attachments, and whether the metadata is
/// left out where the streams are encrypted.
struct Parts {
    streams: Part,
    strings: Part,
    attachments: Part,
    open_metadata: bool,
}

impl Parts {
    fn all(part: Part) -> Self {
        Self {
            streams: part.clone(),
            strings: part.clone(),
            attachments: part,
            open_metadata: false,
        }
    }

    fn not_read(why: &str) -> Self {
        Self::all(Part::NotRead(why.to_string()))
    }

    /// Tell the container what each part is encrypted with. Returns whether
    /// any of them is.
    fn tell(self, file: &str, container: &mut Container) -> bool {
        let parts = [self.streams, self.strings, self.attachments];
        let words = parts.each_ref().map(Part::words);
        let open = parts.iter().filter(|part| **part == Part::Open).count();
        if open == parts.len() {
            container.name = format!("PDF document that encrypts nothing by default: {file}");
        } else if open > 0 {
            container.name = format!("Partly encrypted PDF document: {file}");
        }
        let [streams, strings, attachments] = &words;
        if open > 0 || self.open_metadata || strings != streams || attachments != streams {
            let mut words =
                format!("streams: {streams}, strings: {strings}, attachments: {attachments}");
            if self.open_metadata {
                words.push_str(", metadata: not encrypted");
            }
            container.fact("pdf.encryption.parts", words);
        }
        let any = open < parts.len();
        for part in parts {
            match part {
                Part::Open => {}
                Part::Cipher(spec, basis) => container.also_encrypts(spec, basis),
                Part::NotRead(why) => container.not_read(&why),
            }
        }
        any
    }
}

/// The size of a key as an entry `Length` states it: 40 to 128 bits, in
/// steps of 8.
fn key_bits(length: &Value) -> Option<u32> {
    let bits = length.number()?;
    ((40..=128).contains(&bits) && bits % 8 == 0).then_some(bits)
}

/// A list of recipients.
struct List {
    /// What the dictionary writes for it: two crypt filters may name one list
    named: Value,
    at: usize,
    der: Option<Vec<u8>>,
}

struct Document<'a> {
    data: &'a [u8],
    /// How many objects may still be looked up
    lookups: u32,
}

impl Document<'_> {
    /// A value, or what the object holds that it refers to.
    fn resolved(&mut self, value: &Value) -> Value {
        let Value::Reference(number, generation) = value else {
            return value.clone();
        };
        let Some(left) = self.lookups.checked_sub(1) else {
            return Value::Unclear;
        };
        self.lookups = left;
        match object(self.data, *number, *generation) {
            Some(Value::Reference(..)) | None => Value::Unclear,
            Some(value) => value,
        }
    }

    fn get(&mut self, entries: &Entries, name: &str) -> Value {
        match entries.get(name) {
            Some(value) => self.resolved(value),
            None => Value::Nothing,
        }
    }

    fn handler(&mut self, encryption: &Entries) -> Handler {
        let name = match self.get(encryption, "Filter") {
            Value::Name(name) if name == "Standard" => return Handler::Password,
            Value::Name(name) => shown(&name, 64),
            _ => return Handler::NotRead,
        };
        // The form of the dictionary, which several programs may share, and
        // the programs that section 7.6.4.2 names.
        let form = self.get(encryption, "SubFilter");
        let shared = matches!(form, Value::Name(form) if form.starts_with("adbe.pkcs7."));
        if shared || matches!(&*name, "Adobe.PubSec" | "Adobe.PPKLite" | "Entrust.PPKEF") {
            Handler::Certificates(name)
        } else {
            Handler::Other(name)
        }
    }

    /// What a crypt filter does (section 7.6.5), and its own entries. A part
    /// for which none is named passes through the filter `Identity`.
    fn filter(&mut self, encryption: &Entries, version: u32, named: &Value) -> (Part, Entries) {
        let not_read = |why: String| (Part::NotRead(why), Entries::new());
        let name = match named {
            Value::Nothing => return (Part::Open, Entries::new()),
            Value::Name(name) if name == "Identity" => return (Part::Open, Entries::new()),
            Value::Name(name) => name,
            _ => return not_read("the name of a crypt filter was not read".to_string()),
        };
        let called = shown(name, 64);
        let filters = match self.get(encryption, "CF") {
            Value::Entries(filters) => filters,
            _ => Entries::new(),
        };
        let Value::Entries(filter) = self.get(&filters, name) else {
            return not_read(format!("the crypt filter {called} is not described"));
        };
        let part = match self.get(&filter, "CFM") {
            Value::Name(method) => match method.as_str() {
                "V2" => {
                    // The handler for passwords counts bytes here, the one
                    // for certificates bits, and no number means both.
                    let length = match self.get(&filter, "Length") {
                        Value::Number(bytes @ 5..=16) => Value::Number(bytes * 8),
                        Value::Nothing => self.get(encryption, "Length"),
                        stated => stated,
                    };
                    Part::rc4(key_bits(&length))
                }
                // The size belongs to the version. Where the two contradict
                // each other, it is not known.
                "AESV2" => Part::aes((version == 4).then_some(128)),
                "AESV3" => Part::aes((version == 5).then_some(256)),
                "None" => Part::NotRead(format!(
                    "the crypt filter {called} leaves the cipher to the security handler"
                )),
                other => Part::NotRead(format!(
                    "the crypt filter {called} uses the method {}, which this tool does not know",
                    shown(other, 64)
                )),
            },
            _ => Part::NotRead(format!(
                "the method of the crypt filter {called} was not read"
            )),
        };
        (part, filter)
    }

    /// The lists of recipients that the dictionary or a crypt filter holds.
    fn lists(&mut self, holder: &Entries, lists: &mut Vec<List>) {
        let items = match self.get(holder, "Recipients") {
            Value::Nothing => return,
            Value::List(items) => items,
            one => vec![one],
        };
        for named in items {
            if lists.iter().any(|list| list.named == named) {
                continue;
            }
            // One too many says that there are more.
            if lists.len() > MAX_LISTS {
                return;
            }
            let (at, der) = match self.resolved(&named) {
                Value::Text(start, end) => (start, self.data.get(start..end).and_then(bytes_of)),
                _ => (0, None),
            };
            lists.push(List { named, at, der });
        }
    }

    /// What the parts are encrypted with (table 20), and in `lists` for whom.
    fn parts(
        &mut self,
        encryption: &Entries,
        by_password: bool,
        version: Option<u32>,
        lists: &mut Vec<List>,
    ) -> Parts {
        match version {
            Some(1) => Parts::all(Part::rc4(Some(40))),
            Some(2) => {
                let bits = match self.get(encryption, "Length") {
                    Value::Nothing => Some(40),
                    // "n shall always be 5 for security handlers of revision
                    // 2" (section 7.6.3.3).
                    _ if by_password && self.get(encryption, "R") == Value::Number(2) => Some(40),
                    stated => key_bits(&stated),
                };
                Parts::all(Part::rc4(bits))
            }
            Some(version @ (4 | 5)) => self.by_filters(encryption, by_password, version, lists),
            Some(0) => {
                Parts::not_read("the encryption dictionary does not say which algorithm is used")
            }
            Some(3) => {
                Parts::not_read("version 3 of the encryption of PDF is an unpublished algorithm")
            }
            Some(other) => Parts::not_read(&format!(
                "version {other} of the encryption of PDF is not known to this tool"
            )),
            None => Parts::not_read("the version of the encryption was not read"),
        }
    }

    /// From version 4 on, each part names its crypt filter.
    fn by_filters(
        &mut self,
        encryption: &Entries,
        by_password: bool,
        version: u32,
        lists: &mut Vec<List>,
    ) -> Parts {
        let streams = self.get(encryption, "StmF");
        let strings = self.get(encryption, "StrF");
        let attachments = match self.get(encryption, "EFF") {
            Value::Nothing => streams.clone(),
            named => named,
        };
        let mut open_metadata = false;
        let [streams, strings, attachments] = [streams, strings, attachments].map(|named| {
            let (part, filter) = self.filter(encryption, version, &named);
            if !by_password {
                self.lists(&filter, lists);
            }
            (part, filter)
        });
        if streams.0 != Part::Open {
            // The handler for certificates has this entry in the filter.
            let holder = if by_password { encryption } else { &streams.1 };
            open_metadata = self.get(holder, "EncryptMetadata") == Value::Flag(false);
        }
        Parts {
            streams: streams.0,
            strings: strings.0,
            attachments: attachments.0,
            open_metadata,
        }
    }

    /// Tell the container what the dictionary says, and return the lists of
    /// recipients.
    fn describe(
        &mut self,
        encryption: &Entries,
        file: &str,
        container: &mut Container,
    ) -> Vec<List> {
        let version = match self.get(encryption, "V") {
            Value::Nothing => Some(0),
            stated => stated.number(),
        };
        let revision = self.get(encryption, "R").number();
        for (name, number) in [
            ("pdf.encryption.V", version),
            ("pdf.encryption.R", revision),
        ] {
            if let Some(number) = number {
                container.fact(name, number.to_string());
            }
        }
        let handler = self.handler(encryption);
        if let Handler::Certificates(name) | Handler::Other(name) = &handler {
            container.fact("pdf.encryption.handler", name.clone());
        }
        let mut lists = Vec::new();
        let by_password = matches!(handler, Handler::Password);
        let parts = self.parts(encryption, by_password, version, &mut lists);
        if !parts.tell(file, container) {
            container.protection = "none".to_string();
            if a_stream_has_its_own(self.data) {
                container.not_read("a stream names a crypt filter of its own, which is not read");
            }
            return Vec::new();
        }
        match handler {
            Handler::Password => derive_from_password(revision, container),
            Handler::Certificates(_) => {
                self.lists(encryption, &mut lists);
                derive_from_seed(version, container);
                container.protection = "certificates".to_string();
                if lists.is_empty() {
                    container.not_read("the file names no recipients");
                } else if lists.len() > MAX_LISTS {
                    lists.truncate(MAX_LISTS);
                    container.not_read("only the first 64 lists of recipients were read");
                } else {
                    container.fact("pdf.encryption.recipientLists", lists.len().to_string());
                }
                return lists;
            }
            Handler::Other(name) => container.protection = format!("the security handler {name}"),
            Handler::NotRead => {
                container.protection = "not read".to_string();
                container.not_read("the encryption dictionary names no security handler");
            }
        }
        Vec::new()
    }
}

/// How the standard handler makes the key from the password.
fn derive_from_password(revision: Option<u32>, container: &mut Container) {
    let (hash, rounds) = match revision {
        // Section 7.6.3.3: one hash, and 50 more from revision 3 on.
        Some(2) => (HashAlg::Md5, 1),
        Some(3 | 4) => (HashAlg::Md5, 51),
        Some(5) => (HashAlg::Sha256, 1),
        Some(6) => {
            return container.fact(
                "protection.kdf",
                "SHA-256, then 64 or more rounds of AES-128-CBC with SHA-256, SHA-384 or SHA-512 \
                 (revision 6 of the standard handler)",
            );
        }
        Some(other) => {
            return container.fact(
                "protection.kdf.notRecognised",
                format!("the key derivation of revision {other} of the standard handler of PDF"),
            );
        }
        None => return container.not_read("the revision of the standard handler was not read"),
    };
    container.kdf = Some((hash.spec(), Basis::Read));
    container.iterations = Some(rounds);
    if hash == HashAlg::Md5 {
        container.fact(
            "pdf.encryption.keyDerivation",
            "MD5-based (revisions 2 to 4 of the standard handler)",
        );
    }
}

/// How a handler for certificates makes the key: from a seed that lies in the
/// lists of recipients, encrypted (section 7.6.4.3; for version 5, PDFBox).
fn derive_from_seed(version: Option<u32>, container: &mut Container) {
    let hash = match version {
        Some(1 | 2 | 4) => HashAlg::Sha1,
        Some(5) => HashAlg::Sha256,
        _ => return,
    };
    container.kdf = Some((hash.spec(), Basis::Read));
    container.fact(
        "pdf.encryption.keyDerivation",
        format!(
            "{} of a random seed, which is encrypted for the recipients",
            hash.name()
        ),
    );
}

impl Container {
    /// The cipher of one more part of the content.
    pub(super) fn also_encrypts(&mut self, spec: AlgorithmSpec, basis: Basis) {
        const ROLE: &str = "contentEncryptionAlgorithm";
        match &self.cipher {
            None => self.cipher = Some((spec, basis)),
            Some((held, _)) if *held == spec => {}
            Some(_) => self.further.push((ROLE, Function::Encrypt, spec, basis)),
        }
    }
}

// --------------------------------------------------------------- the reader

/// Read the PDF file `data`.
pub(super) fn read(
    data: &[u8],
    file: &str,
    size: u64,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) {
    let mut document = Document {
        data,
        lookups: MAX_LOOKUPS,
    };
    let Some(encryption) = encryption_of(data) else {
        out.partly_read = true;
        return;
    };
    let mut container = Container::new(format!("Encrypted PDF document: {file}"), "PDF document");
    let mut lists = Vec::new();
    match document.resolved(&encryption) {
        Value::Nothing => return,
        Value::Entries(entries) => lists = document.describe(&entries, file, &mut container),
        _ => {
            container.protection = "not read".to_string();
            container.not_read("the encryption dictionary was not read");
        }
    }
    for list in &lists {
        match recipients(list, data, occurrence, cx, out) {
            Some(messages) => {
                for message in messages {
                    if !container.within.contains(&message) {
                        container.within.push(message);
                    }
                }
            }
            None => container.not_read("a list of recipients was not read"),
        }
    }
    container.emit(size, occurrence, out);
}

/// Read a list of recipients: a PKCS #7 message that holds the seed of the
/// key, encrypted for the owners of certificates. Returns the entries for it,
/// and `None` when it was not read.
fn recipients(
    list: &List,
    data: &[u8],
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> Option<Vec<String>> {
    const OUTER_LINE: &str = "embedded.outerLine";
    let der = list.der.as_deref()?;
    let place = Occurrence {
        offset: u64::try_from(list.at).ok(),
        ..occurrence.clone()
    };
    let mut own = Found::new();
    own.swap_counts(out);
    let read = cms::content_info(der, "PKCS#7 in a PDF document", &place, cx, &mut own);
    own.swap_counts(out);
    if !read {
        return None;
    }
    let messages = |found: &Found, here: &dyn Fn(&Asset) -> bool| -> Vec<String> {
        let messages = found
            .assets
            .iter()
            .filter(|asset| asset.properties.contains_key("cms.contentType") && here(asset));
        messages.map(|asset| asset.bom_ref.clone()).collect()
    };
    // A list in hexadecimal numbers is found by the search for bare
    // structures too, which runs before this reader and names the line.
    let has_a_line = |asset: &Asset| asset.properties.contains_key(OUTER_LINE);
    if !messages(out, &has_a_line).is_empty() {
        let text = data.get(list.at + 1..).unwrap_or_default();
        let start = list.at + 1 + text.iter().take_while(|b| is_space(**b)).count();
        let before = data.get(..start).unwrap_or_default();
        let line = 1 + before.iter().filter(|b| **b == b'\n').count();
        let line = line.to_string();
        let known = messages(out, &|asset| {
            asset.properties.get(OUTER_LINE) == Some(&line)
        });
        if !known.is_empty() {
            return Some(known);
        }
    }
    let own_messages = messages(&own, &|_| true);
    out.absorb(own);
    Some(own_messages)
}

#[cfg(test)]
mod tests {
    use super::super::tests::{rules, scan};
    use super::*;
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::model::AssetKind;
    use crate::readers::cms::tests::for_an_rsa_key;

    /// Crypt filters with each cipher.
    const FILTERS: &str = "/CF << /Two << /AuthEvent /DocOpen /CFM /AESV2 /Length 16 >> \
                           /Old << /CFM /V2 /Length 5 >> /Own << /CFM /None >> >>";
    const TWO: &str = "/StmF /Two /StrF /Two";

    /// An encryption dictionary of the standard handler, with filler for the
    /// strings that are made from the password.
    fn standard(version: u32, revision: u32, rest: &str) -> String {
        format!(
            "<< /Filter /Standard /V {version} /R {revision} /O (fil\\)ler) /U <66 69> /P -44 \
             {rest} >>"
        )
    }

    /// The end of a file whose cross-reference table stands at `table`.
    fn end(table: usize, trailer: &str) -> String {
        format!(
            "xref\n0 1\n0000000000 65535 f \ntrailer\n<< /Size 14 /Root 1 0 R {trailer} >>\n\
             startxref\n{table}\n%%EOF\n"
        )
    }

    fn file(objects: &[u8], trailer: &str) -> Vec<u8> {
        let mut out = b"%PDF-1.7\n1 0 obj\n<< /Type /Catalog >>\nendobj\n".to_vec();
        out.extend(objects);
        let table = out.len();
        out.extend(end(table, trailer).bytes());
        out
    }

    /// A file that is encrypted with this dictionary.
    fn encrypted(dictionary: &str) -> Vec<u8> {
        let object = format!("12 0 obj\n{dictionary}\nendobj\n");
        file(object.as_bytes(), "/Encrypt 12 0 R")
    }

    /// The same file, whose end does not say where its trailer stands.
    fn without_place(data: &[u8]) -> Vec<u8> {
        let mark = b"startxref\n";
        let at = last_before(data, data.len(), mark).unwrap() + mark.len();
        [&data[..at], b"0\n%%EOF\n"].concat()
    }

    fn document(found: &Found) -> Option<&Asset> {
        let is_document = |a: &&Asset| a.name.contains("PDF document");
        found.assets.iter().find(is_document)
    }

    /// What the scan tells of a file, in one line: the name of the document,
    /// the ciphers of its content, and these properties of it.
    fn told(data: &[u8], wanted: &[&str]) -> String {
        let found = scan("a.pdf", data);
        let Some(document) = document(&found) else {
            assert!(found.is_empty());
            return if found.partly_read {
                "read in part".to_string()
            } else {
                "nothing".to_string()
            };
        };
        let AssetKind::Material(material) = &document.kind else {
            panic!("the document is encrypted data");
        };
        let content = |r: &&crate::model::Related| r.role == "contentEncryptionAlgorithm";
        let ciphers: Vec<&str> = material
            .related
            .iter()
            .filter(content)
            .map(|related| {
                let is_it = |a: &&Asset| a.bom_ref == related.reference;
                found.assets.iter().find(is_it).unwrap().name.as_str()
            })
            .collect();
        let mut out = format!("{} | {}", document.name, ciphers.join(" + "));
        for name in wanted {
            let value = document.properties.get(*name);
            out.push_str(" | ");
            out.push_str(value.map_or("-", String::as_str));
        }
        out
    }

    #[test]
    fn each_part_has_the_cipher_of_its_crypt_filter() {
        const ALL: &str = "Encrypted PDF document: a.pdf | AES-128-CBC | password | -";
        let of = |filters: &str| {
            let data = encrypted(&standard(4, 4, &format!("{FILTERS} {filters}")));
            told(&data, &["protection", "pdf.encryption.parts"])
        };
        for (filters, wanted) in [
            (TWO, ALL),
            ("/StmF /Two /StrF /Two /EFF /Two", ALL),
            ("/StmF /Two /StrF /Two /EncryptMetadata true", ALL),
            // Of the two filters the one that is named counts.
            (
                "/StmF /Old /StrF /Old",
                "Encrypted PDF document: a.pdf | RC4-40 | password | -",
            ),
            (
                "/StmF /Identity /StrF /Two",
                "Partly encrypted PDF document: a.pdf | AES-128-CBC | password | streams: not \
                 encrypted, strings: AES-128-CBC, attachments: not encrypted",
            ),
            // A part for which nothing is named is not encrypted, and the
            // attachments are streams.
            (
                "/StmF /Two",
                "Partly encrypted PDF document: a.pdf | AES-128-CBC | password | streams: \
                 AES-128-CBC, strings: not encrypted, attachments: AES-128-CBC",
            ),
            (
                "/StmF /Two /StrF /Two /EFF /Identity",
                "Partly encrypted PDF document: a.pdf | AES-128-CBC | password | streams: \
                 AES-128-CBC, strings: AES-128-CBC, attachments: not encrypted",
            ),
            (
                "/StmF /Identity /StrF /Identity /EFF /Two",
                "Partly encrypted PDF document: a.pdf | AES-128-CBC | password | streams: not \
                 encrypted, strings: not encrypted, attachments: AES-128-CBC",
            ),
            (
                "/StmF /Old /StrF /Two /EFF /Two",
                "Encrypted PDF document: a.pdf | RC4-40 + AES-128-CBC | password | streams: \
                 RC4-40, strings: AES-128-CBC, attachments: AES-128-CBC",
            ),
            (
                "/StmF /Two /StrF /Two /EncryptMetadata false",
                "Encrypted PDF document: a.pdf | AES-128-CBC | password | streams: AES-128-CBC, \
                 strings: AES-128-CBC, attachments: AES-128-CBC, metadata: not encrypted",
            ),
        ] {
            assert_eq!(of(filters), wanted, "{filters}");
        }
        const NONE: &str = "PDF document that encrypts nothing by default: a.pdf |  | none | \
                            streams: not encrypted, strings: not encrypted, attachments: not \
                            encrypted";
        assert_eq!(of(""), NONE);
        assert_eq!(
            of("/StmF /Identity /StrF /Identity /EncryptMetadata false"),
            NONE
        );
    }

    #[test]
    fn a_document_that_encrypts_nothing_has_no_finding_unless_a_stream_goes_its_own_way() {
        let dictionary = format!("12 0 obj\n{}\nendobj\n", standard(4, 4, FILTERS));
        let of = |stream: &str| {
            let objects = format!("{dictionary}5 0 obj\n<< {stream} >>\nstream\n\nendstream\n");
            file(objects.as_bytes(), "/Encrypt 12 0 R")
        };
        let plain = of("/Filter /FlateDecode /Type /CryptFilterDecodeParms");
        assert!(rules(scan("a.pdf", &plain)).is_empty());
        let own = of("/Filter [/Crypt /FlateDecode] /DecodeParms [<< /Name /Two >>]");
        assert_eq!(rules(scan("a.pdf", &own)), ["review/not-identified"]);
        assert!(told(&own, &["read.reason"])
            .ends_with("a stream names a crypt filter of its own, which is not read"));
    }

    #[test]
    fn a_key_of_rc4_has_the_size_that_is_stated_for_it() {
        let of = |dictionary: &str| told(&encrypted(dictionary), &[]);
        let filter = |length: &str, own: &str| {
            let filters = format!("{own} /CF << /A << /CFM /V2 {length} >> >> /StmF /A /StrF /A");
            of(&standard(4, 4, &filters))
        };
        for (told, wanted) in [
            (of(&standard(1, 2, "")), "RC4-40"),
            (of(&standard(1, 3, "/Length 128")), "RC4-40"),
            (of(&standard(2, 3, "")), "RC4-40"),
            (of(&standard(2, 3, "/Length 64")), "RC4-64"),
            (of(&standard(2, 3, "/Length 128")), "RC4-128"),
            // Revision 2 always takes five bytes.
            (of(&standard(2, 2, "/Length 128")), "RC4-40"),
            // Not a size that the standard allows.
            (of(&standard(2, 3, "/Length 300")), "RC4"),
            (of(&standard(2, 3, "/Length 45")), "RC4"),
            // A crypt filter states bytes, or bits.
            (filter("/Length 5", ""), "RC4-40"),
            (filter("/Length 16", ""), "RC4-128"),
            (filter("/Length 128", "/Length 40"), "RC4-128"),
            (filter("", "/Length 128"), "RC4-128"),
            (filter("", ""), "RC4"),
            (filter("/Length 200", "/Length 128"), "RC4"),
        ] {
            assert_eq!(told, format!("Encrypted PDF document: a.pdf | {wanted}"));
        }
    }

    #[test]
    fn what_the_dictionary_does_not_say_is_said_to_be_not_read() {
        let of = |rest: &str| told(&encrypted(&format!("<< {rest} >>")), &["read.reason"]);
        let filters = |rest: &str| of(&format!("/Filter /Standard /V 4 /R 4 {FILTERS} {rest}"));
        const NOT_READ: &str = "Encrypted PDF document: a.pdf |  | ";
        for (told, wanted) in [
            (
                of("/Filter /Standard /R 3"),
                "the encryption dictionary does not say which algorithm is used",
            ),
            (
                of("/Filter /Standard /V 3 /R 3 /Length 128"),
                "version 3 of the encryption of PDF is an unpublished algorithm",
            ),
            (
                of("/Filter /Standard /V 6 /R 7"),
                "version 6 of the encryption of PDF is not known to this tool",
            ),
            (
                of("/Filter /Standard /V -1 /R 3"),
                "the version of the encryption was not read",
            ),
            // Two entries with one name: the standard does not say which one
            // counts.
            (
                of("/Filter /Standard /V 1 /R 3 /V 2"),
                "the version of the encryption was not read",
            ),
            (
                filters("/StmF /Own /StrF /Own"),
                "the crypt filter Own leaves the cipher to the security handler",
            ),
            (
                filters("/StmF /Missing /StrF /Missing"),
                "the crypt filter Missing is not described",
            ),
            (
                filters("/StmF 5 /StrF 5"),
                "the name of a crypt filter was not read",
            ),
            (
                of("/Filter /Standard /V 4 /R 4 /StmF /A /StrF /A /CF << /A << /CFM /AESV9 >> >>"),
                "the crypt filter A uses the method AESV9, which this tool does not know",
            ),
            (
                of("/Filter /Standard /V 4 /R 4 /StmF /A /StrF /A /CF << /A << /Length 16 >> >>"),
                "the method of the crypt filter A was not read",
            ),
        ] {
            assert_eq!(told, format!("{NOT_READ}{wanted}"));
        }
        // The size of the key contradicts the version: it is not guessed.
        for (version, method) in [(4, "AESV3"), (5, "AESV2")] {
            let filter = format!("/CF << /A << /CFM /{method} >> >> /StmF /A /StrF /A");
            let found = told(&encrypted(&standard(version, version, &filter)), &[]);
            assert_eq!(found, "Encrypted PDF document: a.pdf | AES-CBC");
        }
        assert_eq!(
            told(
                &file(b"", "/Encrypt 12 0 R"),
                &["protection", "read.reason"]
            ),
            format!("{NOT_READ}not read | the encryption dictionary was not read")
        );
    }

    #[test]
    fn the_key_is_made_from_the_password_as_the_revision_says() {
        let aes256 = "/CF << /A << /CFM /AESV3 /Length 32 >> >> /StmF /A /StrF /A";
        let aes128 = format!("{FILTERS} {TWO}");
        for (version, revision, rest, wanted, few) in [
            (1, 2, "", "MD5 | 1 | -", true),
            (2, 3, "/Length 128", "MD5 | 51 | -", true),
            (4, 4, aes128.as_str(), "MD5 | 51 | -", true),
            (5, 5, aes256, "SHA-256 | 1 | -", true),
            (
                5,
                6,
                aes256,
                "- | - | SHA-256, then 64 or more rounds of AES-128-CBC with SHA-256, SHA-384 or \
                 SHA-512 (revision 6 of the standard handler)",
                false,
            ),
        ] {
            let found = scan("a.pdf", &encrypted(&standard(version, revision, rest)));
            let properties = &document(&found).unwrap().properties;
            let text = |name: &str| properties.get(name).map_or("-", String::as_str);
            let hash = found.assets.iter().map(|a| a.name.as_str());
            let mut hash = hash.filter(|name| ["MD5", "SHA-256"].contains(name));
            let told = format!(
                "{} | {} | {}",
                hash.next().unwrap_or("-"),
                text("protection.kdf.iterations"),
                text("protection.kdf")
            );
            assert_eq!(told, wanted, "revision {revision}");
            let md5 = properties.contains_key("pdf.encryption.keyDerivation");
            assert_eq!(md5, revision < 5);
            let rules = rules(found);
            assert_eq!(rules.contains(&"protection/low-iteration-count"), few);
            assert_eq!(rules.contains(&"weak/broken-hash"), md5);
        }
        let of = |rest: &str| {
            let data = encrypted(&format!("<< /Filter /Standard /V 5 {aes256} {rest} >>"));
            told(&data, &["protection.kdf.notRecognised", "read.reason"])
        };
        assert_eq!(
            of("/R 7"),
            "Encrypted PDF document: a.pdf | AES-256-CBC | the key derivation of revision 7 of \
             the standard handler of PDF | -"
        );
        assert_eq!(
            of(""),
            "Encrypted PDF document: a.pdf | AES-256-CBC | - | the revision of the standard \
             handler was not read"
        );
    }

    #[test]
    fn the_newest_trailer_says_whether_the_document_is_encrypted() {
        const OLD: &str = "Encrypted PDF document: a.pdf | RC4-40";
        let old = encrypted(&standard(1, 2, ""));
        assert_eq!(told(&old, &[]), OLD);
        assert_eq!(told(&without_place(&old), &[]), OLD);
        // Another trailer behind it that names no encryption dictionary, or
        // `null`, which is the same.
        for trailer in ["", "/Encrypt null", "% /Encrypt 12 0 R\n"] {
            let mut data = old.clone();
            let table = data.len();
            data.extend(end(table, trailer).bytes());
            assert_eq!(told(&data, &[]), "nothing", "{trailer}");
            assert_eq!(told(&without_place(&data), &[]), "nothing", "{trailer}");
        }
        // The words of a page, and a file that lies in this one.
        let inner = format!("stream\n(/Encrypt 12 0 R) Tj\n{}endstream\n", end(7, ""));
        let page = [inner.as_bytes(), &old].concat();
        assert_eq!(told(&file(&page, ""), &[]), "nothing");
        // The trailer is the dictionary of a cross-reference stream.
        let object = format!("%PDF-1.7\n12 0 obj\n{}\nendobj\n", standard(1, 2, ""));
        for (entry, wanted) in [("/Encrypt 12 0 R", OLD), ("", "nothing")] {
            let data = format!(
                "{object}13 0 obj\n<</Type/XRef/Size 14/W[1 2 1]/Root 1 0 R{entry}>>stream\n\n\
                 endstream\nendobj\nstartxref\n{}\n%%EOF",
                object.len()
            );
            assert_eq!(told(data.as_bytes(), &[]), wanted);
            assert_eq!(told(&without_place(data.as_bytes()), &[]), wanted);
        }
        // With fast web view the last trailer in the file says nothing.
        let mut fast = old.clone();
        fast.extend(b"xref\n0 0\ntrailer\n<< /Size 9 >>\nstartxref\n0\n%%EOF\n");
        assert_eq!(told(&fast, &[]), OLD);
    }

    #[test]
    fn the_last_copy_of_the_dictionary_counts() {
        let aes = standard(4, 4, &format!("{FILTERS} {TWO}"));
        let rc4 = standard(1, 2, "");
        const AES: &str = "Encrypted PDF document: a.pdf | AES-128-CBC";
        for objects in [
            format!("12 0 obj\n{rc4}\nendobj\n12 0 obj\n{aes}\nendobj\n"),
            // Another number, another generation, a comment.
            format!("12 0 obj\n{aes}\nendobj\n112 0 obj\n{rc4}\nendobj\n"),
            format!("12 0 obj\n{aes}\nendobj\n12 1 obj\n{rc4}\nendobj\n"),
            format!("12 0 obj\n{aes}\nendobj\n% 12 0 obj {rc4} endobj\n"),
            // Any white space may stand between the words, or none.
            format!("12\r\n0\tobj{aes}endobj\n"),
        ] {
            let data = file(objects.as_bytes(), "/Encrypt 12 0 R");
            assert_eq!(told(&data, &[]), AES, "{objects}");
        }
        // The dictionary itself in the trailer, and one that names objects.
        assert_eq!(told(&file(b"", &format!("/Encrypt {aes}")), &[]), AES);
        let objects = "12 0 obj << /Filter /Standard /V 13 0 R /R 4 /CF 14 0 R /StmF /A /StrF /A \
                       >> endobj\n13 0 obj 4 endobj\n14 0 obj << /A << /CFM /AESV2 >> >> endobj\n";
        let data = file(objects.as_bytes(), "/Encrypt 12 0 R");
        assert_eq!(told(&data, &[]), AES);
    }

    #[test]
    fn names_strings_and_comments_are_read_as_the_standard_has_them() {
        const AES: &str = "Encrypted PDF document: a.pdf | AES-128-CBC";
        for dictionary in [
            // A comment ends with its line.
            "<< /Filter /Standard /V 4 /R 4 % /V 1 /CFM /AESV3 >>\n/CF << /A << /CFM /AESV2 >> \
             >> /StmF /A /StrF /A >>",
            // Parentheses, a mark of a comment and names in a string.
            "<< /O (a\\)b (/V 1 >>) % c) /Filter /Standard /V 4 /R 4 /U (\\\\) /CF << /A << /CFM \
             /AESV2 >> >> /StmF /A /StrF /A >>",
            // Nothing between the words, and line ends of an old Mac.
            "<</Filter/Standard/V 4/R 4/CF<</A<</CFM/AESV2>>>>/StmF/A/StrF/A/X[1 0 R(])<5d>]>>",
            "<<\r/Filter\r/Standard\r/V\r4\r/R\r4%c\r/CF\r<</A\r<</CFM\r/AESV2>>>>/StmF/A/StrF/A>>",
            // A sign of a name as its number.
            "<< /F#69lter /#53tandard /V 4 /R 4 /CF << /#41 << /CFM /AESV#32 >> >> /StmF /A /StrF \
             /#41 >>",
        ] {
            assert_eq!(told(&encrypted(dictionary), &[]), AES, "{dictionary}");
        }
        for (text, wanted) in [
            (&b"<30 8\n2 0>"[..], Some(&b"\x30\x82\x00"[..])),
            (b"<3g>", None),
            (b"(a\\)\\(\\\\(b)\\n\\r\\t)", Some(b"a)(\\(b)\n\r\t")),
            // Up to three octal digits.
            (b"(\\0601\\53\\1x\\8)", Some(b"01+\x01x8")),
            // The end of a line is one sign, and none behind a backslash.
            (b"(a\r\nb\rc\nd\\\r\ne\\\nf)", Some(b"a\nb\nc\ndef")),
        ] {
            assert_eq!(bytes_of(text).as_deref(), wanted);
        }
    }

    /// The string of a PDF file that holds these bytes.
    fn literal_of(bytes: &[u8]) -> Vec<u8> {
        let mut out = b"(".to_vec();
        for byte in bytes {
            match byte {
                b'(' | b')' | b'\\' => out.extend([b'\\', *byte]),
                b'\r' => out.extend(b"\\r"),
                other => out.push(*other),
            }
        }
        out.push(b')');
        out
    }

    fn read_by_all(data: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes("a.pdf", data.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        crate::readers::read_file(&mut view, &cx).0
    }

    #[test]
    fn a_document_for_certificates_names_the_messages_that_hold_its_key() {
        let (one, two) = (for_an_rsa_key(1), for_an_rsa_key(2));
        let hexadecimal = |der: &[u8]| format!("<{}>", crate::parse::hex(der)).into_bytes();
        let joined = |lists: &[Vec<u8>]| [b"[", lists.join(&b' ').as_slice(), b"]"].concat();
        // Without crypt filters the lists stand in the dictionary, and with
        // them in the filter.
        let old = |lists: &[u8]| {
            let start = &b"<< /Filter /Adobe.PubSec /SubFilter /adbe.pkcs7.s4 /V 2 /Length 128"[..];
            [start, b" /Recipients ", lists, b" >>"].concat()
        };
        let filter = |lists: &[u8]| {
            let start = &b"<< /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.s5 /V 4 /CF << /A << \
                           /CFM /AESV2 /EncryptMetadata false /Recipients "[..];
            [start, lists, b" >> >> /StmF /A /StrF /A >>"].concat()
        };
        for (dictionary, count) in [
            (old(&joined(&[literal_of(&one)])), 1),
            (old(&joined(&[literal_of(&one), literal_of(&two)])), 2),
            (old(&joined(&[hexadecimal(&one), hexadecimal(&two)])), 2),
            (filter(&joined(&[literal_of(&one), hexadecimal(&two)])), 2),
            // One string without an array around it.
            (filter(&literal_of(&two)), 1),
        ] {
            let objects = [b"12 0 obj\n", dictionary.as_slice(), b"\nendobj\n"].concat();
            let found = read_by_all(&file(&objects, "/Encrypt 12 0 R"));
            let document = document(&found).unwrap();
            assert_eq!(document.properties["protection"], "certificates");
            assert_eq!(
                document.properties["pdf.encryption.recipientLists"],
                count.to_string()
            );
            assert_eq!(
                document.properties["pdf.encryption.keyDerivation"],
                "SHA-1 of a random seed, which is encrypted for the recipients"
            );
            assert!(!document.properties.contains_key("read"));
            assert!(!document
                .properties
                .contains_key("protection.kdf.iterations"));
            // Each message is there once, and the document names it.
            let messages = found.assets.iter().filter(|a| a.name.starts_with("CMS "));
            let messages: Vec<&str> = messages.map(|a| a.bom_ref.as_str()).collect();
            assert_eq!(messages.len(), count);
            for message in messages {
                let named =
                    |r: &&crate::model::Relation| r.from == document.bom_ref && r.to == message;
                assert_eq!(found.relations.iter().filter(named).count(), 1);
            }
            let rules = rules(found);
            assert!(rules.contains(&"quantum/harvest-now-decrypt-later"));
            assert!(!rules.contains(&"protection/low-iteration-count"));
        }
        let data = |lists: &[u8]| {
            let objects = [b"12 0 obj\n", old(lists).as_slice(), b"\nendobj\n"].concat();
            told(
                &file(&objects, "/Encrypt 12 0 R"),
                &["protection", "read.reason"],
            )
        };
        const START: &str = "Encrypted PDF document: a.pdf | RC4-128 | certificates | ";
        for (lists, why) in [
            (&b"[]"[..], "the file names no recipients"),
            (b"[(not a message)]", "a list of recipients was not read"),
            (b"[99 0 R]", "a list of recipients was not read"),
        ] {
            assert_eq!(data(lists), format!("{START}{why}"));
        }
        let many = (0..100).map(|n| format!("({n})")).collect::<String>();
        assert_eq!(
            data(format!("[{many}]").as_bytes()),
            format!("{START}only the first 64 lists of recipients were read")
        );
    }

    #[test]
    fn a_handler_of_another_maker_is_named() {
        let of = |dictionary: &str| {
            told(
                &encrypted(dictionary),
                &["protection", "pdf.encryption.handler", "read.reason"],
            )
        };
        assert_eq!(
            of("<< /Filter /Maker.Lock /V 1 >>"),
            "Encrypted PDF document: a.pdf | RC4-40 | the security handler Maker.Lock | \
             Maker.Lock | -"
        );
        assert_eq!(
            of("<< /V 1 /R 2 >>"),
            "Encrypted PDF document: a.pdf | RC4-40 | not read | - | the encryption dictionary \
             names no security handler"
        );
    }

    #[test]
    fn a_file_that_is_cut_off_is_not_passed_over() {
        let whole = encrypted(&standard(4, 4, &format!("{FILTERS} {TWO}")));
        let said = told(&whole, &["read.reason"]);
        assert_eq!(said, "Encrypted PDF document: a.pdf | AES-128-CBC | -");
        for end in 5..whole.len() {
            let told = told(&whole[..end], &["read.reason"]);
            let not_read = told.ends_with(" | the encryption dictionary was not read");
            assert!(
                told == said || told == "read in part" || not_read,
                "{end}: {told}"
            );
        }
        // A document that is not encrypted is read to its trailer.
        let open = file(b"", "");
        let trailer = last_before(&open, open.len(), b" >>\nstartxref").unwrap() + 3;
        for end in 5..=open.len() {
            let wanted = if end < trailer {
                "read in part"
            } else {
                "nothing"
            };
            assert_eq!(told(&open[..end], &[]), wanted, "{end}");
        }
    }

    #[test]
    fn a_page_that_speaks_of_the_entry_does_not_encrypt_a_file_that_is_cut_off() {
        for words in [
            "(Set the /Encrypt entry in the trailer) Tj",
            "(It reads /Encrypt 12 0 R there) Tj",
            "(It reads /Encrypt 1 0 R there) Tj",
            "(It reads /Encrypt << /V 4 >> there) Tj",
        ] {
            let page = format!("stream\n{words}\nendstream\n");
            let whole = file(page.as_bytes(), "");
            assert_eq!(told(&whole, &[]), "nothing", "{words}");
            let table = last_before(&whole, whole.len(), b"xref\n0").unwrap();
            assert_eq!(told(&whole[..table], &[]), "read in part", "{words}");
            // The same words behind the real entry do not hide it.
            let dictionary = standard(4, 4, &format!("{FILTERS} {TWO}"));
            let data = format!("%PDF-1.7\n<< /Encrypt {dictionary} >>\n{page}");
            assert_eq!(
                told(data.as_bytes(), &[]),
                "Encrypted PDF document: a.pdf | AES-128-CBC",
                "{words}"
            );
        }
    }

    #[test]
    fn a_file_that_is_made_to_be_hard_to_read_ends_the_reading() {
        const NOT_READ: &str =
            "Encrypted PDF document: a.pdf |  | the encryption dictionary was not read";
        for value in [
            "[".repeat(100_000),
            "<< /A ".repeat(100_000),
            format!("[{}]", "1 ".repeat(100_000)),
            // An object that names itself.
            "12 0 R >>\n12 0 obj 12 0 R endobj\n<<".to_string(),
        ] {
            let data = file(b"", &format!("/Encrypt {value}"));
            assert_eq!(told(&data, &["read.reason"]), NOT_READ);
        }
        // Without a trailer, a mention that leads nowhere is no proof.
        let many = "/EncryptMetadata ".repeat(1000);
        for data in [
            format!("%PDF-1.7\n/Encrypt 12 0 R {many}"),
            format!("%PDF-1.7\n{}", "/Encrypt 12 0 R ".repeat(100_000)),
            (0..1000).fold("%PDF-1.7\n".to_string(), |text, number| {
                format!("{text}/Encrypt {number} 0 R ")
            }),
        ] {
            assert_eq!(told(data.as_bytes(), &["read.reason"]), "read in part");
        }
    }
}
