//! Values that a program makes into another type, and the constants of
//! libraries that it puts into a name.
//!
//! `(CCAlgorithm)kCCAlgorithmDES` of C, `CCAlgorithm(kCCAlgorithmDES)` of
//! Swift, `int(1024)` of Go and `1024 as usize` of Rust are the value that
//! stands in them, and call nothing. A constant that is put into a name is
//! used where a call takes the name: that call is reported, and not the line
//! of the constant. Where no call of the file takes it, its line is reported
//! in words of its own, but not where this file alone knows the name and never
//! uses it.
//!
//! Sources:
//! * C11 (ISO/IEC 9899:2011, draft N1570), 6.5.4 "Cast operators", and 6.2.2
//!   "Linkages of identifiers": a name of a file that is declared `static`
//!   counts in this file only. The working draft of C++, \[basic.link\]: so
//!   does one in a namespace without a name.
//! * "The Swift Programming Language", chapters "The Basics" (Integer
//!   Conversion) and "Access Control" (`private`, `fileprivate`).
//! * "The Go Programming Language Specification", "Conversions".
//! * "The Rust Reference", "Type cast expressions".
//! * Apple, CommonCrypto: `CommonCryptor.h`, `CommonHMAC.h` and
//!   `CommonKeyDerivation.h`, the types of numbers, the options and the
//!   lengths of keys.

use std::collections::BTreeSet;
use std::ops::Range;

use super::meanings::is_padding_of_php;
use super::split::Kind;
use super::unchecked_calls::MODES_WITHOUT_A_CHECK;
use super::{Code, Find, Language, Value};
use crate::knowledge::functions;

/// How many types one value is made into, one inside the other.
const MOST_TYPES: u32 = 5;
/// How many tokens a type in front of a value may have.
const MOST_OF_A_TYPE: usize = 12;
/// How far in front of a constant its expression may begin.
const MOST_OF_AN_EXPRESSION: usize = 24;
/// How far in front of a name its declaration may begin, how many brackets
/// around a place and how many words of an argument are looked at.
const MOST_IN_FRONT: usize = 40;

/// The types of CommonCrypto, which are numbers.
const OF_APPLE: [&str; 9] = [
    "CCAlgorithm",
    "CCHmacAlgorithm",
    "CCMode",
    "CCModeOptions",
    "CCOperation",
    "CCOptions",
    "CCPBKDFAlgorithm",
    "CCPadding",
    "CCPseudoRandomAlgorithm",
];
/// The types of numbers in Swift, and its function that makes one into the
/// type that is wanted.
const OF_SWIFT: [&str; 17] = [
    "CInt",
    "CLong",
    "CUnsignedInt",
    "CUnsignedLong",
    "Int",
    "Int16",
    "Int32",
    "Int64",
    "Int8",
    "UInt",
    "UInt16",
    "UInt32",
    "UInt64",
    "UInt8",
    "numericCast",
    "size_t",
    "uint32_t",
];
const OF_GO: [&str; 13] = [
    "byte", "int", "int16", "int32", "int64", "int8", "string", "uint", "uint16", "uint32",
    "uint64", "uint8", "uintptr",
];
/// Those of C, which C++ writes in front of brackets too, and those of
/// Windows.
const OF_C: [&str; 20] = [
    "ALG_ID", "DWORD", "INT", "LONG", "UINT", "ULONG", "WORD", "int", "int16_t", "int32_t",
    "int64_t", "int8_t", "long", "short", "size_t", "uint16_t", "uint32_t", "uint64_t", "uint8_t",
    "unsigned",
];

/// The beginning of the constants of CommonCrypto.
const APPLE: &str = "kCC";
/// The beginning of those that are options of a cipher.
pub(super) const OPTION_OF_APPLE: &str = "kCCOption";
/// "Electronic Code Book Mode. Default is CBC." (`CommonCryptor.h`)
pub(super) const ECB_OF_APPLE: &str = "kCCOptionECBMode";
/// The lengths of keys in bytes (`CommonCryptor.h`).
const LENGTHS_OF_APPLE: [(&str, u32); 13] = [
    ("kCCKeySizeAES128", 16),
    ("kCCKeySizeAES192", 24),
    ("kCCKeySizeAES256", 32),
    ("kCCKeySizeDES", 8),
    ("kCCKeySize3DES", 24),
    ("kCCKeySizeMinCAST", 5),
    ("kCCKeySizeMaxCAST", 16),
    ("kCCKeySizeMinRC4", 1),
    ("kCCKeySizeMaxRC4", 512),
    ("kCCKeySizeMinRC2", 1),
    ("kCCKeySizeMaxRC2", 128),
    ("kCCKeySizeMinBlowfish", 8),
    ("kCCKeySizeMaxBlowfish", 56),
];

/// The length in bytes that a constant of CommonCrypto stands for.
pub(super) fn length_of_apple(constant: &str) -> Option<u32> {
    LENGTHS_OF_APPLE
        .iter()
        .find_map(|(known, bytes)| (*known == constant).then_some(*bytes))
}

/// Whether a file of C is a header by the ending of its name.
pub(super) fn is_a_header(file: &str) -> bool {
    let ending = file.rsplit('.').next().unwrap_or_default();
    ["h", "h++", "hh", "hpp", "hxx", "inl", "ipp", "tcc"]
        .iter()
        .any(|known| ending.eq_ignore_ascii_case(known))
}

/// Whether a name in front of brackets makes a value into a type of numbers.
pub(super) fn is_number_type(language: Language, word: &str) -> bool {
    match language {
        Language::Swift => OF_SWIFT.contains(&word) || OF_APPLE.contains(&word),
        Language::C => OF_C.contains(&word) || OF_APPLE.contains(&word),
        Language::Go => OF_GO.contains(&word),
        _ => false,
    }
}

/// Whether a word is a sign between two values.
fn is_operator(word: &str) -> bool {
    matches!(
        word,
        "and" | "as" | "in" | "instanceof" | "insteadof" | "is" | "or" | "xor"
    )
}

/// What takes a constant that is no argument of a call.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(super) enum Taker {
    /// The name at this token
    Name(usize),
    /// A function gives it back, or it is one of two values
    Another,
}

impl Code<'_> {
    // ---- values that are made into another type

    /// What stands in the brackets behind a type that a value is made into:
    /// `UInt32(...)`, `CCAlgorithm.init(...)` and `.init(...)` of Swift,
    /// `int(...)` of Go, `static_cast<ALG_ID>(...)` of C++. `TEXT(...)` of
    /// Windows and its like make a text into one of another kind.
    fn inside_of_a_type(&self, from: usize) -> Option<Range<usize>> {
        let swift = self.language == Language::Swift;
        let is_init = |at: usize| swift && self.is_sign(at, ".") && self.is_word(at + 1, "init");
        let open = if is_init(from) {
            from + 2
        } else {
            let word = self.word(from)?;
            let of_a_text = matches!(
                word,
                "TEXT" | "_T" | "_TEXT" | "String" | "str" | "CFSTR" | "OLESTR"
            );
            let cast = self.language == Language::C
                && matches!(word, "static_cast" | "reinterpret_cast" | "const_cast");
            if cast && self.is_sign(from + 1, "<") {
                (from + 3..from + 3 + MOST_OF_A_TYPE)
                    .find(|at| self.is_sign(*at, "(") && self.is_sign(*at - 1, ">"))?
            } else if of_a_text || is_number_type(self.language, word) {
                from + if is_init(from + 1) { 3 } else { 1 }
            } else {
                return None;
            }
        };
        let close = self
            .is_sign(open, "(")
            .then(|| self.closes(open))
            .flatten()?;
        // `UInt32(truncatingIfNeeded: value)`
        let keeps_the_value = ["bitPattern", "clamping", "truncatingIfNeeded"]
            .iter()
            .any(|label| self.is_word(open + 1, label));
        let labelled = swift && keeps_the_value && self.is_sign(open + 2, ":");
        Some(open + if labelled { 3 } else { 1 }..close)
    }

    /// The bracket that closes a type in front of a value:
    /// `(CCAlgorithm)kCCAlgorithmDES`, `(const char *)"md5"`, `(int) 1024`.
    fn end_of_a_cast(&self, open: usize) -> Option<usize> {
        let casts = matches!(
            self.language,
            Language::C | Language::Java | Language::CSharp | Language::Php
        );
        if !casts || !self.is_sign(open, "(") {
            return None;
        }
        let close = self.closes(open)?;
        let first = self.word(open + 1)?;
        let of_php = matches!(first, "string" | "binary" | "int" | "integer");
        let is_type = close - open <= MOST_OF_A_TYPE
            && (self.language != Language::Php || (of_php && close == open + 2))
            && (open + 1..close).all(|at| {
                self.word(at).is_some_and(|word| !is_operator(word))
                    || ["*", "&", "<", ">", ":", ".", "[", "]", "?", ","]
                        .iter()
                        .any(|sign| self.is_sign(at, sign))
            })
            // `(EVP_md5)()`
            && functions::function(first).is_none();
        let next = self.next(close + 1);
        let goes_on = match self.kind(next) {
            Some(Kind::Text | Kind::Number) => true,
            Some(Kind::Word) => !is_operator(self.text(next)),
            Some(Kind::Sign) => {
                self.is_sign(next, "(") && self.closes(next).is_some_and(|end| end > next + 1)
            }
            _ => false,
        };
        (is_type && goes_on).then_some(close)
    }

    /// The place behind `as Type`, or the same one where nothing of that kind
    /// stands there.
    fn behind_as(&self, end: usize) -> usize {
        let has_it = matches!(
            self.language,
            Language::Rust
                | Language::JavaScript
                | Language::Swift
                | Language::CSharp
                | Language::Dart
                | Language::Java
        );
        if !has_it || !self.is_word(end, "as") {
            return end;
        }
        let sure = ["?", "!"].iter().any(|sign| self.is_sign(end + 1, sign));
        let mut first = end + 1 + usize::from(sure);
        while self.language == Language::Rust
            && self.is_sign(first + 1, ":")
            && self.is_sign(first + 2, ":")
        {
            first += 3;
        }
        self.behind_a_type(first).unwrap_or(end)
    }

    /// The last word of a constant with the name of its class or its module in
    /// front: `Win32.CALG_MD5`, `wincrypt::CALG_MD5`.
    fn end_of_a_path(&self, from: usize) -> usize {
        let mut last = from;
        if self.word(from).is_none() || !self.keeps_constants() {
            return from;
        }
        for _ in 0..4 {
            let next = if self.is_sign(last + 1, ".") {
                last + 2
            } else if self.is_sign(last + 1, ":") && self.is_sign(last + 2, ":") {
                last + 3
            } else {
                break;
            };
            if self.word(next).is_none() {
                break;
            }
            last = next;
        }
        last
    }

    /// The token of a value that is one text, one number or one constant of a
    /// library alone, and the place behind it and behind the types that it is
    /// made into.
    pub(super) fn value_in_types(&self, from: usize, depth: u32) -> Option<(usize, usize)> {
        if depth > MOST_TYPES {
            return None;
        }
        let from = self.next(from);
        let inside = |part: Range<usize>| {
            let (value, end) = self.value_in_types(part.start, depth + 1)?;
            (self.next(end) == part.end).then_some((value, part.end + 1))
        };
        let (mut value, mut end) = if let Some(close) = self.end_of_a_cast(from) {
            self.value_in_types(close + 1, depth + 1)?
        } else if let Some(part) = self.inside_of_a_type(from) {
            inside(part)?
        } else if self.is_sign(from, "(") {
            inside(from + 1..self.closes(from)?)?
        } else if let Some(object) = self.object_of_dart(from) {
            object
        } else {
            let last = self.end_of_a_path(from);
            let one = self.plain_text(from).is_some()
                || self.kind(from) == Some(Kind::Number)
                || self.word(last).is_some_and(|word| {
                    functions::constant(word).is_some()
                        || functions::mode(word).is_some()
                        || word.starts_with(APPLE)
                        || (self.language == Language::Php && is_padding_of_php(word))
                        // `RSA_NO_PADDING` of OpenSSL and Node.js
                        || (word.starts_with("RSA_") && word.ends_with("_PADDING"))
                        // `int mode = SSL_VERIFY_NONE`
                        || (self.language == Language::C
                            && MODES_WITHOUT_A_CHECK.contains(&word))
                });
            one.then_some((last, last + 1))?
        };
        for _ in 0..MOST_TYPES {
            end = self.behind_as(end);
        }
        // `kCCOptionPKCS7Padding | kCCOptionECBMode`: the one that says the
        // mode counts.
        let is_option = |at: usize| {
            self.word(at)
                .is_some_and(|word| word.starts_with(OPTION_OF_APPLE))
        };
        let next = self.next(end);
        if is_option(value) && ["|", "+"].iter().any(|sign| self.is_sign(next, sign)) {
            let (other, behind) = self.value_in_types(next + 1, depth + 1)?;
            if !is_option(other) {
                return None;
            }
            if self.word(other) == Some(ECB_OF_APPLE) {
                value = other;
            }
            end = behind;
        }
        Some((value, end))
    }

    /// What stands in an expression that makes a value into another type.
    pub(super) fn without_a_type(&self, from: usize, to: usize) -> Option<Range<usize>> {
        if let Some(close) = self.end_of_a_cast(from).filter(|close| close + 1 < to) {
            return Some(close + 1..to);
        }
        if let Some(part) = self.inside_of_a_type(from) {
            if part.end + 1 == to {
                return Some(part);
            }
        }
        let end = (from + 1..to)
            .rev()
            .take(MOST_OF_A_TYPE)
            .find(|at| self.is_word(*at, "as") && self.behind_as(*at) == to)?;
        Some(from..end)
    }

    /// An argument without the types that it is made into, and without
    /// brackets around all of it.
    pub(super) fn without_types(&self, part: &Range<usize>) -> Range<usize> {
        let mut inner = self.behind_casts(part)..part.end;
        for _ in 0..=MOST_TYPES {
            inner.start = self.next(inner.start);
            while inner.end > inner.start && self.kind(inner.end - 1) == Some(Kind::LineEnd) {
                inner.end -= 1;
            }
            let Range { start, end } = inner;
            let in_brackets = self.is_sign(start, "(")
                && self.closes(start).is_some_and(|close| close + 1 == end);
            inner = match self.without_a_type(start, end) {
                Some(less) => less,
                None if in_brackets => start + 1..end - 1,
                None => break,
            };
        }
        inner
    }

    // ---- constants of libraries

    /// The token that an argument stands for: behind the types in front of it,
    /// and what the file gives to the name that it is, also to one of a class
    /// or of a module (`(ALG_ID)Names::kHash`).
    pub(super) fn constant_of_an_argument(&mut self, part: &Range<usize>) -> usize {
        let part = &self.as_given(part);
        let inner = self.without_types(part);
        let last = self.end_of_a_path(inner.start);
        let is_one_name = self.next(last + 1) >= inner.end;
        let from = if is_one_name {
            last
        } else {
            self.behind_casts(part)
        };
        self.stands_for(from)
    }

    /// The expression that a constant is the value of, with the types that it
    /// is made into: its first token, and the one behind its last.
    pub(super) fn with_its_types(&self, at: usize) -> (usize, usize) {
        // `f(one)`: no expression begins behind a name.
        let begins = |from: usize| {
            self.before(from)
                .and_then(|before| self.word(before))
                .is_none_or(|word| matches!(word, "return" | "case" | "else"))
        };
        (at.saturating_sub(MOST_OF_AN_EXPRESSION)..at)
            .filter(|from| begins(*from))
            .find_map(|from| {
                self.value_in_types(from, 0)
                    .filter(|(value, _)| *value == at)
                    .map(|(_, end)| (from, end))
            })
            .unwrap_or((at, at + 1))
    }

    /// The token in front of an argument, without the name that the argument
    /// is given with: `f(algorithm: one)`.
    pub(super) fn in_front_of_an_argument(&self, from: usize) -> Option<usize> {
        let place = self.before(from)?;
        if self.is_sign(place, ":") && matches!(self.language, Language::Swift | Language::CSharp) {
            let label = self.before(place).filter(|at| self.word(*at).is_some());
            let begins = label
                .and_then(|label| self.before(label))
                .filter(|sign| self.is_sign(*sign, "(") || self.is_sign(*sign, ","));
            return begins.or(Some(place));
        }
        Some(place)
    }

    /// What takes the constant of an expression that is given to no function:
    /// `algorithm = CALG_MD5;`, `return strong ? CALG_AES_256 : CALG_3DES;`.
    /// Nothing does where it is compared, and where it stands in a table of
    /// names.
    pub(super) fn taker_of_a_constant(&self, from: usize, end: usize) -> Option<Taker> {
        if !self.keeps_constants() || !self.ends_expression(end) {
            return None;
        }
        let sign = self.before(from)?;
        if self.word(sign) == Some("return") {
            return Some(Taker::Another);
        }
        match self.text(sign) {
            "=" if self.kind(sign) == Some(Kind::Sign) => {}
            // The two values of `condition ? one : other`.
            "?" => return Some(Taker::Another),
            ":" => return self.is_the_other_value(sign).then_some(Taker::Another),
            _ => return None,
        }
        let name = self.before(sign)?;
        if self.kind(name) == Some(Kind::Sign) {
            // `==`, `!=`, `<=`; `:=` of Pascal is an assignment.
            if self.is_sign(name, ":") {
                return self.before(name).map(Taker::Name);
            }
            // `let \`name\` = ...` of Swift
            if self.language == Language::Swift && self.is_sign(name, "`") {
                return self.before(name).map(Taker::Name);
            }
            // `ALG_ID name __attribute__((unused)) = ...`, and the first value
            // of a property of C#: `uint Name { get; } = ...`.
            let is_a_place = self.is_sign(name, "]")
                || self.is_sign(name, ")")
                || (self.language == Language::CSharp && self.is_sign(name, "}"));
            return is_a_place.then_some(Taker::Another);
        }
        if self.language == Language::Pascal {
            return self.declared_with_a_value(name).map(Taker::Name);
        }
        // `{ .id = CALG_MD5, ... }`: an entry of a table.
        let field = self
            .before(name)
            .filter(|dot| self.is_sign(*dot, "."))
            .and_then(|dot| self.before(dot));
        if field.is_some_and(|sign| self.is_sign(sign, "{") || self.is_sign(sign, ",")) {
            return None;
        }
        // `let name: CCAlgorithm = ...`
        let typed = (self.language == Language::Swift)
            .then(|| self.typed_name(name))
            .flatten();
        Some(Taker::Name(typed.unwrap_or(name)))
    }

    /// The name that a declaration of Pascal gives a value: `const Name =
    /// CALG_MD5;`, `Name: ALG_ID = CALG_MD5;`. Elsewhere `=` compares.
    fn declared_with_a_value(&self, last: usize) -> Option<usize> {
        if let Some(name) = self.typed_name(last) {
            return Some(name);
        }
        self.before(last)
            .is_some_and(|before| {
                self.is_sign(before, ";")
                    || self
                        .word(before)
                        .is_some_and(|word| word.eq_ignore_ascii_case("const"))
            })
            .then_some(last)
    }

    /// Whether the sign `:` stands between the values of `condition ? one :
    /// other`.
    pub(super) fn is_the_other_value(&self, sign: usize) -> bool {
        let mut place = sign;
        for _ in 0..MOST_OF_AN_EXPRESSION {
            let Some(before) = self.before(place) else {
                return false;
            };
            place = before;
            if self.kind(place) != Some(Kind::Sign) {
                continue;
            }
            match self.text(place) {
                "?" => return true,
                ")" | "]" | "}" => match self.opens(place) {
                    Some(open) => place = open,
                    None => return false,
                },
                "|" | "+" | "*" | "<" | ">" | "." => {}
                _ => return false,
            }
        }
        false
    }

    /// Whether the constants that a program of this language puts into a name
    /// are looked at.
    pub(super) fn keeps_constants(&self) -> bool {
        matches!(
            self.language,
            Language::C | Language::CSharp | Language::Pascal | Language::Swift
        )
    }

    /// Whether a place stands in a `namespace { ... }` of C++, whose names only
    /// this file knows.
    pub(super) fn is_in_a_namespace_without_a_name(&self, at: usize) -> bool {
        let mut place = at;
        for _ in 0..MOST_IN_FRONT {
            let Some(open) = self.open_at(place) else {
                return false;
            };
            if self.is_sign(open, "{")
                && self
                    .before(open)
                    .is_some_and(|word| self.is_word(word, "namespace"))
            {
                return true;
            }
            place = open;
        }
        false
    }

    /// Of the constants that are put into a name, those count that no call of
    /// this file takes.
    pub(super) fn settle_constants(&mut self) {
        if self.finds.iter().all(|find| find.constant.is_none()) {
            return;
        }
        let place = |find: &Find| (find.spec.slug(), find.line);
        let called: BTreeSet<_> = self
            .finds
            .iter()
            .filter(|find| find.constant.is_none())
            .map(place)
            .collect();
        let used = &self.used;
        self.finds.retain(|find| {
            find.constant
                .is_none_or(|at| !used.contains(&at) && !called.contains(&place(find)))
        });
    }

    // ---- CommonCrypto

    /// The words of an argument, each as what the file says that it stands
    /// for.
    pub(super) fn constants_in(&mut self, part: Option<&Range<usize>>) -> Vec<String> {
        let mut words = Vec::new();
        let part = part.map(|part| self.as_given(part));
        for at in part.into_iter().flatten().take(MOST_IN_FRONT) {
            if self.word(at).is_some() {
                let stands_for = self.stands_for(at);
                words.extend(self.word(stands_for).map(str::to_string));
            }
        }
        words
    }

    /// The length of a key in bytes that an argument gives, by a constant of
    /// CommonCrypto, by a number, or by a name of the file for one of these.
    pub(super) fn length_for_apple(&mut self, part: Option<&Range<usize>>) -> Option<u32> {
        let named = self.constants_in(part).pop();
        named
            .and_then(|constant| length_of_apple(&constant))
            .or_else(|| match self.value(part?.clone(), 0) {
                Value::Number(bytes) => Some(bytes),
                _ => None,
            })
            .filter(|bytes| (1..=64).contains(bytes))
    }
}
