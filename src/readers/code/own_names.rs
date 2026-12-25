//! Names of a library that a program gives to something of its own: `class
//! MD5` in C#, `struct SHA256` in Swift, `function md5` in a namespace of PHP,
//! and a function of C that the file only declares. Their calls are none of
//! the library.

use std::ops::Range;

use super::split::Kind;
use super::{calls, Code, Language};

/// How many tokens in front of a name are looked at.
const MOST_IN_FRONT: usize = 40;
/// How many of the first lines with `namespace` are looked at.
const MOST_NAMESPACES: usize = 4;
/// The beginnings of names that only one library has. A program that declares
/// such a function by hand is linked with that library.
const OF_ONE_LIBRARY: [&str; 18] = [
    "BCrypt",
    "CCCrypt",
    "CCHmac",
    "CCKeyDerivation",
    "EVP_",
    "NCrypt",
    "OQS_",
    "PK11_",
    "PKCS5_",
    "SECKEY_",
    "X509_",
    "gcry_",
    "gnutls_",
    "mbedtls_",
    "nettle_",
    "psa_",
    "wc_",
    "wolfSSL_",
];
/// Words of C in front of a type.
const QUALIFIERS: [&str; 7] = [
    "const", "inline", "register", "restrict", "static", "struct", "volatile",
];
/// The types that every program of C has.
const PLAIN_TYPES: [&str; 22] = [
    "_Bool", "bool", "char", "double", "float", "int", "int16_t", "int32_t", "int64_t", "int8_t",
    "long", "short", "signed", "size_t", "ssize_t", "uint16_t", "uint32_t", "uint64_t", "uint8_t",
    "unsigned", "void", "wchar_t",
];

impl Code<'_> {
    /// Whether a path begins with a type that the file defines itself:
    /// `MD5.Create()` beside `class MD5`, `Insecure.MD5.hash(data: d)` beside
    /// `enum Insecure`. In C# only under the name of a class of the library:
    /// other classes of the program can hand on functions of Windows.
    pub(super) fn begins_with_an_own_type(&self, parts: &[&str], at: usize) -> bool {
        let Some(first) = parts.first() else {
            return false;
        };
        let of_a_library = || match self.language {
            Language::Swift => true,
            Language::CSharp => calls::DOTNET_CLASSES
                .iter()
                .any(|(known, _)| known == first),
            _ => false,
        };
        of_a_library() && self.defines_type(first, at)
    }

    /// Whether a function of PHP is defined in a namespace: `md5('a')` is that
    /// one there, and `\md5('a')` the one of PHP. A method is neither.
    pub(super) fn is_function_of_a_namespace(&self, at: usize) -> bool {
        if self.language != Language::Php || self.is_in_a_class(at) {
            return false;
        }
        let places = self.places_of_word("namespace").iter();
        places
            .take(MOST_NAMESPACES)
            .filter_map(|place| usize::try_from(*place).ok())
            // Not `namespace\f()`, a name.
            .any(|place| place < at && self.word(place + 1).is_some())
    }

    /// Whether a name of PHP begins outside every namespace: `\md5('a')`.
    pub(super) fn is_from_outside(&self, start: usize) -> bool {
        let before = start.checked_sub(1);
        self.language == Language::Php
            && (before.is_some_and(|sign| self.is_sign(sign, "\\"))
                // `use function md5 as fingerprint;`
                || self.php.stand_for.contains_key(&start))
    }

    /// `void SHA1_Update(void *c, unsigned n);`: the declaration of a function
    /// of C that another file of the program has. One that names a type from
    /// elsewhere (`MD5_CTX *c`) and one with `extern` can be the function of
    /// the library, declared by hand: they still count as that. So does a name
    /// that only one library has (`EVP_sha1`).
    pub(super) fn is_prototype(&self, at: usize) -> bool {
        let name = self.text(at);
        if OF_ONE_LIBRARY.iter().any(|begins| name.starts_with(begins)) {
            return false;
        }
        let open = at + 1;
        if self.language != Language::C || !self.is_sign(open, "(") {
            return false;
        }
        let end = self.closes(open);
        let Some(close) = end.filter(|close| self.is_sign(close + 1, ";")) else {
            return false;
        };
        // `extern "C" {` and `namespace name {` are no functions.
        let is_outside = self.open_at(at).is_none_or(|open| {
            let before = open.checked_sub(1);
            before.is_some_and(|before| self.kind(before) == Some(Kind::Text))
                || self.is_open_of_a_module(open)
        });
        if !is_outside {
            return false;
        }
        let mut start = at;
        for place in (at.saturating_sub(MOST_IN_FRONT)..at).rev() {
            match self.kind(place) {
                Some(Kind::Word) => start = place,
                Some(Kind::Sign) => match self.text(place) {
                    "*" | "&" => {}
                    ";" | "{" | "}" => break,
                    _ => return false,
                },
                // The end of `#include <...>`
                Some(Kind::LineEnd) => break,
                _ => return false,
            }
        }
        start < at
            && self.has_a_plain_type(start..at)
            && self
                .parts(open + 1, close)
                .into_iter()
                .all(|part| self.has_a_plain_type(part))
    }

    /// Whether the type that a part of a declaration begins with is one of C
    /// itself. No type at all, as in `()` and `...`, is none from elsewhere.
    fn has_a_plain_type(&self, part: Range<usize>) -> bool {
        part.filter_map(|at| self.word(at))
            .find(|word| !QUALIFIERS.contains(word))
            .is_none_or(|word| PLAIN_TYPES.contains(&word))
    }
}
