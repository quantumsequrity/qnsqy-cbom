//! The calls of the Windows CryptoAPI (`wincrypt.h`, `advapi32.dll`), which
//! programs for Windows have used since NT 4.0.
//!
//! Its functions take an algorithm as a number of the type `ALG_ID`: by the
//! name of a constant or, in Visual Basic, C# and Delphi, often as the number
//! itself. The size of a key stands in the upper 16 bits of another argument.
//! For the two key pairs of a program the call only says "for exchange" or
//! "for signatures": what they are follows from the type of the provider.
//!
//! Sources, all from the documentation of Microsoft: "ALG_ID (Wincrypt.h)"
//! and "Cryptographic Provider Types" (learn.microsoft.com, Win32 apps,
//! Cryptography), and the pages of the functions in `wincrypt.h`.

use std::ops::Range;

use super::{number, Code, Outcome};
use crate::knowledge::{functions, names};
use crate::model::AlgorithmSpec;

/// The functions that take an algorithm: the place of the algorithm, and of
/// the argument with the size of the key in its upper half.
const CALLS: &[(&str, usize, Option<usize>)] = &[
    ("CryptCreateHash", 1, None),
    ("CryptDeriveKey", 1, Some(3)),
    ("CryptGenKey", 1, Some(2)),
    ("CryptHashCertificate", 1, None),
    ("CryptHashPublicKeyInfo", 1, None),
];

/// The function that chooses a provider, with the place of its type.
const PROVIDER: [&str; 3] = [
    "CryptAcquireContext",
    "CryptAcquireContextA",
    "CryptAcquireContextW",
];
const TYPE_OF_PROVIDER: usize = 3;

/// The types of providers: the number, the name, and the algorithms of a key
/// pair for exchange and of one for signatures.
const PROVIDERS: &[(u32, &str, Option<&str>, Option<&str>)] = &[
    (1, "PROV_RSA_FULL", Some("RSA"), Some("RSA")),
    (2, "PROV_RSA_SIG", None, Some("RSA")),
    (3, "PROV_DSS", None, Some("DSA")),
    (6, "PROV_SSL", Some("RSA"), Some("RSA")),
    (12, "PROV_RSA_SCHANNEL", Some("RSA"), Some("RSA")),
    (13, "PROV_DSS_DH", Some("DH"), Some("DSA")),
    (18, "PROV_DH_SCHANNEL", Some("DH"), Some("DSA")),
    (24, "PROV_RSA_AES", Some("RSA"), Some("RSA")),
];

/// The kinds of key pair that `CryptGenKey` takes in place of an algorithm.
const FOR_EXCHANGE: (u32, &str) = (1, "AT_KEYEXCHANGE");
const FOR_SIGNATURES: (u32, &str) = (2, "AT_SIGNATURE");

/// A number of `wincrypt.h` with the size in its upper half.
const RSA_1024: (&str, u32) = ("RSA1024BIT_KEY", 1024);

/// The names of the functions that are read here.
pub(super) fn names_of_calls() -> impl Iterator<Item = &'static str> {
    CALLS.iter().map(|(name, _, _)| *name)
}

/// Whether a function belongs to this interface.
pub(super) fn is_call(name: &str) -> bool {
    CALLS.iter().any(|(known, _, _)| *known == name)
}

impl Code<'_> {
    /// Read a call of [`CALLS`]. Returns false for any other function.
    pub(super) fn call_of_cryptoapi(&mut self, at: usize, arguments: &[Range<usize>]) -> bool {
        let name = self.text(at);
        let Some((_, place, size_at)) = CALLS.iter().find(|(known, _, _)| *known == name) else {
            return false;
        };
        let Some(part) = arguments.get(*place).cloned() else {
            // The name alone: a declaration, or a pointer to the function.
            return true;
        };
        let size = size_at
            .and_then(|at| arguments.get(at).cloned())
            .and_then(|part| self.upper_half(&part));
        let pregen = name == "CryptGenKey"
            && arguments
                .get(2)
                .is_some_and(|flags| flags.clone().any(|i| self.is_word(i, "CRYPT_PREGEN")));
        if name == "CryptGenKey" {
            let exchange = self.is_number_or(&part, FOR_EXCHANGE);
            if exchange || self.is_number_or(&part, FOR_SIGNATURES) {
                let [signatures, exchanges] = &self.providers;
                let provider = if exchange { exchanges } else { signatures };
                let pair = provider
                    .get_or_init(|| self.pair_of_provider(exchange))
                    .and_then(names::parse);
                let symbol = if exchange {
                    FOR_EXCHANGE.1
                } else {
                    FOR_SIGNATURES.1
                };
                let outcome = match (pair, size) {
                    (Some(spec), _) if pregen && spec.family == crate::model::Family::Dh => {
                        Outcome::Known(spec)
                    }
                    (Some(spec), Some(size)) => Outcome::Known(spec.bits(size)),
                    (Some(spec), None) => Outcome::Known(spec),
                    (None, _) => Outcome::AtRunTime,
                };
                self.settle(at, outcome, None, format!("{name}, {symbol}"));
                return true;
            }
        }
        let named = self
            .token_of(&part)
            .and_then(|at| self.word(at))
            .filter(|word| {
                functions::constant(word).is_some()
                    || (word.starts_with("CALG_")
                        && word
                            .bytes()
                            .all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()))
            })
            .and_then(super::said);
        let named = named.or_else(|| {
            let number = self.number_of(&part)?;
            functions::algorithm_of_windows(number).map(str::to_string)
        });
        let found = named.map(|named| {
            let spec =
                functions::constant(&named).unwrap_or_else(|| AlgorithmSpec::unknown(&named));
            (spec, named)
        });
        match found {
            Some((spec, symbol)) => {
                let spec = match size {
                    Some(size)
                        if takes_a_size(&spec)
                            && !(pregen && spec.family == crate::model::Family::Dh) =>
                    {
                        spec.bits(size)
                    }
                    _ => spec,
                };
                self.add(at, spec, None, symbol, false);
            }
            // A variable, or a number that this tool does not know.
            None => {
                if !part.is_empty() {
                    self.settle(at, Outcome::AtRunTime, None, name.to_string());
                }
            }
        }
        true
    }

    /// The token that an argument is, without casts in front of it, and
    /// behind a name the value that this file gives it.
    fn token_of(&self, part: &Range<usize>) -> Option<usize> {
        self.token_behind_macros(part, 0)
    }

    fn token_behind_macros(&self, part: &Range<usize>, steps: u32) -> Option<usize> {
        let Range { start: mut at, end } = self.without_types(part);
        if at >= end {
            return None;
        }
        // Resolve a qualified constant (`Win32.CALG_MD5`, `Names::kHash`), never
        // just the last operand of an expression or an unrelated local with
        // the same field name.
        if self.next(at + 1) < end {
            loop {
                self.word(at)?;
                let sep = self.next(at + 1);
                if sep >= end {
                    break;
                }
                let after = if self.is_sign(sep, ".") {
                    sep + 1
                } else if (self.is_sign(sep, ":") && self.is_sign(sep + 1, ":"))
                    || (self.is_sign(sep, "-") && self.is_sign(sep + 1, ">"))
                {
                    sep + 2
                } else {
                    return None;
                };
                at = self.next(after);
                if at >= end {
                    return None;
                }
            }
        }
        for _ in 0..4 {
            if self.word(at).is_none() {
                break;
            }
            match self.held(at) {
                super::scopes::Held::One(value) if value != at => at = value,
                // `#define OUR_HASH CALG_MD5`. A name whose value says
                // nothing stays the name that it is: a file can bring the
                // definitions of the header along.
                super::scopes::Held::NotHere if steps < 4 => {
                    let behind = self
                        .behind_a_macro(at..at + 1)
                        .and_then(|value| self.token_behind_macros(&value, steps + 1));
                    return Some(behind.unwrap_or(at));
                }
                _ => break,
            }
        }
        (at < self.tokens.len()).then_some(at)
    }

    fn number_of(&self, part: &Range<usize>) -> Option<u32> {
        let at = self.token_of(part)?;
        (self.kind(at) == Some(super::Kind::Number))
            .then(|| number(self.text(at)))
            .flatten()
    }

    fn is_number_or(&self, part: &Range<usize>, (value, name): (u32, &str)) -> bool {
        self.token_of(part)
            .is_some_and(|at| self.word(at).is_some_and(|word| self.same(word, name)))
            || self.number_of(part) == Some(value)
    }

    /// The size of a key in the upper 16 bits of an argument:
    /// `0x00800000 | CRYPT_EXPORTABLE`, `(1024 << 16) | 1`, `RSA1024BIT_KEY`,
    /// `1024 shl 16`, `&H4000000 Or 1`.
    fn upper_half(&self, part: &Range<usize>) -> Option<u32> {
        let mut tokens = Vec::new();
        self.without_macros(part, 0, &mut tokens);
        let mut size = None;
        for (index, at) in tokens.iter().copied().enumerate() {
            let behind = |steps: usize| tokens.get(index + steps).copied();
            let sign = |steps: usize, sign: &str| {
                behind(steps).is_some_and(|token| self.is_sign(token, sign))
            };
            let here = if self.word(at) == Some(RSA_1024.0) {
                Some(RSA_1024.1)
            } else if self.kind(at) == Some(super::Kind::Number) {
                let value = number(self.text(at))?;
                let shifted = (sign(1, "<") && sign(2, "<"))
                    .then(|| behind(3))
                    .or_else(|| {
                        behind(1)
                            .and_then(|token| self.word(token))
                            .is_some_and(|word| word.eq_ignore_ascii_case("shl"))
                            .then(|| behind(2))
                    })
                    .flatten()
                    .is_some_and(|by| number(self.text(by)) == Some(16));
                match (shifted, value >> 16) {
                    (true, _) => Some(value),
                    (false, 0) => None,
                    (false, upper) => Some(upper),
                }
            } else {
                None
            };
            match (size, here) {
                // Two numbers with a size: what they are together is open.
                (Some(_), Some(_)) => return None,
                (None, Some(_)) => size = here,
                _ => {}
            }
        }
        size.filter(|size| (40..=16_384).contains(size) && size % 8 == 0)
    }

    /// The tokens of an argument, with what stands behind a macro of the file
    /// in the place of its name (`BITS << 16`, `OUR_FLAGS | 1`).
    fn without_macros(&self, part: &Range<usize>, steps: u32, tokens: &mut Vec<usize>) {
        for at in part.clone() {
            if tokens.len() >= 24 {
                return;
            }
            let macro_of = (steps < 4 && self.word(at) != Some(RSA_1024.0))
                .then_some(at)
                .and_then(|at| self.behind_a_macro(at..at + 1));
            match macro_of {
                Some(value) => {
                    let have = tokens.len();
                    self.without_macros(&self.without_types(&value), steps + 1, tokens);
                    // A macro with nothing in it counts too: else macros in
                    // macros would be gone over without an end.
                    if tokens.len() == have {
                        tokens.push(at);
                    }
                }
                None => tokens.push(at),
            }
        }
    }

    /// The algorithm of a key pair, where every call of this file that
    /// chooses a provider names a type with the same one.
    fn pair_of_provider(&self, exchange: bool) -> Option<&'static str> {
        let mut pair = None;
        for at in 0..self.tokens.len() {
            let word = self.word(at).unwrap_or_default();
            if !word.starts_with(PROVIDER[0]) || !PROVIDER.contains(&word) {
                continue;
            }
            let (_, start) = self.path(at);
            let arguments = self.arguments(at);
            let Some(part) = arguments.get(TYPE_OF_PROVIDER) else {
                continue;
            };
            if self.is_sign(at + 1, "(") && self.is_declared(start, at, 1) {
                continue;
            }
            let (_, _, one, other) = PROVIDERS
                .iter()
                .find(|(value, name, _, _)| self.is_number_or(part, (*value, name)))?;
            let here = if exchange { *one } else { *other };
            if here.is_none() || (pair.is_some() && pair != here) {
                return None;
            }
            pair = here;
        }
        pair
    }
}

/// Whether the size of the key is not already said by the algorithm.
fn takes_a_size(spec: &AlgorithmSpec) -> bool {
    use crate::model::Family;
    spec.key_bits.is_none()
        && matches!(
            spec.family,
            Family::Rc2 | Family::Rc4 | Family::Rsa | Family::Dsa | Family::Dh
        )
}
