//! What a call of a password function says about its work: the rounds, the
//! memory and the like. Only a number that stands in the call itself, or a
//! constant of the same file, is stated: nothing is said of one that the
//! program gets from elsewhere.
//!
//! The places of the arguments are those of the documents and headers of the
//! libraries, read on 22 December 2026:
//!
//! * OpenSSL 3.5, `PKCS5_PBKDF2_HMAC(3)` and `EVP_PBE_CipherInit(3)`
//! * Mbed TLS 3.6.2, `mbedtls/pkcs5.h`; wolfCrypt 5.7.4, `pwdbased.h`
//! * GnuTLS, `gnutls-crypto`; the manuals of libgcrypt and of Nettle, "Key
//!   Derivation"; libsodium, "Password hashing"
//! * Apple, `CommonKeyDerivation.h`; Windows, `BCryptDeriveKeyPBKDF2`
//! * the Java platform 21, `PBEKeySpec` and `PBEParameterSpec`; Bouncy Castle,
//!   `PBEParametersGenerator`, `SCrypt`, `BCrypt` and `Argon2Parameters`;
//!   Spring Security, the package `crypto`; jBCrypt, `BCrypt`
//! * the packages `crypto/pbkdf2` and `golang.org/x/crypto` of Go
//! * `crypto.erl` of Erlang/OTP 28.1, `pbkdf2_hmac`
//! * the manuals of PHP, of Ruby (`OpenSSL::KDF`), of Node.js (`crypto`) and
//!   of PostgreSQL (`pgcrypto`)
//!
//! The crates of Rust are in `rust_tables`, Haskell and Dart in `derivations`.

use std::collections::HashMap;
use std::ops::Range;

use super::calls;
use super::split::Kind;
use super::{Code, Find, Language, Value};
use crate::model::{Class, Family, Function};

/// Calls of password functions that the tables of calls do not have.
pub(super) const CALLS_OF_RUBY: &[calls::Row] =
    &[("BCrypt.Password.create", "bcrypt", Some(Function::Digest))];

/// Where a number stands in a call.
#[derive(Clone, Copy)]
enum At {
    /// The argument at this place, counted from 0
    Place(usize),
    /// The argument with this name (`iterations: 1000`, `'cost' => 12`)
    Name(&'static str),
}

use At::{Name, Place};

/// What the numbers of a call are.
#[derive(Clone, Copy)]
enum Work {
    /// The rounds of a function that repeats a hash. A rule judges them.
    Rounds(At),
    /// Other numbers, each with its word for the report
    Costs(&'static [(At, &'static str)]),
}

use Work::{Costs, Rounds};

type Row = (&'static str, Work);

/// The functions of the libraries of C.
const OF_C: &[Row] = &[
    ("PKCS5_PBKDF2_HMAC", Rounds(Place(4))),
    ("PKCS5_PBKDF2_HMAC_SHA1", Rounds(Place(4))),
    (
        "EVP_PBE_scrypt",
        Costs(&[(Place(4), "N"), (Place(5), "r"), (Place(6), "p")]),
    ),
    ("mbedtls_pkcs5_pbkdf2_hmac", Rounds(Place(5))),
    ("mbedtls_pkcs5_pbkdf2_hmac_ext", Rounds(Place(5))),
    ("wc_PBKDF1", Rounds(Place(5))),
    ("wc_PBKDF2", Rounds(Place(5))),
    ("wc_PBKDF2_ex", Rounds(Place(5))),
    ("wc_PKCS12_PBKDF", Rounds(Place(5))),
    // "cost: log base 2 of the iterations"
    (
        "wc_scrypt",
        Costs(&[(Place(5), "log2 N"), (Place(6), "r"), (Place(7), "p")]),
    ),
    ("gnutls_pbkdf2", Rounds(Place(3))),
    ("gcry_kdf_derive", Rounds(Place(6))),
    ("pbkdf2_hmac_sha1", Rounds(Place(2))),
    ("pbkdf2_hmac_sha256", Rounds(Place(2))),
    ("pbkdf2_hmac_sha384", Rounds(Place(2))),
    ("pbkdf2_hmac_sha512", Rounds(Place(2))),
    ("nettle_pbkdf2_hmac_sha1", Rounds(Place(2))),
    ("nettle_pbkdf2_hmac_sha256", Rounds(Place(2))),
    ("nettle_pbkdf2_hmac_sha384", Rounds(Place(2))),
    ("nettle_pbkdf2_hmac_sha512", Rounds(Place(2))),
    ("CCKeyDerivationPBKDF", Rounds(Place(6))),
    ("BCryptDeriveKeyPBKDF2", Rounds(Place(5))),
    (
        "crypto_pwhash",
        Costs(&[(Place(5), "operations"), (Place(6), "memory in bytes")]),
    ),
    (
        "crypto_pwhash_str",
        Costs(&[(Place(3), "operations"), (Place(4), "memory in bytes")]),
    ),
];

const OF_JAVA: &[Row] = &[
    // The light interface of Bouncy Castle
    (
        "SCrypt.generate",
        Costs(&[(Place(2), "N"), (Place(3), "r"), (Place(4), "p")]),
    ),
    ("BCrypt.generate", Costs(&[(Place(2), "cost")])),
    // Spring and jBCrypt
    ("BCrypt.gensalt", Costs(&[(Place(0), "cost")])),
    ("new BCryptPasswordEncoder", Costs(&[(Place(0), "cost")])),
    ("new Pbkdf2PasswordEncoder", Rounds(Place(2))),
    (
        "new SCryptPasswordEncoder",
        Costs(&[(Place(0), "N"), (Place(1), "r"), (Place(2), "p")]),
    ),
    (
        "new Argon2PasswordEncoder",
        Costs(&[
            (Place(3), "memory in KiB"),
            (Place(4), "passes"),
            (Place(2), "lanes"),
        ]),
    ),
];

const OF_GO: &[Row] = &[
    ("golang.org/x/crypto/pbkdf2.Key", Rounds(Place(2))),
    ("crypto/pbkdf2.Key", Rounds(Place(3))),
    (
        "golang.org/x/crypto/bcrypt.GenerateFromPassword",
        Costs(&[(Place(1), "cost")]),
    ),
    (
        "golang.org/x/crypto/scrypt.Key",
        Costs(&[(Place(2), "N"), (Place(3), "r"), (Place(4), "p")]),
    ),
    (
        "golang.org/x/crypto/argon2.Key",
        Costs(&[
            (Place(3), "memory in KiB"),
            (Place(2), "passes"),
            (Place(4), "lanes"),
        ]),
    ),
    (
        "golang.org/x/crypto/argon2.IDKey",
        Costs(&[
            (Place(3), "memory in KiB"),
            (Place(2), "passes"),
            (Place(4), "lanes"),
        ]),
    ),
];

const OF_PHP: &[Row] = &[
    ("hash_pbkdf2", Rounds(Place(3))),
    ("openssl_pbkdf2", Rounds(Place(3))),
    (
        "password_hash",
        Costs(&[
            (Name("cost"), "cost"),
            (Name("memory_cost"), "memory in KiB"),
            (Name("time_cost"), "passes"),
            (Name("threads"), "lanes"),
        ]),
    ),
    (
        "sodium_crypto_pwhash",
        Costs(&[(Place(3), "operations"), (Place(4), "memory in bytes")]),
    ),
    (
        "sodium_crypto_pwhash_str",
        Costs(&[(Place(1), "operations"), (Place(2), "memory in bytes")]),
    ),
];

const OF_RUBY: &[Row] = &[
    ("OpenSSL.PKCS5.pbkdf2_hmac", Rounds(Place(2))),
    ("OpenSSL.PKCS5.pbkdf2_hmac_sha1", Rounds(Place(2))),
    ("OpenSSL.KDF.pbkdf2_hmac", Rounds(Name("iterations"))),
    (
        "OpenSSL.KDF.scrypt",
        Costs(&[(Name("N"), "N"), (Name("r"), "r"), (Name("p"), "p")]),
    ),
    ("BCrypt.Password.create", Costs(&[(Name("cost"), "cost")])),
];

const OF_NODE: &[Row] = &[
    ("pbkdf2", Rounds(Place(2))),
    ("pbkdf2Sync", Rounds(Place(2))),
    (
        "scrypt",
        Costs(&[(Name("N"), "N"), (Name("r"), "r"), (Name("p"), "p")]),
    ),
    (
        "scryptSync",
        Costs(&[(Name("N"), "N"), (Name("r"), "r"), (Name("p"), "p")]),
    ),
];

const OF_SQL: &[Row] = &[("gen_salt", Costs(&[(Place(1), "cost")]))];

/// Of Erlang and Elixir: "pbkdf2_hmac(Digest, Pass, Salt, Iter, KeyLen)".
const OF_ERLANG: &[Row] = &[("crypto.pbkdf2_hmac", Rounds(Place(3)))];

/// The calls of a language.
fn rows(language: Language) -> &'static [Row] {
    match language {
        Language::Java => OF_JAVA,
        Language::Go => OF_GO,
        Language::Php => OF_PHP,
        Language::Ruby => OF_RUBY,
        Language::JavaScript => OF_NODE,
        Language::Sql => OF_SQL,
        Language::Erlang | Language::Elixir => OF_ERLANG,
        _ => &[],
    }
}

/// The highest number that is taken for a cost.
const HIGHEST: u64 = u32::MAX as u64;

/// A macro of C: what stands behind its name, and the place from which
/// `#undef` takes it back.
pub(super) struct Macro {
    value: Range<usize>,
    until: usize,
}

impl Find {
    /// The rounds that a call gives its function.
    pub(super) fn repeats(&mut self, rounds: u32) {
        let word = if rounds == 1 {
            "iteration"
        } else {
            "iterations"
        };
        self.rounds = Some(rounds);
        self.note = Some(format!("{rounds} {word}"));
    }
}

impl Code<'_> {
    /// Gives the last find what its call says about the work: the call ends
    /// with the name at `at`.
    pub(super) fn costs_of_call(&mut self, at: usize) {
        // Python and .NET have readers of their own for their calls.
        if matches!(
            self.language,
            Language::Python | Language::CSharp | Language::Basic | Language::PowerShell
        ) {
            return;
        }
        let of_passwords = self.finds.last().is_some_and(|find| {
            matches!(find.spec.class(), Class::Kdf | Class::PasswordHash)
                && find.spec.family != Family::Hkdf
        });
        match self.language {
            _ if !of_passwords => return,
            Language::Haskell => return self.costs_of_haskell(at),
            Language::Dart => return self.costs_of_dart(at),
            // `:crypto.pbkdf2_hmac :sha256, password, salt, 1000, 32`
            Language::Elixir => {}
            _ if !self.is_sign(at + 1, "(") => return,
            _ => {}
        }
        let Some(work) = self.work_of_call(at) else {
            return;
        };
        let mut arguments = self.arguments(at);
        if self.language == Language::Elixir {
            let piped = self.piped(self.path(at).1);
            arguments.splice(0..0, piped);
        }
        self.state_work(work, &arguments);
    }

    /// Adds the numbers of a call to the last find.
    fn state_work(&mut self, work: Work, arguments: &[Range<usize>]) {
        match work {
            Rounds(at) => {
                // `gcry_kdf_derive` also stands for scrypt, whose number at
                // this place is another one.
                let repeats = self.finds.last().is_some_and(|find| {
                    matches!(
                        find.spec.family,
                        Family::Pbkdf1 | Family::Pbkdf2 | Family::Pkcs12Kdf
                    )
                });
                if let Some(rounds) = self.cost_in(arguments, at).filter(|_| repeats) {
                    self.state_rounds(rounds);
                }
            }
            Costs(costs) => {
                let mut said: Vec<String> = Vec::new();
                for (at, word) in costs {
                    if let Some(number) = self.cost_in(arguments, *at) {
                        said.push(format!("{word} {number}"));
                    }
                }
                if let (Some(find), false) = (self.finds.last_mut(), said.is_empty()) {
                    find.note = Some(said.join(", "));
                }
            }
        }
    }

    /// The rounds of the last find.
    pub(super) fn state_rounds(&mut self, rounds: u32) {
        if let Some(find) = self.finds.last_mut() {
            find.repeats(rounds);
        }
    }

    fn work_of_call(&self, at: usize) -> Option<Work> {
        let word = self.text(at);
        let find = |rows: &[Row], name: &str| {
            rows.iter()
                .find(|(known, _)| *known == name)
                .map(|(_, work)| *work)
        };
        if self.language.calls_c() || self.language == Language::Pascal {
            if let Some(work) = find(OF_C, word) {
                return Some(work);
            }
        }
        let (parts, start) = self.path(at);
        let full = self.full_name(&parts).join(".");
        let created = self
            .before(start)
            .is_some_and(|before| self.is_word(before, "new"));
        let own = rows(self.language);
        if created {
            return find(own, &format!("new {word}"));
        }
        find(own, &full).or_else(|| {
            own.iter()
                .find(|(known, _)| {
                    // `o.b.c.generators.SCrypt.generate`, `ring::pbkdf2::derive`
                    full.strip_suffix(known)
                        .is_some_and(|before| before.ends_with('.'))
                })
                .map(|(_, work)| *work)
        })
    }

    fn cost_in(&mut self, arguments: &[Range<usize>], at: At) -> Option<u32> {
        let part = match at {
            Place(place) => {
                let part = arguments.get(place)?.clone();
                // `iterations: 1000` of Kotlin and Swift: the names are not in
                // the order of the table for sure.
                if self.kind(part.start) == Some(Kind::Word)
                    && (self.is_sign(part.start + 1, ":") || self.is_sign(part.start + 1, "="))
                    && !self.is_sign(part.start + 2, ":")
                {
                    return None;
                }
                part
            }
            Name(name) => {
                let part = self.named(arguments, name)?;
                // `['cost' => 12]`: up to the bracket that ends the array.
                let end = (part.start..part.end)
                    .find(|at| self.is_sign(*at, "]") && self.opens(*at) < Some(part.start))
                    .unwrap_or(part.end);
                part.start..end
            }
        };
        self.worked_out(part, 0)
    }

    /// What stands behind `#define NAME` in a file of C that defines the name
    /// once, and has not taken it back with `#undef` in front of this place.
    pub(super) fn behind_a_macro(&self, part: Range<usize>) -> Option<Range<usize>> {
        let name = self.word(part.start).filter(|_| part.len() == 1)?;
        if self.language != Language::C {
            return None;
        }
        self.macros
            .get_or_init(|| self.macros_of_the_file())
            .get(name)?
            .as_ref()
            .filter(|found| part.start < found.until)
            .map(|found| found.value.clone())
    }

    /// The macros of a file of C. One with two definitions, or with
    /// arguments, says nothing.
    fn macros_of_the_file(&self) -> HashMap<String, Option<Macro>> {
        let mut macros: HashMap<String, Option<Macro>> = HashMap::new();
        for at in 1..self.tokens.len() {
            if !self.is_sign(at - 1, "#") {
                continue;
            }
            let Some(name) = self.word(at + 1) else {
                continue;
            };
            if self.is_word(at, "undef") {
                if let Some(Some(found)) = macros.get_mut(name) {
                    found.until = found.until.min(at);
                }
            }
            if !self.is_word(at, "define") {
                continue;
            }
            let end = (at + 2..self.tokens.len().min(at + 66))
                .find(|at| self.kind(*at) == Some(Kind::LineEnd));
            let with_arguments = self.is_sign(at + 2, "(") && self.follows_closely(at + 2);
            let found = end.filter(|_| !with_arguments).map(|end| Macro {
                value: at + 2..end,
                until: usize::MAX,
            });
            macros
                .entry(name.to_string())
                .and_modify(|found| *found = None)
                .or_insert(found);
        }
        macros
    }

    /// The number of an expression: `10_000`, `64 * 1024`, `1 << 14`, a
    /// constant of this file, `NonZeroU32::new(100_000).unwrap()`.
    pub(super) fn worked_out(&mut self, part: Range<usize>, depth: u32) -> Option<u32> {
        if depth > 4 || part.len() > 64 {
            return None;
        }
        let from = self.behind_casts(&part);
        let mut end = part.end;
        while end > from && self.kind(end - 1) == Some(Kind::LineEnd) {
            end -= 1;
        }
        // `(64 * 1024)`
        if self.is_sign(from, "(") && self.closes(from).is_some_and(|close| close + 1 == end) {
            return self.worked_out(from + 1..end - 1, depth + 1);
        }
        // `NonZeroU32::new(100_000).unwrap()`, `new NonZero(...)`
        let of_rust = self.language == Language::Rust
            && self
                .word(from)
                .is_some_and(|word| matches!(word, "NonZeroU32" | "NonZero" | "num" | "std"));
        if of_rust {
            let new = (from..end).find(|at| self.is_word(*at, "new"))?;
            let inside = self
                .is_sign(new + 1, "(")
                .then(|| self.closes(new + 1))
                .flatten()?;
            return self.worked_out(new + 2..inside, depth + 1);
        }
        let mut whole: Option<u64> = None;
        let mut operator = None;
        let mut at = from;
        while at < end {
            // One number or name, then `*`, `<<` or `+`.
            let next = (at..end)
                .find(|at| {
                    self.kind(*at) == Some(Kind::Sign)
                        && matches!(self.text(*at), "*" | "<" | "+" | "<<")
                })
                .unwrap_or(end);
            // A variable of Erlang or Elixir counts in its function.
            let of_a_function = matches!(self.language, Language::Erlang | Language::Elixir)
                && next == at + 1
                && self.word(at).is_some();
            let given = if of_a_function {
                let bound = self.bound_before(at)?;
                Value::Number(self.worked_out(bound, depth + 1)?)
            } else {
                self.value(at..next, 0)
            };
            let number = match given {
                Value::Number(number) => number,
                _ => {
                    let behind = self.behind_a_macro(at..next)?;
                    self.worked_out(behind, depth + 1)?
                }
            };
            let number = u64::from(number);
            whole = Some(match (whole, operator) {
                (None, _) => number,
                (Some(whole), Some('*')) => whole.checked_mul(number)?,
                (Some(whole), Some('+')) => whole.checked_add(number)?,
                (Some(whole), Some('<')) => {
                    let shift = u32::try_from(number).ok().filter(|shift| *shift < 32)?;
                    whole.checked_mul(1u64 << shift)?
                }
                _ => return None,
            });
            whole = whole.filter(|whole| *whole <= HIGHEST);
            whole?;
            if next >= end {
                break;
            }
            // `a + b * c` is not worked out from left to right.
            let sign = match self.text(next) {
                "*" => '*',
                "+" => '+',
                _ => '<',
            };
            if operator.is_some_and(|before| before != sign) {
                return None;
            }
            operator = Some(sign);
            at = next + 1;
            if sign == '<' && self.is_sign(at, "<") {
                at += 1;
            }
            if at >= end {
                return None;
            }
        }
        whole.and_then(|whole| u32::try_from(whole).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{scanned, NOW};
    use crate::scan::ScanOptions;

    /// `algorithm: note` of each call that says something of its work, and the
    /// rounds that the rule judges.
    fn said(file: &str, text: &str) -> Vec<String> {
        let inventory = scanned(&[(file, text)], &ScanOptions::at(NOW));
        let mut out: Vec<String> = inventory
            .assets()
            .filter_map(|asset| {
                let rounds = asset.properties.get("protection.kdf.iterations");
                let place = asset.occurrences.iter().find_map(|occurrence| {
                    let context = occurrence.context.as_deref()?;
                    context.split_once(": ").map(|(said, _)| said.to_string())
                });
                (rounds.is_some() || place.is_some()).then(|| {
                    format!(
                        "{} {}",
                        asset.name,
                        rounds.cloned().or(place).unwrap_or_default()
                    )
                })
            })
            .collect();
        out.sort();
        out
    }

    #[test]
    fn rounds_and_costs_in_each_language() {
        let mut wrong = Vec::new();
        for (file, text, want) in [
            (
                "a.c",
                "#define ROUNDS 100\nvoid f(void) {\n PKCS5_PBKDF2_HMAC(p, n, s, m, ROUNDS, EVP_sha256(), 32, k);\n}\n",
                "100",
            ),
            (
                "c.c",
                "#define ROUNDS (4 * 1024)\nvoid f(void) {\n PKCS5_PBKDF2_HMAC_SHA1(p, n, s, m, ROUNDS, 32, k);\n}\n",
                "4096",
            ),
            (
                "b.c",
                "void f(void) {\n PKCS5_PBKDF2_HMAC_SHA1(p, n, s, m, 2 * 1024, 32, k);\n}\n",
                "2048",
            ),
            (
                "A.java",
                "class A { void f() {\n new Pbkdf2PasswordEncoder(\"\", 16, 500, algorithm);\n} }\n",
                "500",
            ),
            (
                "a.go",
                "package a\nimport (\n \"crypto/sha256\"\n \"golang.org/x/crypto/pbkdf2\"\n)\nfunc f() { k := pbkdf2.Key(p, s, 1<<12, 32, sha256.New) }\n",
                "4096",
            ),
            (
                "a.php",
                "<?php $k = hash_pbkdf2('sha256', $p, $s, 1_000, 20);\n",
                "1000",
            ),
            (
                "a.rb",
                "k = OpenSSL::KDF.pbkdf2_hmac(p, salt: s, iterations: 20_000, length: 32, hash: 'SHA256')\n",
                "20000",
            ),
            (
                "a.js",
                "const crypto = require('crypto');\nconst k = crypto.pbkdf2Sync(p, s, 1000, 64, 'sha512');\n",
                "1000",
            ),
            (
                "a.rs",
                "use pbkdf2::pbkdf2_hmac;\nuse sha2::Sha256;\nfn f() { pbkdf2_hmac::<Sha256>(p, s, 600_000, &mut k); }\n",
                "600000",
            ),
            (
                "b.rs",
                "use ring::pbkdf2;\nfn f() { pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(100_000).unwrap(), s, p, &mut k); }\n",
                "100000",
            ),
        ] {
            let all = said(file, text);
            let good = |one: &String| one.starts_with("PBKDF2") && one.ends_with(&format!(" {want}"));
            if !all.iter().any(good) {
                wrong.push((file, text, want, all));
            }
        }
        for (file, text, want) in [
            (
                "a.go",
                "package a\nimport \"golang.org/x/crypto/bcrypt\"\nfunc f() { h, _ := bcrypt.GenerateFromPassword(p, 4) }\n",
                "bcrypt cost 4",
            ),
            (
                "a.rb",
                "h = BCrypt::Password.create(p, cost: 5)\n",
                "bcrypt cost 5",
            ),
            (
                "a.php",
                "<?php $h = password_hash($p, PASSWORD_BCRYPT, ['cost' => 12]);\n",
                "bcrypt cost 12",
            ),
            (
                "A.java",
                "class A { Object f() {\n return new BCryptPasswordEncoder(4);\n} }\n",
                "bcrypt cost 4",
            ),
            (
                "a.rs",
                "fn f() { let h = bcrypt::hash(p, 6)?; }\n",
                "bcrypt cost 6",
            ),
            (
                "a.sql",
                "SELECT crypt('x', gen_salt('bf', 8));\n",
                "bcrypt cost 8",
            ),
        ] {
            let all = said(file, text);
            if !all.iter().any(|one| one == want) {
                wrong.push((file, text, want, all));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_number_from_elsewhere_is_not_stated() {
        for (file, text) in [
            (
                "a.c",
                "#ifdef FAST\n#define ROUNDS 100\n#else\n#define ROUNDS 100000\n#endif\nvoid f(void) {\n PKCS5_PBKDF2_HMAC(p, n, s, m, ROUNDS, EVP_sha256(), 32, k);\n}\n",
            ),
            (
                "a.c",
                "void f(int rounds) {\n PKCS5_PBKDF2_HMAC(p, n, s, m, rounds, EVP_sha256(), 32, k);\n}\n",
            ),
            (
                "a.c",
                "void f(void) {\n PKCS5_PBKDF2_HMAC(p, n, s, m, 10 * factor, EVP_sha256(), 32, k);\n}\n",
            ),
            (
                "a.go",
                "package a\nimport \"golang.org/x/crypto/bcrypt\"\nfunc f() { h, _ := bcrypt.GenerateFromPassword(p, bcrypt.DefaultCost) }\n",
            ),
            (
                "a.rs",
                "use pbkdf2::pbkdf2_hmac;\nuse sha2::Sha256;\nfn f(rounds: u32) { pbkdf2_hmac::<Sha256>(p, s, rounds, &mut k); }\n",
            ),
            ("a.php", "<?php $k = hash_pbkdf2('sha256', $p, $s, $n, 20);\n"),
        ] {
            assert!(said(file, text).is_empty(), "{file}: {:?}", said(file, text));
        }
    }

    #[test]
    fn the_rule_judges_the_lowest_number_of_a_file() {
        let few = "void f(void) {\n PKCS5_PBKDF2_HMAC(p, n, s, m, 600000, EVP_sha256(), 32, k);\n PKCS5_PBKDF2_HMAC(p, n, s, m, 100, EVP_sha256(), 32, k);\n}\n";
        let enough =
            "void f(void) {\n PKCS5_PBKDF2_HMAC(p, n, s, m, 600000, EVP_sha256(), 32, k);\n}\n";
        assert!(judged("a.c", few).is_some());
        assert!(judged("a.c", enough).is_none());
    }

    /// What the rule for low numbers of rounds says of a file.
    fn judged(name: &str, text: &str) -> Option<String> {
        let mut inventory = scanned(&[(name, text)], &ScanOptions::at(NOW));
        crate::assess::assess(&mut inventory);
        inventory
            .findings
            .iter()
            .find(|finding| finding.rule == "protection/low-iteration-count")
            .map(|finding| finding.message.clone())
    }

    #[test]
    fn few_rounds_are_said_at_the_calls_that_have_them() {
        let call = |rounds: &str| format!("<?php hash_pbkdf2('sha256', $p, $s, {rounds});\n");
        let texts = ["100", "600000", "500"].map(call);
        let inventory = scanned(
            &[
                ("a.php", &texts[0]),
                ("b.php", &texts[1]),
                ("c.php", &texts[2]),
            ],
            &ScanOptions::at(NOW),
        );
        let found: Vec<_> = inventory
            .findings
            .iter()
            .filter(|found| found.rule == "protection/low-iteration-count")
            .collect();
        assert_eq!(found.len(), 1);
        assert!(
            found[0].message.contains("with 100 to 500 iterations"),
            "{}",
            found[0].message
        );
        let places: Vec<String> = found[0]
            .only_at
            .iter()
            .flatten()
            .map(crate::model::Occurrence::place)
            .collect();
        assert_eq!(places, ["a.php:1", "c.php:1"]);
    }

    /// The specification of PKCS #5 in a file that does not say which
    /// derivation takes it.
    #[test]
    fn the_rule_judges_a_specification_without_its_algorithm() {
        let of = |rounds: &str| {
            let text = format!(
                "import javax.crypto.spec.PBEParameterSpec;\nclass A {{ void f() {{\n int count = {rounds};\n s = new PBEParameterSpec(salt, count);\n}} }}\n"
            );
            judged("A.java", &text)
        };
        assert_eq!(
            of("20").as_deref(),
            Some("The password-based protection uses a key derivation that is not named here, with 20 iterations, below the recommended minimum of 1000. It is called in source code; whether the call ever runs is not known.")
        );
        assert_eq!(of("65536"), None);
        assert_eq!(of("rounds()"), None);
    }
}
