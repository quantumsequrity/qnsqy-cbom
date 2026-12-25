//! The hash function that HMAC, HKDF and PBKDF2 rest on, where a call takes
//! it from a variable, and the constants of C that stand for a name.
//!
//! Where the functions take their hash, and the texts of the constants, were
//! read in:
//! * OpenSSL 3.5, `hmac.h`, `evp.h`, `core_names.h` and `obj_mac.h`
//! * BoringSSL, `hkdf.h`
//! * Mbed TLS 3.6, `hkdf.h`, `md.h` and `pkcs5.h`
//! * wolfSSL 5.7, `hmac.h` and `pwdbased.h`
//! * GnuTLS 3.8, `crypto.h`

use std::collections::HashMap;
use std::ops::Range;

use super::scopes::Held;
use super::split::Kind;
use super::{Code, Language, Outcome, Value};
use crate::knowledge::{functions, names};
use crate::model::Class;

/// The functions of C that take a hash function, and which argument it is,
/// counted from 0.
const PLACES: &[(&str, usize)] = &[
    ("HMAC", 0),
    ("HMAC_Init", 3),
    ("HMAC_Init_ex", 3),
    ("PKCS5_PBKDF2_HMAC", 5),
    ("HKDF", 2),
    ("HKDF_extract", 2),
    ("HKDF_expand", 2),
    ("mbedtls_hkdf", 0),
    ("mbedtls_md_hmac", 0),
    ("mbedtls_pkcs5_pbkdf2_hmac_ext", 0),
    ("wc_HmacSetKey", 1),
    ("wc_HmacSetKey_ex", 1),
    ("wc_HKDF", 0),
    ("wc_HKDF_Extract", 0),
    ("wc_HKDF_Expand", 0),
    ("wc_PBKDF1", 7),
    ("wc_PBKDF1_ex", 9),
    ("wc_PBKDF2", 7),
    ("wc_PBKDF2_ex", 7),
    ("gnutls_pbkdf2", 0),
    ("gnutls_hkdf_extract", 0),
    ("gnutls_hkdf_expand", 0),
];

/// Values of one variable that are kept.
const MOST_VALUES: usize = 16;
/// Names in front of one `:=` that are looked at.
const MOST_NAMES: usize = 8;
/// Tokens of one value that are looked at.
const MOST_OF_A_VALUE: usize = 40;
/// Functions around a place that are looked at.
const MOST_AROUND: usize = 32;

/// The variables of a file that are given an algorithm: a hash function in C,
/// any one in Go.
pub(super) struct Given {
    /// The bodies of the functions, each with the one around it
    bodies: Vec<(Range<usize>, Option<usize>)>,
    /// Where a name gets a value, and the algorithm that this one is
    values: HashMap<String, Vec<(usize, Option<String>)>>,
}

/// The text of a constant of OpenSSL: `SN_sha256`, `LN_aes_256_cbc`,
/// `OSSL_DIGEST_NAME_SHA2_256`.
pub(super) fn text_of_openssl(constant: &str) -> Option<String> {
    let of_an_object = ["SN_", "LN_"]
        .iter()
        .find_map(|label| constant.strip_prefix(label));
    if let Some(name) = of_an_object {
        return Some(name.strip_prefix("X9_62_").unwrap_or(name).to_string());
    }
    let name = [
        "OSSL_CIPHER_NAME_",
        "OSSL_DIGEST_NAME_",
        "OSSL_KDF_NAME_",
        "OSSL_MAC_NAME_",
    ]
    .iter()
    .find_map(|label| constant.strip_prefix(label))?;
    Some(match name {
        "SHA2_256_192" => "SHA2-256/192".to_string(),
        "SHA2_512_224" => "SHA2-512/224".to_string(),
        "SHA2_512_256" => "SHA2-512/256".to_string(),
        "KECCAK_KMAC128" => "KECCAK-KMAC-128".to_string(),
        "KECCAK_KMAC256" => "KECCAK-KMAC-256".to_string(),
        "TLS1_3_KDF" => "TLS13-KDF".to_string(),
        "HMACDRBGKDF" => "HMAC-DRBG-KDF".to_string(),
        name => name.replace('_', "-"),
    })
}

/// The hash function of a name: also of `HMAC-SHA-256`, which some libraries
/// have as one constant.
fn hash_of(algorithm: &str) -> Option<String> {
    let hash = algorithm.strip_prefix("HMAC-").unwrap_or(algorithm);
    names::parse(hash)
        .is_some_and(|spec| spec.class() == Class::Hash)
        .then(|| hash.to_string())
}

/// Whether a name of C is written like a constant of another file.
fn is_in_capitals(name: &str) -> bool {
    name.bytes()
        .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

/// Adds a value of a variable. Of too many, the last one is not known.
fn keep(
    values: &mut HashMap<String, Vec<(usize, Option<String>)>>,
    name: &str,
    at: usize,
    algorithm: Option<String>,
) {
    let places = values.entry(name.to_string()).or_default();
    if places.len() < MOST_VALUES {
        places.push((at, algorithm));
    } else if let Some(last) = places.last_mut() {
        last.1 = None;
    }
}

impl Code<'_> {
    /// The last find takes its hash function from a variable.
    pub(super) fn hash_is_open(&mut self) {
        if let Some(find) = self.finds.last_mut().filter(|_| !self.stopped) {
            find.hash_is_open = true;
        }
    }

    /// The token that a name of C stands for: its only value in the file, or
    /// what stands behind `#define NAME`.
    pub(super) fn stands_for(&mut self, name: usize) -> usize {
        let mut at = name;
        for _ in 0..4 {
            if self.word(at).is_none() {
                return at;
            }
            let value = match self.held(at) {
                Held::One(value) => Some(value).filter(|value| self.word(*value).is_some()),
                Held::Open => None,
                Held::NotHere => self
                    .behind_a_macro(at..at + 1)
                    .and_then(|part| self.only_word(part)),
            };
            match value.filter(|value| *value != at) {
                Some(value) => at = value,
                None => return at,
            }
        }
        at
    }

    /// The first word of a part that is one name, or one call.
    fn only_word(&self, part: Range<usize>) -> Option<usize> {
        let Range { mut start, mut end } = part;
        while self.is_sign(start, "(") && self.closes(start).is_some_and(|close| close + 1 == end) {
            start += 1;
            end = end.saturating_sub(1);
        }
        self.word(start).filter(|_| start < end)?;
        let last = if self.is_sign(start + 1, "(") && start + 1 < end {
            self.closes(start + 1)?
        } else {
            start
        };
        (last + 1 == end).then_some(start)
    }

    /// The hash function that an argument of a C function names: `EVP_sha1()`,
    /// `NID_md5`, `EVP_get_digestbyname("sha256")`.
    pub(super) fn hash_in(&mut self, part: Range<usize>) -> Option<String> {
        let from = self.behind_casts(&part);
        let named = self.stands_for(from);
        let word = self.word(named)?;
        let algorithm = if !self.is_sign(named + 1, "(") {
            functions::constant(word)?.name()
        } else if let Some(row) = functions::function(word) {
            row.algorithm.to_string()
        } else if let Some(place) = functions::text_at(word) {
            let text = self.arguments(named).get(place).cloned()?;
            match self.value(text, 0) {
                // `EVP_get_digestbyname("RSA-SHA1")`: the hash of that name.
                Value::Name(text) => names::parse(&text)
                    .filter(|spec| spec.class() == Class::Hash)
                    .or_else(|| super::meanings::digest_named(&text))?
                    .name(),
                _ => return None,
            }
        } else {
            let place = functions::constant_at(word)?;
            let constant = self.arguments(named).get(place).cloned()?;
            let constant = self.constant_of_an_argument(&constant);
            functions::constant(self.word(constant)?)?.name()
        };
        let hash = hash_of(&algorithm)?;
        if part.contains(&named) {
            self.used.insert(named);
        }
        Some(hash)
    }

    /// The hash function that a function of C takes from a variable, and
    /// whether it is only known at run time.
    pub(super) fn hash_at_its_place(
        &mut self,
        name: &str,
        arguments: &[Range<usize>],
    ) -> (Option<String>, bool) {
        let place = PLACES.iter().find(|(known, _)| *known == name);
        match place.and_then(|(_, place)| arguments.get(*place)) {
            Some(part) => self.hash_held_by(part.clone()),
            None => (None, false),
        }
    }

    /// The same for one argument.
    pub(super) fn hash_held_by(&mut self, part: Range<usize>) -> (Option<String>, bool) {
        let from = self.behind_casts(&part);
        let mut end = part.end;
        while end > from && self.kind(end - 1) == Some(Kind::LineEnd) {
            end -= 1;
        }
        // `strong ? EVP_sha512() : EVP_sha256()`
        if (from..end.min(from + MOST_OF_A_VALUE)).any(|at| self.is_sign(at, "?")) {
            return (None, true);
        }
        let Some(first) = self.word(from) else {
            return (None, false);
        };
        if self.is_sign(from + 1, "(") {
            // `EVP_get_digestbyname(name)`; what another function gives is
            // not known here.
            let by_name =
                functions::text_at(first).is_some() || functions::constant_at(first).is_some();
            return (None, by_name);
        }
        let is_name = (from..end).all(|at| {
            self.word(at).is_some() || matches!(self.text(at), "." | "-" | ">" | ":" | "*")
        });
        let none = matches!(first, "NULL" | "nullptr" | "nil");
        // `HASH_OF_OUR_SETTINGS` stands in another file, and `sha3.New256` in
        // a package: a constant that is not known here.
        let elsewhere = (self.language == Language::C && is_in_capitals(first))
            || (from + 1 < end && self.imports.contains_key(first));
        if !is_name || none || elsewhere {
            return (None, false);
        }
        // `h`, and `kind.New` of a `crypto.Hash` in Go.
        let of_go = self.language == Language::Go
            && from + 3 == end
            && self.is_sign(from + 1, ".")
            && self.is_word(from + 2, "New");
        let hash = if from + 1 == end || of_go {
            let first = first.to_string();
            self.algorithm_of_variable(&first, from)
                .and_then(|algorithm| hash_of(&algorithm))
        } else {
            None
        };
        let open = hash.is_none();
        (hash, open)
    }

    /// The algorithm that a variable holds in the function around a place,
    /// where it is given one only: `const EVP_MD *md = EVP_sha256();`,
    /// `h := sha256.New`, `block, err := aes.NewCipher(key)`.
    pub(super) fn algorithm_of_variable(&mut self, name: &str, at: usize) -> Option<String> {
        if self.hashes.is_none() {
            self.hashes = Some(self.hashes_of_file());
        }
        let given = self.hashes.as_ref()?;
        let places = given.values.get(name)?;
        let only = |places: &[&(usize, Option<String>)]| -> Option<String> {
            let (_, first) = places.first()?;
            let first = first.as_ref()?;
            places
                .iter()
                .all(|(_, hash)| hash.as_ref() == Some(first))
                .then(|| first.clone())
        };
        let mut around = given
            .bodies
            .partition_point(|(body, _)| body.start <= at)
            .checked_sub(1);
        for _ in 0..MOST_AROUND {
            let Some((body, outer)) = around.and_then(|n| given.bodies.get(n)) else {
                break;
            };
            around = *outer;
            if !body.contains(&at) {
                continue;
            }
            let here: Vec<_> = places
                .iter()
                .filter(|(place, _)| body.contains(place))
                .collect();
            if !here.is_empty() {
                return only(&here);
            }
            if self.is_handed_over(body.start, name) {
                return None;
            }
        }
        // A variable of the whole file, which also a function may change.
        let of_the_file = places.iter().any(|(place, _)| {
            let last = given
                .bodies
                .partition_point(|(body, _)| body.start <= *place);
            let mut around = last.checked_sub(1);
            for _ in 0..MOST_AROUND {
                let Some((body, outer)) = around.and_then(|n| given.bodies.get(n)) else {
                    return true;
                };
                if body.contains(place) {
                    return false;
                }
                around = *outer;
            }
            false
        });
        let all: Vec<_> = places.iter().collect();
        only(&all).filter(|_| of_the_file)
    }

    /// Whether a name stands in the brackets in front of the body of a
    /// function.
    fn is_handed_over(&self, body: usize, name: &str) -> bool {
        let mut at = body;
        for _ in 0..MOST_OF_A_VALUE {
            let Some(before) = self.before(at) else {
                return false;
            };
            at = before;
            if self.is_sign(at, ")") {
                let open = self.opens(at).unwrap_or(at);
                if (open..at).take(400).any(|at| self.word(at) == Some(name)) {
                    return true;
                }
                at = open;
            } else if [";", "{", "}"].iter().any(|sign| self.is_sign(at, sign)) {
                return false;
            }
        }
        false
    }

    /// Where the variables of a file of C or Go are given a value, and the
    /// algorithm that it is.
    fn hashes_of_file(&mut self) -> Given {
        // What is read here is looked at again as code of its own.
        let used = std::mem::take(&mut self.used);
        let mut values: HashMap<String, Vec<(usize, Option<String>)>> = HashMap::new();
        for at in 1..self.tokens.len() {
            let (name, hash) = if self.is_sign(at, "=") && !self.is_sign(at + 1, "=") {
                // `h := sha256.New`
                let mut name = if self.is_sign(at - 1, ":") {
                    at.saturating_sub(2)
                } else {
                    at - 1
                };
                // `block, err := aes.NewCipher(key)`: the first of them gets
                // the first value, and what the others get is not looked at.
                if self.language == Language::Go {
                    for _ in 0..MOST_NAMES {
                        let is_behind = name > 1 && self.is_sign(name - 1, ",");
                        if !is_behind {
                            break;
                        }
                        if let Some(word) = self.word(name) {
                            keep(&mut values, word, name, None);
                        }
                        name -= 2;
                    }
                    // `list[n], h = a, b`, or a list that is too long.
                    if name > 0 && self.is_sign(name - 1, ",") {
                        if let Some(word) = self.word(name) {
                            keep(&mut values, word, name, None);
                        }
                        continue;
                    }
                }
                // A part of an object: another file may set it too.
                if self.word(name).is_none() || self.is_joint_before(name) {
                    continue;
                }
                let from = self.next(at + 1);
                let mut end = from;
                while end < self.tokens.len()
                    && end < from + MOST_OF_A_VALUE
                    && (end == from || !self.ends_expression(end))
                {
                    end = self
                        .is_sign(end, "(")
                        .then(|| self.closes(end))
                        .flatten()
                        .unwrap_or(end)
                        + 1;
                }
                if end == from + 1 && matches!(self.text(from), "NULL" | "nullptr" | "nil" | "0") {
                    continue;
                }
                let hash = if self.language == Language::Go {
                    match self.value(from..end, 0) {
                        Value::Name(name) => Some(name),
                        _ => None,
                    }
                } else {
                    self.hash_in(from..end)
                };
                (name, hash)
            } else if self.is_sign(at, "&")
                && (self.is_sign(at - 1, "(") || self.is_sign(at - 1, ","))
                && (self.is_sign(at + 2, ")") || self.is_sign(at + 2, ","))
            {
                // `choose(&md)`: another function may give it a value.
                (at + 1, None)
            } else {
                continue;
            };
            let Some(word) = self.word(name) else {
                continue;
            };
            keep(&mut values, word, name, hash);
        }
        self.used = used;
        Given {
            bodies: self.bodies(),
            values,
        }
    }

    /// `hmac.New(h, key)` of Go: what a variable leaves open in a call of the
    /// tables. Whether it stays open.
    pub(super) fn hash_from_a_variable(
        &mut self,
        algorithm: &str,
        arguments: &[Range<usize>],
        outcome: &mut Outcome,
    ) -> bool {
        let without = matches!(outcome, Outcome::Known(spec) if spec.digest.is_none());
        if self.language != Language::Go || !without {
            return false;
        }
        let place = ["HMAC-", "HKDF-", "PBKDF2-HMAC-"].iter().find_map(|base| {
            let place = algorithm.strip_prefix(base)?.strip_prefix('{')?;
            Some((*base, place.strip_suffix('}')?))
        });
        let Some((base, place)) = place else {
            return false;
        };
        let Some(part) = self.argument(arguments, place) else {
            return false;
        };
        if self.value(part.clone(), 0) != Value::Open {
            return false;
        }
        let (hash, open) = self.hash_held_by(part);
        if let Some(with) = hash.and_then(|hash| names::parse(&format!("{base}{hash}"))) {
            *outcome = Outcome::Known(with);
        }
        open
    }

    /// `Mac.getInstance("Hmac" + hash)` of Java: HMAC, and its hash is open.
    pub(super) fn hash_behind_a_text(
        &self,
        call: &str,
        arguments: &[Range<usize>],
        outcome: &mut Outcome,
    ) -> bool {
        let takes_one = matches!(
            call,
            "Mac.getInstance" | "KeyGenerator.getInstance" | "SecretKeyFactory.getInstance"
        );
        if !takes_one || !matches!(outcome, Outcome::AtRunTime) {
            return false;
        }
        let Some(at) = arguments.first().map(|part| self.next(part.start)) else {
            return false;
        };
        let text = self.plain_text(at).unwrap_or("").to_ascii_lowercase();
        let base = if !self.is_sign(at + 1, "+") {
            None
        } else if text.starts_with("pbkdf2withhmac") {
            names::parse("PBKDF2")
        } else if text.starts_with("hmac") {
            names::parse("HMAC")
        } else {
            None
        };
        match base {
            Some(spec) => {
                *outcome = Outcome::Known(spec);
                true
            }
            None => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::{found, scanned, NOW};
    use super::super::{HASH_AT_RUN_TIME, HASH_IS_OPEN};
    use crate::scan::ScanOptions;

    /// The calls whose hash function is open, as `algorithm@line`.
    fn open(name: &str, text: &str) -> Vec<String> {
        let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
        let mut all = Vec::new();
        for asset in inv.assets() {
            let mut here = 0;
            for place in &asset.occurrences {
                let context = place.context.as_deref().unwrap_or("");
                if context.contains(HASH_IS_OPEN) {
                    here += 1;
                    all.push(format!("{}@{}", asset.name, place.line.unwrap_or(0)));
                }
            }
            let said = asset.properties.contains_key(HASH_AT_RUN_TIME);
            assert_eq!(said, here > 0, "{}", asset.name);
        }
        all.sort();
        all
    }

    fn c(body: &str) -> Vec<String> {
        found("a.c", &format!("#include <openssl/evp.h>\n{body}"))
    }

    #[test]
    fn names_of_a_c_file_that_stand_for_a_constant() {
        for (body, want) in [
            // A text in an array, for the file and in a function.
            (
                "static const char NAME[] = \"MD5\";\nconst EVP_MD *f(void) { return EVP_get_digestbyname(NAME); }\n",
                "MD5@3",
            ),
            (
                "const EVP_MD *f(void) {\n const char name[4] = \"MD5\";\n return EVP_get_digestbyname(name); }\n",
                "MD5@4",
            ),
            // Macros of the file.
            (
                "#define NAME \"sha256\"\nconst EVP_MD *f(void) { return EVP_get_digestbyname(NAME); }\n",
                "SHA-256@3",
            ),
            (
                "#define NAME (\"AES-256-\" \"GCM\")\nEVP_CIPHER *f(void) { return EVP_CIPHER_fetch(NULL, NAME, NULL); }\n",
                "AES-256-GCM@3",
            ),
            (
                "#define RSA_BITS 1024\nint f(EVP_PKEY_CTX *c) { return EVP_PKEY_CTX_set_rsa_keygen_bits(c, RSA_BITS); }\n",
                "RSA-1024@3",
            ),
            (
                "#define KIND OUR_KIND\n#define OUR_KIND MBEDTLS_MD_SHA1\nint f(void) { return mbedtls_md_info_from_type(KIND) != 0; }\n",
                "SHA-1@4",
            ),
            (
                "#define OUR_HASH EVP_sha1()\nvoid f(void) { HMAC(OUR_HASH, k, 1, d, 1, o, 0); }\n",
                "HMAC-SHA-1@3",
            ),
            // Constants of the library.
            (
                "void f(void) { EVP_MD_fetch(NULL, OSSL_DIGEST_NAME_SHA2_512_256, NULL); }\n",
                "SHA-512/256@2",
            ),
            (
                "const EVP_MD *f(void) { return EVP_get_digestbyname(SN_md5); }\n",
                "MD5@2",
            ),
            (
                "const EVP_CIPHER *f(void) { return EVP_get_cipherbyname(LN_aes_256_cbc); }\n",
                "AES-256-CBC@2",
            ),
            (
                "void f(void) { EVP_MAC_fetch(NULL, OSSL_MAC_NAME_HMAC, NULL); }\n",
                "HMAC@2",
            ),
        ] {
            assert_eq!(c(body), [want], "{body}");
        }
        // Names whose value the file does not settle.
        for body in [
            "const EVP_MD *f(void) { char name[8] = \"MD5\"; strcpy(name, \"SHA1\"); return EVP_get_digestbyname(name); }\n",
            "const EVP_MD *f(void) { const char *names[] = {\"MD5\", \"SHA1\"}; return EVP_get_digestbyname(names[1]); }\n",
            "#ifdef OLD\n#define NAME \"md5\"\n#else\n#define NAME \"sha256\"\n#endif\nconst EVP_MD *f(void) { return EVP_get_digestbyname(NAME); }\n",
            "#define NAME(x) \"md5\"\nconst EVP_MD *f(void) { return EVP_get_digestbyname(NAME); }\n",
            "#define NAME\nconst EVP_MD *f(void) { return EVP_get_digestbyname(NAME); }\n",
            "#define NAME NAME\nconst EVP_MD *f(void) { return EVP_get_digestbyname(NAME); }\n",
        ] {
            let all = c(body);
            assert_eq!(all.len(), 1, "{body}");
            assert!(all[0].starts_with("Unknown (chosen at run time)"), "{all:?}");
        }
    }

    #[test]
    fn hashes_that_a_variable_of_c_holds() {
        let text = "#include <openssl/hmac.h>\n\
            static void given(const EVP_MD *md) {\n HMAC(md, k, 1, d, 1, o, 0);\n}\n\
            void one(void) {\n const EVP_MD *md = NULL;\n md = EVP_sha256();\n HMAC(md, k, 1, d, 1, o, 0);\n}\n\
            void two(int strong) {\n const EVP_MD *md = EVP_md5();\n if (strong) md = EVP_sha512();\n HMAC(md, k, 1, d, 1, o, 0);\n}\n\
            void changed(void) {\n const EVP_MD *md = EVP_sha1();\n choose(&md);\n PKCS5_PBKDF2_HMAC(p, 1, s, 8, 1000, md, 32, o);\n}\n";
        let all = found("a.c", text);
        for want in ["HMAC@3", "HMAC-SHA-256@8", "HMAC@13", "PBKDF2@18"] {
            assert!(all.iter().any(|name| name == want), "{want}: {all:?}");
        }
        assert_eq!(open("a.c", text), ["HMAC@13", "HMAC@3", "PBKDF2@18"]);
        for (body, want) in [
            ("HMAC(EVP_sha256(), k, 1, d, 1, o, 0);", "HMAC-SHA-256@2"),
            (
                "HMAC(EVP_get_digestbyname(\"sha256\"), k, 1, d, 1, o, 0);",
                "HMAC-SHA-256@2",
            ),
            (
                "mbedtls_md_hmac(mbedtls_md_info_from_type(MBEDTLS_MD_SHA384), k, 1, d, 1, o);",
                "HMAC-SHA-384@2",
            ),
            // The hash of the call before stays, and a constant of a file
            // that is not read is no choice at run time.
            ("HMAC_Init_ex(x, k, 1, NULL, NULL);", "HMAC@2"),
            ("HMAC(OUR_HASH, k, 1, d, 1, o, 0);", "HMAC@2"),
        ] {
            let text = format!("#include <openssl/hmac.h>\nvoid f(void) {{ {body} }}\n");
            assert_eq!(found("a.c", &text), [want], "{body}");
            assert!(open("a.c", &text).is_empty(), "{body}");
        }
        for (body, want) in [
            ("HMAC(x->md, k, 1, d, 1, o, 0);", "HMAC@2"),
            ("HMAC(EVP_get_digestbyname(n), k, 1, d, 1, o, 0);", "HMAC@2"),
            ("wc_HmacSetKey(&h, (enum wc_HashType)kind, k, 1);", "HMAC@2"),
            ("mbedtls_hkdf(md, s, 1, k, 1, i, 1, o, 1);", "HKDF@2"),
            ("gnutls_pbkdf2(mac, &k, &s, 1000, o, 32);", "PBKDF2@2"),
            ("CCHmac(kind, k, 1, d, 1, o);", "HMAC@2"),
            (
                "gcry_kdf_derive(p, 1, GCRY_KDF_PBKDF2, algo, s, 8, 1000, 32, o);",
                "PBKDF2@2",
            ),
        ] {
            let text = format!("#include <x.h>\nvoid f(void) {{ {body} }}\n");
            assert_eq!(open("a.c", &text), [want], "{body}");
        }
    }

    #[test]
    fn hashes_that_a_variable_of_go_holds() {
        let text = "package a\n\nimport (\n\t\"crypto\"\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"crypto/sha512\"\n\t\"hash\"\n\t\"golang.org/x/crypto/hkdf\"\n)\n\n\
            func given(h func() hash.Hash, key []byte) {\n\thmac.New(h, key)\n\thkdf.New(h, key, nil, nil)\n}\n\n\
            func one(key []byte) {\n\th := sha256.New\n\thmac.New(h, key)\n}\n\n\
            func two(key []byte, strong bool) {\n\th := sha256.New\n\tif strong {\n\t\th = sha512.New\n\t}\n\thmac.New(h, key)\n}\n\n\
            func kind(key []byte, k crypto.Hash) {\n\thmac.New(k.New, key)\n}\n";
        assert_eq!(
            open("a.go", text),
            ["HKDF@14", "HMAC@13", "HMAC@27", "HMAC@31"]
        );
        let all = found("a.go", text);
        assert!(all.contains(&"HMAC-SHA-256@19".to_string()), "{all:?}");
        // The hash stands in the call.
        for call in [
            "hmac.New(sha256.New, key)",
            "hmac.New(func() hash.Hash { return sha256.New() }, key)",
        ] {
            let text = format!(
                "package a\n\nimport (\n\t\"crypto/hmac\"\n\t\"crypto/sha256\"\n\t\"hash\"\n)\n\nfunc f(key []byte) {{\n\t{call}\n}}\n"
            );
            assert!(open("a.go", &text).is_empty(), "{call}");
        }
    }

    #[test]
    fn hashes_that_a_variable_of_java_holds() {
        let text = "import javax.crypto.Mac;\nclass A {\n void f(String hash) throws Exception {\n  Mac.getInstance(\"Hmac\" + hash);\n  SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA\" + bits);\n  Mac.getInstance(\"Hmac\" + \"SHA256\");\n  Mac.getInstance(name);\n }\n}\n";
        assert_eq!(open("A.java", text), ["HMAC@4", "PBKDF2@5"]);
        assert_eq!(
            found("A.java", text),
            [
                "HMAC-SHA-256@6",
                "HMAC@4",
                "PBKDF2@5",
                "Unknown (chosen at run time)@7"
            ]
        );
        let text = "import org.bouncycastle.crypto.*;\nclass A {\n void f(Digest digest) {\n  new HMac(digest);\n  new HKDFBytesGenerator(digest);\n  new PKCS5S2ParametersGenerator(digest);\n  new PKCS5S2ParametersGenerator();\n  new HMac(new SHA256Digest());\n  new HMac(new OurDigest());\n }\n}\n";
        assert_eq!(open("A.java", text), ["HKDF@5", "HMAC@4", "PBKDF2@6"]);
        let all = found("A.java", text);
        for want in ["PBKDF2-SHA-1@7", "HMAC-SHA-256@8", "HMAC@9"] {
            assert!(all.iter().any(|name| name == want), "{want}: {all:?}");
        }
    }

    #[test]
    fn hostile_variables_end_soon() {
        let start = crate::worktime::used();
        let many = "h = EVP_sha1(); HMAC(h, k, 1, d, 1, o, 0);\n".repeat(20_000);
        found(
            "a.c",
            &format!("#include <x.h>\nvoid f(void) {{\n{many}}}\n"),
        );
        let deep = format!(
            "#include <x.h>\nvoid f(void) {{ {} HMAC(h, k, 1, d, 1, o, 0); {} }}\n",
            "g(x) { ".repeat(20_000),
            "}".repeat(20_000)
        );
        found("a.c", &deep);
        let macros = "#define A B\n#define B A\nvoid f(void) { HMAC(A, k, 1, d, 1, o, 0); }\n";
        found("a.c", macros);
        found("a.c", "&,=(&md,)=&md)[] = [] = const x[] = ");
        let took = crate::worktime::used().saturating_sub(start);
        assert!(took.as_secs() < 20, "{took:?}");
    }

    #[test]
    fn the_hash_of_hmac_in_a_call_of_openssl_3_that_takes_names() {
        let text = "void f(const char *md) {\n EVP_Q_mac(NULL, \"HMAC\", NULL, md, NULL, k, 1, d, 1, o, 1, 0);\n EVP_Q_mac(NULL, \"HMAC\", NULL, \"SHA1\", NULL, k, 1, d, 1, o, 1, 0);\n EVP_Q_mac(NULL, \"POLY1305\", NULL, NULL, NULL, k, 1, d, 1, o, 1, 0);\n}\n";
        assert_eq!(open("a.c", text), ["HMAC@2"]);
        assert_eq!(found("a.c", text), ["HMAC-SHA-1@3", "HMAC@2", "Poly1305@4"]);
    }

    #[test]
    fn a_list_of_names_of_go_and_a_hash_function() {
        let go = |body: &str| {
            format!(
                "package a\n\nimport (\n\t\"crypto/hmac\"; \"crypto/md5\"; \"crypto/sha1\"\n)\nfunc f(k []byte) {{\n{body}\n}}\n"
            )
        };
        // The first name of a list gets the first value.
        let text = go("h, x := sha1.New, 1; hmac.New(h, k)");
        assert!(open("a.go", &text).is_empty());
        assert!(found("a.go", &text).contains(&"HMAC-SHA-1@7".to_string()));
        // The others do not, and a second value leaves the hash open.
        for body in [
            "x, h := sha1.New, md5.New; hmac.New(h, k)",
            "m[1], h = sha1.New, md5.New; hmac.New(h, k)",
            "h := sha1.New; x, h := 1, md5.New; hmac.New(h, k)",
        ] {
            assert_eq!(open("a.go", &go(body)), ["HMAC@7"], "{body}");
        }
    }
}
