//! What a name of the Java Cryptography Architecture says beside the
//! algorithm that the tables read in it: how the key of a cipher under a
//! password is made, the hash of RSA-OAEP where the program gives no settings
//! of its own, and a signature of RSA without a hash.
//!
//! Sources, read on 24 December 2026:
//!
//! * the Java Security Standard Algorithm Names: "PBEWith..." is PBES1 or
//!   PBES2 and "implies CBC as the cipher mode"; "NONEwithRSA" is "the RSA
//!   signature algorithm which does not use any digesting algorithm"
//! * `OAEPParameterSpec.DEFAULT` of Java 21 (SHA-1), which `RSACipher.java` of
//!   the JDK takes for `OAEPPadding`
//! * `PBES1Core.java`, `PBES2Core.java` and `PKCS12PBECipherCore.java` of the
//!   JDK, and RFC 7292, appendices B and C
//! * `RSA.java` of Bouncy Castle: "NONEWITHRSA" is another name of the
//!   signature "RSA"

use std::ops::Range;

use super::super::split::Kind;
use super::super::{Code, Find, FOR_A_PASSWORD};
use super::{derivation, File, DERIVE};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Class, Family, HashAlg, Mode, RsaScheme};

/// The calls that take the name of a cipher under a password.
const UNDER_A_PASSWORD: &[&str] = &[
    "AlgorithmParameters.getInstance",
    "Cipher.getInstance",
    "SecretKeyFactory.getInstance",
];

/// What stands beside RSA-OAEP whose hash the file leaves open.
const HASH_NOT_READ: &str = "the hash of OAEP was not read";

/// The most calls of a file whose settings are looked for.
const MOST_CIPHERS: usize = 200;

/// The cipher that a name of Java stands for: under a password it is in CBC
/// mode, also where the name says no mode.
pub(super) fn cipher_of(name: &str, spec: AlgorithmSpec) -> AlgorithmSpec {
    let block = matches!(
        spec.family,
        Family::Aes
            | Family::Des
            | Family::TripleDes
            | Family::Rc2
            | Family::Blowfish
            | Family::Twofish
            | Family::Idea
            | Family::Cast5
    );
    if block && spec.mode.is_none() && parts_of(name).is_some() {
        spec.mode(Mode::Cbc)
    } else {
        spec
    }
}

/// `PBEWithMD5AndDES/CBC/PKCS5Padding`: `md5` and `des`.
pub(super) fn parts_of(name: &str) -> Option<(String, String)> {
    let lower = name.trim().to_ascii_lowercase();
    let (function, cipher) = lower.strip_prefix("pbewith")?.split_once("and")?;
    let cipher = cipher.split('/').next().unwrap_or(cipher);
    Some((function.to_string(), cipher.to_string()))
}

/// The hash in the name of a cipher whose way to make a key has no name.
pub(super) fn note_of_hash(name: &str) -> Option<String> {
    let (function, _) = parts_of(name)?;
    let hash = names::parse(&function).filter(|spec| spec.class() == Class::Hash)?;
    Some(format!(
        "its key is made from a password with {}",
        hash.name()
    ))
}

impl Code<'_> {
    /// Whether the file has a call whose name says more than its table.
    pub(super) fn names_a_cipher_of_java(&self) -> bool {
        self.finds.iter().any(|find| {
            find.symbol == "Signature.getInstance"
                || UNDER_A_PASSWORD.contains(&find.symbol.as_str())
        })
    }

    /// The only entry of a call on this line that `wanted` fits.
    fn find_of(&mut self, line: u32, call: &str, wanted: fn(&Find) -> bool) -> Option<&mut Find> {
        let mut fitting = self
            .finds
            .iter_mut()
            .filter(|find| find.line == line && find.symbol == call && wanted(find));
        let first = fitting.next()?;
        fitting.next().is_none().then_some(first)
    }

    /// Goes over the names that the calls of `getInstance` take. `covered`:
    /// the parts of the file whose derivation is told with its rounds.
    pub(super) fn say_the_defaults_of_java(
        &mut self,
        file: &File,
        covered: &[(Range<usize>, AlgorithmSpec)],
    ) {
        let mut ciphers = 0;
        for (at, name) in &file.named {
            if self.stopped {
                break;
            }
            let (parts, start) = self.path(*at);
            let full = self.full_name(&parts);
            let Some((rule, _)) = self.rule(&full) else {
                continue;
            };
            let (call, line) = (rule.name, self.line(*at));
            if call == "Signature.getInstance" && name.trim().eq_ignore_ascii_case("RSA") {
                if let Some(find) = self.find_of(line, call, |find| {
                    find.spec.family == Family::Rsa && find.spec.rsa_scheme.is_none()
                }) {
                    find.spec.rsa_scheme = Some(RsaScheme::NoHash);
                }
            } else if call == "Cipher.getInstance" && name.to_ascii_uppercase().contains("OAEP") {
                ciphers += 1;
                let settled = ciphers <= MOST_CIPHERS
                    && !file.oaep_is_set
                    && self.takes_no_settings(*at, start, file);
                if let Some(find) = self.find_of(line, call, |find| {
                    find.spec.rsa_scheme == Some(RsaScheme::Oaep) && find.spec.digest.is_none()
                }) {
                    if settled {
                        find.spec.digest = Some(HashAlg::Sha1);
                    } else {
                        find.note = Some(HASH_NOT_READ.to_string());
                    }
                }
            } else if UNDER_A_PASSWORD.contains(&call) && parts_of(name).is_some() {
                self.say_the_password(*at, name, call, covered);
            }
        }
    }

    /// `Cipher.getInstance("PBEWithMD5AndDES")`: the mode of the cipher, and
    /// how its key is made.
    fn say_the_password(
        &mut self,
        at: usize,
        name: &str,
        call: &str,
        covered: &[(Range<usize>, AlgorithmSpec)],
    ) {
        let line = self.line(at);
        let mut is_there = false;
        for find in &mut self.finds {
            if find.line == line && find.symbol == call && find.spec.family != Family::Unknown {
                find.spec = cipher_of(name, find.spec.clone());
                is_there = true;
            }
        }
        if !is_there {
            return;
        }
        if let Some(spec) = derivation(name) {
            let told = covered
                .iter()
                .any(|(part, told)| part.contains(&at) && *told == spec);
            if !told {
                self.add_derivation(at, spec, call.to_string());
            }
        } else if let Some(note) = note_of_hash(name) {
            if let Some(find) = self.find_of(line, call, |find| find.note.is_none()) {
                find.note = Some(note);
            }
        }
    }

    /// How a key is made from a password.
    pub(super) fn add_derivation(&mut self, at: usize, spec: AlgorithmSpec, symbol: String) {
        self.add(at, spec.clone(), DERIVE, symbol, false);
        self.say_what_a_hash_is_for(&spec);
    }

    /// Says it of the entry that was just added, if it is a hash by itself.
    pub(super) fn say_what_a_hash_is_for(&mut self, spec: &AlgorithmSpec) {
        let last = self.finds.last_mut();
        if let Some(find) = last.filter(|find| find.spec == *spec && spec.class() == Class::Hash) {
            find.note = Some(match find.note.take() {
                Some(note) => format!("{FOR_A_PASSWORD}, {note}"),
                None => FOR_A_PASSWORD.to_string(),
            });
        }
    }

    /// Whether the file shows that a cipher gets no settings: every call of
    /// its `init` has a mode and a key alone, or a source of random numbers
    /// behind them. A cipher that the program hands on can get some elsewhere.
    fn takes_no_settings(&self, at: usize, start: usize, file: &File) -> bool {
        let Some(behind) = self.closes(at + 1).map(|close| close + 1) else {
            return false;
        };
        // `Cipher.getInstance(...).apply { init(mode, key) }`
        if self.is_joint(self.next(behind)) {
            return (behind..behind + 14)
                .find(|place| self.is_word(*place, "init") && self.is_sign(place + 1, "("))
                .is_some_and(|place| self.is_begun_without_settings(place));
        }
        let Some(before) = self.before(start) else {
            return true;
        };
        if !self.is_sign(before, "=") {
            // Nobody keeps it.
            let goes_on = matches!(
                self.text(before),
                "(" | "," | "return" | ">" | "?" | ":" | "+" | "[" | "yield" | "else"
            );
            let is_result = self.is_sign(self.next(behind), "}");
            return !goes_on && !is_result;
        }
        // `Cipher c = `, `val c: Cipher = `, `this.c = `
        let kept = self.before(before).and_then(|last| {
            let typed = self.before(last).filter(|sign| self.is_sign(*sign, ":"));
            let place = typed.map_or(Some(last), |sign| self.before(sign))?;
            Some((place, self.word(place)?))
        });
        let Some((place, name)) = kept else {
            return false;
        };
        let body = file
            .bodies
            .iter()
            .find(|(body, _)| body.contains(&at))
            .map(|(body, _)| body.clone());
        if let Some(body) = body {
            let end = (behind..body.end)
                .find(|next| self.word(*next) == Some(name) && self.is_sign(next + 1, "="))
                .unwrap_or(body.end);
            if let Some(all) = self.is_begun(name, behind..end) {
                return all;
            }
        }
        if let Some(all) = self.is_begun(name, 0..self.tokens.len()) {
            return all;
        }
        // Never begun in this file: is it handed on?
        !(0..self.tokens.len()).any(|other| {
            other != place
                && self.word(other) == Some(name)
                && !self.is_sign(other + 1, ".")
                && !self.is_sign(other + 1, "=")
                && !self.is_sign(other + 1, ";")
        }) && !(1..self.tokens.len())
            .any(|other| self.word(other) == Some(name) && self.is_word(other - 1, "return"))
    }

    /// Whether all calls of `name.init(...)` in a part of the file give no
    /// settings; `None` where there is no such call.
    fn is_begun(&self, name: &str, part: Range<usize>) -> Option<bool> {
        let mut begun = None;
        for place in part {
            if self.word(place) != Some(name) {
                continue;
            }
            // `c.init(...)`, `c?.init(...)`, `c!!.init(...)`
            let point = (place + 1..place + 4).find(|at| self.is_sign(*at, "."));
            let init = point.map(|point| point + 1).filter(|init| {
                self.is_word(*init, "init")
                    && self.is_sign(init + 1, "(")
                    && (place + 1..init - 1)
                        .all(|at| self.is_sign(at, "?") || self.is_sign(at, "!"))
            });
            if let Some(init) = init {
                if !self.is_begun_without_settings(init) {
                    return Some(false);
                }
                begun = Some(true);
            }
        }
        begun
    }

    fn is_begun_without_settings(&self, init: usize) -> bool {
        let arguments = self.arguments(init);
        match arguments.as_slice() {
            [_, _] => true,
            [_, _, third] => {
                let mut words = third.clone().filter_map(|at| self.word(at));
                let of_random = |word: &str| word == "SecureRandom" || word == "null";
                if third.clone().any(|at| self.word(at).is_some_and(of_random)) {
                    return true;
                }
                match (words.next(), words.next()) {
                    (Some(name), None) => self.is_random(name),
                    _ => false,
                }
            }
            _ => false,
        }
    }

    /// `SecureRandom r`, `val r: SecureRandom`, `var r = SecureRandom()`: the
    /// name of a source of random numbers, and of nothing else.
    fn is_random(&self, name: &str) -> bool {
        let mut found = false;
        for at in (0..self.tokens.len()).filter(|at| self.word(*at) == Some(name)) {
            let typed = at
                .checked_sub(1)
                .filter(|before| self.kind(*before) == Some(Kind::Word))
                .map(|before| self.text(before))
                .filter(|word| !matches!(*word, "val" | "var" | "return" | "def" | "final"));
            let given = (at + 1..at + 8)
                .take_while(|at| self.kind(*at) != Some(Kind::LineEnd))
                .take_while(|at| !matches!(self.text(*at), ";" | "," | ")"))
                .any(|at| self.is_word(at, "SecureRandom"));
            match typed {
                Some("SecureRandom") => found = true,
                Some(_) => return false,
                None => found |= given && !self.is_sign(at + 1, "."),
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::super::super::tests::{found, scanned, NOW};
    use crate::scan::ScanOptions;

    /// What a function says; its first line is line 3.
    fn java(body: &str) -> Vec<String> {
        let text = format!("import javax.crypto.*;\nclass A {{ void f() {{\n{body}\n}} }}\n");
        found("A.java", &text)
    }

    fn check(cases: &[(&str, &[&str])]) {
        let mut wrong = Vec::new();
        for (body, want) in cases {
            let all = java(body);
            if all != *want {
                wrong.push((body.to_string(), want.to_vec(), all));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_signature_of_rsa_without_a_hash() {
        check(&[
            (
                "Signature.getInstance(\"NONEwithRSA\");",
                &["NONEwithRSA@3"],
            ),
            (
                "Signature.getInstance( \"nonewithrsa\" , \"BC\");",
                &["NONEwithRSA@3"],
            ),
            (
                "Signature.getInstance(\"RSA\", \"BC\");",
                &["NONEwithRSA@3"],
            ),
            (
                "String n = \"NONEwithRSA\";\nSignature.getInstance(n);",
                &["NONEwithRSA@4"],
            ),
            (
                "new JcaContentSignerBuilder(\"NONEwithRSA\");",
                &["NONEwithRSA@3"],
            ),
            // Others stay what they are.
            (
                "Signature.getInstance(\"SHA256withRSA\");",
                &["RSA-PKCS1-1.5-SHA-256@3"],
            ),
            (
                "Signature.getInstance(\"NONEwithRSASSA-PSS\");",
                &["RSA-PSS@3"],
            ),
            ("Signature.getInstance(\"NONEwithDSA\");", &["DSA@3"]),
            ("Signature.getInstance(\"NONEwithECDSA\");", &["ECDSA@3"]),
            ("Cipher.getInstance(\"RSA\");", &["RSA@3"]),
            ("KeyFactory.getInstance(\"RSA\");", &["RSA@3"]),
            // No call at all, and one that is cut off: its name is not known.
            ("// Signature.getInstance(\"NONEwithRSA\");", &[]),
            ("String s = \"Signature.getInstance(NONEwithRSA)\";", &[]),
            (
                "Signature.getInstance(\"NONEwithRSA",
                &["Unknown (chosen at run time)@3"],
            ),
        ]);
        let text = "class A { void f() {\nCipher.getInstance(\"RSA\");\nSignature.getInstance(\"NONEwithRSA\");\n} }\n";
        let mut inv = scanned(&[("A.java", text)], &ScanOptions::at(NOW));
        crate::assess::assess(&mut inv);
        let mut rules: Vec<(String, String)> = inv
            .findings
            .iter()
            .map(|one| (one.asset_name.clone(), one.rule.to_string()))
            .collect();
        rules.sort();
        let want = [
            ("NONEwithRSA", "quantum/signature"),
            ("RSA", "quantum/public-key"),
        ];
        assert_eq!(
            rules,
            want.map(|(name, rule)| (name.to_string(), rule.to_string()))
        );
    }

    #[test]
    fn rsa_without_a_padding() {
        check(&[
            (
                "Cipher.getInstance(\"RSA/ECB/NoPadding\");",
                &["RSA-NoPadding@3"],
            ),
            (
                "Cipher.getInstance(\"rsa/none/nopadding\");",
                &["RSA-NoPadding@3"],
            ),
            (
                "String t = \"RSA/ECB/NoPadding\";\nCipher.getInstance(t);",
                &["RSA-NoPadding@4"],
            ),
            ("Cipher.getInstance(\"AES/GCM/NoPadding\");", &["AES-GCM@3"]),
            (
                "Cipher.getInstance(\"RSA/ECB/PKCS1Padding\");",
                &["RSA-PKCS1-1.5@3"],
            ),
            ("/* Cipher.getInstance(\"RSA/ECB/NoPadding\"); */", &[]),
        ]);
    }

    #[test]
    fn the_hash_of_oaep_where_the_program_gives_no_settings() {
        const SHA1: &[&str] = &["RSA-OAEP-SHA-1@3"];
        const OPEN: &[&str] = &["RSA-OAEP@3"];
        let get = "Cipher.getInstance(\"RSA/ECB/OAEPPadding\")";
        let mut wrong = Vec::new();
        for (body, want) in [
            ("GET;", SHA1),
            ("Cipher c = GET;\nc.init(Cipher.ENCRYPT_MODE, key);", SHA1),
            ("Cipher c = GET;\nc.init(1, key, new SecureRandom());", SHA1),
            ("Cipher c = GET;\nSecureRandom r = new SecureRandom();\nc.init(1, key, r);", SHA1),
            ("Cipher c = GET;\nc . init (\n 1,\n key\n);\nreturn wrap(c);", SHA1),
            // The settings of another cipher, and those of a cipher that has
            // the name later.
            ("Cipher c = GET;\nc.init(1, key);\nCipher a = Cipher.getInstance(NAME);\na.init(1, key, iv);", SHA1),
            ("Cipher c = GET;\nc.init(1, key);\nc = other();\nc.init(1, key, iv);", SHA1),
            // A comment gives none.
            ("Cipher c = GET;\nc.init(1, key); // new OAEPParameterSpec(\"SHA-256\")", SHA1),
            // Settings, or a cipher that goes to another place.
            ("Cipher c = GET;\nc.init(1, key, params);", OPEN),
            ("Cipher c = GET;\nc.init(1, key, params, new SecureRandom());", OPEN),
            ("Cipher c = GET;\nc.init(1, key, Settings.oaep());", OPEN),
            ("Cipher c = GET;\nc.init(1, key);\nc.init(2, key, params);", OPEN),
            ("return GET;", OPEN),
            ("begin(GET);", OPEN),
            ("Cipher c = GET;\nreturn c;", OPEN),
            ("Cipher c = GET;\nbegin(c);", OPEN),
            ("AlgorithmParameterSpec s = made();\nCipher c = Cipher.getInstance(\"DES\");", &["DES@4"]),
        ] {
            let all: Vec<String> = java(&body.replace("GET", get))
                .into_iter()
                .filter(|one| !one.starts_with("Unknown"))
                .collect();
            if all != want {
                wrong.push((body, all));
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        // The name says the hash, and settings elsewhere in the file.
        check(&[
            ("Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\");", &["RSA-OAEP-SHA-256@3"]),
            (
                "Cipher c = Cipher.getInstance(\"RSA/ECB/OAEPPadding\");\nc.init(1, key);\n} void g() {\nnew OAEPParameterSpec(\"SHA-256\", \"MGF1\", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);",
                &["RSA-OAEP-SHA-256@6", "RSA-OAEP@3"],
            ),
        ]);
        // A cipher in a field, and Kotlin.
        for (name, text, want) in [
            (
                "A.java",
                "class A { Cipher c;\nA() { this.c = Cipher.getInstance(\"RSA/ECB/OAEPPadding\"); }\nvoid g() { c.init(1, key); } }\n",
                "RSA-OAEP-SHA-1@2",
            ),
            (
                "A.java",
                "class A { Cipher c;\nA() { this.c = Cipher.getInstance(\"RSA/ECB/OAEPPadding\"); }\nvoid g() { c.init(1, key, spec); } }\n",
                "RSA-OAEP@2",
            ),
            (
                "a.kt",
                "fun f() {\nval c: Cipher = Cipher.getInstance(\"RSA/ECB/OAEPPadding\")\nc.init(Cipher.ENCRYPT_MODE, key)\n}\n",
                "RSA-OAEP-SHA-1@2",
            ),
            (
                "a.kt",
                "fun f() {\nval c = Cipher.getInstance(\"RSA/ECB/OAEPPadding\").apply { init(1, key) }\n}\n",
                "RSA-OAEP-SHA-1@2",
            ),
            (
                "a.kt",
                "fun f() {\nval c = Cipher.getInstance(\"RSA/ECB/OAEPPadding\").apply { init(1, key, spec) }\n}\n",
                "RSA-OAEP@2",
            ),
            (
                "a.kt",
                "val x = 1\nfun f() = Cipher.getInstance(\"RSA/ECB/OAEPPadding\")\n",
                "RSA-OAEP@2",
            ),
        ] {
            assert_eq!(found(name, text), [want], "{text}");
        }
    }

    #[test]
    fn a_cipher_under_a_password_says_how_its_key_is_made() {
        check(&[
            ("Cipher.getInstance(\"PBEWithMD5AndDES\");", &["DES-CBC@3", "PBKDF1-MD5@3"]),
            ("Cipher.getInstance( \"pbewithmd5anddes/CBC/PKCS5Padding\" );", &["DES-CBC@3", "PBKDF1-MD5@3"]),
            ("String n = \"PBEWithMD5AndDES\";\nCipher.getInstance(n);", &["DES-CBC@4", "PBKDF1-MD5@4"]),
            ("SecretKeyFactory.getInstance(\"PBEWithSHA1AndRC2_40\");", &["PKCS12-KDF-SHA-1@3", "RC2-40-CBC@3"]),
            ("Cipher.getInstance(\"PBEWithSHA1AndDESede\");", &["3DES-CBC@3", "PKCS12-KDF-SHA-1@3"]),
            ("Cipher.getInstance(\"PBEWithSHA1AndRC4_128\");", &["PKCS12-KDF-SHA-1@3", "RC4-128@3"]),
            ("Cipher.getInstance(\"PBEWithHmacSHA1AndDESede\");", &["3DES-CBC@3", "PBKDF2-SHA-1@3"]),
            ("Cipher.getInstance(\"PBEWithHmacSHA256AndAES_128\");", &["AES-128-CBC@3", "PBKDF2-SHA-256@3"]),
            (
                "Cipher.getInstance(\"PBEWithHmacSHA512/256AndAES_256/CBC/PKCS5Padding\");",
                &["AES-256-CBC@3", "PBKDF2-SHA-512/256@3"],
            ),
            // The derivation of a name is told once, with its rounds.
            (
                "Cipher c = Cipher.getInstance(\"PBEWithMD5AndDES\");\nc.init(1, key, new PBEParameterSpec(salt, 20));",
                &["DES-CBC@3", "PBKDF1-MD5@4"],
            ),
            (
                "Cipher c = Cipher.getInstance(\"PBEWithMD5AndDES\");\nc.init(1, key, new PBEParameterSpec(salt, rounds));",
                &["DES-CBC@3", "PBKDF1-MD5@3"],
            ),
            // A way of Java that no standard has: the hash itself is named.
            ("Cipher.getInstance(\"PBEWithMD5AndTripleDES\");", &["3DES-CBC@3", "MD5@3"]),
            (
                "Cipher.getInstance(\"PBEWithMD5AndTripleDES/CBC/PKCS5Padding\");",
                &["3DES-CBC@3", "MD5@3"],
            ),
            (
                "SecretKeyFactory.getInstance(\"pbewithmd5andtripledes\");",
                &["3DES-CBC@3", "MD5@3"],
            ),
            ("Mac.getInstance(\"HmacSHA256\");", &["HMAC-SHA-256@3"]),
            ("Cipher.getInstance(\"DES\");", &["DES@3"]),
            ("SecretKeyFactory.getInstance(\"PBKDF2WithHmacSHA256\");", &["PBKDF2-SHA-256@3"]),
            // Texts and comments, and a call that is cut off: its name is not known.
            ("// Cipher.getInstance(\"PBEWithMD5AndDES\");", &[]),
            ("String s = \"PBEWithMD5AndDES\";", &[]),
            ("Cipher.getInstance(\"PBEWithMD5AndDES", &["Unknown (chosen at run time)@3"]),
        ]);
        for (line, note) in [
            (
                "Cipher.getInstance(\"PBEWithMD5AndTripleDES\");",
                "makes a key from a password, in a way that no standard has:",
            ),
            (
                "Cipher.getInstance(\"PBEWithMD5AndTripleDES\").init(1, k, new PBEParameterSpec(s, 20));",
                "makes a key from a password, in a way that no standard has, 20 iterations:",
            ),
        ] {
            let text = format!("class A {{ void f() {{\n{line}\n}} }}\n");
            let mut inv = scanned(&[("A.java", &text)], &ScanOptions::at(NOW));
            crate::assess::assess(&mut inv);
            let hash = inv.assets().find(|asset| asset.name == "MD5").unwrap();
            let mut said = hash.occurrences.iter().filter_map(|one| one.context.as_deref());
            assert!(said.any(|one| one.starts_with(note)), "{line}");
            let of_the_hash = |rule: &str| {
                let all = inv.findings.iter();
                all.filter(|one| one.asset_name == "MD5" && one.rule == rule)
                    .map(|one| one.message.clone())
                    .collect::<String>()
            };
            let weak = of_the_hash("weak/broken-hash");
            assert!(weak.contains("makes a key from a password with it"), "{weak}");
            assert!(!weak.contains("does not show what the hash is for"), "{weak}");
            let few = of_the_hash("protection/low-iteration-count");
            assert_eq!(few.contains("20 iterations"), line.contains("20"), "{few}");
        }
        // A class of the program under the name of the one of Java.
        let own = "import com.example.Cipher;\nclass A { void f() { Cipher.getInstance(\"PBEWithMD5AndDES\"); } }\n";
        assert!(found("A.java", own).is_empty());
    }
}
