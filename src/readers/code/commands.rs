//! The options of `openssl` and `ssh-keygen` in the commands of a script that
//! sign, or that make a key or protect one. What `openssl` does with a
//! passphrase or under a key stands in `openssl_keys.rs`, and the words of a
//! command, with what the script puts into its variables, in `shell.rs`.
//!
//! The options are those of the manual pages of OpenSSL 3.5 (`openssl-req(1)`,
//! `openssl-x509(1)`, `openssl-ca(1)`, `openssl-cms(1)`, `openssl-dgst(1)`,
//! `openssl-genpkey(1)`, `openssl-pkeyutl(1)`, `openssl-rsautl(1)`,
//! `openssl-pkcs8(1)` and `openssl-pkcs12(1)`), with the source of its programs where a page does not
//! say which of two options counts: it is the last one. Those of `ssh-keygen`
//! are from `ssh-keygen(1)` and its source.

use std::collections::BTreeSet;

use super::jca::UNNAMED_DERIVATION;
use super::{algorithm_of_openssl, functions_of, names, Code, Outcome};
use crate::model::{AlgorithmSpec, Class, Family, Function, RsaScheme};

/// What the report says of a key of the kind `rsa1`.
pub(super) const OF_SSH_1: &str = "a key for version 1 of the SSH protocol";

/// The options of `ssh-keygen` that take nothing behind them.
const FLAGS_OF_SSH_KEYGEN: &str = "ABHKLQUXceghiklopquvy";

/// The options with which `ssh-keygen` makes no key: it shows one that is
/// there, writes it in another form, changes its passphrase or its comment, or
/// looks for a host.
const MAKE_NO_KEY: &str = "BFHLQRcehilpy";

/// Rounds below this are few whatever the function is.
const FEW: u32 = 1_000;

/// Whether the shell puts something into a word that the file does not say.
pub(super) fn is_open(word: &str) -> bool {
    word.contains(['$', '`'])
}

/// What an option names, or that a variable holds it.
pub(super) fn named(value: &str) -> Outcome {
    match names::parse(value) {
        Some(spec) => Outcome::Known(spec),
        None if is_open(value) => Outcome::AtRunTime,
        None => Outcome::Nothing,
    }
}

/// A number in a command: digits alone, since `$1` is a variable here.
pub(super) fn number(text: &str) -> Option<u32> {
    let digits = !text.is_empty() && text.bytes().all(|c| c.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// A word without the one or two hyphens of an option.
fn option_of(word: &str) -> Option<&str> {
    let option = word.strip_prefix('-')?;
    Some(option.strip_prefix('-').unwrap_or(option))
}

/// What `openssl dgst` does with a hash function: `-sign k.pem`, `-verify`.
pub(super) fn what_a_hash_does(rest: &[&str]) -> Option<Function> {
    let options = Options(rest);
    Some(if options.has(&["verify", "prverify"]) {
        Function::Verify
    } else if options.has(&["sign"]) {
        Function::Sign
    } else {
        Function::Digest
    })
}

/// The options of one command of `openssl`.
struct Options<'a>(&'a [&'a str]);

impl<'a> Options<'a> {
    fn has(&self, names: &[&str]) -> bool {
        self.last(names).is_some()
    }

    fn last(&self, names: &[&str]) -> Option<&'a str> {
        let mut options = self.0.iter().rev().filter_map(|word| option_of(word));
        options.find(|option| names.contains(option))
    }

    /// The value of an option, the last where it stands twice.
    fn value(&self, name: &str) -> Option<&'a str> {
        self.0.windows(2).rev().find_map(|pair| match pair {
            [option, value] if option_of(option) == Some(name) => Some(*value),
            _ => None,
        })
    }

    /// The value of a name in `-pkeyopt name:value`.
    fn of_key(&self, names: &[&str]) -> Option<&'a str> {
        self.0.windows(2).rev().find_map(|pair| match pair {
            [option, value] if option_of(option) == Some("pkeyopt") => {
                let (name, value) = value.split_once(':')?;
                names.contains(&name).then_some(value)
            }
            _ => None,
        })
    }

    /// The last option that is a hash function or a cipher by its own name.
    fn algorithm(&self, hash: bool) -> Outcome {
        let mut options = self.0.iter().rev().filter_map(|word| option_of(word));
        options
            .find_map(|option| {
                if is_open(option) {
                    return Some(Outcome::AtRunTime);
                }
                let spec = algorithm_of_openssl(option)?;
                ((spec.class() == Class::Hash) == hash).then_some(Outcome::Known(spec))
            })
            .unwrap_or(Outcome::Nothing)
    }

    /// The key that `-newkey` or `-algorithm` asks for.
    fn key(&self, asked: &str) -> Outcome {
        let (kind, behind) = asked.split_once(':').unwrap_or((asked, ""));
        if is_open(kind) {
            return Outcome::AtRunTime;
        }
        let kind = kind.trim_matches(['"', '\'']);
        // `-newkey 2048`: "[rsa:]nbits generates an RSA key"
        if let Some(size) = number(kind) {
            return Outcome::Known(AlgorithmSpec::new(Family::Rsa).bits(size));
        }
        let curve = self.of_key(&["ec_paramgen_curve", "group"]);
        if kind.eq_ignore_ascii_case("ec") {
            if let Some(curve) = curve {
                return named(curve);
            }
        }
        let Some(mut spec) = names::parse(kind) else {
            return Outcome::Nothing;
        };
        if spec.family == Family::Dh {
            if let Some(group) = curve.and_then(names::parse) {
                return Outcome::Known(group);
            }
        }
        // Behind `dsa:` and `ec:` stands a file.
        let size = (spec.family == Family::Rsa)
            .then_some(behind)
            .and_then(number)
            .or_else(|| {
                self.of_key(&[
                    "rsa_keygen_bits",
                    "dsa_paramgen_bits",
                    "dh_paramgen_prime_len",
                ])
                .and_then(number)
            });
        if let (Some(size), None) = (size, spec.key_bits) {
            spec = spec.bits(size);
        }
        Outcome::Known(spec)
    }
}

/// How a password protects a part of a file: what makes the key, the hash
/// function in it where it is worth a word of its own, and the cipher.
struct Protection {
    derivation: Option<Family>,
    hash: Option<AlgorithmSpec>,
    cipher: Outcome,
}

/// "Any PKCS#5 v1.5 or PKCS#12 PBE algorithm name can be used", or the name
/// of a cipher, which is taken with PBKDF2. `None` for `NONE`.
fn protection(name: &str) -> Option<Protection> {
    let lower = name.to_ascii_lowercase();
    if lower == "none" {
        return None;
    }
    if let Some(rest) = lower.strip_prefix("pbe-") {
        let (hash, cipher) = rest.split_once('-')?;
        let (cipher, of_pkcs12) = match cipher {
            "3des" | "2des" => ("3DES-CBC", true),
            "rc4-128" => ("RC4-128", true),
            "rc4-40" => ("RC4-40", true),
            "rc2-128" => ("RC2-128-CBC", true),
            "rc2-40" => ("RC2-40-CBC", true),
            "rc2-64" => ("RC2-64-CBC", false),
            "des" => ("DES-CBC", false),
            _ => return None,
        };
        let family = if of_pkcs12 {
            Family::Pkcs12Kdf
        } else {
            Family::Pbkdf1
        };
        return Some(Protection {
            derivation: Some(family),
            hash: names::parse(hash).filter(|_| !of_pkcs12),
            cipher: names::parse(cipher).map_or(Outcome::Nothing, Outcome::Known),
        });
    }
    let cipher = match algorithm_of_openssl(&lower) {
        Some(spec) => Outcome::Known(spec),
        None => named(name),
    };
    let derivation = matches!(cipher, Outcome::Known(_)).then_some(Family::Pbkdf2);
    Some(Protection {
        derivation,
        hash: None,
        cipher,
    })
}

/// RSA with the padding that a command of `openssl` names or has by itself
/// (openssl-rsautl(1), openssl-pkeyutl(1)). `hash` is that of OAEP.
fn rsa_with(padding: &str, what: &str, hash: Option<&str>) -> (Outcome, Option<Function>) {
    let (does, encrypts) = match what {
        "encrypt" => (Function::Encrypt, true),
        "decrypt" => (Function::Decrypt, true),
        "verify" | "verifyrecover" => (Function::Verify, false),
        _ => (Function::Sign, false),
    };
    let rsa = AlgorithmSpec::new(Family::Rsa);
    let outcome = match padding {
        "pkcs1" if encrypts => Outcome::Known(rsa.scheme(RsaScheme::Pkcs1v15Encryption)),
        "pkcs1" => Outcome::Known(rsa.scheme(RsaScheme::Pkcs1v15Signature)),
        "oaep" => {
            let hash = hash.and_then(names::digest);
            Outcome::Known(rsa.scheme(RsaScheme::Oaep).maybe_digest(hash))
        }
        "pss" => Outcome::Known(rsa.scheme(RsaScheme::Pss)),
        "none" => Outcome::Known(rsa.scheme(RsaScheme::NoPadding)),
        padding if is_open(padding) => Outcome::AtRunTime,
        // `x931`, and `ssl` of old versions
        _ => Outcome::Known(rsa),
    };
    (outcome, Some(does))
}

impl Code<'_> {
    /// `ssh-keygen -t rsa -b 1024`, `ssh-keygen -trsa -b1024`, and
    /// `ssh-keygen -l -E md5`: `-E` "Specifies the hash algorithm used when
    /// displaying key fingerprints. Valid options are: md5 and sha256"
    /// (ssh-keygen(1)).
    pub(super) fn ssh_keygen(&mut self, at: usize, arguments: &[&str]) {
        let (mut kind, mut size, mut print) = (None, None, None);
        let mut makes_a_key = true;
        let mut words = arguments.iter();
        while let Some(word) = words.next() {
            let Some(letters) = word.strip_prefix('-') else {
                continue;
            };
            for (n, letter) in letters.char_indices() {
                makes_a_key &= !MAKE_NO_KEY.contains(letter);
                if FLAGS_OF_SSH_KEYGEN.contains(letter) {
                    continue;
                }
                // "The text following in the same element, or the next one"
                let behind = letters.get(n + letter.len_utf8()..).unwrap_or_default();
                let value = if behind.is_empty() {
                    words.next().copied()
                } else {
                    Some(behind)
                };
                match letter {
                    't' => kind = value,
                    'b' => size = value.and_then(number),
                    'E' => print = value,
                    _ => {}
                }
                break;
            }
        }
        let print = print.and_then(|hash| match hash {
            hash if is_open(hash) => Some(Outcome::AtRunTime),
            "md5" | "MD5" | "sha256" | "SHA256" => names::parse(hash).map(Outcome::Known),
            _ => None,
        });
        if let Some(print) = print {
            let what = Some(Function::Digest);
            self.settle(at, print, what, "ssh-keygen -E".to_string());
        }
        let Some(kind) = kind.filter(|_| makes_a_key) else {
            return;
        };
        // The kinds: rsa1, rsa, dsa, ecdsa, ed25519 and those with `-sk`.
        let of_version_1 = kind.eq_ignore_ascii_case("rsa1");
        let kind = if of_version_1 {
            "rsa"
        } else {
            kind.trim_end_matches("-sk")
        };
        let on_curve = size
            .filter(|_| kind.eq_ignore_ascii_case("ecdsa"))
            .and_then(|size| names::parse(&format!("ECDSA-P-{size}")));
        let outcome = match on_curve.or_else(|| names::parse(kind)) {
            Some(mut spec) => {
                let sized = matches!(spec.family, Family::Rsa | Family::Dsa);
                if let (Some(size), None, true) = (size, spec.key_bits, sized) {
                    spec = spec.bits(size);
                }
                Outcome::Known(spec)
            }
            None => Outcome::AtRunTime,
        };
        let before = self.finds.len();
        let what = Some(Function::Keygen);
        self.settle(at, outcome, what, "ssh-keygen".to_string());
        if let Some(find) = self.finds.get_mut(before).filter(|_| of_version_1) {
            find.note = Some(OF_SSH_1.to_string());
        }
    }

    /// A cipher in an option whose name is in a variable: `genrsa -$CIPHER`.
    pub(super) fn open_cipher(&mut self, at: usize, command: &str, rest: &[&str]) {
        let options = Options(rest);
        let none_named = !rest
            .iter()
            .filter_map(|word| option_of(word))
            .any(|option| algorithm_of_openssl(option).is_some());
        if none_named && matches!(options.algorithm(false), Outcome::AtRunTime) {
            self.settle(at, Outcome::AtRunTime, None, format!("openssl {command}"));
        }
    }

    /// The commands of `openssl` that sign, make a key or protect one.
    /// Whether `command` is one of them.
    pub(super) fn openssl_with_options(&mut self, at: usize, command: &str, rest: &[&str]) -> bool {
        let options = Options(rest);
        let symbol = || format!("openssl {command}");
        let mut found: Vec<(Outcome, Option<Function>)> = Vec::new();
        let keygen = Some(Function::Keygen);
        let sign = Some(Function::Sign);
        let digest = |name: &str| match names::digest(name) {
            Some(hash) => Outcome::Known(hash.spec()),
            None if is_open(name) => Outcome::AtRunTime,
            None => Outcome::Nothing,
        };
        match command {
            "dgst" => found.push((options.algorithm(true), what_a_hash_does(rest))),
            "req" => {
                let makes = options.last(&["key"]).is_none();
                if let Some(asked) = options.value("newkey").filter(|_| makes) {
                    found.push((options.key(asked), keygen));
                }
                // `-CA` and `-x509` make a certificate.
                let signs = options.has(&["new", "newkey", "x509", "x509v1", "CA", "key"]);
                let hash = options.algorithm(true);
                match hash {
                    hash if signs => found.push((hash, sign)),
                    Outcome::Known(hash) => {
                        found.push((Outcome::Known(hash), Some(Function::Digest)))
                    }
                    _ => {}
                }
                if let Some(cipher) = options.value("cipher") {
                    if let Some(cipher) = protection(cipher) {
                        found.push((cipher.cipher, None));
                    }
                }
            }
            "x509" => {
                // The digest is that of the signature, where one is made.
                let signs = options.has(&["CA", "key", "signkey"]);
                match options.algorithm(true) {
                    hash if signs => found.push((hash, sign)),
                    Outcome::Known(hash) => {
                        found.push((Outcome::Known(hash), Some(Function::Digest)))
                    }
                    _ => {}
                }
            }
            "ca" => found.extend(options.value("md").map(|md| (digest(md), sign))),
            "cms" | "smime" => {
                let what = if options.has(&["sign", "resign"]) {
                    sign
                } else if options.has(&["digest_create"]) {
                    Some(Function::Digest)
                } else {
                    None
                };
                if let Some(md) = options.value("md").filter(|_| what.is_some()) {
                    found.push((digest(md), what));
                }
                found.push((options.algorithm(false), None));
            }
            "rsautl" => {
                let what = options.last(&["sign", "verify", "encrypt", "decrypt"]);
                let padding = match options.last(&["pkcs", "oaep", "x931", "raw", "ssl"]) {
                    Some("oaep") => "oaep",
                    Some("raw") => "none",
                    // "PKCS#1 v1.5 (the default)"
                    Some("pkcs") | None => "pkcs1",
                    Some(other) => other,
                };
                // "verify" is what it does when nothing else is asked.
                found.push(rsa_with(padding, what.unwrap_or("verify"), None));
            }
            "pkeyutl" => {
                // The command names no algorithm: that is in the key. Only RSA
                // has a padding.
                if let Some(padding) = options.of_key(&["rsa_padding_mode"]) {
                    let uses = ["sign", "verify", "verifyrecover", "encrypt", "decrypt"];
                    let what = options.last(&uses);
                    let hash = options.of_key(&["rsa_oaep_md"]);
                    found.push(rsa_with(padding, what.unwrap_or("sign"), hash));
                }
                let hash = options
                    .value("digest")
                    .or_else(|| options.of_key(&["digest"]));
                // "sign" is what it does when nothing else is asked.
                let others = ["encrypt", "decrypt", "derive", "kdf", "encap", "decap"];
                let what = if options.has(&["verify", "verifyrecover"]) {
                    Some(Function::Verify)
                } else {
                    sign
                };
                if let Some(hash) = hash.filter(|_| !options.has(&others)) {
                    found.push((digest(hash), what));
                }
            }
            "genpkey" => {
                if let Some(asked) = options.value("algorithm") {
                    found.push((options.key(asked), keygen));
                }
                found.push((options.algorithm(false), None));
            }
            "rsa" | "dsa" | "ec" => found.push((options.algorithm(false), None)),
            "pkcs8" => self.pkcs8_of_openssl(at, &options),
            "pkcs12" if options.has(&["export"]) => self.pkcs12_of_openssl(at, &options),
            // It reads an old file, and encrypts the key that it writes.
            "pkcs12" => found.push((options.algorithm(false), None)),
            _ => return false,
        }
        for (outcome, what) in found {
            let what = what.or_else(|| match &outcome {
                Outcome::Known(spec) => functions_of(spec),
                _ => None,
            });
            self.settle(at, outcome, what, symbol());
        }
        true
    }

    /// What a password does with a key: the cipher, the hash function of an
    /// old way, and the rounds where the command says them.
    fn protected(&mut self, at: usize, command: &str, by: Protection) {
        let symbol = format!("openssl {command}");
        if let Some(hash) = by.hash {
            self.add(at, hash, Some(Function::Keyderive), symbol.clone(), false);
        }
        self.settle(at, by.cipher, None, symbol);
    }

    fn derived(&mut self, at: usize, command: &str, spec: AlgorithmSpec, rounds: Option<u32>) {
        let what = Some(Function::Keyderive);
        let find = self.add_and_tell(at, spec, what, format!("openssl {command}"));
        if let (Some(find), Some(rounds)) = (find, rounds) {
            find.repeats(rounds);
        }
    }

    /// `openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithSHA256`.
    fn pkcs8_of_openssl(&mut self, at: usize, options: &Options<'_>) {
        if !options.has(&["topk8"]) || options.has(&["nocrypt"]) {
            return;
        }
        let rounds = match options.last(&["iter", "noiter"]) {
            Some("iter") => options.value("iter").and_then(number),
            Some(_) => Some(1),
            None => None,
        };
        let by_scrypt = options.has(&["scrypt"]);
        let (cipher, prf) = (options.value("v2"), options.value("v2prf"));
        if let Some(old) = options.value("v1") {
            // With a cipher of version 2 beside it, that one counts.
            if cipher.is_none() && !by_scrypt {
                let Some(by) = protection(old) else {
                    return;
                };
                let derivation = by.derivation.filter(|_| rounds.is_some());
                self.protected(at, "pkcs8", by);
                if let Some(family) = derivation {
                    self.derived(at, "pkcs8", AlgorithmSpec::new(family), rounds);
                }
                return;
            }
        }
        if let Some(by) = cipher.and_then(protection) {
            self.protected(at, "pkcs8", by);
        }
        if by_scrypt {
            self.derived(at, "pkcs8", AlgorithmSpec::new(Family::Scrypt), None);
        } else if prf.is_some() || rounds.is_some() {
            let hash = prf.and_then(|prf| {
                let hash = prf.get("hmacWith".len()..)?;
                names::digest(hash)
            });
            let spec = hash
                .and_then(|hash| names::parse(&format!("PBKDF2-HMAC-{}", hash.spec().name())))
                .unwrap_or_else(|| AlgorithmSpec::new(Family::Pbkdf2));
            self.derived(at, "pkcs8", spec, rounds);
        }
    }

    /// `openssl pkcs12 -export`: the certificates, the key and the code over
    /// both. What a command leaves to OpenSSL depends on its version, but for
    /// `-legacy`.
    fn pkcs12_of_openssl(&mut self, at: usize, options: &Options<'_>) {
        const OLD: &str = "PBE-SHA1-3DES";
        let legacy = options.has(&["legacy"]);
        let certificates = match options.last(&["certpbe", "descert", "nomac"]) {
            Some("certpbe") => options.value("certpbe"),
            Some("descert") => Some(OLD),
            Some(_) => Some("NONE"),
            None => legacy.then_some("PBE-SHA1-RC2-40"),
        }
        .filter(|_| !options.has(&["nocerts"]));
        let key = options
            .value("keypbe")
            .or(legacy.then_some(OLD))
            .filter(|_| !options.has(&["nokeys", "jdktrust"]));
        let rounds = |one: &str| match options.last(&["iter", one]) {
            Some("iter") => options.value("iter").and_then(number),
            Some(_) => Some(1),
            None => None,
        };
        let (of_encryption, of_mac) = (rounds("noiter"), rounds("nomaciter"));

        let mut derived: Vec<(AlgorithmSpec, u32)> = Vec::new();
        let mut shown = BTreeSet::new();
        for name in [certificates, key].into_iter().flatten() {
            if !shown.insert(name) {
                continue;
            }
            let Some(by) = protection(name) else {
                continue;
            };
            if let (Some(family), Some(rounds)) = (by.derivation, of_encryption) {
                derived.push((AlgorithmSpec::new(family), rounds));
            }
            self.protected(at, "pkcs12", by);
        }
        if !options.has(&["nomac"]) {
            let hash = options.value("macalg").or(legacy.then_some("sha1"));
            let mac = hash.map(|hash| match names::digest(hash) {
                Some(hash) => named(&format!("HMAC-{}", hash.spec().name())),
                None => named(hash),
            });
            if let Some(mac) = mac {
                self.settle(at, mac, Some(Function::Tag), "openssl pkcs12".to_string());
            }
            if let Some(rounds) = of_mac {
                let family = if options.has(&["pbmac1_pbkdf2"]) {
                    Family::Pbkdf2
                } else {
                    Family::Pkcs12Kdf
                };
                derived.push((AlgorithmSpec::new(family), rounds));
            }
        }
        // Which function takes the rounds is not said where OpenSSL chooses.
        if let Some(rounds) = of_encryption.filter(|rounds| *rounds < FEW) {
            if !derived.iter().any(|(_, other)| *other == rounds) {
                derived.push((AlgorithmSpec::unknown(UNNAMED_DERIVATION), rounds));
            }
        }
        let mut told: Vec<(AlgorithmSpec, u32)> = Vec::new();
        for one in derived {
            if !told.contains(&one) {
                self.derived(at, "pkcs12", one.0.clone(), Some(one.1));
                told.push(one);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::model::{AssetKind, Family, Function};
    use crate::readers::code::tests::{finds, scanned, NOW};
    use crate::readers::code::Language;
    use crate::scan::ScanOptions;

    const OPEN: &str = "Unknown (chosen at run time)";

    /// The names that a script gives, without the lines.
    fn of(text: &str) -> Vec<String> {
        finds(Language::Shell, text)
            .into_iter()
            .map(|one| one.split('@').next().unwrap_or_default().to_string())
            .collect()
    }

    fn check(cases: &[(&str, &[&str])]) {
        let wrong: Vec<_> = cases
            .iter()
            .map(|(text, want)| (text, want, of(text)))
            .filter(|(_, want, got)| got != *want)
            .collect();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    #[test]
    fn a_variable_with_one_value_is_followed() {
        check(&[
            (
                "BITS=1024; ALG=sha1\nopenssl req -x509 -newkey rsa:$BITS -$ALG\n",
                &["RSA-1024", "SHA-1"],
            ),
            (
                "KEY_BITS=1024\nopenssl genrsa -out k $KEY_BITS\n",
                &["RSA-1024"],
            ),
            ("export HASH='md5'\nopenssl dgst -\"${HASH}\" f\n", &["MD5"]),
            ("local -r C=des3\nopenssl enc -$C -in f\n", &["3DES-CBC"]),
            ("K=RSA\nopenssl genpkey -algorithm \"$K\"\n", &["RSA"]),
            ("HASH=md5\nopenssl $HASH file\n", &["MD5"]),
            (
                "K=RSA\nkeytool -genkeypair -keyalg $K -keysize 1024\n",
                &["RSA-1024"],
            ),
            ("C=3DES\ngpg --cipher-algo $C -c f\n", &["3DES"]),
            ("K=dsa\nssh-keygen -t ${K:-rsa}\n", &["DSA"]),
            ("A=1; B=\"${A}024\"\nopenssl genrsa $B\n", &["RSA-1024"]),
            (
                "O=\"-newkey rsa:1024 -md5\"\nopenssl req -x509 $O\n",
                &["RSA-1024", "MD5"],
            ),
            (
                "SSL=/usr/bin/openssl\n\"$SSL\" version\n$SSL dgst -md5 f\n",
                &["MD5"],
            ),
            // The same value again, and one inside a command of its own
            ("H=md5\nH=md5\nX=$(openssl dgst -$H f)\n", &["MD5"]),
            // Cut off half way
            ("H=md5\nopenssl dgst -$H", &["MD5"]),
        ]);
    }

    #[test]
    fn a_variable_that_is_not_settled_stays_open() {
        for before in [
            "",
            "# H=md5\n",
            "H=md5\nH=sha1\n",
            "H=md5\nH+=x\n",
            "H=$1\n",
            "H=md5\nread -r H\n",
            "for H in md5 sha1; do\n",
            "H=md5 ./other\n",
            "[ -z \"$H\" ] && H=md5\n",
            "if [ -z \"${H}\" ]; then H=md5; fi\n",
            ": ${H:=md5}\n",
            "H=(md5 sha1)\n",
            "H=$H\n",
            "H=$(cat file)\n",
            "echo H=md5\n",
        ] {
            let text = format!("{before}openssl dgst -$H f\n");
            assert_eq!(of(&text), [OPEN], "{text}");
        }
        check(&[
            ("openssl req -new -newkey rsa:$1 -$2\n", &["RSA", OPEN]),
            (
                "openssl genrsa $1\nkeytool -keyalg RSA -keysize $2\n",
                &["RSA", "RSA"],
            ),
            ("openssl enc -$C -in f\n", &[OPEN]),
            ("keytool -genkey -keyalg $K\n", &[OPEN]),
            ("gpg --digest-algo $K -c f\n", &[OPEN]),
            // A value in single quotes is no variable, and a file is no hash.
            (
                "H=md5\necho '$H'; openssl dgst -sha256 \"$F\"\n",
                &["SHA-256"],
            ),
        ]);
    }

    #[test]
    fn a_value_that_names_itself_many_times_ends() {
        let mut text = String::from("A0=\n");
        for n in 1..40 {
            let before = format!("$A{}", n - 1).repeat(40);
            text.push_str(&format!("A{n}={before}\n"));
        }
        text.push_str(&"openssl dgst -$A39 -$A4\n".repeat(200));
        assert_eq!(of(&text).len(), 200);
    }

    #[test]
    fn a_command_goes_on_behind_what_is_put_into_it() {
        check(&[
            (
                "openssl req -subj \"/CN=$(hostname -f)\" -newkey rsa:1024 -sha1\n",
                &["RSA-1024", "SHA-1"],
            ),
            (
                "openssl req -x509 -days $((365 * 10)) -newkey rsa:1024 -md5\n",
                &["RSA-1024", "MD5"],
            ),
            (
                "openssl req -newkey ec:<(openssl ecparam -name secp384r1) -sha1 2>/dev/null\n",
                &["EC", "SHA-1", "EC-P-384"],
            ),
            (
                "openssl enc -in `mktemp` -des3; echo -aes-128-cbc\n",
                &["3DES-CBC"],
            ),
            (
                "openssl md5 f & echo -des3 | openssl sha1\n",
                &["MD5", "SHA-1"],
            ),
        ]);
    }

    #[test]
    fn keys_of_ssh() {
        check(&[
            ("ssh-keygen -t rsa1 -b 2048\n", &["RSA-2048"]),
            ("ssh-keygen -trsa -b1024 -f k\n", &["RSA-1024"]),
            ("ssh-keygen -qt dsa\n", &["DSA"]),
            ("ssh-keygen -t dsa -t ed25519 -C '-t rsa'\n", &["Ed25519"]),
            ("ssh-keygen -b 256 -t ecdsa-sk\n", &["ECDSA-P-256"]),
            ("# ssh-keygen -t rsa1\nssh-keygen -l -f k\n", &[]),
            // Each of these works on a key or a file that is there.
            ("ssh-keygen -l -t rsa1 -f k\n", &[]),
            ("ssh-keygen -l -E md5 -f k\n", &["MD5"]),
            ("ssh-keygen -lE md5 -f k\n", &["MD5"]),
            ("ssh-keygen -lf k -Emd5\n", &["MD5"]),
            ("ssh-keygen -lf k -E sha256\n", &["SHA-256"]),
            ("ssh-keygen -lf k\n", &[]),
            ("ssh-keygen -l -E\n", &[]),
            ("# ssh-keygen -l -E md5 -f k\n", &[]),
            ("ssh-keygen -t ed25519 -E md5 -f k\n", &["MD5", "Ed25519"]),
            ("ssh-keygen -t dsa -y -f k\n", &[]),
            ("ssh-keygen -pt dsa -f k\n", &[]),
            ("ssh-keygen -t rsa1 -F host\n", &[]),
            (
                "ssh-keygen -e -t dsa -f k\nssh-keygen -t dsa -f k\n",
                &["DSA"],
            ),
        ]);
        let of_version = |kind: &str| {
            let text = format!("ssh-keygen -t {kind} -b 2048\n");
            let inventory = scanned(&[("a.sh", text)], &ScanOptions::at(NOW));
            let asset = inventory.assets().next().unwrap().clone();
            let context = asset.occurrences[0].context.clone().unwrap_or_default();
            let said = context.contains("version 1 of the SSH protocol");
            assert_eq!(said, asset.properties.contains_key("ssh.protocolVersion"));
            // The size is one that nothing else is said of.
            let rules: Vec<&str> = inventory.findings.iter().map(|f| f.rule).collect();
            assert_eq!(said, rules.contains(&"weak/protocol-version"), "{rules:?}");
            said
        };
        assert!(of_version("rsa1"));
        assert!(!of_version("rsa"));
    }

    #[test]
    fn keys_of_openssl() {
        check(&[
            ("openssl req -newkey 1024 -nodes\n", &["RSA-1024"]),
            (
                "openssl req -newkey rsa -pkeyopt rsa_keygen_bits:1024\n",
                &["RSA-1024"],
            ),
            (
                "openssl req -newkey ec -pkeyopt ec_paramgen_curve:secp256k1\n",
                &["EC-secp256k1"],
            ),
            ("openssl req -newkey ed25519\n", &["Ed25519"]),
            (
                "openssl req -newkey rsa:4096 -newkey rsa:1024\n",
                &["RSA-1024"],
            ),
            // The key is there already, or its kind is in a file.
            ("openssl req -key k -newkey rsa:1024\n", &[]),
            ("openssl req -newkey param:p.pem\n", &[]),
            ("openssl req -newkey dsa:1024\n", &["DSA"]),
            (
                "openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256\n",
                &["EC-P-256"],
            ),
            (
                "openssl genpkey -algorithm RSA -des3 -pkeyopt rsa_keygen_bits:1024\n",
                &["RSA-1024", "3DES-CBC"],
            ),
            ("openssl rsa -aes256 -des3 -in k\n", &["3DES-CBC"]),
        ]);
    }

    /// What a scan says of one line: names, functions and rules.
    fn judged(line: &str) -> (Vec<String>, Vec<String>) {
        let mut inventory = scanned(&[("a.sh", format!("{line}\n"))], &ScanOptions::at(NOW));
        crate::assess::assess(&mut inventory);
        let assets = inventory.assets();
        let mut names: Vec<_> = assets.map(|asset| asset.name.clone()).collect();
        names.sort();
        let findings = inventory.findings.iter();
        let mut rules: Vec<_> = findings
            .map(|found| format!("{} {:?}", found.rule, found.severity))
            .collect();
        rules.sort();
        (names, rules)
    }

    #[test]
    fn a_hash_that_signs_is_judged_as_one() {
        let (_, plain) = judged("openssl dgst -md5 f");
        for line in [
            "openssl dgst -md5 -sign k.pem f",
            "openssl dgst -sha256 -md5 -verify p.pem f",
            "openssl md5 -sign k.pem f",
            "openssl req -new -key k.pem -md5",
            "openssl x509 -req -md5 -CA c.pem -in r",
            "openssl x509 -signkey k -md5 -fingerprint",
            "openssl ca -md md5 -in r",
            "openssl cms -sign -md md5",
            "openssl smime -sign -md md5",
            "openssl pkeyutl -sign -rawin -digest md5",
            "openssl pkeyutl -verify -pkeyopt digest:md5",
        ] {
            let (names, rules) = judged(line);
            assert_eq!(names, ["MD5"], "{line}");
            assert!(
                rules.iter().any(|rule| rule.contains("Critical")),
                "{line}: {rules:?}"
            );
        }
        for line in [
            "openssl x509 -noout -fingerprint -md5",
            "openssl req -in r -noout -md5",
        ] {
            assert_eq!(
                judged(line),
                (vec!["MD5".to_string()], plain.clone()),
                "{line}"
            );
        }
        check(&[
            (
                "openssl dgst -sha1 -mac HMAC -macopt key:x f\n",
                &["HMAC-SHA-1"],
            ),
            ("openssl dgst -sha1 -hmac x f\n", &["HMAC-SHA-1"]),
            ("openssl cms -verify -md md5\n", &[]),
            ("openssl cms -encrypt -aes-128-cbc -des3\n", &["3DES-CBC"]),
            ("openssl pkeyutl -encrypt -pkeyopt digest:md5\n", &[]),
            // What pads and what the key is stands in the key, but for RSA.
            ("openssl pkeyutl -encrypt -inkey k -in a\n", &[]),
            (
                "openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:oaep\n",
                &["RSA-OAEP"],
            ),
            (
                "openssl pkeyutl -decrypt -pkeyopt rsa_padding_mode:oaep \\\n  \
                 -pkeyopt rsa_oaep_md:sha256\n",
                &["RSA-OAEP-SHA-256"],
            ),
            (
                "openssl pkeyutl -sign -pkeyopt rsa_padding_mode:pss -pkeyopt digest:sha256\n",
                &["RSA-PSS", "SHA-256"],
            ),
            (
                "openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:$P\n",
                &[OPEN],
            ),
            ("openssl ca -md $X\n", &[OPEN]),
        ]);
    }

    /// openssl-rsautl(1): "The padding to use: PKCS#1 v1.5 (the default),
    /// PKCS#1 OAEP, ANSI X9.31, or no padding, respectively."
    #[test]
    fn rsa_by_command_has_its_padding() {
        const OLD: &str = "weak/rsa-encryption-padding";
        const NONE: &str = "weak/rsa-without-padding";
        for (line, name, rule) in [
            ("openssl rsautl -encrypt -inkey k -pubin", "RSA", Some(OLD)),
            ("openssl rsautl -decrypt -inkey k", "RSA", Some(OLD)),
            ("openssl rsautl -encrypt -oaep -inkey k", "RSA-OAEP", None),
            ("openssl rsautl -encrypt -raw -inkey k", "RSA", Some(NONE)),
            ("openssl rsautl -sign -inkey k", "RSA", None),
            ("openssl rsautl -inkey k", "RSA", None),
            ("openssl rsautl -sign -x931 -inkey k", "RSA", None),
            (
                "openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:pkcs1",
                "RSA",
                Some(OLD),
            ),
            (
                "openssl pkeyutl -encrypt -pkeyopt rsa_padding_mode:none",
                "RSA",
                Some(NONE),
            ),
        ] {
            let (names, rules) = judged(line);
            assert!(
                names.len() == 1 && names[0].starts_with(name),
                "{line}: {names:?}"
            );
            for one in [OLD, NONE] {
                let said = rules.iter().any(|said| said.starts_with(one));
                assert_eq!(said, rule == Some(one), "{line}: {rules:?}");
            }
        }
        assert_eq!(judged("# openssl rsautl -encrypt -inkey k").0.len(), 0);
        // "sign" is what pkeyutl does when nothing else is asked, and rsautl
        // verifies then (`rsautl.c`: `rsa_mode = RSA_VERIFY`).
        for (command, does) in [
            ("pkeyutl", Function::Sign),
            ("pkeyutl -sign", Function::Sign),
            ("pkeyutl -verify", Function::Verify),
            ("pkeyutl -verifyrecover", Function::Verify),
            ("pkeyutl -encrypt", Function::Encrypt),
            ("rsautl", Function::Verify),
            ("rsautl -sign", Function::Sign),
            ("rsautl -decrypt", Function::Decrypt),
        ] {
            let text = format!("openssl {command} -inkey k -pkeyopt rsa_padding_mode:pkcs1\n");
            let inventory = scanned(&[("a.sh", text)], &ScanOptions::at(NOW));
            let used = inventory.assets().find_map(|asset| match &asset.kind {
                AssetKind::Algorithm(used) => Some(used),
                _ => None,
            });
            let used = used.unwrap();
            assert_eq!(used.spec.family, Family::Rsa, "{command}");
            let shown: Vec<_> = used.functions.iter().copied().collect();
            assert_eq!(shown, [does], "{command}");
        }
    }

    #[test]
    fn files_of_pkcs12_and_pkcs8() {
        check(&[
            (
                "openssl pkcs12 -export -legacy -in c\n",
                &["RC2-40-CBC", "3DES-CBC", "HMAC-SHA-1"],
            ),
            // It reads an old file and writes none.
            ("openssl pkcs12 -legacy -in c -nodes\n", &[]),
            (
                "openssl pkcs12 -export -certpbe PBE-SHA1-3DES -keypbe PBE-SHA1-RC2-40 -macalg sha1\n",
                &["3DES-CBC", "RC2-40-CBC", "HMAC-SHA-1"],
            ),
            ("openssl pkcs12 -export -descert\n", &["3DES-CBC"]),
            ("openssl pkcs12 -export -descert -certpbe NONE\n", &[]),
            ("openssl pkcs12 -export -certpbe NONE -keypbe NONE -nomac\n", &[]),
            ("openssl pkcs12 -export -keypbe PBE-SHA1-RC4-128\n", &["RC4-128"]),
            ("openssl pkcs12 -export -keypbe $P\n", &[OPEN]),
            (
                "openssl pkcs12 -export -keypbe AES-256-CBC -certpbe AES-256-CBC\n",
                &["AES-256-CBC"],
            ),
            ("openssl pkcs8 -topk8 -v1 PBE-MD5-DES\n", &["MD5", "DES-CBC"]),
            ("openssl pkcs8 -topk8 -v2 des3\n", &["3DES-CBC"]),
            (
                "openssl pkcs8 -topk8 -v2 aes-256-cbc -v2prf hmacWithMD5 -iter 1\n",
                &["AES-256-CBC", "PBKDF2-MD5"],
            ),
            ("openssl pkcs8 -topk8 -nocrypt -v2 des3\n", &[]),
            ("openssl pkcs8 -v2 des3 -in k\n", &[]),
        ]);
        let few = "protection/low-iteration-count";
        for (line, want) in [
            ("openssl pkcs12 -export -noiter -nomaciter", true),
            ("openssl pkcs12 -export -noiter", true),
            ("openssl pkcs12 -export -iter 1", true),
            ("openssl pkcs12 -export -iter 1 -iter 100000", false),
            ("openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 1", true),
            ("openssl pkcs8 -topk8 -v1 PBE-MD5-DES -noiter", true),
            ("openssl pkcs8 -topk8 -v2 aes-256-cbc -iter 600000", false),
        ] {
            let (names, rules) = judged(line);
            let said = rules.iter().any(|rule| rule.starts_with(few));
            assert_eq!(said, want, "{line}: {names:?} {rules:?}");
        }
    }
}
