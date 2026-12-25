//! The commands of the program `openssl` that lock data under a passphrase,
//! derive a key or make a code under a key: `enc`, `kdf`, `mac`, and `dgst`
//! with a key.
//!
//! Sources: openssl-enc(1), openssl-dgst(1), openssl-mac(1), openssl-kdf(1),
//! EVP_KDF-PBKDF2(7), EVP_KDF-SCRYPT(7) and EVP_KDF-ARGON2(7) of OpenSSL 3.5;
//! `apps/enc.c` of OpenSSL 1.1.1 to 3.5 and `apps/lib/opt.c` for the forms an
//! option may have; `providers/implementations/kdfs/pbkdf2.c` of OpenSSL 3.0
//! to 3.5 for what PBKDF2 does when it is told nothing else.

use super::commands::is_open;
use super::{algorithm_of_openssl, names, Code, Find, Outcome};
use crate::model::{AlgorithmSpec, Class, Family, Function, HashAlg};

/// The options of `openssl enc` that have a value behind them.
const OF_ENC: &[&str] = &[
    "K",
    "S",
    "bufsize",
    "engine",
    "in",
    "iter",
    "iv",
    "k",
    "kfile",
    "md",
    "out",
    "pass",
    "propquery",
    "provider",
    "provider-path",
    "provparam",
    "rand",
    "saltlen",
    "skeymgmt",
    "skeyopt",
    "skeyuri",
    "storepass",
    "writerand",
];

/// The same for `openssl dgst`.
const OF_DGST: &[&str] = &[
    "engine",
    "hmac",
    "hmac-env",
    "keyform",
    "mac",
    "macopt",
    "out",
    "passin",
    "propquery",
    "provider",
    "provider-path",
    "provparam",
    "prverify",
    "rand",
    "sign",
    "signature",
    "sigopt",
    "verify",
    "writerand",
    "xoflen",
];

/// The same for `openssl kdf` and `openssl mac`.
const OF_KDF: &[&str] = &[
    "cipher",
    "digest",
    "in",
    "kdfopt",
    "keylen",
    "mac",
    "macopt",
    "out",
    "propquery",
    "provider",
    "provider-path",
    "provparam",
];

/// The rounds of `openssl enc -pbkdf2` where no option names them.
/// openssl-enc(1): "Use PBKDF2 algorithm with a default iteration count of
/// 10000 unless otherwise specified by the -iter command line option".
const ROUNDS_OF_ENC: u32 = 10_000;

/// The same for `openssl kdf`. EVP_KDF-PBKDF2(7), "iter": "This parameter has
/// a default value of 2048".
const ROUNDS_OF_KDF: u32 = 2_048;

/// The functions of `openssl kdf` that the tables of this tool have no entry
/// for: they are named by the hash, the cipher or the code that they rest on.
const OTHER_FUNCTIONS: &[&str] = &[
    "HMAC-DRBG-KDF",
    "KBKDF",
    "KRB5KDF",
    "PVKKDF",
    "SSHKDF",
    "SSKDF",
    "TLS1-PRF",
    "X942KDF",
    "X942KDF-ASN1",
    "X942KDF-CONCAT",
    "X963KDF",
];

/// The words for a function whose name says nothing to this tool. The name is
/// not shown: in a command that is cut off, a password may stand in its place.
const NOT_KNOWN: &str = "function of openssl not recognised";

/// The words behind a command of `openssl` as the program takes them: an
/// option begins with one dash or with two, and its value stands behind it as
/// a word of its own or behind an equal sign.
pub(super) fn words_of_openssl<'t>(words: &[&'t str]) -> Vec<&'t str> {
    let mut taken = Vec::with_capacity(words.len());
    for word in words.iter().copied() {
        let word = word
            .strip_prefix('-')
            .filter(|rest| rest.len() > 1 && rest.starts_with('-'))
            .unwrap_or(word);
        let parted = word
            .split_once('=')
            .filter(|(name, _)| name.len() > 1 && name.starts_with('-'));
        if let Some((name, value)) = parted {
            taken.extend([name, value]);
        } else {
            taken.push(word);
        }
    }
    taken
}

/// A count of rounds, with 0x in front for one in hexadecimal. `octal`:
/// whether a zero in front makes it one of base 8, as strtol(3) has it.
fn count(text: &str, octal: bool) -> Option<u32> {
    let text = text.trim();
    let hexadecimal = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X"));
    let number = match hexadecimal {
        Some(digits) => u32::from_str_radix(digits, 16),
        None if octal && text.starts_with('0') => u32::from_str_radix(text, 8),
        None => text.parse(),
    };
    number.ok().filter(|number| *number > 0)
}

/// The rounds that a function runs when no option names them.
fn repeats_by_default(find: &mut Find, rounds: u32) {
    find.repeats(rounds);
    find.note = Some(format!("{rounds} iterations by default"));
}

/// What the options of `openssl kdf` and `openssl mac` say. Of a value that
/// is given twice the first one counts.
#[derive(Debug, Default)]
struct Options<'t> {
    /// The function, which is the last word
    name: Option<&'t str>,
    digest: Option<&'t str>,
    cipher: Option<&'t str>,
    code: Option<&'t str>,
    rounds: Option<&'t str>,
    /// `n`, `r` and `p` of scrypt, `memcost` and `lanes` of Argon2
    costs: [Option<&'t str>; 5],
}

impl<'t> Options<'t> {
    fn of(words: &[&'t str]) -> Self {
        let mut options = Self::default();
        let mut words = words.iter().copied();
        while let Some(word) = words.next() {
            let Some(option) = word.strip_prefix('-') else {
                options.name = Some(word);
                continue;
            };
            if !OF_KDF.contains(&option) {
                continue;
            }
            let Some(value) = words.next() else {
                break;
            };
            let (kind, value) = match option {
                "kdfopt" | "macopt" => value.split_once(':').unwrap_or_default(),
                _ => (option, value),
            };
            let [n, r, p, memory, lanes] = &mut options.costs;
            let place = match kind {
                "digest" => &mut options.digest,
                "cipher" => &mut options.cipher,
                "mac" => &mut options.code,
                "iter" => &mut options.rounds,
                "n" => n,
                "r" => r,
                "p" => p,
                "memcost" => memory,
                "lanes" => lanes,
                _ => continue,
            };
            place.get_or_insert(value);
        }
        options
    }

    /// The hash that is named, and whether a variable holds its name.
    fn hash(&self) -> (Option<HashAlg>, bool) {
        let hash = self.digest.and_then(names::digest);
        (hash, hash.is_none() && self.digest.is_some_and(is_open))
    }

    /// The costs of scrypt or Argon2 in the words of the reports.
    fn costs(&self) -> Option<String> {
        let [n, r, p, memory, lanes] = self.costs;
        let costs = [
            ("N", n),
            ("r", r),
            ("p", p),
            ("memory in KiB", memory),
            ("passes", self.rounds),
            ("lanes", lanes),
        ];
        let said: Vec<String> = costs
            .iter()
            .filter_map(|(word, value)| Some(format!("{word} {}", count((*value)?, false)?)))
            .collect();
        (!said.is_empty()).then(|| said.join(", "))
    }
}

/// CMAC or GMAC with the cipher under it.
fn code_of_a_cipher(family: Family, cipher: Option<&str>) -> AlgorithmSpec {
    let code = AlgorithmSpec::new(family);
    let Some(cipher) = cipher.and_then(algorithm_of_openssl) else {
        return code;
    };
    // GMAC is on AES where its name says no other cipher.
    let said = family == Family::Cmac || cipher.family != Family::Aes;
    let code = if said {
        code.set(AlgorithmSpec::new(cipher.family).name())
    } else {
        code
    };
    code.maybe_bits(cipher.key_bits)
}

impl Code<'_> {
    /// Adds a find and gives it back, to be told more. `None` where it is no
    /// find.
    pub(super) fn add_and_tell(
        &mut self,
        at: usize,
        spec: AlgorithmSpec,
        function: Option<Function>,
        symbol: String,
    ) -> Option<&mut Find> {
        let before = self.finds.len();
        self.add(at, spec, function, symbol, false);
        if self.finds.len() > before {
            self.finds.last_mut()
        } else {
            None
        }
    }

    /// Reads a command of `openssl` that locks data under a passphrase,
    /// derives a key or makes a code under one. Whether `command` is such a
    /// command.
    pub(super) fn openssl_with_a_key(&mut self, at: usize, command: &str, words: &[&str]) -> bool {
        match command {
            "enc" => self.openssl_enc(at, None, words),
            "kdf" => self.openssl_kdf(at, words),
            "mac" => self.openssl_mac(at, words),
            "dgst" => return self.openssl_dgst(at, None, words),
            // openssl-enc(1): "The program can be called either as openssl
            // cipher or openssl enc -cipher". openssl-dgst(1) has the same
            // for a hash.
            _ => {
                let named = algorithm_of_openssl(command);
                match named.as_ref().map(AlgorithmSpec::class) {
                    Some(Class::Symmetric) => self.openssl_enc(at, named, words),
                    Some(Class::Hash) => return self.openssl_dgst(at, named, words),
                    _ => return false,
                }
            }
        }
        true
    }

    /// `openssl enc -aes-256-cbc -pbkdf2 -iter 1000 -md sha256`. `named`: the
    /// cipher that stands in the place of the command.
    fn openssl_enc(&mut self, at: usize, named: Option<AlgorithmSpec>, words: &[&str]) {
        let program = if named.is_some() {
            "openssl"
        } else {
            "openssl enc"
        };
        let mut cipher = named;
        let (mut digest, mut rounds) = (None, None);
        let (mut by_pbkdf2, mut by_rounds) = (false, false);
        let (mut key, mut password, mut open) = (false, false, false);
        let mut open_option = false;
        let mut words = words.iter().copied();
        while let Some(word) = words.next() {
            let Some(option) = word.strip_prefix('-') else {
                open |= is_open(word);
                continue;
            };
            let takes_a_value = OF_ENC.contains(&option);
            let value = if takes_a_value { words.next() } else { None };
            // Of an option that is given twice the last one counts.
            match option {
                "md" => digest = value,
                "iter" => {
                    by_rounds = true;
                    rounds = value.and_then(|value| count(value, true));
                }
                "pbkdf2" => by_pbkdf2 = true,
                "K" => key = true,
                "k" | "kfile" | "pass" => password = true,
                _ if takes_a_value => {}
                _ => {
                    let other = algorithm_of_openssl(option)
                        .filter(|spec| spec.class() == Class::Symmetric);
                    open_option |= other.is_none() && is_open(option);
                    cipher = other.or(cipher);
                }
            }
        }
        // Nothing is derived without a cipher, nor for a key that stands in
        // the command as it is.
        let derives = (cipher.is_some() || open || open_option) && (password || !key);
        let derive = Some(Function::Keyderive);
        let hash = digest.and_then(names::digest);
        if derives && (by_pbkdf2 || by_rounds) {
            // Without `-md` it is SHA-256 in every version that has these two
            // options, which are 1.1.1 and the ones behind it.
            let hash = hash.or(digest.is_none().then_some(HashAlg::Sha256));
            let spec = AlgorithmSpec::new(Family::Pbkdf2).maybe_digest(hash);
            let option = if by_pbkdf2 { "-pbkdf2" } else { "-iter" };
            let symbol = format!("{program} {option}");
            if let Some(find) = self.add_and_tell(at, spec, derive, symbol) {
                find.hash_is_open = hash.is_none() && digest.is_some_and(is_open);
                if let Some(rounds) = rounds {
                    find.repeats(rounds);
                } else if !by_rounds {
                    repeats_by_default(find, ROUNDS_OF_ENC);
                }
            }
        } else if let Some(hash) = hash.filter(|_| derives) {
            self.add(at, hash.spec(), derive, format!("{program} -md"), false);
        }
        let outcome = match cipher {
            Some(cipher) => Outcome::Known(cipher),
            // `enc -$CIPHER`. A word that is a variable as a whole may be a
            // file.
            None if open_option => Outcome::AtRunTime,
            None => Outcome::Nothing,
        };
        self.settle(at, outcome, None, program.to_string());
    }

    /// `openssl kdf -keylen 32 -kdfopt digest:SHA256 -kdfopt iter:1000 PBKDF2`
    fn openssl_kdf(&mut self, at: usize, words: &[&str]) {
        let options = Options::of(words);
        let Some(name) = options.name.map(str::to_ascii_uppercase) else {
            return;
        };
        let (mut hash, hash_is_open) = options.hash();
        let (family, takes_a_hash) = match name.as_str() {
            "PBKDF2" => (Family::Pbkdf2, true),
            "PBKDF1" => (Family::Pbkdf1, true),
            "PKCS12KDF" => (Family::Pkcs12Kdf, true),
            // EVP_KDF-TLS13_KDF(7): "the TLS 1.3 version of the HKDF KDF"
            "HKDF" | "TLS13-KDF" => (Family::Hkdf, true),
            "SCRYPT" | "ID-SCRYPT" => (Family::Scrypt, false),
            "ARGON2D" | "ARGON2I" | "ARGON2ID" => (Family::Argon2, false),
            _ => {
                self.other_function_of_openssl(at, &name, &options);
                return;
            }
        };
        let spec = if takes_a_hash {
            if family == Family::Pbkdf2 && options.digest.is_none() {
                hash = Some(HashAlg::Sha1);
            }
            AlgorithmSpec::new(family).maybe_digest(hash)
        } else {
            names::parse(&name).unwrap_or_else(|| AlgorithmSpec::new(family))
        };
        let derive = Some(Function::Keyderive);
        let Some(find) = self.add_and_tell(at, spec, derive, "openssl kdf".to_string()) else {
            return;
        };
        if !takes_a_hash {
            find.note = options.costs();
            return;
        }
        find.hash_is_open = hash_is_open;
        if family == Family::Hkdf {
            return;
        }
        if let Some(rounds) = options.rounds {
            if let Some(rounds) = count(rounds, false) {
                find.repeats(rounds);
            }
        } else if family == Family::Pbkdf2 {
            repeats_by_default(find, ROUNDS_OF_KDF);
        }
    }

    /// A function of `openssl kdf` that the tables have no entry for: what it
    /// rests on.
    fn other_function_of_openssl(&mut self, at: usize, name: &str, options: &Options<'_>) {
        let derive = Some(Function::Keyderive);
        if !OTHER_FUNCTIONS.contains(&name) {
            let outcome = if is_open(name) {
                Outcome::AtRunTime
            } else {
                Outcome::Known(AlgorithmSpec::unknown(NOT_KNOWN))
            };
            self.settle(at, outcome, derive, "openssl kdf".to_string());
            return;
        }
        let symbol = format!("openssl kdf {name}");
        if let Some(code) = options.code {
            self.code_by_openssl(at, code, options, derive, symbol);
            return;
        }
        let mut found: Vec<AlgorithmSpec> = Vec::new();
        // The hash of TLS 1.0 and 1.1 is two of them side by side.
        let two = options.digest.unwrap_or_default();
        if two.eq_ignore_ascii_case("MD5-SHA1") {
            found.extend([HashAlg::Md5, HashAlg::Sha1].map(HashAlg::spec));
        } else {
            found.extend(options.hash().0.map(HashAlg::spec));
        }
        found.extend(options.cipher.and_then(algorithm_of_openssl));
        if found.is_empty() {
            found.push(AlgorithmSpec::unknown(name));
        }
        for spec in found {
            self.add(at, spec, derive, symbol.clone(), false);
        }
    }

    /// `openssl mac -digest SHA256 -macopt hexkey:... HMAC`
    fn openssl_mac(&mut self, at: usize, words: &[&str]) {
        let options = Options::of(words);
        if let Some(name) = options.name {
            let symbol = "openssl mac".to_string();
            self.code_by_openssl(at, name, &options, Some(Function::Tag), symbol);
        }
    }

    /// `openssl dgst -sha256 -hmac KEY` and `-mac HMAC -macopt key:KEY`.
    /// `named`: the hash that stands in the place of the command. Whether the
    /// command makes a code under a key, and no plain hash.
    fn openssl_dgst(&mut self, at: usize, named: Option<AlgorithmSpec>, words: &[&str]) -> bool {
        let symbol = if named.is_some() {
            "openssl"
        } else {
            "openssl dgst"
        };
        let mut options = Options::default();
        let mut hash = named.and_then(|spec| names::digest(&spec.name()));
        let mut open = None;
        let mut words = words.iter().copied();
        while let Some(word) = words.next() {
            let Some(option) = word.strip_prefix('-') else {
                continue;
            };
            let takes_a_value = OF_DGST.contains(&option);
            let value = if takes_a_value { words.next() } else { None };
            match option {
                "hmac" | "hmac-env" | "hmac-stdin" => options.name = Some("HMAC"),
                "mac" => options.name = value,
                "macopt" => {
                    let given = value.and_then(|value| value.split_once(':'));
                    if let Some(("cipher", cipher)) = given {
                        options.cipher.get_or_insert(cipher);
                    }
                }
                _ if takes_a_value => {}
                _ if is_open(option) => open = Some(option),
                _ => hash = names::digest(option).or(hash),
            }
        }
        let Some(name) = options.name else {
            return false;
        };
        options.digest = hash.map(HashAlg::name).or(open);
        let tag = Some(Function::Tag);
        self.code_by_openssl(at, name, &options, tag, symbol.to_string());
        true
    }

    /// A code under a key, by its name in OpenSSL.
    fn code_by_openssl(
        &mut self,
        at: usize,
        name: &str,
        options: &Options<'_>,
        function: Option<Function>,
        symbol: String,
    ) {
        let (hash, hash_is_open) = options.hash();
        let name = name.to_ascii_uppercase();
        let spec = match name.as_str() {
            "HMAC" => Some(AlgorithmSpec::new(Family::Hmac).maybe_digest(hash)),
            "CMAC" => Some(code_of_a_cipher(Family::Cmac, options.cipher)),
            "GMAC" => Some(code_of_a_cipher(Family::Gmac, options.cipher)),
            "BLAKE2BMAC" => names::parse("BLAKE2b"),
            "BLAKE2SMAC" => names::parse("BLAKE2s"),
            "KMAC-128" | "KMAC128" => Some(AlgorithmSpec::unknown("KMAC128")),
            "KMAC-256" | "KMAC256" => Some(AlgorithmSpec::unknown("KMAC256")),
            name => names::parse(name).filter(|spec| spec.class() == Class::Mac),
        };
        let spec = match spec {
            Some(spec) => spec,
            None if is_open(&name) => {
                self.settle(at, Outcome::AtRunTime, function, symbol);
                return;
            }
            None => AlgorithmSpec::unknown(NOT_KNOWN),
        };
        let takes_a_hash = spec.family == Family::Hmac;
        if let Some(find) = self.add_and_tell(at, spec, function, symbol) {
            find.hash_is_open = hash_is_open && takes_a_hash;
        }
    }
}
