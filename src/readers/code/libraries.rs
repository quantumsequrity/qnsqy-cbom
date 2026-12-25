//! Calls of libraries for C whose algorithm is put together from several
//! arguments: CommonCrypto and libgcrypt.

use std::ops::Range;

use super::constants::{ECB_OF_APPLE, OPTION_OF_APPLE};
use super::split::Kind;
use super::{said, Code, Outcome, Value};
use crate::knowledge::{functions, names};
use crate::model::{AlgorithmSpec, Class, Function, Mode};

/// The calls of CommonCrypto that make a cipher: the places of the algorithm,
/// of the options or the mode, and of the length of the key in bytes.
const CIPHERS: &[(&str, usize, usize, usize)] = &[
    ("CCCrypt", 1, 2, 4),
    ("CCCryptorCreate", 1, 2, 4),
    ("CCCryptorCreateFromData", 1, 2, 4),
    ("CCCryptorCreateWithMode", 2, 1, 6),
];

/// The names that this module looks at.
pub(super) const NAMES: &[&str] = &[
    "CCCrypt",
    "CCCryptorCreate",
    "CCCryptorCreateFromData",
    "CCCryptorCreateWithMode",
    "CCHmac",
    "CCHmacInit",
    "CCKeyDerivationPBKDF",
    "gcry_kdf_derive",
    "gcry_kdf_open",
    "gcry_sexp_build",
    "gcry_sexp_new",
    "gcry_sexp_sscan",
];

impl Code<'_> {
    /// Reads a call of these libraries. Whether it was one.
    pub(super) fn call_with_parts(
        &mut self,
        at: usize,
        name: &str,
        arguments: &[Range<usize>],
    ) -> bool {
        match name {
            "CCHmac" | "CCHmacInit" => {
                let place = usize::from(name == "CCHmacInit");
                self.settle_constant(at, name, arguments.get(place), None, Function::Tag);
            }
            "CCKeyDerivationPBKDF" => {
                self.settle_constant(
                    at,
                    name,
                    arguments.get(5),
                    Some("PBKDF2"),
                    Function::Keyderive,
                );
            }
            "gcry_kdf_derive" => self.derivation_of_gcrypt(at, name, arguments, 2),
            "gcry_kdf_open" => self.derivation_of_gcrypt(at, name, arguments, 1),
            "gcry_sexp_build" | "gcry_sexp_new" | "gcry_sexp_sscan" => {
                self.expression_of_gcrypt(at, name, arguments);
            }
            _ => {
                let Some((_, algorithm, options, length)) =
                    CIPHERS.iter().find(|(known, _, _, _)| *known == name)
                else {
                    return false;
                };
                self.cipher_of_apple(at, name, arguments, (*algorithm, *options, *length));
            }
        }
        true
    }

    /// The constant of an argument, also behind the name of a variable or a
    /// type: `(CCAlgorithm)kCCAlgorithmDES`, `CCAlgorithm(kCCAlgorithmDES)`.
    fn constant_of(&mut self, part: Option<&Range<usize>>) -> Option<(usize, AlgorithmSpec)> {
        let part = self.as_given(part?);
        let mut only = None;
        for at in part {
            let Some(word) = self.word(at) else { continue };
            if self.is_sign(at + 1, "?") {
                return None;
            }
            let named = self.stands_for(at);
            let word = self.word(named).unwrap_or(word);
            if let Some(spec) = functions::constant(word) {
                // Two of them: which one is only known at run time.
                if only.is_some() {
                    return None;
                }
                only = Some((at, spec));
            }
        }
        let (at, spec) = only?;
        self.used.insert(at);
        Some((at, spec))
    }

    /// A call that says its algorithm with one constant. `with`: the name in
    /// front of the hash function of the constant.
    fn settle_constant(
        &mut self,
        at: usize,
        name: &str,
        part: Option<&Range<usize>>,
        with: Option<&str>,
        function: Function,
    ) {
        let mut open = false;
        let outcome = match self.constant_of(part) {
            Some((_, spec)) => match with {
                None => Outcome::Known(spec),
                Some(with) => {
                    let of = spec.name();
                    let hash = of.strip_prefix("HMAC-").unwrap_or(&of);
                    names::parse(&format!("{with}-{hash}"))
                        .map_or(Outcome::AtRunTime, Outcome::Known)
                }
            },
            // The function says HMAC or PBKDF2, whatever the hash is.
            None => {
                open = part.is_some_and(|part| self.hash_held_by(part.clone()).1);
                names::parse(with.unwrap_or("HMAC")).map_or(Outcome::AtRunTime, Outcome::Known)
            }
        };
        self.settle(at, outcome, Some(function), name.to_string());
        if open {
            self.hash_is_open();
        }
    }

    /// `CCCrypt(op, alg, options, key, keyLength, ...)`. "kCCOptionECBMode:
    /// Electronic Code Book Mode. Default is CBC."
    fn cipher_of_apple(
        &mut self,
        at: usize,
        name: &str,
        arguments: &[Range<usize>],
        (algorithm, options, length): (usize, usize, usize),
    ) {
        let direction = self.constants_in(arguments.first()).pop();
        let function = match direction.as_deref() {
            Some("kCCEncrypt") => Some(Function::Encrypt),
            Some("kCCDecrypt") => Some(Function::Decrypt),
            _ => None,
        };
        let Some((_, mut spec)) = self.constant_of(arguments.get(algorithm)) else {
            self.settle(at, Outcome::AtRunTime, function, name.to_string());
            return;
        };
        let given = self.constants_in(arguments.get(options));
        let number = arguments
            .get(options)
            .cloned()
            .is_some_and(|part| matches!(self.value(part, 0), Value::Number(0)));
        let named = given.iter().find_map(|word| functions::mode(word));
        let stream = spec.class() != Class::Symmetric || spec.name().starts_with("RC4");
        let mode = if stream {
            None
        } else if named.is_some() {
            named
        } else if options > algorithm {
            if given.iter().any(|word| word == ECB_OF_APPLE) {
                Some(Mode::Ecb)
            } else if number || given.iter().any(|word| word.starts_with(OPTION_OF_APPLE)) {
                Some(Mode::Cbc)
            } else {
                None
            }
        } else {
            None
        };
        spec = spec.maybe_mode(mode);
        let sized = !matches!(spec.name().get(..3), Some("DES" | "3DE"));
        if sized && spec.key_bits.is_none() {
            let bytes = self.length_for_apple(arguments.get(length));
            spec = spec.maybe_bits(bytes.map(|bytes| bytes * 8));
        }
        self.settle(at, Outcome::Known(spec), function, name.to_string());
    }

    /// `gcry_kdf_derive(passphrase, length, GCRY_KDF_PBKDF2, GCRY_MD_SHA1,
    /// ...)`: the hash function stands behind the algorithm.
    fn derivation_of_gcrypt(
        &mut self,
        at: usize,
        name: &str,
        arguments: &[Range<usize>],
        place: usize,
    ) {
        let kind = arguments.get(place).map(|part| self.behind_casts(part));
        let word = kind
            .map(|at| self.stands_for(at))
            .and_then(|at| self.word(at))
            .unwrap_or_default()
            .to_string();
        self.used.extend(kind);
        let hash = arguments.get(place + 1).cloned();
        let (hash, open) = match hash.clone().and_then(|part| self.hash_in(part)) {
            Some(hash) => (Some(hash), false),
            None => hash.map_or((None, false), |part| self.hash_held_by(part)),
        };
        let algorithm = match word.as_str() {
            "GCRY_KDF_PBKDF1" => Some("PBKDF1"),
            "GCRY_KDF_PBKDF2" => Some("PBKDF2"),
            "GCRY_KDF_HKDF" => Some("HKDF"),
            "GCRY_KDF_SCRYPT" => Some("scrypt"),
            "GCRY_KDF_ARGON2" => Some("Argon2"),
            "GCRY_KDF_SIMPLE_S2K" | "GCRY_KDF_SALTED_S2K" | "GCRY_KDF_ITERSALTED_S2K" => {
                Some("OpenPGP S2K")
            }
            _ => None,
        };
        let outcome = match (algorithm, hash) {
            (Some(name @ ("PBKDF1" | "PBKDF2" | "HKDF")), Some(hash)) => {
                names::parse(&format!("{name}-{hash}"))
            }
            (Some("OpenPGP S2K"), Some(hash)) => {
                Some(AlgorithmSpec::unknown(format!("OpenPGP S2K with {hash}")))
            }
            (Some(name), _) => names::parse(name).or_else(|| Some(AlgorithmSpec::unknown(name))),
            (None, _) => None,
        }
        .map_or(Outcome::AtRunTime, Outcome::Known);
        self.settle(at, outcome, Some(Function::Keyderive), name.to_string());
        if open && matches!(algorithm, Some("PBKDF1" | "PBKDF2" | "HKDF")) {
            self.hash_is_open();
        }
    }

    /// The parameters of a new key pair: `(genkey (rsa (nbits 4:2048)))`,
    /// `(genkey (ecc (curve Ed25519)))`. Other expressions say nothing.
    fn expression_of_gcrypt(&mut self, at: usize, name: &str, arguments: &[Range<usize>]) {
        let texts: String = arguments
            .iter()
            .cloned()
            .flatten()
            .filter(|at| self.kind(*at) == Some(Kind::Text))
            .filter_map(|at| self.plain_text(at))
            .take(16)
            .collect();
        let Some(inside) = texts.trim_start().strip_prefix("(genkey") else {
            return;
        };
        let mut words = inside
            .split(|c: char| c.is_whitespace() || c == '(' || c == ')')
            .filter(|word| !word.is_empty());
        let Some(kind) = words.next() else { return };
        // `4:2048` is a text of four letters.
        let plain = |word: &str| -> String {
            match word.split_once(':') {
                Some((length, text)) if length.chars().all(|c| c.is_ascii_digit()) => {
                    text.to_string()
                }
                _ => word.trim_matches('"').to_string(),
            }
        };
        let rest: Vec<String> = words.map(plain).collect();
        let behind = |label: &str| {
            rest.iter()
                .position(|word| word == label)
                .and_then(|n| rest.get(n + 1))
        };
        let size = behind("nbits").and_then(|size| size.parse::<u32>().ok());
        let curve = behind("curve").map(|curve| {
            // `10:NIST P-256`: the name has a blank.
            let second = rest
                .iter()
                .position(|word| word == curve)
                .and_then(|n| rest.get(n + 1));
            match second {
                Some(second) if curve == "NIST" => format!("{curve} {second}"),
                _ => curve.clone(),
            }
        });
        let spec = match (kind.to_ascii_lowercase().as_str(), curve) {
            ("ecc" | "ecdsa" | "ecdh" | "eddsa", Some(curve)) => {
                let known = names::parse(&curve).or_else(|| names::parse(&format!("EC-{curve}")));
                known.or_else(|| said(&curve).map(AlgorithmSpec::unknown))
            }
            ("ecc" | "ecdsa" | "ecdh", None) => names::parse("EC"),
            ("elg" | "openpgp-elg", _) => names::parse("ElGamal"),
            (kind @ ("rsa" | "dsa"), _) => names::parse(kind),
            (other, _) => said(other).map(AlgorithmSpec::unknown),
        };
        let Some(spec) = spec else { return };
        let size = size.filter(|size| (256..=16_384).contains(size));
        let spec = if spec.key_bits.is_none() {
            spec.maybe_bits(size)
        } else {
            spec
        };
        self.settle(
            at,
            Outcome::Known(spec),
            Some(Function::Keygen),
            name.to_string(),
        );
    }
}
