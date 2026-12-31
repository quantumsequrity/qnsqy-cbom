//! What an algorithm means for a migration: its standing against a quantum
//! computer, its weaknesses today, and the transition dates that apply.
//!
//! Every statement names its source. Where no published rule gives a date or
//! a verdict, none is stated.

use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Class, Deadline, Family, HashAlg, Mode, Pieces, RsaScheme,
    Severity,
};

/// The source of today's minimum strengths.
pub const SP_800_131A: &str = "NIST SP 800-131A Rev. 2";

/// How an algorithm stands against a large quantum computer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Quantum {
    /// Broken by Shor's algorithm: every classical public-key algorithm
    Vulnerable,
    /// Security reduced by Grover's algorithm, not broken
    Reduced,
    /// Symmetric or hash algorithm with a margin that holds
    Resistant,
    /// A NIST post-quantum standard (FIPS 203, 204, 205)
    PostQuantum,
    /// A post-quantum algorithm that is not a NIST standard today
    PostQuantumOther,
    /// A stateful hash-based signature scheme (SP 800-208)
    StatefulHashBased,
    /// A classical and a post-quantum algorithm combined
    Hybrid,
    /// A key derivation, password hash or MAC: the question does not apply
    /// in this form
    NotApplicable,
    /// Not identified
    Unknown,
}

impl Quantum {
    /// The word used in every output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Vulnerable => "vulnerable",
            Self::Reduced => "reduced",
            Self::Resistant => "resistant",
            Self::PostQuantum => "post-quantum",
            Self::PostQuantumOther => "post-quantum-not-nist-standard",
            Self::StatefulHashBased => "stateful-hash-based",
            Self::Hybrid => "hybrid",
            Self::NotApplicable => "not-applicable",
            Self::Unknown => "unknown",
        }
    }

    /// Whether data or signatures under this algorithm survive a quantum
    /// computer.
    #[must_use]
    pub fn is_safe(self) -> bool {
        matches!(
            self,
            Self::PostQuantum
                | Self::PostQuantumOther
                | Self::StatefulHashBased
                | Self::Hybrid
                | Self::Resistant
        )
    }
}

/// The uses of the post-quantum algorithms that the words of a name not
/// read as a whole name: of its runs (`LMS`, `ML-KEM-768`), and of a word
/// not read in full that starts with the name of one (`FALCONPADDED512`).
fn post_quantum_uses(pieces: &Pieces) -> Vec<Use> {
    let safe = |spec: &AlgorithmSpec| {
        matches!(
            spec.class(),
            Class::PostQuantum | Class::PostQuantumOther | Class::StatefulHashSignature
        )
    };
    pieces
        .named
        .iter()
        .filter(|&part| safe(part))
        .map(stated_use)
        .chain(
            pieces
                .post_quantum
                .iter()
                .map(|family| AlgorithmSpec::new(*family))
                .filter(|spec| safe(spec))
                .map(|spec| stated_use(&spec)),
        )
        .collect()
}

/// Whether a classical public-key part and a post-quantum part can be the
/// two halves of one hybrid: the same kind of work. A post-quantum
/// signature beside a classical signature or a classical family whose use
/// the name does not state (RSA, EC, a curve); a post-quantum key
/// encapsulation beside key agreement, encryption or such a family.
fn halves_of_one_hybrid(classical: Use, post_quantum: Use) -> bool {
    match classical {
        Use::Unstated => post_quantum != Use::Unstated,
        Use::Confidentiality | Use::SignsOrEncrypts => post_quantum == Use::Confidentiality,
        Use::Signature => post_quantum == Use::Signature,
    }
}

/// Whether a name not read as a whole may combine a post-quantum and a
/// classical algorithm: one of its classical public-key parts and one of its
/// post-quantum words can be the two halves of one hybrid
/// (`P256-FALCONPADDED512`, `EC-LMS`). Not where they are of different kinds
/// (`DH-LMS`: key agreement beside a signature).
#[must_use]
pub fn may_combine(pieces: &Pieces) -> bool {
    let post_quantum = post_quantum_uses(pieces);
    pieces
        .named
        .iter()
        .filter(|part| part.class() == Class::ClassicalPublicKey)
        .any(|part| {
            post_quantum
                .iter()
                .any(|other| halves_of_one_hybrid(stated_use(part), *other))
        })
}

/// The parts of a name not read as a whole that a quantum computer breaks
/// (classical public-key, `names::pieces`), whose class "vulnerable" and
/// quantum findings the name keeps. A part that another of the same family
/// says more of gives way to it (`RSA` beside `RSA-MD5`). Any other class of
/// a part is never taken: the name is then "unknown". No hybrid is guessed
/// from a post-quantum part beside a classical one, and a classical part
/// that can be one half of a hybrid with a post-quantum word of the name is
/// not taken either: the name may be that hybrid (`EC-LMS`,
/// `P256-FALCONPADDED512` are "unknown"). Of different kinds it is taken
/// (`DH-LMS` is vulnerable). For a component that contradicts itself: such
/// parts of its name, else the reading it is identified by where that is
/// classical public-key. Empty for a name that is read.
#[must_use]
pub fn standing(spec: &AlgorithmSpec) -> Vec<&AlgorithmSpec> {
    let Some(pieces) = spec
        .pieces
        .as_deref()
        .filter(|_| spec.family == Family::Unknown)
    else {
        return Vec::new();
    };
    let post_quantum = post_quantum_uses(pieces);
    let broken: Vec<&AlgorithmSpec> = pieces
        .named
        .iter()
        .filter(|part| part.class() == Class::ClassicalPublicKey)
        .filter(|part| {
            !post_quantum
                .iter()
                .any(|other| halves_of_one_hybrid(stated_use(part), *other))
        })
        .collect();
    let standing: Vec<&AlgorithmSpec> = broken
        .iter()
        .copied()
        .filter(|part| !broken.iter().any(|other| says_more(other, part)))
        .collect();
    if !standing.is_empty() {
        return standing;
    }
    pieces
        .contradicted
        .as_deref()
        .filter(|read| read.class() == Class::ClassicalPublicKey)
        .into_iter()
        .collect()
}

/// Whether `other` is `part` with more said of it: the same family (an EC
/// key is said more of by ECDSA or ECDH on its curve), and every value that
/// `part` states.
pub(super) fn says_more(other: &AlgorithmSpec, part: &AlgorithmSpec) -> bool {
    other != part
        && (other.family == part.family
            || (part.family == Family::Ec && matches!(other.family, Family::Ecdsa | Family::Ecdh)))
        && part.rsa_scheme.is_none_or(|v| other.rsa_scheme == Some(v))
        && part.key_bits.is_none_or(|v| other.key_bits == Some(v))
        && part.tag_bits.is_none_or(|v| other.tag_bits == Some(v))
        && part.curve.is_none_or(|v| other.curve == Some(v))
        && (part.parameter_set.is_none() || other.parameter_set == part.parameter_set)
        && part.mode.is_none_or(|v| other.mode == Some(v))
        && part.digest.is_none_or(|v| other.digest == Some(v))
        && (other.ephemeral || !part.ephemeral)
}

/// How an algorithm stands against a quantum computer.
#[must_use]
pub fn quantum(spec: &AlgorithmSpec) -> Quantum {
    // A name that is not read as a whole is vulnerable where a part of it
    // is; otherwise its class is not known.
    if spec.family == Family::Unknown {
        return if standing(spec).is_empty() {
            Quantum::Unknown
        } else {
            Quantum::Vulnerable
        };
    }
    match spec.class() {
        Class::ClassicalPublicKey => Quantum::Vulnerable,
        Class::PostQuantum => Quantum::PostQuantum,
        Class::PostQuantumOther => Quantum::PostQuantumOther,
        Class::StatefulHashSignature => Quantum::StatefulHashBased,
        Class::Hybrid => Quantum::Hybrid,
        Class::Symmetric => match (spec.family, spec.key_bits) {
            // Salsa20 takes a key of 128 or of 256 bits (D. J. Bernstein, "The
            // Salsa20 family of stream ciphers", section 4.1), so without a
            // size its class is not known.
            (Family::ChaCha20, _) => Quantum::Resistant,
            // Their only key size is 256 bits: RFC 5830 (GOST 28147-89), RFC
            // 8891 (Magma) and RFC 7801 (Kuznyechik).
            (Family::Gost28147 | Family::Magma | Family::Kuznyechik, None) => Quantum::Resistant,
            (_, Some(bits)) if bits >= 256 => Quantum::Resistant,
            (_, Some(_)) => Quantum::Reduced,
            // Ciphers whose only key size is below 256 bits.
            (
                Family::Des
                | Family::TripleDes
                | Family::Idea
                | Family::Cast5
                | Family::Seed
                | Family::Sm4
                | Family::Rc2
                | Family::ZipCrypto
                | Family::DesX
                | Family::Skipjack
                | Family::A51
                | Family::A52
                | Family::Cmea,
                None,
            ) => Quantum::Reduced,
            (_, None) => Quantum::Unknown,
        },
        Class::Hash => match (spec.family, spec.key_bits) {
            (Family::Md2 | Family::Md4 | Family::Md5 | Family::Sha1, _) => Quantum::Reduced,
            (Family::Ripemd, _) => Quantum::Reduced,
            // Two functions have this number. Where the year is not stated,
            // nobody knows which of them it is.
            (Family::Gost3411, _) => match crate::knowledge::strength::hash_of(spec) {
                Some(HashAlg::Gost3411_94) => Quantum::Reduced,
                Some(HashAlg::Gost3411_2012) => Quantum::Resistant,
                _ => Quantum::Unknown,
            },
            (_, Some(bits)) if bits >= 256 => Quantum::Resistant,
            (Family::Shake, Some(_)) => Quantum::Resistant,
            (_, Some(_)) => Quantum::Reduced,
            (Family::Blake3 | Family::Sm3 | Family::Whirlpool, None) => Quantum::Resistant,
            (_, None) => Quantum::Unknown,
        },
        Class::Mac | Class::Kdf | Class::PasswordHash | Class::Generator => Quantum::NotApplicable,
        Class::Other | Class::Unknown => Quantum::Unknown,
    }
}

/// The AES key wrap that a value of RFC 7518 names after its key management
/// (`PBES2-HS384+A192KW`: AES-192), kept beside the algorithm entry as
/// `jose.keyWrap` (see `names::jose_key_wrap`). `None` for any other entry.
#[must_use]
pub fn jose_wrap(asset: &Asset) -> Option<AlgorithmSpec> {
    match &asset.kind {
        AssetKind::Algorithm(_) => asset
            .properties
            .get("jose.keyWrap")
            .and_then(|wrap| crate::knowledge::names::parse(wrap)),
        _ => None,
    }
}

/// How an algorithm entry stands against a quantum computer. A value of
/// RFC 7518 that names its key management and an AES key wrap is judged by
/// both: its class is the stricter of the two (`ECDH-ES+A256KW` is
/// vulnerable, `PBES2-HS256+A128KW` reduced). `None` for an entry that is
/// no algorithm.
#[must_use]
pub fn quantum_of(asset: &Asset) -> Option<Quantum> {
    let own = quantum(asset.spec()?);
    let Some(wrap) = jose_wrap(asset) else {
        return Some(own);
    };
    // A class that is not known stays not known. A key derivation, to which
    // the question does not apply, gives way to the wrap. Otherwise the
    // first of vulnerable, reduced and resistant that either is.
    Some(match (own, quantum(&wrap)) {
        (Quantum::Unknown, _) | (_, Quantum::Unknown) => Quantum::Unknown,
        (Quantum::NotApplicable, other) | (other, Quantum::NotApplicable) => other,
        (own, wrap) => own.min(wrap),
    })
}

/// The size in bits of the curve of an algorithm: of a curve this tool knows,
/// for a curve it holds only by its name (secp160r1, sect163k1,
/// brainpoolP192r1) the number in that name, and the size that a file states
/// without a curve (`EC 256 bits`).
pub(super) fn curve_bits(spec: &AlgorithmSpec) -> Option<u32> {
    spec.curve.map(|curve| curve.field_bits()).or_else(|| {
        if matches!(
            spec.family,
            Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies
        ) {
            match spec.parameter_set.as_deref() {
                Some(name) => crate::knowledge::strength::named_curve_bits(name),
                None => spec.key_bits,
            }
        } else {
            None
        }
    })
}

/// Whether a file states a key that gives less than 112 bits of security: a
/// modulus below 2048 bits or a curve below 224 bits (SP 800-57 Part 1 Rev.
/// 5, Table 2).
pub(super) fn is_below_112_bits(spec: &AlgorithmSpec) -> bool {
    match spec.family {
        Family::Rsa | Family::Dsa | Family::Dh | Family::ElGamal => {
            spec.key_bits.is_some_and(|bits| bits < 2048)
        }
        _ => curve_bits(spec).is_some_and(|bits| bits < 224),
    }
}

/// The transition dates that NIST gives for an algorithm, by its curve, size
/// or group (`super::transitions`). `None` where NIST gives none, where the
/// date goes by something that was not read, and for what is disallowed
/// today: a year to come would say that it is allowed until then.
#[must_use]
pub fn deadline(spec: &AlgorithmSpec) -> Option<Deadline> {
    match super::transitions::of(spec) {
        Some(super::transitions::Transition::Dated(dates)) => Some(dates),
        _ => None,
    }
}

/// How an algorithm is used, as far as its own identity tells.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Use {
    /// Key establishment or public-key encryption: protects confidentiality
    Confidentiality,
    /// Signatures: protects authenticity
    Signature,
    /// A padding that signs and encrypts (PKCS #1 version 1.5), where nothing
    /// says which of the two it does. It is judged as confidentiality, the
    /// stricter of the two, and worded for both.
    SignsOrEncrypts,
    /// The identity does not say
    Unstated,
}

impl Use {
    /// Whether it is judged as the protection of confidentiality.
    #[must_use]
    pub fn as_confidentiality(self) -> bool {
        matches!(self, Self::Confidentiality | Self::SignsOrEncrypts)
    }
}

/// The use an algorithm's own identity states.
#[must_use]
pub fn stated_use(spec: &AlgorithmSpec) -> Use {
    match spec.family {
        Family::Dh
        | Family::Ecdh
        | Family::Xdh
        | Family::ElGamal
        | Family::Ecies
        | Family::MlKem
        | Family::Kyber
        | Family::Hqc
        | Family::NtruPrime
        | Family::Ntru
        | Family::FrodoKem
        | Family::ClassicMcEliece
        | Family::Bike => Use::Confidentiality,
        Family::Dsa
        | Family::Ecdsa
        | Family::EdDsa
        | Family::Gost3410
        | Family::MlDsa
        | Family::SlhDsa
        | Family::Lms
        | Family::Xmss
        | Family::Dilithium
        | Family::SphincsPlus
        | Family::Falcon => Use::Signature,
        Family::Rsa => match spec.rsa_scheme {
            Some(RsaScheme::Pkcs1v15Encryption | RsaScheme::Oaep) => Use::Confidentiality,
            Some(RsaScheme::Pkcs1v15Signature | RsaScheme::Pss | RsaScheme::NoHash) => {
                Use::Signature
            }
            Some(RsaScheme::Pkcs1v15 | RsaScheme::NoPadding) => Use::SignsOrEncrypts,
            // RSA with a hash and no stated padding signs over that hash.
            None if spec.digest.is_some() => Use::Signature,
            None => Use::Unstated,
        },
        _ => Use::Unstated,
    }
}

/// What to move to, for an algorithm a quantum computer breaks.
#[must_use]
pub fn replacement(spec: &AlgorithmSpec, how_used: Use) -> &'static str {
    match how_used {
        Use::Confidentiality => {
            "Move key establishment to ML-KEM (FIPS 203), alone or in a hybrid with a classical \
             algorithm, and re-encrypt stored data that must stay secret. A copy already taken \
             stays exposed."
        }
        Use::Signature => {
            "Move signatures to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) before the transition \
             date. For firmware and software signing, LMS and XMSS (SP 800-208) are an option."
        }
        Use::SignsOrEncrypts | Use::Unstated => match spec.family {
            Family::Rsa | Family::Ec | Family::Sm2 => {
                "Find out what the key is used for. For key establishment move to ML-KEM \
                 (FIPS 203); for signatures move to ML-DSA (FIPS 204) or SLH-DSA (FIPS 205)."
            }
            _ => "Replace with a post-quantum algorithm that fits its use (FIPS 203, 204 or 205).",
        },
    }
}

/// A weakness an algorithm has today, whatever quantum computers do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Weakness {
    /// A stable rule identifier
    pub rule: &'static str,
    /// How serious it is
    pub severity: Severity,
    /// One sentence on what is weak
    pub why: String,
    /// What to do
    pub advice: &'static str,
    /// The published rule, or empty
    pub source: &'static str,
    /// A CWE number that fits
    pub cwe: Option<u32>,
}

/// The weakness of the mode ECB, for what is in it.
fn ecb(what: &str, source: &'static str) -> Weakness {
    weakness(
        "weak/ecb",
        Severity::Medium,
        format!("{what} is in ECB mode, which shows which blocks of the data are equal."),
        "Use an authenticated mode such as GCM.",
        source,
        327,
    )
}

fn weakness(
    rule: &'static str,
    severity: Severity,
    why: String,
    advice: &'static str,
    source: &'static str,
    cwe: u32,
) -> Weakness {
    Weakness {
        rule,
        severity,
        why,
        advice,
        source,
        cwe: Some(cwe),
    }
}

/// The rule for a group of Diffie-Hellman that is no safe-prime group.
pub(super) const GROUP_WITH_A_SUBGROUP: &str = "weak/dh-group";

/// The rule for RSA encryption with the padding of PKCS #1 version 1.5.
pub const RSA_ENCRYPTION_PADDING: &str = "weak/rsa-encryption-padding";

/// What to do about a group of Diffie-Hellman that is too small.
const LARGER_GROUP: &str = "Use a group of at least 2048 bits, or the curve P-384, and make new \
                            keys where there are any; do not wait for the post-quantum move.";

const SMALL_GROUP: &str = "NIST SP 800-131A Rev. 2, section 5, Table 4: a key agreement with \
                           fewer than 2048 bits is disallowed";

/// The same, for a group of RFC 5114.
const SMALL_GROUP_OF_RFC_5114: &str =
    "NIST SP 800-131A Rev. 2, section 5, Table 4: a key agreement with fewer than 2048 bits is \
     disallowed; ODNI, ONCD, NSA, CISA and NIST, joint statement on post-quantum cryptography, 30 \
     December 2026: mitigate immediately";

/// Why the groups 22, 23 and 24 are to be left.
const GROUP_OF_RFC_5114: &str =
    "NIST, Cryptographic Algorithm Transitions, 30 December 2026: finite-field DH with FIPS \
     186-type parameters is disallowed; ODNI, ONCD, NSA, CISA and NIST, joint statement on \
     post-quantum cryptography, 30 December 2026: mitigate immediately";

/// Whether a specification names one of the groups 22, 23 and 24 of IKE.
fn is_group_of_rfc_5114(spec: &AlgorithmSpec) -> bool {
    spec.family == Family::Dh
        && spec
            .parameter_set
            .as_deref()
            .is_some_and(crate::knowledge::modp::has_a_small_subgroup)
}

/// The weakness of a curve made for pairings, where a name or a parameter
/// set names one.
fn of_a_pairing(curve: &str) -> Weakness {
    weakness(
        "weak/curve",
        Severity::High,
        format!(
            "{curve} stands for cryptography on pairings. US agencies count it among the most \
             vulnerable algorithms and ask to mitigate it immediately."
        ),
        "Replace it. For signatures use ML-DSA (FIPS 204) or SLH-DSA (FIPS 205). No standard of \
         NIST has another scheme that does what pairings do.",
        "ODNI, ONCD, NSA, CISA and NIST, joint statement on post-quantum cryptography, 30 December \
         2026: mitigate immediately",
        327,
    )
}

/// The curve for pairings that an entry which was not read as a whole names,
/// by its name or by the field for its curve. In a combination with a
/// post-quantum algorithm it is not what the entry rests on.
fn pairing_of_unread(spec: &AlgorithmSpec) -> Option<String> {
    use super::transitions::{pairing_curve, pairing_curve_in_a_name};
    let label = spec.label.as_deref()?;
    let combined = spec
        .pieces
        .as_deref()
        .is_some_and(|pieces| !post_quantum_uses(pieces).is_empty());
    if combined {
        return None;
    }
    match label.split_once(" (its field ") {
        Some((name, field)) => pairing_curve_in_a_name(name).or_else(|| {
            let (field, value) = field.split_once(" says ")?;
            ["ellipticCurve", "curve", "parameterSetIdentifier"]
                .contains(&field)
                .then(|| pairing_curve(value.trim_end_matches(')')))?
        }),
        None => pairing_curve_in_a_name(label),
    }
}

const USE_SHA2: &str = "Use SHA-256 or stronger.";
const USE_AES: &str = "Use AES-256 in an authenticated mode, or ChaCha20-Poly1305.";

/// Whether the reading `more` says all that `less` says and more: the same
/// family, and every part of `less` that is set is the same in `more`
/// (`DSA-512` holds `DSA`; `RSA-PKCS1-1.5-1024` holds `RSA-1024`).
fn holds(more: &AlgorithmSpec, less: &AlgorithmSpec) -> bool {
    fn same<T: PartialEq>(more: Option<&T>, less: Option<&T>) -> bool {
        less.is_none() || more == less
    }
    more != less
        && more.family == less.family
        && same(more.rsa_scheme.as_ref(), less.rsa_scheme.as_ref())
        && same(more.key_bits.as_ref(), less.key_bits.as_ref())
        && same(more.tag_bits.as_ref(), less.tag_bits.as_ref())
        && same(more.curve.as_ref(), less.curve.as_ref())
        && same(more.parameter_set.as_ref(), less.parameter_set.as_ref())
        && same(more.mode.as_ref(), less.mode.as_ref())
        && same(more.digest.as_ref(), less.digest.as_ref())
}

/// What NIST says of SKIPJACK.
const SKIPJACK_IS_OLD: &str = "NIST SP 800-131A Rev. 2, section 2: SKIPJACK encryption is \
                               disallowed, decryption is legacy use";

/// RIPEMD-128 and its longer form RIPEMD-256, where `name` uses one. Its
/// authors: "the security level ... for the 256-bit extension of RIPEMD-128"
/// is that of RIPEMD-128 itself.
fn short_hash(name: &str, digest: HashAlg, severity: Severity) -> Weakness {
    let why = if digest == HashAlg::Ripemd256 {
        format!(
            "{}which is no stronger than RIPEMD-128: a collision takes about 2^64 steps.",
            hash_in_use(name, digest)
        )
    } else {
        format!(
            "{}whose collisions take about 2^64 steps.",
            hash_in_use(name, digest)
        )
    };
    weakness(
        "weak/broken-hash",
        severity,
        why,
        USE_SHA2,
        "ECRYPT-CSA, Algorithms, Key Size and Protocols Report (2018), section 4.3.4: \
         RIPEMD-128 is not to be considered secure",
        328,
    )
}

/// The first half of a sentence about a hash: that `name` uses it, or, where
/// `name` is the hash itself, what it is.
fn hash_in_use(name: &str, digest: HashAlg) -> String {
    let hash = digest.name();
    if name == hash {
        format!("{name} is a hash function ")
    } else {
        format!("{name} uses {hash}, ")
    }
}

/// A hash that is broken, where `name` uses it, with the document that says
/// so of this hash.
fn broken_hash(name: &str, digest: HashAlg, severity: Severity) -> Weakness {
    let (what, source) = match digest {
        // Section 6: "the best collision attack takes 2^63.3 operations", and
        // "MD2 was found not to be one-way".
        HashAlg::Md2 => (
            "whose collisions take about 2^63 steps and which was found not to be one-way",
            "RFC 6149, section 6",
        ),
        HashAlg::Md4 => (
            "whose collision resistance is broken",
            "RFC 6150, sections 2 and 6.1: no longer appropriate when collision resistance is \
             required",
        ),
        HashAlg::Md5 => (
            "whose collision resistance is broken",
            "RFC 6151, section 2: no longer acceptable where collision resistance is required",
        ),
        // Below the 112 bits that NIST SP 800-131A Rev. 2, section 1.2.1, asks
        // for.
        HashAlg::Gost3411_94 => (
            "whose collisions take about 2^105 steps, and not the 2^128 that its length promises",
            "RFC 5831, section 8; Mendel and others, Cryptanalysis of the GOST Hash Function \
             (CRYPTO 2008); RFC 6986, section 1: GOST R 34.11-2012 has taken its place",
        ),
        _ => (
            "which is not on the list of approved hash functions",
            "NIST SP 800-131A Rev. 2, Table 8",
        ),
    };
    weakness(
        "weak/broken-hash",
        severity,
        format!("{}{what}.", hash_in_use(name, digest)),
        USE_SHA2,
        source,
        328,
    )
}

/// A signature over SHA-1, made by `name`.
fn sha1_signature(name: &str) -> Weakness {
    weakness(
        "weak/sha1-signature",
        Severity::High,
        format!("{name} signs over SHA-1, for which collisions have been found."),
        USE_SHA2,
        "NIST SP 800-131A Rev. 2, Table 8: SHA-1 is disallowed for digital signature \
         generation",
        328,
    )
}

/// The weakness of a hash function in a signature of which only the hash is
/// known: the one that a signature with a known kind of key has.
pub(super) fn of_a_signed_hash(digest: HashAlg) -> Option<Weakness> {
    const NAME: &str = "A signature";
    match digest {
        HashAlg::Md2 | HashAlg::Md4 | HashAlg::Md5 => {
            Some(broken_hash(NAME, digest, Severity::Critical))
        }
        HashAlg::Ripemd128 | HashAlg::Ripemd256 => {
            Some(short_hash(NAME, digest, Severity::Critical))
        }
        HashAlg::Sha1 => {
            let mut weak = sha1_signature(NAME);
            weak.why = format!("{NAME} is made over SHA-1, for which collisions have been found.");
            Some(weak)
        }
        _ => None,
    }
}

/// The hash functions in an algorithm that NIST ends with the year 2030:
/// SHA-1 and those with 112 bits of security (SHA-224, SHA-512/224 and
/// SHA3-224). NIST, Cryptographic Algorithm Transitions: for applying
/// protection "Deprecated through December 31, 2030; Disallowed beginning
/// January 1, 2031". SHA-1 in a signature is left out: it is disallowed
/// today, and said so.
pub fn hashes_that_end(spec: &AlgorithmSpec) -> Vec<HashAlg> {
    // The parts of a name that is not read as a whole, and the readings of an
    // entry that contradicts itself, as in [`weaknesses`].
    let named = spec
        .pieces
        .iter()
        .flat_map(|pieces| {
            let contradicted = pieces.contradicted.as_deref().into_iter();
            pieces
                .named
                .iter()
                .chain(contradicted)
                .chain(pieces.fields.iter())
        })
        .filter(|piece| piece.family != Family::Unknown)
        .flat_map(hashes_that_end);
    // A key of an HMAC below 112 bits is disallowed today, and said so: a year
    // to come would say that it is allowed until then.
    let disallowed_today =
        spec.family == Family::Hmac && spec.key_bits.is_some_and(|bits| bits < 112);
    let own = crate::knowledge::strength::hash_of(spec)
        .or(spec.digest)
        .filter(|_| !disallowed_today)
        .filter(|hash| match hash {
            HashAlg::Sha1 => stated_use(spec) != Use::Signature && spec.family != Family::Unknown,
            HashAlg::Sha224 | HashAlg::Sha512_224 | HashAlg::Sha3_224 => true,
            _ => false,
        });
    let mut out: Vec<HashAlg> = named.chain(own).collect();
    out.sort_by_key(|hash| hash.name());
    out.dedup();
    out
}

/// Whether a key of this size for this HMAC is one that NIST ends with the
/// year 2030. NIST, Cryptographic Algorithm Transitions, HMAC with a key
/// strength from 112 to 127 bits: acceptable until 31 December 2030, then
/// disallowed for making a code. The size of a key is the most strength that
/// it can have. With a hash function that ends in that year itself, or one
/// that is not approved, there is another finding.
#[must_use]
pub fn hmac_key_ends(spec: &AlgorithmSpec, bits: u64) -> bool {
    spec.family == Family::Hmac
        && (112..128).contains(&bits)
        && spec.digest.is_none_or(|hash| {
            matches!(
                hash,
                HashAlg::Sha256
                    | HashAlg::Sha384
                    | HashAlg::Sha512
                    | HashAlg::Sha512_256
                    | HashAlg::Sha3_256
                    | HashAlg::Sha3_384
                    | HashAlg::Sha3_512
            )
        })
}

/// What speaks against RC2: its blocks always, and its short keys where the
/// size is not known. RFC 2268, section 1: a block of 64 bits, and a key "from
/// one byte up to 128 bytes".
fn of_rc2(spec: &AlgorithmSpec) -> &'static str {
    if spec.key_bits.is_some() {
        "with blocks of 64 bits"
    } else {
        "with blocks of 64 bits, often used with a 40-bit key"
    }
}

/// The weakness that a message authentication code has from its block cipher
/// (`CMAC-3DES`, `CMAC-Blowfish`). For Triple DES: SP 800-131A Rev. 2, Table
/// 9, lines 1328 to 1336 and 1371 to 1376: two-key TDEA is disallowed for
/// making a CMAC, and three-key TDEA is "Deprecated through 2023, Disallowed
/// after 2023".
fn weak_cipher_of_a_code(spec: &AlgorithmSpec, name: &str) -> Option<Weakness> {
    const USE_ANOTHER: &str = "Use HMAC-SHA-256, or CMAC on AES.";
    let cipher = crate::knowledge::names::parse(spec.parameter_set.as_deref()?)?;
    Some(match cipher.family {
        Family::TripleDes => weakness(
            "weak/triple-des",
            Severity::High,
            format!("{name} rests on a 64-bit block cipher that NIST has retired (Triple DES)."),
            USE_ANOTHER,
            "NIST SP 800-131A Rev. 2, Table 9: CMAC generation with three-key TDEA is disallowed \
             after 2023",
            327,
        ),
        Family::Des => weakness(
            "weak/des",
            Severity::Critical,
            format!("{name} rests on DES, whose 56-bit key can be searched exhaustively."),
            USE_ANOTHER,
            "FIPS 46-3 was withdrawn in 2005",
            327,
        ),
        Family::Rc2 => weakness(
            "weak/rc2",
            Severity::High,
            format!(
                "{name} rests on an obsolete cipher {} (RC2).",
                of_rc2(&cipher)
            ),
            USE_ANOTHER,
            "Not a NIST-approved cipher",
            327,
        ),
        Family::Idea
        | Family::Blowfish
        | Family::Cast5
        | Family::DesX
        | Family::Gost28147
        | Family::Magma => weakness(
            "weak/legacy-cipher",
            Severity::Medium,
            format!("{name} rests on a legacy cipher with a 64-bit block."),
            USE_ANOTHER,
            "Not a NIST-approved cipher",
            327,
        ),
        Family::Rc5 => weakness(
            "weak/legacy-cipher",
            Severity::Medium,
            format!("{name} rests on a legacy cipher, most often with a 64-bit block (RC5)."),
            USE_ANOTHER,
            "RFC 2040; not a NIST-approved cipher",
            327,
        ),
        Family::Skipjack => weakness(
            "weak/legacy-cipher",
            Severity::High,
            format!("{name} rests on a cipher with a key of 80 bits (SKIPJACK)."),
            USE_ANOTHER,
            SKIPJACK_IS_OLD,
            327,
        ),
        _ => return None,
    })
}

/// The weaknesses an algorithm has today.
#[must_use]
pub fn weaknesses(spec: &AlgorithmSpec) -> Vec<Weakness> {
    // A name that is not read as a whole: the weaknesses of each algorithm
    // its words name, at their own severity, and said to be part of a name
    // that was not identified.
    if spec.family == Family::Unknown {
        // The mode beside a block cipher this tool does not know keeps its
        // weakness (`CAST-256-ECB`).
        let modes = spec
            .pieces
            .iter()
            .flat_map(|pieces| pieces.modes.iter())
            .filter(|mode| **mode == Mode::Ecb)
            .map(|_| ecb("the cipher it names", ""));
        // A component that contradicts itself keeps the weaknesses of the
        // reading it is identified by, and those of the readings of its
        // fields that name another algorithm.
        let contradicted = spec
            .pieces
            .iter()
            .flat_map(|pieces| {
                pieces
                    .contradicted
                    .as_deref()
                    .into_iter()
                    .chain(pieces.fields.iter())
            })
            .flat_map(weaknesses)
            .map(|mut weak| {
                weak.why = format!("In an entry that contradicts itself: {}", weak.why);
                weak
            });
        // Two readings of the words may give the same rule at the same
        // severity: it is said once for the entry. The text of the more
        // exact reading is kept (`DSA-512` beside `DSA`, `3DES-168` beside
        // `3DES`); where neither reading holds the other, both texts are
        // joined (`MD5-FOO-MD2`).
        let mut said: Vec<(Option<&AlgorithmSpec>, Weakness)> = Vec::new();
        let parts = spec
            .pieces
            .iter()
            .flat_map(|pieces| pieces.named.iter())
            .filter(|piece| piece.family != Family::Unknown)
            .flat_map(|piece| {
                weaknesses(piece)
                    .into_iter()
                    .map(move |weak| (Some(piece), weak))
            })
            .chain(modes.map(|weak| (None, weak)))
            .map(|(piece, weak)| {
                let why = format!("Part of a name not identified as a whole: {}", weak.why);
                (piece, Weakness { why, ..weak })
            });
        for (piece, weak) in parts.chain(contradicted.map(|weak| (None, weak))) {
            let same = said
                .iter_mut()
                .find(|(_, other)| other.rule == weak.rule && other.severity == weak.severity);
            match same {
                None => said.push((piece, weak)),
                Some((held, other)) => match (*held, piece) {
                    _ if other.why == weak.why => {}
                    (Some(less), Some(more)) if holds(more, less) => {
                        *held = Some(more);
                        *other = weak;
                    }
                    (Some(more), Some(less)) if holds(more, less) => {}
                    _ => {
                        let added = weak
                            .why
                            .trim_start_matches("Part of a name not identified as a whole: ");
                        other.why = format!("{} {added}", other.why);
                    }
                },
            }
        }
        // A signature by an algorithm this tool does not know states its
        // hash all the same (`super::signature_over`).
        let hash = match spec.digest {
            Some(digest @ (HashAlg::Md2 | HashAlg::Md4 | HashAlg::Md5)) => {
                Some(broken_hash(&spec.name(), digest, Severity::Critical))
            }
            Some(digest @ (HashAlg::Ripemd128 | HashAlg::Ripemd256)) => {
                Some(short_hash(&spec.name(), digest, Severity::Critical))
            }
            Some(digest @ HashAlg::Gost3411_94) => {
                Some(broken_hash(&spec.name(), digest, Severity::High))
            }
            Some(HashAlg::Sha1) => Some(sha1_signature(&spec.name())),
            _ => None,
        };
        let pairing = pairing_of_unread(spec).map(|curve| of_a_pairing(&curve));
        return said
            .into_iter()
            .map(|(_, weak)| weak)
            .chain(hash)
            .chain(pairing)
            .collect();
    }
    let mut out = Vec::new();
    let name = spec.name();
    let signs = stated_use(spec) == Use::Signature;
    // Broken hash functions, alone or as the digest of another algorithm.
    let broken_digest = match spec.family {
        Family::Md2 => Some(HashAlg::Md2),
        Family::Md4 => Some(HashAlg::Md4),
        Family::Md5 => Some(HashAlg::Md5),
        Family::Ripemd => match spec.key_bits {
            Some(128) => Some(HashAlg::Ripemd128),
            Some(256) => Some(HashAlg::Ripemd256),
            _ => None,
        },
        _ => spec.digest.filter(|digest| {
            matches!(
                digest,
                HashAlg::Md2
                    | HashAlg::Md4
                    | HashAlg::Md5
                    | HashAlg::Ripemd128
                    | HashAlg::Ripemd256
            )
        }),
    };
    if let Some(digest) = broken_digest {
        // In an HMAC or a key derivation the collision attacks do not apply
        // directly; the function is still not an approved one.
        let keyed = matches!(spec.class(), Class::Mac | Class::Kdf);
        let severity = if signs {
            Severity::Critical
        } else if keyed {
            Severity::Medium
        } else {
            Severity::High
        };
        out.push(match digest {
            HashAlg::Ripemd128 | HashAlg::Ripemd256 => short_hash(&name, digest, severity),
            _ => broken_hash(&name, digest, severity),
        });
    }
    // The GOST hash of 1994 is retired, and its collisions are out of reach. In
    // an HMAC or a key derivation they do not matter.
    let old_gost = Some(HashAlg::Gost3411_94);
    if signs && spec.digest == old_gost {
        out.push(broken_hash(&name, HashAlg::Gost3411_94, Severity::High));
    } else if spec.family == Family::Gost3411
        && crate::knowledge::strength::hash_of(spec) == old_gost
    {
        out.push(broken_hash(&name, HashAlg::Gost3411_94, Severity::Medium));
    }
    // A pre-hash that gives less than the parameter set of its signature
    // needs (FIPS 204, section 5.4; FIPS 205, section 10.2).
    if let Some((needed, given)) = super::fips::pre_hash_shortfall(spec) {
        out.push(weakness(
            "weak/pre-hash",
            Severity::Medium,
            format!(
                "{name} signs a digest that gives {given} bits of classical security strength \
                 against collision and second preimage attacks; its parameter set needs \
                 {needed} bits."
            ),
            "Use a pre-hash that gives at least the strength of the parameter set (FIPS 202, \
             Table 4).",
            "FIPS 204, section 5.4; FIPS 205, section 10.2",
            328,
        ));
    }
    // A signature over MD5 and SHA-1 together signs over SHA-1 as well.
    let uses_sha1 = spec.family == Family::Sha1
        || spec.digest == Some(HashAlg::Sha1)
        || spec.parameter_set.as_deref() == Some(crate::model::MD5_AND_SHA1);
    if uses_sha1 && signs {
        out.push(sha1_signature(&name));
    }
    match spec.family {
        Family::Des => out.push(weakness(
            "weak/des",
            Severity::Critical,
            format!(
                "{name} has a {}-bit key, which can be searched exhaustively.",
                spec.key_bits.filter(|bits| *bits < 56).unwrap_or(56)
            ),
            USE_AES,
            "FIPS 46-3 was withdrawn in 2005",
            327,
        )),
        // The code of `MACTripleDES` of .NET.
        Family::TripleDes if spec.mode == Some(Mode::CbcMac) => out.push(weakness(
            "weak/triple-des",
            Severity::High,
            format!("{name} rests on a 64-bit block cipher that NIST has retired (Triple DES)."),
            "Use HMAC-SHA-256, or CMAC on AES.",
            "NIST SP 800-131A Rev. 2, Table 1: three-key TDEA encryption is disallowed after 2023",
            327,
        )),
        Family::TripleDes => out.push(weakness(
            "weak/triple-des",
            Severity::High,
            format!("{name} is a 64-bit block cipher that NIST has retired (Triple DES)."),
            USE_AES,
            "NIST SP 800-131A Rev. 2, Table 1: three-key TDEA encryption is disallowed after 2023",
            327,
        )),
        Family::Rc4 => out.push(weakness(
            "weak/rc4",
            Severity::High,
            format!("{name} is a stream cipher whose keystream has known biases (RC4)."),
            USE_AES,
            "RFC 7465 prohibits RC4 in TLS; it is not a NIST-approved cipher",
            327,
        )),
        Family::ZipCrypto => out.push(weakness(
            "weak/legacy-cipher",
            Severity::High,
            format!("{name} is the first encryption of the ZIP format, which a known-plaintext attack breaks."),
            "Create the archive again with AES-256, or encrypt it with another tool.",
            "Biham and Kocher, A Known Plaintext Attack on the PKZIP Stream Cipher (1994)",
            327,
        )),
        Family::Drbg if spec.parameter_set.as_deref() == Some("Dual_EC_DRBG") => {
            out.push(weakness(
                "weak/random-generator",
                Severity::High,
                format!(
                    "{name} makes numbers that whoever chose its constants can predict. NIST took \
                     it out of its standard in 2015."
                ),
                "Use Hash_DRBG, HMAC_DRBG or CTR_DRBG (NIST SP 800-90A Rev. 1), or the generator \
                 of the operating system, and replace the keys that were made with it.",
                "NIST SP 800-131A Rev. 2, section 4: DUAL_EC_DRBG is disallowed",
                338,
            ));
        }
        Family::Rc2 => out.push(weakness(
            "weak/rc2",
            Severity::High,
            format!("{name} is an obsolete cipher {} (RC2).", of_rc2(spec)),
            USE_AES,
            "Not a NIST-approved cipher",
            327,
        )),
        // A message authentication code is no stronger than the block cipher
        // under it.
        Family::Cmac | Family::Gmac => out.extend(weak_cipher_of_a_code(spec, &name)),
        // RFC 5830 and RFC 8891 on the two of GOST; DESX is DES between two
        // more keys (Kilian and Rogaway, "How to Protect DES Against
        // Exhaustive Key Search").
        Family::Idea
        | Family::Blowfish
        | Family::Cast5
        | Family::DesX
        | Family::Gost28147
        | Family::Magma => out.push(weakness(
            "weak/legacy-cipher",
            Severity::Medium,
            format!("{name} is a legacy cipher with a 64-bit block."),
            USE_AES,
            "Not a NIST-approved cipher",
            327,
        )),
        Family::Rc5 => out.push(weakness(
            "weak/legacy-cipher",
            Severity::Medium,
            format!("{name} is a legacy cipher, most often with a 64-bit block (RC5)."),
            USE_AES,
            "RFC 2040; not a NIST-approved cipher",
            327,
        )),
        Family::Skipjack => out.push(weakness(
            "weak/legacy-cipher",
            Severity::High,
            format!("{name} has a key of 80 bits, which NIST calls inadequate."),
            USE_AES,
            SKIPJACK_IS_OLD,
            327,
        )),
        Family::A51 | Family::A52 => out.push(weakness(
            "weak/legacy-cipher",
            Severity::High,
            format!("{name} is a stream cipher of GSM that was shown to be weak many times."),
            USE_AES,
            "Dunkelman, Keller and Shamir, A Practical-Time Attack on the A5/3 Cryptosystem Used \
             in Third Generation GSM Telephony (2010), on A5/1 and A5/2",
            327,
        )),
        Family::Cmea => out.push(weakness(
            "weak/legacy-cipher",
            Severity::High,
            format!("{name} is a cipher of old telephones that an attack with 40 to 80 known texts breaks."),
            USE_AES,
            "Wagner, Schneier and Kelsey, Cryptanalysis of the Cellular Message Encryption \
             Algorithm (1997)",
            327,
        )),
        Family::Dsa => out.push(weakness(
            "weak/dsa",
            Severity::High,
            format!("{name}: DSA is no longer approved for making signatures."),
            "Use ML-DSA (FIPS 204), or ECDSA on P-384 until the move to post-quantum signatures.",
            "FIPS 186-5 no longer approves DSA signature generation; ODNI, ONCD, NSA, CISA and \
             NIST, joint statement on post-quantum cryptography, 30 December 2026: mitigate \
             immediately",
            327,
        )),
        Family::EvpBytesToKey => out.push(weakness(
            "weak/key-derivation",
            Severity::High,
            format!(
                "{name} derives the key from the passphrase with one hash pass and no stretching."
            ),
            "Re-encrypt the key with PBKDF2 at a high iteration count, scrypt or Argon2 \
             (PKCS #8 with PBES2).",
            "",
            916,
        )),
        Family::OpenPgpS2k
            if matches!(spec.parameter_set.as_deref(), Some("simple" | "salted")) =>
        {
            out.push(weakness(
                "weak/key-derivation",
                Severity::High,
                format!("{name} hashes the passphrase once, with no stretching."),
                "Re-protect the key with an iterated and salted or Argon2 string-to-key.",
                "RFC 9580, section 3.7.2: Simple S2K must not be generated, and Salted S2K should not \
                 be unless the passphrase has high entropy",
                916,
            ));
        }
        Family::JksKeyProtector => out.push(weakness(
            "weak/key-derivation",
            Severity::High,
            format!("{name} protects keys with a keystream of SHA-1 hashes of the password."),
            "Convert the keystore to PKCS #12 with AES and PBKDF2.",
            "",
            916,
        )),
        Family::DesCrypt | Family::Md5Crypt => out.push(weakness(
            "weak/password-hash",
            Severity::High,
            format!("{name} is an obsolete password hash."),
            "Rehash passwords with yescrypt, Argon2 or bcrypt at the next login.",
            "",
            916,
        )),
        Family::Pbkdf1 => out.push(weakness(
            "weak/key-derivation",
            Severity::Medium,
            format!("{name} is an old key derivation limited to short keys (PBKDF1)."),
            "Use PBES2 with PBKDF2, scrypt or Argon2.",
            "RFC 8018, section 5.1: PBKDF1 is for compatibility only",
            916,
        )),
        _ => {}
    }
    // The padding for encryption only: signatures with the padding of PKCS #1
    // version 1.5 are another scheme, and a key whose padding is not stated
    // says nothing of it.
    if spec.family == Family::Rsa && spec.rsa_scheme == Some(RsaScheme::Pkcs1v15Encryption) {
        out.push(weakness(
            RSA_ENCRYPTION_PADDING,
            Severity::Medium,
            format!(
                "{name} encrypts with the padding of PKCS #1 version 1.5. Software that shows \
                 whether the padding was right, by an error or by its timing, lets an attacker \
                 decrypt without the key (the attack of Bleichenbacher)."
            ),
            "Use RSA-OAEP with SHA-256, or a key agreement. OpenPGP has no other padding for RSA: \
             there, use an encryption key on P-384.",
            "RFC 8725, section 3.2; RFC 8017, sections 7 and 7.2; NIST SP 800-131A Rev. 2, Table \
             5: disallowed after 2023",
            780,
        ));
    }
    if spec.family == Family::Rsa && spec.rsa_scheme == Some(RsaScheme::NoPadding) {
        out.push(weakness(
            "weak/rsa-without-padding",
            Severity::High,
            format!(
                "{name} is RSA without a padding: equal messages give equal results, and a \
                 result can be changed into that of a related message. A padding that the \
                 program adds itself is not seen."
            ),
            "Use OAEP to encrypt and PSS to sign. RSA without a padding is only a part for code \
             that adds a sound padding of its own.",
            "RSA_public_encrypt(3) of OpenSSL 3.5: \"This mode should only be used to implement \
             cryptographically sound padding modes in the application code\"; RFC 8017, sections \
             7 and 8, has no scheme without a padding",
            780,
        ));
    }
    // Key sizes below today's minimum.
    if matches!(
        spec.family,
        Family::Rsa | Family::Dsa | Family::Dh | Family::ElGamal
    ) {
        // Settings, programs and a kernel name a group of Diffie-Hellman without
        // having a key.
        let of_a_group = spec.family == Family::Dh;
        if let Some(bits) = spec.key_bits {
            if bits < 1024 {
                out.push(weakness(
                    "weak/key-size",
                    Severity::Critical,
                    format!("{name} has a {bits}-bit modulus, which can be broken today."),
                    if of_a_group {
                        LARGER_GROUP
                    } else {
                        "Replace the key now."
                    },
                    if of_a_group {
                        SMALL_GROUP
                    } else {
                        "NIST SP 800-131A Rev. 2, Table 2: below 1024 bits is disallowed"
                    },
                    326,
                ));
            } else if bits < 2048 {
                out.push(weakness(
                    "weak/key-size",
                    Severity::High,
                    format!("{name} has a {bits}-bit modulus, below the 2048-bit minimum."),
                    if of_a_group {
                        LARGER_GROUP
                    } else {
                        "Replace the key now; do not wait for the post-quantum move."
                    },
                    if is_group_of_rfc_5114(spec) {
                        SMALL_GROUP_OF_RFC_5114
                    } else if of_a_group {
                        SMALL_GROUP
                    } else {
                        "NIST SP 800-131A Rev. 2, Table 2: at least 2048 bits (112 bits of \
                         security)"
                    },
                    326,
                ));
            } else if is_group_of_rfc_5114(spec) {
                out.push(weakness(
                    GROUP_WITH_A_SUBGROUP,
                    Severity::High,
                    format!(
                        "{name} is a group with a small subgroup (RFC 5114), and nobody has \
                         published what its numbers were made from."
                    ),
                    "Use a safe-prime group such as modp3072 or ffdhe3072, or the curve P-384; do \
                     not wait for the post-quantum move.",
                    GROUP_OF_RFC_5114,
                    326,
                ));
            }
        }
    }
    // The same for every cipher with one key for both sides: up to 56 bits the
    // sentence of DES, and below 112 bits what NIST asks for. DES and
    // SKIPJACK say it above, with the size that they always have.
    if spec.class() == Class::Symmetric && !matches!(spec.family, Family::Des | Family::Skipjack) {
        match spec.key_bits {
            Some(bits @ 1..=56) => out.push(weakness(
                "weak/key-size",
                Severity::Critical,
                format!("{name} has a {bits}-bit key, which can be searched exhaustively."),
                USE_AES,
                "FIPS 46-3, with a key of 56 bits, was withdrawn in 2005; NIST SP 800-131A Rev. \
                 2, section 1.2.1, asks for at least 112 bits of security",
                326,
            )),
            Some(bits @ 57..=111) => out.push(weakness(
                "weak/key-size",
                Severity::High,
                format!("{name} has a {bits}-bit key, below the minimum of 112 bits."),
                USE_AES,
                "NIST SP 800-131A Rev. 2, section 1.2.1: at least 112 bits of security",
                326,
            )),
            _ => {}
        }
    }
    // The size of the key alone: the number in a name such as `hmac-sha1-96`
    // is the length of the tag (`AlgorithmSpec::tag_bits`).
    if let (Family::Hmac, Some(bits @ 0..=111)) = (spec.family, spec.key_bits) {
        out.push(weakness(
            "weak/key-size",
            Severity::High,
            format!(
                "{name} runs with a key of {bits} bits, which can be found by trying them all."
            ),
            "Use a key of at least 112 bits.",
            "NIST SP 800-131A Rev. 2, section 10: HMAC keys below 112 bits are disallowed",
            326,
        ));
    }
    if curve_bits(spec).is_some_and(|bits| bits < 224) {
        out.push(weakness(
            "weak/curve",
            Severity::High,
            format!("{name} is on a curve below 224 bits."),
            "Use the curve P-384, and make new keys where there are any.",
            "NIST SP 800-131A Rev. 2: at least 224 bits (112 bits of security)",
            326,
        ));
    }
    if let Some(weak) = spec
        .parameter_set
        .as_deref()
        .filter(|_| matches!(spec.family, Family::Ec | Family::Ecdsa | Family::Ecdh))
        .and_then(super::transitions::pairing_curve)
        .map(|curve| of_a_pairing(&curve))
    {
        out.push(weak);
    }
    if spec.mode == Some(Mode::Ecb) {
        // The row of the table for ECB is about AES and Triple DES.
        out.push(ecb(
            &name,
            if matches!(spec.family, Family::Aes | Family::TripleDes) {
                "NIST, Cryptographic Algorithm Transitions, 30 December 2026: encryption in ECB is \
                 disallowed"
            } else {
                ""
            },
        ));
    }
    // A combination that holds a pre-standard version (the Kyber groups of
    // TLS before ML-KEM) is pre-standard as well.
    let pre_standard_in_a_combination = spec.family == Family::Hybrid
        && spec
            .label
            .as_deref()
            .is_some_and(|label| label.to_ascii_lowercase().contains("kyber"));
    if matches!(
        spec.family,
        Family::Kyber | Family::Dilithium | Family::SphincsPlus
    ) || pre_standard_in_a_combination
    {
        out.push(weakness(
            "pq/pre-standard",
            Severity::Low,
            format!("{name} is a pre-standard version of a post-quantum algorithm."),
            "Move to the standardised form: ML-KEM (FIPS 203), ML-DSA (FIPS 204) or SLH-DSA \
             (FIPS 205). The pre-standard versions do not interoperate with them.",
            "FIPS 203, FIPS 204, FIPS 205",
            327,
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Curve;

    fn rules(spec: &AlgorithmSpec) -> Vec<&'static str> {
        weaknesses(spec).iter().map(|w| w.rule).collect()
    }

    #[test]
    fn a_pairing_beside_a_post_quantum_algorithm_is_no_weak_curve() {
        let unread = |name: &str| {
            let mut spec = AlgorithmSpec::new(Family::Unknown);
            spec.label = Some(name.to_string());
            spec.pieces = Some(Box::new(crate::knowledge::names::pieces(name)));
            rules(&spec)
        };
        assert_eq!(unread("BLS12-381"), vec!["weak/curve"]);
        assert!(unread("BLS12-381+ML-DSA-65").is_empty());
        assert!(unread("ECDSA (its field ellipticCurve says bls/Bandersnatch)").is_empty());
        assert_eq!(
            unread("ECDSA (its field ellipticCurve says mnt/mnt2/1)"),
            vec!["weak/curve"]
        );
        assert!(unread("ECDSA (its field mode says bls12-381)").is_empty());
    }

    #[test]
    fn every_classical_public_key_family_is_quantum_vulnerable() {
        for family in Family::ALL {
            let spec = AlgorithmSpec::new(*family);
            if family.class() == Class::ClassicalPublicKey {
                assert_eq!(quantum(&spec), Quantum::Vulnerable, "{family:?}");
            } else {
                assert_ne!(quantum(&spec), Quantum::Vulnerable, "{family:?}");
            }
        }
    }

    #[test]
    fn post_quantum_hybrid_and_hash_based_are_told_apart() {
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768")),
            Quantum::PostQuantum
        );
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::Kyber)),
            Quantum::PostQuantumOther
        );
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::Lms)),
            Quantum::StatefulHashBased
        );
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::Hybrid)),
            Quantum::Hybrid
        );
        assert!(Quantum::Hybrid.is_safe());
        assert!(!Quantum::Vulnerable.is_safe());
        assert!(!Quantum::Reduced.is_safe());
    }

    /// The settings of a server name a group and have no key to replace.
    #[test]
    fn a_group_that_is_too_small_has_its_own_advice() {
        let group = |bits| AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
        let curve = AlgorithmSpec::new(Family::Ecdh).on(Curve::P192).ephemeral();
        for spec in [group(768), group(1024), curve] {
            let weak = &weaknesses(&spec)[0];
            assert!(
                weak.advice.starts_with("Use a ") || weak.advice.starts_with("Use the curve P-384"),
                "{}",
                weak.advice
            );
            assert!(!weak.advice.contains("Replace"), "{}", weak.advice);
        }
        for bits in [768, 1024] {
            assert!(weaknesses(&group(bits))[0].source.contains("Table 4"));
            let rsa = AlgorithmSpec::new(Family::Rsa).bits(bits);
            assert!(weaknesses(&rsa)[0].advice.starts_with("Replace the key"));
        }
        assert!(weaknesses(&group(2048)).is_empty());
    }

    #[test]
    fn symmetric_ciphers_by_key_size() {
        let aes = |bits| AlgorithmSpec::new(Family::Aes).bits(bits);
        assert_eq!(quantum(&aes(128)), Quantum::Reduced);
        assert_eq!(quantum(&aes(192)), Quantum::Reduced);
        assert_eq!(quantum(&aes(256)), Quantum::Resistant);
        assert_eq!(quantum(&AlgorithmSpec::new(Family::Aes)), Quantum::Unknown);
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305")),
            Quantum::Resistant
        );
        // Salsa20 has two sizes, and where none is stated it can be either.
        let salsa = AlgorithmSpec::new(Family::Salsa20);
        assert_eq!(quantum(&salsa.clone().bits(256)), Quantum::Resistant);
        assert_eq!(quantum(&salsa.clone().bits(128)), Quantum::Reduced);
        assert_eq!(quantum(&salsa), Quantum::Unknown);
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::TripleDes).bits(168)),
            Quantum::Reduced
        );
        // Their keys always have 256 bits.
        for name in ["GOST28147", "GOST28147-CNT", "Magma", "Kuznyechik"] {
            let spec = crate::knowledge::names::parse(name).unwrap();
            assert_eq!(quantum(&spec), Quantum::Resistant, "{name}");
        }
        assert_eq!(quantum(&HashAlg::Sha256.spec()), Quantum::Resistant);
        assert_eq!(quantum(&HashAlg::Sha1.spec()), Quantum::Reduced);
        assert_eq!(
            quantum(&AlgorithmSpec::new(Family::Pbkdf2)),
            Quantum::NotApplicable
        );
    }

    #[test]
    fn dates_only_where_nist_gives_them() {
        // Where the size, the curve or the group was not read, no date is
        // picked. DSA is disallowed today, and X25519 has no row of its own.
        for family in [
            Family::Rsa,
            Family::Ecdsa,
            Family::Ecdh,
            Family::EdDsa,
            Family::Xdh,
            Family::Dh,
            Family::Ec,
            Family::Dsa,
            Family::ElGamal,
            Family::Aes,
            Family::MlKem,
            Family::Sha1,
        ] {
            assert!(
                deadline(&AlgorithmSpec::new(family)).is_none(),
                "{family:?}"
            );
        }
        let years = |name: &str| {
            let spec = crate::knowledge::names::parse(name).expect(name);
            deadline(&spec).map(|d| (d.deprecated_after.unwrap(), d.disallowed_after.unwrap()))
        };
        for (name, expected) in [
            ("EC-P-224", Some((2026, 2027))),
            ("ECDSA-P-256", Some((2026, 2027))),
            ("ECDH-P-256", Some((2026, 2027))),
            ("Ed25519", Some((2026, 2027))),
            ("ECDSA-sect233r1", Some((2026, 2027))),
            ("ECDH-sect283k1", Some((2026, 2027))),
            ("ECDSA-sect409k1", Some((2026, 2032))),
            ("ECDH-sect571r1", Some((2026, 2032))),
            ("RSA-2048", Some((2028, 2032))),
            ("RSA-4096", Some((2028, 2032))),
            ("FFDH-modp2048", Some((2028, 2032))),
            ("FFDHE-ffdhe3072", Some((2028, 2032))),
            ("ECDSA-P-384", Some((2028, 2032))),
            ("ECDH-P-521", Some((2028, 2032))),
            ("Ed448", Some((2028, 2032))),
            // "Such a curve takes the status for its security strength."
            ("ECDSA-secp256k1", Some((2026, 2027))),
            ("ECDSA-brainpoolP256r1", Some((2026, 2027))),
            ("ECDSA-brainpoolP320r1", Some((2026, 2027))),
            ("ECDSA-brainpoolP384r1", Some((2028, 2032))),
            ("ECDSA-brainpoolP512r1", Some((2028, 2032))),
            // That is said of signatures only.
            ("ECDH-brainpoolP384r1", None),
            ("X25519", None),
            ("X448", None),
            // Disallowed today.
            ("FFDH-modp2048s256", None),
            ("RSA-PKCS1-1.5-1024", None),
            // The group was not read.
            ("FFDH-2048", None),
            ("X25519MLKEM768", None),
        ] {
            assert_eq!(years(name), expected, "{name}");
        }
        let encrypts = AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Pkcs1v15Encryption);
        assert_eq!(deadline(&encrypts), None);
    }

    /// A key of less than 112 bits of security is disallowed today: a year to
    /// come would say that it is allowed until then.
    #[test]
    fn a_key_below_112_bits_has_no_year_to_come() {
        let read = |name: &str| crate::knowledge::names::parse(name).unwrap();
        for name in [
            "RSA-1024",
            "RSA-2047",
            "SHA1withRSA-1024",
            "FFDH-1024",
            "ffdhe1024",
            "EC-P-192",
            "ECDSA-P-192",
            "ECDH-P-192",
            "EC-secp160r1",
            "ECDSA-sect163k1",
        ] {
            assert!(deadline(&read(name)).is_none(), "{name}");
        }
        for name in [
            "RSA-2048",
            "RSA-4096",
            "ffdhe2048",
            "EC-P-224",
            "ECDSA-P-256",
            "EC-secp224k1",
            "Ed25519",
        ] {
            assert!(deadline(&read(name)).is_some(), "{name}");
        }
    }

    /// The same length of key gets the same sentence, whatever the cipher.
    #[test]
    fn a_short_key_of_a_cipher_is_said_with_its_length() {
        let found = |name: &str| {
            let spec = crate::knowledge::names::parse(name).expect(name);
            weaknesses(&spec)
                .into_iter()
                .find(|weak| weak.rule == "weak/key-size")
                .map(|weak| (weak.severity, weak.why))
        };
        for (name, bits) in [
            ("CAST5-40-CBC", 40),
            ("Blowfish-40-CBC", 40),
            ("RC5-40-CBC", 40),
            ("RC2-40-CBC", 40),
            ("RC4-40", 40),
            ("RC4-56", 56),
        ] {
            let (severity, why) = found(name).expect(name);
            assert_eq!(severity, Severity::Critical, "{name}");
            assert!(why.contains(&format!("a {bits}-bit key")), "{why}");
        }
        for (name, bits) in [("CAST5-64-CBC", 64), ("RC2-64-CBC", 64), ("RC4-64", 64)] {
            let (severity, why) = found(name).expect(name);
            assert_eq!(severity, Severity::High, "{name}");
            assert!(why.contains(&format!("a {bits}-bit key")), "{why}");
        }
        for name in [
            "CAST5-128-CBC",
            "CAST5-CBC",
            "Blowfish-CBC",
            "RC4-128",
            "3DES-112-CBC",
            "AES-128-GCM",
            // DES and SKIPJACK have the sentence in a rule of their own.
            "DES-40-CBC",
            "Skipjack",
            // The length of a tag and the size of a hash are no keys.
            "HMAC-SHA-1-96",
            "UMAC-64",
            "MD5",
        ] {
            assert_eq!(found(name), None, "{name}");
        }
    }

    /// A finding names the document that says what it says, for each hash.
    #[test]
    fn a_broken_hash_names_the_document_that_says_so() {
        for (name, why, source) in [
            (
                "MD5",
                "MD5 is a hash function whose collision resistance is broken.",
                "RFC 6151",
            ),
            (
                "HMAC-MD5",
                "HMAC-MD5 uses MD5, whose collision resistance is broken.",
                "RFC 6151",
            ),
            (
                "MD4",
                "MD4 is a hash function whose collision resistance is broken.",
                "RFC 6150",
            ),
            (
                "MD2",
                "MD2 is a hash function whose collisions take about 2^63 steps and which was \
                 found not to be one-way.",
                "RFC 6149",
            ),
            (
                "RIPEMD-128",
                "RIPEMD-128 is a hash function whose collisions take about 2^64 steps.",
                "ECRYPT-CSA",
            ),
            (
                "RIPEMD-256",
                "RIPEMD-256 is a hash function which is no stronger than RIPEMD-128: a \
                 collision takes about 2^64 steps.",
                "ECRYPT-CSA",
            ),
            (
                "GOST R 34.11-94",
                "GOSTR3411-94 is a hash function whose collisions take about 2^105 steps, and \
                 not the 2^128 that its length promises.",
                "RFC 5831, section 8; Mendel and others",
            ),
        ] {
            let spec = crate::knowledge::names::parse(name).expect(name);
            let weak = weaknesses(&spec);
            assert_eq!(weak.len(), 1, "{name}: {weak:?}");
            assert_eq!(weak[0].why, why);
            assert!(weak[0].source.starts_with(source), "{}", weak[0].source);
        }
    }

    /// Two functions have the number GOST R 34.11. The one of 1994 falls short
    /// of its length, the one of 2012 does not, and a name without a year does
    /// not say which it is.
    #[test]
    fn the_year_decides_what_the_gost_hash_is_worth() {
        let read = |name: &str| crate::knowledge::names::parse(name).expect(name);
        for (names, written, class) in [
            (
                &["GOST R 34.11-94", "GOSTR3411-94", "GOSTR3411-1994"][..],
                "GOSTR3411-94",
                Quantum::Reduced,
            ),
            (
                &["GOST R 34.11-2012", "GOST R 34.11-2012-256"][..],
                "GOSTR3411-2012",
                Quantum::Resistant,
            ),
            (&["GOSTR3411"][..], "GOSTR3411", Quantum::Unknown),
        ] {
            for name in names {
                assert_eq!(read(name).name(), written, "{name}");
                assert_eq!(quantum(&read(name)), class, "{name}");
            }
        }
        let found = |spec: &AlgorithmSpec| {
            weaknesses(spec)
                .iter()
                .map(|weak| (weak.rule, weak.severity))
                .collect::<Vec<_>>()
        };
        let broken = |severity| vec![("weak/broken-hash", severity)];
        assert_eq!(found(&read("GOSTR3411-94")), broken(Severity::Medium));
        assert_eq!(found(&read("GOSTR3411-2012")), []);
        assert_eq!(found(&read("GOSTR3411")), []);
        // Collisions count in a signature, and not in an HMAC or in a key
        // derivation.
        for (digest, signed) in [
            (HashAlg::Gost3411_94, broken(Severity::High)),
            (HashAlg::Gost3411_2012, Vec::new()),
            (HashAlg::Gost3411, Vec::new()),
        ] {
            let over = |family| AlgorithmSpec::new(family).with_digest(digest);
            assert_eq!(found(&over(Family::Gost3410)), signed, "{digest:?}");
            assert_eq!(found(&over(Family::Hmac)), [], "{digest:?}");
            assert_eq!(found(&over(Family::Pbkdf2)), [], "{digest:?}");
        }
    }

    #[test]
    fn use_from_identity() {
        assert_eq!(
            stated_use(&AlgorithmSpec::new(Family::Ecdh)),
            Use::Confidentiality
        );
        assert_eq!(
            stated_use(&AlgorithmSpec::new(Family::Ecdsa)),
            Use::Signature
        );
        assert_eq!(
            stated_use(&AlgorithmSpec::new(Family::Rsa).bits(2048)),
            Use::Unstated
        );
        assert_eq!(
            stated_use(&AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep)),
            Use::Confidentiality
        );
        assert_eq!(
            stated_use(&AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pss)),
            Use::Signature
        );
        assert_eq!(stated_use(&AlgorithmSpec::new(Family::Ec)), Use::Unstated);
    }

    #[test]
    fn weak_today_rules() {
        let rsa = |bits| AlgorithmSpec::new(Family::Rsa).bits(bits);
        assert_eq!(rules(&rsa(512)), vec!["weak/key-size"]);
        // A stated absence of a padding, never one that was not read.
        assert!(rules(&rsa(2048)).is_empty());
        let raw = |bits| rsa(bits).scheme(RsaScheme::NoPadding);
        assert_eq!(rules(&raw(2048)), vec!["weak/rsa-without-padding"]);
        assert_eq!(
            rules(&raw(1024)),
            vec!["weak/rsa-without-padding", "weak/key-size"]
        );
        assert_eq!(weaknesses(&raw(2048))[0].severity, Severity::High);
        assert_eq!(weaknesses(&raw(2048))[0].cwe, Some(780));
        assert_eq!(stated_use(&raw(2048)), Use::SignsOrEncrypts);
        assert_eq!(weaknesses(&rsa(512))[0].severity, Severity::Critical);
        assert_eq!(weaknesses(&rsa(1024))[0].severity, Severity::High);
        assert!(rules(&rsa(2048)).is_empty());
        assert!(rules(&rsa(4096)).is_empty());
        let sha1_sig = AlgorithmSpec::new(Family::Rsa)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Sha1);
        assert_eq!(rules(&sha1_sig), vec!["weak/sha1-signature"]);
        let md5_sig = AlgorithmSpec::new(Family::Rsa)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(HashAlg::Md5);
        assert_eq!(weaknesses(&md5_sig)[0].severity, Severity::Critical);
        // SHA-1 in an HMAC or as a plain hash is not the signature rule.
        assert!(rules(&AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha1)).is_empty());
        assert!(rules(&HashAlg::Sha1.spec()).is_empty());
        assert_eq!(rules(&HashAlg::Md5.spec()), vec!["weak/broken-hash"]);
        assert_eq!(
            weaknesses(&AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Md5))[0].severity,
            Severity::Medium
        );
        // The length of a tag is no size of a key (RFC 4253, section 6.4).
        let hmac = AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256);
        for tag in [32, 64, 80, 96, 128] {
            assert!(rules(&hmac.clone().tag(tag)).is_empty(), "{tag}");
        }
        assert_eq!(rules(&hmac.clone().bits(64)), vec!["weak/key-size"]);
        assert_eq!(rules(&hmac.clone().tag(96).bits(64)), vec!["weak/key-size"]);
        assert!(rules(&hmac.tag(96).bits(256)).is_empty());
        assert_eq!(rules(&AlgorithmSpec::new(Family::Des)), vec!["weak/des"]);
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::TripleDes)),
            vec!["weak/triple-des"]
        );
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::Rc2).bits(40)),
            vec!["weak/rc2", "weak/key-size"]
        );
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::Rc2).bits(128)),
            vec!["weak/rc2"]
        );
        // The short key is spoken of only where no size is known.
        for (name, words) in [
            (
                "RC2-128",
                "RC2-128 is an obsolete cipher with blocks of 64 bits (RC2).",
            ),
            (
                "RC2-64",
                "RC2-64 is an obsolete cipher with blocks of 64 bits (RC2).",
            ),
            (
                "RC2-40",
                "RC2-40 is an obsolete cipher with blocks of 64 bits (RC2).",
            ),
            (
                "RC2",
                "RC2 is an obsolete cipher with blocks of 64 bits, often used with a 40-bit key \
                 (RC2).",
            ),
            (
                "CMAC-RC2",
                "CMAC-RC2 rests on an obsolete cipher with blocks of 64 bits, often used with a \
                 40-bit key (RC2).",
            ),
        ] {
            let spec = crate::knowledge::names::parse(name).unwrap();
            let found = weaknesses(&spec);
            let rc2 = found.iter().find(|one| one.rule == "weak/rc2").unwrap();
            assert_eq!(rc2.why, words, "{name}");
        }
        let sized = AlgorithmSpec::new(Family::Cmac).set("RC2-128");
        let found = weaknesses(&sized);
        let rc2 = found.iter().find(|one| one.rule == "weak/rc2").unwrap();
        assert!(rc2
            .why
            .ends_with("rests on an obsolete cipher with blocks of 64 bits (RC2)."));
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::Ecdsa).on(Curve::P192)),
            vec!["weak/curve"]
        );
        assert!(rules(&AlgorithmSpec::new(Family::Ecdsa).on(Curve::P256)).is_empty());
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Ecb)),
            vec!["weak/ecb"]
        );
        assert!(rules(&AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm)).is_empty());
        assert!(rules(
            &AlgorithmSpec::new(Family::Aes)
                .bits(128)
                .mode(Mode::Ccm)
                .tag(64)
        )
        .is_empty());
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::Dsa).bits(1024)),
            vec!["weak/dsa", "weak/key-size"]
        );
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::EvpBytesToKey).with_digest(HashAlg::Md5)),
            vec!["weak/broken-hash", "weak/key-derivation"]
        );
        assert_eq!(
            rules(
                &AlgorithmSpec::new(Family::OpenPgpS2k)
                    .set("salted")
                    .with_digest(HashAlg::Sha256)
            ),
            vec!["weak/key-derivation"]
        );
        assert!(rules(
            &AlgorithmSpec::new(Family::OpenPgpS2k)
                .set("iterated-salted")
                .with_digest(HashAlg::Sha256)
        )
        .is_empty());
        assert_eq!(
            rules(&AlgorithmSpec::new(Family::Kyber)),
            vec!["pq/pre-standard"]
        );
        // The Kyber groups of TLS, and a curve known only by its name.
        let mut draft = AlgorithmSpec::new(Family::Hybrid);
        draft.label = Some("X25519Kyber768Draft00".to_string());
        assert_eq!(rules(&draft), vec!["pq/pre-standard"]);
        let mut standard = AlgorithmSpec::new(Family::Hybrid);
        standard.label = Some("X25519MLKEM768".to_string());
        assert!(rules(&standard).is_empty());
        for weak in [
            "secp160r1",
            "sect163k1",
            "brainpoolP192r1",
            "prime192v2",
            "wap-wsg-idm-ecid-wtls9",
        ] {
            let spec = AlgorithmSpec::new(Family::Ecdsa).set(weak.to_string());
            assert_eq!(rules(&spec), vec!["weak/curve"], "{weak}");
        }
        assert!(rules(&AlgorithmSpec::new(Family::Ecdh).set("secp224k1".to_string())).is_empty());
        assert!(rules(&AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768")).is_empty());
    }

    #[test]
    fn only_rsa_encryption_with_the_old_padding_has_the_finding() {
        let rsa = |scheme| AlgorithmSpec::new(Family::Rsa).bits(2048).scheme(scheme);
        let old = rsa(RsaScheme::Pkcs1v15Encryption);
        assert_eq!(rules(&old), vec![RSA_ENCRYPTION_PADDING]);
        assert_eq!(weaknesses(&old)[0].severity, Severity::Medium);
        assert_eq!(weaknesses(&old)[0].cwe, Some(780));
        assert_eq!(
            rules(&old.bits(1024)),
            vec![RSA_ENCRYPTION_PADDING, "weak/key-size"]
        );
        for other in [
            RsaScheme::Oaep,
            RsaScheme::Pss,
            RsaScheme::Pkcs1v15Signature,
            // What was read does not say that it encrypts.
            RsaScheme::Pkcs1v15,
        ] {
            assert!(rules(&rsa(other)).is_empty(), "{other:?}");
        }
        assert!(rules(&AlgorithmSpec::new(Family::Rsa).bits(2048)).is_empty());
    }

    #[test]
    fn every_weakness_has_advice_and_a_cwe() {
        for family in Family::ALL {
            for w in weaknesses(&AlgorithmSpec::new(*family).bits(512).mode(Mode::Ecb)) {
                assert!(!w.advice.is_empty());
                assert!(!w.why.is_empty());
                assert!(w.cwe.is_some());
            }
        }
    }

    /// The old ciphers and hashes: what is published against them, and
    /// nothing where nothing is.
    #[test]
    fn old_algorithms_have_the_finding_their_source_gives() {
        use crate::assess::fips::{status as status_of, Approval};
        for (name, rule, severity, source) in [
            (
                "RC5-CBC",
                "weak/legacy-cipher",
                Severity::Medium,
                "RFC 2040",
            ),
            ("DESX", "weak/legacy-cipher", Severity::Medium, "NIST"),
            ("GOST28147", "weak/legacy-cipher", Severity::Medium, "NIST"),
            ("Magma", "weak/legacy-cipher", Severity::Medium, "NIST"),
            (
                "Skipjack",
                "weak/legacy-cipher",
                Severity::High,
                "SP 800-131A",
            ),
            ("A5/1", "weak/legacy-cipher", Severity::High, "(2010)"),
            ("A5/2", "weak/legacy-cipher", Severity::High, "(2010)"),
            ("CMEA", "weak/legacy-cipher", Severity::High, "(1997)"),
            (
                "RIPEMD-128",
                "weak/broken-hash",
                Severity::High,
                "ECRYPT-CSA",
            ),
            (
                "RIPEMD-256",
                "weak/broken-hash",
                Severity::High,
                "ECRYPT-CSA",
            ),
            (
                "RIPEMD128withRSA",
                "weak/broken-hash",
                Severity::Critical,
                "ECRYPT-CSA",
            ),
        ] {
            let spec = crate::knowledge::names::parse(name).expect(name);
            let found = weaknesses(&spec);
            assert_eq!(found.len(), 1, "{name}: {found:?}");
            assert_eq!(
                (found[0].rule, found[0].severity),
                (rule, severity),
                "{name}"
            );
            assert!(
                found[0].source.contains(source),
                "{name}: {}",
                found[0].source
            );
        }
        let old = |name: &str| crate::knowledge::names::parse(name).expect(name);
        for (name, status) in [
            ("Skipjack", Approval::LegacyUseOnly),
            ("RC5", Approval::NotApproved),
            ("des3-cbc-md5", Approval::NotApproved),
            ("des3-cbc-sha1", Approval::LegacyUseOnly),
        ] {
            let found = status_of(&old(name), crate::model::Basis::Read).approval;
            assert_eq!(found, status, "{name}");
        }
        // DES over a text and its hash: both are said.
        let kerberos = crate::knowledge::names::parse("des-cbc-md5").expect("des-cbc-md5");
        assert_eq!(rules(&kerberos), vec!["weak/broken-hash", "weak/des"]);
        // No source calls these broken. They are not approved by NIST.
        for name in ["RC6", "CAST6", "Kuznyechik", "SipHash", "RIPEMD-320"] {
            let spec = crate::knowledge::names::parse(name).expect(name);
            assert!(weaknesses(&spec).is_empty(), "{name}");
        }
    }

    #[test]
    fn a_code_on_a_weak_block_cipher_keeps_the_weakness_of_the_cipher() {
        let found = |name: &str| -> Vec<(String, Severity)> {
            let spec = crate::knowledge::names::parse(name).expect(name);
            weaknesses(&spec)
                .into_iter()
                .map(|finding| (finding.rule.to_string(), finding.severity))
                .collect()
        };
        for (name, rule, severity) in [
            ("CMAC-3DES", "weak/triple-des", Severity::High),
            ("3DES-CBC-MAC", "weak/triple-des", Severity::High),
            ("CMAC-3DES-168", "weak/triple-des", Severity::High),
            ("CKM_DES3_CMAC", "weak/triple-des", Severity::High),
            ("CMAC-DES", "weak/des", Severity::Critical),
            ("CMAC-RC2", "weak/rc2", Severity::High),
            ("CMAC-Blowfish", "weak/legacy-cipher", Severity::Medium),
            ("CMAC-RC5", "weak/legacy-cipher", Severity::Medium),
            ("CMAC-Skipjack", "weak/legacy-cipher", Severity::High),
        ] {
            assert_eq!(found(name), [(rule.to_string(), severity)], "{name}");
        }
        for name in [
            "CMAC",
            "CMAC-AES-128",
            "AES-XCBC-CMAC",
            "CMAC-Camellia",
            "AES-GMAC",
        ] {
            assert!(found(name).is_empty(), "{name}");
        }
    }
}
