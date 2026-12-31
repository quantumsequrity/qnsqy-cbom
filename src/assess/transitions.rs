//! The dates of NIST for each algorithm, by its curve, size or group.
//!
//! Source: NIST, Cryptographic Algorithm Transitions, of 30 December 2026
//! (<https://csrc.nist.gov/projects/crypto-transitions>). "The statuses and
//! dates on this page supersede the transition guidelines in SP 800-131A and
//! NIST IR 8547." The page as data stands in `tests/data/nist/`, and a test
//! compares every row of it with what this module says.
//!
//! The dates are those for new protection: making a signature and setting up
//! a key. What is disallowed today gets no year: a year to come would say
//! that it is allowed until then.

use super::classify::{curve_bits, is_below_112_bits};
use crate::knowledge::strength::classical_bits;
use crate::model::{AlgorithmSpec, Curve, Deadline, Family, HashAlg, RsaScheme};

/// The source of the dates.
pub const NIST_TRANSITIONS: &str = "NIST, Cryptographic Algorithm Transitions, 30 December 2026";
/// The dates of NIST and those for US federal agencies.
pub(super) const NIST_AND_ORDER: &str =
    "NIST, Cryptographic Algorithm Transitions, 30 December 2026; Executive Order 14412, section \
     4(b); OMB M-26-15";
/// The joint statement of five US agencies and the dates for US federal
/// agencies.
pub(super) const JOINT_AND_ORDER: &str =
    "ODNI, ONCD, NSA, CISA and NIST, joint statement on post-quantum cryptography, 30 December \
     2026; Executive Order 14412, section 4(b); OMB M-26-15";
/// All three.
pub(super) const NIST_JOINT_AND_ORDER: &str =
    "NIST, Cryptographic Algorithm Transitions, 30 December 2026; ODNI, ONCD, NSA, CISA and \
     NIST, joint statement on post-quantum cryptography, 30 December 2026; Executive Order \
     14412, section 4(b); OMB M-26-15";

/// The year of the table. What it calls deprecated on its first day is
/// deprecated since that day.
pub const YEAR_OF_THE_TABLE: u16 = 2026;

/// The year after which NIST plans to disallow RSA and elliptic curves in
/// general. A date of policy.
pub const YEAR_OF_THE_GENERAL_END: u16 = 2032;

/// The year after which NIST disallows curves below 384 bits.
pub(super) const YEAR_OF_THE_SHORT_CURVES: u16 = 2027;

/// Curves below 384 bits.
const SHORT_CURVES: Deadline = Deadline {
    deprecated_after: Some(YEAR_OF_THE_TABLE),
    disallowed_after: Some(YEAR_OF_THE_SHORT_CURVES),
};
/// The curves over a binary field of 409 and 571 bits.
const LONG_BINARY_CURVES: Deadline = Deadline {
    deprecated_after: Some(YEAR_OF_THE_TABLE),
    disallowed_after: Some(YEAR_OF_THE_GENERAL_END),
};
/// RSA and safe-prime groups of 2048 bits or more, P-384, P-521 and Ed448.
const THE_OTHERS: Deadline = Deadline {
    deprecated_after: Some(2028),
    disallowed_after: Some(YEAR_OF_THE_GENERAL_END),
};

/// What the table says of an algorithm that a quantum computer breaks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Transition {
    /// It has these dates
    Dated(Deadline),
    /// The dates go by the curve, which was not read
    CurveNotRead,
    /// The dates go by the size of the modulus, which was not read
    ModulusNotRead,
    /// The dates go by the group of Diffie-Hellman, which was not read
    GroupNotRead,
    /// It is disallowed today
    Disallowed,
    /// A signature over SHA-1, which NIST disallows today
    OverSha1,
    /// RSA with the padding of ANS X9.31, which NIST disallows for new
    /// signatures today
    AnsX931,
    /// The table has no row with its name. The joint statement asks to leave
    /// it, as every curve over a prime field other than P-384 and P-521
    LeaveEarly,
    /// The table has no row with its name
    NotNamed,
}

/// The dates that hold for an algorithm in every case, though its curve, size
/// or group was not read: by the end of 2028 NIST deprecates it, and by the
/// end of 2032 NIST disallows it, whichever it is. `None` where the dates are
/// known, or NIST gives none.
pub(super) fn at_the_latest(spec: &AlgorithmSpec) -> Option<Deadline> {
    match of(spec)? {
        Transition::CurveNotRead | Transition::ModulusNotRead | Transition::GroupNotRead => {
            Some(THE_OTHERS)
        }
        _ => None,
    }
}

/// What the hash of a signature makes of its dates. The table, at SHA-1:
/// "Digital signature generation - Disallowed". A signature over a hash that
/// is no hash function of FIPS 180-4 or FIPS 202 is no signature of the table.
/// The hash of an encryption (OAEP) is no hash of a signature.
fn by_its_hash(spec: &AlgorithmSpec) -> Option<Transition> {
    let signs = match spec.family {
        Family::Ecdsa | Family::EdDsa => true,
        Family::Rsa => matches!(
            spec.rsa_scheme,
            None | Some(RsaScheme::Pkcs1v15Signature | RsaScheme::Pss | RsaScheme::NoHash)
        ),
        _ => false,
    };
    let hash = spec.digest.filter(|_| signs)?;
    if hash == HashAlg::Sha1 {
        return Some(Transition::OverSha1);
    }
    let of_nist = matches!(
        hash.spec().family,
        Family::Sha2 | Family::Sha3 | Family::Shake
    );
    (!of_nist).then_some(Transition::NotNamed)
}

/// Whether an algorithm has to go before RSA and P-384 have to: its key or
/// curve is deprecated today, whatever hash it signs over.
pub(super) fn goes_first(spec: &AlgorithmSpec) -> bool {
    let mut key = spec.clone();
    key.digest = None;
    matches!(of(&key), Some(Transition::Dated(dates)) if deprecated_today(&dates))
}

/// Whether the name of an algorithm says the padding of ANS X9.31
/// (`RSA-X9.31`, `SHA256withRSA/X9.31`, `CKM_RSA_X9_31`, `RSA-X931`).
pub(super) fn names_ans_x931(name: &str) -> bool {
    let plain: String = name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    plain.split("x931").nth(1).is_some_and(|after| {
        // `X9.312` is something else; a size of the key can follow.
        !after.starts_with(|c: char| c.is_ascii_digit())
            || ["1024", "1536", "2048", "3072", "4096", "sha"]
                .iter()
                .any(|size| after.starts_with(size))
    })
}

/// The parameter set of an RSA key whose name says ANS X9.31.
pub(super) const ANS_X931: &str = "ANS X9.31";

/// The parameter set of a group of Diffie-Hellman whose file says that it is
/// no safe-prime group.
pub(super) const NO_SAFE_PRIME: &str = "no safe-prime group";

/// Whether an algorithm that has these dates is deprecated today.
#[must_use]
pub fn deprecated_today(dates: &Deadline) -> bool {
    dates
        .deprecated_after
        .is_some_and(|year| year <= YEAR_OF_THE_TABLE)
}

/// Whether an algorithm is on a curve over a prime field other than P-384 and
/// P-521, which the joint statement asks to leave: "Cryptography based on
/// Prime Field Elliptic Curves other than P-384 or P-521".
fn is_to_be_left(spec: &AlgorithmSpec) -> bool {
    let on_a_curve = match spec.family {
        // GOST R 34.10-2001 and 34.10-2012 are on curves over a prime field.
        Family::Sm2 | Family::Gost3410 | Family::Xdh | Family::EdDsa => return true,
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies => curve_bits(spec).is_some(),
        _ => false,
    };
    // Of a size alone the curve is not known.
    let named = spec.curve.is_some() || spec.parameter_set.is_some();
    on_a_curve
        && named
        && !matches!(spec.curve, Some(Curve::P384 | Curve::P521))
        && !spec.parameter_set.as_deref().is_some_and(is_binary)
}

/// Whether a curve held by its name is one over a binary field: `sect` in SEC
/// 2, `c2pnb`, `c2tnb` and `c2onb` in ANSI X9.62, groups 3 and 4 of IKE.
fn is_binary(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    ["sect", "c2pnb", "c2tnb", "c2onb", "oakley group "]
        .iter()
        .any(|start| lower.starts_with(start))
}

/// Whether SP 800-56A, and with it the rows of the table for key agreement,
/// names this curve: the curves over a prime and over a binary field of FIPS
/// 186-4.
fn is_for_key_agreement(spec: &AlgorithmSpec) -> bool {
    match (spec.curve, spec.parameter_set.as_deref()) {
        (Some(curve), _) => matches!(
            curve,
            Curve::P192 | Curve::P224 | Curve::P256 | Curve::P384 | Curve::P521
        ),
        (None, Some(name)) => is_listed_binary_curve(name),
        // The size alone.
        (None, None) => true,
    }
}

/// Whether a name is that of one of the curves K-233 to K-571 and B-233 to
/// B-571 of the table (its `aliases`).
pub(super) fn is_listed_binary_curve(name: &str) -> bool {
    let lower = name.trim().to_ascii_lowercase();
    matches!(
        lower.as_str(),
        "sect233k1"
            | "sect283k1"
            | "sect409k1"
            | "sect571k1"
            | "sect233r1"
            | "sect283r1"
            | "sect409r1"
            | "sect571r1"
    )
}

/// The dates of a curve by its security strength. The table, at the rows of
/// ECDSA: "Curves in SP 800-186, or other curves that meet FIPS 140 IG Annex
/// C.A (Use of non-Approved Elliptic Curves). Such a curve takes the status
/// for its security strength."
fn of_a_curve(spec: &AlgorithmSpec) -> Transition {
    let Some(strength) = classical_bits(spec) else {
        return Transition::CurveNotRead;
    };
    let binary = match spec.parameter_set.as_deref() {
        Some(name) => is_binary(name),
        // Of a size alone: no curve over a prime field in use has one of these.
        None => spec.curve.is_none() && matches!(curve_bits(spec), Some(409 | 571)),
    };
    Transition::Dated(match (strength, binary) {
        (0..=128, _) => SHORT_CURVES,
        (_, true) => LONG_BINARY_CURVES,
        (_, false) => THE_OTHERS,
    })
}

/// What the table says of an algorithm. `None` for one that no quantum
/// computer breaks, for a key below 112 bits of security, and for DSA and
/// ElGamal: the last three are disallowed today, and a finding of their own
/// says so.
pub(super) fn of(spec: &AlgorithmSpec) -> Option<Transition> {
    use Transition::{Dated, Disallowed, GroupNotRead, LeaveEarly, ModulusNotRead, NotNamed};
    if is_below_112_bits(spec) {
        return None;
    }
    let set = spec.parameter_set.as_deref();
    if let Some(kind) = by_its_hash(spec) {
        return Some(kind);
    }
    Some(match spec.family {
        Family::Rsa if set == Some(ANS_X931) => Transition::AnsX931,
        // "RSA key establishment not conforming to SP 800-56B", with the note
        // that the padding of PKCS #1 version 1.5 is the common case.
        Family::Rsa if spec.rsa_scheme == Some(RsaScheme::Pkcs1v15Encryption) => Disallowed,
        Family::Rsa => match spec.key_bits {
            Some(_) => Dated(THE_OTHERS),
            None => ModulusNotRead,
        },
        // No Diffie-Hellman of SP 800-56A: "not conforming".
        Family::Dh if matches!(set, Some("SRP" | NO_SAFE_PRIME)) => Disallowed,
        Family::Dh => match set {
            Some(name) if crate::knowledge::modp::has_a_small_subgroup(name) => Disallowed,
            Some(name) if super::fips::safe_prime_group_of_sp_800_56a(name) => Dated(THE_OTHERS),
            _ => GroupNotRead,
        },
        Family::Ecdh if set == Some("ECCPWD") => Disallowed,
        Family::Ecdh if set == Some("ECMQV") => Transition::CurveNotRead,
        // The groups GC256A to GC512C of TLS (RFC 9367), whose size is not
        // held here, are on curves over a prime field.
        Family::Ecdh if set.is_some_and(|name| name.starts_with("GC")) => LeaveEarly,
        Family::Xdh | Family::Sm2 | Family::Gost3410 => LeaveEarly,
        Family::Ec if matches!(spec.curve, Some(Curve::Curve25519 | Curve::Curve448)) => LeaveEarly,
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies if is_pairing(spec) => NotNamed,
        // ECIES sets up its key on a curve, as ECDH does.
        Family::Ecdh | Family::Ecies
            if curve_bits(spec).is_some() && !is_for_key_agreement(spec) =>
        {
            if set.is_some_and(is_binary) {
                NotNamed
            } else {
                LeaveEarly
            }
        }
        Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies | Family::EdDsa => {
            of_a_curve(spec)
        }
        _ => return None,
    })
}

/// The year that a plan reckons with for an algorithm that a quantum computer
/// breaks: the one after which NIST disallows it, and 0 for what it does not
/// allow for new keys today. Where the table has no year, the algorithm stands
/// with those that it can be, or that have to be left as early: a curve that
/// was not read can be one of those that end first, and the joint statement
/// asks to leave every curve over a prime field other than P-384 and P-521. A
/// size or a group that was not read has 2048 bits or more in nearly every
/// case, and those end last.
fn reckoned_end(spec: &AlgorithmSpec) -> u16 {
    use Transition::{
        AnsX931, CurveNotRead, Dated, Disallowed, GroupNotRead, LeaveEarly, ModulusNotRead,
        NotNamed, OverSha1,
    };
    // The key decides, whatever hash it signs over. Where somebody relies on a
    // signature over SHA-1, it is weak today and has a finding of its own.
    let mut key = spec.clone();
    key.digest = None;
    let end = |dates: Deadline| dates.disallowed_after.unwrap_or(YEAR_OF_THE_GENERAL_END);
    if is_below_112_bits(&key) || matches!(key.family, Family::Dsa | Family::ElGamal) {
        return 0;
    }
    // X25519 and X448 on their own fall under the row "Elliptic-curve DH and MQV
    // not conforming to SP 800-56A": disallowed for new keys. Curves for
    // pairings "should be mitigated immediately" (the joint statement).
    if key.family == Family::Xdh || is_pairing(&key) {
        return 0;
    }
    match of(&key) {
        Some(Disallowed | AnsX931 | OverSha1) => 0,
        Some(Dated(dates)) => end(dates),
        Some(CurveNotRead | LeaveEarly) => YEAR_OF_THE_SHORT_CURVES,
        // A curve over a binary field that the table does not list: by its
        // security strength.
        Some(NotNamed) => match of_a_curve(&key) {
            Dated(dates) => end(dates),
            _ => YEAR_OF_THE_SHORT_CURVES,
        },
        Some(ModulusNotRead | GroupNotRead) | None => YEAR_OF_THE_GENERAL_END,
    }
}

/// Whether an algorithm is the ECDHE or DHE of a cipher suite, which does not
/// name the group. An exchange with a name of its own (`GC256A`, the group
/// exchange of SSH) is agreed on that, whatever stands beside it.
pub(super) fn is_open_exchange(spec: &AlgorithmSpec) -> bool {
    spec.ephemeral
        && spec.parameter_set.is_none()
        && matches!(spec.family, Family::Dh | Family::Ecdh)
        && matches!(
            of(spec),
            Some(Transition::CurveNotRead | Transition::GroupNotRead)
        )
}

/// Whether an algorithm is a key exchange on a group with a name that such an
/// `exchange` can be agreed on: a curve for ECDHE, a prime group for DHE, of
/// the size that the exchange has where that was read. SRP, ECCPWD and ECMQV
/// are exchanges of their own and no groups, and the group exchange of SSH
/// names none: the server chooses it.
pub(super) fn is_group_for(spec: &AlgorithmSpec, exchange: &AlgorithmSpec) -> bool {
    let set = spec.parameter_set.as_deref();
    let named =
        set.is_some_and(|name| !matches!(name, "SRP" | "ECCPWD" | "ECMQV" | "group-exchange"));
    let of_its_size = exchange.key_bits.is_none() || exchange.key_bits == spec.key_bits;
    match exchange.family {
        Family::Ecdh => match spec.family {
            Family::Xdh => true,
            Family::Ecdh => spec.curve.is_some() || named,
            _ => false,
        },
        Family::Dh => spec.family == Family::Dh && named && of_its_size,
        _ => false,
    }
}

/// Whether an algorithm is on a curve made for pairings.
fn is_pairing(spec: &AlgorithmSpec) -> bool {
    spec.parameter_set
        .as_deref()
        .is_some_and(|name| pairing_curve(name).is_some())
}

/// The sizes of the curves of the kind BN that are in use: those of the
/// registry of CycloneDX, and 128 and 256 of `alt_bn128`, `bn256` and
/// `Fp256BN`.
const SIZES_OF_BN: &[&str] = &[
    "128", "158", "190", "222", "224", "254", "256", "286", "318", "350", "382", "384", "414",
    "446", "462", "478", "510", "512", "542", "574", "606", "638",
];

/// The word of a field for a curve that names one made for pairings, or the
/// signature scheme BLS, which rests on one. The registry of CycloneDX lists
/// three kinds: BLS ("pairing friendly curves, with embedding degree = 12 or
/// 24"), BN and MNT, and among the others `Fp256BN` and the like. `alt_bn128`
/// and `bn256` are names in use for curves of the kind BN, and `BW6` is the
/// kind of Brezing and Weng over a curve BLS12. The registry puts Bandersnatch
/// among the curves BLS (`bls/Bandersnatch`), and its name says nothing of
/// pairings: the name behind the kind decides.
#[must_use]
pub fn pairing_curve(name: &str) -> Option<String> {
    let kind = name
        .get(..4)
        .filter(|kind| kind.eq_ignore_ascii_case("bls/"));
    let name = kind.and_then(|_| name.get(4..)).unwrap_or(name);
    let words: Vec<&str> = words_of(name).collect();
    curve_for_pairings(&words)
        .or_else(|| {
            let lower = |word: &&&str| word.to_ascii_lowercase();
            let mnt = |word: &&&str| lower(word).strip_prefix("mnt").is_some_and(is_number);
            words.iter().find(mnt).map(|word| (*word).to_string())
        })
        .or_else(|| scheme_bls(&words))
}

/// The same for a name that somebody gave an entry, which can say anything
/// (`AES key on /mnt1/backup`, `bn-128 bit counter`, `BLS export key`). A
/// curve whose name cannot be another thing counts anywhere. A shorter one
/// counts only where every other word speaks of keys, signatures and curves.
#[must_use]
pub fn pairing_curve_in_a_name(name: &str) -> Option<String> {
    let words: Vec<&str> = words_of(name).collect();
    let found = curve_for_pairings(&words);
    let sure = found.as_deref().is_some_and(|curve| {
        let lower = curve.to_ascii_lowercase();
        ["bls12", "bls24", "bls48", "bw6", "fp"]
            .iter()
            .any(|start| lower.starts_with(start))
            && lower.len() > 5
    });
    if sure {
        return found;
    }
    let about_cryptography = words.iter().all(|word| {
        let lower = word.to_ascii_lowercase();
        BESIDE_A_PAIRING.contains(&lower.as_str())
            || is_number(&lower)
            || lower
                .strip_prefix("bn")
                .is_some_and(|size| SIZES_OF_BN.contains(&size))
    });
    found
        .or_else(|| scheme_bls(&words))
        .filter(|_| about_cryptography)
}

/// Words that stand beside a curve for pairings or the scheme BLS in the name
/// of an algorithm or a key.
const BESIDE_A_PAIRING: &[&str] = &[
    "aggregate",
    "alt",
    "and",
    "based",
    "bls",
    "bn",
    "curve",
    "ec",
    "ecc",
    "ecdh",
    "ecdsa",
    "g1",
    "g2",
    "key",
    "keypair",
    "kem",
    "multisignature",
    "on",
    "over",
    "pair",
    "pairing",
    "private",
    "public",
    "scheme",
    "secret",
    "sha",
    "sha256",
    "sig",
    "sign",
    "signature",
    "signatures",
    "signer",
    "signing",
    "threshold",
    "verification",
    "verify",
    "with",
];

fn words_of(name: &str) -> impl Iterator<Item = &str> {
    name.split(|c: char| !c.is_alphanumeric())
        .filter(|word| !word.is_empty())
}

fn is_number(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit())
}

/// The signature scheme BLS by its name.
fn scheme_bls(words: &[&str]) -> Option<String> {
    let scheme = words.iter().find(|word| word.eq_ignore_ascii_case("bls"))?;
    Some((*scheme).to_string())
}

/// The word that names a curve of the kinds BLS, BW6 and BN by its size.
fn curve_for_pairings(words: &[&str]) -> Option<String> {
    let sized = |word: &str| is_number(word) && (2..=3).contains(&word.len());
    words.iter().enumerate().find_map(|(at, word)| {
        let lower = word.to_ascii_lowercase();
        let next = words.get(at + 1).copied().filter(|next| is_number(next));
        let with_next = || next.map(|next| format!("{word}-{next}"));
        match lower.as_str() {
            "bls12" | "bls24" | "bls48" => Some(with_next().unwrap_or_else(|| (*word).to_string())),
            "bw6" => with_next(),
            "bn" => next
                .filter(|next| SIZES_OF_BN.contains(next))
                .and_then(|_| with_next()),
            _ => {
                let of_a_kind = lower
                    .strip_prefix("bls12")
                    .or_else(|| lower.strip_prefix("bls24"))
                    // The groups of the curve, as the names of keys in JOSE
                    // write them (`BLS12381G2`).
                    .map(|rest| rest.trim_end_matches("g1").trim_end_matches("g2"))
                    .is_some_and(sized)
                    || lower
                        .strip_prefix("bn")
                        .is_some_and(|size| SIZES_OF_BN.contains(&size))
                    || lower
                        .strip_prefix("fp")
                        .and_then(|rest| rest.split_once("bn"))
                        .is_some_and(|(size, end)| {
                            size.get(..3).is_some_and(is_number) && end.len() <= 1
                        });
                of_a_kind.then(|| (*word).to_string())
            }
        }
    })
}

/// The dates in words, for one algorithm or for several with the same.
fn dates_in_words(dates: Deadline) -> String {
    let since = match dates.deprecated_after {
        Some(YEAR_OF_THE_TABLE) => "deprecated since 30 December 2026".to_string(),
        Some(year) => format!("deprecated after {year}"),
        None => String::new(),
    };
    let until = match dates.disallowed_after {
        Some(YEAR_OF_THE_GENERAL_END) => {
            format!("disallowed after {YEAR_OF_THE_GENERAL_END} (planned)")
        }
        Some(year) => format!("disallowed after {year}"),
        None => String::new(),
    };
    format!("{since}, {until}")
}

/// The dates as the documents of this tool write them.
#[must_use]
pub fn as_property(dates: Deadline) -> Option<String> {
    let (deprecated, disallowed) = (dates.deprecated_after?, dates.disallowed_after?);
    let since = if deprecated == YEAR_OF_THE_TABLE {
        "deprecated since 2026-12-30".to_string()
    } else {
        format!("deprecated after {deprecated}")
    };
    let planned = if disallowed == YEAR_OF_THE_GENERAL_END {
        " (planned)"
    } else {
        ""
    };
    Some(format!("{since}; disallowed after {disallowed}{planned}"))
}

/// The most algorithms named beside one pair of dates.
const MOST_NAMED: usize = 8;

/// What the table says of the algorithms that something rests on.
pub(super) struct Said {
    /// The sentences, each with a space before it, or nothing
    pub words: String,
    /// The dates that end first
    pub first: Option<Deadline>,
    /// The year that a plan reckons with, 0 for today: of the one that has to
    /// go first
    pub reckoned_end: Option<u16>,
    /// The documents, or empty
    pub source: &'static str,
    /// Whether one of them is to be left before RSA and P-384 are: it is
    /// deprecated today, or the joint statement names it
    pub leave_early: bool,
}

impl Said {
    /// The sentences, with the dates for US federal agencies behind them.
    pub(super) fn with(&self, order: &str) -> String {
        if self.source.is_empty() {
            String::new()
        } else {
            format!("{}{order}", self.words)
        }
    }
}

/// The dates of the algorithms that something rests on. Those with the same
/// dates are said together; where all have the same, no name is needed.
pub(super) fn said_of(specs: &[AlgorithmSpec]) -> Said {
    said_of_each(specs, false)
}

/// The same behind a sentence that speaks of other algorithms as well: each
/// has its name.
pub(super) fn said_by_name(specs: &[AlgorithmSpec]) -> Said {
    said_of_each(specs, true)
}

fn said_of_each(specs: &[AlgorithmSpec], by_name: bool) -> Said {
    let mut by_kind: Vec<(Transition, Vec<String>)> = Vec::new();
    for spec in specs {
        let Some(kind) = of(spec) else {
            continue;
        };
        let name = spec.name();
        match by_kind.iter_mut().find(|(known, _)| *known == kind) {
            Some((_, names)) if names.contains(&name) => {}
            Some((_, names)) => names.push(name),
            None => by_kind.push((kind, vec![name])),
        }
    }
    let first = by_kind
        .iter()
        .filter_map(|(kind, _)| match kind {
            Transition::Dated(dates) => Some(*dates),
            _ => None,
        })
        .min_by_key(|dates| (dates.disallowed_after, dates.deprecated_after));
    // What ends first is said first.
    by_kind.sort_by_key(|(kind, _)| match kind {
        Transition::Disallowed | Transition::OverSha1 | Transition::AnsX931 => (0, None, None),
        Transition::Dated(dates) => (1, dates.disallowed_after, dates.deprecated_after),
        Transition::CurveNotRead => (2, None, None),
        Transition::ModulusNotRead => (3, None, None),
        Transition::GroupNotRead => (4, None, None),
        Transition::LeaveEarly | Transition::NotNamed => (5, None, None),
    });
    let mut leave: Vec<String> = Vec::new();
    // Those that have dates of NIST like P-384 and are to be left before it.
    for spec in specs {
        let name = spec.name();
        if of(spec) == Some(Transition::Dated(THE_OTHERS))
            && is_to_be_left(spec)
            && !leave.contains(&name)
        {
            leave.push(name);
        }
    }
    // An algorithm without a word of its own must not pass for one with the
    // dates of the others.
    let alone = !by_name && by_kind.len() == 1 && specs.iter().all(|spec| of(spec).is_some());
    let mut of_nist: Vec<String> = Vec::new();
    for (kind, names) in &mut by_kind {
        names.sort();
        let more = names.len() > MOST_NAMED;
        names.truncate(MOST_NAMED);
        if more {
            names.push("others".to_string());
        }
        let named = super::join_names(names);
        // Beside dates that are known, the others are only named.
        let open = match kind {
            Transition::CurveNotRead => Some("curve"),
            Transition::ModulusNotRead => Some("size"),
            Transition::GroupNotRead => Some("group"),
            _ => None,
        };
        if let (Some(what), Some(_)) = (open, first) {
            of_nist.push(format!("{named} by the {what}, which was not read"));
            continue;
        }
        let words = match kind {
            Transition::Dated(dates) => dates_in_words(*dates),
            Transition::Disallowed => "disallowed".to_string(),
            Transition::OverSha1 => {
                of_nist.push("a new signature over SHA-1 is disallowed".to_string());
                continue;
            }
            Transition::AnsX931 => {
                of_nist.push(
                    "a new signature by RSA with the padding of ANS X9.31 is disallowed".to_string(),
                );
                continue;
            }
            Transition::CurveNotRead => {
                "the size of the curve was not read; curves below 384 bits are deprecated since 30 December \
                 2026 and disallowed after 2027, K-409, B-409, K-571 and B-571 deprecated since \
                 the same day and disallowed after 2032 (planned), P-384, P-521 and Ed448 \
                 deprecated after 2028 and disallowed after 2032 (planned)"
                    .to_string()
            }
            Transition::ModulusNotRead => {
                "the size was not read; RSA with 2048 bits or more is deprecated after 2028 and \
                 disallowed after 2032 (planned), with fewer it is disallowed"
                    .to_string()
            }
            Transition::GroupNotRead => {
                "the group was not read; safe-prime groups of 2048 bits or more are deprecated \
                 after 2028 and disallowed after 2032 (planned), all others are disallowed"
                    .to_string()
            }
            Transition::LeaveEarly => {
                leave.append(names);
                continue;
            }
            Transition::NotNamed => continue,
        };
        of_nist.push(if alone {
            words
        } else {
            match kind {
                Transition::Dated(_) | Transition::Disallowed => format!("{named} {words}"),
                _ => format!("{named}: {words}"),
            }
        });
    }
    let mut words = String::new();
    if !of_nist.is_empty() {
        words = format!(" NIST: {}.", of_nist.join("; "));
    }
    if !leave.is_empty() {
        leave.sort();
        words.push_str(&format!(
            " NSA, CISA, NIST and others ask to leave {} on an accelerated timeline, as every \
             curve over a prime field other than P-384 and P-521.",
            super::join_names(&leave)
        ));
    }
    // "Elliptic-curve DH and MQV not conforming to SP 800-56A": the row of the
    // table for X25519 and X448. It is about a scheme that stands alone.
    let mut outside: Vec<String> = specs
        .iter()
        .filter(|spec| spec.family == Family::Xdh)
        .map(AlgorithmSpec::name)
        .collect();
    outside.sort();
    outside.dedup();
    if !outside.is_empty() {
        let (own, it) = match outside.as_slice() {
            [_] => ("its", "it"),
            _ => ("their", "them"),
        };
        words.push_str(&format!(
            " NIST does not approve {} on {own} own, because SP 800-56A Rev. 3 does not have \
             {it}; hybrids with ML-KEM are not affected.",
            super::join_names(&outside)
        ));
    }
    let of_the_table = !of_nist.is_empty() || !outside.is_empty();
    let source = match (by_kind.is_empty(), of_the_table, leave.is_empty()) {
        (true, _, _) => "",
        (_, true, true) => NIST_AND_ORDER,
        (_, true, false) => NIST_JOINT_AND_ORDER,
        (_, false, false) => JOINT_AND_ORDER,
        (_, false, true) => "Executive Order 14412, section 4(b); OMB M-26-15",
    };
    let leave_early = !leave.is_empty() || specs.iter().any(goes_first);
    Said {
        words,
        first,
        reckoned_end: specs.iter().map(reckoned_end).min(),
        source,
        leave_early,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::names;

    fn read(name: &str) -> AlgorithmSpec {
        names::parse(name).unwrap_or_else(|| panic!("{name}"))
    }

    fn said(list: &[&str]) -> Said {
        let specs: Vec<AlgorithmSpec> = list.iter().map(|name| read(name)).collect();
        said_of(&specs)
    }

    #[test]
    fn one_pair_of_dates_needs_no_name_and_several_have_theirs() {
        let one = said(&["ECDSA-P-256", "Ed25519"]);
        assert_eq!(
            one.words,
            " NIST: deprecated since 30 December 2026, disallowed after 2027."
        );
        assert_eq!(one.source, NIST_AND_ORDER);
        assert!(one.leave_early);
        let two = said(&["RSA-2048", "ECDSA-P-256"]);
        assert_eq!(
            two.words,
            " NIST: ECDSA-P-256 deprecated since 30 December 2026, disallowed after 2027; \
             RSA-2048 deprecated after 2028, disallowed after 2032 (planned)."
        );
        // The years are those of the one that ends first, in any order.
        for list in [["RSA-2048", "ECDSA-P-256"], ["ECDSA-P-256", "RSA-2048"]] {
            assert_eq!(said(&list).first, Some(SHORT_CURVES));
        }
        // What was not read is named in short beside dates that are known.
        assert_eq!(
            said(&["RSA-2048", "RSA-SHA-256", "ECDSA"]).words,
            " NIST: RSA-2048 deprecated after 2028, disallowed after 2032 (planned); ECDSA by the \
             curve, which was not read; RSA-PKCS1-1.5-SHA-256 by the size, which was not read."
        );
        // DSA has no date, and does not pass for one that has.
        assert_eq!(
            said(&["DSA-2048", "RSA-2048"]).words,
            " NIST: RSA-2048 deprecated after 2028, disallowed after 2032 (planned)."
        );
        let none = said(&["DSA-2048"]);
        assert_eq!((none.words.as_str(), none.source), ("", ""));
        let rsa = said(&["RSA-3072"]);
        assert!(!rsa.leave_early);
    }

    #[test]
    fn what_was_not_read_gets_both_cases_and_no_year() {
        for (name, word) in [
            ("ECDSA", "curves below 384 bits"),
            ("ECDH", "curves below 384 bits"),
            ("RSA", "RSA with 2048 bits or more"),
            ("FFDH-2048", "safe-prime groups"),
        ] {
            let found = said(&[name]);
            assert!(found.words.contains(word), "{name}: {}", found.words);
            assert!(found.words.contains("not read"), "{name}: {}", found.words);
            assert!(found.words.contains("after 2032 (planned)"), "{name}");
            assert_eq!(found.first, None, "{name}");
            assert_eq!(found.source, NIST_AND_ORDER, "{name}");
            assert!(!found.leave_early, "{name}");
        }
    }

    #[test]
    fn x25519_has_the_joint_statement_and_no_date_of_nist() {
        for (name, source) in [
            ("X25519", NIST_JOINT_AND_ORDER),
            ("X448", NIST_JOINT_AND_ORDER),
            ("ECDH-brainpoolP384r1", JOINT_AND_ORDER),
            ("ECDH-secp256k1", JOINT_AND_ORDER),
            ("SM2", JOINT_AND_ORDER),
            ("GOSTR3410", JOINT_AND_ORDER),
        ] {
            let found = said(&[name]);
            assert!(!found.words.contains("NIST:"), "{name}: {}", found.words);
            assert!(
                found.words.contains("accelerated timeline"),
                "{name}: {}",
                found.words
            );
            assert_eq!(found.first, None, "{name}");
            assert_eq!(found.source, source, "{name}");
            assert!(found.leave_early, "{name}");
            // The table has a row for schemes outside SP 800-56A: said without
            // a year, and not as a date.
            let own = " NIST does not approve ";
            let of_nist = source == NIST_JOINT_AND_ORDER;
            assert_eq!(found.words.contains(own), of_nist, "{name}");
            assert!(!found.words.contains("disallowed"), "{name}");
        }
        assert!(
            said(&["X25519"]).words.ends_with(
                " NIST does not approve x25519 on its own, because SP 800-56A Rev. 3 does not \
                 have it; hybrids with ML-KEM are not affected."
            ),
            "{}",
            said(&["X25519"]).words
        );
        assert!(said(&["X448", "X25519", "X448"]).words.ends_with(
            " NIST does not approve x25519 and x448 on their own, because SP 800-56A Rev. 3 does \
             not have them; hybrids with ML-KEM are not affected."
        ));
        let both = said(&["X25519", "ECDH-P-384"]);
        assert_eq!(both.source, NIST_JOINT_AND_ORDER);
        assert!(both
            .words
            .contains("NIST: ECDH-P-384 deprecated after 2028"));
        assert!(both.words.contains(" NIST does not approve x25519 on"));
        // A hybrid has neither.
        let hybrid = said(&["X25519MLKEM768"]);
        assert_eq!((hybrid.words.as_str(), hybrid.source), ("", ""));
    }

    #[test]
    fn a_signature_that_nist_disallows_today_has_no_year() {
        for name in [
            "RSA-PKCS1-1.5-SHA-1-2048",
            "ECDSA-P-256-SHA-1",
            "RSA-PSS-SHA-1-3072",
        ] {
            let found = said(&[name]);
            assert_eq!(
                found.words, " NIST: a new signature over SHA-1 is disallowed.",
                "{name}"
            );
            assert_eq!(found.first, None, "{name}");
            assert_eq!(at_the_latest(&read(name)), None, "{name}");
        }
        // The curve goes first all the same.
        assert!(said(&["ECDSA-P-256-SHA-1"]).leave_early);
        assert!(!said(&["RSA-PKCS1-1.5-SHA-1-2048"]).leave_early);
        // The table does not name MD5: no year, and nothing said for NIST.
        assert_eq!(said(&["RSA-PKCS1-1.5-MD5-2048"]).words, "");
        // The hash of an encryption is no hash of a signature.
        for name in ["RSA-OAEP-SHA-1-2048", "RSA-PKCS1-1.5-SHA-256-2048"] {
            assert_eq!(said(&[name]).first, Some(THE_OTHERS), "{name}");
        }
        // The key of a certificate keeps its dates beside such a signature.
        let both = said(&["RSA-2048", "RSA-PKCS1-1.5-SHA-1-2048"]);
        assert_eq!(
            both.words,
            " NIST: a new signature over SHA-1 is disallowed; RSA-2048 deprecated after 2028, \
             disallowed after 2032 (planned)."
        );
        assert_eq!(both.first, Some(THE_OTHERS));
        for (name, wanted) in [
            ("RSA-X9.31-2048", true),
            ("SHA256withRSA/X9.31", true),
            ("CKM_SHA1_RSA_X9_31", true),
            ("RSA-X931", true),
            ("RSA-2048", false),
            ("X9.312 key", false),
        ] {
            assert_eq!(names_ans_x931(name), wanted, "{name}");
        }
        let x931 = said_of(&[read("RSA-2048").set(ANS_X931)]);
        assert_eq!(
            x931.words,
            " NIST: a new signature by RSA with the padding of ANS X9.31 is disallowed."
        );
        assert_eq!(x931.first, None);
    }

    /// The place in a plan of everything that has no year, beside some that
    /// have one.
    #[test]
    fn what_has_no_year_is_reckoned_with_one() {
        for (year, names) in [
            // Not allowed for new keys or signatures today.
            (
                0,
                &[
                    "X25519",
                    "X448",
                    "FFDH-SRP",
                    "FFDH-modp2048s256",
                    "DSA-2048",
                    "ElGamal-2048",
                    "RSA-1024",
                    "ECDSA-P-192",
                    "EC-BLS12-381",
                ][..],
            ),
            // Curves below 384 bits, what can be one, and what the joint
            // statement asks to leave as early.
            (
                2027,
                &[
                    "ECDSA-P-256",
                    "ECDSA-P-256-SHA-1",
                    "Ed25519",
                    "ECDSA",
                    "EdDSA",
                    "ECDH",
                    "ECDH-brainpoolP384r1",
                    "ECDH-secp256k1",
                    "SM2",
                    "GOSTR3410",
                ][..],
            ),
            (
                2032,
                &[
                    "RSA",
                    "RSA-2048",
                    "RSA-PKCS1-1.5-SHA-1-2048",
                    "RSA-PKCS1-1.5-MD5-2048",
                    "FFDH-2048",
                    "ECDSA-P-384",
                    "ECDSA-sect409k1",
                    "Ed448",
                ][..],
            ),
        ] {
            for name in names {
                assert_eq!(reckoned_end(&read(name)), year, "{name}");
            }
        }
        assert_eq!(reckoned_end(&read("RSA-2048").set(ANS_X931)), 0);
        // Of several the one that has to go first counts.
        let several = said(&["RSA-2048", "ECDH-P-256", "X25519"]);
        assert_eq!(several.reckoned_end, Some(0));
        assert_eq!(said(&["RSA-2048", "ECDSA"]).reckoned_end, Some(2027));
        assert_eq!(said(&[]).reckoned_end, None);
    }

    #[test]
    fn every_curve_over_a_prime_field_but_two_is_to_be_left() {
        for name in [
            "Ed448",
            "ECDSA-brainpoolP384r1",
            "SM2",
            "ECIES-secp256k1",
            "ECDHE-GC256A",
        ] {
            let found = said(&[name]);
            let own = read(name).name();
            assert!(
                found.words.contains(&format!("ask to leave {own} on")),
                "{name}: {}",
                found.words
            );
            assert!(found.leave_early, "{name}");
        }
        for name in [
            "ECDSA-P-384",
            "ECDH-P-521",
            "ECIES-P-256",
            "ECIES-P-384",
            "ECIES",
            "ECDSA-sect571k1",
            "RSA-2048",
        ] {
            let words = said(&[name]).words;
            assert!(!words.contains("ask to leave"), "{name}: {words}");
        }
        assert_eq!(said(&["Ed448"]).first, Some(THE_OTHERS));
        assert_eq!(said(&["SM2"]).first, None);
    }

    /// ECIES sets up a key on a curve, as ECDH does.
    #[test]
    fn ecies_has_the_dates_of_its_curve() {
        for name in [
            "P-256",
            "P-384",
            "P-521",
            "P-192",
            "sect409k1",
            "sect571k1",
            "sect239k1",
            "secp256k1",
            "brainpoolP384r1",
        ] {
            let (ecies, ecdh) = (format!("ECIES-{name}"), format!("ECDH-{name}"));
            assert_eq!(of(&read(&ecies)), of(&read(&ecdh)), "{name}");
        }
        assert_eq!(said(&["ECIES-P-256"]).first, Some(SHORT_CURVES));
        assert_eq!(said(&["ECIES-P-384"]).first, Some(THE_OTHERS));
        // Without a curve both cases are said, with the source.
        let open = said(&["ECIES"]);
        assert!(open.words.contains("the size of the curve was not read"));
        assert_eq!((open.first, open.source), (None, NIST_AND_ORDER));
        assert_eq!(at_the_latest(&read("ECIES")), Some(THE_OTHERS));
    }

    /// The group exchange of SSH takes a group that the server chooses (RFC
    /// 4419): its name is no group, neither for itself nor for a cipher suite.
    #[test]
    fn a_group_that_the_server_chooses_was_not_read() {
        let exchange = read("FFDHE-group-exchange");
        assert!(!is_open_exchange(&exchange));
        assert!(!is_group_for(&exchange, &read("FFDHE")));
        assert!(is_group_for(&read("FFDHE-ffdhe3072"), &read("FFDHE")));
        assert!(is_open_exchange(&read("FFDHE")) && is_open_exchange(&read("ECDHE")));
        // An exchange on a group that has a name or a size is agreed on that
        // one, whatever stands beside it.
        for name in ["ECDHE-GC256A", "ECDHE-P-256", "FFDHE-modp3072"] {
            assert!(!is_open_exchange(&read(name)), "{name}");
        }
        assert!(is_group_for(&read("FFDHE-ffdhe2048"), &read("FFDHE-2048")));
        assert!(!is_group_for(&read("FFDHE-ffdhe3072"), &read("FFDHE-2048")));
    }

    #[test]
    fn a_name_in_words_is_no_curve_for_pairings() {
        for (name, curve) in [
            ("BLS12-381", "BLS12-381"),
            ("backup of bls12_381 keys", "bls12-381"),
            ("BLS12381G2", "BLS12381G2"),
            ("BLS", "BLS"),
            ("BLS signature", "BLS"),
            ("BLS private key", "BLS"),
            ("alt_bn128", "bn128"),
            ("BN-254", "BN-254"),
        ] {
            assert_eq!(
                pairing_curve_in_a_name(name).as_deref(),
                Some(curve),
                "{name}"
            );
        }
        for name in [
            "AES key on /mnt1/backup",
            "bn-128 bit counter",
            "bn128 bit counter",
            "BLS export key",
            "invoice BN-256",
            "BN-123",
            "mnt4",
            "bls/Bandersnatch",
        ] {
            assert_eq!(pairing_curve_in_a_name(name), None, "{name}");
        }
        // A field for a curve says one.
        assert_eq!(pairing_curve("mnt/mnt4").as_deref(), Some("mnt4"));
        assert_eq!(pairing_curve("bls/Bandersnatch"), None);
    }

    #[test]
    fn a_curve_for_pairings_is_known_by_a_word_of_its_own() {
        for (name, curve) in [
            ("BLS12-381", "BLS12-381"),
            ("BLS signature on BLS12-381", "BLS12-381"),
            ("bls12_381", "bls12-381"),
            ("bls/BLS12-377", "BLS12-377"),
            ("BLS24-477", "BLS24-477"),
            ("BLS", "BLS"),
            ("bn254", "bn254"),
            ("BN-254", "BN-254"),
            ("alt_bn128", "bn128"),
            ("bn/bn638", "bn638"),
            ("Fp254BNb", "Fp254BNb"),
            ("Fp256BN", "Fp256BN"),
            ("mnt/mnt2/1", "mnt2"),
            ("bw6-761", "bw6-761"),
        ] {
            assert_eq!(pairing_curve(name).as_deref(), Some(curve), "{name}");
        }
        for name in [
            "",
            "-",
            "ECDSA-P-256",
            "brainpoolP256r1",
            "BLAKE2b-512",
            "TLS",
            "BLSX",
            "UBLS",
            "bnlearn",
            "BN",
            "BN_mod_exp",
            "BN-mod-256",
            "bn2",
            "fp256",
            "FP-BN",
            "bw6",
            "mnt",
            "\u{e9}bls12\u{e9}",
        ] {
            assert_eq!(pairing_curve(name), None, "{name}");
        }
    }

    #[test]
    fn the_property_says_since_and_planned() {
        let of = |name: &str| super::super::classify::deadline(&read(name)).and_then(as_property);
        for (name, words) in [
            (
                "EC-P-256",
                "deprecated since 2026-12-30; disallowed after 2027",
            ),
            (
                "ECDSA-sect571k1",
                "deprecated since 2026-12-30; disallowed after 2032 (planned)",
            ),
            (
                "RSA-2048",
                "deprecated after 2028; disallowed after 2032 (planned)",
            ),
        ] {
            assert_eq!(of(name).as_deref(), Some(words), "{name}");
        }
        assert_eq!(of("RSA"), None);
        assert_eq!(of("X25519"), None);
    }
}
