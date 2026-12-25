//! DNSSEC keys: the `K<name>+<alg>+<tag>.key` and `.private` files that
//! `dnssec-keygen` writes, and `DNSKEY` and `KEY` records in zone files. With them the
//! records that rest on such a key or on a hash: `DS` and `CDS`, `NSEC3PARAM`
//! and `NSEC3`, and `RRSIG`.
//!
//! A DNSKEY record carries its algorithm as a number from the IANA registry
//! "DNS Security Algorithm Numbers" and the public key in a form each
//! algorithm defines (RFC 3110 for RSA, RFC 6605 for ECDSA, RFC 8080 for
//! Ed25519 and Ed448). The public key is rebuilt the way a certificate
//! carries it, so the same key elsewhere is the same asset.
//!
//! DNSSEC keys sign: a transition date governs them, and the registry
//! itself marks some algorithms as not to be used.

use super::keys::{self, KeyFacts, KeyProtection};
use super::network::Setting;
use super::times::{self, Times};
use super::{unread, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Basis, Curve, Family, Found, HashAlg, KeyState, Occurrence, ProtocolType,
    RsaScheme,
};
use crate::parse::looks_like_text;
use crate::parse::pem::{decode_base64, find_ignoring_case};
use std::collections::{BTreeMap, BTreeSet};

/// What this reader looks for.
pub const ABOUT: &str =
    "DNSSEC: DNSKEY, KEY, DS, NSEC3 and RRSIG records in key files and zone files, \
     and the private key files of dnssec-keygen";

/// Why a file named for a private key gives none
pub(super) const NO_PRIVATE_VALUE: &str = "the file holds no private value";
/// The most keys read from one file.
const MAX_KEYS: usize = 2000;

/// The algorithms of the registry that this tool reads: number, mnemonic,
/// and the registry's word on signing with it.
pub(crate) static ALGORITHMS: &[(u8, &str, &str)] = &[
    (1, "RSAMD5", "MUST NOT"),
    (2, "DH", ""),
    (3, "DSA", "MUST NOT"),
    (5, "RSASHA1", "MUST NOT"),
    (6, "DSA-NSEC3-SHA1", "MUST NOT"),
    (7, "RSASHA1-NSEC3-SHA1", "MUST NOT"),
    (8, "RSASHA256", "RECOMMENDED"),
    (10, "RSASHA512", "NOT RECOMMENDED"),
    (12, "ECC-GOST", "MUST NOT"),
    (13, "ECDSAP256SHA256", "RECOMMENDED"),
    (14, "ECDSAP384SHA384", "MAY"),
    (15, "ED25519", "RECOMMENDED"),
    (16, "ED448", "MAY"),
    (17, "SM2SM3", "MAY"),
    (18, "MLDSA44", "MAY"),
    (23, "ECC-GOST12", "MAY"),
    (253, "PRIVATEDNS", "MAY"),
    (254, "PRIVATEOID", "MAY"),
];

fn rsa(digest: HashAlg) -> AlgorithmSpec {
    AlgorithmSpec::new(Family::Rsa)
        .scheme(RsaScheme::Pkcs1v15Signature)
        .with_digest(digest)
}

/// The algorithm of a DNSSEC algorithm number, without the key's size.
pub(super) fn algorithm(number: u8) -> Option<AlgorithmSpec> {
    Some(match number {
        1 => rsa(HashAlg::Md5),
        2 => AlgorithmSpec::new(Family::Dh),
        3 | 6 => AlgorithmSpec::new(Family::Dsa).with_digest(HashAlg::Sha1),
        5 | 7 => rsa(HashAlg::Sha1),
        8 => rsa(HashAlg::Sha256),
        10 => rsa(HashAlg::Sha512),
        12 | 23 => AlgorithmSpec::new(Family::Gost3410),
        13 => AlgorithmSpec::new(Family::Ecdsa)
            .on(Curve::P256)
            .with_digest(HashAlg::Sha256),
        14 => AlgorithmSpec::new(Family::Ecdsa)
            .on(Curve::P384)
            .with_digest(HashAlg::Sha384),
        15 => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
        16 => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
        17 => AlgorithmSpec::new(Family::Sm2).with_digest(HashAlg::Sm3),
        18 => AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-44"),
        0 => return None,
        _ => AlgorithmSpec::unknown(format!("DNSSEC algorithm {number}")),
    })
}

pub(super) fn mnemonic(number: u8) -> Option<(&'static str, &'static str)> {
    ALGORITHMS
        .iter()
        .find(|a| a.0 == number)
        .map(|a| (a.1, a.2))
}

/// What a DNSKEY's public key data says, by algorithm.
fn public_key(number: u8, data: &[u8]) -> Option<KeyFacts> {
    let spec = algorithm(number)?;
    let mut facts = match number {
        // RFC 3110: the length of the exponent (one byte, or zero and two
        // bytes), the exponent, the modulus.
        1 | 5 | 7 | 8 | 10 => {
            let (length, rest) = match data.first().copied()? {
                0 => (
                    usize::from(u16::from_be_bytes([*data.get(1)?, *data.get(2)?])),
                    data.get(3..)?,
                ),
                n => (usize::from(n), data.get(1..)?),
            };
            let exponent = rest.get(..length)?;
            let modulus = rest.get(length..)?;
            let mut facts = keys::rsa_from_magnitudes(modulus, exponent)?;
            // The key is an RSA key; the record says how it signs.
            let bits = facts.spec.key_bits;
            facts.spec = spec.maybe_bits(bits);
            facts
        }
        // RFC 6605: the two coordinates, one after the other.
        13 | 14 => {
            let curve = if number == 13 {
                Curve::P256
            } else {
                Curve::P384
            };
            let size = (curve.field_bits() as usize).div_ceil(8);
            if data.len() != 2 * size {
                return None;
            }
            let mut point = vec![4u8];
            point.extend_from_slice(data);
            let mut facts = keys::ec_from_point(Family::Ec, curve, &point);
            facts.spec = spec;
            facts
        }
        15 if data.len() == 32 => keys::raw_public_key(spec, "1.3.101.112", data),
        16 if data.len() == 57 => keys::raw_public_key(spec, "1.3.101.113", data),
        _ => keys::bare_facts(spec, Basis::FamilyOnly),
    };
    if facts.identity().is_none() {
        // Keep distinct public keys distinct without claiming a DNS key tag.
        facts.public_bytes = Some([b"DNSKEY\0".as_slice(), &[number], data].concat());
    }
    Some(facts)
}

fn notes(facts: &mut KeyFacts, number: u8, flags: Option<u16>) {
    if number != 2 && facts.spec.family != Family::Unknown {
        facts.notes.push((
            "key.usedForConfidentiality".to_string(),
            "false".to_string(),
        ));
    }
    facts
        .notes
        .push(("dnssec.algorithm".to_string(), number.to_string()));
    if let Some((name, signing)) = mnemonic(number) {
        facts
            .notes
            .push(("dnssec.mnemonic".to_string(), name.to_string()));
        if !signing.is_empty() {
            facts.notes.push((
                "dnssec.registry.useForSigning".to_string(),
                signing.to_string(),
            ));
        }
    }
    if let Some(flags) = flags {
        // Bit 7 is the zone key flag, bit 15 the secure entry point
        // (RFC 4034 section 2.1.1): 257 is a key-signing key.
        let role = match (flags & 0x0100 != 0, flags & 0x0001 != 0) {
            (true, true) => "key-signing key (KSK)",
            (true, false) => "zone-signing key (ZSK)",
            _ => "not a zone key",
        };
        facts
            .notes
            .push(("dnssec.role".to_string(), role.to_string()));
        if flags & REVOKE != 0 {
            facts
                .notes
                .push(("dnssec.revoked".to_string(), "true".to_string()));
        }
    }
}

/// What is said of the key in a KEY record. What the registry says about
/// signing is for the keys of a zone, and is left out.
fn notes_of_host(facts: &mut KeyFacts, number: u8, flags: u16) {
    let mut note = |name: &str, value: String| facts.notes.push((name.to_string(), value));
    note("dnssec.algorithm", number.to_string());
    if let Some((name, _)) = mnemonic(number) {
        note("dnssec.mnemonic", name.to_string());
    }
    let role = if flags & ZONE_KEY == 0 {
        "key of a host or a user in a KEY record, for signed requests and updates (SIG(0)): not a \
         zone key"
    } else {
        "zone key in a KEY record, which DNSKEY has replaced (RFC 3755)"
    };
    note("dnssec.role", role.to_string());
}

/// The bit of the flags that takes a key out of use: a resolver "MUST
/// consider this key permanently invalid for all purposes except for
/// validating the revocation" (RFC 5011, section 3).
const REVOKE: u16 = 0x0080;

/// Write the state of a key whose flags say that it is revoked.
fn put_revoked(flags: u16, bom_ref: &str, out: &mut Found) {
    if flags & REVOKE == 0 {
        return;
    }
    let mut entries = out.assets.iter_mut().rev();
    if let Some(entry) = entries.find(|a| a.bom_ref == bom_ref) {
        times::withdraw(entry, KeyState::Deactivated, "its REVOKE bit is set");
    }
}

/// A public key in the settings of a name server, where it stands for a zone
/// that is trusted: the fields of a `DNSKEY` record. Returns whether it was
/// read.
pub(super) fn trusted_key(
    flags: u16,
    number: u8,
    encoded: &str,
    occurrence: &Occurrence,
    out: &mut Found,
) -> bool {
    let facts = decode_base64(encoded).and_then(|data| public_key(number, &data));
    let Some(mut facts) = facts else {
        return false;
    };
    notes(&mut facts, number, Some(flags));
    let reference = keys::emit_public_key(out, &facts, "DNSSEC trust anchor", occurrence);
    put_revoked(flags, &reference, out);
    true
}

/// Whether a word names a record that holds a key. `CDNSKEY` is a `DNSKEY`
/// that a zone offers to its parent, in the same format (RFC 7344, 3.2).
fn is_key_record(word: &str) -> bool {
    word.eq_ignore_ascii_case("DNSKEY") || word.eq_ignore_ascii_case("CDNSKEY")
}

/// The number of an algorithm in a record: "an unsigned decimal integer or an
/// algorithm mnemonic" (RFC 4034, sections 2.2, 3.2 and 5.3), by the names of
/// the registry and by those of BIND (`SECALGNAMES` in its `rcode.c`).
pub(super) fn number_of(field: &str) -> Option<u8> {
    let named = |name: &str| name.eq_ignore_ascii_case(field);
    field.parse().ok().or_else(|| {
        ALGORITHMS
            .iter()
            .map(|row| (row.0, row.1))
            .chain(NAMES_OF_BIND.iter().copied())
            .find(|(_, name)| named(name))
            .map(|row| row.0)
    })
}

/// The flags of a DNSKEY: a number (RFC 4034, section 2.2), or the names that
/// BIND reads, as `ZONE|KSK` (`keyflags` in its `rcode.c`).
fn flags_of(field: &str) -> Option<u16> {
    field.parse().ok().or_else(|| {
        field.split('|').try_fold(0, |flags, name| {
            Some(match name.to_ascii_uppercase().as_str() {
                "ZONE" => flags | 0x0100,
                "KSK" => flags | 0x0001,
                "FLAG8" => flags | REVOKE,
                _ => return None,
            })
        })
    })
}

/// The flags of a KEY record: a number, decimal or hexadecimal, or the names
/// that BIND reads for those that have a meaning (`keyflags` in its
/// `rcode.c`). RFC 3445, section 4, keeps the bit of a zone key alone.
fn flags_of_host(field: &str) -> Option<u16> {
    let hex = field
        .strip_prefix("0x")
        .or_else(|| field.strip_prefix("0X"));
    if let Some(hex) = hex {
        return u16::from_str_radix(hex, 16).ok();
    }
    field.parse().ok().or_else(|| {
        field.split('|').try_fold(0, |flags, name| {
            Some(match name.to_ascii_uppercase().as_str() {
                "NOCONF" => flags | 0x4000,
                "NOAUTH" => flags | 0x8000,
                "NOKEY" => flags | NO_KEY,
                "HOST" => flags | 0x0200,
                "ZONE" => flags | ZONE_KEY,
                "KSK" => flags | 0x0001,
                "USER" | "SIG0" => flags,
                name => {
                    let signs = name.strip_prefix("SIG")?.parse::<u16>().ok()?;
                    flags | (signs <= 15).then_some(signs)?
                }
            })
        })
    })
}

/// "If both bits are one, the \"no key\" value, there is no key information and
/// the RR stops after the algorithm octet" (RFC 2535, section 3.1.2).
const NO_KEY: u16 = 0xC000;
/// The bit of a key for a zone, in KEY as in DNSKEY.
const ZONE_KEY: u16 = 0x0100;

/// The protocol of a KEY record (RFC 2535, section 3.1.3): 3 is DNSSEC, and
/// RFC 3445, section 3, allows no other one since.
fn protocol_of_host(field: &str) -> Option<u8> {
    field.parse().ok().or_else(|| {
        Some(match field.to_ascii_uppercase().as_str() {
            "TLS" => 1,
            "EMAIL" => 2,
            "DNSSEC" => 3,
            "IPSEC" => 4,
            "ALL" => 255,
            _ => return None,
        })
    })
}

/// Whether a text has a KEY record: the word alone is one of the language.
fn has_a_host_key(text: &str) -> bool {
    text.lines().any(|line| {
        let bare = |c: char| matches!(c, '(' | ')');
        let mut words = line.split_whitespace();
        words.any(|word| word.eq_ignore_ascii_case("KEY") || word.eq_ignore_ascii_case("TYPE25"))
            && words
                .map(|word| word.trim_matches(bare))
                .find(|word| !word.is_empty())
                .is_some_and(|next| next == "\\#" || flags_of_host(next).is_some())
    })
}

/// Names of algorithms that BIND reads and that the registry has not.
const NAMES_OF_BIND: &[(u8, &str)] = &[
    (6, "NSEC3DSA"),
    (7, "NSEC3RSASHA1"),
    (12, "ECCGOST"),
    (13, "ECDSA256"),
    (14, "ECDSA384"),
    (252, "INDIRECT"),
];

/// The hash functions of a DS record: number, name, the length of the digest
/// in bytes, and the registry's word on using it for a delegation.
static DIGESTS: &[(u8, &str, usize, &str)] = &[
    (1, "SHA-1", 20, "MUST NOT"),
    (2, "SHA-256", 32, "RECOMMENDED"),
    (3, "GOST R 34.11-94", 32, "MUST NOT"),
    (4, "SHA-384", 48, "MAY"),
    (5, "GOST R 34.11-2012", 32, "MAY"),
    (6, "SM3", 32, "MAY"),
];

/// The number of the hash of a DS record: "an unsigned decimal integer" (RFC
/// 4034, section 5.3), for which BIND reads names too, with and without the
/// hyphen (`DSDIGESTNAMES` in its `rcode.c`).
fn digest_number_of(field: &str) -> Option<u8> {
    field.parse().ok().or_else(|| {
        let name = field.to_ascii_uppercase().replace('-', "");
        Some(match name.as_str() {
            "SHA1" => 1,
            "SHA256" => 2,
            "GOST" => 3,
            "SHA384" => 4,
            "GOST2012" => 5,
            "SM3" => 6,
            _ => return None,
        })
    })
}

fn digest(number: u8) -> Option<HashAlg> {
    Some(match number {
        1 => HashAlg::Sha1,
        2 => HashAlg::Sha256,
        3 | 5 => HashAlg::Gost3411,
        4 => HashAlg::Sha384,
        6 => HashAlg::Sm3,
        _ => return None,
    })
}

/// The kinds of records that this reader takes from a zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Key,
    ChildKey,
    /// `KEY`: the key of a host or a user, and not of the zone
    HostKey,
    Delegation,
    ChildDelegation,
    Signature,
    HashedNames,
    HashedName,
}

/// Names and numbers of these records in the registry of IANA.
const KINDS: &[(&str, u16, Kind)] = &[
    ("DNSKEY", 48, Kind::Key),
    ("CDNSKEY", 60, Kind::ChildKey),
    ("KEY", 25, Kind::HostKey),
    ("DS", 43, Kind::Delegation),
    ("CDS", 59, Kind::ChildDelegation),
    ("RRSIG", 46, Kind::Signature),
    ("NSEC3PARAM", 51, Kind::HashedNames),
    ("NSEC3", 50, Kind::HashedName),
];

/// Other records of a zone. A line with one of them holds none of the above,
/// whatever words stand in it.
const OTHER_RECORDS: &[&str] = &[
    "A",
    "AAAA",
    "AFSDB",
    "APL",
    "CAA",
    "CERT",
    "CNAME",
    "CSYNC",
    "DHCID",
    "DLV",
    "DNAME",
    "EUI48",
    "EUI64",
    "HINFO",
    "HIP",
    "HTTPS",
    "IPSECKEY",
    "KX",
    "LOC",
    "MX",
    "NAPTR",
    "NS",
    "NSEC",
    "NXT",
    "OPENPGPKEY",
    "PTR",
    "RP",
    "SIG",
    "SMIMEA",
    "SOA",
    "SPF",
    "SRV",
    "SSHFP",
    "SVCB",
    "TLSA",
    "TXT",
    "URI",
    "ZONEMD",
];

/// The number in `TYPE48` or `CLASS1`, the name of a type or a class by its
/// number (RFC 3597, section 5).
fn number_behind(what: &str, word: &str) -> Option<u16> {
    let (name, number) = word.split_at_checked(what.len())?;
    name.eq_ignore_ascii_case(what).then_some(())?;
    number.parse().ok()
}

fn type_number(word: &str) -> Option<u16> {
    number_behind("TYPE", word)
}

fn kind_of(word: &str) -> Option<Kind> {
    let number = type_number(word);
    KINDS
        .iter()
        .find(|(name, own, _)| name.eq_ignore_ascii_case(word) || number == Some(*own))
        .map(|row| row.2)
}

fn is_type(word: &str) -> bool {
    kind_of(word).is_some()
        || type_number(word).is_some()
        || OTHER_RECORDS.iter().any(|o| o.eq_ignore_ascii_case(word))
}

fn is_class(word: &str) -> bool {
    ["IN", "CH", "HS"]
        .iter()
        .any(|class| class.eq_ignore_ascii_case(word))
        || number_behind("CLASS", word).is_some()
}

/// `3600`, or with the units of BIND: `1h30m`.
fn is_ttl(word: &str) -> bool {
    word.starts_with(|c: char| c.is_ascii_digit())
        && word
            .chars()
            .all(|c| c.is_ascii_digit() || "smhdwSMHDW".contains(c))
}

/// Adds the words of a line of a zone file to `words`, without its comment
/// (RFC 1035, section 5.1). Parentheses are no words: they are counted in
/// `open`. A text in quotes is one word that begins with its quote.
fn add_words(line: &str, words: &mut Vec<String>, open: &mut usize) {
    let mut word = String::new();
    let mut quoted = false;
    let mut chars = line.chars();
    while let Some(c) = chars.next() {
        match c {
            '\\' => {
                word.push(c);
                word.extend(chars.next());
            }
            '"' => {
                quoted = !quoted;
                word.push(c);
            }
            _ if quoted => word.push(c),
            ';' => break,
            '(' | ')' => {
                *open = if c == '(' {
                    open.saturating_add(1)
                } else {
                    open.saturating_sub(1)
                };
                words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            }
            _ if c.is_whitespace() => {
                words.extend((!word.is_empty()).then(|| std::mem::take(&mut word)));
            }
            _ => word.push(c),
        }
    }
    words.extend((!word.is_empty()).then_some(word));
}

/// Where the type of a record stands among its words.
struct Head {
    /// The place behind the type
    fields: usize,
    kind: Option<Kind>,
    begins_a_zone: bool,
    class: bool,
    ttl: bool,
    /// The line has a name in front, as a record has
    named: bool,
    /// This name has a dot in it, as that of a domain
    dotted: bool,
}

/// Finds the type of a record: `[name] [ttl] [class] type ...`, where the time
/// and the class come in any order. A line that begins with a blank leaves out
/// the name; in a document the whole record may be indented.
fn head(words: &[String], blank: bool) -> Option<Head> {
    let at = |start: usize, named: bool| {
        let (mut class, mut ttl) = (false, false);
        let name = start.checked_sub(1).and_then(|before| words.get(before));
        let mut place = start;
        loop {
            let word = words.get(place)?;
            place += 1;
            if !class && is_class(word) {
                class = true;
            } else if !ttl && is_ttl(word) {
                ttl = true;
            } else if is_type(word) && !words.get(place).is_some_and(|next| is_class(next)) {
                return Some(Head {
                    fields: place,
                    kind: kind_of(word),
                    begins_a_zone: word.eq_ignore_ascii_case("SOA") && (class || ttl),
                    class,
                    ttl,
                    named,
                    dotted: name.is_some_and(|name| name.contains('.')),
                });
            } else {
                return None;
            }
        }
    };
    if blank {
        at(0, true).or_else(|| at(1, true))
    } else {
        at(1, true).or_else(|| at(0, false))
    }
}

/// What a record says.
enum Record {
    Key {
        flags: u16,
        number: u8,
        data: Vec<u8>,
    },
    Delegation {
        number: u8,
        digest: u8,
    },
    Signature {
        number: u8,
    },
    HashedNames {
        hash: u8,
        iterations: u16,
        salt: usize,
    },
    /// The request to a parent to remove the keys of a zone
    Removal,
}

/// The bytes of a hexadecimal text.
fn hex_bytes(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() / 2);
    let mut digits = text.chars().map(|c| c.to_digit(16));
    while let Some(high) = digits.next() {
        let byte = high? * 16 + digits.next()??;
        out.push(u8::try_from(byte).ok()?);
    }
    Some(out)
}

fn key_record(kind: Kind, flags: u16, protocol: u8, number: u8, data: Vec<u8>) -> Option<Record> {
    // `CDNSKEY 0 3 0 AA==` asks the parent to remove the key: it holds none
    // (RFC 8078, section 4, with erratum 5049).
    if number == 0 && kind == Kind::ChildKey {
        return Some(Record::Removal);
    }
    if kind == Kind::HostKey {
        if flags & NO_KEY == NO_KEY {
            return Some(Record::Removal);
        }
        return (protocol != 0 && !data.is_empty()).then_some(Record::Key {
            flags,
            number,
            data,
        });
    }
    (protocol == 3).then_some(Record::Key {
        flags,
        number,
        data,
    })
}

fn delegation_record(kind: Kind, number: u8, digest: u8, length: usize) -> Option<Record> {
    if number == 0 {
        // `CDS 0 0 0 00`, as above.
        return (kind == Kind::ChildDelegation).then_some(Record::Removal);
    }
    // A digest that is too short is one that was cut off.
    let whole = match DIGESTS.iter().find(|row| row.0 == digest) {
        Some(row) => row.2 == length,
        None => length > 0,
    };
    whole.then_some(Record::Delegation { number, digest })
}

/// Reads the fields of a record as its own format has them. `None` for a
/// record that is cut off or that breaks the format.
fn fields_of(kind: Kind, fields: &[String]) -> Option<Record> {
    if fields.first().is_some_and(|word| word == "\\#") {
        let length: usize = fields.get(1)?.parse().ok()?;
        let data = hex_bytes(&fields.get(2..)?.concat())?;
        return (data.len() == length)
            .then(|| bytes_of(kind, &data))
            .flatten();
    }
    // The request to remove the keys, as RFC 8078 itself writes it in section
    // 4: with one digit in place of a byte, which erratum 5049 puts right.
    let removal: &[&str] = match kind {
        Kind::ChildDelegation => &["0", "0", "0", "0"],
        Kind::ChildKey => &["0", "3", "0", "0"],
        _ => &[],
    };
    if !removal.is_empty() && fields == removal {
        return Some(Record::Removal);
    }
    match kind {
        Kind::Key | Kind::ChildKey => {
            let [flags, protocol, number, key @ ..] = fields else {
                return None;
            };
            let data = decode_base64(&key.concat())?.to_vec();
            key_record(
                kind,
                flags_of(flags)?,
                match protocol.as_str() {
                    name if name.eq_ignore_ascii_case("DNSSEC") => 3,
                    number => number.parse().ok()?,
                },
                number_of(number)?,
                data,
            )
        }
        Kind::HostKey => {
            let [flags, protocol, number, key @ ..] = fields else {
                return None;
            };
            let flags = flags_of_host(flags)?;
            // Such a record stops behind the algorithm.
            if flags & NO_KEY == NO_KEY && key.is_empty() {
                return Some(Record::Removal);
            }
            let data = decode_base64(&key.concat())?.to_vec();
            key_record(
                kind,
                flags,
                protocol_of_host(protocol)?,
                number_of(number)?,
                data,
            )
        }
        Kind::Delegation | Kind::ChildDelegation => {
            let [tag, number, digest, value @ ..] = fields else {
                return None;
            };
            tag.parse::<u16>().ok()?;
            let digest = digest_number_of(digest)?;
            let length = hex_bytes(&value.concat())?.len();
            delegation_record(kind, number_of(number)?, digest, length)
        }
        Kind::Signature => {
            // The type covered, the algorithm, the number of labels, the time
            // to live, end and begin, the tag of the key, the name of the
            // signer, the signature (RFC 4034, section 3.2).
            let [covered, number, labels, ttl, _, _, tag, _, value @ ..] = fields else {
                return None;
            };
            labels.parse::<u8>().ok()?;
            tag.parse::<u16>().ok()?;
            let whole = is_ttl(ttl)
                && covered.starts_with(|c: char| c.is_ascii_alphabetic())
                && !value.is_empty()
                && decode_base64(&value.concat()).is_some();
            let number = number_of(number)?;
            whole.then_some(Record::Signature { number })
        }
        Kind::HashedNames | Kind::HashedName => {
            let [hash, flags, iterations, salt, rest @ ..] = fields else {
                return None;
            };
            flags.parse::<u8>().ok()?;
            // A NSEC3 record goes on with the next name.
            if rest.is_empty() != (kind == Kind::HashedNames) {
                return None;
            }
            let salt = match salt.as_str() {
                "-" => 0,
                salt => hex_bytes(salt)?.len(),
            };
            Some(Record::HashedNames {
                // BIND reads the one name that there is.
                hash: match hash.as_str() {
                    name if name.eq_ignore_ascii_case("SHA-1") => 1,
                    number => number.parse().ok()?,
                },
                iterations: iterations.parse().ok()?,
                salt,
            })
        }
    }
}

/// Reads a record that is written in the form for unknown types, as its bytes
/// (RFC 3597, section 5).
fn bytes_of(kind: Kind, data: &[u8]) -> Option<Record> {
    match kind {
        Kind::Key | Kind::ChildKey | Kind::HostKey => {
            let [high, low, protocol, number, key @ ..] = data else {
                return None;
            };
            let flags = u16::from_be_bytes([*high, *low]);
            key_record(kind, flags, *protocol, *number, key.to_vec())
        }
        Kind::Delegation | Kind::ChildDelegation => {
            let [_, _, number, digest, value @ ..] = data else {
                return None;
            };
            delegation_record(kind, *number, *digest, value.len())
        }
        // Eighteen bytes, the name of the signer and the signature.
        Kind::Signature => (data.len() > 19)
            .then(|| data.get(2))
            .flatten()
            .map(|number| Record::Signature { number: *number }),
        Kind::HashedNames | Kind::HashedName => {
            let [hash, _, high, low, length, rest @ ..] = data else {
                return None;
            };
            let salt = usize::from(*length);
            let whole = match kind {
                Kind::HashedNames => rest.len() == salt,
                _ => rest.len() > salt,
            };
            whole.then_some(Record::HashedNames {
                hash: *hash,
                iterations: u16::from_be_bytes([*high, *low]),
                salt,
            })
        }
    }
}

/// Whether a line that could not be read is a damaged record, and not a
/// sentence with the name of a record in it (`used in DS records`).
fn is_damaged(head: &Head, kind: Kind, fields: &[String], zone: bool) -> bool {
    let given = head.class || head.ttl;
    let first = fields.first().map(String::as_str);
    let begins = match kind {
        // The flags that a key can have.
        Kind::Key | Kind::ChildKey if !zone && !given => {
            matches!(first, Some("0" | "256" | "257" | "384" | "385"))
        }
        Kind::Key | Kind::ChildKey if first.is_some_and(|f| flags_of(f).is_some()) => true,
        Kind::HostKey => {
            (zone || given) && first.is_some_and(|f| f == "\\#" || flags_of_host(f).is_some())
        }
        Kind::Signature => zone && first.is_some_and(is_type),
        // The two letters `DS` stand in other tables too. Behind a number
        // alone they are a record when the name in front is that of a domain.
        Kind::Delegation if !zone && !head.class && !head.dotted => false,
        _ => {
            (zone || given)
                && first.is_some_and(|f| f == "\\#" || f.bytes().all(|b| b.is_ascii_digit()))
        }
    };
    head.named && (begins || (head.class && head.ttl) || (zone && given))
}

/// Records that say the same, which are one entry with all their places.
type Same = (Kind, u8, u8, u16, usize);

/// The records of a file beside its keys.
#[derive(Default)]
struct Others {
    /// By what they say: the first lines, and how many there are
    groups: BTreeMap<Same, (Vec<u32>, u64)>,
    /// The algorithms of the keys in the file
    keys: BTreeSet<u8>,
}

impl Others {
    fn add(&mut self, same: Same, line: u32, most: usize) {
        let (lines, total) = self.groups.entry(same).or_default();
        *total = total.saturating_add(1);
        if lines.len() < most.max(1) {
            lines.push(line);
        }
    }

    /// Writes the entries. A signature beside a key of its algorithm says
    /// nothing that the key does not say, and neither does a NSEC3 record
    /// beside the same parameters of its zone.
    fn emit(self, rel: &str, out: &mut Found) {
        let parameters: BTreeSet<_> = self
            .groups
            .keys()
            .filter(|same| same.0 == Kind::HashedNames)
            .map(|same| (same.1, same.3, same.4))
            .collect();
        for ((kind, number, digest_type, iterations, salt), (lines, total)) in self.groups {
            let Some(line) = lines.first().copied() else {
                continue;
            };
            let label = match kind {
                Kind::Signature if self.keys.contains(&number) => continue,
                Kind::HashedName if parameters.contains(&(number, iterations, salt)) => continue,
                Kind::Key | Kind::ChildKey | Kind::HostKey => continue,
                Kind::Signature => "DNSSEC RRSIG records",
                Kind::HashedNames | Kind::HashedName => "DNSSEC NSEC3 parameters",
                Kind::Delegation => "DNSSEC DS records",
                Kind::ChildDelegation => "DNSSEC CDS records",
            };
            let mut s = Setting::new(label, ProtocolType::Other, line);
            if matches!(kind, Kind::HashedNames | Kind::HashedName) {
                s.note("dnssec.nsec3.hash", number.to_string());
                s.note("dnssec.nsec3.iterations", iterations.to_string());
                s.note("dnssec.nsec3.saltLength", salt.to_string());
                // The only one there is (RFC 5155, section 4.1.1).
                if number == 1 {
                    s.algorithm(line, "digest", HashAlg::Sha1.spec());
                } else {
                    s.unknown("dnssec.nsec3.hash.notRecognised");
                }
            } else {
                s.note("dnssec.algorithm", number.to_string());
                if let Some((name, signing)) = mnemonic(number) {
                    s.note("dnssec.mnemonic", name);
                    if !signing.is_empty() {
                        s.note("dnssec.registry.useForSigning", signing);
                    }
                }
                if let Some(spec) = algorithm(number) {
                    s.algorithm(line, "signature", spec);
                }
            }
            if matches!(kind, Kind::Delegation | Kind::ChildDelegation) {
                s.note("dnssec.digestType", digest_type.to_string());
                match digest(digest_type) {
                    Some(hash) => s.algorithm(line, "digest", hash.spec()),
                    None => s.unknown("dnssec.digest.notRecognised"),
                }
                if let Some(row) = DIGESTS.iter().find(|row| row.0 == digest_type) {
                    s.note(USE_FOR_DELEGATION, row.3);
                }
            }
            s.emit(rel, out);
            if let Some(entry) = out.assets.last_mut().filter(|a| a.name == label) {
                let more = lines.iter().skip(1);
                entry.occurrences.extend(
                    more.map(|line| Occurrence::at(rel).line(*line).symbol(label.to_string())),
                );
                entry.occurrence_total = total;
            }
        }
    }
}

/// The property with the registry's word on the hash of a DS record.
pub(crate) const USE_FOR_DELEGATION: &str = "dnssec.registry.useForDelegation";

/// A `DNSKEY` record somewhere in a line, as a document or a program shows it:
/// `... DNSKEY <flags> <protocol> <algorithm> <base64 ...>`.
fn dnskey_within(text: &str) -> Option<Record> {
    let mut words = text.split_whitespace().skip_while(|w| !is_key_record(w));
    let kind = kind_of(words.next()?)?;
    let fields: Vec<String> = words
        .map(|w| w.trim_matches(|c| c == '(' || c == ')').to_string())
        .collect();
    fields_of(kind, &fields)
}

/// The fields of a private key file that hold nothing secret: the format, the
/// algorithm, the public values, the times of the key, and the name of a key
/// that another store holds. A value under any other name is taken for a
/// private one.
const PUBLIC_FIELDS: &[&str] = &[
    "Private-key-format",
    "Algorithm",
    "Bits",
    "Modulus",
    "PublicExponent",
    "Prime(p)",
    "Subprime(q)",
    "Base(g)",
    "Generator(g)",
    "Public_value(y)",
    "Engine",
    "Label",
    "Created",
    "Publish",
    "Activate",
    "Revoke",
    "Inactive",
    "Delete",
    "DSPublish",
    "SyncPublish",
    "SyncDelete",
    "Predecessor",
    "Successor",
    "MaxTTL",
    "RollPeriod",
];

/// Writes the times of a key into its entry. A key with a day on which it "is
/// to be activated. After that date, the key is included in the zone and used
/// to sign it" (`dnssec-keygen`, Timing Options) is active from that day on.
fn put_times(times: &Times, bom_ref: &str, now: i64, out: &mut Found) {
    let active = times.activated.is_some_and(|time| time <= now);
    times.put(out, bom_ref, active.then_some(KeyState::Active), now);
}

/// The private key file of `dnssec-keygen`.
fn private_file(text: &str, rel: &str, now: i64, out: &mut Found) -> bool {
    let mut number: Option<u8> = None;
    let mut line_of_algorithm = 1u32;
    for (index, line) in text.lines().enumerate().take(40) {
        if let Some(rest) = line.strip_prefix("Algorithm:") {
            number = rest.split_whitespace().next().and_then(|n| n.parse().ok());
            line_of_algorithm = u32::try_from(index + 1).unwrap_or(1);
        }
    }
    let spec = number
        .and_then(algorithm)
        .unwrap_or_else(|| AlgorithmSpec::unknown("DNSSEC private key algorithm not read"));
    // The size of an RSA key is the size of its modulus.
    let modulus_bits = text
        .lines()
        .find_map(|l| l.strip_prefix("Modulus:"))
        .and_then(|value| decode_base64(value.trim()))
        .and_then(|bytes| {
            let first = bytes.iter().position(|b| *b != 0)?;
            let top = *bytes.get(first)?;
            let length = u32::try_from(bytes.len() - first).ok()?;
            Some(length * 8 - top.leading_zeros())
        });
    let bits = (spec.family == Family::Rsa)
        .then_some(modulus_bits)
        .flatten();
    let basis = if bits.is_some() || spec.curve.is_some() || spec.parameter_set.is_some() {
        Basis::Read
    } else {
        Basis::FamilyOnly
    };
    let mut facts = keys::bare_facts(spec.maybe_bits(bits), basis);
    if let Some(number) = number {
        notes(&mut facts, number, None);
    }
    // Only a file that holds a private value has a key in the clear. One
    // that names a key of a hardware module (`Engine`, `Label`) has none,
    // and neither has one that is cut off before the key.
    let field = |wanted: &dyn Fn(&str) -> bool| {
        text.lines().any(|line| {
            line.split_once(':')
                .is_some_and(|(name, value)| wanted(name.trim()) && !value.trim().is_empty())
        })
    };
    let protection = if field(&|name| !PUBLIC_FIELDS.contains(&name)) {
        KeyProtection::Clear
    } else {
        if field(&|name| matches!(name, "Engine" | "Label")) {
            facts.notes.push((
                "dnssec.privateKey".to_string(),
                "held in another key store that the file names (Engine, Label)".to_string(),
            ));
        } else {
            facts
                .notes
                .push(("key.familyFromLabel".to_string(), "true".to_string()));
            facts.notes.push(("read".to_string(), "false".to_string()));
            facts
                .notes
                .push(("read.reason".to_string(), NO_PRIVATE_VALUE.to_string()));
        }
        KeyProtection::NotRead
    };
    // The file is identified by what it holds, hashed with this tool's own
    // prefix. The key itself is never written out.
    let occurrence = Occurrence::at(rel).line(line_of_algorithm);
    let mut times = Times::default();
    for line in text.lines().take(100) {
        times.bind_line(line);
    }
    let reference = keys::emit_private_key(
        out,
        &facts,
        "DNSSEC private key file",
        protection,
        text.as_bytes(),
        &occurrence,
    );
    put_times(&times, &reference, now, out);
    true
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let text = crate::parse::text(data);
    if text.starts_with("Private-key-format:") {
        private_file(&text, &rel, cx.now_unix, out);
        return Ok(());
    }
    if may_hold_records(&text) {
        let told = unread::tells_of_settings(&rel, text.as_bytes());
        let others = zone(&text, &rel, told, cx, out);
        // A key in a document is a key. What the other records say is told
        // of there, as a setting is.
        let before = out.assets.len();
        others.emit(&rel, out);
        if told {
            super::only_told(out, before);
        }
    }
    Ok(())
}

/// Whether a word of the text names one of the records.
fn may_hold_records(text: &str) -> bool {
    let bytes = text.as_bytes();
    [&b"DNSKEY"[..], b"RRSIG", b"NSEC3"]
        .iter()
        .any(|name| find_ignoring_case(bytes, name).is_some())
        || ([&b"DS"[..], b"TYPE"]
            .iter()
            .any(|name| find_ignoring_case(bytes, name).is_some())
            && text.split_whitespace().any(|word| kind_of(word).is_some()))
        || (find_ignoring_case(bytes, b"KEY").is_some() && has_a_host_key(text))
}

/// The most lines of a record in parentheses.
const MAX_LINES: usize = 65;

/// Reads the records of a zone file. `told` for a document or program code: a
/// line that is no record says nothing there. Returns the records beside the
/// keys.
fn zone(text: &str, rel: &str, told: bool, cx: &Ctx<'_>, out: &mut Found) -> Others {
    let without_comment =
        |line: &'_ str| -> String { line.split(';').next().unwrap_or(line).to_string() };
    let mut others = Others::default();
    let mut count = 0usize;
    // Whether the file is a zone: it has a directive or the record SOA, or a
    // name that `dnssec-signzone` gives.
    let name = rel.rsplit(['/', '\\']).next().unwrap_or(rel);
    let mut in_a_zone = name.starts_with("dsset-") || name.starts_with("keyset-");
    // The times stand in the comments right above the record of a key file.
    let mut times = Times::default();
    let lines: Vec<&str> = text.lines().collect();
    let mut next = 0usize;
    while let Some(line) = lines.get(next).copied() {
        let index = next;
        next += 1;
        if line.starts_with(';') {
            times.bind_line(line);
            continue;
        }
        if line.trim().is_empty() {
            continue;
        }
        let stated = std::mem::take(&mut times);
        let blank = line.starts_with(char::is_whitespace);
        let mut open = 0usize;
        let mut words = Vec::new();
        add_words(line, &mut words, &mut open);
        let directive = |name: &str| words.first().is_some_and(|w| w.eq_ignore_ascii_case(name));
        if directive("$TTL") || directive("$ORIGIN") {
            in_a_zone = true;
            continue;
        }
        if directive("$GENERATE") {
            // `$GENERATE 1-9 $ DS ...` stands for many records.
            let made = head(words.get(2..).unwrap_or_default(), false);
            out.partly_read |= !told && made.is_some_and(|made| made.kind.is_some());
            continue;
        }
        let mut found = head(&words, blank);
        // The old way to find a key, for a line that is no record by its form.
        let within = found.is_none() && line.split_whitespace().any(is_key_record);
        // A record in parentheses may run over several lines.
        let mut last = next;
        if open > 0 && (found.is_some() || within || in_a_zone) {
            for more in lines.iter().skip(next).take(MAX_LINES - 1) {
                add_words(more, &mut words, &mut open);
                last += 1;
                if open == 0 {
                    break;
                }
            }
            if found.is_none() {
                found = head(&words, blank);
            }
        }
        if let Some(found) = &found {
            in_a_zone |= found.begins_a_zone;
        }
        let kind = found.as_ref().and_then(|found| found.kind);
        let fields = found
            .as_ref()
            .and_then(|found| words.get(found.fields..))
            .unwrap_or_default();
        let record = if open > 0 {
            // A record whose closing parenthesis is missing is cut off: its
            // key would be read too short.
            out.partly_read |= within && !told;
            None
        } else {
            let of_it = lines.get(index..last).unwrap_or_default();
            next = last;
            match kind {
                Some(kind) => fields_of(kind, fields),
                None if within => {
                    let of_it: Vec<String> = of_it.iter().map(|l| without_comment(l)).collect();
                    dnskey_within(&of_it.join(" "))
                }
                None => None,
            }
        };
        let place = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let most = cx.limits.max_occurrences;
        let Some(record) = record else {
            if let (Some(head), Some(kind)) = (&found, kind) {
                out.partly_read |= !told && is_damaged(head, kind, fields, in_a_zone);
            }
            continue;
        };
        let kind = kind.unwrap_or(Kind::Key);
        match record {
            Record::Removal => {}
            // `x DS 12 5 10 44` in a table: without a hash that is known, whose
            // length fits, four numbers behind two letters are no record.
            Record::Delegation { digest: hash, .. }
                if digest(hash).is_none()
                    && !in_a_zone
                    && !found.as_ref().is_some_and(|head| head.class)
                    && fields.first().is_none_or(|word| word != "\\#") => {}
            Record::Delegation { number, digest } => {
                others.add((kind, number, digest, 0, 0), place, most);
            }
            Record::Signature { number } => {
                others.add((kind, number, 0, 0, 0), place, most);
            }
            Record::HashedNames {
                hash,
                iterations,
                salt,
            } => others.add((kind, hash, 0, iterations, salt), place, most),
            // Outside of a zone the word is one of the language.
            Record::Key { .. }
                if kind == Kind::HostKey
                    && !in_a_zone
                    && !found.as_ref().is_some_and(|head| head.class || head.ttl) => {}
            Record::Key {
                flags,
                number,
                data,
            } => {
                let facts = (count < MAX_KEYS)
                    .then(|| public_key(number, &data))
                    .flatten();
                let Some(mut facts) = facts else {
                    out.partly_read = true;
                    continue;
                };
                count += 1;
                if kind == Kind::HostKey {
                    notes_of_host(&mut facts, number, flags);
                    let occurrence = Occurrence::at(rel).line(place);
                    let reference = keys::emit_public_key(out, &facts, "KEY record", &occurrence);
                    put_times(&stated, &reference, cx.now_unix, out);
                    continue;
                }
                others.keys.insert(number);
                notes(&mut facts, number, Some(flags));
                let occurrence = Occurrence::at(rel).line(place);
                let reference = keys::emit_public_key(out, &facts, "DNSKEY record", &occurrence);
                put_times(&stated, &reference, cx.now_unix, out);
                put_revoked(flags, &reference, out);
            }
        }
    }
    others
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::AssetKind;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn key_named<'a>(found: &'a Found, name: &str) -> &'a crate::model::Asset {
        found
            .assets
            .iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| {
                panic!(
                    "{name} not in {:?}",
                    found.assets.iter().map(|a| &a.name).collect::<Vec<_>>()
                )
            })
    }

    #[test]
    fn the_table_matches_the_registry() {
        // The registry file is kept with the sources: a number or a
        // mnemonic typed wrong here fails this test.
        let registry = include_str!("../../data/iana/dns-sec-alg-numbers-1.csv");
        for (number, name, signing) in ALGORITHMS {
            let row = registry
                .lines()
                .find(|l| l.starts_with(&format!("{number},")))
                .unwrap_or_else(|| panic!("no row {number}"));
            assert!(row.contains(&format!(",{name},")), "{number}: {row}");
            // Columns: number, description, mnemonic, zone signing,
            // transaction security, use for signing.
            let marker = format!(",{name},");
            let after = row.rsplit(marker.as_str()).next().unwrap();
            let use_for_signing = after.split(',').nth(2).unwrap();
            assert_eq!(use_for_signing, *signing, "{number} {name}");
            assert!(algorithm(*number).is_some(), "{number}");
        }
    }

    /// `dnssec-keygen` writes the times of a key into comments above its
    /// record and into the private file. The scan is on 14 November 2023.
    #[test]
    fn the_times_of_a_key_of_bind_are_in_its_entry() {
        let file = |lines: &str, filler: u8| {
            format!(
                "; This is a zone-signing key, keyid 1, for example.test.\n{lines}example.test. IN \
                 DNSKEY 256 3 13 {}\n",
                STANDARD.encode([filler; 64])
            )
        };
        let of = |found: &Found| {
            let asset = &found.assets[found.assets.len() - 1];
            let AssetKind::Material(key) = &asset.kind else {
                panic!("a key");
            };
            (
                key.state.map(crate::model::KeyState::as_str),
                key.created.clone(),
                key.activated.clone(),
                key.expires.clone(),
                asset.properties.get("key.state.reason").cloned(),
            )
        };
        let made = "; Created: 20230101000000 (Sun Jan  1 00:00:00 2023)\n; Publish: \
                    20230101000000 (Sun Jan  1 00:00:00 2023)\n";
        let day = |text: &str| Some(format!("{text}T00:00:00Z"));
        for (lines, state, activated, expires, reason) in [
            ("", None, None, None, None),
            (
                "; Activate: 20230201000000 (Wed Feb  1 00:00:00 2023)\n",
                Some("active"),
                day("2023-02-01"),
                None,
                None,
            ),
            (
                "; Activate: 20230201000000 (Wed Feb  1 00:00:00 2023)\n; Inactive: \
                 20230601000000 (Thu Jun  1 00:00:00 2023)\n; Delete: 20230701000000 (x)\n",
                Some("deactivated"),
                day("2023-02-01"),
                day("2023-06-01"),
                Some("expired at the time of the scan"),
            ),
            (
                "; Activate: 20240201000000 (Thu Feb  1 00:00:00 2024)\n",
                Some("pre-activation"),
                day("2024-02-01"),
                None,
                Some("not yet valid at the time of the scan"),
            ),
            (
                "; Activate: 20230201000000 (x)\n; Revoke: 20230301000000 (x)\n",
                Some("deactivated"),
                day("2023-02-01"),
                None,
                Some("revoked at the time of the scan"),
            ),
        ] {
            let found = scan(
                "Kexample.test.+013+00001.key",
                &file(&format!("{made}{lines}"), 7),
            );
            let want = (
                state,
                day("2023-01-01"),
                activated,
                expires,
                reason.map(str::to_string),
            );
            assert_eq!(of(&found), want, "{lines}");
        }
        // The comments of one key are not those of the next one, and other
        // lines end them.
        let two = format!("{}{}", file(made, 7), file("", 8));
        let found = scan("example.test.zone", &two);
        let created: Vec<bool> = found
            .assets
            .iter()
            .filter_map(|asset| match &asset.kind {
                AssetKind::Material(key) => Some(key.created.is_some()),
                _ => None,
            })
            .collect();
        assert_eq!(created, [true, false]);
        let apart = format!("{made}example.test. IN A 192.0.2.1\n{}", file("", 9));
        assert_eq!(of(&scan("example.test.zone", &apart)).1, None);
        // The private file has the same times without the sign of a comment.
        let private = "Private-key-format: v1.3\nAlgorithm: 13 (ECDSAP256SHA256)\nPrivateKey: \
                       RklMTEVS\nCreated: 20230101000000\nPublish: 20230101000000\nActivate: \
                       20230201000000\nInactive: 20230601000000\n";
        let found = scan("Kexample.test.+013+00001.private", private);
        assert_eq!(
            of(&found),
            (
                Some("deactivated"),
                day("2023-01-01"),
                day("2023-02-01"),
                day("2023-06-01"),
                Some("expired at the time of the scan".to_string())
            )
        );
    }

    /// RFC 5011, sections 2.1 and 3: 385 is 257 with the bit REVOKE.
    #[test]
    fn a_key_with_the_revoke_bit_is_out_of_use() {
        let key = |flags: u16| format!("DNSKEY {flags} 3 15 {}\n", STANDARD.encode([7u8; 32]));
        let state = |found: &Found| {
            let asset = key_named(found, "Ed25519 public key");
            let AssetKind::Material(material) = &asset.kind else {
                panic!("a key");
            };
            (
                material.state,
                asset.properties.get("key.state.reason").cloned(),
                asset.properties.get("dnssec.revoked").cloned(),
            )
        };
        let revoked = (
            Some(KeyState::Deactivated),
            Some("its REVOKE bit is set".to_string()),
            Some("true".to_string()),
        );
        for (flags, want) in [
            (385, &revoked),
            (384, &revoked),
            (257, &(None, None, None)),
            (256, &(None, None, None)),
        ] {
            let found = scan(
                "example.test.zone",
                &format!("example.test. IN {}", key(flags)),
            );
            assert_eq!(state(&found), *want, "{flags}");
        }
        // It holds beside a time of the same key, and a comment is no record.
        let lines = "; Activate: 20230201000000 (x)\n; Revoke: 20300101000000 (x)\n";
        let found = scan(
            "Kexample.test.+015+00001.key",
            &format!("{lines}example.test. IN {}", key(385)),
        );
        assert_eq!(state(&found), revoked);
        let off = format!(
            "; example.test. IN {}example.test. IN {}",
            key(385),
            key(257)
        );
        assert_eq!(state(&scan("example.test.zone", &off)), (None, None, None));
        // Another copy of the key that lacks the bit is out of date: the
        // revocation "is immediate and permanent".
        let mut inventory = crate::model::Inventory::new(10);
        for flags in [257, 385, 257] {
            let name = format!("{flags}.zone");
            inventory.absorb(scan(&name, &format!("example.test. IN {}", key(flags))));
        }
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let finding = inventory
            .findings
            .iter()
            .find(|found| found.rule == "quantum/signature")
            .unwrap();
        assert!(
            finding
                .message
                .ends_with(" The key is out of use: its REVOKE bit is set."),
            "{}",
            finding.message
        );
    }

    /// A trust anchor in the settings of BIND goes the same way.
    #[test]
    fn a_trust_anchor_with_the_revoke_bit_is_out_of_use() {
        for (flags, state) in [(385, Some(KeyState::Deactivated)), (257, None)] {
            let mut found = Found::new();
            let place = Occurrence::at("named.conf").line(3);
            let encoded = STANDARD.encode([7u8; 32]);
            assert!(trusted_key(flags, 15, &encoded, &place, &mut found));
            let AssetKind::Material(key) = &key_named(&found, "Ed25519 public key").kind else {
                panic!("a key");
            };
            assert_eq!(key.state, state, "{flags}");
        }
    }

    /// The identifier is the one of the signature, not the one of its key
    /// (RFC 5702, section 2; RFC 6605, section 4; RFC 3110).
    #[test]
    fn a_signature_of_dnssec_has_its_own_identifier() {
        let rsa: Vec<u8> = [vec![3, 1, 0, 1], vec![0xC1; 256]].concat();
        for (number, key, oid) in [
            (5, rsa.clone(), "1.2.840.113549.1.1.5"),
            (8, rsa.clone(), "1.2.840.113549.1.1.11"),
            (10, rsa, "1.2.840.113549.1.1.13"),
            (13, vec![7; 64], "1.2.840.10045.4.3.2"),
            (14, vec![7; 96], "1.2.840.10045.4.3.3"),
            (15, vec![7; 32], "1.3.101.112"),
        ] {
            let found = scan(
                "example.test.zone",
                &format!(
                    "example.test. IN DNSKEY 257 3 {number} {}\n",
                    STANDARD.encode(key)
                ),
            );
            let stated = found.assets.iter().find_map(|asset| match &asset.kind {
                AssetKind::Algorithm(algorithm) => algorithm.oid.clone(),
                _ => None,
            });
            assert_eq!(stated.as_deref(), Some(oid), "{number}");
        }
    }

    #[test]
    fn an_ecdsa_zone_key_and_an_ed25519_key_signing_key() {
        let zone = format!(
            "example.test. 3600 IN DNSKEY 256 3 13 {} ; ZSK\nexample.test. 3600 IN DNSKEY 257 3 15 {}\nexample.test. 3600 IN A 192.0.2.1\n",
            STANDARD.encode([0x21u8; 64]),
            STANDARD.encode([0x42u8; 32])
        );
        let found = scan("example.test.zone", &zone);
        let zsk = key_named(&found, "ECDSA-P-256-SHA-256 public key");
        assert_eq!(zsk.properties["dnssec.role"], "zone-signing key (ZSK)");
        assert_eq!(zsk.properties["dnssec.mnemonic"], "ECDSAP256SHA256");
        assert_eq!(zsk.occurrences[0].line, Some(1));
        let ksk = key_named(&found, "Ed25519 public key");
        assert_eq!(ksk.properties["dnssec.role"], "key-signing key (KSK)");
        assert_eq!(ksk.properties["key.usedForConfidentiality"], "false");
        // The same Ed25519 key as SubjectPublicKeyInfo is the same asset.
        let same = keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            "1.3.101.112",
            &[0x42u8; 32],
        );
        let mut other = Found::new();
        assert_eq!(
            ksk.bom_ref,
            keys::emit_public_key(&mut other, &same, "x", &Occurrence::at("y"))
        );
    }

    #[test]
    fn an_rsa_key_gives_its_size_and_the_registry_says_not_to_sign_with_sha1() {
        // Exponent 65537 (three bytes), then a 1024-bit modulus of filler.
        let mut data = vec![3u8, 1, 0, 1];
        let mut modulus = vec![0xA5u8; 128];
        modulus[0] = 0xC3;
        data.extend_from_slice(&modulus);
        let half = STANDARD.encode(&data);
        let (first, second) = half.split_at(40);
        // A record over several lines, in parentheses, with comments.
        let zone = format!(
            "example.test. IN DNSKEY 257 3 5 ( {first} ; first part\n        {second} ) ; key id 12345\nexample.test. IN A 192.0.2.1\n"
        );
        // The same key on one line, split into two words.
        let one_line = format!("example.test. IN DNSKEY 257 3 5 {first} {second}\n");
        let wrapped = scan("example.test.zone", &zone);
        let found = scan("Kexample.test.+005+12345.key", &one_line);
        let key = key_named(&found, "RSA-PKCS1-1.5-SHA-1-1024 public key");
        assert_eq!(key.properties["dnssec.registry.useForSigning"], "MUST NOT");
        assert_eq!(
            key_named(&wrapped, "RSA-PKCS1-1.5-SHA-1-1024 public key").bom_ref,
            key.bom_ref
        );
        // A record that is cut off is not reported with a wrong size.
        let cut = format!("example.test. IN DNSKEY 257 3 5 ( {first}\n");
        assert!(scan("z", &cut)
            .assets
            .iter()
            .all(|a| !a.name.contains("1024")));
    }

    #[test]
    fn a_private_key_file_is_a_private_key_in_the_clear() {
        let text = format!(
            "Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\nModulus: {}\nPublicExponent: AQAB\nPrivateExponent: {}\n",
            STANDARD.encode({
                let mut m = vec![0xA5u8; 256];
                m[0] = 0xC3;
                m
            }),
            STANDARD.encode([0x77u8; 256])
        );
        let found = scan("Kexample.test.+008+54321.private", &text);
        let key = key_named(&found, "RSA-PKCS1-1.5-SHA-256-2048 private key");
        assert_eq!(key.properties["protection"], "none");
        assert_eq!(key.properties["dnssec.mnemonic"], "RSASHA256");
        let dump = format!("{:?}", found.assets);
        assert!(!dump.contains(&STANDARD.encode([0x77u8; 256])));
        let ed = scan(
            "K.private",
            "Private-key-format: v1.3\nAlgorithm: 15 (ED25519)\nPrivateKey: AAAA\n",
        );
        assert!(ed.assets.iter().any(|a| a.name == "Ed25519 private key"));
    }

    #[test]
    fn algorithm_names_comments_and_distinct_public_bytes_are_preserved() {
        let found = scan(
            "x.zone",
            "x IN dnskey 257 3 sm2sm3 ( AAAA ; )\n AAAA )\ny IN DNSKEY 257 3 17 AQID\n",
        );
        let ids: std::collections::BTreeSet<_> = found
            .assets
            .iter()
            .filter(|a| {
                a.properties
                    .get("dnssec.mnemonic")
                    .is_some_and(|m| m == "SM2SM3")
            })
            .map(|a| &a.bom_ref)
            .collect();
        assert_eq!(ids.len(), 2);
        for (id, name) in [
            (2, "DH"),
            (18, "MLDSA44"),
            (23, "ECC-GOST12"),
            (253, "PRIVATEDNS"),
            (254, "PRIVATEOID"),
        ] {
            let found = scan("x.zone", &format!("x IN DNSKEY 257 3 {id} AAAA\n"));
            assert!(
                found.assets.iter().any(|a| a
                    .properties
                    .get("dnssec.mnemonic")
                    .is_some_and(|m| m == name)),
                "{id}"
            );
        }
        let found = scan(
            "k.private",
            "Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\n",
        );
        assert!(
            found
                .assets
                .iter()
                .any(|a| a.properties.contains_key("dnssec.algorithm")
                    && a.basis == Basis::FamilyOnly)
        );
    }

    #[test]
    fn other_text_gives_nothing() {
        assert!(scan("a.txt", "DNSKEY is a record type\n").is_empty());
        // A key offered to the parent zone is a key, and the request to
        // remove one is not.
        let key = STANDARD.encode([0x33; 32]);
        let found = scan("a.zone", &format!("x. IN CDNSKEY 257 3 15 {key}\n"));
        assert!(found.assets.iter().any(|a| a.name == "Ed25519 public key"));
        assert!(scan("a.zone", "x. IN CDNSKEY 0 3 0 AA==\n").is_empty());
        assert!(scan("a.zone", "x. IN DNSKEY 257 2 13 AAAA\n").is_empty());
        for found in [
            scan("a.zone", "x. IN DNSKEY 257 3 250 AAAA\n"),
            scan(
                "a.private",
                "Private-key-format: v1.3\nAlgorithm: 250 (X)\n",
            ),
        ] {
            assert!(found
                .assets
                .iter()
                .any(|a| a.name.contains("Unknown (DNSSEC algorithm 250)")));
        }
    }

    #[test]
    fn a_private_key_file_without_a_private_value_has_no_key_in_the_clear() {
        let key = |text: &str| {
            let found = scan("Kx.+008+1.private", text);
            found
                .assets
                .into_iter()
                .find(|a| a.name.ends_with("private key"))
                .unwrap()
        };
        let head = "Private-key-format: v1.3\nAlgorithm: 8 (RSASHA256)\n";
        // Cut off behind its head, or with an empty value.
        for text in [
            head.to_string(),
            format!("{head}PrivateExponent:\nCreated: 20250101000000\n"),
        ] {
            let cut = key(&text);
            assert_eq!(cut.properties["protection"], "not read");
            assert_eq!(cut.properties["read"], "false");
        }
        // The key is held by a hardware module.
        let held = key(&format!(
            "{head}Modulus: w6WlpQ==\nEngine: cGtjczExAA==\nLabel: a2V5AA==\n"
        ));
        assert_eq!(held.properties["protection"], "not read");
        assert!(held.properties["dnssec.privateKey"].contains("another key store"));
        assert!(!held.properties.contains_key("read"));
        // Any value that is not one of the public fields is a private one.
        for field in [
            "PrivateExponent",
            "PrivateKey",
            "Private_value(x)",
            "NewField",
        ] {
            let clear = key(&format!("{head}{field}: d3d3\n"));
            assert_eq!(clear.properties["protection"], "none", "{field}");
        }
    }

    const HOUR: &str = "$TTL 3600\nexample.test. IN SOA a. b. ( 1 2 ; two\n 3 4 5 )\n";

    /// Name, lines and algorithms by role of an entry.
    type Short = (String, Vec<u32>, Vec<String>);
    /// The same, with the rules of its findings.
    type Judged = (String, Vec<u32>, Vec<String>, Vec<&'static str>);

    /// The entries beside the keys: name, lines, algorithms by role, and the
    /// rules of the findings of weakness.
    fn records(found: Found) -> Vec<Judged> {
        let mut inventory = crate::model::Inventory::new(10);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let mut all: Vec<_> = inventory
            .assets()
            .filter_map(|asset| {
                let AssetKind::Protocol(protocol) = &asset.kind else {
                    return None;
                };
                let lines = asset.occurrences.iter().filter_map(|o| o.line).collect();
                let of = protocol.related.iter().map(|link| {
                    let name = &inventory.get(&link.reference).unwrap().name;
                    format!("{}: {name}", link.role)
                });
                let mut rules: Vec<_> = inventory
                    .findings
                    .iter()
                    .filter(|f| f.asset == asset.bom_ref && f.rule.starts_with("weak/"))
                    .map(|f| f.rule)
                    .collect();
                rules.sort_unstable();
                Some((asset.name.clone(), lines, of.collect(), rules))
            })
            .collect();
        all.sort();
        all
    }

    /// The same for one record in a zone, with whether the file is said to be
    /// read in part. The record begins in line 4.
    fn of_a_record(record: &str) -> (Vec<Short>, bool) {
        let found = scan("example.test.zone", &format!("{HOUR}{record}"));
        let partly = found.partly_read;
        let short = records(found).into_iter().map(|r| (r.0, r.1, r.2));
        (short.collect(), partly)
    }

    fn entry(name: &str, lines: &[u32], of: &[&str]) -> Short {
        let of = of.iter().map(ToString::to_string).collect();
        (name.to_string(), lines.to_vec(), of)
    }

    const DS: &str = "DNSSEC DS records";
    const P256: &str = "signature: ECDSA-P-256-SHA-256";

    #[test]
    fn the_table_of_digests_matches_the_registry() {
        let registry = include_str!("../../data/iana/ds-rr-types-1.csv");
        for (number, name, length, delegation) in DIGESTS {
            let row = registry
                .lines()
                .find(|l| l.starts_with(&format!("{number},{name}")))
                .unwrap_or_else(|| panic!("no row {number}"));
            assert_eq!(row.split(',').nth(2), Some(*delegation), "{row}");
            let hash = digest(*number).unwrap();
            assert_eq!(hash.output_bits() as usize, length * 8, "{number}");
        }
    }

    #[test]
    fn ds_records_give_the_algorithm_of_the_key_and_the_hash() {
        let (sha1, sha256, sha384) = ("ab".repeat(20), "CD".repeat(32), "EF".repeat(48));
        let zone = format!(
            "{HOUR}c IN DS 12345 13 1 {sha1}\n\
             c\tds\t12345 ecdsap256sha256 2 ( {}\n  ; c IN DS 9 5 1 {sha1}\n  {} )\n\
             \t1h30m in ds 54321 8 4 {sha384}\n\
             d DS 7 13 2 {sha256}\n\
             ;e IN DS 9 5 1 {sha1}\n\
             f IN TXT \"g IN DS 9 5 1 {sha1}\" ; h IN DS 9 5 1 {sha1}\n\
             c IN DS 12345 13 1 {sha1}\n\
             c IN CDS 12345 5 2 {sha256}\n\
             i IN CDS 0 0 0 00\n\
             ds IN A 192.0.2.1\n\
             c IN NSEC d A DS RRSIG NSEC DNSKEY\n",
            &sha256[..30],
            &sha256[30..],
        );
        let found = scan("example.test.zone", &zone);
        assert!(!found.partly_read);
        let row = |name: &str, lines: &[u32], of: &[&str], rules: &[&'static str]| {
            let (name, lines, of) = entry(name, lines, of);
            (name, lines, of, rules.to_vec())
        };
        assert_eq!(
            records(found),
            [
                row(
                    "DNSSEC CDS records",
                    &[13],
                    &["signature: RSA-PKCS1-1.5-SHA-1", "digest: SHA-256"],
                    &["weak/sha1-signature"]
                ),
                row(
                    DS,
                    &[4, 12],
                    &[P256, "digest: SHA-1"],
                    &["weak/broken-hash"]
                ),
                row(DS, &[5, 9], &[P256, "digest: SHA-256"], &[]),
                row(
                    DS,
                    &[8],
                    &["signature: RSA-PKCS1-1.5-SHA-256", "digest: SHA-384"],
                    &[]
                ),
            ]
        );
        // The file of `dnssec-signzone`, which holds nothing else.
        let line = format!(
            "example.test.\t\tIN DS 1 13 1 {} {}\n",
            &sha1[..30],
            &sha1[30..]
        );
        let found = scan("dsset-example.test.", &line);
        let asset = key_named(&found, DS);
        for (name, value) in [
            ("dnssec.algorithm", "13"),
            ("dnssec.mnemonic", "ECDSAP256SHA256"),
            ("dnssec.digestType", "1"),
            ("dnssec.registry.useForDelegation", "MUST NOT"),
        ] {
            assert_eq!(asset.properties[name], value);
        }
        // An unknown hash is said, and not guessed.
        let found = scan("example.test.zone", "c IN DS 1 13 99 AABB\n");
        assert!(key_named(&found, DS)
            .properties
            .contains_key("dnssec.digest.notRecognised"));
    }

    /// `rcode.c` and `ds_43.c` of BIND 9: names that its zones may hold.
    #[test]
    fn the_names_of_bind_for_algorithms_and_hashes_are_read() {
        let of = |algorithm: &str, digest: &str, bytes: usize| {
            let line = format!("c DS 1 {algorithm} {digest} {}\n", "ab".repeat(bytes));
            let found = scan("example.test.zone", &format!("{HOUR}{line}"));
            assert!(!found.partly_read, "{line}");
            let entry = &key_named(&found, DS).properties;
            (
                entry["dnssec.algorithm"].clone(),
                entry["dnssec.digestType"].clone(),
            )
        };
        for (name, number) in [
            ("NSEC3RSASHA1", "7"),
            ("nsec3dsa", "6"),
            ("ECCGOST", "12"),
            ("ECDSA256", "13"),
            ("ECDSA384", "14"),
            ("INDIRECT", "252"),
        ] {
            assert_eq!(of(name, "2", 32).0, number, "{name}");
        }
        for (name, number, bytes) in [
            ("SHA-1", "1", 20),
            ("sha1", "1", 20),
            ("SHA256", "2", 32),
            ("GOST", "3", 32),
            ("SHA384", "4", 48),
            ("GOST-2012", "5", 32),
            ("GOST2012", "5", 32),
            ("SM3", "6", 32),
        ] {
            assert_eq!(of("8", name, bytes).1, number, "{name}");
        }
        let want = entry("DNSSEC NSEC3 parameters", &[4], &["digest: SHA-1"]);
        assert_eq!(
            of_a_record("@ NSEC3PARAM SHA-1 0 5 -\n"),
            (vec![want], false)
        );
    }

    #[test]
    fn the_flags_of_a_key_may_be_names() {
        let key = |fields: &str| {
            let text = format!(
                "$TTL 60\n@ DNSKEY {fields} {}\n",
                STANDARD.encode([7u8; 32])
            );
            let found = scan("example.test.zone", &text);
            assert!(!found.partly_read, "{fields}");
            let entry = key_named(&found, "Ed25519 public key");
            (
                entry.bom_ref.clone(),
                entry.properties["dnssec.role"].clone(),
            )
        };
        assert_eq!(key("ZONE|KSK DNSSEC ED25519"), key("257 3 15"));
        assert_eq!(key("zone 3 15"), key("256 3 15"));
        assert_ne!(key("ZONE 3 15").1, key("ZONE|KSK 3 15").1);
        // Cut off it is said, commented out and in a sentence it is nothing.
        assert_eq!(of_a_record("@ DNSKEY ZONE|KSK 3 15\n"), (vec![], true));
        assert_eq!(of_a_record("; @ DNSKEY ZONE|KSK 3 15\n"), (vec![], false));
        assert!(!scan("notes", "the DNSKEY zone of a key\n").partly_read);
    }

    #[test]
    fn numbers_in_a_table_are_no_ds_record() {
        for text in [
            "x DS 12 5 10 44\nload ds 4 7 8 10\n",
            "AB DS 3 1 9 1234\n",
            "item 10 DS 12 5 10 44\n",
            // The same with too few fields for a record.
            "item 10 DS 4 x\nitem 11 DS 5 y\n",
        ] {
            let found = scan("table.txt", text);
            assert!(found.assets.is_empty() && !found.partly_read, "{text}");
        }
        // With a class, in a zone or by its number it is a record.
        for (name, text) in [
            ("a.txt", "x IN DS 12 5 10 44\n"),
            ("a.txt", "$TTL 60\nx DS 12 5 10 44\n"),
            ("a.txt", "x TYPE43 \\# 5 000C050A44\n"),
            ("dsset-x.", "x DS 12 5 10 44\n"),
        ] {
            let found = scan(name, text);
            assert!(key_named(&found, DS)
                .properties
                .contains_key("dnssec.digest.notRecognised"));
        }
        // A hash that is known needs none of them.
        let line = format!("x DS 12 5 1 {}\n", "ab".repeat(20));
        key_named(&scan("a.txt", &line), DS);
    }

    #[test]
    fn both_ways_to_write_a_removal_are_read() {
        for line in [
            "@ CDS 0 0 0 00\n",
            "@ CDS 0 0 0 0\n",
            "@ CDNSKEY 0 3 0 AA==\n",
            "@ CDNSKEY 0 3 0 0\n",
        ] {
            assert_eq!(of_a_record(line), (vec![], false), "{line}");
        }
        assert_eq!(of_a_record("@ DS 0 0 0 0\n"), (vec![], true));
    }

    #[test]
    fn nsec3_records_with_other_parameters_than_the_zone_are_listed() {
        const NAME: &str = "DNSSEC NSEC3 parameters";
        let zone = "@ NSEC3PARAM 1 0 0 -\nx NSEC3 1 1 0 - 2VPTU5 A\n\
                    y NSEC3 1 1 2500 AABB 2VPTU5 A\nz NSEC3 1 0 2500 AABB 2VPTU5 A\n";
        let of = &["digest: SHA-1"];
        let want = vec![entry(NAME, &[4], of), entry(NAME, &[6, 7], of)];
        assert_eq!(of_a_record(zone), (want, false));
    }

    #[test]
    fn nsec3_parameters_are_listed_and_are_no_weakness() {
        const NAME: &str = "DNSSEC NSEC3 parameters";
        let zone = format!(
            "{HOUR}@ 0 IN NSEC3PARAM 1 0 100 AABBCCDD\nx IN NSEC3 1 1 100 AABBCCDD 2VPTU5 A RRSIG\n"
        );
        let found = scan("example.test.zone", &zone);
        let asset = key_named(&found, NAME);
        for (name, value) in [
            ("dnssec.nsec3.hash", "1"),
            ("dnssec.nsec3.iterations", "100"),
            ("dnssec.nsec3.saltLength", "4"),
        ] {
            assert_eq!(asset.properties[name], value);
        }
        let (name, lines, of) = entry(NAME, &[4], &["digest: SHA-1"]);
        assert_eq!(records(found), [(name, lines, of, vec![])]);
        // Without the parameters the records themselves say it.
        let one = [entry(NAME, &[4], &["digest: SHA-1"])];
        assert_eq!(
            of_a_record("x nsec3 1 1 0 - ( 2VPTU5\n A RRSIG )\n"),
            (one.to_vec(), false)
        );
        assert_eq!(of_a_record("; @ IN NSEC3PARAM 1 0 0 -\n"), (vec![], false));
        assert_eq!(of_a_record("@ IN NSEC3PARAM 1 0\n"), (vec![], true));
        let (other, partly) = of_a_record("@ IN NSEC3PARAM 2 0 0 -\n");
        assert_eq!((other, partly), (vec![entry(NAME, &[4], &[])], false));
    }

    #[test]
    fn signatures_are_listed_where_the_file_has_no_key_of_their_algorithm() {
        let value = STANDARD.encode([9u8; 64]);
        let signed = |number: &str| {
            format!(
                "@ 60 IN RRSIG DNSKEY {number} 2 60 (\n 20270101000000 20261201000000 12345 \
                 example.test.\n {} {} )\n",
                &value[..20],
                &value[20..]
            )
        };
        let one = |of: &str| (vec![entry("DNSSEC RRSIG records", &[4], &[of])], false);
        let sha1 = "signature: RSA-PKCS1-1.5-SHA-1";
        assert_eq!(of_a_record(&signed("7")), one(sha1));
        assert_eq!(of_a_record(&signed("rsasha1")), one(sha1));
        let key = format!("@ IN DNSKEY 257 3 13 {}\n", STANDARD.encode([3u8; 64]));
        assert_eq!(
            of_a_record(&format!("{}{key}", signed("13"))),
            (vec![], false)
        );
        let (beside, partly) = of_a_record(&format!("{}{key}", signed("7")));
        assert_eq!((beside, partly), one(sha1));
        // Cut off behind the head, and commented out.
        assert_eq!(
            of_a_record("@ IN RRSIG A 7 2 60 (\n 2027\n"),
            (vec![], true)
        );
        let off = signed("7").replace("@ 60", ";@ 60").replace("\n ", "\n; ");
        assert_eq!(of_a_record(&off), (vec![], false));
    }

    #[test]
    fn a_record_that_cannot_be_read_is_said() {
        let sha1 = "ab".repeat(20);
        for line in [
            "@ IN DNSKEY 257 3 8 AwEAA!!!notbase64".to_string(),
            "@ IN DNSKEY 257 3 NOSUCH AwEAAQ==".to_string(),
            "@ DNSKEY 257 3".to_string(),
            "@ 3600 IN DNSKEY".to_string(),
            "@ IN DNSKEY 257 3 8 ( AwEAAQ==".to_string(),
            format!("c IN DS 1 13 1 {}", &sha1[..38]),
            format!("c IN DS 1 13 1 ( {sha1}"),
            format!("c DS 1 13 nosuch {sha1}"),
            "c IN DS 1 13".to_string(),
            "c IN TYPE43 \\# 24 3039".to_string(),
            "$GENERATE 1-9 c$ IN DS 1 13 1 $".to_string(),
        ] {
            assert_eq!(of_a_record(&format!("{line}\n")), (vec![], true), "{line}");
            // Commented out it is nothing.
            let off = format!(";{line}\n");
            assert_eq!(of_a_record(&off), (vec![], false), "{off}");
        }
        // Outside of a zone the record alone says it.
        for line in [
            "a.test. IN DNSKEY 257 3 8 AwEAA!!!",
            "a.test. DNSKEY 257 3 8 AwEAA!!!",
            "a.test. 3600 DS 1 13",
            "a IN DS 1 13",
        ] {
            assert!(scan("keys", line).partly_read, "{line}");
        }
        // One damaged record does not hide the next one.
        let text = format!("c IN DS 1 13 1 ( abab\nd IN DS 1 13 1 {sha1}\n");
        let want = entry(DS, &[5], &[P256, "digest: SHA-1"]);
        assert_eq!(of_a_record(&text), (vec![want], true));
    }

    #[test]
    fn words_that_name_a_record_are_no_record() {
        for text in [
            "The DS records are used in DS records and in DNSKEY records.\n",
            "used in DS records\nused in DNSKEY records (see\nbelow\n",
            "for ds in list\nlet ds = 3;\nNintendo 3 DS games\nA DNSKEY record carries\n",
            "x IN NSEC y A DS RRSIG NSEC DNSKEY\nx IN CDNSKEY 0 3 0 AA==\n",
            "x IN TXT \"y IN DNSKEY 257 3 15 AAAA\"\n",
        ] {
            let found = scan("notes", text);
            assert!(found.assets.is_empty() && !found.partly_read, "{text}");
        }
        // In a document a broken example is no broken file.
        let shown = "$TTL 60\nx 60 IN DNSKEY 257 3 8 <key>\nx 60 IN DS 1 13 2 <digest>\n";
        assert!(!scan("README.md", shown).partly_read);
        assert!(scan("a.zone", shown).partly_read);
        // An example of a key, indented, is read as before.
        let key = format!(
            "    a.test. 60 IN DNSKEY 257 3 15 {}\n",
            STANDARD.encode([7u8; 32])
        );
        key_named(&scan("README.md", &key), "Ed25519 public key");
        let asset = format!("a.test. IN DS 1 13 1 {}\n", "ab".repeat(20));
        let basis = |name: &str| key_named(&scan(name, &asset), DS).basis;
        assert_eq!(basis("README.md"), Basis::Mentioned);
        assert_eq!(basis("a.test.zone"), Basis::Read);
    }

    /// RFC 3597, section 5: a type by its number, and the fields as bytes.
    #[test]
    fn records_in_the_form_for_unknown_types_are_read() {
        let key = |name: &str, size: usize| {
            let text = format!("@ IN {name} \\# {size} 0101 030F {}\n", "07".repeat(32));
            scan("example.test.zone", &text)
        };
        let plain = format!("@ IN DNSKEY 257 3 15 {}\n", STANDARD.encode([7u8; 32]));
        let plain = scan("example.test.zone", &plain);
        let plain = &key_named(&plain, "Ed25519 public key").bom_ref;
        for name in ["TYPE48", "type48", "DNSKEY"] {
            let found = key(name, 36);
            assert_eq!(&key_named(&found, "Ed25519 public key").bom_ref, plain);
            assert!(key(name, 37).partly_read);
        }
        for class in ["IN", "CLASS1", "3600 class1"] {
            let ds = format!("c {class} TYPE43 \\# 24 00010D01{}\n", "ab".repeat(20));
            let want = entry(DS, &[4], &[P256, "digest: SHA-1"]);
            assert_eq!(of_a_record(&ds), (vec![want], false));
        }
        let want = entry("DNSSEC NSEC3 parameters", &[4], &["digest: SHA-1"]);
        let parameters = "@ IN TYPE51 \\# 7 0100000A02AABB\n";
        assert_eq!(of_a_record(parameters), (vec![want], false));
    }

    /// RFC 2535, section 3, and RFC 2931: the key of a host.
    #[test]
    fn the_key_of_a_host_is_read_and_is_no_key_of_the_zone() {
        let key = STANDARD.encode([5u8; 32]);
        let bytes: String = [2u8, 0, 3, 15]
            .iter()
            .chain([5u8; 32].iter())
            .map(|b| format!("{b:02x}"))
            .collect();
        let soa = "$ORIGIN example.test.\n@ IN SOA ns a 1 2 3 4 5\n";
        for record in [
            format!("host IN KEY 512 3 15 {key}"),
            format!("host 3600 KEY 0 DNSSEC ED25519 {key}"),
            format!("host KEY HOST|SIG0 ALL ed25519 {key}"),
            format!(
                "host IN key 0x0200 3 15 ( {}\n  {} ) ; SIG(0)",
                &key[..20],
                &key[20..]
            ),
            format!("host IN TYPE25 \\# 36 {bytes}"),
        ] {
            let found = scan("example.test.zone", &format!("{soa}{record}\n"));
            let [entry] = &found.assets[found.assets.len() - 1..] else {
                panic!("{record}");
            };
            assert_eq!(entry.name, "Ed25519 public key", "{record}");
            assert_eq!(entry.occurrences[0].line, Some(3), "{record}");
            let role = &entry.properties["dnssec.role"];
            assert!(role.contains("not a zone key"), "{record}: {role}");
            assert!(!entry
                .properties
                .contains_key("dnssec.registry.useForSigning"));
            assert!(!found.partly_read, "{record}");
        }
        // Outside of a zone with a class: a file of `dnssec-keygen -T KEY`.
        let file = format!("; keyid 1\nhost.example.test. IN KEY 512 3 15 {key}\n");
        let found = scan("Khost.example.test.+015+00001.key", &file);
        assert!(found.assets.iter().any(|a| a.name == "Ed25519 public key"));
        // An old key of a zone.
        let found = scan("a.zone", &format!("{soa}@ IN KEY 256 3 15 {key}\n"));
        let role = &key_named(&found, "Ed25519 public key").properties["dnssec.role"];
        assert!(role.starts_with("zone key"), "{role}");
        // No key at all, and no record.
        for (record, partly) in [
            ("host IN KEY 49152 3 15".to_string(), false),
            ("host IN KEY NOKEY 3 15".to_string(), false),
            (format!("; host IN KEY 512 3 15 {key}"), false),
            (format!("host IN TXT \"KEY 512 3 15 {key}\""), false),
            // Cut off.
            ("host IN KEY 512 3 15".to_string(), true),
            (format!("host IN KEY 512 3 15 ( {key}"), true),
        ] {
            let found = scan("example.test.zone", &format!("{soa}{record}\n"));
            assert!(found.assets.is_empty(), "{record}");
            assert_eq!(found.partly_read, partly, "{record}");
        }
        for text in ["the key 512 3 15 is one\n", "x KEY 512 3 15 AAAA\n"] {
            let found = scan("a.txt", text);
            assert!(found.assets.is_empty() && !found.partly_read, "{text}");
        }
        // A signature of the zone is listed beside it.
        let signed = format!(
            "{soa}host IN KEY 512 3 15 {key}\nhost IN RRSIG A 15 3 3600 20300101000000 \
             20200101000000 1 example.test. {}\n",
            STANDARD.encode([1u8; 64])
        );
        let found = scan("example.test.zone", &signed);
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "DNSSEC RRSIG records"));
    }

    #[test]
    fn many_records_that_say_the_same_are_one_entry() {
        let line = format!("c IN DS 1 13 2 {}\n", "ab".repeat(32));
        let found = scan("example.test.zone", &line.repeat(3000));
        assert!(!found.partly_read);
        let asset = key_named(&found, DS);
        assert_eq!(
            (asset.occurrences.len(), asset.occurrence_total),
            (1000, 3000)
        );
    }
}
