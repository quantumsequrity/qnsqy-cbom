//! IPsec and IKE settings: the proposals in `ipsec.conf` (strongSwan and
//! Libreswan) and `swanctl.conf` (strongSwan).
//!
//! A proposal is a list of keywords joined by dashes, one for each IKEv2
//! transform: `aes256gcm16-prfsha384-ecp384`. This reader turns every
//! keyword into the transform it stands for, with the algorithm behind it
//! and the IANA number of a key-exchange group.
//!
//! The key exchange decides whether a recorded tunnel can be decrypted
//! later. A proposal that adds a post-quantum key exchange to a classical
//! one (`x25519-ke1_mlkem768`, RFC 9370) combines the two: breaking the
//! classical one alone does not open the tunnel.
//!
//! The keywords are those of the strongSwan documentation ("IKEv2 Cipher
//! Suites"); the group numbers are those of the IANA registry "Transform
//! Type 4 - Key Exchange Method Transform IDs".

use super::conftext::{self, Line, Sep};
use super::{keys, network, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{modp, tls_names};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Class, Curve, Family, Found, HashAlg, IkeTransform,
    Ikev2, Mode, Occurrence, ProtocolAsset, ProtocolType,
};
use crate::parse::looks_like_text;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

mod braces;

/// What this reader looks for.
pub const ABOUT: &str = "IPsec and IKE proposals in ipsec.conf and swanctl.conf (strongSwan, \
     Libreswan): encryption, integrity, pseudorandom function and key exchange";

/// The longest value kept as a fact.
const MAX_FACT: usize = 600;

/// ESP with integrity and without encryption (RFC 4543).
const GMAC: &str = "ENCR_NULL_AUTH_AES_GMAC";

/// Why a tunnel with AH alone has no encryption: AH gives integrity, the
/// origin of the data and protection against replays (RFC 4302, section 1).
pub(crate) const AH_ONLY: &str =
    "only AH is configured, which guards the data and does not encrypt it";

/// Whether a transform of the type "encryption" does not encrypt: none at all
/// (RFC 7296, section 3.3.2), or AES-GMAC, which guards the data only (RFC
/// 4543).
pub(crate) fn is_no_encryption(name: &str) -> bool {
    matches!(name, "ENCR_NULL" | GMAC)
}

/// A key exchange of strongSwan for tests, whose secret everyone knows.
const MODP_NULL: &str = "MODP_NULL";

/// The type of a transform.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Encr,
    Integ,
    Prf,
    Ke,
}

/// What one keyword of a proposal stands for.
#[derive(Debug, Clone)]
struct Transform {
    kind: Kind,
    /// The name of the transform as IKEv2 writes it
    name: String,
    spec: Option<AlgorithmSpec>,
    key_length: Option<u32>,
    group: Option<u32>,
    /// The place of a key exchange: 0 for the first one, 1 to 7 for one that
    /// is added to it (RFC 9370). Of those in one place the peers choose one.
    place: u8,
}

/// The word `none` in the place of an additional key exchange
const NONE: &str = "none";

/// A transform without an algorithm behind it.
fn unnamed(kind: Kind, name: &str, place: u8) -> Transform {
    Transform {
        kind,
        name: name.to_string(),
        spec: None,
        key_length: None,
        group: None,
        place,
    }
}

fn transform(kind: Kind, name: impl Into<String>, spec: AlgorithmSpec) -> Transform {
    Transform {
        kind,
        name: name.into(),
        key_length: None,
        group: None,
        spec: Some(spec),
        place: 0,
    }
}

/// The key-exchange group of a keyword, with its IANA number.
fn group(word: &str) -> Option<(u32, AlgorithmSpec)> {
    let ecp = |curve: Curve| AlgorithmSpec::new(Family::Ecdh).on(curve).ephemeral();
    let named = |name: &str| AlgorithmSpec::new(Family::Ecdh).set(name).ephemeral();
    Some(match word {
        "modp768" => (1, modp::group(word)?.ephemeral()),
        "modp1024" => (2, modp::group(word)?.ephemeral()),
        "modp1536" => (5, modp::group(word)?.ephemeral()),
        "modp2048" => (14, modp::group(word)?.ephemeral()),
        "modp3072" => (15, modp::group(word)?.ephemeral()),
        "modp4096" => (16, modp::group(word)?.ephemeral()),
        "modp6144" => (17, modp::group(word)?.ephemeral()),
        "modp8192" => (18, modp::group(word)?.ephemeral()),
        "ecp256" => (19, ecp(Curve::P256)),
        "ecp384" => (20, ecp(Curve::P384)),
        "ecp521" => (21, ecp(Curve::P521)),
        "modp1024s160" => (22, modp::group(word)?.ephemeral()),
        "modp2048s224" => (23, modp::group(word)?.ephemeral()),
        "modp2048s256" => (24, modp::group(word)?.ephemeral()),
        "ecp192" => (25, ecp(Curve::P192)),
        "ecp224" => (26, ecp(Curve::P224)),
        "ecp224bp" => (27, named("brainpoolP224r1")),
        "ecp256bp" => (28, ecp(Curve::BrainpoolP256r1)),
        "ecp384bp" => (29, ecp(Curve::BrainpoolP384r1)),
        "ecp512bp" => (30, ecp(Curve::BrainpoolP512r1)),
        "curve25519" | "x25519" => (31, AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519)),
        // A key exchange and no signature. RFC 9385 takes the parameter sets
        // that TLS calls GC256A and GC512C (RFC 9367).
        "gost256" => (33, tls_names::group("GC256A")?),
        "gost512" => (34, tls_names::group("GC512C")?),
        "curve448" | "x448" => (32, AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448)),
        "mlkem512" => (35, AlgorithmSpec::new(Family::MlKem).set("ML-KEM-512")),
        "mlkem768" => (36, AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768")),
        "mlkem1024" => (37, AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024")),
        _ => return None,
    })
}

/// The key exchange that a group number of IKE stands for.
#[must_use]
pub fn numbered_group(number: u32) -> Option<AlgorithmSpec> {
    group_by_number(number)
        .and_then(group)
        .map(|(_, spec)| spec)
}

/// The keyword of a group number, for Libreswan's `dh14`.
fn group_by_number(number: u32) -> Option<&'static str> {
    Some(match number {
        1 => "modp768",
        2 => "modp1024",
        5 => "modp1536",
        14 => "modp2048",
        15 => "modp3072",
        16 => "modp4096",
        17 => "modp6144",
        18 => "modp8192",
        19 => "ecp256",
        20 => "ecp384",
        21 => "ecp521",
        22 => "modp1024s160",
        23 => "modp2048s224",
        24 => "modp2048s256",
        25 => "ecp192",
        26 => "ecp224",
        27 => "ecp224bp",
        28 => "ecp256bp",
        29 => "ecp384bp",
        30 => "ecp512bp",
        31 => "curve25519",
        32 => "curve448",
        33 => "gost256",
        34 => "gost512",
        35 => "mlkem512",
        36 => "mlkem768",
        37 => "mlkem1024",
        _ => return None,
    })
}

/// A cipher keyword with a key size: `aes256gcm16` and `camellia128ctr` of
/// strongSwan, `aes_gcm_16_256`, `aes_gcm_c_256` and `aes_cbc256` of
/// Libreswan, where the size of the key comes last.
fn sized_cipher(word: &str, prefix: &str, family: Family, label: &str) -> Option<Transform> {
    let bare = |text: &'_ str| text.strip_prefix('_').unwrap_or(text).to_string();
    let size =
        |text: &str| -> Option<u32> { text.parse().ok().filter(|b| matches!(b, 128 | 192 | 256)) };
    let rest = bare(word.strip_prefix(prefix)?);
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let first = size(&digits);
    if first.is_none() && !digits.is_empty() {
        return None;
    }
    let rest = bare(rest.get(digits.len()..)?);
    let modes = ["gcm", "ccm", "ctr", "cbc", "gmac"];
    let mode = modes.into_iter().find(|mode| rest.starts_with(mode));
    let rest = bare(rest.get(mode.map_or(0, str::len)..)?);
    // What is left is the length of the tag, the size of the key, or both.
    let (tag, last) = if first.is_none() && size(&rest).is_some() {
        (String::new(), rest)
    } else if rest.starts_with(['a', 'b', 'c']) {
        (rest.get(..1)?.to_string(), bare(rest.get(1..)?))
    } else {
        let (tag, last) = rest.split_once('_').unwrap_or((&rest, ""));
        (tag.to_string(), last.to_string())
    };
    let last = if last.is_empty() {
        None
    } else {
        Some(size(&last)?)
    };
    if first.is_some() && last.is_some() {
        return None;
    }
    let bits = first.or(last);
    let mut octets = 16;
    let (mode, name) = match mode {
        Some("gcm") => {
            octets = tag_bytes(&tag)?;
            (Mode::Gcm, format!("ENCR_{label}_GCM_{octets}"))
        }
        Some("ccm") => {
            octets = tag_bytes(&tag)?;
            (Mode::Ccm, format!("ENCR_{label}_CCM_{octets}"))
        }
        _ if !tag.is_empty() => return None,
        Some("ctr") => (Mode::Ctr, format!("ENCR_{label}_CTR")),
        Some("gmac") if family == Family::Aes => {
            // Integrity without encryption.
            let mut t = transform(Kind::Encr, GMAC, AlgorithmSpec::new(Family::Gmac));
            t.spec = t.spec.map(|spec| spec.maybe_bits(bits));
            t.key_length = bits;
            return Some(t);
        }
        Some("gmac") => return None,
        _ => (Mode::Cbc, format!("ENCR_{label}_CBC")),
    };
    let mut spec = AlgorithmSpec::new(family).maybe_bits(bits).mode(mode);
    if octets < 16 {
        // A transform of its own (RFC 8247, section 6).
        spec = spec.tag(octets * 8);
    }
    let mut t = transform(Kind::Encr, name, spec);
    t.key_length = bits;
    Some(t)
}

/// The length of an authentication tag in bytes: the keyword gives it in
/// bytes (8, 12, 16) or in bits (64, 96, 128), or with a letter (Libreswan).
/// Without one it is 16.
fn tag_bytes(text: &str) -> Option<u32> {
    match text.trim_start_matches('_') {
        "" | "16" | "128" | "c" => Some(16),
        "12" | "96" | "b" => Some(12),
        "8" | "64" | "a" => Some(8),
        _ => None,
    }
}

/// The key exchange that a keyword of an IKE proposal names (`modp2048`,
/// `ecp256`, `x25519`, `mlkem768`). `None` for any other word.
#[must_use]
pub fn key_exchange(word: &str) -> Option<AlgorithmSpec> {
    keyword(word)
        .filter(|transform| transform.kind == Kind::Ke)
        .and_then(|transform| transform.spec)
}

/// Whether a text is a list of keywords of proposals with a `+` or a `-`
/// between them, and nothing else.
pub(super) fn are_keywords(text: &str) -> bool {
    let known = |word: &str| matches!(word, "esn" | "noesn" | "none") || keyword(word).is_some();
    text.split(['+', '-']).all(known)
}

/// What one keyword stands for. `None` for a word this tool does not know.
fn keyword(word: &str) -> Option<Transform> {
    let lower = word.to_ascii_lowercase();
    // `ke1_mlkem768`: a key exchange added to the first (RFC 9370).
    if let Some((prefix, rest)) = lower.split_once('_') {
        if let Some(place) = prefix.strip_prefix("ke").and_then(added_place) {
            // `ke1_none`: the exchange can be left out.
            if rest == "none" {
                return Some(unnamed(Kind::Ke, NONE, place));
            }
            let (number, spec) = group(rest)?;
            let mut t = transform(Kind::Ke, rest.to_string(), spec);
            t.group = Some(number);
            t.place = place;
            return Some(t);
        }
    }
    // Libreswan: `dh14`.
    if let Some(number) = lower.strip_prefix("dh").and_then(|n| n.parse::<u32>().ok()) {
        return keyword(group_by_number(number)?);
    }
    // Libreswan writes `ecp_256` and `ml_kem_768`.
    let plain = if lower.starts_with("ecp_") || lower.starts_with("ml_kem_") {
        lower.replace('_', "")
    } else {
        lower.clone()
    };
    if let Some((number, spec)) = group(&plain) {
        let mut t = transform(Kind::Ke, plain, spec);
        t.group = Some(number);
        return Some(t);
    }
    let hmac = |digest| AlgorithmSpec::new(Family::Hmac).with_digest(digest);
    // Both take a key of 128 bits in IKE: AES-XCBC-MAC-96 and its PRF (RFC
    // 3566, RFC 4434), AES-CMAC-96 and its PRF (RFC 4494, RFC 4615).
    let xcbc = || AlgorithmSpec::new(Family::Cmac).set("AES-XCBC").bits(128);
    let cmac = || AlgorithmSpec::new(Family::Cmac).set("AES").bits(128);
    let camellia_xcbc = || {
        AlgorithmSpec::new(Family::Cmac)
            .set("Camellia-XCBC")
            .bits(128)
    };
    Some(match lower.as_str() {
        "3des" | "3des_cbc" => {
            let mut t = transform(
                Kind::Encr,
                "ENCR_3DES",
                AlgorithmSpec::new(Family::TripleDes)
                    .bits(168)
                    .mode(Mode::Cbc),
            );
            t.key_length = Some(168);
            t
        }
        // The short names that firewalls keep: IKE has one DES (RFC 2407).
        "des" => {
            let mut t = transform(
                Kind::Encr,
                "ENCR_DES",
                AlgorithmSpec::new(Family::Des).bits(56).mode(Mode::Cbc),
            );
            t.key_length = Some(56);
            t
        }
        "cast128" => transform(
            Kind::Encr,
            "ENCR_CAST",
            AlgorithmSpec::new(Family::Cast5).bits(128).mode(Mode::Cbc),
        ),
        // strongSwan, and Libreswan (`ipsec.conf`, the policy of Fedora).
        "chacha20poly1305"
        | "chacha20_poly1305"
        | "chacha20poly1305compat"
        | "chacha20poly1305_256"
        | "chacha20_poly1305_256" => transform(
            Kind::Encr,
            "ENCR_CHACHA20_POLY1305",
            AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
        ),
        "null" => unnamed(Kind::Encr, "ENCR_NULL", 0),
        "modpnull" => unnamed(Kind::Ke, MODP_NULL, 0),
        "md5" | "hmac_md5" | "hmac_md5_96" => {
            transform(Kind::Integ, "AUTH_HMAC_MD5_96", hmac(HashAlg::Md5))
        }
        "md5_128" => transform(Kind::Integ, "AUTH_HMAC_MD5_128", hmac(HashAlg::Md5)),
        "sha1" | "sha" | "sha1_96" | "hmac_sha1" | "hmac_sha1_96" => {
            transform(Kind::Integ, "AUTH_HMAC_SHA1_96", hmac(HashAlg::Sha1))
        }
        "sha1_160" => transform(Kind::Integ, "AUTH_HMAC_SHA1_160", hmac(HashAlg::Sha1)),
        "sha256" | "sha2_256" | "sha2" | "sha2_256_128" | "hmac_sha2_256" | "hmac_sha2_256_128" => {
            transform(Kind::Integ, "AUTH_HMAC_SHA2_256_128", hmac(HashAlg::Sha256))
        }
        "sha256_96" | "sha2_256_96" | "hmac_sha2_256_truncbug" => {
            transform(Kind::Integ, "AUTH_HMAC_SHA2_256_96", hmac(HashAlg::Sha256))
        }
        "sha384" | "sha2_384" | "sha2_384_192" | "hmac_sha2_384" | "hmac_sha2_384_192" => {
            transform(Kind::Integ, "AUTH_HMAC_SHA2_384_192", hmac(HashAlg::Sha384))
        }
        "sha512" | "sha2_512" | "sha2_512_256" | "hmac_sha2_512" | "hmac_sha2_512_256" => {
            transform(Kind::Integ, "AUTH_HMAC_SHA2_512_256", hmac(HashAlg::Sha512))
        }
        "aesxcbc" | "aes_xcbc" | "aes128_xcbc" | "aes_xcbc_96" | "aes128_xcbc_96" => {
            transform(Kind::Integ, "AUTH_AES_XCBC_96", xcbc())
        }
        "aescmac" | "aes_cmac" | "aes_cmac_96" => {
            transform(Kind::Integ, "AUTH_AES_CMAC_96", cmac())
        }
        "camelliaxcbc" => transform(Kind::Integ, "AUTH_CAMELLIA_XCBC_96", camellia_xcbc()),
        "prfcamelliaxcbc" => transform(Kind::Prf, "PRF_CAMELLIA128_XCBC", camellia_xcbc()),
        "prfmd5" => transform(Kind::Prf, "PRF_HMAC_MD5", hmac(HashAlg::Md5)),
        "prfsha1" => transform(Kind::Prf, "PRF_HMAC_SHA1", hmac(HashAlg::Sha1)),
        "prfsha256" => transform(Kind::Prf, "PRF_HMAC_SHA2_256", hmac(HashAlg::Sha256)),
        "prfsha384" => transform(Kind::Prf, "PRF_HMAC_SHA2_384", hmac(HashAlg::Sha384)),
        "prfsha512" => transform(Kind::Prf, "PRF_HMAC_SHA2_512", hmac(HashAlg::Sha512)),
        "prfaesxcbc" => transform(Kind::Prf, "PRF_AES128_XCBC", xcbc()),
        "prfaescmac" => transform(Kind::Prf, "PRF_AES128_CMAC", cmac()),
        other => {
            if let Some(gmac) = other.strip_prefix("null_auth_") {
                // Libreswan has this longer name for AES-GMAC alone.
                sized_cipher(gmac, "aes", Family::Aes, "AES").filter(|t| t.name == GMAC)?
            } else if let Some(size) = other.strip_prefix("blowfish") {
                // Blowfish takes keys of 32 to 448 bits.
                let bits = match size {
                    "" => None,
                    size => Some(size.parse().ok().filter(|b| (32..=448).contains(b))?),
                };
                let mut t = transform(
                    Kind::Encr,
                    "ENCR_BLOWFISH",
                    AlgorithmSpec::new(Family::Blowfish)
                        .maybe_bits(bits)
                        .mode(Mode::Cbc),
                );
                t.key_length = bits;
                t
            } else if other.starts_with("camellia") {
                sized_cipher(other, "camellia", Family::Camellia, "CAMELLIA")?
            } else if other.starts_with("aria") {
                sized_cipher(other, "aria", Family::Aria, "ARIA")?
            } else if other == "seed128" {
                let spec = AlgorithmSpec::new(Family::Seed).bits(128).mode(Mode::Cbc);
                let mut t = transform(Kind::Encr, "ENCR_SEED_CBC", spec);
                t.key_length = Some(128);
                t
            } else if let Some((family, name, size)) = other
                .strip_prefix("twofish")
                .map(|size| (Family::Twofish, "ENCR_TWOFISH_CBC", size))
                .or_else(|| {
                    let size = other.strip_prefix("serpent")?;
                    Some((Family::Serpent, "ENCR_SERPENT_CBC", size))
                })
            {
                let bits = match size {
                    "" | "128" => 128,
                    "192" => 192,
                    "256" => 256,
                    _ => return None,
                };
                let spec = AlgorithmSpec::new(family).bits(bits).mode(Mode::Cbc);
                let mut t = transform(Kind::Encr, name, spec);
                t.key_length = Some(bits);
                t
            } else if other.starts_with("aes") {
                sized_cipher(other, "aes", Family::Aes, "AES")?
            } else {
                return None;
            }
        }
    })
}

/// What a setting's value proposes: every transform, the words that were
/// not understood, and what the value says beyond transforms.
#[derive(Debug, Default)]
struct Proposals {
    transforms: Vec<(usize, Transform)>,
    unknown: Vec<String>,
    /// The proposals with a word that was not understood
    unclear: BTreeSet<usize>,
    esn: Option<bool>,
    strict: bool,
    library_default: bool,
    count: usize,
}

/// The pseudorandom function that Libreswan means by a hash behind `prf=`.
fn as_prf(mut t: Transform) -> Transform {
    if t.kind == Kind::Integ {
        t.kind = Kind::Prf;
        let hash = ["MD5", "SHA1", "SHA2_256", "SHA2_384", "SHA2_512"]
            .into_iter()
            .find(|hash| t.name.contains(hash));
        t.name = match hash {
            Some(hash) => format!("PRF_HMAC_{hash}"),
            None if t.name.contains("XCBC") => "PRF_AES128_XCBC".to_string(),
            None => "PRF_AES128_CMAC".to_string(),
        };
    }
    t
}

/// The number of an added key exchange, 1 to 7.
fn added_place(number: &str) -> Option<u8> {
    number
        .parse()
        .ok()
        .filter(|n| (1..=7).contains(n) && number.len() == 1)
}

/// The names of Libreswan for what a word of a proposal is (`;addke1=...`).
fn is_type(word: &str) -> bool {
    matches!(word, "encrypt" | "prf" | "integ" | "ke" | "sn")
        || word.strip_prefix("addke").and_then(added_place).is_some()
}

/// The words of one proposal.
fn one_proposal(index: usize, proposal: &str, out: &mut Proposals) {
    // Each word with the sign behind it
    let mut words: Vec<(&str, char)> = Vec::new();
    for part in proposal.split_inclusive(['-', ';', '+', '=']) {
        let sign = part.chars().next_back().filter(|c| "-;+=".contains(*c));
        let word = part.strip_suffix(['-', ';', '+', '=']).unwrap_or(part);
        words.push((word.trim(), sign.unwrap_or(' ')));
    }
    let digits = |word: &str| !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
    let known = out.unknown.len();
    let mut own: Vec<Transform> = Vec::new();
    let mut kind: Option<String> = None;
    let mut before = ' ';
    let mut words = words.into_iter().peekable();
    while let Some((word, mut sign)) = words.next() {
        let last = std::mem::replace(&mut before, sign);
        if !matches!(last, '=' | '+') {
            kind = None;
        }
        let mut lower = word.to_ascii_lowercase();
        if sign == '=' {
            if is_type(&lower) {
                kind = Some(lower);
            } else {
                out.unknown.push(word.chars().take(40).collect());
            }
            continue;
        }
        // Libreswan can write the size of the key as a word: `aes_gcm-256`.
        let mut understood = keyword(&lower);
        if let (true, Some((size, behind))) = (sign == '-', words.peek().copied()) {
            if digits(size) {
                let both = format!("{lower}_{size}");
                if let Some(sized) = keyword(&both).filter(|t| t.kind == Kind::Encr) {
                    understood = Some(sized);
                    lower = both;
                    sign = behind;
                    before = sign;
                    words.next();
                }
            }
        }
        // `aes-gcm-16` is a word of neither program, and `aes` alone is
        // another cipher.
        let is_mode = |word: &str| {
            let word = word.to_ascii_lowercase();
            ["gcm", "ccm", "ctr", "gmac"]
                .iter()
                .any(|mode| word.starts_with(mode))
        };
        if understood
            .as_ref()
            .is_some_and(|t| t.name.ends_with("_CBC"))
            && sign == '-'
            && words.peek().is_some_and(|(next, _)| is_mode(next))
        {
            let mut name = word.to_string();
            while let Some((next, behind)) = words.next_if(|(w, _)| is_mode(w) || digits(w)) {
                name = format!("{name}-{next}");
                before = behind;
            }
            out.unknown.push(name.chars().take(40).collect());
            continue;
        }
        let kind = kind.as_deref();
        let added = kind
            .and_then(|kind| kind.strip_prefix("addke"))
            .and_then(added_place);
        match (kind, lower.as_str()) {
            (_, "") => {}
            (None, "esn") | (Some("sn"), "esn" | "yes") => out.esn = Some(true),
            (None, "noesn") | (Some("sn"), "noesn" | "no") => out.esn = out.esn.or(Some(false)),
            (_, "none") if added.is_some() => {
                own.push(unnamed(Kind::Ke, NONE, added.unwrap_or(0)));
            }
            // No key exchange of its own, or no integrity algorithm of its own
            (_, "none" | "modpnone") | (Some("integ" | "prf" | "ke"), "null") => {}
            // The cipher in front of it protects against changes too.
            (None, "null")
                if own.iter().any(|t| {
                    t.kind == Kind::Encr
                        && ["_GCM_", "_CCM_", "CHACHA20", GMAC]
                            .iter()
                            .any(|name| t.name.contains(name))
                }) => {}
            _ => match understood {
                Some(t) if kind == Some("prf") => own.push(as_prf(t)),
                Some(mut t) => {
                    if let (Some(place), Kind::Ke) = (added, t.kind) {
                        t.place = place;
                    }
                    own.push(t);
                }
                None => out.unknown.push(word.chars().take(40).collect()),
            },
        }
    }
    if out.unknown.len() > known {
        out.unclear.insert(index);
    }
    out.transforms.extend(own.into_iter().map(|t| (index, t)));
}

impl Proposals {
    /// The first cipher that does not protect the data against changes itself
    /// and has no algorithm for that beside it. In a list each cipher is used
    /// with each algorithm that stands there. A proposal with a word that was
    /// not understood may have one.
    fn unguarded(&self, list: bool) -> Option<String> {
        let guarded = |index: usize| {
            self.unclear.contains(&index)
                || self
                    .transforms
                    .iter()
                    .any(|(i, t)| *i == index && t.kind == Kind::Integ)
        };
        self.transforms
            .iter()
            .filter(|(_, t)| t.kind == Kind::Encr)
            .filter_map(|(index, t)| Some((*index, t.spec.as_ref()?)))
            .find(|(index, spec)| network::needs_a_mac(spec) && (list || !guarded(*index)))
            .map(|(_, spec)| spec.name())
    }
}

fn proposals(value: &str) -> Proposals {
    let mut out = Proposals::default();
    for (index, proposal) in conftext::unquote(value).split(',').enumerate() {
        let mut proposal = proposal.trim();
        if proposal.is_empty() {
            continue;
        }
        if let Some(rest) = proposal.strip_suffix('!') {
            out.strict = true;
            proposal = rest;
        }
        if proposal.eq_ignore_ascii_case("default") {
            out.library_default = true;
            continue;
        }
        out.count += 1;
        one_proposal(index, proposal, &mut out);
    }
    out
}

/// The settings that hold proposals: name, whether the proposals are for
/// IKE itself (true) or for the data it protects (false).
const SETTINGS: &[(&str, bool)] = &[
    ("ike", true),
    ("proposals", true),
    ("esp", false),
    ("ah", false),
    ("phase2alg", false),
    ("esp_proposals", false),
    ("ah_proposals", false),
];

fn clip(text: &str) -> String {
    conftext::shown(text, MAX_FACT)
}

/// What a program does with a cipher that has no algorithm for integrity
/// beside it, where the cipher does not protect the data itself.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(super) enum Alone {
    /// It adds one, or takes no such proposal, or this is not known.
    #[default]
    NotUsed,
    /// It uses the cipher alone. The words say how the settings put it.
    Used(&'static str),
    /// strongSwan uses it alone, and Libreswan adds an algorithm. Nothing
    /// says which of the two reads the file.
    ByProgram,
}

/// How strongSwan and those that write its settings put it: a proposal of ESP
/// needs no algorithm for integrity (`check_proposal` in `proposal.c`).
pub(super) const NO_ALGORITHM: Alone = Alone::Used("a proposal has no algorithm for integrity");

/// The proposals of one connection, for IKE itself or for the data that it
/// protects. The words are those of strongSwan: a reader of another format
/// hands its own over in them.
#[derive(Debug, Default)]
pub(super) struct Tunnel {
    pub for_ike: bool,
    /// The version of IKE, where the file says it
    pub version: Option<&'static str>,
    /// Words for the place in the file
    pub context: String,
    /// The line of the connection
    pub line: u32,
    /// The proposals, each with its line
    pub values: Vec<(u32, String)>,
    /// The values are lists of algorithms, each to be used with each, and no
    /// proposals that stand side by side
    pub lists: bool,
    /// Key exchange that the format keeps apart from the proposals
    pub groups: Vec<(u32, String)>,
    pub authentication: Vec<String>,
    /// What a cipher without an algorithm for integrity means here
    pub alone: Alone,
    /// More that the file says, under the name of a property
    pub notes: BTreeMap<&'static str, String>,
}

impl Tunnel {
    pub(super) fn note(&mut self, name: &'static str, value: impl Into<String>) {
        self.notes.insert(name, value.into());
    }

    /// The tunnel has AH and no ESP.
    pub(super) fn only_ah(&mut self) {
        self.note("protocol.noEncryption", AH_ONLY);
        self.note(network::INTEGRITY_ONLY, network::AH_ALONE);
    }

    /// Add one protocol asset for the proposals.
    pub(super) fn emit(&self, rel: &str, out: &mut Found) {
        emit(self, rel, rel.rsplit(['/', '!']).next().unwrap_or(rel), out);
    }
}

/// `none` in the place of an added key exchange: it can be left out.
fn is_none(t: &Transform) -> bool {
    t.place > 0 && t.kind == Kind::Ke && t.spec.is_none()
}

fn is_post_quantum(t: &Transform) -> bool {
    t.spec
        .as_ref()
        .is_some_and(|spec| spec.class() != Class::ClassicalPublicKey)
}

/// The key exchanges of one proposal that are used together (RFC 9370).
#[derive(Debug)]
struct Combined {
    spec: AlgorithmSpec,
    /// Whatever the peers choose, one of the exchanges is post-quantum.
    always: bool,
    /// The places in which a post-quantum exchange can be chosen
    places: BTreeSet<u8>,
}

impl Combined {
    fn of<'a>(exchanges: impl Iterator<Item = &'a Transform>) -> Option<Self> {
        let mut by_place: BTreeMap<u8, Vec<&Transform>> = BTreeMap::new();
        for t in exchanges {
            by_place.entry(t.place).or_default().push(t);
        }
        let always = by_place
            .values()
            .any(|choices| choices.iter().all(|t| is_post_quantum(t)));
        let places: BTreeSet<u8> = by_place
            .iter()
            .filter(|(_, choices)| choices.iter().any(|t| is_post_quantum(t)))
            .map(|(place, _)| *place)
            .collect();
        by_place.retain(|_, choices| choices.iter().any(|t| !is_none(t)));
        if places.is_empty() || by_place.len() < 2 {
            return None;
        }
        // Where a place has both kinds, the combined exchange is the one with
        // the post-quantum choice.
        let names: Vec<&str> = by_place
            .iter()
            .flat_map(|(place, choices)| {
                let mixed = places.contains(place);
                choices
                    .iter()
                    .filter(move |t| !is_none(t) && (!mixed || is_post_quantum(t)))
            })
            .map(|t| t.name.as_str())
            .collect();
        let mut spec = AlgorithmSpec::new(Family::Hybrid);
        spec.label = Some(format!("{} (IKEv2, RFC 9370)", names.join("+")));
        Some(Self {
            spec,
            always,
            places,
        })
    }

    /// Whether a classical exchange can be used with no post-quantum one
    /// beside it.
    fn can_do_without(&self, t: &Transform) -> bool {
        !self.always && !is_post_quantum(t) && (t.place == 0 || self.places.contains(&t.place))
    }
}

fn emit(tunnel: &Tunnel, rel: &str, file: &str, out: &mut Found) {
    let Tunnel {
        for_ike,
        version,
        context,
        line: first_line,
        values,
        lists,
        groups,
        authentication,
        alone,
        notes,
    } = tunnel;
    let for_ike = *for_ike;
    let at = |line: u32| {
        Occurrence::at(rel)
            .line(line)
            .symbol(if for_ike { "IKE" } else { "ESP" }.to_string())
    };
    let occurrence = at(*first_line);
    let mut ike = Ikev2::default();
    let mut references: BTreeSet<String> = BTreeSet::new();
    let mut unknown: Vec<String> = Vec::new();
    let mut no_encryption: BTreeSet<&str> = BTreeSet::new();
    // The standards that define what stands there for integrity alone, and
    // whether something is not encrypted that no standard defines so.
    let mut integrity_only: BTreeSet<&str> = BTreeSet::new();
    let mut open = for_ike;
    let mut unguarded = None;
    let mut strict = false;
    let mut library_default = false;
    let mut total = 0usize;
    let proposed = values.iter().map(|value| (value, true));
    for ((line, value), proposal) in proposed.chain(groups.iter().map(|value| (value, false))) {
        let place = at(*line);
        let parsed = proposals(value);
        if proposal && !for_ike {
            unguarded = unguarded.or_else(|| parsed.unguarded(*lists));
        }
        strict |= parsed.strict;
        library_default |= parsed.library_default;
        total += if proposal { parsed.count } else { 0 };
        unknown.extend(parsed.unknown);
        if parsed.esn.is_some() {
            ike.esn = parsed.esn;
        }
        // In one proposal, a post-quantum key exchange and a classical one in
        // another place make a combined exchange.
        let mut combined: BTreeMap<usize, Combined> = BTreeMap::new();
        let indexes: BTreeSet<usize> = parsed.transforms.iter().map(|(i, _)| *i).collect();
        for index in indexes {
            let exchanges = parsed
                .transforms
                .iter()
                .filter(|(i, t)| *i == index && t.kind == Kind::Ke)
                .map(|(_, t)| t);
            if let Some(found) = Combined::of(exchanges) {
                combined.insert(index, found);
            }
        }
        for (index, t) in &parsed.transforms {
            if is_none(t) {
                continue;
            }
            let spec = match combined.get(index) {
                Some(found) if t.kind == Kind::Ke && !found.can_do_without(t) => {
                    Some(found.spec.clone())
                }
                _ => t.spec.clone(),
            };
            let reference = spec
                .as_ref()
                .map(|s| keys::emit_algorithm(out, s, Basis::Read, &place, &[], None));
            references.extend(reference.iter().cloned());
            if t.name == GMAC {
                no_encryption.insert(
                    "a proposal has AES-GMAC, which guards the data and does not encrypt it",
                );
                integrity_only.insert(network::ESP_WITH_GMAC);
            } else if t.name == MODP_NULL {
                no_encryption.insert(
                    "a proposal has the keyword modpnull: a key exchange for tests that keeps nothing secret",
                );
                open = true;
            } else if t.kind == Kind::Encr && t.spec.is_none() {
                no_encryption.insert("a proposal has the keyword null: no encryption");
                let mut beside = parsed.transforms.iter().filter(|(i, _)| i == index);
                if beside.any(|(_, t)| t.kind == Kind::Integ && t.spec.is_some()) {
                    integrity_only.insert(network::ESP_WITH_NULL);
                } else {
                    open = true;
                }
            }
            let entry = IkeTransform {
                name: t.name.clone(),
                key_length: t.key_length,
                group: t.group,
                algorithm: reference,
            };
            let list = match t.kind {
                Kind::Encr => &mut ike.encr,
                Kind::Integ => &mut ike.integ,
                Kind::Prf => &mut ike.prf,
                Kind::Ke => &mut ike.ke,
            };
            if !list.contains(&entry) {
                list.push(entry);
            }
        }
    }
    for method in authentication {
        let entry = IkeTransform {
            name: method.clone(),
            key_length: None,
            group: None,
            algorithm: None,
        };
        if for_ike && !ike.auth.contains(&entry) {
            ike.auth.push(entry);
        }
    }
    let has_exchange = !ike.ke.is_empty();
    let mut protocol = ProtocolAsset::new(
        if for_ike {
            ProtocolType::Ike
        } else {
            ProtocolType::Ipsec
        },
        if for_ike { *version } else { None },
    );
    protocol.ikev2 = Some(ike);
    let id = keys::public_id(
        format!("ipsec settings\0{rel}\0{context}\0{first_line}\0{for_ike}").as_bytes(),
    );
    let bom_ref = format!("crypto/protocol/ipsec/{id}");
    let what = if for_ike { "IKE" } else { "IPsec (ESP or AH)" };
    let mut asset = Asset::new(
        bom_ref.clone(),
        if context.is_empty() {
            format!("{what} settings: {file}")
        } else {
            format!("{what} settings: {file}, {context}")
        },
        AssetKind::Protocol(Box::new(protocol)),
        Basis::Read,
        occurrence,
    )
    .with("kind", "protocol-settings");
    let joined = |list: &[(u32, String)]| {
        let words: Vec<&str> = list.iter().map(|(_, v)| v.as_str()).collect();
        clip(&words.join(if *lists { " " } else { " | " }))
    };
    if values.is_empty() {
        asset = asset.with("ipsec.proposals", super::network::DEFAULT);
    } else {
        asset = asset.with("ipsec.proposals", joined(values));
        if !*lists {
            asset = asset.with("ipsec.proposals.count", total.to_string());
        }
    }
    if !groups.is_empty() {
        asset = asset.with("ipsec.groups", joined(groups));
    }
    if !context.is_empty() {
        asset = asset.with("ipsec.connection", context.to_string());
    }
    if strict {
        asset = asset.with("ipsec.strict", "only the proposals listed are offered");
    }
    if library_default {
        asset = asset.with(
            "ipsec.defaultProposals",
            "the proposal list includes software defaults",
        );
    }
    if !unknown.is_empty() {
        unknown.sort();
        unknown.dedup();
        asset = asset.with("ipsec.keywords.notRecognised", clip(&unknown.join(" ")));
    }
    if !no_encryption.is_empty() {
        let why: Vec<&str> = no_encryption.into_iter().collect();
        asset = asset.with("protocol.noEncryption", why.join("; "));
        if !open {
            let standards: Vec<&str> = integrity_only.into_iter().collect();
            asset = asset.with(network::INTEGRITY_ONLY, standards.join("; "));
        }
    }
    if let Some(cipher) = unguarded {
        let does_not = format!("{cipher} does not protect the data itself");
        match alone {
            Alone::Used(why) => {
                asset = asset.with(network::NO_INTEGRITY, format!("{why}, and {does_not}"));
            }
            Alone::ByProgram => {
                asset = asset.with(
                    "ipsec.integrity",
                    format!(
                        "a proposal names none, and {does_not}: strongSwan uses it so, and \
                         Libreswan adds an algorithm for integrity"
                    ),
                );
            }
            Alone::NotUsed => {}
        }
    }
    if for_ike && *version == Some("1") {
        asset = asset.with("protocol.weakVersion", "IKEv1 is configured");
    }
    if !for_ike && !has_exchange && !library_default && !values.is_empty() {
        asset = asset.with(
            "ipsec.keyExchange",
            "the proposals name no key exchange of their own: the data keys come from the IKE exchange",
        );
    }
    for (name, value) in notes {
        asset = asset.with(name, value.clone());
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// Whether the name of a file, or the folder it is in, says that it holds
/// settings of IPsec.
fn named_for_ipsec(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase().replace('\\', "/");
    let mut parts: Vec<&str> = lower.split(['/', '!']).collect();
    let file = parts.pop().unwrap_or("");
    file.starts_with("ipsec")
        || file.starts_with("swanctl")
        || parts
            .iter()
            .any(|folder| folder.starts_with("ipsec") || folder.starts_with("swanctl"))
}

/// Whether the settings are those of `swanctl`, by the name of the file or of
/// its folder.
fn named_for_swanctl(rel: &str) -> bool {
    let lower = rel.to_ascii_lowercase().replace('\\', "/");
    lower.split(['/', '!']).any(|p| p.starts_with("swanctl"))
}

/// One setting with its line.
#[derive(Debug, Clone)]
struct Entry {
    line: u32,
    key: String,
    value: String,
}

impl Entry {
    /// The value without quotes
    fn bare(&self) -> &str {
        conftext::unquote(&self.value)
    }
}

/// The names of settings and the lines that they stand in.
fn in_the_lines(entries: &[Entry]) -> String {
    let mut names: Vec<&str> = Vec::new();
    for entry in entries {
        if !names.contains(&entry.key.as_str()) {
            names.push(&entry.key);
        }
    }
    let lines: Vec<String> = entries.iter().map(|e| e.line.to_string()).collect();
    format!("{} in the lines {}", names.join(", "), lines.join(", "))
}

/// Which of two lines for one setting of a connection counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Twice {
    /// strongSwan: a later value takes the place of an earlier one.
    Last,
    /// Libreswan: a value of `conn %default` gives way, and a connection with
    /// two values that differ is not loaded (`confread.c`: "only fatal if we
    /// try to change values"), so those are all reported.
    First,
    /// It is not known which program reads the file, so both are reported.
    Both,
}

/// A section, with what is in effect in it.
#[derive(Debug, Default)]
struct Section {
    /// The section is one that only these files have: `conn` of ipsec.conf,
    /// or `connections` or `children` of swanctl.conf.
    known: bool,
    context: String,
    line: u32,
    /// Its own settings, and behind them those of the sections that it takes
    /// from. The first one with a setting counts.
    levels: Vec<Rc<Vec<Entry>>>,
    /// How many of them, at the end, are those of `conn %default`
    defaults: usize,
    /// How the two sides prove who they are, from sections inside this one
    authentication: Vec<String>,
}

/// The settings besides the proposals that are read.
const OTHERS: &[&str] = &[
    "keyexchange",
    "ikev2",
    "version",
    "authby",
    "leftauth",
    "rightauth",
    "auth",
    "auto",
    "also",
    "phase2",
];

/// How many lines for one setting are kept in one section.
const MAX_LINES: usize = 64;

/// Keep a line of a section when its setting is one that is read. Of too many
/// lines for one setting the first and the last ones stay, as one of these
/// counts. The answer is whether a line was left out.
fn keep(level: &mut Vec<Entry>, entry: Entry) -> bool {
    let key = entry.key.as_str();
    if !OTHERS.contains(&key) && !SETTINGS.iter().any(|(name, _)| *name == key) {
        return false;
    }
    let same = |other: &(usize, &Entry)| other.1.key == entry.key;
    let mut lines = level.iter().enumerate().filter(same);
    let second = lines.nth(1).map(|(at, _)| at);
    let too_many = lines.count() + 2 >= MAX_LINES;
    if let (true, Some(at)) = (too_many, second) {
        level.remove(at);
    }
    level.push(entry);
    too_many
}

/// The lines of one setting, which can have several names: those that count,
/// and those that do not.
fn choose(levels: &[Rc<Vec<Entry>>], keys: &[&str], twice: Twice) -> (Vec<Entry>, Vec<Entry>) {
    for level in levels {
        let of_keys = |e: &&Entry| keys.contains(&e.key.as_str());
        let mut lines: Vec<Entry> = level.iter().filter(of_keys).cloned().collect();
        if lines.is_empty() {
            continue;
        }
        let all_the_same = lines.windows(2).all(|two| match two {
            [a, b] => a.bare() == b.bare(),
            _ => true,
        });
        let index = match twice {
            Twice::First => 0,
            Twice::Last => lines.len() - 1,
            Twice::Both if all_the_same => 0,
            Twice::Both => return (lines, Vec::new()),
        };
        let counts = lines.remove(index);
        lines.retain(|other| other.bare() != counts.bare());
        return (vec![counts], lines);
    }
    (Vec::new(), Vec::new())
}

impl Section {
    /// The lines for one setting for which Libreswan does not load the
    /// connection: they have values that differ, and also those count that
    /// come from another connection (`also=`).
    fn that_differ(&self, keys: &[&str], twice: Twice) -> Option<Vec<Entry>> {
        if twice != Twice::First {
            return None;
        }
        let own = self.levels.len().saturating_sub(self.defaults);
        let of_keys = |e: &&Entry| keys.contains(&e.key.as_str());
        let levels = self.levels.iter().take(own);
        let lines: Vec<&Entry> = levels.flat_map(|l| l.iter().filter(of_keys)).collect();
        let first = lines.first()?;
        let differ = lines.iter().any(|entry| entry.bare() != first.bare());
        differ.then(|| lines.into_iter().cloned().collect())
    }

    /// A setting of strongSwan, where the last line counts.
    fn setting(&self, key: &str) -> Option<Entry> {
        choose(&self.levels, &[key], Twice::Last).0.pop()
    }

    /// The entries for this section: one for IKE, one for the data.
    fn emit(&self, twice: Twice, named: bool, is_conn: bool, rel: &str, out: &mut Found) {
        let single = |key: &str| choose(&self.levels, &[key], twice).0;
        let mut version_line = None;
        let mut version = None;
        for key in ["keyexchange", "ikev2", "version"] {
            let mut said: Vec<(&str, u32)> = Vec::new();
            for entry in single(key) {
                let value = conftext::unquote(&entry.value).to_ascii_lowercase();
                let one = match (key, value.as_str()) {
                    // `ike` is both versions: it starts with 2, and answers to
                    // 1 too (ipsec.conf(5) and swanctl.conf(5) of strongSwan).
                    // Libreswan takes `permit` for `no`.
                    ("keyexchange", "ikev1")
                    | ("ikev2", "no" | "never" | "permit")
                    | ("version", "1") => "1",
                    ("keyexchange", "ikev2")
                    | ("ikev2", "insist" | "yes" | "always")
                    | ("version", "2") => "2",
                    _ => continue,
                };
                said.push((one, entry.line));
            }
            // Of two that both could count, the weak one is said.
            if let Some((one, line)) = said.into_iter().min() {
                version = Some(one);
                version_line = Some(line);
                break;
            }
        }
        let mut authentication = Vec::new();
        for method in ["authby", "leftauth", "rightauth", "auth"]
            .iter()
            .flat_map(|key| single(key))
            .map(|entry| entry.value)
            .chain(self.authentication.iter().cloned())
        {
            let method = clip(conftext::unquote(&method));
            if !method.is_empty() && !authentication.contains(&method) {
                authentication.push(method);
            }
        }
        for for_ike in [true, false] {
            let mut tunnel = Tunnel {
                for_ike,
                version,
                context: self.context.clone(),
                authentication: authentication.clone(),
                ..Tunnel::default()
            };
            let mut passed_over = Vec::new();
            let mut unclear = Vec::new();
            // Libreswan names the kind of a connection for itself: `phase2=ah`.
            let kind = single("phase2").pop();
            let is_ah = kind.is_some_and(|kind| conftext::unquote(&kind.value) == "ah");
            let of_ah = |e: &Entry| is_ah || matches!(e.key.as_str(), "ah" | "ah_proposals");
            let mut counted: Vec<Entry> = Vec::new();
            let of_kind = SETTINGS.iter().filter(|(_, ike)| *ike == for_ike);
            let names: Vec<&str> = of_kind.map(|(name, _)| *name).collect();
            // Libreswan has several names for one setting (`esp`, `ah` and
            // `phase2alg`).
            let one_by_one: Vec<&[&str]> = match twice {
                Twice::First => vec![&names],
                Twice::Last | Twice::Both => names.chunks(1).collect(),
            };
            for keys in one_by_one {
                let (counts, others) = match self.that_differ(keys, twice) {
                    Some(all) => {
                        unclear.push(in_the_lines(&all));
                        (all, Vec::new())
                    }
                    None => choose(&self.levels, keys, twice),
                };
                // Only a value in which a proposal was understood counts:
                // these names are short words that other files use too. The
                // word `default` alone says nothing outside a file of IPsec.
                let counts: Vec<Entry> = counts
                    .into_iter()
                    .filter(|entry| {
                        let parsed = proposals(&entry.value);
                        !parsed.transforms.is_empty()
                            || (parsed.library_default && (named || self.known))
                            || (parsed.count > 0 && self.known)
                    })
                    .collect();
                if twice == Twice::Both && self.known && counts.len() > 1 {
                    unclear.push(in_the_lines(&counts));
                }
                for other in others {
                    passed_over.push(format!(
                        "{} = {} (line {})",
                        other.key, other.value, other.line
                    ));
                }
                counted.extend(counts);
            }
            let by_strongswan = twice == Twice::Last;
            // strongSwan reads `esp` only where a connection has no `ah`
            // (`build_child_cfg` in `stroke_config.c`).
            if by_strongswan && is_conn && counted.iter().any(|entry| entry.key == "ah") {
                counted.retain(|entry| {
                    if entry.key == "esp" {
                        passed_over.push(format!("esp = {} (line {})", entry.value, entry.line));
                    }
                    entry.key != "esp"
                });
            }
            let only_ah = !for_ike && counted.iter().all(of_ah);
            for entry in &counted {
                match entry.key.as_str() {
                    "esp_proposals" => tunnel.alone = NO_ALGORITHM,
                    "esp" if by_strongswan => tunnel.alone = NO_ALGORITHM,
                    "esp" if twice == Twice::Both && tunnel.alone == Alone::NotUsed => {
                        tunnel.alone = Alone::ByProgram;
                    }
                    _ => {}
                }
            }
            tunnel
                .values
                .extend(counted.into_iter().map(|entry| (entry.line, entry.value)));
            tunnel.values.sort_by_key(|(line, _)| *line);
            tunnel.line = match (tunnel.values.first(), version_line) {
                (Some((line, _)), _) => *line,
                // A weak version is said without a proposal too.
                (None, Some(line)) if for_ike && self.known && version == Some("1") => line,
                _ => continue,
            };
            if only_ah {
                tunnel.only_ah();
            }
            if !passed_over.is_empty() {
                tunnel.note("ipsec.setting.notInEffect", clip(&passed_over.join("; ")));
            }
            if !unclear.is_empty() {
                tunnel.note(
                    "ipsec.setting.twice",
                    clip(&format!(
                        "{}: {}Libreswan does not load a connection with two values that differ",
                        unclear.join("; "),
                        if twice == Twice::First {
                            ""
                        } else {
                            "strongSwan uses the last one, and "
                        }
                    )),
                );
            }
            if is_conn {
                let auto = single("auto").pop().map(|entry| entry.value);
                let auto = auto.as_deref().map(conftext::unquote);
                tunnel.note(
                    "ipsec.auto",
                    match auto {
                        Some(word) if word.eq_ignore_ascii_case("ignore") => {
                            format!("ignore: {NOT_LOADED}")
                        }
                        None | Some("") => format!("not set: {NOT_LOADED}"),
                        Some(word) => clip(word),
                    },
                );
            }
            tunnel.emit(rel, out);
        }
    }
}

const NOT_LOADED: &str = "the program does not load the connection when it starts";

/// The section `conn %default`, from which the others take over.
const DEFAULTS: &str = "%default";

/// The sections of a file in lines.
#[derive(Debug, Default)]
struct Lines {
    /// Sections with a name of their own: `conn` of ipsec.conf
    conns: Vec<(String, Section)>,
    /// What stands outside of them
    others: Vec<Section>,
    /// The file names other files to be read with it.
    includes: bool,
    libreswan: bool,
    strongswan: bool,
    /// Lines were left out.
    cut: bool,
}

fn sections(lines: &[Line]) -> Lines {
    let mut out = Lines {
        others: vec![Section::default()],
        ..Lines::default()
    };
    // The open sections in braces, and the section that a line belongs to:
    // a `conn` (true) or another one.
    let mut around: Vec<usize> = Vec::new();
    let mut names: BTreeMap<String, usize> = BTreeMap::new();
    let mut here = (false, 0usize);
    for line in lines {
        let raw = line.raw.as_str();
        if raw.starts_with('}') {
            here = (false, around.pop().unwrap_or(0));
            continue;
        }
        // ipsec.conf: `conn name` and `config setup` start a section.
        if line.indent == 0
            && line.sep == Sep::Space
            && matches!(line.key.as_str(), "conn" | "config" | "ca")
        {
            if line.key == "conn" {
                let name = conftext::unquote(&line.value).to_string();
                let index = names.get(&name).copied();
                here = (true, index.unwrap_or(out.conns.len()));
                if index.is_none() {
                    names.insert(name.clone(), out.conns.len());
                    let section = Section {
                        known: true,
                        context: clip(raw),
                        line: line.number,
                        levels: vec![Rc::default()],
                        ..Section::default()
                    };
                    out.conns.push((name, section));
                }
            } else {
                here = (false, out.others.len());
                out.others.push(Section {
                    context: clip(raw),
                    ..Section::default()
                });
            }
            continue;
        }
        out.includes |= line.key == "include" && line.sep == Sep::Space;
        if raw.ends_with('{') {
            around.push(if here.0 { 0 } else { here.1 });
            here = (false, out.others.len());
            out.others.push(Section {
                known: raw.starts_with("children"),
                context: clip(raw.trim_end_matches('{').trim()),
                ..Section::default()
            });
            continue;
        }
        if line.sep != Sep::Assign {
            continue;
        }
        let key = line.key_lower();
        out.libreswan |= OF_LIBRESWAN.contains(&key.as_str());
        out.strongswan |= OF_STRONGSWAN.contains(&key.as_str());
        let section = if here.0 {
            out.conns.get_mut(here.1).map(|(_, section)| section)
        } else {
            out.others.get_mut(here.1)
        };
        let Some(section) = section else {
            continue;
        };
        if section.levels.is_empty() {
            section.levels.push(Rc::default());
        }
        if let Some(own) = section.levels.first_mut().and_then(Rc::get_mut) {
            let entry = Entry {
                line: line.number,
                key,
                value: line.value.clone(),
            };
            out.cut |= keep(own, entry);
        }
    }
    out
}

/// Settings of `ipsec.conf` that only one of the two programs knows. Older
/// versions of Libreswan take `forceencaps` and `strictcrlpolicy` too.
const OF_LIBRESWAN: &[&str] = &[
    "ikev2",
    "phase2alg",
    "phase2",
    "protostack",
    "virtual-private",
    "logfile",
    "leftsubnets",
    "rightsubnets",
    "sha2-truncbug",
    "ikev1-policy",
];
const OF_STRONGSWAN: &[&str] = &[
    "charondebug",
    "cachecrls",
    "closeaction",
    "eap_identity",
    "installpolicy",
];

/// The way through the connections that one takes from
struct Walk {
    seen: BTreeSet<usize>,
    order: Vec<usize>,
    all_there: bool,
}

impl Lines {
    /// A connection and those that it takes from (`also=`), the one that
    /// matters most first, and whether all of them are in the file.
    fn sources(
        &self,
        index: usize,
        twice: Twice,
        names: &BTreeMap<&str, usize>,
    ) -> (Vec<usize>, bool) {
        let mut walk = Walk {
            seen: BTreeSet::new(),
            order: Vec::new(),
            all_there: true,
        };
        self.follow(index, twice, names, &mut walk);
        // strongSwan puts a connection behind every other one that takes from
        // it, and the last `also=` matters most: the way back is that order.
        if twice != Twice::First {
            walk.order.reverse();
        }
        (walk.order, walk.all_there)
    }

    fn follow(&self, index: usize, twice: Twice, names: &BTreeMap<&str, usize>, walk: &mut Walk) {
        if walk.seen.contains(&index) {
            return;
        }
        if walk.seen.len() > MAX_ALSO {
            walk.all_there = false;
            return;
        }
        walk.seen.insert(index);
        if twice == Twice::First {
            walk.order.push(index);
        }
        let own = self.conns.get(index).and_then(|(_, s)| s.levels.first());
        let others = own
            .into_iter()
            .flat_map(|level| level.iter())
            .filter(|entry| entry.key == "also")
            .map(|entry| conftext::unquote(&entry.value))
            .filter(|name| !name.is_empty() && *name != DEFAULTS);
        for name in others {
            match names.get(name) {
                Some(other) => self.follow(*other, twice, names, walk),
                None => walk.all_there = false,
            }
        }
        if twice != Twice::First {
            walk.order.push(index);
        }
    }

    fn emit(&self, named: bool, rel: &str, out: &mut Found) {
        for section in &self.others {
            section.emit(Twice::Both, named, false, rel, out);
        }
        let twice = match (self.libreswan, self.strongswan) {
            (true, false) => Twice::First,
            (false, true) => Twice::Last,
            _ => Twice::Both,
        };
        let by_name = self.conns.iter().enumerate();
        let names: BTreeMap<&str, usize> = by_name.map(|(i, (n, _))| (n.as_str(), i)).collect();
        let defaults = names.get(DEFAULTS).copied();
        let section = defaults.and_then(|index| self.conns.get(index));
        let of_defaults = section.map_or(0, |(_, section)| section.levels.len().min(1));
        let mut whole = Vec::new();
        // Each pair: a connection, and one that takes from it
        let mut taken: BTreeSet<(usize, usize)> = BTreeSet::new();
        for (index, (name, section)) in self.conns.iter().enumerate() {
            let mut from = vec![index];
            if name != DEFAULTS {
                let (sources, all_there) = self.sources(index, twice, &names);
                from = sources;
                out.partly_read |= !all_there;
                taken.extend(from.iter().skip(1).map(|other| (*other, index)));
                from.extend(defaults);
            }
            whole.push(Section {
                known: true,
                context: section.context.clone(),
                line: section.line,
                levels: from
                    .iter()
                    .filter_map(|other| self.conns.get(*other))
                    .filter_map(|(_, section)| section.levels.first().cloned())
                    .collect(),
                defaults: if name == DEFAULTS { 0 } else { of_defaults },
                ..Section::default()
            });
        }
        // Many connections can take from one that is as long as the file.
        let mut room = MAX_TAKEN;
        for (index, section) in whole.iter().enumerate() {
            let is_default = Some(index) == defaults;
            // What the others take over is reported with them. They can stand
            // in another file.
            if is_default && self.conns.len() > 1 && !self.includes {
                continue;
            }
            let lines: usize = section.levels.iter().map(|level| level.len()).sum();
            let Some(left) = room.checked_sub(lines) else {
                out.partly_read = true;
                break;
            };
            room = left;
            // A connection that is never loaded, and that others take from
            let auto = choose(&section.levels, &["auto"], twice).0.pop();
            let loaded = auto.is_some_and(|e| {
                let value = conftext::unquote(&e.value);
                !value.is_empty() && !value.eq_ignore_ascii_case("ignore")
            });
            let by_others = taken
                .range((index, 0)..=(index, usize::MAX))
                .any(|(_, by)| !taken.contains(&(*by, index)));
            if by_others && !loaded {
                continue;
            }
            section.emit(twice, named, !is_default, rel, out);
        }
    }
}

/// How many connections one can take from.
const MAX_ALSO: usize = 64;

/// How many settings are looked at in all connections of a file, with those
/// that they take from others.
const MAX_TAKEN: usize = 2_000_000;

/// The places at which `connections { ... }` of swanctl.conf begins: the byte
/// and the line.
fn connections(text: &str) -> Vec<(usize, u32)> {
    let mut out = Vec::new();
    let mut at = 0;
    for (number, line) in (1u32..).zip(text.split_inclusive('\n')) {
        let start = line.trim_start();
        if let Some(rest) = start.strip_prefix("connections") {
            let behind = text.get(at + (line.len() - rest.len())..).unwrap_or("");
            let behind = behind.trim_start();
            if behind.starts_with('{') || (behind.starts_with(':') && rest.contains('{')) {
                out.push((at + line.len() - start.len(), number));
            }
        }
        at += line.len();
    }
    out
}

/// Whether a text can hold anything for this reader: a setting for proposals,
/// or the beginning of a section that only these files have. Most files hold
/// neither, and need not be taken apart. It may say yes for others.
fn may_hold_a_setting(text: &str) -> bool {
    // `conn` alone, where most texts have it in a longer word.
    let begins_a_connection = text.match_indices("conn").any(|(at, word)| {
        let behind = text.get(at + word.len()..).unwrap_or("");
        !behind.starts_with(|c: char| c.is_ascii_alphanumeric())
    });
    // The name of a setting ends before the equals sign, with nothing between
    // them but blanks, the mark behind a name in JSON, and the end of a line
    // that goes on in the next.
    let is_set = |(at, _): (usize, &str)| {
        let before = text.get(..at).unwrap_or("");
        let before =
            before.trim_end_matches(|c: char| c.is_whitespace() || matches!(c, '\\' | '"'));
        SETTINGS.iter().any(|(name, _)| {
            before
                .len()
                .checked_sub(name.len())
                .and_then(|from| before.as_bytes().get(from..))
                .is_some_and(|end| end.eq_ignore_ascii_case(name.as_bytes()))
        })
    };
    begins_a_connection
        || text.contains("connections")
        || text.contains("children")
        || text.match_indices('=').any(is_set)
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    // The change log of a program for IPsec tells of its proposals.
    if super::unread::is_document_name(&name) {
        return Ok(());
    }
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    let text = crate::parse::text(data);
    if !text.contains('=') {
        return Ok(());
    }
    let named = named_for_ipsec(&rel);
    if !named && !may_hold_a_setting(&text) {
        return Ok(());
    }
    let before = out.assets.len();
    let (mut lines, mut cut) = conftext::lines(&text, cx.limits);
    let has_conn = lines
        .iter()
        .any(|line| line.indent == 0 && line.sep == Sep::Space && line.key == "conn");
    let places = if named_for_swanctl(&rel) && !has_conn {
        lines.clear();
        cut = false;
        vec![(0, 1, false)]
    } else {
        let all = connections(&text).into_iter();
        all.map(|(at, line)| (at, line, true)).collect()
    };
    let mut read_to = 0;
    let mut in_braces = BTreeSet::new();
    let mut left = braces::MAX_SECTIONS;
    for (at, line, one) in places {
        if line <= read_to {
            continue;
        }
        let mut tree = braces::Tree::read(&text, at, line, one, cx.limits);
        read_to = tree.end;
        in_braces.extend(line..=read_to);
        for section in tree.sections(&mut left) {
            section.emit(Twice::Last, named, false, &rel, out);
        }
        out.partly_read |= tree.cut && (named || out.assets.len() > before);
    }
    lines.retain(|line| !in_braces.contains(&line.number));
    let in_lines = sections(&lines);
    in_lines.emit(named, &rel, out);
    cut |= in_lines.cut;
    let is_setting = |line: &Line| {
        let key = line.key_lower();
        line.sep == Sep::Assign && SETTINGS.iter().any(|(name, _)| *name == key)
    };
    out.partly_read |= cut
        && (out.assets.len() > before
            || named
            || conftext::leaves_out(&text, cx.limits, is_setting));
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::iana::{self, IkeTransformType};
    use crate::limits::Limits;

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

    fn protocol(asset: &Asset) -> &ProtocolAsset {
        match &asset.kind {
            AssetKind::Protocol(p) => p,
            _ => panic!("not a protocol"),
        }
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn many_sections_cost_time_in_step_with_the_file() {
        let start = crate::worktime::used();
        let again = "base {\n version = 1\n proposals = 3des-md5-modp1024\n}\n".repeat(8_000);
        let many: String = (0..8_000)
            .map(|n| format!(" c{n} : base {{\n }}\n"))
            .collect();
        scan(
            "swanctl.conf",
            &format!("{again}connections {{\n{many}}}\n"),
        );
        let conns: String = (0..8_000)
            .map(|n| format!("conn c{n}\n  also=c0\n  auto=add\n"))
            .collect();
        let defaults = "  esp=3des-md5\n".repeat(8_000);
        scan(
            "ipsec.conf",
            &format!("conn %default\n  strictcrlpolicy=no\n{defaults}{conns}"),
        );
        scan(
            "a.txt",
            &"connections {\n a {\n  proposals = aes\n }\n}\n".repeat(8_000),
        );
        let used = crate::worktime::used() - start;
        assert!(used.as_secs() < 60, "{used:?}");
    }

    #[test]
    fn a_text_is_only_passed_over_without_a_setting_or_a_section() {
        for text in [
            "ike=aes256\n",
            "a\n  IKE \t = aes256\n",
            "esp\\\n   = aes256\n",
            "- --phase2alg=aes\n",
            "\"ah_proposals\" = x\n",
            "a=b\nproposals\u{a0}= x\n",
            "conn a\n  keyexchange=ikev1\n",
            "conn\ta\n",
            "children {\n version = 1\n}\n",
            "connections {\n a {\n  version = 1\n }\n}\n",
        ] {
            assert!(may_hold_a_setting(text), "{text}");
        }
        for text in ["connect = 1\n", "ike: aes\nx = ike\n", "ike_x = 1\n", ""] {
            assert!(!may_hold_a_setting(text), "{text}");
        }
        // Under another name each of them is found as in a file of IPsec.
        let text = "ike\\\n = 3des-md5-modp1024\n";
        assert_eq!(
            scan("a.conf", text).assets.len(),
            scan("ipsec.conf", text).assets.len()
        );
    }

    #[test]
    fn a_proposal_that_is_too_long_is_said_to_be_left_out() {
        let list = vec!["aes256-sha256-modp2048"; 4_000].join(",");
        assert!(scan("ipsec.conf", &format!("conn a\n  ike={list}\n")).partly_read);
        assert!(scan("other.conf", &format!("a = b\n  esp={list}\n")).partly_read);
        assert!(!scan("other.conf", &format!("a = b\n  words={list}\n")).partly_read);
    }

    #[test]
    fn a_change_log_is_no_connection() {
        let text = "* IKEv1: limit the default\n  IKE=3des-md5-modp1024\n  esp=3des-md5\n";
        assert!(scan("libreswan/CHANGES", text).assets.is_empty());
        assert!(scan("ipsec.d/README.txt", text).assets.is_empty());
        assert!(!scan("ipsec.d/site.conf", text).assets.is_empty());
    }

    #[test]
    fn the_group_numbers_are_those_of_the_registry() {
        // Each keyword, its number, and words of the registered name.
        let expected: [(&str, u16, &str); 25] = [
            ("modp768", 1, "768-bit modp"),
            ("modp1024", 2, "1024-bit modp"),
            ("modp1536", 5, "1536-bit modp"),
            ("modp2048", 14, "2048-bit modp"),
            ("modp3072", 15, "3072-bit modp"),
            ("modp4096", 16, "4096-bit modp"),
            ("modp6144", 17, "6144-bit modp"),
            ("modp8192", 18, "8192-bit modp"),
            ("ecp256", 19, "256-bit random ecp"),
            ("ecp384", 20, "384-bit random ecp"),
            ("ecp521", 21, "521-bit random ecp"),
            ("modp1024s160", 22, "160-bit prime order"),
            ("modp2048s224", 23, "224-bit prime order"),
            ("modp2048s256", 24, "256-bit prime order"),
            ("ecp192", 25, "192-bit random ecp"),
            ("ecp224", 26, "224-bit random ecp"),
            ("ecp224bp", 27, "brainpoolp224r1"),
            ("ecp256bp", 28, "brainpoolp256r1"),
            ("ecp384bp", 29, "brainpoolp384r1"),
            ("ecp512bp", 30, "brainpoolp512r1"),
            ("curve25519", 31, "curve25519"),
            ("curve448", 32, "curve448"),
            ("mlkem512", 35, "ml-kem-512"),
            ("mlkem768", 36, "ml-kem-768"),
            ("mlkem1024", 37, "ml-kem-1024"),
        ];
        for (word, number, words) in expected {
            let (have, _) = group(word).unwrap();
            assert_eq!(have, u32::from(number), "{word}");
            assert_eq!(group_by_number(u32::from(number)), Some(word));
            let (registered, _) = iana::ikev2(IkeTransformType::Ke, number).unwrap();
            assert!(
                registered.to_ascii_lowercase().contains(words),
                "{word} is {number}, registered as {registered}"
            );
        }
        assert!(group("modp512").is_none());
        assert!(group_by_number(3).is_none());
    }

    #[test]
    fn keywords_become_transforms() {
        let t = keyword("aes256gcm16").unwrap();
        assert_eq!(
            (t.kind, t.name.as_str(), t.key_length),
            (Kind::Encr, "ENCR_AES_GCM_16", Some(256))
        );
        assert_eq!(t.spec.unwrap().name(), "AES-256-GCM");
        assert_eq!(keyword("aes128gcm96").unwrap().name, "ENCR_AES_GCM_12");
        assert_eq!(
            keyword("aes192ctr").unwrap().spec.unwrap().name(),
            "AES-192-CTR"
        );
        assert_eq!(
            keyword("camellia256ccm8").unwrap().name,
            "ENCR_CAMELLIA_CCM_8"
        );
        assert_eq!(keyword("aes128").unwrap().name, "ENCR_AES_CBC");
        assert_eq!(keyword("sha2_256").unwrap().name, "AUTH_HMAC_SHA2_256_128");
        assert_eq!(keyword("prfsha384").unwrap().kind, Kind::Prf);
        let ke = keyword("ke1_mlkem768").unwrap();
        assert_eq!(ke.place, 1);
        assert_eq!(ke.group, Some(36));
        assert_eq!(keyword("dh14").unwrap().name, "modp2048");
        assert_eq!(keyword("x25519").unwrap().group, Some(31));
        assert!(keyword("null").unwrap().spec.is_none());
        for word in [
            "aes512",
            "aes256xyz",
            "rot13",
            "ke9_mlkem768",
            "dh999",
            "prf",
        ] {
            assert!(keyword(word).is_none(), "{word}");
        }
    }

    #[test]
    fn defaults_and_ah_alone_are_still_ipsec_settings() {
        for line in [
            "ike=default",
            "esp=default",
            "proposals = default",
            "ah=sha256",
        ] {
            let found = scan("ipsec.conf", &format!("conn a\n    {line}\n"));
            let property = if line.contains("default") {
                "ipsec.defaultProposals"
            } else {
                "ipsec.proposals"
            };
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.contains_key(property)),
                "{line}"
            );
        }
    }

    #[test]
    fn a_short_tag_is_an_algorithm_beside_the_full_one() {
        let found = scan(
            "ipsec.conf",
            "conn a\n    ike=aes128ccm8-sha256-modp2048!\n    esp=AES256GCM8,aes256gcm96\n\nconn b\n    \
             ike=aes128ccm16-sha256-modp2048!\n    esp=aes256gcm16,aes256gcm128,camellia128ccm64\n\n\
             conn c\n    # esp=aes192gcm8\n",
        );
        let ciphers: std::collections::BTreeSet<&str> = found
            .assets
            .iter()
            .map(|asset| asset.name.as_str())
            .filter(|name| name.contains("CCM") || name.contains("GCM"))
            .collect();
        assert_eq!(
            ciphers.into_iter().collect::<Vec<_>>(),
            [
                "AES-128-CCM",
                "AES-128-CCM-64",
                "AES-256-GCM",
                "AES-256-GCM-64",
                "AES-256-GCM-96",
                "CAMELLIA-128-CCM-64",
            ]
        );
    }

    #[test]
    fn an_ipsec_conf_connection() {
        let found = scan(
            "ipsec.conf",
            "config setup\n    charondebug=\"ike 1\"\n\nconn site-to-site\n    keyexchange=ikev2\n    authby=secret\n    \
             ike=aes256-sha256-modp2048,aes128-sha1-modp1024!\n    esp=aes256gcm16-ecp384,3des-sha1\n",
        );
        let ike = found
            .assets
            .iter()
            .find(|a| a.name == "IKE settings: ipsec.conf, conn site-to-site")
            .unwrap();
        let p = protocol(ike);
        assert_eq!(p.kind, ProtocolType::Ike);
        assert_eq!(p.version.as_deref(), Some("2"));
        let v = p.ikev2.as_ref().unwrap();
        assert_eq!(v.encr.len(), 2);
        assert_eq!(v.encr[0].key_length, Some(256));
        assert_eq!(v.integ.len(), 2);
        assert_eq!(
            v.ke.iter().map(|k| k.group).collect::<Vec<_>>(),
            vec![Some(14), Some(2)]
        );
        assert_eq!(v.auth[0].name, "secret");
        assert_eq!(ike.properties["ipsec.proposals.count"], "2");
        assert!(ike.properties.contains_key("ipsec.strict"));
        assert_eq!(ike.occurrences[0].line, Some(7));
        let esp = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("IPsec (ESP or AH) settings"))
            .unwrap();
        assert_eq!(protocol(esp).kind, ProtocolType::Ipsec);
        assert_eq!(protocol(esp).ikev2.as_ref().unwrap().ke[0].group, Some(20));
        let r = rules(found);
        assert!(r.contains(&"quantum/harvest-now-decrypt-later"), "{r:?}");
        assert!(r.contains(&"weak/key-size"), "{r:?}");
        assert!(r.contains(&"weak/triple-des"), "{r:?}");
    }

    #[test]
    fn the_version_of_ike_is_said_only_where_the_file_says_it() {
        for (line, version) in [
            ("", None),
            ("  keyexchange=ike\n", None),
            ("  keyexchange=ikev1\n", Some("1")),
            ("  keyexchange=ikev2\n", Some("2")),
            ("  ikev2=no\n", Some("1")),
            ("  ikev2=insist\n", Some("2")),
            ("  ikev2=permit\n", Some("1")),
        ] {
            let text = format!("conn a\n{line}  ike=aes256-sha256-modp2048\n");
            let found = scan("ipsec.conf", &text);
            let versions: Vec<Option<&str>> = found
                .assets
                .iter()
                .filter_map(|asset| match &asset.kind {
                    AssetKind::Protocol(p) if p.kind == ProtocolType::Ike => {
                        Some(p.version.as_deref())
                    }
                    _ => None,
                })
                .collect();
            assert_eq!(versions, [version], "{line}");
        }
    }

    #[test]
    fn a_post_quantum_exchange_added_to_a_classical_one_is_a_combined_exchange() {
        let found = scan(
            "swanctl.conf",
            "connections {\n  gw {\n    version = 2\n    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768\n    \
             children {\n      net {\n        esp_proposals = aes256gcm16-x25519-ke1_mlkem768\n      }\n    }\n  }\n}\n",
        );
        let ike = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("IKE settings"))
            .unwrap();
        assert_eq!(ike.properties["ipsec.connection"], "gw");
        let v = protocol(ike).ikev2.as_ref().unwrap();
        // Both transforms are listed, and both point at the combined exchange.
        assert_eq!(v.ke.len(), 2);
        assert_eq!(v.ke[0].algorithm, v.ke[1].algorithm);
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "x25519+mlkem768 (IKEv2, RFC 9370)"));
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.name.starts_with("IPsec (ESP"))
                .count(),
            1
        );
        let r = rules(found);
        assert!(r.contains(&"quantum/post-quantum"), "{r:?}");
        assert!(!r.contains(&"quantum/harvest-now-decrypt-later"), "{r:?}");
        assert!(!r.contains(&"quantum/classical-fallback"), "{r:?}");
    }

    #[test]
    fn a_tunnel_without_encryption_has_no_recording_to_decrypt() {
        let harvest = |esp: &str, ike: &str| -> Vec<String> {
            let text = format!("conn a\n  ike={ike}\n  esp={esp}\n");
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(scan("ipsec.conf", &text));
            inv.finish();
            crate::assess::assess(&mut inv);
            let about = inv.findings.iter();
            about
                .filter(|f| f.rule == "quantum/harvest-now-decrypt-later")
                .filter_map(|f| Some(inv.get(&f.asset)?.name.chars().take(5).collect()))
                .collect()
        };
        let (null, aes) = ("null-sha256-modp2048", "aes256-sha256-modp2048");
        assert!(harvest(null, null).is_empty());
        assert_eq!(harvest(null, aes), ["IKE s"]);
        assert_eq!(harvest(&format!("{null},{aes}"), null), ["IPsec"]);
        assert_eq!(harvest(&format!("{aes},{null}"), null), ["IPsec"]);
        assert_eq!(harvest(&format!("{null},filler-modp2048"), null), ["IPsec"]);
        // AES-GMAC guards the data and does not encrypt it (RFC 4543).
        let gmac = "aes128gmac-modp2048";
        assert!(harvest(gmac, null).is_empty());
        assert!(harvest(&format!("{null},{gmac}"), null).is_empty());
        assert_eq!(harvest(&format!("{gmac},{aes}"), null), ["IPsec"]);
        assert_eq!(harvest("aes128gcm16-modp2048", null), ["IPsec"]);
    }

    #[test]
    fn a_tunnel_with_ah_alone_does_not_encrypt() {
        let of = |file: &str, text: &str| -> Vec<&'static str> {
            let mut found = rules(scan(file, text));
            found.sort_unstable();
            found
        };
        let harvest = "quantum/harvest-now-decrypt-later";
        let open = "weak/no-encryption";
        for (file, text, expected) in [
            ("ipsec.conf", "conn a\n  ah=sha256-modp2048!\n", vec![open]),
            (
                "swanctl.conf",
                "connections {\n a {\n  children {\n   b {\n    ah_proposals = \
                 sha256-modp2048\n   }\n  }\n }\n}\n",
                vec![open],
            ),
            (
                "ipsec.conf",
                "conn a\n  # ah=sha256-modp2048\n  esp=aes256-sha256-modp2048!\n",
                vec![harvest],
            ),
            (
                "ipsec.conf",
                "conn a\n  phase2=ah\n  phase2alg=sha2_256;modp2048\n",
                vec![open],
            ),
            (
                "ipsec.conf",
                "conn a\n  phase2=esp\n  phase2alg=aes256-sha2_256;modp2048\n",
                vec![harvest],
            ),
            // Beside ESP the tunnel can encrypt.
            (
                "ipsec.conf",
                "conn a\n  ah=sha256-modp2048\n  esp=aes256-sha256-modp2048\n",
                vec![harvest],
            ),
            // What is not known can be anything.
            (
                "ipsec.conf",
                "conn a\n  ah=sha256-filler-modp2048\n",
                vec![harvest, "review/not-identified", open],
            ),
        ] {
            assert_eq!(of(file, text), expected, "{text}");
        }
    }

    #[test]
    fn a_classical_proposal_beside_a_combined_one_is_a_fallback() {
        let found = scan(
            "swanctl.conf",
            "connections {\n  gw {\n    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768, aes256gcm16-prfsha384-x25519\n  }\n}\n",
        );
        let r = rules(found);
        assert_eq!(r, vec!["quantum/classical-fallback"]);
    }

    #[test]
    fn ikev1_null_encryption_and_libreswan_forms() {
        let found = scan(
            "ipsec.conf",
            "conn old\n    keyexchange=ikev1\n    ike=3des-md5-modp1024\n    esp=null-sha1\n\nconn libre\n    ike=aes256-sha2;dh14\n    phase2alg=aes_gcm256-null\n",
        );
        let old = found
            .assets
            .iter()
            .find(|a| a.name == "IKE settings: ipsec.conf, conn old")
            .unwrap();
        assert_eq!(
            old.properties["protocol.weakVersion"],
            "IKEv1 is configured"
        );
        assert_eq!(protocol(old).version.as_deref(), Some("1"));
        let esp = found
            .assets
            .iter()
            .find(|a| a.name == "IPsec (ESP or AH) settings: ipsec.conf, conn old")
            .unwrap();
        assert!(esp.properties.contains_key("protocol.noEncryption"));
        let libre = found
            .assets
            .iter()
            .find(|a| a.name == "IKE settings: ipsec.conf, conn libre")
            .unwrap();
        assert_eq!(
            protocol(libre).ikev2.as_ref().unwrap().ke[0].group,
            Some(14)
        );
        let r = rules(found);
        assert!(r.contains(&"weak/protocol-version"), "{r:?}");
        assert!(r.contains(&"weak/no-encryption"), "{r:?}");
    }

    #[test]
    fn short_words_in_other_files_are_not_proposals() {
        assert!(scan("app.conf", "ike = yes\nesp = 32\nproposals = three\n").is_empty());
        assert!(scan("notes.txt", "we like bikes\n").is_empty());
        assert!(scan("a.yaml", "proposals: aes256-sha256-modp2048\n").is_empty());
    }

    #[test]
    fn the_word_default_alone_is_a_setting_only_in_a_file_of_ipsec() {
        let said = |name: &str, text: &str| {
            scan(name, text)
                .assets
                .iter()
                .any(|a| a.properties.contains_key("ipsec.defaultProposals"))
        };
        for (name, text) in [
            ("settings.ini", "[marketing]\nproposals = default\n"),
            ("app.conf", "proposals = default\nauto = start\n"),
            ("app.conf", "server {\n  proposals = default\n}\n"),
            ("esp.toml", "esp = default\nah = default\n"),
        ] {
            assert!(scan(name, text).assets.is_empty(), "{name}: {text}");
        }
        for (name, text) in [
            // By the name of the file or of its folder.
            ("etc/ipsec.conf", "ike=default\n"),
            ("etc/ipsec.d/office.conf", "esp=default\n"),
            ("etc/swanctl/conf.d/a.conf", "proposals = default\n"),
            // By the section it stands in, whatever the file is called.
            ("office.txt", "conn office\n    ike=default\n"),
            ("office.txt", "connections {\n  a {\n    proposals = default\n  }\n}\n"),
            (
                "office.txt",
                "connections {\n  a {\n    children {\n      b {\n        esp_proposals = default\n      }\n    }\n  }\n}\n",
            ),
        ] {
            assert!(said(name, text), "{name}: {text}");
        }
        // A value with a proposal in it is one wherever it stands.
        assert!(said(
            "app.conf",
            "proposals = aes256-sha256-modp2048,default\n"
        ));
        // The policy of Fedora for Libreswan.
        let found = scan(
            "libreswan.txt",
            "conn %default\n\tesp=aes_gcm256,chacha20_poly1305,aes256-sha2_512+sha1\n",
        );
        assert!(found.assets.iter().any(|a| a.name == "ChaCha20-Poly1305"));
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("ipsec.keywords.notRecognised")));
    }

    /// The entry of a file for a connection, with IKE or the data in front.
    fn entry<'a>(found: &'a Found, name: &str) -> &'a Asset {
        let all = &found.assets;
        all.iter().find(|a| a.name == name).unwrap_or_else(|| {
            let names: Vec<&str> = all.iter().map(|a| a.name.as_str()).collect();
            panic!("{name} is not in {names:?}")
        })
    }

    fn has(found: &Found, name: &str) -> bool {
        found.assets.iter().any(|a| a.name == name)
    }

    #[test]
    fn a_connection_of_swanctl_keeps_its_version_wherever_the_line_stands() {
        let children =
            "children {\n   net {\n    esp_proposals = aes256gcm16-modp2048\n   }\n  }\n";
        let ike = "proposals = aes256-sha256-modp2048\n";
        for body in [
            format!("version = 1\n  {children}  {ike}"),
            format!("{ike}  {children}  version = 1\n"),
            format!("version = 2\n  {ike}  version = 1\n  {children}"),
        ] {
            let text = format!("connections {{\n gw {{\n  {body} }}\n}}\n");
            for name in ["swanctl.conf", "office.txt"] {
                let found = scan(name, &text);
                assert!(!found.partly_read);
                let ike = entry(&found, &format!("IKE settings: {name}, gw"));
                assert_eq!(protocol(ike).version.as_deref(), Some("1"), "{text}");
                assert!(rules(found).contains(&"weak/protocol-version"));
            }
        }
        // Commented out, and set again.
        for body in ["#version = 1\n", "version = 1\n version = 2\n"] {
            let text = format!("connections {{\n gw {{\n {body} {ike} }}\n}}\n");
            assert!(!rules(scan("swanctl.conf", &text)).contains(&"weak/protocol-version"));
        }
        // Without a proposal the version is still said.
        let found = scan(
            "swanctl.conf",
            "connections {\n gw {\n  version = 1\n }\n}\n",
        );
        let ike = entry(&found, "IKE settings: swanctl.conf, gw");
        assert_eq!(ike.occurrences[0].line, Some(3));
        assert_eq!(rules(found), ["weak/protocol-version"]);
    }

    #[test]
    fn the_braces_of_swanctl_are_read_as_strongswan_reads_them() {
        // On one line, over several, in quotes, with a comment at the word.
        for text in [
            "connections { gw { children { net { esp_proposals = 3des-md5-modp1024 } } } }\n",
            "connections\n{\n gw\n {\n  children { net { esp_proposals = 3des-md5-modp1024 }\n} } }",
            "connections {\n gw {\n  children {\n   net {\n    esp_proposals = \"3des-md5-\\\nmodp1024\" }}}}\n",
            "connections {\n\tgw {\n\t\tchildren {\n\t\t\tnet {\n\t\t\t\tesp_proposals=3des-md5-modp1024#old\n}}}}\n",
        ] {
            let found = scan("swanctl.conf", text);
            assert!(!found.partly_read, "{text}");
            let esp = entry(&found, "IPsec (ESP or AH) settings: swanctl.conf, net");
            assert_eq!(esp.properties["ipsec.proposals"], "3des-md5-modp1024");
            assert!(has(&found, "3DES-168-CBC"), "{text}");
        }
        // Behind `;` the value goes on, so nothing of it is a proposal.
        let found = scan(
            "swanctl.conf",
            "connections { gw { version = 1; proposals = 3des-md5-modp1024; } }\n",
        );
        assert!(found.assets.is_empty());
        // Cut off half way
        let found = scan(
            "swanctl.conf",
            "connections {\n gw {\n  proposals = 3des-md5-modp1024",
        );
        assert!(found.partly_read && has(&found, "3DES-168-CBC"));
        let found = scan(
            "swanctl.conf",
            "connections {\n gw {\n  proposals = \"3des-md5-modp1024\n }\n}\n",
        );
        assert!(found.partly_read && has(&found, "3DES-168-CBC"));
    }

    #[test]
    fn of_two_lines_of_swanctl_the_last_one_counts() {
        let found = scan(
            "swanctl.conf",
            "connections {\n gw {\n  proposals = 3des-md5-modp1024\n  proposals = aes256-sha256-modp3072\n }\n}\nconnections {\n gw {\n  version = 2\n }\n}\n",
        );
        let ike = entry(&found, "IKE settings: swanctl.conf, gw");
        assert_eq!(ike.properties["ipsec.proposals"], "aes256-sha256-modp3072");
        assert_eq!(ike.properties["ipsec.proposals.count"], "1");
        assert_eq!(
            ike.properties["ipsec.setting.notInEffect"],
            "proposals = 3des-md5-modp1024 (line 3)"
        );
        assert_eq!(protocol(ike).version.as_deref(), Some("2"));
        assert!(!has(&found, "3DES-168-CBC"));
    }

    #[test]
    fn a_section_of_swanctl_takes_from_others() {
        let found = scan(
            "swanctl.conf",
            "base {\n version = 1\n proposals = 3des-md5-modp1024\n local { auth = psk }\n}\nconnections {\n a : base {\n  proposals = aes256-sha256-modp3072\n }\n b : base {\n }\n}\n",
        );
        assert!(!found.partly_read);
        let a = entry(&found, "IKE settings: swanctl.conf, a");
        assert_eq!(a.properties["ipsec.proposals"], "aes256-sha256-modp3072");
        let b = entry(&found, "IKE settings: swanctl.conf, b");
        assert_eq!(b.properties["ipsec.proposals"], "3des-md5-modp1024");
        for one in [a, b] {
            assert_eq!(protocol(one).version.as_deref(), Some("1"));
            assert_eq!(protocol(one).ikev2.as_ref().unwrap().auth[0].name, "psk");
        }
        assert!(!has(&found, "IKE settings: swanctl.conf, base"));
        // What stands in another file was not read, and circles end.
        let text = "connections {\n a : base {\n  version = 1\n }\n}\n";
        assert!(scan("swanctl.conf", text).partly_read);
        scan(
            "swanctl.conf",
            "a : b {\n}\nb : a {\n a : b { }\n}\nconnections : a { }\n",
        );
    }

    #[test]
    fn the_authentication_of_swanctl_is_said() {
        let found = scan(
            "swanctl.conf",
            "connections {\n gw {\n  version = 2\n  local {\n   auth = psk\n  }\n  remote-1 {\n   auth = pubkey\n  }\n  proposals = aes256-sha256-modp3072\n }\n}\n",
        );
        let ike = entry(&found, "IKE settings: swanctl.conf, gw");
        let auth = &protocol(ike).ikev2.as_ref().unwrap().auth;
        let names: Vec<&str> = auth.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["psk", "pubkey"]);
    }

    /// The names of the transforms of one value, and the words left over.
    fn read_words(value: &str) -> (Vec<String>, String) {
        let parsed = proposals(value);
        let names = parsed
            .transforms
            .into_iter()
            .map(|(_, t)| match t.key_length {
                Some(bits) => format!("{}/{bits}", t.name),
                None => t.name,
            });
        (names.collect(), parsed.unknown.join(" "))
    }

    #[test]
    fn proposals_are_read_as_the_programs_read_them() {
        for (value, names, unknown) in [
            ("aes_gcm_c-256-null", "ENCR_AES_GCM_16/256", ""),
            ("aes_gcm_16_256-null", "ENCR_AES_GCM_16/256", ""),
            ("aes_gcm-256", "ENCR_AES_GCM_16/256", ""),
            ("aes_gcm256", "ENCR_AES_GCM_16/256", ""),
            ("aes_gcm_8_128", "ENCR_AES_GCM_8/128", ""),
            ("aes_ccm_b-192", "ENCR_AES_CCM_12/192", ""),
            ("aes-256-sha1", "ENCR_AES_CBC/256 AUTH_HMAC_SHA1_96", ""),
            (
                "aes_cbc256+aes_ctr128",
                "ENCR_AES_CBC/256 ENCR_AES_CTR/128",
                "",
            ),
            ("chacha20_poly1305-null", "ENCR_CHACHA20_POLY1305", ""),
            ("null-sha2_512_256", "ENCR_NULL AUTH_HMAC_SHA2_512_256", ""),
            ("sha1_96", "AUTH_HMAC_SHA1_96", ""),
            ("sha2_256_128", "AUTH_HMAC_SHA2_256_128", ""),
            ("sha2_256_96", "AUTH_HMAC_SHA2_256_96", ""),
            ("twofish256", "ENCR_TWOFISH_CBC/256", ""),
            ("twofish", "ENCR_TWOFISH_CBC/128", ""),
            (
                "serpent-camelliaxcbc-prfcamelliaxcbc",
                "ENCR_SERPENT_CBC/128 AUTH_CAMELLIA_XCBC_96 PRF_CAMELLIA128_XCBC",
                "",
            ),
            (
                "chacha20poly1305compat-gost256-gost512",
                "ENCR_CHACHA20_POLY1305 gost256 gost512",
                "",
            ),
            (
                "aes128-sha1-modpnone,aes128-sha1-none",
                "ENCR_AES_CBC/128 AUTH_HMAC_SHA1_96 ENCR_AES_CBC/128 AUTH_HMAC_SHA1_96",
                "",
            ),
            (
                "aes256-sha2_512-dh19;addke1=ml_kem_768",
                "ENCR_AES_CBC/256 AUTH_HMAC_SHA2_512_256 ecp256 mlkem768",
                "",
            ),
            (
                "encrypt=aes_gcm_16_256;prf=sha2_512;ke=ecp_384+dh14",
                "ENCR_AES_GCM_16/256 PRF_HMAC_SHA2_512 ecp384 modp2048",
                "",
            ),
            // Words of neither program: no cipher is made of a half.
            ("aes-gcm-16", "", "aes-gcm-16"),
            ("aes-256-gcm-16-modp2048", "modp2048", "aes-gcm-16"),
            ("aes256-prfsha2_256", "ENCR_AES_CBC/256", "prfsha2_256"),
            (
                "aes256;words=sha1",
                "ENCR_AES_CBC/256 AUTH_HMAC_SHA1_96",
                "words",
            ),
            ("aes256gcm16_128", "", "aes256gcm16_128"),
            ("twofish512", "", "twofish512"),
        ] {
            let (have, left) = read_words(value);
            assert_eq!(
                (have.join(" ").as_str(), left.as_str()),
                (names, unknown),
                "{value}"
            );
        }
    }

    #[test]
    fn a_cipher_that_guards_only_is_no_encryption() {
        for (words, open, standard) in [
            ("aes256gmac", true, "RFC 4543, section 3"),
            ("null_auth_aes_gmac_128", true, "RFC 4543, section 3"),
            ("null-sha1", true, "RFC 2410; RFC 8221, section 5"),
            (
                "null-sha256,aes256gmac",
                true,
                "RFC 2410; RFC 8221, section 5; RFC 4543, section 3",
            ),
            // Nothing that a standard defines for integrity alone
            ("null", true, ""),
            ("null,aes128-sha256", true, ""),
            ("null-sha1,null", true, ""),
            ("aes256-sha256-modpnull", true, ""),
            ("aes_gcm_c-256-null", false, ""),
            ("aes256gcm16", false, ""),
        ] {
            let found = scan("ipsec.conf", &format!("conn a\n    esp={words}\n"));
            let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
            assert_eq!(
                esp.properties.contains_key("protocol.noEncryption"),
                open,
                "{words}"
            );
            assert!(
                !esp.properties.contains_key("ipsec.keywords.notRecognised"),
                "{words}"
            );
            let stated = esp.properties.get("protocol.integrityOnly");
            assert_eq!(stated.map_or("", String::as_str), standard, "{words}");
            assert_eq!(
                rules(found).contains(&"weak/no-encryption"),
                open,
                "{words}"
            );
        }
    }

    #[test]
    fn the_added_key_exchange_of_libreswan_is_a_combined_one() {
        let of = |ike: &str| rules(scan("ipsec.conf", &format!("conn a\n    ike={ike}\n")));
        let all = of("aes256-sha2_512-dh19;addke1=ml_kem_768");
        assert!(all.contains(&"quantum/post-quantum"), "{all:?}");
        assert!(
            !all.contains(&"quantum/harvest-now-decrypt-later"),
            "{all:?}"
        );
        // Where it can be left out, the first exchange can be all there is.
        for ike in [
            "aes256-sha2_512-dh19;addke1=ml_kem_768+none",
            "aes256-sha512-ecp256-ke1_mlkem768-ke1_none",
        ] {
            assert!(of(ike).contains(&"quantum/classical-fallback"), "{ike}");
        }
    }

    #[test]
    fn a_connection_that_is_not_loaded_says_so() {
        for (line, said) in [
            (
                "auto=ignore",
                "ignore: the program does not load the connection when it starts",
            ),
            (
                "",
                "not set: the program does not load the connection when it starts",
            ),
            (
                "#auto=start",
                "not set: the program does not load the connection when it starts",
            ),
            (
                "auto=IGNORE",
                "ignore: the program does not load the connection when it starts",
            ),
            ("auto=start", "start"),
        ] {
            let found = scan(
                "ipsec.conf",
                &format!("conn old\n  ike=des-md5-modp768\n  {line}\n"),
            );
            let ike = entry(&found, "IKE settings: ipsec.conf, conn old");
            assert_eq!(ike.properties["ipsec.auto"], said);
            assert!(has(&found, "DES-CBC"));
        }
    }

    #[test]
    fn which_of_two_lines_counts_depends_on_the_program() {
        let two = "conn a\n  ike=3des-md5-modp1024\n  ike=aes256-sha256-modp2048\n";
        let old = "3des-md5-modp1024";
        let good = "aes256-sha256-modp2048";
        for (more, counts, other) in [
            (
                "  closeaction=none\n",
                good,
                Some("ike = 3des-md5-modp1024 (line 2)"),
            ),
            (
                "  ikev2=insist\n",
                "3des-md5-modp1024 | aes256-sha256-modp2048",
                None,
            ),
            ("", "3des-md5-modp1024 | aes256-sha256-modp2048", None),
        ] {
            let found = scan("ipsec.conf", &format!("{two}{more}"));
            let ike = entry(&found, "IKE settings: ipsec.conf, conn a");
            assert_eq!(ike.properties["ipsec.proposals"], counts);
            let left = ike.properties.get("ipsec.setting.notInEffect");
            assert_eq!(left.map(String::as_str), other);
            assert_eq!(
                ike.properties.contains_key("ipsec.setting.twice"),
                other.is_none()
            );
            assert_eq!(has(&found, "3DES-168-CBC"), counts.contains(old));
        }
        // The same line two times is one.
        let found = scan("ipsec.conf", "conn a\n  esp=3des-md5\n  esp=3des-md5\n");
        let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
        assert_eq!(esp.properties["ipsec.proposals.count"], "1");
        assert!(!esp.properties.contains_key("ipsec.setting.twice"));
    }

    #[test]
    fn a_connection_takes_from_the_defaults_and_from_others() {
        let text = "conn %default\n  keyexchange=ikev1\n  ike=3des-md5-modp1024\n\nconn site\n  ike=aes256-sha256-modp2048\n  auto=start\n";
        let found = scan("ipsec.conf", text);
        assert!(!has(&found, "IKE settings: ipsec.conf, conn %default"));
        assert!(!has(&found, "3DES-168-CBC"));
        let site = entry(&found, "IKE settings: ipsec.conf, conn site");
        assert_eq!(protocol(site).version.as_deref(), Some("1"));
        // Another file can hold connections that use the defaults.
        let found = scan(
            "ipsec.conf",
            &format!("{text}\ninclude /etc/ipsec.d/*.conf\n"),
        );
        assert!(has(&found, "IKE settings: ipsec.conf, conn %default"));

        let found = scan(
            "ipsec.conf",
            "conn site\n  also=base\n  auto=start\nconn base\n  esp=3des-md5\n",
        );
        let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn site");
        assert_eq!(esp.occurrences[0].line, Some(5));
        assert!(!has(
            &found,
            "IPsec (ESP or AH) settings: ipsec.conf, conn base"
        ));
        assert!(!found.partly_read);
        // A circle ends.
        let circle = "conn a\n  also=b\n  esp=aes128\nconn b\n  also=a\n";
        assert!(has(&scan("ipsec.conf", circle), "AES-128-CBC"));
        assert!(scan("ipsec.conf", "conn a\n  also=elsewhere\n  esp=aes128\n").partly_read);
        // A chain that is followed to its end, and one that is too long.
        let chain = |long: usize| {
            let of = |n| format!("conn c{n}\n  also=c{}\n", n + 1);
            let conns: String = (0..long).map(of).collect();
            scan(
                "ipsec.conf",
                &format!("{conns}conn c{long}\n  esp=3des-md5\n"),
            )
            .partly_read
        };
        assert!(!chain(8));
        assert!(chain(20_000));
        // Many that take from a long one.
        let long = format!("conn base\n{}", "  esp=3des-md5\n".repeat(20_000));
        let all: String = (0..20_000)
            .map(|n| format!("conn c{n}\n  also=base\n"))
            .collect();
        assert!(scan("ipsec.conf", &format!("{long}{all}")).partly_read);
    }

    #[test]
    fn a_proposal_without_a_known_word_is_not_passed_over() {
        for (name, text) in [
            ("ipsec.conf", "conn a\n  ike=rot13-filler\n"),
            (
                "swanctl.conf",
                "connections {\n a {\n  proposals = rot13-filler\n }\n}\n",
            ),
        ] {
            let found = scan(name, text);
            assert_eq!(found.assets.len(), 1, "{name}");
            let left = &found.assets[0].properties["ipsec.keywords.notRecognised"];
            assert_eq!(left, "filler rot13");
            assert!(rules(found).contains(&"review/not-identified"));
        }
    }

    /// The key exchanges of one proposal: the names of the algorithms.
    fn exchanges(ike: &str) -> Vec<String> {
        let found = scan(
            "ipsec.conf",
            &format!("conn a\n  ike=aes256-sha512-{ike}\n"),
        );
        let mut names: Vec<String> = found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Algorithm(_)))
            .map(|a| a.name.clone())
            .filter(|name| !name.starts_with("AES") && !name.starts_with("HMAC"))
            .collect();
        names.sort();
        names.dedup();
        names
    }

    #[test]
    fn a_combined_exchange_is_one_whatever_the_peers_choose() {
        for (ike, names) in [
            // The post-quantum exchange can be the first one too.
            (
                "mlkem768-ke1_x25519",
                vec!["mlkem768+x25519 (IKEv2, RFC 9370)"],
            ),
            // One of the two in the first added place is chosen.
            (
                "x25519-ke1_mlkem768-ke1_x448",
                vec!["x25519", "x25519+mlkem768 (IKEv2, RFC 9370)", "x448"],
            ),
            (
                "x25519-mlkem768-ke1_ecp384",
                vec!["mlkem768+ecp384 (IKEv2, RFC 9370)", "x25519"],
            ),
            // The second added place has nothing else.
            (
                "x25519-ke1_mlkem512-ke1_none-ke2_mlkem768",
                vec!["x25519+mlkem512+mlkem768 (IKEv2, RFC 9370)"],
            ),
            (
                "ecp256;addke1=ml_kem_768;addke2=none",
                vec!["ecp256+mlkem768 (IKEv2, RFC 9370)"],
            ),
            (
                "ecp256;addke1=ml_kem_768+none",
                vec!["ECDHE-P-256", "ecp256+mlkem768 (IKEv2, RFC 9370)"],
            ),
            ("x25519-ke1_ecp384", vec!["ECDHE-P-384", "x25519"]),
            ("x25519-ke8_mlkem768", vec!["x25519"]),
        ] {
            assert_eq!(exchanges(ike), names, "{ike}");
        }
    }

    #[test]
    fn a_key_exchange_of_gost_is_no_signature() {
        let found = scan("ipsec.conf", "conn a\n  ike=aes256-sha256-gost256\n");
        assert_eq!(exchanges("gost512"), ["ECDHE-GC512C"]);
        assert!(has(&found, "ECDHE-GC256A"));
        let r = rules(found);
        assert!(r.contains(&"quantum/harvest-now-decrypt-later"), "{r:?}");
        assert!(!r.contains(&"quantum/signature"), "{r:?}");
    }

    #[test]
    fn the_names_of_libreswan_for_the_data_are_one_setting() {
        let text = |more: &str| {
            format!("conn %default\n  phase2alg=3des-md5\nconn a\n  esp=aes_gcm256\n{more}")
        };
        let found = scan("ipsec.conf", &text("  ikev2=yes\n"));
        let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
        assert_eq!(esp.properties["ipsec.proposals"], "aes_gcm256");
        assert!(!has(&found, "3DES-168-CBC"));
        let found = scan(
            "ipsec.conf",
            "conn a\n  phase2alg=3des-md5\n  esp=aes_gcm256\n",
        );
        let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
        assert_eq!(esp.properties["ipsec.proposals"], "3des-md5 | aes_gcm256");
        assert_eq!(
            esp.properties["ipsec.setting.twice"],
            "phase2alg, esp in the lines 2, 3: Libreswan does not load a connection with two \
             values that differ"
        );
    }

    /// `translate_conn` in `confread.c` of Libreswan 3.32 and 5.2: "translate
    /// things, but do not replace earlier settings!", and a second value is
    /// "only fatal if we try to change values".
    #[test]
    fn libreswan_loads_no_connection_with_two_values_that_differ() {
        let of = |text: &str| {
            let found = scan("ipsec.conf", &format!("conn a\n  ikev2=insist\n{text}"));
            let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
            let of = |name: &str| esp.properties.get(name).cloned().unwrap_or_default();
            assert_eq!(of("ipsec.setting.notInEffect"), "");
            (of("ipsec.proposals"), of("ipsec.setting.twice"))
        };
        let both = "aes256-sha256 | 3des-md5";
        let said = "Libreswan does not load a connection with two values that differ";
        // In the connection, and from the one that it takes over
        assert_eq!(
            of("  esp=aes256-sha256\n  esp=3des-md5\n"),
            (both.into(), format!("esp in the lines 3, 4: {said}"))
        );
        assert_eq!(
            of("  also=b\n  esp=aes256-sha256\nconn b\n  esp=3des-md5\n"),
            (both.into(), format!("esp in the lines 4, 6: {said}"))
        );
        // The same value, a value of the defaults, and one that is commented out
        let alone = ("aes256-sha256".to_string(), String::new());
        for text in [
            "  esp=aes256-sha256\n  esp=\"aes256-sha256\"\n",
            "  also=b\n  esp=aes256-sha256\nconn b\n  esp=aes256-sha256\n",
            "  esp=aes256-sha256\nconn %default\n  esp=3des-md5\n",
            "  esp=aes256-sha256\n  #esp=3des-md5\n",
        ] {
            assert_eq!(of(text), alone, "{text}");
        }
        // Where nothing shows the program, both ways are said.
        let found = scan(
            "ipsec.conf",
            "conn a\n  esp=aes256-sha256\n  esp=3des-md5\n",
        );
        let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
        assert_eq!(
            esp.properties["ipsec.setting.twice"],
            format!("esp in the lines 2, 3: strongSwan uses the last one, and {said}")
        );
    }

    #[test]
    fn the_words_of_libreswan_for_the_version() {
        for (word, version) in [
            ("no", Some("1")),
            ("permit", Some("1")),
            ("propose", None),
            ("always", Some("2")),
            ("insist", Some("2")),
        ] {
            let text = format!("conn a\n  ikev2={word}\n  ike=aes256-sha2;dh14\n");
            let found = scan("ipsec.conf", &text);
            let ike = entry(&found, "IKE settings: ipsec.conf, conn a");
            assert_eq!(protocol(ike).version.as_deref(), version, "{word}");
        }
    }

    #[test]
    fn a_setting_that_both_programs_have_tells_nothing() {
        for word in ["forceencaps=yes", "strictcrlpolicy=no"] {
            let text = format!("conn a\n  {word}\n  esp=3des-md5\n  esp=aes256-sha256\n");
            let found = scan("ipsec.conf", &text);
            let esp = entry(&found, "IPsec (ESP or AH) settings: ipsec.conf, conn a");
            assert_eq!(
                esp.properties["ipsec.proposals"],
                "3des-md5 | aes256-sha256"
            );
            assert!(esp.properties.contains_key("ipsec.setting.twice"));
        }
    }

    #[test]
    fn a_connection_that_two_others_take_from_stands_behind_both() {
        // The order of strongSwan is d, b, c, a.
        let text = "conn a\n  ike=3des-md5-modp1024\nconn b\n  also=a\n\
                    conn c\n  also=a\n  ike=aes256-sha256-modp2048\n\
                    conn d\n  auto=add\n  closeaction=none\n  also=c\n  also=b\n";
        let found = scan("ipsec.conf", text);
        let ike = entry(&found, "IKE settings: ipsec.conf, conn d");
        assert_eq!(ike.properties["ipsec.proposals"], "aes256-sha256-modp2048");
        assert!(!has(&found, "3DES-168-CBC"));
    }

    #[test]
    fn many_lines_for_one_setting_keep_the_first_and_the_last() {
        let many: String = (0..5000)
            .map(|n| format!("  ike=aes256-sha256-modp{n}\n"))
            .collect();
        let of = |more: &str| {
            let text = format!(
                "conn a\n  {more}\n  ike=3des-md5-modp1024\n{many}  ike=aes128-sha1-modp2048\n"
            );
            let found = scan("ipsec.conf", &text);
            assert!(found.partly_read);
            found
        };
        // strongSwan uses the last one.
        let found = of("closeaction=none");
        let ike = entry(&found, "IKE settings: ipsec.conf, conn a");
        assert_eq!(ike.properties["ipsec.proposals"], "aes128-sha1-modp2048");
        assert!(!has(&found, "3DES-168-CBC"));
        // Libreswan loads no such connection, and all that was kept is shown.
        let found = of("ikev2=yes");
        assert!(has(&found, "3DES-168-CBC") && has(&found, "AES-128-CBC"));
        let ike = entry(&found, "IKE settings: ipsec.conf, conn a");
        assert!(ike.properties["ipsec.setting.twice"].starts_with("ike in the lines 3, "));
    }

    #[test]
    fn a_long_file_costs_no_more_than_its_length() {
        let filler = "  comment=filler\n".repeat(20_000);
        let conns: String = (0..20_000)
            .map(|n| format!("conn a{n}\n  also=a{}\n", n + 1))
            .collect();
        let start = std::time::Instant::now();
        let found = scan("ipsec.conf", &format!("conn %default\n{filler}{conns}"));
        assert!(found.assets.is_empty() && found.partly_read);
        let blocks = "connections {\n a {\n  b=1\n }\n}\nc=1\n".repeat(30_000);
        assert!(scan("ipsec.conf", &blocks).assets.is_empty());
        // Where not every block is read, it is said.
        let blocks = "connections {\n version=1\n}\n".repeat(20_000);
        let found = scan("x.conf", &blocks);
        assert!(!found.assets.is_empty() && found.partly_read);
        assert!(start.elapsed().as_secs() < 60);
    }
}
