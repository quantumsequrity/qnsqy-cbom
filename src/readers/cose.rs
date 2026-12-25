//! Messages and keys of COSE (RFC 9052): what JOSE is for JSON, for CBOR
//! (RFC 8949). Web tokens of small devices, health certificates and updates
//! of firmware are signed with it.
//!
//! A tag says what a message is. Without it a message is a plain list, and a
//! key is a plain map. Such a file is read when nothing else stands in it and
//! when the algorithm, the members and their lengths are those of a message or
//! of a key. Inside other data of CBOR neither is looked for.
//!
//! The algorithms are numbers of the registry "COSE Algorithms" of IANA. A
//! message names its own in the header that it protects, and each signer and
//! each recipient names one more.

use super::keys::{self, KeyFacts, KeyProtection};
use super::{x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::names;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Occurrence, Primitive, Protection, Related,
};
use crate::parse::shown;
use zeroize::Zeroizing;

/// How deep the items of a header may be nested.
const DEPTH: u32 = 32;
/// The most signers or recipients of a message, and the most keys, read.
const MAX_PARTS: usize = 1000;
/// The label of the certificates of the one who sent a key.
const X5CHAIN_SENDER: i64 = -29;
/// The most certificates of a message that are read.
const MAX_CERTIFICATES: usize = 16;
/// The property that says that a symmetric key cannot be in use with the
/// algorithm that stands with it, and why.
pub(crate) const ALG_CONTRADICTS_KEY: &str = "cose.alg.contradictsKey";
/// The format of a key.
const KEY: &str = "COSE key";

/// The mark that says "this is CBOR" (RFC 8949, section 3.4.6), and the tag
/// of a web token (RFC 8392, section 6). Either stands before the tag of a
/// message.
const SELF_DESCRIBED: u64 = 55_799;
const WEB_TOKEN: u64 = 61;

/// The registry "COSE Algorithms": value and name.
const ALGORITHMS: &[(i64, &str)] = &[
    (-65_535, "RS1"),
    (-65_534, "A128CTR"),
    (-65_533, "A192CTR"),
    (-65_532, "A256CTR"),
    (-65_531, "A128CBC"),
    (-65_530, "A192CBC"),
    (-65_529, "A256CBC"),
    (-268, "ESB512"),
    (-267, "ESB384"),
    (-266, "ESB320"),
    (-265, "ESB256"),
    (-264, "KT256"),
    (-263, "KT128"),
    (-262, "TurboSHAKE256"),
    (-261, "TurboSHAKE128"),
    (-260, "WalnutDSA"),
    (-259, "RS512"),
    (-258, "RS384"),
    (-257, "RS256"),
    (-53, "Ed448"),
    (-52, "ESP512"),
    (-51, "ESP384"),
    (-50, "ML-DSA-87"),
    (-49, "ML-DSA-65"),
    (-48, "ML-DSA-44"),
    (-47, "ES256K"),
    (-46, "HSS-LMS"),
    (-45, "SHAKE256"),
    (-44, "SHA-512"),
    (-43, "SHA-384"),
    (-42, "RSAES-OAEP w/ SHA-512"),
    (-41, "RSAES-OAEP w/ SHA-256"),
    (-40, "RSAES-OAEP w/ RFC 8017 default parameters"),
    (-39, "PS512"),
    (-38, "PS384"),
    (-37, "PS256"),
    (-36, "ES512"),
    (-35, "ES384"),
    (-34, "ECDH-SS + A256KW"),
    (-33, "ECDH-SS + A192KW"),
    (-32, "ECDH-SS + A128KW"),
    (-31, "ECDH-ES + A256KW"),
    (-30, "ECDH-ES + A192KW"),
    (-29, "ECDH-ES + A128KW"),
    (-28, "ECDH-SS + HKDF-512"),
    (-27, "ECDH-SS + HKDF-256"),
    (-26, "ECDH-ES + HKDF-512"),
    (-25, "ECDH-ES + HKDF-256"),
    (-19, "Ed25519"),
    (-18, "SHAKE128"),
    (-17, "SHA-512/256"),
    (-16, "SHA-256"),
    (-15, "SHA-256/64"),
    (-14, "SHA-1"),
    (-13, "direct+HKDF-AES-256"),
    (-12, "direct+HKDF-AES-128"),
    (-11, "direct+HKDF-SHA-512"),
    (-10, "direct+HKDF-SHA-256"),
    (-9, "ESP256"),
    (-8, "EdDSA"),
    (-7, "ES256"),
    (-6, DIRECT),
    (-5, "A256KW"),
    (-4, "A192KW"),
    (-3, "A128KW"),
    (1, "A128GCM"),
    (2, "A192GCM"),
    (3, "A256GCM"),
    (4, "HMAC 256/64"),
    (5, "HMAC 256/256"),
    (6, "HMAC 384/384"),
    (7, "HMAC 512/512"),
    (10, "AES-CCM-16-64-128"),
    (11, "AES-CCM-16-64-256"),
    (12, "AES-CCM-64-64-128"),
    (13, "AES-CCM-64-64-256"),
    (14, "AES-MAC 128/64"),
    (15, "AES-MAC 256/64"),
    (24, "ChaCha20/Poly1305"),
    (25, "AES-MAC 128/128"),
    (26, "AES-MAC 256/128"),
    (30, "AES-CCM-16-128-128"),
    (31, "AES-CCM-16-128-256"),
    (32, "AES-CCM-64-128-128"),
    (33, "AES-CCM-64-128-256"),
    (34, "IV-GENERATION"),
];

/// The key that two sides share encrypts the content itself.
const DIRECT: &str = "direct";

/// What a header names as the algorithm: a number of the registry, or a text.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Alg {
    Number(i64),
    Text(String),
}

impl Alg {
    /// The name in the registry, or what stands there.
    fn name(&self) -> String {
        match self {
            Self::Number(number) => ALGORITHMS
                .iter()
                .find(|(value, _)| value == number)
                .map_or_else(|| number.to_string(), |(_, name)| (*name).to_string()),
            Self::Text(text) => shown(text, 64),
        }
    }
}

/// The algorithm with a name of the registry.
fn spec(name: &str) -> AlgorithmSpec {
    // In JOSE these three name the curve too. Here the key alone does
    // (RFC 9053, section 2.1).
    let ecdsa = |hash| AlgorithmSpec::new(Family::Ecdsa).with_digest(hash);
    match name {
        "ES256" => ecdsa(HashAlg::Sha256),
        "ES384" => ecdsa(HashAlg::Sha384),
        "ES512" => ecdsa(HashAlg::Sha512),
        _ => names::parse(name)
            .unwrap_or_else(|| AlgorithmSpec::unknown(format!("COSE algorithm {name}"))),
    }
}

/// The algorithm that a header names, or that it names none.
fn spec_of(alg: Option<&Alg>) -> AlgorithmSpec {
    match alg {
        Some(alg) => spec(&alg.name()),
        None => AlgorithmSpec::unknown("the COSE message names no algorithm here"),
    }
}

/// How a recipient gets the key: each algorithm with the role it plays.
fn wrapping(alg: Option<&Alg>) -> Vec<(&'static str, Function, AlgorithmSpec)> {
    let encryption = |spec| ("keyEncryptionAlgorithm", Function::Encrypt, spec);
    let Some(name) = alg.map(Alg::name) else {
        return vec![encryption(spec_of(None))];
    };
    if name == DIRECT {
        return Vec::new();
    }
    if name.starts_with("direct+") {
        return vec![("keyDerivation", Function::Keyderive, spec(&name))];
    }
    let mut parts = vec![encryption(spec(&name))];
    // `ECDH-ES + A128KW`: what the agreement gives wraps the key.
    if let Some((_, wrap)) = name
        .split_once(" + ")
        .filter(|(_, wrap)| wrap.ends_with("KW"))
    {
        parts.push(("keyWrapAlgorithm", Function::Encrypt, spec(wrap)));
    }
    parts
}

/// Items of CBOR, from a place on.
#[derive(Debug, Clone, Copy)]
struct Cbor<'a>(&'a [u8]);

impl<'a> Cbor<'a> {
    fn take(&mut self, length: u64) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(usize::try_from(length).ok()?)?;
        self.0 = rest;
        Some(taken)
    }

    /// The head of the next item: its major type, and the number with it,
    /// which is a value, a length or a count. Without one the item goes on
    /// until a break.
    fn head(&mut self) -> Option<(u8, Option<u64>)> {
        let first = *self.take(1)?.first()?;
        let width = match first & 0x1F {
            small @ 0..=23 => return Some((first >> 5, Some(u64::from(small)))),
            24 => 1,
            25 => 2,
            26 => 4,
            27 => 8,
            31 => return Some((first >> 5, None)),
            _ => return None,
        };
        let number = self.take(width)?.iter();
        let number = number.fold(0u64, |number, byte| (number << 8) | u64::from(*byte));
        Some((first >> 5, Some(number)))
    }

    /// Whether another item stands in a list or a map, of which `left` counts
    /// the rest. `None` when the data ends before it does.
    fn more(&mut self, left: &mut Option<u64>) -> Option<bool> {
        if let Some(count) = left {
            let more = *count > 0;
            *count = count.saturating_sub(1);
            return Some(more);
        }
        let more = *self.0.first()? != 0xFF;
        if !more {
            self.take(1)?;
        }
        Some(more)
    }

    fn bytes(&mut self) -> Option<&'a [u8]> {
        match self.head()? {
            (2, Some(length)) => self.take(length),
            _ => None,
        }
    }

    /// Step over one item.
    fn skip(&mut self, depth: u32) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        match self.head()? {
            (0 | 1 | 7, Some(_)) => Some(()),
            (2 | 3, Some(length)) => self.take(length).map(|_| ()),
            (6, Some(_)) => self.skip(depth),
            (major @ 2..=5, count) => {
                // A map has a name and a value for each.
                let items = if major == 5 { 2 } else { 1 };
                let mut left = count.map(|count| count.saturating_mul(items));
                while self.more(&mut left)? {
                    self.skip(depth)?;
                }
                Some(())
            }
            _ => None,
        }
    }

    fn integer(mut self) -> Option<i64> {
        match self.head()? {
            (0, Some(number)) => i64::try_from(number).ok(),
            (1, Some(number)) => i64::try_from(number).ok().map(|n| -1 - n),
            _ => None,
        }
    }

    /// The algorithm that stands here: `int / tstr`.
    fn algorithm(mut self) -> Option<Alg> {
        if let Some(number) = self.integer() {
            return Some(Alg::Number(number));
        }
        match self.head()? {
            (3, Some(length)) => std::str::from_utf8(self.take(length)?)
                .ok()
                .map(|text| Alg::Text(text.to_string())),
            _ => None,
        }
    }

    /// Step over a map, and show each value whose label is a number.
    fn map(&mut self, mut show: impl FnMut(i64, Cbor<'a>)) -> Option<()> {
        let (5, mut left) = self.head()? else {
            return None;
        };
        while self.more(&mut left)? {
            let label = self.integer();
            self.skip(DEPTH)?;
            let value = *self;
            self.skip(DEPTH)?;
            if let Some(label) = label {
                show(label, value);
            }
        }
        Some(())
    }

    /// One certificate or a list of them (`COSE_X509`).
    fn certificates(mut self, found: &mut Certificates<'a>) -> Option<()> {
        if self.0.first()? >> 5 != 4 {
            return found.add(self.bytes()?);
        }
        let (_, mut left) = self.head()?;
        while self.more(&mut left)? {
            found.add(self.bytes()?)?;
        }
        Some(())
    }

    /// The algorithm (label 1) in a map of header parameters, which may have
    /// none, and its certificates: `x5bag`, `x5chain`, and `x5chain-sender`
    /// of a key agreement (RFC 9360, sections 2 and 3).
    fn parameters(&mut self, certificates: &mut Certificates<'a>) -> Option<Option<Alg>> {
        let mut found = None;
        self.map(|label, value| {
            if matches!(label, 32 | 33 | X5CHAIN_SENDER)
                && value.certificates(certificates).is_none()
            {
                certificates.left_out = true;
            }
            if label == 1 {
                // "Labels in each of the maps MUST be unique."
                found = match found {
                    None => value.algorithm(),
                    Some(_) => Some(Alg::Text("named twice".to_string())),
                };
            }
        })?;
        Some(found)
    }

    /// The two headers with which each layer begins: a protected one, which is
    /// bytes that hold a map or nothing, and another one.
    fn layer(&mut self, certificates: &mut Certificates<'a>) -> Option<Option<Alg>> {
        let protected = self.bytes()?;
        let mut inside = Cbor(protected);
        let own = if protected.is_empty() {
            None
        } else {
            inside.parameters(certificates)?
        };
        let other = self.parameters(certificates)?;
        inside.0.is_empty().then_some(own.or(other))
    }

    /// The algorithm of a message that breaks off within its headers, or whose
    /// headers cannot be read to their end: the protected one names it.
    fn broken_layer(mut self) -> Option<Alg> {
        let mut protected = self;
        let inside = protected.bytes().or_else(|| match self.head()? {
            (2, Some(_)) => Some(self.0),
            _ => None,
        })?;
        let mut found = None;
        // What stands in front of the break was shown.
        let _ = Cbor(inside).map(|label, value| {
            if label == 1 && found.is_none() {
                found = value.algorithm();
            }
        });
        found
    }

    /// The list of the signers or of the recipients. A recipient may have
    /// recipients of its own.
    fn parts(
        &mut self,
        depth: u32,
        found: &mut Vec<Option<Alg>>,
        certificates: &mut Certificates<'a>,
    ) -> Option<()> {
        let depth = depth.checked_sub(1)?;
        let (4, mut left) = self.head()? else {
            return None;
        };
        while self.more(&mut left)? {
            let (4, count) = self.head()? else {
                return None;
            };
            if found.len() >= MAX_PARTS {
                return None;
            }
            found.push(self.layer(certificates)?);
            self.skip(DEPTH)?;
            let mut rest = match count {
                Some(count) => Some(count.checked_sub(3)?),
                None => None,
            };
            while self.more(&mut rest)? {
                self.parts(depth, found, certificates)?;
            }
        }
        Some(())
    }
}

/// The certificates in the headers of a message (RFC 9360, section 2).
#[derive(Default)]
struct Certificates<'a> {
    found: Vec<&'a [u8]>,
    /// Whether there are more, or something that is no certificate
    left_out: bool,
}

impl<'a> Certificates<'a> {
    fn add(&mut self, der: &'a [u8]) -> Option<()> {
        if self.found.len() >= MAX_CERTIFICATES {
            return None;
        }
        self.found.push(der);
        Some(())
    }
}

/// A message as its tag and its headers describe it.
struct Message<'a> {
    form: &'static str,
    alg: Option<Alg>,
    /// What each signer or each recipient names
    parts: Vec<Option<Alg>>,
    certificates: Certificates<'a>,
    partly_read: bool,
}

/// The tag that belongs to a message without one: the kind of its algorithm
/// and the number of its members show it. A `COSE_Sign` names its algorithms
/// further in, and stays unknown.
fn tag_of(alg: &Alg, members: u64) -> Option<u64> {
    let Alg::Number(number) = alg else {
        return None;
    };
    match (number, members) {
        (1..=3 | 10..=13 | 24 | 30..=33, 3) => Some(16),
        (1..=3 | 10..=13 | 24 | 30..=33, 4) => Some(96),
        (4..=7 | 14 | 15 | 25 | 26, 4) => Some(17),
        (4..=7 | 14 | 15 | 25 | 26, 5) => Some(97),
        (_, 4) if spec(&alg.name()).primitive() == Primitive::Signature => Some(18),
        _ => None,
    }
}

/// Read a message, with its tag or without one. `None` for what is none.
fn message(data: &[u8]) -> Option<Message<'_>> {
    let mut cbor = Cbor(data);
    let mut tag = None;
    // Other tags may stand before that of the message.
    while tag.is_none() && cbor.0.first()? >> 5 == 6 {
        let (_, Some(number)) = cbor.head()? else {
            return None;
        };
        tag = Some(number).filter(|number| !matches!(*number, SELF_DESCRIBED | WEB_TOKEN));
    }
    let (4, count) = cbor.head()? else {
        return None;
    };
    let mut certificates = Certificates::default();
    let headers = cbor;
    let layer = cbor.layer(&mut certificates);
    let broken = layer.is_none();
    let alg = match layer {
        Some(alg) => alg,
        // Only its tag shows then that it is a message.
        None if tag.is_some() => Some(headers.broken_layer()?),
        None => return None,
    };
    let tag = match tag {
        Some(tag) => tag,
        None => tag_of(alg.as_ref()?, count?)?,
    };
    // The members after the two headers and the content: a signature or a
    // tag, and a list.
    let (form, own_bytes, list) = match tag {
        16 => ("COSE_Encrypt0", false, false),
        17 => ("COSE_Mac0", true, false),
        18 => ("COSE_Sign1", true, false),
        96 => ("COSE_Encrypt", false, true),
        97 => ("COSE_Mac", true, true),
        98 => ("COSE_Sign", false, true),
        _ => return None,
    };
    let members = 3 + u64::from(own_bytes) + u64::from(list);
    if count.is_some_and(|count| count != members) {
        return None;
    }
    if broken {
        return Some(Message {
            form,
            alg,
            parts: Vec::new(),
            certificates,
            partly_read: true,
        });
    }
    // The content is bytes, or nothing where it is kept elsewhere.
    if !matches!(cbor.0.first(), None | Some(0x40..=0x5B | 0x5F | 0xF6)) {
        return None;
    }
    let mut parts = Vec::new();
    let mut rest = || {
        cbor.skip(DEPTH)?;
        if own_bytes {
            cbor.skip(DEPTH)?;
        }
        if list {
            cbor.parts(DEPTH, &mut parts, &mut certificates)?;
        }
        if count.is_none() && cbor.more(&mut None)? {
            return None;
        }
        cbor.0.is_empty().then_some(())
    };
    let whole = rest().is_some();
    Some(Message {
        form,
        alg,
        parts,
        certificates,
        partly_read: !whole,
    })
}

/// The entry of encrypted data, or of a code that shows changes. `roles` are
/// the algorithms that the entry is linked to beside its own.
fn emit(
    (kind, name): (MaterialType, String),
    message: &Message<'_>,
    own: (&'static str, Function, AlgorithmSpec),
    size: u64,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let encrypted = kind == MaterialType::Ciphertext;
    let mut material = MaterialAsset::new(kind);
    material.format = Some(message.form.to_string());
    material.size_bits = size.checked_mul(8).filter(|_| encrypted);
    let mut roles = vec![own];
    roles.extend(message.parts.iter().flat_map(|alg| wrapping(alg.as_ref())));
    let mut references: Vec<String> = Vec::new();
    for (role, function, spec) in roles {
        let basis = match spec.family {
            Family::Unknown => Basis::Assumed,
            _ => Basis::Read,
        };
        let reference = keys::emit_algorithm(out, &spec, basis, occurrence, &[function], None);
        let related = Related::new(role, &reference);
        if !material.related.contains(&related) {
            material.related.push(related);
        }
        references.push(reference);
    }
    material.algorithm = references.first().cloned();
    let words = format!("{} at {}", message.form, occurrence.location);
    let kind = if encrypted {
        "ciphertext"
    } else {
        "authentication-code"
    };
    let bom_ref = format!("crypto/{kind}/{}", keys::id_by_place(out, &words));
    let mut asset = Asset::new(
        bom_ref.clone(),
        name,
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        occurrence.clone(),
    );
    if encrypted {
        asset = asset.with("kind", "encrypted-data").described(
            "Data encrypted as COSE. The content key is wrapped for each recipient; the wrapping \
             algorithm decides whether a copy made today can be decrypted later.",
        );
    }
    out.add(asset);
    references.sort();
    references.dedup();
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// A key: a map in which label 1 names the type (RFC 9052, section 7), with
/// the members of that type (RFC 9053, section 7; RFC 8230; RFC 9964).
#[derive(Default)]
struct Key<'a> {
    kind: Option<i64>,
    alg: Option<Alg>,
    curve: Option<i64>,
    /// What stands under the labels -1 to -4, where it is bytes
    parts: [&'a [u8]; 4],
    /// The first byte of a point that is written with the sign of `y`
    sign: Option<u8>,
    partly_read: bool,
}

impl<'a> Key<'a> {
    fn read(cbor: &mut Cbor<'a>) -> Self {
        let mut key = Self::default();
        let whole = cbor.map(|label, mut value| match label {
            1 => key.kind = value.integer(),
            3 => key.alg = value.algorithm(),
            -4..=-1 => {
                if label == -1 {
                    key.curve = value.integer();
                }
                if label == -3 {
                    key.sign = match value.0.first() {
                        Some(0xF4) => Some(2),
                        Some(0xF5) => Some(3),
                        _ => None,
                    };
                }
                let place = usize::try_from(-1 - label).unwrap_or(usize::MAX);
                if let Some(part) = key.parts.get_mut(place) {
                    *part = value.bytes().unwrap_or_default();
                }
            }
            _ => {}
        });
        key.partly_read = whole.is_none();
        key
    }

    /// A symmetric key.
    fn secret(&self) -> Option<&'a [u8]> {
        let [key, ..] = self.parts;
        (self.kind == Some(4) && !key.is_empty()).then_some(key)
    }

    /// What is known of a key pair, and its private half, which may be
    /// missing. `None` when the members or their lengths are not those of the
    /// type: then nothing shows that the map is a key.
    fn pair(&self) -> Option<(KeyFacts, &'a [u8])> {
        let [one, two, three, four] = self.parts;
        // Of the two halves one may be missing.
        let fit = |public: &[u8], private: &[u8], length: usize| {
            let fits = |half: &[u8]| half.is_empty() || half.len() == length;
            fits(public) && fits(private) && !(public.is_empty() && private.is_empty())
        };
        match self.kind? {
            // OKP
            1 => {
                let (family, curve, oid, length) = match self.curve? {
                    4 => (Family::Xdh, Curve::Curve25519, "1.3.101.110", 32),
                    5 => (Family::Xdh, Curve::Curve448, "1.3.101.111", 56),
                    6 => (Family::EdDsa, Curve::Ed25519, "1.3.101.112", 32),
                    7 => (Family::EdDsa, Curve::Ed448, "1.3.101.113", 57),
                    _ => return None,
                };
                let spec = AlgorithmSpec::new(family).on(curve);
                fit(two, four, length).then(|| (keys::raw_public_key(spec, oid, two), four))
            }
            // EC2
            2 => {
                let number = self.curve?;
                let curve = match number {
                    1 => Curve::P256,
                    2 => Curve::P384,
                    3 => Curve::P521,
                    8 => Curve::Secp256k1,
                    256 => Curve::BrainpoolP256r1,
                    258 => Curve::BrainpoolP384r1,
                    259 => Curve::BrainpoolP512r1,
                    _ => {
                        let spec = AlgorithmSpec::unknown(format!("curve {number} of a COSE key"));
                        let point = two.len() >= 20 && two.len() == three.len();
                        return point.then(|| (keys::bare_facts(spec, Basis::Assumed), four));
                    }
                };
                let size = curve.field_bits().div_ceil(8) as usize;
                let point = match self.sign {
                    _ if two.is_empty() => Vec::new(),
                    Some(sign) => [&[sign][..], two].concat(),
                    None if three.len() == size => [&[4][..], two, three].concat(),
                    None => Vec::new(),
                };
                let facts = if point.is_empty() {
                    // The private half gives the public one, so it may stand
                    // alone.
                    keys::bare_facts(AlgorithmSpec::new(Family::Ec).on(curve), Basis::Read)
                } else {
                    keys::ec_from_point(Family::Ec, curve, &point)
                };
                fit(two, four, size).then_some((facts, four))
            }
            // RSA
            3 if one.len() >= 64 => Some((keys::rsa_from_magnitudes(one, two)?, three)),
            // HSS-LMS: the number of levels, and the key of the first one,
            // which has 48 bytes or more (RFC 8554, section 5.3).
            5 if one.len() >= 52 => Some((keys::bare_facts(spec("HSS-LMS"), Basis::Read), &[])),
            // AKP: the algorithm names the kind of the key.
            7 => {
                let (name, oid, length) = match self.alg.as_ref()? {
                    Alg::Number(-48) => ("ML-DSA-44", "2.16.840.1.101.3.4.3.17", 1312),
                    Alg::Number(-49) => ("ML-DSA-65", "2.16.840.1.101.3.4.3.18", 1952),
                    Alg::Number(-50) => ("ML-DSA-87", "2.16.840.1.101.3.4.3.19", 2592),
                    _ => return None,
                };
                let spec = AlgorithmSpec::new(Family::MlDsa).set(name);
                // The private half is the seed.
                let key = one.len() == length || (one.is_empty() && two.len() == 32);
                key.then(|| (keys::raw_public_key(spec, oid, one), two))
            }
            _ => None,
        }
    }

    /// Report the key. Returns false for a map that is none.
    fn emit(&self, place: &Occurrence, out: &mut Found) -> bool {
        // An algorithm says what the key is for.
        let own = self.alg.as_ref().map(|alg| spec_of(Some(alg)));
        if let Some(key) = self.secret() {
            // Little shows that this is a key: the whole file has to.
            if !self.partly_read {
                emit_secret_key(key, self.alg.as_ref(), place, out);
            }
            return !self.partly_read;
        }
        let Some((mut facts, private)) = self.pair() else {
            return false;
        };
        let secrecy = match own.map(|own| own.primitive()) {
            Some(Primitive::Signature) => Some(false),
            Some(Primitive::KeyAgree | Primitive::Pke) => Some(true),
            _ => None,
        };
        if let Some(secrecy) = secrecy {
            let name = "key.usedForConfidentiality".to_string();
            facts.notes.push((name, secrecy.to_string()));
        }
        if private.is_empty() {
            keys::emit_public_key(out, &facts, KEY, place);
        } else {
            // The format has no protection of its own.
            keys::emit_private_key(out, &facts, KEY, KeyProtection::Clear, private, place);
        }
        true
    }
}

/// The size of the key that an algorithm of the registry takes, where it takes
/// only one (RFC 9053, sections 3.2, 4 and 6.2; RFC 9459).
fn key_size(alg: &Alg) -> Option<u64> {
    let number = match alg {
        Alg::Number(number) => *number,
        // The name of the registry in place of its number.
        Alg::Text(text) => ALGORITHMS.iter().find(|(_, name)| name == text)?.0,
    };
    match number {
        1 | 10 | 12 | 14 | 25 | 30 | 32 | -3 | -65_534 | -65_531 => Some(128),
        2 | -4 | -65_533 | -65_530 => Some(192),
        3 | 11 | 13 | 15 | 24 | 26 | 31 | 33 | -5 | -65_532 | -65_529 => Some(256),
        _ => None,
    }
}

/// Why a symmetric key cannot be in use with the algorithm that stands with
/// it.
fn contradiction(alg: &Alg, bits: u64) -> Option<String> {
    let name = alg.name();
    if let Some(takes) = key_size(alg).filter(|takes| *takes != bits) {
        return Some(format!(
            "{name} takes a key of {takes} bits, and this key has {bits}"
        ));
    }
    let pair = matches!(
        spec(&name).primitive(),
        Primitive::Signature | Primitive::KeyAgree | Primitive::Pke
    );
    pair.then(|| {
        format!("{name} is an algorithm with a public key, and this key is a symmetric one")
    })
}

/// Report a symmetric key: its size, its algorithm and nothing else of it. An
/// algorithm that it cannot be in use with is not listed.
fn emit_secret_key(key: &[u8], alg: Option<&Alg>, place: &Occurrence, out: &mut Found) {
    let bits = u64::try_from(key.len()).unwrap_or(0).saturating_mul(8);
    let contradiction = alg.and_then(|alg| contradiction(alg, bits));
    let alg = alg
        .filter(|_| contradiction.is_none())
        .map(|alg| spec_of(Some(alg)));
    let mut material = MaterialAsset::new(MaterialType::SecretKey);
    material.format = Some(KEY.to_string());
    material.size_bits = Some(bits);
    material.secured_by = Some(Protection {
        mechanism: "None".to_string(),
        algorithm: None,
    });
    let reference = alg.map(|spec| {
        let basis = match spec.family {
            Family::Unknown => Basis::Assumed,
            _ => Basis::Read,
        };
        keys::emit_algorithm(out, &spec, basis, place, &[], None)
    });
    material.algorithm = reference.clone();
    material.related = reference
        .iter()
        .map(|reference| Related::new("algorithm", reference))
        .collect();
    let (bom_ref, mark) = keys::secret_ref(out, "secret-key", place, key);
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("{bits}-bit secret key"),
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        place.clone(),
    )
    .holding_secret(mark)
    .with("kind", "secret-key")
    .with("protection", "none");
    if let Some(why) = contradiction {
        asset = asset.with(ALG_CONTRADICTS_KEY, why);
    }
    out.add(asset);
    if let Some(reference) = reference {
        out.uses(&bom_ref, &reference);
    }
}

/// The maps of a file that is one map or a list of maps, and nothing else.
fn maps(data: &[u8]) -> Vec<Key<'_>> {
    // The mark for CBOR may stand before them.
    let mut cbor = Cbor(data.strip_prefix(b"\xD9\xD9\xF7").unwrap_or(data));
    let major = |cbor: &Cbor<'_>| cbor.0.first().map(|first| first >> 5);
    let mut found = Vec::new();
    if major(&cbor) == Some(5) {
        found.push(Key::read(&mut cbor));
    } else if let Some((4, mut left)) = cbor.head() {
        while found.len() < MAX_PARTS && cbor.more(&mut left) == Some(true) {
            if major(&cbor) != Some(5) {
                return Vec::new();
            }
            let key = Key::read(&mut cbor);
            let cut = key.partly_read;
            found.push(key);
            if cut {
                break;
            }
        }
    }
    if let Some(last) = found.last_mut() {
        last.partly_read |= !cbor.0.is_empty();
    }
    found
}

/// Read a file that is a message of COSE, a key or a list of keys. Returns
/// whether it is one.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<bool> {
    // The head shows it.
    let is_message = message(view.head()).is_some();
    let is_key = |key: &Key<'_>| key.secret().is_some() || key.pair().is_some();
    if !is_message && !maps(view.head()).first().is_some_and(is_key) {
        return Ok(false);
    }
    let (rel, size) = (view.rel().to_string(), view.size());
    let (data, cut) = match view.full(cx.limits.max_file_bytes)? {
        Some(data) => (Zeroizing::new(data.to_vec()), false),
        None => (Zeroizing::new(view.head().to_vec()), true),
    };
    out.partly_read |= cut;
    if !is_message {
        for (index, key) in maps(&data).iter().enumerate() {
            let place = Occurrence::at(&rel).symbol(format!("{KEY} {}", index + 1));
            out.partly_read |= !key.emit(&place, out) || key.partly_read;
        }
        return Ok(true);
    }
    let Some(message) = message(&data) else {
        return Ok(false);
    };
    out.partly_read |= message.partly_read;
    let occurrence = Occurrence::at(&rel).context(message.form);
    for der in &message.certificates.found {
        let format = "X.509 (in a COSE header)";
        let depth = cx.limits.der_max_depth;
        let read = x509::certificate(der, format, "", cx.now_unix, depth, &occurrence, out);
        out.partly_read |= read.is_none();
    }
    out.partly_read |= message.certificates.left_out;
    let own = spec_of(message.alg.as_ref());
    match message.form {
        "COSE_Sign1" | "COSE_Sign" => {
            let signers: Vec<AlgorithmSpec> = match message.form {
                "COSE_Sign1" => vec![own],
                _ => {
                    let parts = message.parts.iter();
                    parts.map(|alg| spec_of(alg.as_ref())).collect()
                }
            };
            // A message for several signers has one at least.
            out.partly_read |= signers.is_empty();
            for signer in signers {
                let what = ("COSE signature", message.form);
                keys::emit_signature(out, (&signer, None), what, &occurrence);
            }
        }
        "COSE_Mac0" | "COSE_Mac" => {
            let name = format!("COSE message authentication code ({})", own.name());
            let own = ("algorithm", Function::Tag, own);
            let what = (MaterialType::Tag, name);
            emit(what, &message, own, size, &occurrence, out);
        }
        _ => {
            let file = rel.rsplit('/').next().unwrap_or(&rel);
            let name = format!("COSE encrypted data: {file}");
            let own = ("contentEncryptionAlgorithm", Function::Encrypt, own);
            let what = (MaterialType::Ciphertext, name);
            emit(what, &message, own, size, &occurrence, out);
        }
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::signify::tests::judged;

    /// An item of CBOR with this major type and number.
    fn item(major: u8, number: usize) -> Vec<u8> {
        let number = u16::try_from(number).unwrap();
        match number {
            0..=23 => vec![major << 5 | u8::try_from(number).unwrap()],
            _ => [&[major << 5 | 25][..], &number.to_be_bytes()].concat(),
        }
    }

    fn int(value: i64) -> Vec<u8> {
        if value < 0 {
            item(1, usize::try_from(-1 - value).unwrap())
        } else {
            item(0, usize::try_from(value).unwrap())
        }
    }

    fn bytes(content: &[u8]) -> Vec<u8> {
        [item(2, content.len()), content.to_vec()].concat()
    }

    fn list(members: &[Vec<u8>]) -> Vec<u8> {
        [item(4, members.len()), members.concat()].concat()
    }

    fn map(members: &[(Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        let pairs: Vec<u8> = members
            .iter()
            .flat_map(|(n, v)| [&n[..], v].concat())
            .collect();
        [item(5, members.len()), pairs].concat()
    }

    /// The protected header with this algorithm.
    fn header(alg: i64) -> Vec<u8> {
        bytes(&map(&[(int(1), int(alg))]))
    }

    fn content() -> Vec<u8> {
        bytes(&[7; 40])
    }

    fn tagged(tag: usize, members: &[Vec<u8>]) -> Vec<u8> {
        [item(6, tag), list(members)].concat()
    }

    fn signed(alg: i64) -> Vec<u8> {
        tagged(18, &[header(alg), map(&[]), content(), bytes(&[8; 64])])
    }

    fn recipient(alg: i64, more: &[Vec<u8>]) -> Vec<u8> {
        let mut members = vec![header(alg), map(&[(int(4), bytes(b"11"))]), bytes(&[9; 24])];
        members.extend(more.iter().cloned());
        list(&members)
    }

    /// The entries of a message that was read to its end.
    fn said(data: &[u8]) -> Vec<String> {
        let (said, partly) = judged("a.cose", data);
        assert!(!partly, "{said:?}");
        said
    }

    #[test]
    fn a_signature_names_its_algorithm_by_a_number() {
        for (alg, name, rules) in [
            (-7, "ECDSA-SHA-256", "quantum/signature"),
            (-8, "EdDSA", "quantum/signature"),
            (
                -65_535,
                "RSA-PKCS1-1.5-SHA-1",
                "quantum/signature, weak/sha1-signature",
            ),
            (-49, "ML-DSA-65", "quantum/post-quantum"),
            (-9, "ECDSA-P-256-SHA-256", "quantum/signature"),
        ] {
            let want = format!("COSE signature ({name}): {rules}");
            let entries = said(&signed(alg));
            assert!(entries.contains(&want), "{want}: {entries:?}");
            assert_eq!(entries.len(), 2, "{entries:?}");
        }
        // A number of nobody, a text, and no algorithm at all.
        let text = |text: &str| [item(3, text.len()), text.as_bytes().to_vec()].concat();
        let with = |header: Vec<u8>| tagged(18, &[header, map(&[]), content(), bytes(&[8; 64])]);
        let twice = map(&[(int(1), int(-7)), (int(1), int(-8))]);
        for (data, why) in [
            (signed(-20), "COSE algorithm -20"),
            (
                with(bytes(&map(&[(int(1), text("my own"))]))),
                "COSE algorithm my own",
            ),
            (with(bytes(&twice)), "COSE algorithm named twice"),
            (with(bytes(&[])), "the COSE message names no algorithm here"),
        ] {
            let want = format!("COSE signature (Unknown ({why})): review/not-identified");
            let entries = said(&data);
            assert!(entries.contains(&want), "{want}: {entries:?}");
        }
        // The algorithm in the other header, with other parameters.
        let other = map(&[
            (int(4), bytes(b"11")),
            (int(1), int(-7)),
            (int(33), list(&[])),
        ]);
        let data = tagged(18, &[bytes(&[]), other, vec![0xF6], bytes(&[8; 64])]);
        assert!(said(&data).contains(&"COSE signature (ECDSA-SHA-256): quantum/signature".into()));
    }

    #[test]
    fn each_signer_is_an_entry() {
        let signer = |alg| list(&[header(alg), map(&[]), bytes(&[8; 64])]);
        let signers = list(&[signer(-7), signer(-37), signer(-7)]);
        let entries = said(&tagged(98, &[bytes(&[]), map(&[]), content(), signers]));
        let count = |name: &str| {
            let name = format!("COSE signature ({name})");
            entries
                .iter()
                .filter(|entry| entry.starts_with(&name))
                .count()
        };
        assert_eq!(
            (count("ECDSA-SHA-256"), count("RSA-PSS-SHA-256")),
            (2, 1),
            "{entries:?}"
        );
    }

    #[test]
    fn the_certificates_in_a_header_are_read() {
        let der = x509::tests::certificate_with(&[]);
        let label = |label, value| map(&[(int(1), int(-7)), (int(label), value)]);
        let message = |own: Vec<u8>, other: Vec<u8>| {
            tagged(18, &[bytes(&own), other, content(), bytes(&[8; 64])])
        };
        let plain = label(4, bytes(b"11"));
        let signature = "COSE signature (ECDSA-SHA-256): quantum/signature";
        let certificates = |data: &[u8]| {
            let (entries, partly) = judged("a.cose", data);
            assert!(entries.iter().any(|e| e == signature), "{entries:?}");
            let count = entries.iter().filter(|e| e.starts_with("CN=")).count();
            (count, partly)
        };
        let one = bytes(&der);
        for data in [
            // One alone or in a list, in either header, under both labels
            message(label(33, one.clone()), map(&[])),
            message(label(32, one.clone()), map(&[])),
            message(plain.clone(), map(&[(int(33), one.clone())])),
            // The same one twice is one certificate.
            message(label(33, list(&[one.clone(), one.clone()])), map(&[])),
            // In the header of a signer
            tagged(
                98,
                &[
                    bytes(&[]),
                    map(&[]),
                    content(),
                    list(&[list(&[
                        header(-7),
                        map(&[(int(33), one.clone())]),
                        bytes(&[8; 64]),
                    ])]),
                ],
            ),
        ] {
            assert_eq!(certificates(&data), (1, false), "{data:02x?}");
        }
        // Another label, and an empty list.
        for value in [label(34, one.clone()), label(33, list(&[])), plain.clone()] {
            assert_eq!(certificates(&message(value, map(&[]))), (0, false));
        }
        // What cannot be read is said: a certificate that is cut off, a value
        // of another kind, and more of them than are read.
        for value in [bytes(&der[..der.len() - 9]), int(5), list(&[int(5)])] {
            let data = message(label(33, value), map(&[]));
            assert_eq!(certificates(&data), (0, true), "{data:02x?}");
        }
        let many = list(&vec![one; MAX_CERTIFICATES + 1]);
        assert_eq!(
            certificates(&message(plain, map(&[(int(33), many)]))),
            (1, true)
        );
    }

    #[test]
    fn a_symmetric_key_that_its_algorithm_cannot_take_is_said() {
        let short = "weak/key-size";
        let open = "protection/unencrypted-secret-key";
        let unclear = "review/not-identified";
        for (alg, length, algorithm, rules) in [
            (3, 32, Some("AES-256-GCM"), vec![open]),
            (3, 16, None, vec![open, unclear]),
            (1, 8, None, vec![open, unclear, short]),
            (24, 16, None, vec![open, unclear]),
            (-5, 32, Some("AES-256-KW"), vec![open]),
            (-5, 16, None, vec![open, unclear]),
            // An HMAC takes a key of any size, and the shared secret of a key
            // derivation has none either.
            (5, 8, Some("HMAC-SHA-256"), vec![open, short]),
            (-10, 32, Some("HKDF-SHA-256"), vec![open]),
            (-7, 32, None, vec![open, unclear]),
            (-25, 32, None, vec![open, unclear]),
        ] {
            let members = [(1, int(4)), (3, int(alg)), (-1, bytes(&vec![0x26; length]))];
            let mut wanted = vec![format!(
                "{}-bit secret key: {}",
                8 * length,
                rules.join(", ")
            )];
            wanted.extend(algorithm.map(|name| format!("{name}: ")));
            wanted.sort();
            assert_eq!(said(&key(&members)), wanted, "{alg} {length}");
        }
        // Without an algorithm nothing contradicts it.
        let members = [(1, int(4)), (-1, bytes(&[0x26; 16]))];
        assert_eq!(
            said(&key(&members)),
            [format!("128-bit secret key: {open}")]
        );
    }

    #[test]
    fn encrypted_data_names_how_each_recipient_gets_the_key() {
        let name = "COSE encrypted data: a.cose: ";
        let harvest = "quantum/harvest-now-decrypt-later";
        let plain = tagged(16, &[header(3), map(&[]), content()]);
        let entries = said(&plain);
        assert_eq!(entries, ["AES-256-GCM: ", name]);
        for (recipients, algorithms, rules) in [
            (vec![recipient(-6, &[])], vec![], ""),
            (vec![recipient(-5, &[])], vec!["AES-256-KW"], ""),
            (vec![recipient(-10, &[])], vec!["HKDF-SHA-256"], ""),
            (
                vec![recipient(-31, &[])],
                vec!["ECDHE", "AES-256-KW"],
                harvest,
            ),
            (vec![recipient(-25, &[])], vec!["ECDHE"], harvest),
            (
                vec![recipient(-5, &[]), recipient(-41, &[])],
                vec!["RSA-OAEP-SHA-256"],
                harvest,
            ),
            // The key of one recipient is wrapped for another one.
            (
                vec![recipient(-5, &[list(&[recipient(-25, &[])])])],
                vec!["AES-256-KW", "ECDHE"],
                harvest,
            ),
        ] {
            let data = tagged(96, &[header(3), map(&[]), content(), list(&recipients)]);
            let entries = said(&data);
            for algorithm in algorithms.iter().chain(&["AES-256-GCM"]) {
                let start = format!("{algorithm}: ");
                let named = entries.iter().any(|entry| entry.starts_with(&start));
                assert!(named, "{algorithm}: {entries:?}");
            }
            assert!(entries.contains(&format!("{name}{rules}")), "{entries:?}");
        }
    }

    #[test]
    fn a_code_against_changes_is_an_entry_of_its_own() {
        let name = "COSE message authentication code (HMAC-SHA-256): ".to_string();
        let one = tagged(17, &[header(5), map(&[]), content(), bytes(&[8; 32])]);
        assert_eq!(said(&one), [name.clone(), "HMAC-SHA-256: ".to_string()]);
        let members = [
            header(5),
            map(&[]),
            content(),
            bytes(&[8; 32]),
            list(&[recipient(-6, &[])]),
        ];
        assert!(said(&tagged(97, &members)).contains(&name));
    }

    #[test]
    fn other_tags_may_stand_before_and_lengths_may_be_left_open() {
        let want = "COSE signature (ECDSA-SHA-256): quantum/signature".to_string();
        let token = [item(6, 61), signed(-7)].concat();
        let marked = [item(6, 55_799), token.clone()].concat();
        // Both the list and its header go on until a break.
        let open = [
            &[0xD2, 0x9F][..],
            &bytes(&[0xBF, 0x01, 0x26, 0xFF]),
            &[0xBF, 0xFF],
            &[0x5F, 0x42, 1, 2, 0x41, 3, 0xFF],
            &bytes(&[8; 64]),
            &[0xFF],
        ]
        .concat();
        for data in [token, marked, open] {
            assert!(said(&data).contains(&want));
        }
    }

    #[test]
    fn a_message_that_breaks_off_in_its_headers_is_read_in_part() {
        let der = x509::tests::certificate_with(&[]);
        let chain = || (int(33), bytes(&der));
        let end = [content(), bytes(&[8; 64])].concat();
        for (protected, other) in [
            (map(&[(int(1), int(-7))]), map(&[chain()])),
            (map(&[(int(1), int(-7)), chain()]), map(&[])),
        ] {
            let whole = tagged(18, &[bytes(&protected), other, end.clone()]);
            // `tagged` counts three members here, and there are four.
            let whole = [&[0xD2, 0x84][..], &whole[2..]].concat();
            assert!(!judged("a.cose", &whole).1);
            let headers = whole.len() - end.len();
            for length in [headers - 2, headers - 40, 40, 20] {
                let (entries, partly) = judged("a.cose", &whole[..length]);
                assert!(partly, "{length}");
                assert_eq!(
                    entries,
                    [
                        "COSE signature (ECDSA-SHA-256): quantum/signature",
                        "ECDSA-SHA-256: "
                    ],
                    "{length}"
                );
            }
            // Without its tag, or before the algorithm, nothing shows it.
            assert!(judged("a.cose", &whole[1..headers - 40]).0.is_empty());
            assert!(judged("a.cose", &whole[..5]).0.is_empty());
        }
    }

    #[test]
    fn the_certificates_of_the_sender_of_a_key_are_read() {
        let der = x509::tests::certificate_with(&[]);
        let sent = |label: i64, value: Vec<u8>| {
            let recipient = list(&[header(-32), map(&[(int(label), value)]), bytes(&[9; 24])]);
            let members = [header(3), map(&[]), content(), list(&[recipient])];
            let (entries, partly) = judged("a.cose", &tagged(96, &members));
            let count = entries.iter().filter(|e| e.starts_with("CN=")).count();
            (count, partly)
        };
        assert_eq!(sent(-29, bytes(&der)), (1, false));
        assert_eq!(sent(-29, list(&[bytes(&der), bytes(&der)])), (1, false));
        assert_eq!(sent(-29, bytes(&der[..der.len() - 9])), (0, true));
        // `x5t-sender` is a hash.
        assert_eq!(sent(-27, list(&[int(-16), bytes(&[1; 32])])), (0, false));
    }

    #[test]
    fn a_name_in_place_of_a_number_does_not_hide_that_a_key_does_not_fit() {
        let text = |text: &str| [item(3, text.len()), text.as_bytes().to_vec()].concat();
        let entries = |size: usize, name: &str| {
            let key = map(&[
                (int(1), int(4)),
                (int(3), text(name)),
                (int(-1), bytes(&vec![7; size])),
            ]);
            judged("a.cbor", &key).0
        };
        let key = "protection/unencrypted-secret-key";
        assert_eq!(
            entries(16, "A256GCM"),
            [format!("128-bit secret key: {key}, review/not-identified")]
        );
        for (size, name, algorithm) in
            [(32, "A256GCM", "AES-256-GCM"), (16, "A128KW", "AES-128-KW")]
        {
            let entries = entries(size, name);
            assert!(entries.contains(&format!("{algorithm}: ")), "{entries:?}");
            assert!(
                entries.contains(&format!("{}-bit secret key: {key}", size * 8)),
                "{entries:?}"
            );
        }
    }

    #[test]
    fn a_message_that_was_cut_off_is_read_in_part_and_other_files_are_none() {
        let whole = signed(-7);
        for length in [12, 40, whole.len() - 1] {
            let (entries, partly) = judged("a.cose", &whole[..length]);
            assert!(partly, "{length}");
            assert_eq!(entries.len(), 2, "{entries:?}");
        }
        for (name, data) in [
            // Another tag, and lists of another form.
            (
                "a.cbor",
                tagged(24, &[header(-7), map(&[]), content(), content()]),
            ),
            ("a.cbor", tagged(18, &[header(-7), map(&[]), content()])),
            (
                "a.cbor",
                tagged(18, &[header(-7), map(&[]), int(1), content()]),
            ),
            (
                "a.cbor",
                tagged(18, &[content(), map(&[]), content(), content()]),
            ),
            ("a.bin", vec![0xD2; 64]),
            ("a.bin", vec![0xD2, 0x84]),
            // Lists in lists without an end.
            (
                "a.bin",
                [vec![0xD2, 0x84, 0x40, 0xA1, 0x04], vec![0x81; 5000]].concat(),
            ),
        ] {
            let (entries, _) = judged(name, &data);
            assert_eq!(entries, Vec::<String>::new(), "{data:02x?}");
        }
    }

    #[test]
    fn a_message_without_its_tag_is_known_by_its_form_and_its_algorithm() {
        let code = bytes(&[8; 32]);
        let recipients = list(&[recipient(-31, &[])]);
        for members in [
            vec![header(-35), map(&[]), content(), bytes(&[8; 96])],
            vec![header(5), map(&[]), content(), code.clone()],
            vec![header(3), map(&[]), content()],
            vec![header(3), map(&[]), content(), recipients.clone()],
            vec![header(5), map(&[]), content(), code.clone(), recipients],
        ] {
            let tag = match (members.len(), &members[0]) {
                (3, _) => 16,
                (5, _) => 97,
                (_, first) if *first == header(5) => 17,
                (_, first) if *first == header(3) => 96,
                _ => 18,
            };
            assert_eq!(said(&list(&members)), said(&tagged(tag, &members)));
            // Cut off in what is signed or encrypted.
            let short = list(&members)[..20].to_vec();
            assert!(judged("a.cose", &short).1, "{tag}");
        }
        for members in [
            // An algorithm of another kind, of nobody, and none.
            vec![header(-7), map(&[]), content()],
            vec![header(-5), map(&[]), content(), code.clone()],
            vec![header(-20), map(&[]), content(), code.clone()],
            vec![bytes(&[]), map(&[]), content(), code],
        ] {
            assert_eq!(said(&list(&members)), Vec::<String>::new());
        }
    }

    /// A key with these members.
    fn key(members: &[(i64, Vec<u8>)]) -> Vec<u8> {
        let members: Vec<_> = members
            .iter()
            .map(|(label, value)| (int(*label), value.clone()))
            .collect();
        map(&members)
    }

    /// Both halves of a point on P-256, for the public key.
    fn point() -> (Vec<u8>, Vec<u8>) {
        let point = crate::parse::ecpoint::sample::point(Curve::P256, 0x11);
        (point[1..33].to_vec(), point[33..].to_vec())
    }

    #[test]
    fn a_key_is_read_and_its_private_half_is_said_to_lie_open() {
        let (x, y) = point();
        let open = "protection/unencrypted-private-key";
        let ec = [(1, int(2)), (-1, int(1)), (-2, bytes(&x)), (-3, bytes(&y))];
        let secret = (-4, bytes(&[0x21; 32]));
        let pair = [&ec[..], std::slice::from_ref(&secret)].concat();
        let ed = [(1, int(1)), (-1, int(6)), (-2, bytes(&[0x22; 32]))];
        let rsa = [
            (1, int(3)),
            (-1, bytes(&[0xC1; 128])),
            (-2, bytes(&[1, 0, 1])),
        ];
        let ml_dsa = [(1, int(7)), (3, int(-49)), (-1, bytes(&[5; 1952]))];
        for (members, name, rules) in [
            (
                &pair[..],
                "EC-P-256 private key",
                format!("{open}, quantum/public-key"),
            ),
            (&ec, "EC-P-256 public key", "quantum/public-key".to_string()),
            (
                // What the key is for.
                &[&ec[..], &[(3, int(-7))]].concat(),
                "EC-P-256 public key",
                "quantum/signature".to_string(),
            ),
            (
                &[&ec[..], &[(3, int(-25))]].concat(),
                "EC-P-256 public key",
                "quantum/harvest-now-decrypt-later".to_string(),
            ),
            (
                // The sign alone stands for `y`.
                &[&ec[..3], &[(-3, vec![0xF5])]].concat(),
                "EC-P-256 public key",
                "quantum/public-key".to_string(),
            ),
            (
                &[&ec[..2], &[secret]].concat(),
                "EC-P-256 private key",
                format!("{open}, quantum/public-key"),
            ),
            (&ed, "Ed25519 public key", "quantum/signature".to_string()),
            (
                &[&ed[..], &[(-4, bytes(&[0x23; 32]))]].concat(),
                "Ed25519 private key",
                format!("{open}, quantum/signature"),
            ),
            (
                &rsa,
                "RSA-1024 public key",
                "quantum/public-key, weak/key-size".to_string(),
            ),
            (
                &[&rsa[..], &[(-3, bytes(&[0x24; 128]))]].concat(),
                "RSA-1024 private key",
                format!("{open}, quantum/public-key, weak/key-size"),
            ),
            (
                &ml_dsa,
                "ML-DSA-65 public key",
                "quantum/post-quantum".to_string(),
            ),
            (
                &[&ml_dsa[..], &[(-2, bytes(&[0x25; 32]))]].concat(),
                "ML-DSA-65 private key",
                format!("{open}, quantum/post-quantum"),
            ),
        ] {
            let entries = said(&key(members));
            let want = format!("{name}: {rules}");
            assert!(entries.contains(&want), "{want}: {entries:?}");
        }
        let symmetric = [(1, int(4)), (3, int(5)), (-1, bytes(&[0x26; 32]))];
        let entries = said(&key(&symmetric));
        let want = "256-bit secret key: protection/unencrypted-secret-key";
        assert!(entries.iter().any(|entry| entry == want), "{entries:?}");
        assert!(
            entries.contains(&"HMAC-SHA-256: ".to_string()),
            "{entries:?}"
        );
    }

    #[test]
    fn a_key_is_the_same_key_as_in_a_jwk_and_a_list_has_each() {
        let (x, y) = point();
        let ec = key(&[(1, int(2)), (-1, int(1)), (-2, bytes(&x)), (-3, bytes(&y))]);
        let references = |name: &str, data: &[u8]| -> Vec<String> {
            let found = crate::readers::tests::scan(name, data.to_vec());
            let keys = found.assets.iter().filter(|a| a.name.ends_with(" key"));
            keys.map(|asset| asset.bom_ref.clone()).collect()
        };
        let base64 = |part: &[u8]| {
            use base64::Engine as _;
            base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(part)
        };
        let (x, y) = (base64(&x), base64(&y));
        let jwk = format!(r#"{{"kty":"EC","crv":"P-256","x":"{x}","y":"{y}"}}"#);
        assert_eq!(
            references("a.cose", &ec),
            references("a.jwk", jwk.as_bytes())
        );
        // Two symmetric keys and the same one again.
        let secret = |fill: u8| key(&[(1, int(4)), (-1, bytes(&[fill; 16]))]);
        let all = list(&[secret(1), secret(2), ec, secret(1)]);
        let found = references("a.cose", &all);
        assert_eq!(found.len(), 4, "{found:?}");
        // A key of a type that nobody knows, and one that was cut off.
        let (_, partly) = judged("a.cose", &list(&[secret(1), key(&[(1, int(9))])]));
        assert!(partly);
        assert!(judged("a.cose", &all[..all.len() - 3]).1);
    }

    #[test]
    fn another_map_is_no_key() {
        let (x, y) = point();
        for data in [
            key(&[(1, int(2))]),
            key(&[(1, int(4))]),
            key(&[(1, int(4)), (-1, bytes(&[]))]),
            key(&[(1, int(1)), (-1, int(6)), (-2, bytes(&[7; 31]))]),
            key(&[
                (1, int(2)),
                (-1, int(1)),
                (-2, bytes(&x[1..])),
                (-3, bytes(&y)),
            ]),
            key(&[(1, int(9)), (-1, int(1)), (-2, bytes(&x)), (-3, bytes(&y))]),
            key(&[(1, int(7)), (3, int(-49)), (-1, bytes(&[5; 32]))]),
            map(&[(bytes(b"kty"), int(4)), (bytes(b"k"), bytes(&x))]),
            map(&[]),
            list(&[]),
            list(&[key(&[(1, int(4)), (-1, bytes(&x))]), int(5)]),
            // The start of a map in a list without an end.
            [vec![0x9F], vec![0xBF; 3000]].concat(),
        ] {
            assert_eq!(judged("a.cbor", &data), (vec![], false), "{data:02x?}");
        }
        // A curve of nobody, and a symmetric key with more behind it.
        let strange = key(&[(1, int(2)), (-1, int(77)), (-2, bytes(&x)), (-3, bytes(&y))]);
        let want = "public key (curve 77 of a COSE key): review/not-identified";
        let entries = said(&strange);
        assert!(entries.iter().any(|entry| entry == want), "{entries:?}");
        let more = [key(&[(1, int(4)), (-1, bytes(&x))]), vec![7; 9]].concat();
        assert_eq!(judged("a.cbor", &more), (vec![], true));
    }

    #[test]
    fn every_name_of_the_registry_is_known_or_is_said_to_be_unknown() {
        let not_known: Vec<&str> = ALGORITHMS
            .iter()
            .filter(|(_, name)| *name != DIRECT && spec(name).family == Family::Unknown)
            .map(|(_, name)| *name)
            .collect();
        assert_eq!(
            not_known,
            [
                "KT256",
                "KT128",
                "TurboSHAKE256",
                "TurboSHAKE128",
                "WalnutDSA",
                "SHA-256/64",
                "direct+HKDF-AES-256",
                "direct+HKDF-AES-128",
                "AES-MAC 128/64",
                "AES-MAC 256/64",
                "AES-MAC 128/128",
                "AES-MAC 256/128",
                "IV-GENERATION",
            ]
        );
        assert!(ALGORITHMS.is_sorted_by_key(|(value, _)| *value));
    }
}
