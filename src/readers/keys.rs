//! Keys in ASN.1 form: PKCS #8, encrypted PKCS #8, PKCS #1, SEC 1,
//! `SubjectPublicKeyInfo`, and the parameters of password-based encryption.
//!
//! The reader takes the algorithm, the size or curve, and the protection
//! around a private key from the structure. It never keeps or copies the
//! private value. Where a private key file also holds the public parts (an
//! RSA modulus and exponent, an elliptic-curve public point), it rebuilds the
//! public `SubjectPublicKeyInfo` and fingerprints that, so the private key is
//! linked to its public key and to the certificate that carries it.

use super::withheld;
use crate::assess::fips::{self, SALT_NOT_READ, SALT_TOO_LONG};
use crate::knowledge::modp;
use crate::knowledge::names::{self, CurveText};
use crate::knowledge::oids::{self, Meaning};
use crate::knowledge::strength;
use crate::knowledge::written_curves::{self, Match, Written};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Class, Curve, Family, Fingerprint, Found, Function,
    HashAlg, MaterialAsset, MaterialType, Occurrence, Protection, Related, RsaScheme, SecretMark,
};
use crate::parse::ber::{self, tag, AlgorithmIdentifier, Tlv};
use crate::parse::{derw, ecpoint, prime, sha256_hex};

const OID_RSA: &str = "1.2.840.113549.1.1.1";
const OID_EC: &str = "1.2.840.10045.2.1";
/// The mask function of PKCS #1 (RFC 8017, appendix B.2.1).
const OID_MGF1: &str = "1.2.840.113549.1.1.8";
/// `id-pSpecified`: the label of RSA-OAEP stands in the parameters.
const OID_LABEL: &str = "1.2.840.113549.1.1.9";

/// What was read about one key.
#[derive(Debug, Clone)]
pub struct KeyFacts {
    /// The key's algorithm, with the size or curve when it was read
    pub spec: AlgorithmSpec,
    /// How it is known
    pub basis: Basis,
    /// The object identifier of the key's algorithm
    pub oid: Option<String>,
    /// The encoded public `SubjectPublicKeyInfo`, when the file holds the
    /// public parts
    pub spki: Option<Vec<u8>>,
    /// Another stable encoding of the public key, for a format that has no
    /// `SubjectPublicKeyInfo`: used to identify the key when `spki` is absent
    pub public_bytes: Option<Vec<u8>>,
    /// Public data that names the key when its public key is not in the
    /// file: an account address, a key identifier. It gives a private key
    /// its identifier, so that two copies of one key are one asset. It is
    /// not a public key, and no public key asset is made from it. Never
    /// anything secret.
    pub public_name: Option<Vec<u8>>,
    /// Further facts, as name and value
    pub notes: Vec<(String, String)>,
}

impl KeyFacts {
    fn new(spec: AlgorithmSpec, basis: Basis, oid: Option<&str>) -> Self {
        Self {
            spec,
            basis,
            oid: oid.map(str::to_string),
            spki: None,
            public_bytes: None,
            public_name: None,
            notes: Vec::new(),
        }
    }

    /// The bytes that identify the public key: the `SubjectPublicKeyInfo`,
    /// or another stable public encoding.
    #[must_use]
    pub fn identity(&self) -> Option<&[u8]> {
        self.spki.as_deref().or(self.public_bytes.as_deref())
    }

    /// The identifier of the algorithm that the key is used with
    /// ([`oids::for_use`]): a key that signs over a hash has another one than
    /// the key alone.
    fn oid_of_use(&self) -> Option<String> {
        oids::for_use(&self.spec, self.oid.as_deref()?)
    }

    /// The key size in bits, when it follows from what was read.
    #[must_use]
    pub fn size_bits(&self) -> Option<u64> {
        strength::key_size(&self.spec).map(u64::from)
    }
}

/// What is known about the protection of a private key in its file.
#[derive(Debug, Clone, Copy)]
pub enum KeyProtection<'a> {
    /// Stored in the clear
    Clear,
    /// Encrypted under a password
    Password(&'a Encryption),
    /// The file's format was not read far enough to say
    NotRead,
}

/// How a private key (or another secret) is protected in its file.
#[derive(Debug, Clone, Default)]
pub struct Encryption {
    /// The key derivation from the password
    pub kdf: Option<AlgorithmSpec>,
    /// The cipher
    pub cipher: Option<AlgorithmSpec>,
    /// The iteration count or cost of the key derivation
    pub iterations: Option<u64>,
    /// The identifier of the scheme, when it was not understood
    pub unknown_oid: Option<String>,
    /// Further facts (scrypt cost parameters and the like)
    pub notes: Vec<(String, String)>,
}

impl Encryption {
    /// For a protection scheme that was not understood: an algorithm that
    /// says so, by the object identifier of the scheme. `None` when the
    /// scheme was read.
    #[must_use]
    pub fn unidentified_scheme(&self) -> Option<AlgorithmSpec> {
        self.unknown_oid.as_ref().map(|oid| {
            AlgorithmSpec::unknown(format!(
                "protection scheme with the object identifier {oid}"
            ))
        })
    }
}

/// Keys have a single outer structure, including inside another format.
fn key_sequence(der: &[u8], depth: u32) -> Option<ber::Reader<'_>> {
    let (outer, rest) = ber::parse(der, depth)?;
    (outer.is(tag::SEQUENCE) && rest.is_empty()).then(|| outer.children())
}

/// The bit length of the modulus of an `RSAPublicKey`.
fn rsa_public(der: &[u8], depth: u32) -> Option<(u32, Vec<u8>)> {
    let mut members = key_sequence(der, depth)?;
    let n = members.take(tag::INTEGER)?;
    let e = members.take(tag::INTEGER)?;
    if !members.is_empty() {
        return None;
    }
    let bits = n.uint_bits()?;
    if bits < 16 {
        return None;
    }
    e.uint_bits()?;
    Some((bits, rsa_spki(n.raw, e.raw)))
}

/// The exponent that nearly every RSA key has. No generator is this number.
const USUAL_EXPONENT: u64 = 65_537;

/// An `RSAPublicKey` in a file that does not say what its two numbers are.
/// Parameters of Diffie-Hellman have the same form, with a prime where a key
/// has its modulus: without the usual exponent the modulus must be shown to be
/// no prime, and one that is too large for that is not claimed.
#[must_use]
pub fn bare_rsa_public(der: &[u8], depth: u32, may_test: bool) -> Option<KeyFacts> {
    let mut members = key_sequence(der, depth)?;
    let n = members.take(tag::INTEGER)?;
    let e = members.take(tag::INTEGER)?;
    // A modulus is the product of two odd primes (FIPS 186-5, section 5.1).
    let is_even = n.content.last().is_none_or(|last| last % 2 == 0);
    if is_a_signature(&n, &e) || is_even {
        return None;
    }
    let told = e.uint() == Some(USUAL_EXPONENT)
        || is_rsa_exponent(&e, &n) && may_test && prime::is_probable(n.content) == Some(false);
    told.then(|| read_pkcs1_public(der, depth)).flatten()
}

/// The size of the largest order that DSA and ECDSA use (P-521).
const MOST_ORDER_BITS: u32 = 521;

/// Whether two numbers have the sizes of a signature of DSA or ECDSA, which is
/// written like an `RSAPublicKey`: `SEQUENCE { r, s }` (RFC 3279, sections
/// 2.2.2 and 2.2.3). Both are below the order, and s is about as large as it.
/// An RSA key with so small a modulus has an exponent of a few digits.
fn is_a_signature(r: &Tlv<'_>, s: &Tlv<'_>) -> bool {
    r.uint_bits().is_some_and(|bits| bits <= MOST_ORDER_BITS)
        && s.uint_bits().is_some_and(|bits| bits > 64)
}

/// Whether a number can be the public exponent of an RSA key: odd, at least 3
/// and below the modulus (RFC 8017, section 3.1). An even one is never prime
/// to p - 1 and q - 1, so nothing could be decrypted.
fn is_rsa_exponent(e: &Tlv<'_>, n: &Tlv<'_>) -> bool {
    e.uint_bits().is_some_and(|bits| bits >= 2)
        && e.content.last().is_some_and(|byte| byte & 1 == 1)
        && is_below(e, n)
}

/// Whether one number that is not negative is smaller than another.
fn is_below(a: &Tlv<'_>, b: &Tlv<'_>) -> bool {
    let digits = |number: &Tlv<'_>| {
        let zeros = number.content.iter().take_while(|byte| **byte == 0);
        let digits = number.content.get(zeros.count()..).unwrap_or_default();
        digits.to_vec()
    };
    let (a, b) = (digits(a), digits(b));
    (a.len(), a) < (b.len(), b)
}

/// The modulus size of an `RSAPrivateKey`, and the public key rebuilt from
/// its modulus and public exponent.
fn rsa_private(der: &[u8], depth: u32) -> Option<(u32, Vec<u8>)> {
    let mut members = key_sequence(der, depth)?;
    let version = members.take(tag::INTEGER)?.uint()?;
    if version > 1 {
        return None;
    }
    let n = members.take(tag::INTEGER)?;
    let e = members.take(tag::INTEGER)?;
    // d, p, q, dP, dQ, qInv must follow: this tells a private key from a
    // run of three integers that is something else.
    let mut more = 0;
    while members.take(tag::INTEGER).is_some() {
        more += 1;
    }
    if more != 6 {
        return None;
    }
    e.uint_bits()?;
    if version == 1 {
        let mut primes = members.take(tag::SEQUENCE)?.children();
        if primes.is_empty() {
            return None;
        }
        while !primes.is_empty() {
            let mut prime = primes.take(tag::SEQUENCE)?.children();
            for _ in 0..3 {
                prime.take(tag::INTEGER)?;
            }
            if !prime.is_empty() {
                return None;
            }
        }
    }
    if !members.is_empty() {
        return None;
    }
    let bits = n.uint_bits()?;
    if bits < 16 {
        return None;
    }
    Some((bits, rsa_spki(n.raw, e.raw)))
}

/// The property for a public exponent of RSA that is not one for a new key.
pub(crate) const EXPONENT: &str = "key.publicExponent";

/// How [`EXPONENT`] says that the exponent is even.
pub(crate) const EVEN: &str = "an even number";

/// The public exponent of an RSA key, in words, when it is not one for a new
/// key. "The exponent e shall be an odd positive integer such that: 2^16 < e <
/// 2^256" (FIPS 186-5, appendix A.1.1, and the same in section 5.4 (e)); SP
/// 800-56B Rev. 2, section 6.2.1, has the same bounds for the keys that
/// transport other keys.
fn refused_exponent(facts: &KeyFacts) -> Option<String> {
    if facts.spec.family != Family::Rsa {
        return None;
    }
    let mut members = key_sequence(facts.spki.as_deref()?, 8)?;
    members.take(tag::SEQUENCE)?;
    let key = members.take(tag::BIT_STRING)?;
    let mut numbers = key_sequence(key.content.get(1..)?, 8)?;
    numbers.take(tag::INTEGER)?;
    let e = numbers.take(tag::INTEGER)?;
    if e.content.last()? & 1 == 0 {
        return Some(EVEN.to_string());
    }
    match (e.uint(), e.uint_bits()?) {
        (Some(small), _) if small < 1 << 16 => Some(small.to_string()),
        (_, bits) if bits > 256 => Some(format!("a number of {bits} bits")),
        _ => None,
    }
}

/// The place of an RSA key for the entry of its algorithm. That entry stands
/// for keys with every exponent, so one that is not for a new key is said in
/// the note of the place, where [`fips::status_of_entry`] sees it.
fn with_exponent(occurrence: &Occurrence, exponent: Option<&str>) -> Occurrence {
    let Some(exponent) = exponent else {
        return occurrence.clone();
    };
    let words = if exponent == "1" || exponent == EVEN {
        fips::EXPONENT_USELESS
    } else {
        fips::EXPONENT_REFUSED
    };
    let note = format!("public exponent: {exponent}, {words}");
    let context = match &occurrence.context {
        Some(context) => format!("{context}; {note}"),
        None => note,
    };
    occurrence.clone().context(context)
}

/// The `SubjectPublicKeyInfo` of an RSA key from its encoded modulus and
/// public exponent.
fn rsa_spki(n_raw: &[u8], e_raw: &[u8]) -> Vec<u8> {
    let rsa_public_key = derw::sequence(&[n_raw, e_raw]);
    let algorithm = derw::sequence(&[
        &derw::oid(OID_RSA).unwrap_or_default(),
        &derw::element(0x05, &[]),
    ]);
    derw::sequence(&[&algorithm, &derw::bit_string(&rsa_public_key)])
}

/// The `SubjectPublicKeyInfo` of an elliptic-curve key from the encoded
/// curve parameters and the public point.
fn ec_spki(parameters_raw: &[u8], point: &[u8]) -> Vec<u8> {
    let algorithm = derw::sequence(&[&derw::oid(OID_EC).unwrap_or_default(), parameters_raw]);
    derw::sequence(&[&algorithm, &derw::bit_string(point)])
}

/// A DER INTEGER from the big-endian magnitude of a non-negative number, as
/// SSH and JOSE write them.
fn der_uint(magnitude: &[u8]) -> Vec<u8> {
    let mut digits = magnitude;
    while let Some((&0, rest)) = digits.split_first() {
        digits = rest;
    }
    let mut content = Vec::with_capacity(digits.len() + 1);
    if digits.first().is_none_or(|b| b & 0x80 != 0) {
        content.push(0);
    }
    content.extend_from_slice(digits);
    derw::element(0x02, &content)
}

/// The facts of an RSA public key given as the magnitudes of its modulus and
/// public exponent (an SSH key blob, a JWK). The rebuilt
/// `SubjectPublicKeyInfo` equals the one a certificate for the key carries.
#[must_use]
pub fn rsa_from_magnitudes(n: &[u8], e: &[u8]) -> Option<KeyFacts> {
    let n_der = der_uint(n);
    let e_der = der_uint(e);
    let (n_tlv, _) = ber::parse(&n_der, 1)?;
    let bits = n_tlv.uint_bits()?;
    if bits < 16 {
        return None;
    }
    let mut facts = KeyFacts::new(
        AlgorithmSpec::new(Family::Rsa).bits(bits),
        Basis::Read,
        Some(OID_RSA),
    );
    facts.spki = Some(rsa_spki(&n_der, &e_der));
    Some(facts)
}

/// The facts of an elliptic-curve public key on a named curve, given as its
/// encoded public point.
#[must_use]
pub fn ec_from_point(family: Family, curve: Curve, point: &[u8]) -> KeyFacts {
    let mut facts = KeyFacts::new(
        AlgorithmSpec::new(family).on(curve),
        Basis::Read,
        Some(OID_EC),
    );
    if !point.is_empty() {
        if let Some(curve_der) = oids::curve_oid(curve).and_then(derw::oid) {
            facts.spki = Some(ec_spki(&curve_der, point));
        }
    }
    check_point(&mut facts, point);
    facts
}

/// A public point that is not on its curve is no key that was read: the
/// bytes are damaged, or are not a key. The entry says so, and gives no curve
/// for the key.
fn check_point(facts: &mut KeyFacts, point: &[u8]) {
    let Some(curve) = facts.spec.curve else {
        return;
    };
    if ecpoint::on_curve(curve, point) == Some(false) {
        facts.spec.curve = None;
        facts.basis = Basis::FamilyOnly;
        facts.notes.push(("read".to_string(), "false".to_string()));
        facts.notes.push((
            "read.reason".to_string(),
            format!("the public point is not on the curve {}", curve.name()),
        ));
    }
}

/// The facts of a key whose `SubjectPublicKeyInfo` is just an identifier and
/// the raw public key: Ed25519, Ed448, X25519, X448.
#[must_use]
pub fn raw_public_key(spec: AlgorithmSpec, oid: &str, public: &[u8]) -> KeyFacts {
    let mut facts = KeyFacts::new(spec, Basis::Read, Some(oid));
    if !public.is_empty() {
        if let Some(oid_der) = derw::oid(oid) {
            let algorithm = derw::sequence(&[&oid_der]);
            facts.spki = Some(derw::sequence(&[&algorithm, &derw::bit_string(public)]));
        }
    }
    facts
}

/// Facts about a key of which only the algorithm is known.
#[must_use]
pub fn bare_facts(spec: AlgorithmSpec, basis: Basis) -> KeyFacts {
    KeyFacts::new(spec, basis, None)
}

/// The curve of `ECParameters`: a named curve this tool knows, a curve known
/// only by name or identifier, or explicit parameters.
fn ec_curve(parameters: Option<&Tlv<'_>>) -> (Option<Curve>, Option<String>) {
    match parameters {
        Some(p) if p.is(tag::OID) => match p.oid() {
            Some(oid) => match oids::curve(&oid) {
                Some((Some(curve), _)) => (Some(curve), None),
                Some((None, name)) => (None, Some(name.to_string())),
                None => (None, Some(format!("curve OID {oid}"))),
            },
            None => (None, None),
        },
        Some(p) if p.is(tag::SEQUENCE) => match written_curve(p) {
            Some(Match::Whole(name)) => match names::curve_text(name) {
                Some(CurveText::Named(curve)) => (Some(curve), None),
                _ => (None, Some(name.to_string())),
            },
            _ => (None, Some("explicit curve parameters".to_string())),
        },
        _ => (None, None),
    }
}

/// The known curve whose numbers stand in `ECParameters` (RFC 3279, section
/// 2.3.5): `SEQUENCE { version, fieldID { type, prime }, curve { a, b, seed?
/// }, base, order, cofactor? }`.
fn written_curve(parameters: &Tlv<'_>) -> Option<Match> {
    let mut members = parameters.children();
    members.take(tag::INTEGER)?;
    let mut field = members.take(tag::SEQUENCE)?.children();
    // `prime-field` of ANSI X9.62. The curves over binary fields are not in
    // the table.
    if field.take(tag::OID)?.oid()? != "1.2.840.10045.1.1" {
        return None;
    }
    let p = field.take(tag::INTEGER)?;
    let mut equation = members.take(tag::SEQUENCE)?.children();
    let a = equation.take(tag::OCTET_STRING)?;
    let b = equation.take(tag::OCTET_STRING)?;
    let generator = members.take(tag::OCTET_STRING)?;
    let n = members.take(tag::INTEGER)?;
    written_curves::known(Written {
        p: p.content,
        a: a.content,
        b: b.content,
        generator: generator.content,
        n: n.content,
    })
}

/// The remark on a curve that stands in a key by its numbers.
fn remark_on_curve(facts: &mut KeyFacts, parameters: Option<&Tlv<'_>>) {
    let Some(parameters) = parameters.filter(|p| p.is(tag::SEQUENCE)) else {
        return;
    };
    let remark = match written_curve(parameters) {
        Some(Match::OtherGenerator(name)) => format!(
            "written out by its numbers: the field and the equation of {name}, but another \
             generator or order, so it is not that curve"
        ),
        _ => "written out by its numbers instead of its name (RFC 5480, section 2.1.1: this \
              must not be used)"
            .to_string(),
    };
    facts.notes.push(("key.curve.form".to_string(), remark));
}

fn ec_spec(family: Family, parameters: Option<&Tlv<'_>>) -> (AlgorithmSpec, Basis) {
    let (curve, named) = ec_curve(parameters);
    let family = if curve == Some(Curve::Sm2) {
        Family::Sm2
    } else {
        family
    };
    let mut spec = AlgorithmSpec::new(family).maybe_on(curve);
    let basis = if curve.is_some() || named.is_some() {
        Basis::Read
    } else {
        Basis::FamilyOnly
    };
    spec.parameter_set = named;
    (spec, basis)
}

/// The size in bits of the prime of Diffie-Hellman or DSA parameters
/// (`SEQUENCE { p INTEGER, ... }`).
fn first_integer_bits(parameters: Option<&Tlv<'_>>) -> Option<u32> {
    let p = parameters?;
    if !p.is(tag::SEQUENCE) {
        return None;
    }
    p.children().take(tag::INTEGER)?.uint_bits()
}

/// The facts of a key from its `AlgorithmIdentifier`, and for RSA and
/// elliptic-curve keys from the key structure too.
///
/// `key` is the content of the `subjectPublicKey` BIT STRING for a public
/// key, or of the `privateKey` OCTET STRING for a private key.
#[must_use]
pub fn from_algorithm(
    alg: &AlgorithmIdentifier<'_>,
    key: Option<&[u8]>,
    private: bool,
    depth: u32,
) -> KeyFacts {
    let oid = alg.oid.as_str();
    let params = alg.parameters.as_ref();
    let Some(meaning) = oids::meaning(oid) else {
        return KeyFacts::new(
            AlgorithmSpec::unknown(format!("key algorithm OID {oid}")),
            Basis::Read,
            Some(oid),
        );
    };
    match meaning {
        Meaning::Rsa | Meaning::RsaPss | Meaning::RsaOaep => {
            let read = key.and_then(|k| {
                if private {
                    rsa_private(k, depth)
                } else {
                    rsa_public(k, depth)
                }
            });
            let mut spec = AlgorithmSpec::new(Family::Rsa).maybe_bits(read.as_ref().map(|r| r.0));
            match meaning {
                Meaning::RsaPss => spec.rsa_scheme = Some(RsaScheme::Pss),
                Meaning::RsaOaep => spec.rsa_scheme = Some(RsaScheme::Oaep),
                _ => {}
            }
            let basis = if read.is_some() {
                Basis::Read
            } else {
                Basis::FamilyOnly
            };
            let mut facts = KeyFacts::new(spec, basis, Some(oid));
            // The rebuilt public key uses the plain RSA identifier, as a
            // certificate for the same key normally does.
            facts.spki = read.map(|r| r.1);
            if let Some(scheme) = facts.spec.rsa_scheme {
                remark_on_limits(&mut facts, alg, scheme);
            }
            facts
        }
        Meaning::Dsa => {
            let bits = first_integer_bits(params);
            let basis = if bits.is_some() {
                Basis::Read
            } else {
                Basis::FamilyOnly
            };
            KeyFacts::new(
                AlgorithmSpec::new(Family::Dsa).maybe_bits(bits),
                basis,
                Some(oid),
            )
        }
        Meaning::Dh | Meaning::DhX942 => {
            let bits = first_integer_bits(params);
            let basis = if bits.is_some() {
                Basis::Read
            } else {
                Basis::FamilyOnly
            };
            let spec = params
                .filter(|p| p.is(tag::SEQUENCE))
                .and_then(|p| dh_group(p.children()))
                .unwrap_or_else(|| AlgorithmSpec::new(Family::Dh).maybe_bits(bits));
            KeyFacts::new(spec, basis, Some(oid))
        }
        Meaning::EcPublicKey | Meaning::EcDh | Meaning::EcMqv => {
            let family = if meaning == Meaning::EcPublicKey {
                Family::Ec
            } else {
                Family::Ecdh
            };
            let (spec, basis) = ec_spec(family, params);
            let mut facts = KeyFacts::new(spec, basis, Some(oid));
            remark_on_curve(&mut facts, params);
            if let (Some(k), Some(p)) = (key, params) {
                if private {
                    if let Some(sec1) = sec1_private(k, depth) {
                        if let Some(point) = sec1.public_point {
                            facts.spki = Some(ec_spki(p.raw, &point));
                            check_point(&mut facts, &point);
                        }
                    }
                } else {
                    if !k.is_empty() {
                        facts.spki = Some(ec_spki(p.raw, k));
                    }
                    check_point(&mut facts, k);
                }
            }
            facts
        }
        Meaning::Ed25519 => KeyFacts::new(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            Basis::Read,
            Some(oid),
        ),
        Meaning::Ed448 => KeyFacts::new(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
            Basis::Read,
            Some(oid),
        ),
        Meaning::X25519 => KeyFacts::new(
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
            Basis::Read,
            Some(oid),
        ),
        Meaning::X448 => KeyFacts::new(
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
            Basis::Read,
            Some(oid),
        ),
        Meaning::Gost => {
            KeyFacts::new(AlgorithmSpec::new(Family::Gost3410), Basis::Read, Some(oid))
        }
        Meaning::Composite(name) => KeyFacts::new(oids::composite(name), Basis::Read, Some(oid)),
        Meaning::Pq(family, set) => {
            KeyFacts::new(AlgorithmSpec::new(family).set(set), Basis::Read, Some(oid))
        }
        Meaning::HashPq(family, set, digest) => KeyFacts::new(
            AlgorithmSpec::new(family).set(set).with_digest(digest),
            Basis::Read,
            Some(oid),
        ),
        Meaning::HssLms => {
            let mut facts = KeyFacts::new(
                AlgorithmSpec::new(Family::Lms),
                Basis::FamilyOnly,
                Some(oid),
            );
            if !private {
                if let Some(read) = key.and_then(super::hashsig::hss_public_key) {
                    facts.spec = AlgorithmSpec::new(Family::Lms).set(read.lms_name.clone());
                    facts.basis = Basis::Read;
                    facts.notes = read.notes();
                }
            }
            facts
        }
        Meaning::Xmss | Meaning::XmssMt => {
            let multi_tree = meaning == Meaning::XmssMt;
            // The identifier alone tells the multi-tree variant, also for a
            // private key and for a key whose parameter set is not read.
            let family_only = if multi_tree {
                AlgorithmSpec::new(Family::Xmss).set("XMSSMT")
            } else {
                AlgorithmSpec::new(Family::Xmss)
            };
            let mut facts = KeyFacts::new(family_only, Basis::FamilyOnly, Some(oid));
            if !private {
                let name = key.and_then(|k| {
                    if multi_tree {
                        super::hashsig::xmssmt_public_key(k)
                    } else {
                        super::hashsig::xmss_public_key(k)
                    }
                });
                if let Some(name) = name {
                    facts.spec = AlgorithmSpec::new(Family::Xmss).set(name);
                    facts.basis = Basis::Read;
                    facts.notes = vec![
                        (
                            "hashsig.scheme".to_string(),
                            if multi_tree { "XMSS^MT" } else { "XMSS" }.to_string(),
                        ),
                        (
                            "hashsig.hashFamily".to_string(),
                            super::hashsig::xmss_hash_family(name).to_string(),
                        ),
                    ];
                }
            }
            facts
        }
        // An identifier the table knows, but not as a key type.
        _ => KeyFacts::new(
            AlgorithmSpec::unknown(format!("key algorithm OID {oid}")),
            Basis::Read,
            Some(oid),
        ),
    }
}

/// A `SubjectPublicKeyInfo`.
#[must_use]
pub fn read_spki(der: &[u8], depth: u32) -> Option<KeyFacts> {
    let mut members = key_sequence(der, depth)?;
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    let key = members.take(tag::BIT_STRING)?.bit_string()?;
    if !members.is_empty() {
        return None;
    }
    let mut facts = from_algorithm(&alg, Some(&key), false, depth.saturating_sub(1));
    // The fingerprint of a public key is the hash of the structure as it is
    // stored, so it equals the one computed from a certificate.
    facts.spki = Some(der.to_vec());
    Some(facts)
}

/// A PKCS #8 `PrivateKeyInfo` (or `OneAsymmetricKey`).
#[must_use]
pub fn read_pkcs8(der: &[u8], depth: u32) -> Option<KeyFacts> {
    let mut members = key_sequence(der, depth)?;
    let version = members.take(tag::INTEGER)?.uint()?;
    if version > 1 {
        return None;
    }
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    let private = members.take(tag::OCTET_STRING)?.octet_string()?;
    let mut facts = from_algorithm(&alg, Some(&private), true, depth.saturating_sub(1));
    drop(zeroize::Zeroizing::new(private));
    // OneAsymmetricKey: attributes [0], publicKey [1] (RFC 5958). The public
    // key of an Edwards or Montgomery key is given there when it is given.
    let _attributes = members.take_context(0);
    if let Some(public) = members.take_context(1) {
        if facts.spki.is_none()
            && matches!(facts.spec.family, Family::EdDsa | Family::Xdh)
            && public.content.len() > 1
        {
            if let (Some(oid), Some(point)) = (facts.oid.as_deref(), public.content.get(1..)) {
                if let Some(oid_der) = derw::oid(oid) {
                    let algorithm = derw::sequence(&[&oid_der]);
                    facts.spki = Some(derw::sequence(&[&algorithm, &derw::bit_string(point)]));
                }
            }
        }
    }
    members.is_empty().then_some(facts)
}

/// A PKCS #1 `RSAPrivateKey` (PEM label `RSA PRIVATE KEY`).
#[must_use]
pub fn read_pkcs1_private(der: &[u8], depth: u32) -> Option<KeyFacts> {
    let (bits, spki) = rsa_private(der, depth)?;
    let mut facts = KeyFacts::new(
        AlgorithmSpec::new(Family::Rsa).bits(bits),
        Basis::Read,
        Some(OID_RSA),
    );
    facts.spki = Some(spki);
    Some(facts)
}

/// A PKCS #1 `RSAPublicKey` (PEM label `RSA PUBLIC KEY`).
#[must_use]
pub fn read_pkcs1_public(der: &[u8], depth: u32) -> Option<KeyFacts> {
    let (bits, spki) = rsa_public(der, depth)?;
    let mut facts = KeyFacts::new(
        AlgorithmSpec::new(Family::Rsa).bits(bits),
        Basis::Read,
        Some(OID_RSA),
    );
    facts.spki = Some(spki);
    Some(facts)
}

struct Sec1<'a> {
    parameters: Option<Tlv<'a>>,
    public_point: Option<Vec<u8>>,
}

/// The public parts of a SEC 1 `ECPrivateKey`.
fn sec1_private(der: &[u8], depth: u32) -> Option<Sec1<'_>> {
    let mut members = key_sequence(der, depth)?;
    if members.take(tag::INTEGER)?.uint()? != 1 {
        return None;
    }
    let private = members.take(tag::OCTET_STRING)?;
    if private.content.is_empty() || private.content.len() > 132 {
        return None;
    }
    let parameters = members
        .take_context(0)
        .and_then(|wrapper| wrapper.children().next());
    let public_point = members
        .take_context(1)
        .and_then(|wrapper| wrapper.children().take(tag::BIT_STRING))
        .and_then(|bits| bits.bit_string());
    if !members.is_empty() {
        return None;
    }
    Some(Sec1 {
        parameters,
        public_point,
    })
}

/// A SEC 1 `ECPrivateKey` (PEM label `EC PRIVATE KEY`).
#[must_use]
pub fn read_sec1_private(der: &[u8], depth: u32) -> Option<KeyFacts> {
    let sec1 = sec1_private(der, depth)?;
    let (spec, basis) = ec_spec(Family::Ec, sec1.parameters.as_ref());
    let mut facts = KeyFacts::new(spec, basis, Some(OID_EC));
    remark_on_curve(&mut facts, sec1.parameters.as_ref());
    if let (Some(p), Some(point)) = (sec1.parameters.as_ref(), sec1.public_point.as_ref()) {
        facts.spki = Some(ec_spki(p.raw, point));
        check_point(&mut facts, point);
    }
    Some(facts)
}

/// OpenSSL's traditional DSA private key (PEM label `DSA PRIVATE KEY`):
/// `SEQUENCE { 0, p, q, g, y, x }`.
#[must_use]
pub fn read_dsa_private(der: &[u8], depth: u32) -> Option<KeyFacts> {
    let mut members = key_sequence(der, depth)?;
    if members.take(tag::INTEGER)?.uint()? != 0 {
        return None;
    }
    let p = members.take(tag::INTEGER)?;
    let mut more = 0;
    while members.take(tag::INTEGER).is_some() {
        more += 1;
    }
    if more != 4 || !members.is_empty() {
        return None;
    }
    Some(KeyFacts::new(
        AlgorithmSpec::new(Family::Dsa).bits(p.uint_bits()?),
        Basis::Read,
        Some("1.2.840.10040.4.1"),
    ))
}

/// The least size of q, the order of a subgroup, that is taken for one: a
/// smaller number in its place is something else.
const LEAST_ORDER_BITS: u32 = 64;

/// The sizes of p and q when they and g can be the parameters of a subgroup.
/// q divides p - 1. It is much smaller than p, or p is a safe prime and q is
/// half of p - 1. Another size says that the numbers stand in another order.
fn subgroup_sizes(p: &Tlv<'_>, q: &Tlv<'_>, g: &Tlv<'_>) -> Option<(u32, u32)> {
    let (p, q, g) = (p.uint_bits()?, q.uint_bits()?, g.uint_bits()?);
    let small = q <= p / 2;
    let safe = p.checked_sub(1) == Some(q);
    (q >= LEAST_ORDER_BITS && (small || safe) && g <= p).then_some((p, q))
}

/// DSA parameters (PEM label `DSA PARAMETERS`): the sizes of p and q. RFC
/// 3279, section 2.3.2: `Dss-Parms ::= SEQUENCE { p, q, g }`.
#[must_use]
pub fn read_dsa_parameters(der: &[u8], depth: u32) -> Option<(u32, u32)> {
    let mut members = key_sequence(der, depth)?;
    let p = members.take(tag::INTEGER)?;
    let q = members.take(tag::INTEGER)?;
    let g = members.take(tag::INTEGER)?;
    if !members.is_empty() {
        return None;
    }
    // DSA has no safe primes: a q of that size is the g of another order.
    subgroup_sizes(&p, &q, &g).filter(|(p, q)| *q <= p / 2)
}

/// Diffie-Hellman parameters of X9.42 (PEM label `X9.42 DH PARAMETERS`): the
/// sizes of p and q. RFC 3279, section 2.3.3: `DomainParameters ::= SEQUENCE {
/// p, g, q, j OPTIONAL, validationParms OPTIONAL }`.
#[must_use]
pub fn read_x942_parameters(der: &[u8], depth: u32) -> Option<(u32, u32)> {
    let mut members = key_sequence(der, depth)?;
    let p = members.take(tag::INTEGER)?;
    let g = members.take(tag::INTEGER)?;
    let q = members.take(tag::INTEGER)?;
    subgroup_sizes(&p, &q, &g)
}

/// Diffie-Hellman parameters of PKCS #3 (PEM label `DH PARAMETERS`): the size
/// of the prime. The order of the subgroup does not stand in them.
#[must_use]
pub fn read_dh_parameters(der: &[u8], depth: u32) -> Option<u32> {
    let mut members = key_sequence(der, depth)?;
    let bits = members.take(tag::INTEGER)?.uint_bits()?;
    members.take(tag::INTEGER)?;
    if bits < 16 {
        return None;
    }
    Some(bits)
}

/// The well-known group that Diffie-Hellman parameters write out by their
/// numbers. The prime and the generator stand first in both forms.
#[must_use]
pub fn known_dh_group(der: &[u8], depth: u32) -> Option<AlgorithmSpec> {
    dh_group(key_sequence(der, depth)?)
}

/// The well-known group in the numbers of Diffie-Hellman parameters. A third
/// number is the order q in X9.42. In PKCS #3 it is the length of a private
/// value, which is far too small for an order.
fn dh_group(mut members: ber::Reader<'_>) -> Option<AlgorithmSpec> {
    let p = members.take(tag::INTEGER)?;
    let g = members.take(tag::INTEGER);
    let q = members.take(tag::INTEGER).filter(is_an_order);
    modp::by_numbers(
        p.content,
        g.as_ref().map(|g| g.content),
        q.as_ref().map(|q| q.content),
    )
}

fn is_an_order(number: &Tlv<'_>) -> bool {
    number.uint_bits().is_some_and(|b| b >= LEAST_ORDER_BITS)
}

/// The least prime that is taken for one of Diffie-Hellman in a file that
/// does not say what its numbers are. A signature of (EC)DSA is two smaller
/// numbers, or two of the size of P-521.
const LEAST_PRIME_BITS: u32 = 512;

/// Diffie-Hellman parameters in a file that does not say what its numbers
/// are: the sizes of p and, in X9.42, of q. The forms are `SEQUENCE { p, g,
/// privateValueLength OPTIONAL }` of PKCS #3, and the one of X9.42
/// ([`read_x942_parameters`]). Nothing else may stand in them, and p must be
/// the prime of a known group, or with `any_prime` any prime: this tells them
/// from the modulus of an RSA key.
#[must_use]
pub fn bare_dh_parameters(der: &[u8], depth: u32, any_prime: bool) -> Option<(u32, Option<u32>)> {
    let mut members = key_sequence(der, depth)?;
    let p = members.take(tag::INTEGER)?;
    let g = members.take(tag::INTEGER)?;
    if g.uint() == Some(USUAL_EXPONENT) {
        return None;
    }
    let mut order = None;
    if let Some(third) = members.take(tag::INTEGER) {
        if is_an_order(&third) {
            order = Some(subgroup_sizes(&p, &third, &g)?.1);
            members.take(tag::INTEGER);
            members.take(tag::SEQUENCE);
        } else if third.uint()? > u64::from(p.uint_bits()?) {
            return None;
        }
    }
    let bits = p.uint_bits()?;
    if !members.is_empty() || bits < LEAST_PRIME_BITS || g.uint_bits()? < 2 || !is_below(&g, &p) {
        return None;
    }
    // Primes of 512 bits were used for Diffie-Hellman, primes of the sizes from
    // there to the order of P-521 were not.
    if bits > LEAST_PRIME_BITS && is_a_signature(&p, &g) {
        return None;
    }
    let known = modp::by_prime(p.content).is_some();
    (known || any_prime && prime::is_probable(p.content) == Some(true)).then_some((bits, order))
}

/// Elliptic-curve parameters (PEM label `EC PARAMETERS`).
#[must_use]
pub fn read_ec_parameters(der: &[u8], depth: u32) -> Option<(AlgorithmSpec, Basis)> {
    let (element, _) = ber::parse(der, depth)?;
    if !element.is(tag::OID) && !element.is(tag::SEQUENCE) {
        return None;
    }
    Some(ec_spec(Family::Ec, Some(&element)))
}

/// The key size of RC2 from its "version" parameter (RFC 8018, appendix
/// B.2.3).
fn rc2_bits(version: u64) -> u32 {
    match version {
        160 => 40,
        120 => 64,
        58 => 128,
        v if v >= 256 => u32::try_from(v).unwrap_or(0),
        _ => 0,
    }
}

/// The cipher of a content- or key-encryption `AlgorithmIdentifier`.
#[must_use]
pub fn cipher_from_identifier(alg: &AlgorithmIdentifier<'_>) -> Option<AlgorithmSpec> {
    let mut spec = oids::cipher(&alg.oid)?;
    if spec.family == Family::Rc2 && spec.key_bits.is_none() {
        // RC2-CBC-Parameter ::= SEQUENCE { version INTEGER, iv OCTET STRING }
        let version = alg
            .parameters
            .as_ref()
            .filter(|p| p.is(tag::SEQUENCE))
            .and_then(|p| p.children().take(tag::INTEGER))
            .and_then(|v| v.uint());
        if let Some(bits) = version.map(rc2_bits).filter(|b| *b > 0) {
            spec.key_bits = Some(bits);
        }
    }
    Some(spec)
}

/// The parameters of RSA-PSS and of RSA-OAEP: `[0]` the hash, `[1]` the mask
/// function, `[2]` the length of the salt or the source of the label, `[3]`
/// the trailer of RSA-PSS (RFC 4055, sections 3.1 and 4.1).
///
/// A field that is left out has its default, but only where all of the
/// parameters were read: what could not be read may be that field.
struct RsaParameters {
    scheme: RsaScheme,
    /// The hash, or what is known of one that is not known
    hash: std::result::Result<HashAlg, String>,
    /// The mask function in words
    mask: std::result::Result<String, String>,
    /// RSA-PSS: the length of the salt in bytes. `None` when it was not read
    salt: Option<u64>,
    /// RSA-PSS: the trailer. `None` when it was not read
    trailer: Option<u64>,
    /// RSA-OAEP: the length of the label in bytes. `None` when it was not read
    label: Option<usize>,
    /// Whether all fields were read
    whole: bool,
}

/// The hash in a `HashAlgorithm`, or in the parameters of MGF1.
fn hash_identifier(element: Option<Tlv<'_>>) -> std::result::Result<HashAlg, String> {
    let alg = element
        .and_then(|v| ber::algorithm_identifier(&v))
        .ok_or_else(|| "identifier not read".to_string())?;
    oids::hash(&alg.oid).ok_or_else(|| format!("OID {}", alg.oid))
}

/// The one element in the wrapper of a field.
fn only_child<'a>(wrapper: &Tlv<'a>) -> Option<Tlv<'a>> {
    let mut values = wrapper.children();
    let value = values.next()?;
    (values.is_empty() && !values.failed()).then_some(value)
}

/// The mask function: MGF1 with a hash, or SHAKE as it is.
fn mask_function(wrapper: &Tlv<'_>) -> std::result::Result<String, String> {
    let alg = only_child(wrapper)
        .and_then(|v| ber::algorithm_identifier(&v))
        .ok_or_else(|| "mask function that cannot be read".to_string())?;
    if alg.oid == OID_MGF1 {
        return match hash_identifier(alg.parameters) {
            Ok(hash) => Ok(format!("MGF1 with {}", hash.name())),
            Err(why) => Err(format!("mask function MGF1 with a hash (hash {why})")),
        };
    }
    match oids::hash(&alg.oid) {
        Some(hash @ (HashAlg::Shake128 | HashAlg::Shake256)) => Ok(hash.name().to_string()),
        _ => Err(format!(
            "mask function with the object identifier {}",
            alg.oid
        )),
    }
}

impl RsaParameters {
    /// `None` when there are no parameters of this form.
    fn read(alg: &AlgorithmIdentifier<'_>, scheme: RsaScheme) -> Option<Self> {
        let p = alg.parameters.as_ref().filter(|p| p.is(tag::SEQUENCE))?;
        let mut fields = p.children();
        let hash = fields.take_context(0);
        let mask = fields.take_context(1);
        let third = fields.take_context(2);
        let trailer = if scheme == RsaScheme::Pss {
            fields.take_context(3)
        } else {
            None
        };
        let whole = fields.is_empty() && !fields.failed();
        let number = |field: Option<&Tlv<'_>>, default: u64| match field {
            Some(wrapper) => only_child(wrapper)?.uint(),
            None => whole.then_some(default),
        };
        Some(Self {
            scheme,
            hash: match &hash {
                Some(wrapper) => hash_identifier(only_child(wrapper)),
                None if whole => Ok(HashAlg::Sha1),
                None => Err("parameters not read".to_string()),
            },
            mask: match &mask {
                Some(wrapper) => mask_function(wrapper),
                None if whole => Ok("MGF1 with SHA-1".to_string()),
                None => Err("mask function that cannot be read".to_string()),
            },
            salt: number(third.as_ref(), 20),
            trailer: number(trailer.as_ref(), 1),
            label: match &third {
                // PSourceAlgorithm: id-pSpecified with the label.
                Some(wrapper) => only_child(wrapper)
                    .and_then(|v| ber::algorithm_identifier(&v))
                    .filter(|source| source.oid == OID_LABEL)
                    .and_then(|source| Some(source.parameters?.octet_string()?.len())),
                None => whole.then_some(0),
            },
            whole,
        })
    }

    /// What the parameters say beside the hash, as properties. The label is not shown, only its length.
    fn notes(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        let mut say = |name: &str, value: String| out.push((name.to_string(), value));
        match (&self.mask, self.scheme) {
            (Ok(mask), RsaScheme::Pss) => say("signature.pss.maskFunction", mask.clone()),
            (Ok(mask), _) => say("oaep.maskFunction", mask.clone()),
            (Err(why), RsaScheme::Pss) => {
                say("signature.pss.maskFunction.notRecognised", why.clone());
            }
            (Err(why), _) => say("oaep.maskFunction.notRecognised", why.clone()),
        }
        if self.scheme == RsaScheme::Pss {
            match self.salt {
                Some(salt) => say("signature.pss.saltLength", salt.to_string()),
                None => say(
                    "signature.pss.saltLength.notRecognised",
                    "length of a salt that cannot be read".to_string(),
                ),
            }
            if let Some(longest) = self.salt_too_long().and(self.hash.as_ref().ok()) {
                say(
                    "signature.pss.note",
                    format!(
                        "the salt is longer than the hash ({} bytes), which FIPS 186-5, section \
                         5.4 (g), does not approve",
                        longest.output_bits() / 8
                    ),
                );
            }
            match self.trailer {
                Some(1) => {}
                Some(other) => say("signature.pss.trailerField", other.to_string()),
                None => say(
                    "signature.pss.trailerField.notRecognised",
                    "trailer field that cannot be read".to_string(),
                ),
            }
        } else {
            match self.label {
                Some(0) => {}
                Some(bytes) => say("oaep.labelLength", bytes.to_string()),
                None => say(
                    "oaep.labelLength.notRecognised",
                    "source of a label that cannot be read".to_string(),
                ),
            }
        }
        if !self.whole {
            let name = if self.scheme == RsaScheme::Pss {
                "signature.pss.parameters.notRecognised"
            } else {
                "oaep.parameters.notRecognised"
            };
            say(name, "parameters that cannot be read in full".to_string());
        }
        out
    }

    /// The length of a salt that is longer than the output of the hash. FIPS
    /// 186-5, section 5.4 (g): "0 <= sLen <= hLen".
    fn salt_too_long(&self) -> Option<u64> {
        let hash = self.hash.as_ref().ok()?;
        self.salt
            .filter(|salt| *salt > u64::from(hash.output_bits() / 8))
    }

    /// What a key allows: with parameters it signs with these only, and with
    /// a salt of this length or a longer one (RFC 4055, section 3.3).
    fn limits(&self) -> String {
        let mut said = vec![
            match &self.hash {
                Ok(hash) => format!("hash {}", hash.name()),
                Err(_) => "hash not recognised".to_string(),
            },
            match &self.mask {
                Ok(mask) => format!("mask function {mask}"),
                Err(_) => "mask function not recognised".to_string(),
            },
        ];
        if self.scheme == RsaScheme::Pss {
            said.push(match self.salt {
                Some(salt) => format!("salt of at least {salt} bytes"),
                None => "length of the salt not read".to_string(),
            });
            if let Some(other) = self.trailer.filter(|field| *field != 1) {
                said.push(format!("trailer field {other}"));
            }
        } else {
            match self.label {
                Some(0) => {}
                Some(bytes) => said.push(format!("label of {bytes} bytes")),
                None => said.push("label not read".to_string()),
            }
        }
        said.join(", ")
    }
}

/// The limits that the parameters of an RSA-PSS or RSA-OAEP key set. A key
/// without parameters has none (RFC 4055, sections 3.1 and 4.1).
fn remark_on_limits(facts: &mut KeyFacts, alg: &AlgorithmIdentifier<'_>, scheme: RsaScheme) {
    if alg.parameters.is_none() {
        return;
    }
    let name = if scheme == RsaScheme::Pss {
        "key.pss.limits"
    } else {
        "key.oaep.limits"
    };
    let not_read = || {
        (
            format!("{name}.notRecognised"),
            "limits of an RSA key that cannot be read in full".to_string(),
        )
    };
    let Some(read) = RsaParameters::read(alg, scheme) else {
        facts.notes.push(not_read());
        return;
    };
    facts.notes.push((name.to_string(), read.limits()));
    if read
        .notes()
        .iter()
        .any(|(n, _)| n.ends_with(".notRecognised"))
        || read.hash.is_err()
    {
        facts.notes.push(not_read());
    }
}

/// What the parameters of an RSA-PSS signature or of RSA-OAEP say beside the
/// hash, as properties. Empty for every other
/// algorithm, and for parameters that were not read ([`rsa_digest`] says so).
pub(super) fn rsa_notes(alg: &AlgorithmIdentifier<'_>) -> Vec<(String, String)> {
    let scheme = match oids::meaning(&alg.oid) {
        Some(Meaning::RsaPss) => RsaScheme::Pss,
        Some(Meaning::RsaOaep) => RsaScheme::Oaep,
        _ => return Vec::new(),
    };
    RsaParameters::read(alg, scheme).map_or_else(Vec::new, |read| read.notes())
}

/// Add the algorithm of a signature. One entry stands for every signature by
/// this algorithm, so a salt that FIPS 186-5 does not approve is said of the
/// place, and the approval of the entry follows from its places
/// ([`crate::assess::fips::status_of_entry`]).
pub(super) fn emit_signature_algorithm(
    out: &mut Found,
    spec: &AlgorithmSpec,
    alg: &AlgorithmIdentifier<'_>,
    occurrence: &Occurrence,
) -> String {
    let mut place = occurrence.clone();
    if oids::meaning(&alg.oid) == Some(Meaning::RsaPss) {
        let read = RsaParameters::read(alg, RsaScheme::Pss);
        let note = read.and_then(|read| match read.salt {
            None => Some(SALT_NOT_READ.to_string()),
            Some(_) => read
                .salt_too_long()
                .map(|salt| format!("salt of {salt} bytes, {SALT_TOO_LONG}")),
        });
        if let Some(note) = note {
            place.context = Some(match place.context {
                Some(context) => format!("{context}, {note}"),
                None => note,
            });
        }
    }
    emit_algorithm(
        out,
        spec,
        Basis::Read,
        &place,
        &[Function::Sign],
        Some(&alg.oid),
    )
}

/// The hash of RSA-PSS and RSA-OAEP: RFC 4055, sections 3.1 and 4.1. A default
/// applies only when the hash field is absent, and a signature or a wrapped
/// key has to have the parameters. Preserve the RSA warning if its digest is
/// unreadable.
pub(super) fn rsa_digest(alg: &AlgorithmIdentifier<'_>, mut spec: AlgorithmSpec) -> AlgorithmSpec {
    let scheme = spec.rsa_scheme.unwrap_or(RsaScheme::Pss);
    let read = match &alg.parameters {
        None => Err("parameters missing".to_string()),
        Some(_) => RsaParameters::read(alg, scheme)
            .map_or_else(|| Err("parameters not read".to_string()), |read| read.hash),
    };
    match read {
        Ok(digest) => {
            spec.digest = Some(digest);
            spec
        }
        Err(detail) => {
            let mut result = AlgorithmSpec::unknown(format!("{} hash {detail}", spec.name()));
            result.pieces = Some(Box::new(crate::model::Pieces {
                named: vec![spec],
                ..Default::default()
            }));
            result
        }
    }
}

/// The password-based encryption an `AlgorithmIdentifier` describes: PBES2
/// with its key derivation and cipher, or one of the schemes that fix both.
#[must_use]
pub fn read_pbe(alg: &AlgorithmIdentifier<'_>) -> Encryption {
    let mut out = Encryption::default();
    match oids::meaning(&alg.oid) {
        Some(Meaning::Pbe {
            kdf,
            digest,
            cipher,
            bits,
            mode,
        }) => {
            out.kdf = Some(AlgorithmSpec::new(kdf).with_digest(digest));
            out.cipher = Some(AlgorithmSpec::new(cipher).maybe_bits(bits).maybe_mode(mode));
            // PBEParameter ::= SEQUENCE { salt OCTET STRING, iterationCount INTEGER }
            if let Some(p) = alg.parameters.as_ref().filter(|p| p.is(tag::SEQUENCE)) {
                let mut members = p.children();
                let _salt = members.take(tag::OCTET_STRING);
                out.iterations = members.take(tag::INTEGER).and_then(|i| i.uint());
            }
        }
        Some(Meaning::Pbes2) => {
            // PBES2-params ::= SEQUENCE { keyDerivationFunc, encryptionScheme }
            if let Some(p) = alg.parameters.as_ref().filter(|p| p.is(tag::SEQUENCE)) {
                let mut members = p.children();
                if let Some(kdf) = members
                    .take(tag::SEQUENCE)
                    .and_then(|e| ber::algorithm_identifier(&e))
                {
                    read_kdf(&kdf, &mut out);
                }
                if let Some(scheme) = members
                    .take(tag::SEQUENCE)
                    .and_then(|e| ber::algorithm_identifier(&e))
                {
                    match cipher_from_identifier(&scheme) {
                        Some(cipher) => out.cipher = Some(cipher),
                        None => out.unknown_oid = Some(scheme.oid.clone()),
                    }
                }
            }
            if out.kdf.is_none() {
                out.kdf = Some(AlgorithmSpec::unknown("PBES2 key derivation not read"));
            }
            if out.cipher.is_none() && out.unknown_oid.is_none() {
                out.cipher = Some(AlgorithmSpec::unknown("PBES2 cipher not read"));
            }
        }
        _ => out.unknown_oid = Some(alg.oid.clone()),
    }
    out
}

/// A key-derivation `AlgorithmIdentifier`: PBKDF2 or scrypt.
pub(super) fn read_kdf(kdf: &AlgorithmIdentifier<'_>, out: &mut Encryption) {
    let params = kdf.parameters.as_ref().filter(|p| p.is(tag::SEQUENCE));
    match oids::meaning(&kdf.oid) {
        Some(Meaning::Pbkdf2) => {
            // PBKDF2-params ::= SEQUENCE { salt, iterationCount, keyLength
            // OPTIONAL, prf DEFAULT hmacWithSHA1 }
            // The function that the standard gives when the file names none.
            let mut digest = Some(HashAlg::Sha1);
            if let Some(p) = params {
                let mut members = p.children();
                let _salt = members.next();
                out.iterations = members.take(tag::INTEGER).and_then(|i| i.uint());
                let _key_length = members.take(tag::INTEGER);
                if let Some(prf) = members
                    .take(tag::SEQUENCE)
                    .and_then(|e| ber::algorithm_identifier(&e))
                {
                    match oids::meaning(&prf.oid) {
                        Some(Meaning::Hmac(h)) => digest = Some(h),
                        _ => {
                            // The file names a function this tool does not
                            // know. That is not the default: the hash of the
                            // derivation is not known, and it is said.
                            digest = None;
                            out.notes.push(("kdf.prf.oid".to_string(), prf.oid.clone()));
                            out.notes.push((
                                "kdf.prf.notRecognised".to_string(),
                                format!(
                                    "pseudorandom function with the object identifier {}",
                                    prf.oid
                                ),
                            ));
                        }
                    }
                }
            }
            let mut kdf = AlgorithmSpec::new(Family::Pbkdf2);
            kdf.digest = digest;
            out.kdf = Some(kdf);
        }
        Some(Meaning::Scrypt) => {
            // scrypt-params ::= SEQUENCE { salt, costParameter, blockSize,
            // parallelizationParameter, keyLength OPTIONAL }
            if let Some(p) = params {
                let mut members = p.children();
                let _salt = members.take(tag::OCTET_STRING);
                let n = members.take(tag::INTEGER).and_then(|i| i.uint());
                let r = members.take(tag::INTEGER).and_then(|i| i.uint());
                let par = members.take(tag::INTEGER).and_then(|i| i.uint());
                if let Some(n) = n {
                    out.notes.push(("kdf.scrypt.n".to_string(), n.to_string()));
                }
                if let Some(r) = r {
                    out.notes.push(("kdf.scrypt.r".to_string(), r.to_string()));
                }
                if let Some(par) = par {
                    out.notes
                        .push(("kdf.scrypt.p".to_string(), par.to_string()));
                }
            }
            out.kdf = Some(AlgorithmSpec::new(Family::Scrypt));
        }
        _ => {
            out.kdf = Some(AlgorithmSpec::unknown(format!(
                "key derivation algorithm OID {}",
                kdf.oid
            )));
            out.notes.push(("kdf.oid".to_string(), kdf.oid.clone()));
        }
    }
}

/// The property that says how many rounds each key derivation of one entry
/// has, when there are several: `PBKDF2-SHA-256: 200000; PBKDF2-SHA-1: 100`.
pub(crate) const ROUNDS_BY_FUNCTION: &str = "protection.kdf.iterationsByFunction";

/// The name under which that property says the rounds of a function.
pub(crate) fn with_its_rounds(function: &AlgorithmSpec) -> String {
    if function.family == Family::Unknown {
        "not identified".to_string()
    } else {
        function.name()
    }
}

/// The rounds of the key derivations that one entry has. A count belongs to
/// its own function: the fewest rounds are not those of the first function.
#[derive(Debug, Default)]
pub(super) struct Rounds {
    fewest: Option<u64>,
    /// Each function once, in the order of the file, with its fewest rounds
    by_function: Vec<(String, Option<u64>)>,
}

impl Rounds {
    fn fewer(have: Option<u64>, other: Option<u64>) -> Option<u64> {
        have.into_iter().chain(other).min()
    }

    /// Add a function, with its rounds when the file states them.
    pub(super) fn add(&mut self, function: &AlgorithmSpec, rounds: Option<u64>) {
        let name = with_its_rounds(function);
        self.fewest = Self::fewer(self.fewest, rounds);
        match self.by_function.iter_mut().find(|(have, _)| *have == name) {
            Some((_, have)) => *have = Self::fewer(*have, rounds),
            None => self.by_function.push((name, rounds)),
        }
    }

    /// Write the fewest rounds on the entry, and those of each function when
    /// there are several functions.
    pub(super) fn written_on(&self, asset: Asset) -> Asset {
        let Some(fewest) = self.fewest else {
            return asset;
        };
        let asset = asset.with("protection.kdf.iterations", fewest.to_string());
        if self.by_function.len() < 2 {
            return asset;
        }
        let each: Vec<String> = self
            .by_function
            .iter()
            .filter_map(|(name, rounds)| rounds.map(|rounds| format!("{name}: {rounds}")))
            .collect();
        asset.with(ROUNDS_BY_FUNCTION, each.join("; "))
    }
}

/// A PKCS #8 `EncryptedPrivateKeyInfo`: the protection around the key. The
/// key's own type is inside the encryption and is not read.
#[must_use]
pub fn read_encrypted_pkcs8(der: &[u8], depth: u32) -> Option<Encryption> {
    encrypted_key(der, depth, false)
}

/// Only a typed shrouded key bag establishes the format without a known OID.
pub(super) fn encrypted_key(der: &[u8], depth: u32, typed_bag: bool) -> Option<Encryption> {
    let mut members = key_sequence(der, depth)?;
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    let data = members.take(tag::OCTET_STRING)?;
    if data.content.is_empty() || !members.is_empty() {
        return None;
    }
    // Only schemes that are password-based encryption count: without this
    // check any SEQUENCE { SEQUENCE { OID }, OCTET STRING } would pass.
    match oids::meaning(&alg.oid) {
        Some(Meaning::Pbes2) | Some(Meaning::Pbe { .. }) => Some(read_pbe(&alg)),
        _ if typed_bag => Some(read_pbe(&alg)),
        _ => None,
    }
}

/// The protection of a legacy encrypted PEM key (`Proc-Type: 4,ENCRYPTED`
/// with a `DEK-Info` header). The key is derived from the passphrase with
/// one pass of MD5, which is what makes this format weak.
///
/// The header names any cipher of OpenSSL by its short name
/// (`PEM_ASN1_write_bio` in `crypto/pem/pem_lib.c`): the reader of names knows
/// them, so that a lock with RC2 of 40 bits is called weak here as well.
#[must_use]
pub fn read_dek_info(dek_info: &str) -> Encryption {
    let name = dek_info
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .to_ascii_uppercase();
    let cipher = names::parse(&name)
        .filter(|spec| spec.class() == Class::Symmetric)
        .map(|spec| match (spec.family, spec.key_bits) {
            // The only key size of SEED (RFC 4269).
            (Family::Seed, None) => spec.bits(128),
            // Two keys in EDE, three in EDE3: `crypto/objects/objects.txt` of
            // OpenSSL, "des-ede" and "des-ede3".
            (Family::TripleDes, None) if name.contains("EDE3") => spec.bits(168),
            (Family::TripleDes, None) if name.contains("EDE") => spec.bits(112),
            _ => spec,
        });
    let mut out = Encryption {
        kdf: Some(AlgorithmSpec::new(Family::EvpBytesToKey).with_digest(HashAlg::Md5)),
        iterations: Some(1),
        ..Encryption::default()
    };
    out.cipher = Some(cipher.unwrap_or_else(|| {
        AlgorithmSpec::unknown(if name.is_empty() {
            "legacy PEM cipher, not stated: the header DEK-Info is missing".to_string()
        } else {
            let shown = withheld::name_only(&name).unwrap_or(withheld::NOT_SHOWN);
            format!("legacy PEM cipher {shown}")
        })
    }));
    out
}

/// A mark that is the same for the same secret material within one run of
/// the program, and that nobody can compute outside it: a keyed hash under
/// keys the standard library draws at random for this process. It is kept
/// in memory to recognise one secret in several places. It is never written
/// to an output, and no output is derived from it.
fn equality_mark(material: &[u8]) -> SecretMark {
    use std::collections::hash_map::RandomState;
    use std::hash::{BuildHasher, Hasher};
    use std::sync::OnceLock;
    static KEYS: OnceLock<(RandomState, RandomState)> = OnceLock::new();
    let (first, second) = KEYS.get_or_init(|| (RandomState::new(), RandomState::new()));
    let half = |state: &RandomState| {
        let mut hasher = state.build_hasher();
        hasher.write(material);
        hasher.finish()
    };
    SecretMark::new((u128::from(half(first)) << 64) | u128::from(half(second)))
}

/// The mark of the DER structure at the start of `data`, for
/// [`Found::mark_read`]: what stands behind it is no part of it. The structure
/// may be a private key, so this is a mark that stays in memory.
#[must_use]
pub fn structure_mark(data: &[u8]) -> Option<SecretMark> {
    let (_, rest) = ber::parse(data, 64)?;
    let own = data.get(..data.len().checked_sub(rest.len())?)?;
    Some(equality_mark(own))
}

/// The identifier of secret material that has no public part to take an
/// identifier from (a symmetric key, a pre-shared key, a private key whose
/// public part was not read, a set of password hashes), and the mark to give
/// its asset ([`Asset::holding_secret`]).
///
/// The identifier is derived from the place where the material was found,
/// and never from the material. A hash of a secret can be tested against
/// guesses by anyone who holds the CBOM, and a secret that a person chose
/// (a JSON Web Key holding a password) does not stand that. So no part of
/// an output is a function of secret material alone.
///
/// Material found twice at one place of one file is one asset. Different
/// material at one place gets a number, in the order it is found: the keys of
/// a keystore all lie at the place of its file, and two blocks can stand in
/// one line. The note of a place is no part of it. It counts the keys, and
/// says of a private key how it is kept.
#[must_use]
pub fn secret_ref(
    out: &mut Found,
    kind: &str,
    occurrence: &Occurrence,
    material: &[u8],
) -> (String, SecretMark) {
    let mark = equality_mark(material);
    let mut place = b"qnsqy-cbom place of secret material v1\0".to_vec();
    place.extend_from_slice(kind.as_bytes());
    place.push(0);
    place.extend_from_slice(occurrence.location.as_bytes());
    place.push(0);
    place.extend_from_slice(&u64::from(occurrence.line.unwrap_or(0)).to_be_bytes());
    place.extend_from_slice(&occurrence.offset.unwrap_or(0).to_be_bytes());
    place.extend_from_slice(occurrence.symbol.as_deref().unwrap_or("").as_bytes());
    place.push(0);
    let number = out.number_at_its_place(&place, mark);
    place.extend_from_slice(&number.to_be_bytes());
    (format!("crypto/{kind}/{}", public_id(&place)), mark)
}

/// The first 32 hexadecimal characters of the SHA-256 of public data.
#[must_use]
pub fn public_id(data: &[u8]) -> String {
    let hex = sha256_hex(data);
    hex.get(..32).unwrap_or(&hex).to_string()
}

/// The identifier of a thing that nothing but its place tells from another
/// one: `words` say what it is and where it lies. The first one has the
/// identifier of its words, and each one after it a number as well: two
/// messages in one file are two messages.
pub fn id_by_place(out: &mut Found, words: &str) -> String {
    match out.count_before(words) {
        0 => public_id(words.as_bytes()),
        before => public_id(format!("{words}\0{before}").as_bytes()),
    }
}

/// The name of a key asset: the algorithm and what it is, or for a key whose
/// type was not identified, what it is and why.
fn key_name(spec: &AlgorithmSpec, what: &str) -> String {
    match (spec.family, spec.label.as_deref()) {
        (Family::Unknown, Some(reason)) => format!("{what} ({reason})"),
        (Family::Unknown, None) => format!("{what} (type not identified)"),
        _ => format!("{} {what}", spec.name()),
    }
}

/// A cipher as a file states it, where a damaged or a made-up file may state
/// any number as the size of its key. AES with a key of 1020 bits does not
/// exist: such an entry is not identified, and it never takes the verdict of
/// the cipher. What the cipher gives without its key size stays with it. The
/// key of Triple DES is stored with its parity bits, 24 bytes for 168 bits
/// and 16 bytes for 112.
fn with_a_key_size_it_has(spec: &AlgorithmSpec) -> AlgorithmSpec {
    let mut spec = spec.clone();
    if spec.family == Family::TripleDes {
        spec.key_bits = match spec.key_bits {
            Some(192) => Some(168),
            Some(128) => Some(112),
            other => other,
        };
    }
    let Some(bits) = spec.key_bits.filter(|bits| {
        names::has_key_sizes(spec.family) && !names::cipher_key_size(spec.family, *bits)
    }) else {
        return spec;
    };
    spec.key_bits = None;
    let mut unknown = AlgorithmSpec::unknown(format!(
        "{} with a key of {bits} bits, a size it does not have",
        spec.name()
    ));
    unknown.pieces = Some(Box::new(crate::model::Pieces {
        named: vec![spec],
        ..crate::model::Pieces::default()
    }));
    unknown
}

/// Add the algorithm of a key to the result and return its identifier.
pub fn emit_algorithm(
    out: &mut Found,
    spec: &AlgorithmSpec,
    basis: Basis,
    occurrence: &Occurrence,
    functions: &[Function],
    oid: Option<&str>,
) -> String {
    let spec = with_a_key_size_it_has(spec).used_for(functions);
    let mut asset = Asset::algorithm(spec, basis, occurrence.clone());
    if let AssetKind::Algorithm(a) = &mut asset.kind {
        a.functions.extend(functions.iter().copied());
        a.oid = oid.map(str::to_string);
    }
    #[cfg(test)]
    crate::ingest::must_read_back(&asset);
    out.add(asset)
}

/// Add a public key to the result and return its identifier.
///
/// The identifier is derived from the encoded public key, so the same key
/// found in a certificate, in a key file and beside its private key is one
/// asset.
pub fn emit_public_key(
    out: &mut Found,
    facts: &KeyFacts,
    format: &str,
    occurrence: &Occurrence,
) -> String {
    let exponent = refused_exponent(facts);
    let algorithm = emit_algorithm(
        out,
        &facts.spec,
        facts.basis,
        &with_exponent(occurrence, exponent.as_deref()),
        &[],
        facts.oid_of_use().as_deref(),
    );
    let (id, fingerprint) = match facts.identity() {
        Some(spki) => (
            public_id(spki),
            Some(Fingerprint {
                alg: "SHA-256",
                hex: sha256_hex(spki),
            }),
        ),
        // No encoded public key: the place stands in for the content.
        None => (
            id_by_place(out, &format!("public key at {}", occurrence.location)),
            None,
        ),
    };
    let bom_ref = format!("crypto/public-key/{id}");
    let mut material = MaterialAsset::new(MaterialType::PublicKey);
    material.format = Some(format.to_string());
    material.size_bits = facts.size_bits();
    material.algorithm = Some(algorithm.clone());
    material.id = fingerprint.as_ref().map(|f| format!("SHA256:{}", f.hex));
    material.fingerprint = fingerprint;
    material.related.push(Related::new("algorithm", &algorithm));
    let mut asset = Asset::new(
        bom_ref.clone(),
        key_name(&facts.spec, "public key"),
        AssetKind::Material(Box::new(material)),
        facts.basis,
        occurrence.clone(),
    );
    for (name, value) in &facts.notes {
        asset.properties.insert(name.clone(), value.clone());
    }
    if let Some(exponent) = exponent {
        asset = asset.with(EXPONENT, exponent);
    }
    out.add(asset);
    out.uses(&bom_ref, &algorithm);
    bom_ref
}

/// Add a signature to the result and return its identifier. `what` names it,
/// as in `SSH signature`. Its bytes are not read, so its place stands in for
/// them.
pub(super) fn emit_signature(
    out: &mut Found,
    (spec, oid): (&AlgorithmSpec, Option<&str>),
    (what, format): (&str, &str),
    occurrence: &Occurrence,
) -> String {
    let basis = match spec.family {
        Family::Unknown => Basis::Assumed,
        _ => Basis::Read,
    };
    let algorithm = emit_algorithm(out, spec, basis, occurrence, &[Function::Sign], oid);
    let mut material = MaterialAsset::new(MaterialType::Signature);
    material.format = Some(format.to_string());
    material.algorithm = Some(algorithm.clone());
    material.related.push(Related::new("algorithm", &algorithm));
    let words = format!(
        "{what} at {} {} {}",
        occurrence.location,
        occurrence.line.unwrap_or(0),
        occurrence.offset.unwrap_or(0)
    );
    let bom_ref = format!("crypto/signature/{}", id_by_place(out, &words));
    let asset = Asset::new(
        bom_ref.clone(),
        format!("{what} ({})", spec.name()),
        AssetKind::Material(Box::new(material)),
        basis,
        occurrence.clone(),
    );
    out.add(asset.with("kind", "signature"));
    out.uses(&bom_ref, &algorithm);
    bom_ref
}

/// Add the hash of the data under a signature, which the signature states
/// beside its own algorithm.
pub(super) fn emit_hash_under(
    out: &mut Found,
    signature: &str,
    (hash, oid): (&AlgorithmSpec, Option<&str>),
    occurrence: &Occurrence,
) {
    let basis = match hash.family {
        Family::Unknown => Basis::Assumed,
        _ => Basis::Read,
    };
    let hash = emit_algorithm(out, hash, basis, occurrence, &[Function::Digest], oid);
    out.uses(signature, &hash);
}

/// What the note of a place says of a private key that lies there in the
/// clear.
pub(crate) const NOT_ENCRYPTED: &str = "not encrypted";

/// The place of a private key with how the key is kept there: a copy of the
/// same key in another file may be kept in another way.
fn with_how_it_is_kept(occurrence: &Occurrence, how: Option<&str>) -> Occurrence {
    let mut place = occurrence.clone();
    if let Some(how) = how {
        place.context = Some(match place.context.take() {
            Some(note) => format!("{note}, {how}"),
            None => how.to_string(),
        });
    }
    place
}

/// Add a private key to the result and return its identifier.
///
/// `stored` is the encoded key as it lies in the file. It is never written
/// anywhere, and no identifier is derived from it: when neither the public
/// key nor a public name of the key is known, the identifier is that of the
/// place, and `stored` only tells whether two such keys are the same.
pub fn emit_private_key(
    out: &mut Found,
    facts: &KeyFacts,
    format: &str,
    protection: KeyProtection<'_>,
    stored: &[u8],
    occurrence: &Occurrence,
) -> String {
    let exponent = refused_exponent(facts);
    let algorithm = emit_algorithm(
        out,
        &facts.spec,
        facts.basis,
        &with_exponent(occurrence, exponent.as_deref()),
        &[],
        facts.oid_of_use().as_deref(),
    );
    // With a known public key the private key takes its identifier from it,
    // so two copies of one key in two formats are one asset. Without one
    // the identifier comes from the place of the key, never from the key.
    let (bom_ref, mark) = match facts.identity().or(facts.public_name.as_deref()) {
        Some(public) => (format!("crypto/private-key/{}", public_id(public)), None),
        None => {
            let (reference, mark) = secret_ref(out, "private-key", occurrence, stored);
            (reference, Some(mark))
        }
    };
    let mut material = MaterialAsset::new(MaterialType::PrivateKey);
    material.format = Some(format.to_string());
    material.size_bits = facts.size_bits();
    material.algorithm = Some(algorithm.clone());
    material.related.push(Related::new("algorithm", &algorithm));
    let mut properties: Vec<(String, String)> = facts.notes.clone();
    properties.extend(exponent.map(|exponent| (EXPONENT.to_string(), exponent)));
    let mut kept: Option<String> = None;
    match protection {
        KeyProtection::Clear => {
            kept = Some(NOT_ENCRYPTED.to_string());
            material.secured_by = Some(Protection {
                mechanism: "None".to_string(),
                algorithm: None,
            });
            properties.push(("protection".to_string(), "none".to_string()));
        }
        KeyProtection::NotRead => {
            // Nothing is claimed about a format that was not read.
            properties.push(("protection".to_string(), "not read".to_string()));
        }
        KeyProtection::Password(enc) => {
            // A scheme that was not understood is an algorithm that was not
            // identified. It is listed as one, so that the assessment and a
            // policy see it, and not only as an identifier among the facts.
            let cipher = enc.cipher.clone().or_else(|| enc.unidentified_scheme());
            // Of a function that repeats a hash the rounds too: other ones
            // state a cost there.
            let repeats = enc.kdf.as_ref().is_some_and(|kdf| {
                matches!(
                    kdf.family,
                    Family::Pbkdf2 | Family::Pbkdf1 | Family::Pkcs12Kdf
                )
            });
            let rounds = enc.iterations.filter(|_| repeats).map(|rounds| {
                let word = if rounds == 1 {
                    "iteration"
                } else {
                    "iterations"
                };
                format!("{rounds} {word}")
            });
            let named: Vec<String> = [&cipher, &enc.kdf]
                .into_iter()
                .flatten()
                .map(AlgorithmSpec::name)
                .chain(rounds)
                .collect();
            kept = Some(if named.is_empty() {
                "encrypted".to_string()
            } else {
                format!("encrypted ({})", named.join(", "))
            });
            let cipher_ref = cipher.as_ref().map(|c| {
                emit_algorithm(out, c, Basis::Read, occurrence, &[Function::Encrypt], None)
            });
            let kdf_ref = enc.kdf.as_ref().map(|k| {
                emit_algorithm(
                    out,
                    k,
                    Basis::Read,
                    occurrence,
                    &[Function::Keyderive],
                    None,
                )
            });
            material.secured_by = Some(Protection {
                mechanism: "Software".to_string(),
                algorithm: cipher_ref.clone(),
            });
            if let Some(k) = &kdf_ref {
                material.related.push(Related::new("keyDerivation", k));
            }
            properties.push(("protection".to_string(), "password".to_string()));
            if let Some(n) = enc.iterations {
                properties.push(("protection.kdf.iterations".to_string(), n.to_string()));
            }
            if let Some(oid) = &enc.unknown_oid {
                properties.push(("protection.scheme.oid".to_string(), oid.clone()));
            }
            properties.extend(
                enc.notes
                    .iter()
                    .map(|(n, v)| (format!("protection.{n}"), v.clone())),
            );
        }
    }
    if let Some(public_encoding) = facts.identity() {
        // The public half, as an asset of its own, so that a certificate
        // with the same key points at the same asset.
        let public = emit_public_key(out, facts, format, occurrence);
        material.related.push(Related::new("publicKey", &public));
        properties.push(("publicKey.sha256".to_string(), sha256_hex(public_encoding)));
    }
    let references: Vec<String> = material
        .related
        .iter()
        .map(|r| r.reference.clone())
        .chain(
            material
                .secured_by
                .iter()
                .filter_map(|p| p.algorithm.clone()),
        )
        .collect();
    let mut asset = Asset::new(
        bom_ref.clone(),
        key_name(&facts.spec, "private key"),
        AssetKind::Material(Box::new(material)),
        facts.basis,
        with_how_it_is_kept(occurrence, kept.as_deref()),
    );
    for (name, value) in properties {
        asset.properties.insert(name, value);
    }
    if let Some(mark) = mark {
        asset = asset.holding_secret(mark);
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
    bom_ref
}

/// Add a private key whose type is hidden by its encryption.
pub fn emit_encrypted_private_key(
    out: &mut Found,
    family_hint: Option<AlgorithmSpec>,
    format: &str,
    protection: &Encryption,
    stored: &[u8],
    occurrence: &Occurrence,
) -> String {
    let (spec, basis) = match family_hint {
        Some(spec) => (spec, Basis::FamilyOnly),
        None => (
            AlgorithmSpec::unknown("encrypted key, type not read"),
            Basis::Assumed,
        ),
    };
    let facts = KeyFacts::new(spec, basis, None);
    emit_private_key(
        out,
        &facts,
        format,
        KeyProtection::Password(protection),
        stored,
        occurrence,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The parameters of P-256 as `openssl ecparam -param_enc explicit`
    /// writes them: public numbers, no key.
    const WRITTEN_P256: &str = "MIH3AgEBMCwGByqGSM49AQECIQD/////AAAAAQAAAAAAAAAAAAAAAP////\
        ///////////zBbBCD/////AAAAAQAAAAAAAAAAAAAAAP///////////////AQgWsY12Ko6k+ez671VdpiGvGUd\
        BrDMU7D2O848PifSYEsDFQDEnTYIhucEk2pmeOETnSa3gZ9+kARBBGsX0fLhLEJH+Lzm5WOkQPJ3A32BLeszo\
        PShOUXYmMKWT+NC4v4af5uO5+tKfA+eFivOM1drMV7Oy7ZAaDe/UfUCIQD/////AAAAAP//////////vOb6ra\
        cXnoTzucrC/GMlUQIBAQ==";

    const MGF1: &str = super::OID_MGF1;
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const SHA384: &str = "2.16.840.1.101.3.4.2.2";

    fn identifier(oid: &str, parameters: &[u8]) -> Vec<u8> {
        derw::sequence(&[&derw::oid(oid).unwrap(), parameters])
    }

    /// A field with its explicit tag.
    fn field(number: u8, content: &[u8]) -> Vec<u8> {
        derw::element(0xa0 | number, content)
    }

    fn number(bytes: &[u8]) -> Vec<u8> {
        derw::element(0x02, bytes)
    }

    fn notes_of(oid: &str, fields: &[Vec<u8>]) -> (String, Vec<(String, String)>) {
        let der = identifier(oid, &derw::sequence(&[&fields.concat()]));
        let alg = ber::algorithm_identifier(&ber::parse(&der, 16).unwrap().0).unwrap();
        let scheme = if oid == RSA_PSS {
            RsaScheme::Pss
        } else {
            RsaScheme::Oaep
        };
        let spec = rsa_digest(&alg, AlgorithmSpec::new(Family::Rsa).scheme(scheme));
        (spec.name(), rsa_notes(&alg))
    }

    const RSA_PSS: &str = "1.2.840.113549.1.1.10";
    const RSA_OAEP: &str = "1.2.840.113549.1.1.7";

    fn said(scheme: &str, list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter()
            .map(|(name, value)| (format!("{scheme}.{name}"), (*value).to_string()))
            .collect()
    }

    #[test]
    fn the_parameters_of_rsa_pss_are_read_in_full() {
        let hash = field(0, &identifier(SHA256, &[]));
        let mask = |oid: &str| field(1, &identifier(MGF1, &identifier(oid, &[])));
        let salt = |bytes: &[u8]| field(2, &number(bytes));
        let by_default = said(
            "signature.pss",
            &[("maskFunction", "MGF1 with SHA-1"), ("saltLength", "20")],
        );
        assert_eq!(
            notes_of(RSA_PSS, &[]),
            ("RSA-PSS-SHA-1".into(), by_default.clone())
        );
        // The defaults written out are the same facts.
        let sha1 = "1.3.14.3.2.26";
        let written = [
            field(0, &identifier(sha1, &[])),
            mask(sha1),
            salt(&[20]),
            field(3, &number(&[1])),
        ];
        assert_eq!(
            notes_of(RSA_PSS, &written),
            ("RSA-PSS-SHA-1".into(), by_default.clone())
        );
        assert_eq!(
            notes_of(RSA_PSS, std::slice::from_ref(&hash)),
            ("RSA-PSS-SHA-256".into(), by_default)
        );
        assert_eq!(
            notes_of(RSA_PSS, &[hash.clone(), mask(SHA384), salt(&[32])]).1,
            said(
                "signature.pss",
                &[("maskFunction", "MGF1 with SHA-384"), ("saltLength", "32")]
            )
        );
        // No salt is allowed, and one of 33 bytes is too long for SHA-256.
        assert_eq!(
            notes_of(RSA_PSS, &[hash.clone(), mask(SHA256), salt(&[0])]).1,
            said(
                "signature.pss",
                &[("maskFunction", "MGF1 with SHA-256"), ("saltLength", "0")]
            )
        );
        assert_eq!(
            notes_of(RSA_PSS, &[hash.clone(), mask(SHA256), salt(&[33])]).1[2],
            (
                "signature.pss.note".to_string(),
                "the salt is longer than the hash (32 bytes), which FIPS 186-5, section 5.4 \
                 (g), does not approve"
                    .to_string()
            )
        );
        // SHAKE as it is, and another trailer.
        let shake = field(1, &identifier("2.16.840.1.101.3.4.2.12", &[]));
        assert_eq!(
            notes_of(
                RSA_PSS,
                &[hash.clone(), shake, salt(&[32]), field(3, &number(&[2]))]
            )
            .1,
            said(
                "signature.pss",
                &[
                    ("maskFunction", "SHAKE256"),
                    ("saltLength", "32"),
                    ("trailerField", "2")
                ]
            )
        );
    }

    #[test]
    fn what_is_not_known_in_rsa_parameters_is_said_and_not_guessed() {
        let hash = field(0, &identifier(SHA256, &[]));
        let (_, notes) = notes_of(
            RSA_PSS,
            &[hash.clone(), field(1, &identifier("1.2.3.99", &[]))],
        );
        assert_eq!(
            notes[0],
            (
                "signature.pss.maskFunction.notRecognised".to_string(),
                "mask function with the object identifier 1.2.3.99".to_string()
            )
        );
        let odd = field(1, &identifier(MGF1, &identifier("1.2.3.98", &[])));
        let (_, notes) = notes_of(RSA_PSS, &[hash.clone(), odd]);
        assert_eq!(
            notes[0].1,
            "mask function MGF1 with a hash (hash OID 1.2.3.98)"
        );
        // A negative salt, one of nine bytes, and one with something behind.
        for salt in [
            number(&[0xff]),
            number(&[1; 9]),
            [number(&[20]), number(&[1])].concat(),
        ] {
            let (name, notes) = notes_of(RSA_PSS, &[hash.clone(), field(2, &salt)]);
            assert_eq!(name, "RSA-PSS-SHA-256");
            assert_eq!(notes[1].0, "signature.pss.saltLength.notRecognised");
        }
        // Cut off half way, and fields in the wrong order: no default stands
        // for what was not read.
        let (name, notes) = notes_of(RSA_PSS, &[hash.clone(), vec![0xa2, 0x03, 0x02]]);
        assert_eq!(name, "RSA-PSS-SHA-256");
        let names: Vec<&str> = notes.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(
            names,
            [
                "signature.pss.maskFunction.notRecognised",
                "signature.pss.saltLength.notRecognised",
                "signature.pss.trailerField.notRecognised",
                "signature.pss.parameters.notRecognised"
            ]
        );
        let (name, _) = notes_of(RSA_PSS, &[field(2, &number(&[32])), hash]);
        assert!(name.contains("parameters not read"), "{name}");
        // A signature has to have the parameters.
        let der = derw::sequence(&[&derw::oid(RSA_PSS).unwrap()]);
        let alg = ber::algorithm_identifier(&ber::parse(&der, 16).unwrap().0).unwrap();
        let spec = rsa_digest(&alg, AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pss));
        assert_eq!(spec.family, Family::Unknown);
        assert!(rsa_notes(&alg).is_empty());
    }

    #[test]
    fn the_mask_and_the_label_of_rsa_oaep_are_said() {
        let hash = field(0, &identifier(SHA256, &[]));
        assert_eq!(
            notes_of(RSA_OAEP, std::slice::from_ref(&hash)),
            (
                "RSA-OAEP-SHA-256".into(),
                said("oaep", &[("maskFunction", "MGF1 with SHA-1")])
            )
        );
        let label = |oid: &str, text: &[u8]| field(2, &identifier(oid, &derw::element(4, text)));
        let (_, notes) = notes_of(RSA_OAEP, &[hash.clone(), label(OID_LABEL, b"words")]);
        assert_eq!(notes[1], ("oaep.labelLength".to_string(), "5".to_string()));
        assert_eq!(
            notes_of(RSA_OAEP, &[hash.clone(), label(OID_LABEL, b"")]).1,
            said("oaep", &[("maskFunction", "MGF1 with SHA-1")])
        );
        let (_, notes) = notes_of(RSA_OAEP, &[hash, label("1.2.3.97", b"words")]);
        assert_eq!(notes[1].0, "oaep.labelLength.notRecognised");
    }

    #[test]
    fn a_key_says_the_limits_that_its_parameters_set() {
        let limits = |oid: &str, parameters: Option<&[u8]>| {
            let der = identifier(oid, parameters.unwrap_or_default());
            let alg = ber::algorithm_identifier(&ber::parse(&der, 16).unwrap().0).unwrap();
            let facts = from_algorithm(&alg, None, false, 16);
            assert_eq!(
                facts.spec.name(),
                if oid == RSA_PSS {
                    "RSA-PSS"
                } else {
                    "RSA-OAEP"
                }
            );
            facts.notes
        };
        let pss = [
            field(0, &identifier(SHA256, &[])),
            field(1, &identifier(MGF1, &identifier(SHA384, &[]))),
            field(2, &number(&[48])),
        ];
        assert_eq!(
            limits(RSA_PSS, Some(&derw::sequence(&[&pss.concat()]))),
            [(
                "key.pss.limits".to_string(),
                "hash SHA-256, mask function MGF1 with SHA-384, salt of at least 48 bytes"
                    .to_string()
            )]
        );
        // No parameters: no limits. Empty ones are the defaults.
        assert!(limits(RSA_PSS, None).is_empty());
        assert_eq!(
            limits(RSA_PSS, Some(&derw::sequence(&[])))[0].1,
            "hash SHA-1, mask function MGF1 with SHA-1, salt of at least 20 bytes"
        );
        assert_eq!(
            limits(RSA_OAEP, Some(&derw::sequence(&[&pss[0]])))[0],
            (
                "key.oaep.limits".to_string(),
                "hash SHA-256, mask function MGF1 with SHA-1".to_string()
            )
        );
        let odd = derw::sequence(&[&field(0, &identifier("1.2.3.99", &[]))]);
        let notes = limits(RSA_PSS, Some(&odd));
        assert!(notes[0].1.starts_with("hash not recognised, "));
        assert_eq!(notes[1].0, "key.pss.limits.notRecognised");
        assert_eq!(
            limits(RSA_PSS, Some(&derw::element(5, &[])))[0].0,
            "key.pss.limits.notRecognised"
        );
    }

    #[test]
    fn a_curve_written_out_by_its_numbers_has_its_name_and_a_remark() {
        use base64::Engine as _;
        let written = base64::engine::general_purpose::STANDARD
            .decode(WRITTEN_P256)
            .unwrap();
        let read = |der: &[u8]| {
            let mut facts = bare_facts(AlgorithmSpec::new(Family::Ec), Basis::Read);
            let (element, _) = ber::parse(der, 16).unwrap();
            remark_on_curve(&mut facts, Some(&element));
            let (spec, _) = read_ec_parameters(der, 16).unwrap();
            (spec.name(), facts.notes)
        };
        let (name, notes) = read(&written);
        assert_eq!(name, "EC-P-256");
        assert_eq!(notes.len(), 1);
        assert!(notes[0]
            .1
            .starts_with("written out by its numbers instead of its name"));
        // Whoever puts a generator of their own beside the numbers of a known
        // curve has another curve.
        let at = written
            .windows(4)
            .position(|w| w == [4, 0x6B, 0x17, 0xD1])
            .unwrap();
        let mut other = written.clone();
        other[at + 40] ^= 1;
        let (name, notes) = read(&other);
        assert_eq!(name, "EC-explicit curve parameters");
        assert!(notes[0]
            .1
            .contains("equation of secp256r1, but another generator"));
        // Another equation: no word on a known curve. A name in the place of
        // the numbers: no remark.
        let mut other = written.clone();
        other[at - 40] ^= 1;
        let (name, notes) = read(&other);
        assert_eq!(name, "EC-explicit curve parameters");
        assert!(!notes[0].1.contains("secp256r1"));
        let (name, notes) = read(&[6, 8, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 3, 1, 7]);
        assert_eq!((name.as_str(), notes.len()), ("EC-P-256", 0));
        // Cut anywhere, it is never a known curve and never a panic.
        for end in 0..written.len() {
            if let Some((element, _)) = ber::parse(&written[..end], 16) {
                assert_eq!(written_curve(&element), None, "{end}");
            }
        }
    }
    use crate::model::Mode;

    const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";

    fn int(bytes: &[u8]) -> Vec<u8> {
        derw::element(0x02, bytes)
    }

    fn modulus(bytes: usize) -> Vec<u8> {
        // A leading zero keeps the INTEGER positive; the top bit is set, so
        // the size is exactly 8 * bytes.
        let mut v = vec![0x00, 0xc5];
        v.extend(std::iter::repeat_n(0x5a, bytes - 1));
        v
    }

    fn rsa_private_key(bytes: usize) -> Vec<u8> {
        let filler = int(&[0x42; 16]);
        derw::sequence(&[
            &int(&[0]),
            &int(&modulus(bytes)),
            &int(&[0x01, 0x00, 0x01]),
            &filler,
            &filler,
            &filler,
            &filler,
            &filler,
            &filler,
        ])
    }

    fn alg(oid: &str, params: Option<&[u8]>) -> Vec<u8> {
        let o = derw::oid(oid).unwrap();
        match params {
            Some(p) => derw::sequence(&[&o, p]),
            None => derw::sequence(&[&o]),
        }
    }

    fn null() -> Vec<u8> {
        derw::element(0x05, &[])
    }

    #[test]
    fn key_readers_require_exactly_one_structure() {
        let mut private = rsa_private_key(256);
        let mut public = read_pkcs1_private(&private, 8).unwrap().spki.unwrap();
        private.push(0);
        public.push(1);
        assert!(read_pkcs1_private(&private, 8).is_none());
        assert!(read_spki(&public, 8).is_none());
    }

    #[test]
    fn a_pkcs1_private_key_gives_its_size_and_its_public_key() {
        let der = rsa_private_key(256);
        let facts = read_pkcs1_private(&der, 8).unwrap();
        assert_eq!(facts.spec.name(), "RSA-2048");
        assert_eq!(facts.basis, Basis::Read);
        // The rebuilt public key reads back as the same key.
        let public = read_spki(facts.spki.as_ref().unwrap(), 8).unwrap();
        assert_eq!(public.spec.name(), "RSA-2048");
        assert_eq!(public.spki, facts.spki);
    }

    #[test]
    fn pkcs8_and_pkcs1_copies_of_one_key_get_one_identifier() {
        let pkcs1 = rsa_private_key(384);
        let pkcs8 = derw::sequence(&[
            &int(&[0]),
            &alg(OID_RSA, Some(&null())),
            &derw::element(0x04, &pkcs1),
        ]);
        let a = read_pkcs1_private(&pkcs1, 8).unwrap();
        let b = read_pkcs8(&pkcs8, 8).unwrap();
        assert_eq!(b.spec.name(), "RSA-3072");
        assert_eq!(a.spki, b.spki);
        let mut found = Found::new();
        let occ = Occurrence::at("k.pem");
        let id_a = emit_private_key(&mut found, &a, "PKCS#1", KeyProtection::Clear, &pkcs1, &occ);
        let id_b = emit_private_key(&mut found, &b, "PKCS#8", KeyProtection::Clear, &pkcs8, &occ);
        assert_eq!(id_a, id_b);
    }

    #[test]
    fn a_run_of_three_integers_is_not_an_rsa_private_key() {
        let der = derw::sequence(&[&int(&[0]), &int(&modulus(256)), &int(&[3])]);
        assert!(read_pkcs1_private(&der, 8).is_none());
        // But two integers are an RSA public key.
        let public = derw::sequence(&[&int(&modulus(256)), &int(&[0x01, 0x00, 0x01])]);
        assert_eq!(
            read_pkcs1_public(&public, 8).unwrap().spec.name(),
            "RSA-2048"
        );
    }

    #[test]
    fn an_ec_public_key_names_its_curve() {
        let p256 = derw::oid("1.2.840.10045.3.1.7").unwrap();
        let point = ecpoint::sample::point(Curve::P256, 0x11);
        let spki = derw::sequence(&[&alg(OID_EC, Some(&p256)), &derw::bit_string(&point)]);
        let facts = read_spki(&spki, 8).unwrap();
        assert_eq!(facts.spec.name(), "EC-P-256");
        assert_eq!(facts.spec.curve, Some(Curve::P256));
        assert_eq!(facts.size_bits(), Some(256));
        assert_eq!(facts.spki.as_deref(), Some(spki.as_slice()));
    }

    #[test]
    fn a_public_point_that_is_not_on_its_curve_is_no_key_that_was_read() {
        let p256 = derw::oid("1.2.840.10045.3.1.7").unwrap();
        let good = ecpoint::sample::point(Curve::P256, 0x11);
        let mut damaged = good.clone();
        damaged[40] ^= 0x10;
        for point in [damaged, good[..64].to_vec(), good[1..].to_vec(), Vec::new()] {
            let spki = derw::sequence(&[&alg(OID_EC, Some(&p256)), &derw::bit_string(&point)]);
            let sec1 = derw::sequence(&[
                &int(&[1]),
                &derw::element(0x04, &[0x42; 32]),
                &derw::element(0xa0, &p256),
                &derw::element(0xa1, &derw::bit_string(&point)),
            ]);
            for facts in [
                read_spki(&spki, 8).unwrap(),
                read_sec1_private(&sec1, 8).unwrap(),
                ec_from_point(Family::Ec, Curve::P256, &point),
            ] {
                assert_eq!(facts.spec.curve, None);
                assert_eq!(facts.basis, Basis::FamilyOnly);
                assert!(facts
                    .notes
                    .contains(&("read".to_string(), "false".to_string())));
            }
        }
        // A curve that is not in the table is not judged.
        let facts = ec_from_point(Family::Xdh, Curve::Curve25519, &[0x40; 33]);
        assert!(facts.notes.is_empty());
    }

    #[test]
    fn a_sec1_private_key_is_linked_to_the_same_public_key() {
        let p384 = derw::oid("1.3.132.0.34").unwrap();
        let point = ecpoint::sample::point(Curve::P384, 0x22);
        let sec1 = derw::sequence(&[
            &int(&[1]),
            &derw::element(0x04, &[0x42; 48]),
            &derw::element(0xa0, &p384),
            &derw::element(0xa1, &derw::bit_string(&point)),
        ]);
        let private = read_sec1_private(&sec1, 8).unwrap();
        assert_eq!(private.spec.name(), "EC-P-384");
        let spki = derw::sequence(&[&alg(OID_EC, Some(&p384)), &derw::bit_string(&point)]);
        assert_eq!(private.spki.as_deref(), Some(spki.as_slice()));
        // The same key wrapped in PKCS #8 (curve in the outer identifier).
        let inner = derw::sequence(&[
            &int(&[1]),
            &derw::element(0x04, &[0x42; 48]),
            &derw::element(0xa1, &derw::bit_string(&point)),
        ]);
        let pkcs8 = derw::sequence(&[
            &int(&[0]),
            &alg(OID_EC, Some(&p384)),
            &derw::element(0x04, &inner),
        ]);
        let wrapped = read_pkcs8(&pkcs8, 8).unwrap();
        assert_eq!(wrapped.spki, private.spki);
    }

    /// `openssl ecparam -name brainpoolP320r1 -param_enc explicit`: public
    /// numbers of a curve, no key.
    const WRITTEN_P320: &str = "MIIBEAIBATA0BgcqhkjOPQEBAikA015HIDa8T7fhPHhe0gHgZfmPz6b29A3v\
        T5K57HiT7Cj81BKx8bMuJzBUBCg+4wtWj7qw+IPM69RtPzu4oqc1E/XredpmGQ6whf+p9JLzdal9hg60BChSCIOU\
        nf28QtOtGYZAaIpv4T9BNJVUtJrMMdzNiEU5gW9etKyPsfGmBFEEQ71+mvtT2LhSibzEjuW/5vIBN9EKCH6254ce\
        KhClmccQr40NOeIGERT90FVF7BzIq0CTJH93J14HQ//tEXGC6qnHeHeqrGrH01JF0WkujuECKQDTXkcgNrxPt+E8\
        eF7SAeBl+Y/PpbaPEqMtSC7H7oZY6YaRVVtExZMRAgEB";

    #[test]
    fn a_key_on_a_curve_held_only_by_its_name_has_the_size_of_that_curve() {
        use base64::Engine as _;
        let public = |parameters: &[u8]| {
            derw::sequence(&[
                &alg(OID_EC, Some(parameters)),
                &derw::bit_string(&[4, 1, 2]),
            ])
        };
        let private = |parameters: &[u8]| {
            derw::sequence(&[
                &int(&[1]),
                &derw::element(0x04, &[0x42; 40]),
                &derw::element(0xa0, parameters),
                &derw::element(0xa1, &derw::bit_string(&[4, 1, 2])),
            ])
        };
        let sizes = |assets: &[Asset]| -> Vec<(String, Option<u64>)> {
            assets
                .iter()
                .filter_map(|asset| match &asset.kind {
                    AssetKind::Material(m) => Some((asset.name.clone(), m.size_bits)),
                    _ => None,
                })
                .collect()
        };
        for (curve, name, bits) in [
            ("1.3.36.3.3.2.8.1.1.9", "EC-brainpoolP320r1", Some(320)),
            ("1.3.36.3.3.2.8.1.1.10", "EC-brainpoolP320t1", Some(320)),
            ("1.3.36.3.3.2.8.1.1.2", "EC-brainpoolP160t1", Some(160)),
            ("1.3.132.0.8", "EC-secp160r1", Some(160)),
            ("1.3.132.0.31", "EC-secp192k1", Some(192)),
            ("1.3.132.0.32", "EC-secp224k1", Some(224)),
            ("1.3.132.0.1", "EC-sect163k1", Some(163)),
            ("1.3.132.0.39", "EC-sect571r1", Some(571)),
            ("1.2.840.10045.3.1.4", "EC-prime239v1", Some(239)),
            ("1.2.840.10045.3.0.1", "EC-c2pnb163v1", Some(163)),
            // No table holds these: no size is claimed.
            ("1.2.3.4.5", "EC-curve OID 1.2.3.4.5", None),
        ] {
            let parameters = derw::oid(curve).unwrap();
            let (spki, sec1) = (public(&parameters), private(&parameters));
            let public_facts = read_spki(&spki, 8).unwrap();
            let private_facts = read_sec1_private(&sec1, 8).unwrap();
            assert_eq!(public_facts.spec.name(), name);
            assert_eq!(private_facts.spec, public_facts.spec);
            assert_eq!(private_facts.spki, public_facts.spki, "{name}");
            let mut out = Found::new();
            let at = Occurrence::at("f");
            emit_public_key(&mut out, &public_facts, "PEM", &at);
            emit_private_key(
                &mut out,
                &private_facts,
                "PEM",
                KeyProtection::Clear,
                &[0x42; 40],
                &at,
            );
            let sizes = sizes(&out.assets);
            assert!(sizes.len() >= 2, "{name}");
            assert!(sizes.iter().all(|(_, size)| *size == bits), "{sizes:?}");
            // Cut anywhere, there is no key with another size.
            for end in 0..spki.len() {
                assert!(read_spki(&spki[..end], 8).is_none_or(|f| f.size_bits().is_none()));
            }
        }
        // Written out by its numbers, it is the same curve with the same size;
        // with another number it is no curve that is known.
        let mut written = base64::engine::general_purpose::STANDARD
            .decode(WRITTEN_P320)
            .unwrap();
        let facts = read_spki(&public(&written), 16).unwrap();
        assert_eq!(facts.spec.name(), "EC-brainpoolP320r1");
        assert_eq!(facts.size_bits(), Some(320));
        assert!(facts.notes.iter().any(|(k, _)| k == "key.curve.form"));
        written[80] ^= 1;
        let facts = read_spki(&public(&written), 16).unwrap();
        assert_eq!(facts.spec.name(), "EC-explicit curve parameters");
        assert_eq!(facts.size_bits(), None);
    }

    #[test]
    fn an_unknown_curve_is_reported_by_its_identifier_not_guessed() {
        let odd = derw::oid("1.2.3.4.5").unwrap();
        let spki = derw::sequence(&[&alg(OID_EC, Some(&odd)), &derw::bit_string(&[4, 1, 2])]);
        let facts = read_spki(&spki, 8).unwrap();
        assert_eq!(facts.spec.curve, None);
        assert_eq!(facts.spec.name(), "EC-curve OID 1.2.3.4.5");
        assert_eq!(facts.basis, Basis::Read);
    }

    #[test]
    fn post_quantum_and_edwards_keys_are_read_from_their_identifier() {
        for (oid, name) in [
            ("2.16.840.1.101.3.4.4.2", "ML-KEM-768"),
            ("2.16.840.1.101.3.4.3.18", "ML-DSA-65"),
            ("2.16.840.1.101.3.4.3.20", "SLH-DSA-SHA2-128s"),
            ("1.3.101.112", "Ed25519"),
            ("1.3.101.110", "x25519"),
        ] {
            let spki = derw::sequence(&[&alg(oid, None), &derw::bit_string(&[0x33; 32])]);
            let facts = read_spki(&spki, 8).unwrap();
            assert_eq!(facts.spec.name(), name);
            assert_eq!(facts.basis, Basis::Read);
        }
    }

    #[test]
    fn a_key_type_the_tool_does_not_know_stays_unknown() {
        let spki = derw::sequence(&[&alg("1.2.3.4.99", None), &derw::bit_string(&[1, 2, 3])]);
        let facts = read_spki(&spki, 8).unwrap();
        assert_eq!(facts.spec.family, Family::Unknown);
        assert!(facts.spec.name().contains("1.2.3.4.99"));
    }

    #[test]
    fn dsa_and_dh_sizes_come_from_the_prime() {
        let params = derw::sequence(&[&int(&modulus(128)), &int(&[0x00, 0xff]), &int(&[2])]);
        let spki = derw::sequence(&[
            &alg("1.2.840.10040.4.1", Some(&params)),
            &derw::bit_string(&int(&[5])),
        ]);
        assert_eq!(read_spki(&spki, 8).unwrap().spec.name(), "DSA-1024");
        let dh = derw::sequence(&[&int(&modulus(256)), &int(&[2])]);
        assert_eq!(read_dh_parameters(&dh, 8), Some(2048));
        // p, q, g of DSA and p, g, q of X9.42, each read in its own order.
        let (p, q, g) = (int(&modulus(256)), int(&modulus(20)), int(&[0x44; 255]));
        let dsa = derw::sequence(&[&p, &q, &g]);
        assert_eq!(read_dsa_parameters(&dsa, 8), Some((2048, 160)));
        assert_eq!(read_x942_parameters(&dsa, 8), None);
        let x942 = derw::sequence(&[&p, &g, &q]);
        assert_eq!(read_x942_parameters(&x942, 8), Some((2048, 160)));
        assert_eq!(read_dsa_parameters(&x942, 8), None);
        // A safe prime, whose subgroup has half of its size less one, is one
        // of Diffie-Hellman only.
        let half = int(&[0x7F; 256]);
        let safe = derw::sequence(&[&p, &int(&[2]), &half]);
        assert_eq!(read_x942_parameters(&safe, 8), Some((2048, 2047)));
        let safe = derw::sequence(&[&p, &half, &int(&[2])]);
        assert_eq!(read_dsa_parameters(&safe, 8), None);
        // What a validation needs may stand behind them in X9.42 only.
        let seed = derw::sequence(&[&derw::bit_string(&[0x33; 20]), &int(&[7])]);
        let more = derw::sequence(&[&p, &g, &q, &seed]);
        assert_eq!(read_x942_parameters(&more, 8), Some((2048, 160)));
        assert_eq!(read_dsa_parameters(&more, 8), None);
        // The length of a private value in PKCS #3 is no order of a subgroup.
        let length = derw::sequence(&[&p, &int(&[2]), &int(&[0x00, 0xe0])]);
        assert_eq!(read_x942_parameters(&length, 8), None);
        for at in 0..more.len() {
            assert_eq!(read_x942_parameters(more.get(..at).unwrap(), 8), None);
        }
    }

    fn pbes2(kdf: Vec<u8>, cipher_oid: &str) -> Vec<u8> {
        let iv = derw::element(0x04, &[0u8; 16]);
        let scheme = alg(cipher_oid, Some(&iv));
        let params = derw::sequence(&[&kdf, &scheme]);
        alg("1.2.840.113549.1.5.13", Some(&params))
    }

    #[test]
    fn an_encrypted_pkcs8_key_gives_its_protection_and_not_its_type() {
        let prf = alg("1.2.840.113549.2.9", Some(&null()));
        let kdf_params =
            derw::sequence(&[&derw::element(0x04, &[1u8; 8]), &int(&[0x08, 0x00]), &prf]);
        let kdf = alg(OID_PBKDF2, Some(&kdf_params));
        let enc_alg = pbes2(kdf, "2.16.840.1.101.3.4.1.42");
        let der = derw::sequence(&[&enc_alg, &derw::element(0x04, &[9u8; 64])]);
        let enc = read_encrypted_pkcs8(&der, 8).unwrap();
        assert_eq!(enc.kdf.unwrap().name(), "PBKDF2-SHA-256");
        assert_eq!(enc.cipher.unwrap().name(), "AES-256-CBC");
        assert_eq!(enc.iterations, Some(2048));
    }

    #[test]
    fn pbkdf2_without_a_prf_means_hmac_sha1() {
        let kdf_params = derw::sequence(&[&derw::element(0x04, &[1u8; 8]), &int(&[0x03, 0xe8])]);
        let kdf = alg(OID_PBKDF2, Some(&kdf_params));
        let enc_alg = pbes2(kdf, "1.2.840.113549.3.7");
        let (seq, _) = ber::parse(&enc_alg, 8).unwrap();
        let enc = read_pbe(&ber::algorithm_identifier(&seq).unwrap());
        assert_eq!(enc.kdf.unwrap().name(), "PBKDF2-SHA-1");
        assert_eq!(enc.cipher.unwrap().name(), "3DES-168-CBC");
        assert_eq!(enc.iterations, Some(1000));
    }

    #[test]
    fn scrypt_parameters_are_noted() {
        let kdf_params = derw::sequence(&[
            &derw::element(0x04, &[1u8; 8]),
            &int(&[0x40, 0x00]),
            &int(&[8]),
            &int(&[1]),
        ]);
        let kdf = alg("1.3.6.1.4.1.11591.4.11", Some(&kdf_params));
        let enc_alg = pbes2(kdf, "2.16.840.1.101.3.4.1.42");
        let (seq, _) = ber::parse(&enc_alg, 8).unwrap();
        let enc = read_pbe(&ber::algorithm_identifier(&seq).unwrap());
        assert_eq!(enc.kdf.unwrap().name(), "scrypt");
        assert!(enc
            .notes
            .contains(&("kdf.scrypt.n".to_string(), "16384".to_string())));
    }

    #[test]
    fn a_pkcs12_scheme_fixes_kdf_and_cipher() {
        let params = derw::sequence(&[&derw::element(0x04, &[1u8; 8]), &int(&[0x08, 0x00])]);
        let a = alg("1.2.840.113549.1.12.1.6", Some(&params));
        let (seq, _) = ber::parse(&a, 8).unwrap();
        let enc = read_pbe(&ber::algorithm_identifier(&seq).unwrap());
        assert_eq!(enc.kdf.unwrap().name(), "PKCS12-KDF-SHA-1");
        assert_eq!(enc.cipher.unwrap().name(), "RC2-40-CBC");
        assert_eq!(enc.iterations, Some(2048));
    }

    #[test]
    fn a_structure_that_only_looks_like_an_encrypted_key_is_not_one() {
        // SEQUENCE { SEQUENCE { OID sha256 }, OCTET STRING } is a DigestInfo.
        let der = derw::sequence(&[
            &alg("2.16.840.1.101.3.4.2.1", Some(&null())),
            &derw::element(0x04, &[7u8; 32]),
        ]);
        assert!(read_encrypted_pkcs8(&der, 8).is_none());
    }

    #[test]
    fn an_unrecognised_legacy_cipher_is_a_protection_asset() {
        let enc = read_dek_info("not-a-cipher,00");
        assert_eq!(enc.cipher.unwrap().family, Family::Unknown);
    }

    #[test]
    fn legacy_pem_encryption_is_one_pass_of_md5() {
        let enc = read_dek_info("AES-256-CBC,00112233445566778899AABBCCDDEEFF");
        assert_eq!(enc.cipher.unwrap().name(), "AES-256-CBC");
        assert_eq!(enc.kdf.unwrap().name(), "EVP_BytesToKey-MD5");
        assert_eq!(enc.iterations, Some(1));
        for (written, name) in [
            ("DESX-CBC", "DESX-CBC"),
            ("RC5-CBC", "RC5-CBC"),
            ("CAST5-CBC", "CAST5-CBC"),
        ] {
            let enc = read_dek_info(&format!("{written},0011223344556677"));
            assert_eq!(enc.cipher.map(|c| c.name()).as_deref(), Some(name));
        }
        let enc = read_dek_info("DES-EDE3-CBC,0011223344556677");
        assert_eq!(enc.cipher.unwrap().name(), "3DES-168-CBC");
        // Every cipher of OpenSSL can stand here, by its short name
        // (`crypto/objects/objects.txt`), in any letters.
        for (written, name) in [
            ("AES-128-CBC", "AES-128-CBC"),
            ("AES-128-CFB", "AES-128-CFB"),
            ("AES-128-CTR", "AES-128-CTR"),
            ("aes-256-ofb", "AES-256-OFB"),
            ("ARIA-128-CBC", "ARIA-128-CBC"),
            ("ARIA-256-CTR", "ARIA-256-CTR"),
            ("CAMELLIA-256-CBC", "CAMELLIA-256-CBC"),
            ("BF-CBC", "Blowfish-CBC"),
            ("DES-CBC", "DES-CBC"),
            ("DES-CFB", "DES-CFB"),
            ("DES-EDE-CBC", "3DES-112-CBC"),
            ("DES-EDE3-CFB", "3DES-168-CFB"),
            ("DES-EDE3-OFB", "3DES-168-OFB"),
            ("IDEA-CBC", "IDEA-CBC"),
            ("RC2-CBC", "RC2-CBC"),
            ("RC2-40-CBC", "RC2-40-CBC"),
            ("RC2-64-CBC", "RC2-64-CBC"),
            ("SEED-CBC", "SEED-128-CBC"),
        ] {
            let enc = read_dek_info(&format!("{written},0011223344556677"));
            assert_eq!(enc.cipher.map(|c| c.name()).as_deref(), Some(name));
        }
        // An algorithm that locks nothing is no cipher, and a header that is
        // missing gives no name.
        for (written, label) in [
            ("RSA-2048,00", "legacy PEM cipher RSA-2048"),
            ("SHA256,00", "legacy PEM cipher SHA256"),
            (
                "",
                "legacy PEM cipher, not stated: the header DEK-Info is missing",
            ),
        ] {
            let cipher = read_dek_info(written).cipher.unwrap();
            assert_eq!(cipher.family, Family::Unknown, "{written}");
            assert_eq!(cipher.label.as_deref(), Some(label));
        }
    }

    #[test]
    fn a_clear_private_key_is_marked_as_unprotected_and_holds_no_key_bytes() {
        let der = rsa_private_key(256);
        let facts = read_pkcs1_private(&der, 8).unwrap();
        let mut found = Found::new();
        let id = emit_private_key(
            &mut found,
            &facts,
            "PKCS#1",
            KeyProtection::Clear,
            &der,
            &Occurrence::at("k"),
        );
        let asset = found.assets.iter().find(|a| a.bom_ref == id).unwrap();
        assert_eq!(
            asset.properties.get("protection").map(String::as_str),
            Some("none")
        );
        let AssetKind::Material(m) = &asset.kind else {
            panic!("not material")
        };
        assert_eq!(m.secured_by.as_ref().unwrap().mechanism, "None");
        assert_eq!(m.size_bits, Some(2048));
        // The filler of the private parts (0x42 repeated) appears nowhere.
        let dump = format!("{found:?}");
        assert!(!dump.contains("42424242"));
        assert!(!dump.contains("[66, 66, 66"));
    }

    /// A secret asset as a reader adds it: the identifier of its place.
    fn add_secret(found: &mut Found, place: &Occurrence, secret: &[u8]) -> String {
        let (reference, mark) = secret_ref(found, "secret-key", place, secret);
        found.add(
            Asset::new(
                reference.clone(),
                "secret".to_string(),
                AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::SecretKey))),
                Basis::Read,
                place.clone(),
            )
            .holding_secret(mark),
        );
        reference
    }

    #[test]
    fn the_identifier_of_a_secret_comes_from_its_place_and_not_from_the_secret() {
        let place = Occurrence::at("etc/app.jwk").line(3);
        // Two different secrets at one place of two scans get the same
        // identifier: nothing of the secret is in it, so a guess of the
        // secret cannot be checked against it.
        let mut first = Found::new();
        let mut second = Found::new();
        let weak = add_secret(&mut first, &place, b"password");
        let strong = add_secret(&mut second, &place, &[7u8; 32]);
        assert_eq!(weak, strong);
        assert!(weak.starts_with("crypto/secret-key/"));
        assert_eq!(weak.len(), "crypto/secret-key/".len() + 32);
        // And it is no hash of the secret that this file ever used.
        for digest in [
            sha256_hex(b"password"),
            sha256_hex(b"qnsqy-cbom secret material identifier v1\0password"),
        ] {
            assert!(!weak.contains(digest.get(..32).unwrap()));
        }

        // The same secret found twice at one place is one asset; another
        // secret at that place is another asset; another place is another.
        let mut found = Found::new();
        let a = add_secret(&mut found, &place, b"one");
        assert_eq!(add_secret(&mut found, &place, b"one"), a);
        let b = add_secret(&mut found, &place, b"two");
        assert_ne!(a, b);
        assert_eq!(add_secret(&mut found, &place, b"two"), b);
        let elsewhere = add_secret(&mut found, &Occurrence::at("etc/other.jwk").line(3), b"one");
        assert_ne!(elsewhere, a);
        // The same secret in two places carries the same mark in memory,
        // which is how the inventory tells that they are copies.
        let marks: Vec<Option<SecretMark>> =
            found.assets.iter().map(|asset| asset.same_secret).collect();
        assert!(marks.iter().all(Option::is_some));
        assert_eq!(marks.first(), marks.last());
        assert_ne!(marks.first(), marks.get(2));
        // The mark does not show its value: a dump of what was found holds
        // no number that depends on the secret.
        let dump = format!("{found:?}");
        assert!(dump.contains("SecretMark(..)"));
        assert!(!dump.contains("SecretMark(1") && !dump.contains("SecretMark(2"));
    }

    #[test]
    fn secrets_that_differ_only_in_the_note_of_their_place_stay_apart() {
        let file = Occurrence::at("store.jks");
        let entry = |n: u8| {
            let note = format!("encrypted private key {n} in keystore");
            file.clone().context(note)
        };
        let mut found = Found::new();
        let first = add_secret(&mut found, &entry(1), b"one");
        let second = add_secret(&mut found, &entry(2), b"two");
        let third = add_secret(&mut found, &entry(3), b"three");
        assert!(first != second && second != third && first != third);
        // One secret under two entries of the keystore is one asset.
        assert_eq!(add_secret(&mut found, &entry(4), b"two"), second);
        // The first one has the identifier that it has alone in the file.
        let mut alone = Found::new();
        assert_eq!(add_secret(&mut alone, &file, b"another"), first);
        // Every other part of a place makes another place: what lies there
        // is the first secret of its place, and not the fourth of the file.
        for place in [
            entry(1).line(4),
            entry(1).offset(7),
            entry(1).symbol("PrivateKey"),
        ] {
            let mut alone = Found::new();
            let here = add_secret(&mut found, &place, b"at another place");
            assert_eq!(add_secret(&mut alone, &place, b"alone"), here);
            assert_ne!(here, first);
        }
    }

    #[test]
    fn a_cipher_with_a_key_size_it_does_not_have_is_not_identified() {
        use crate::assess::classify::{quantum, Quantum};
        use crate::assess::fips;
        let emitted = |spec: AlgorithmSpec| {
            let mut found = Found::new();
            emit_algorithm(
                &mut found,
                &spec,
                Basis::Read,
                &Occurrence::at("volume"),
                &[],
                None,
            );
            found.assets.remove(0)
        };
        let aes = |bits: u32| AlgorithmSpec::new(Family::Aes).bits(bits).mode(Mode::Xts);
        for bits in [0, 1, 127, 512, 1020, u32::MAX] {
            let asset = emitted(aes(bits));
            let spec = asset.spec().unwrap();
            assert_eq!(spec.family, Family::Unknown, "{}", asset.name);
            assert!(asset.name.contains(&bits.to_string()), "{}", asset.name);
            assert_eq!(quantum(spec), Quantum::Unknown, "{}", asset.name);
            assert_eq!(
                fips::status(spec, Basis::Read).approval,
                fips::Approval::NotDetermined
            );
        }
        assert_eq!(emitted(aes(256)).name, "AES-256-XTS");
        // What the cipher gives without its size is kept.
        let rc4 = emitted(AlgorithmSpec::new(Family::Rc4).bits(7));
        let weak = crate::assess::classify::weaknesses(rc4.spec().unwrap());
        assert!(weak.iter().any(|weak| weak.rule == "weak/rc4"));
        // The parity bits of Triple DES are no key bits.
        for (stored, key) in [(192, "3DES-168"), (128, "3DES-112"), (168, "3DES-168")] {
            let spec = AlgorithmSpec::new(Family::TripleDes).bits(stored);
            assert_eq!(emitted(spec).name, key);
        }
        // A family whose names carry no size here is left alone.
        assert_eq!(
            emitted(AlgorithmSpec::new(Family::Rsa).bits(7)).name,
            "RSA-7"
        );
    }

    /// The inventory of RSA keys of 2048 bits with these exponents, assessed.
    fn keys_with_exponents(exponents: &[&[u8]]) -> crate::model::Inventory {
        keys_in_a_list_of(10, exponents)
    }

    /// The same, with so many places at each entry.
    fn keys_in_a_list_of(most: usize, exponents: &[&[u8]]) -> crate::model::Inventory {
        let mut found = Found::new();
        for (n, exponent) in (0u8..).zip(exponents) {
            let mut modulus = [0xC1u8; 256];
            modulus[1] = n;
            let facts = rsa_from_magnitudes(&modulus, exponent).unwrap();
            let place = Occurrence::at(&format!("{n}.pub")).context("a key");
            emit_public_key(&mut found, &facts, "test", &place);
        }
        let mut inventory = crate::model::Inventory::new(most);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        inventory
    }

    #[test]
    fn an_exponent_of_rsa_that_is_not_for_a_new_key_is_a_finding() {
        use crate::model::Severity::{High, Low};
        // 2^256 + 1 and 2^256 - 1.
        let mut above = [0u8; 33];
        above[0] = 1;
        above[32] = 1;
        let below = [0xFFu8; 32];
        for (exponent, said, severity) in [
            (&[1u8][..], Some("1"), Some(High)),
            (&[0, 1], Some("1"), Some(High)),
            (&[0], Some(EVEN), Some(High)),
            (&[2], Some(EVEN), Some(High)),
            (&[1, 0, 0], Some(EVEN), Some(High)),
            (&[3], Some("3"), Some(Low)),
            (&[17], Some("17"), Some(Low)),
            (&[0xFF, 0xFF], Some("65535"), Some(Low)),
            (&[1, 0, 1], None, None),
            (&below, None, None),
            (&above, Some("a number of 257 bits"), Some(Low)),
        ] {
            let inventory = keys_with_exponents(&[exponent]);
            let key = inventory
                .assets()
                .find(|asset| asset.name == "RSA-2048 public key")
                .unwrap();
            assert_eq!(key.properties.get(EXPONENT).map(String::as_str), said);
            let severities: Vec<_> = inventory
                .findings
                .iter()
                .filter(|f| f.rule == "weak/rsa-exponent")
                .map(|f| f.severity)
                .collect();
            assert_eq!(severities, Vec::from_iter(severity), "{exponent:?}");
        }
    }

    #[test]
    fn the_fips_answer_goes_by_the_exponents_of_the_keys() {
        use fips::Approval::{Approved, Conditional, LegacyUseOnly, NotApproved};
        const USUAL: &[u8] = &[1, 0, 1];
        for (exponents, answer) in [
            (&[USUAL][..], Approved),
            (&[&[3u8][..]], LegacyUseOnly),
            (&[&[3u8][..], &[17]], LegacyUseOnly),
            (&[&[3u8][..], USUAL], Conditional),
            (&[&[1u8][..]], NotApproved),
            (&[&[1u8][..], &[3]], NotApproved),
            (&[&[2u8][..], USUAL], Conditional),
        ] {
            let inventory = keys_with_exponents(exponents);
            let rsa = inventory
                .assets()
                .find(|asset| asset.name == "RSA-2048")
                .unwrap();
            let status = fips::status_of_entry(rsa, rsa.spec().unwrap());
            assert_eq!(status.approval, answer, "{exponents:?}");
            let small = exponents.iter().any(|exponent| *exponent != USUAL);
            assert_eq!(status.basis.contains("exponent"), small, "{}", status.basis);
        }
        // A full list of places keeps one with each kind of exponent.
        let (small, one) = (fips::EXPONENT_REFUSED, fips::EXPONENT_USELESS);
        for (exponents, kept) in [
            (&[USUAL, USUAL, USUAL, &[3u8][..], &[17]][..], &[small][..]),
            (&[&[1u8][..], USUAL, USUAL, &[3]], &[one, small]),
            (&[&[3u8][..], &[17], USUAL, &[1]], &[small, one]),
        ] {
            let inventory = keys_in_a_list_of(2, exponents);
            let mut all = inventory.assets();
            let rsa = all.find(|asset| asset.name == "RSA-2048").unwrap();
            assert_eq!(rsa.occurrences.len(), 2);
            let said = rsa.occurrences.iter().filter_map(fips::remark);
            assert_eq!(said.collect::<Vec<_>>(), kept, "{exponents:?}");
            let status = fips::status_of_entry(rsa, rsa.spec().unwrap());
            assert_eq!(status.approval, Conditional, "{exponents:?}");
        }
        // The note of the place says which one it is.
        let inventory = keys_with_exponents(&[&[3]]);
        let rsa = inventory.assets().find(|asset| asset.name == "RSA-2048");
        assert_eq!(
            rsa.unwrap().occurrences[0].context.as_deref(),
            Some("a key; public exponent: 3, which FIPS 186-5 does not allow for a new key")
        );
    }
}
