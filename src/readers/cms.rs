//! Cryptographic Message Syntax (RFC 5652, PKCS #7) and S/MIME.
//!
//! - Enveloped and authenticated-enveloped data: how the content key is
//!   wrapped for each recipient (key transport, key agreement, key
//!   encapsulation, a shared key, a password) and how the content is
//!   encrypted. The wrapping algorithm decides whether a copy of the message
//!   made today can be decrypted later.
//! - Signed data: the signers' algorithms and digests, and the certificates
//!   and revocation lists carried along (a `.p7b` bundle is signed data with no signer).
//! - Encrypted data: the cipher and the key derivation.
//! - S/MIME mail: a message whose body is one of the above in base64.
//! - Time stamps (RFC 3161): signed data behind a status, and the request.
//!
//! The content itself is never read. For a large file only its start is in
//! memory, which is where the recipient information is.

use super::keys::{self, Encryption};
use super::{x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::oids::{self, Meaning};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Occurrence, Related, RsaScheme,
};
use crate::parse::ber::{self, tag, AlgorithmIdentifier, Prefix, Tlv};
use crate::parse::{looks_like_text, pem};

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "CMS, PKCS#7 and S/MIME: recipients and content cipher of encrypted \
     messages (RSA key transport, ECDH key agreement, key encapsulation, passwords), signers' \
     algorithms, and the certificates carried in signed data; time stamps (RFC 3161) and the \
     requests for them";

const OID_DATA: &str = "1.2.840.113549.1.7.1";
const OID_SIGNED: &str = "1.2.840.113549.1.7.2";
const OID_ENVELOPED: &str = "1.2.840.113549.1.7.3";
const OID_SIGNED_AND_ENVELOPED: &str = "1.2.840.113549.1.7.4";
const OID_DIGESTED: &str = "1.2.840.113549.1.7.5";
const OID_ENCRYPTED: &str = "1.2.840.113549.1.7.6";
const OID_AUTH_ENVELOPED: &str = "1.2.840.113549.1.9.16.1.23";
const OID_AUTHENTICATED: &str = "1.2.840.113549.1.9.16.1.2";
const OID_COMPRESSED: &str = "1.2.840.113549.1.9.16.1.9";
/// `id-ct-TSTInfo` (RFC 3161): the statement in a time stamp.
const OID_TIME_STAMP: &str = "1.2.840.113549.1.9.16.1.4";
/// `id-ori-kem` (RFC 9629): a recipient served by a key encapsulation
/// mechanism.
const OID_ORI_KEM: &str = "1.2.840.113549.1.9.16.13.3";

const MAX_RECIPIENTS: usize = 10_000;
const MAX_SIGNERS: usize = 64;
const MAX_CERTIFICATES: usize = 256;

/// How the content key is wrapped for one recipient.
#[derive(Debug, Clone)]
struct Wrap {
    /// The kind of recipient information
    kind: &'static str,
    /// The algorithm that protects the content key for this recipient
    spec: AlgorithmSpec,
    basis: Basis,
    /// A key-wrap cipher named beside it (key agreement, encapsulation,
    /// password)
    key_wrap: Option<AlgorithmSpec>,
    /// Derivation for a KEM, or the digest of a key agreement KDF.
    derivation: Option<AlgorithmSpec>,
    /// A password-based key derivation
    password: Option<Encryption>,
    /// The certificate of the recipient, as the message names it
    recipient: Option<RecipientId>,
    /// What the parameters of RSA-OAEP say beside the hash
    notes: Vec<(String, String)>,
}

/// How a message names the certificate of a recipient (RFC 5652, 6.2.1).
#[derive(Debug, Clone, PartialEq, Eq)]
enum RecipientId {
    /// By the name of its issuer and its serial number. The name is kept as
    /// the SHA-256 of its encoding, which is how it is compared: a serial
    /// number alone names no certificate, since every issuer numbers its
    /// certificates on its own.
    IssuerAndSerial {
        /// SHA-256 of the issuer's name as encoded, in hexadecimal
        issuer_sha256: String,
        /// The serial number, in upper-case hexadecimal
        serial: String,
    },
    /// By its subject key identifier, in upper-case hexadecimal
    KeyIdentifier(String),
}

/// The RSA key-transport scheme of an `AlgorithmIdentifier`.
fn rsa_transport(alg: &AlgorithmIdentifier<'_>) -> Option<AlgorithmSpec> {
    match oids::meaning(&alg.oid)? {
        Meaning::Rsa => Some(AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption)),
        Meaning::RsaOaep => Some(keys::rsa_digest(
            alg,
            AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Oaep),
        )),
        _ => None,
    }
}

/// The cipher named in the parameters of a key-agreement, encapsulation or
/// password recipient.
fn wrap_cipher(parameters: Option<&Tlv<'_>>) -> Option<AlgorithmSpec> {
    let alg = ber::algorithm_identifier(parameters?)?;
    // A cipher that is named and not known is listed as not identified.
    Some(keys::cipher_from_identifier(&alg).unwrap_or_else(|| {
        AlgorithmSpec::unknown(format!(
            "key wrap algorithm with the object identifier {}",
            alg.oid
        ))
    }))
}

/// A `KeyTransRecipientInfo`: `SEQUENCE { version, rid, keyEncryptionAlgorithm,
/// encryptedKey }`.
fn key_transport(info: &Tlv<'_>) -> Option<Wrap> {
    let mut members = info.children();
    members.take(tag::INTEGER)?;
    // rid: IssuerAndSerialNumber ::= SEQUENCE { issuer Name, serialNumber
    // INTEGER }, or a subject key identifier in a context tag.
    let rid = members.next()?;
    let recipient = if rid.is(tag::SEQUENCE) {
        let mut parts = rid.children();
        let issuer = parts.take(tag::SEQUENCE);
        let serial = parts
            .take(tag::INTEGER)
            .filter(|serial| !serial.content.is_empty() && serial.content.len() <= 64);
        match (issuer, serial) {
            (Some(issuer), Some(serial)) => Some(RecipientId::IssuerAndSerial {
                issuer_sha256: crate::parse::sha256_hex(issuer.raw),
                serial: crate::parse::hex(serial.content).to_uppercase(),
            }),
            _ => None,
        }
    } else if rid.is_context(0) && !rid.content.is_empty() && rid.content.len() <= 64 {
        // subjectKeyIdentifier [0] IMPLICIT OCTET STRING
        Some(RecipientId::KeyIdentifier(
            crate::parse::hex(rid.content).to_uppercase(),
        ))
    } else {
        None
    };
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    let (spec, basis) = match rsa_transport(&alg) {
        // The recipient key's size is in the recipient's certificate, not in
        // the message.
        Some(spec) => (spec, Basis::FamilyOnly),
        None => match oids::meaning(&alg.oid) {
            Some(Meaning::Pq(family, set)) => (AlgorithmSpec::new(family).set(set), Basis::Read),
            Some(Meaning::Composite(name)) => (oids::composite(name), Basis::Read),
            _ => (
                AlgorithmSpec::unknown(format!("key transport algorithm OID {}", alg.oid)),
                Basis::Read,
            ),
        },
    };
    Some(Wrap {
        kind: "key transport",
        spec,
        basis,
        key_wrap: None,
        derivation: None,
        password: None,
        recipient,
        notes: keys::rsa_notes(&alg),
    })
}

/// A `KeyAgreeRecipientInfo`: `SEQUENCE { version, originator [0], ukm [1]
/// OPTIONAL, keyEncryptionAlgorithm, recipientEncryptedKeys }`.
fn key_agreement(info: &Tlv<'_>) -> Option<Wrap> {
    let mut members = info.children();
    members.take(tag::INTEGER)?;
    let originator = members.take_context(0)?;
    let _ukm = members.take_context(1);
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    // The originator's ephemeral key, when given as a key, names the curve:
    // originatorKey [1] { algorithm, publicKey }.
    let originator_key = originator
        .children()
        .take_context(1)
        .and_then(|key| key.children().take(tag::SEQUENCE))
        .and_then(|a| ber::algorithm_identifier(&a))
        .map(|a| keys::from_algorithm(&a, None, false, 8));
    let (spec, basis) = match oids::meaning(&alg.oid) {
        Some(Meaning::EcdhKdf { .. }) => {
            let mut spec = AlgorithmSpec::new(Family::Ecdh).ephemeral();
            let mut basis = Basis::FamilyOnly;
            if let Some(key) = &originator_key {
                if key.spec.curve.is_some() || key.spec.parameter_set.is_some() {
                    spec.curve = key.spec.curve;
                    spec.parameter_set.clone_from(&key.spec.parameter_set);
                    basis = Basis::Read;
                }
                if key.spec.family == Family::Xdh {
                    spec = key.spec.clone();
                    basis = Basis::Read;
                }
            }
            (spec, basis)
        }
        Some(Meaning::Dh | Meaning::DhX942) => (AlgorithmSpec::new(Family::Dh), Basis::FamilyOnly),
        _ => match &originator_key {
            // X25519 and X448 key agreement (RFC 8418) name a key
            // derivation here; the originator key says which curve.
            Some(key) if key.spec.family == Family::Xdh => (key.spec.clone(), Basis::Read),
            _ => (
                AlgorithmSpec::unknown(format!("key agreement algorithm OID {}", alg.oid)),
                Basis::Read,
            ),
        },
    };
    Some(Wrap {
        kind: "key agreement",
        spec,
        basis,
        key_wrap: wrap_cipher(alg.parameters.as_ref()),
        derivation: match oids::meaning(&alg.oid) {
            Some(Meaning::EcdhKdf { digest, .. }) => Some(digest.spec()),
            _ if originator_key.is_some_and(|key| key.spec.family == Family::Xdh) => {
                Some(cms_derivation(&alg))
            }
            _ => None,
        },
        password: None,
        recipient: None,
        notes: Vec::new(),
    })
}

/// A `KEKRecipientInfo`: a key shared in advance wraps the content key.
fn shared_key(info: &Tlv<'_>) -> Option<Wrap> {
    let mut members = info.children();
    members.take(tag::INTEGER)?;
    let _kekid = members.take(tag::SEQUENCE)?;
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    let spec = keys::cipher_from_identifier(&alg)
        .unwrap_or_else(|| AlgorithmSpec::unknown(format!("key wrap algorithm OID {}", alg.oid)));
    Some(Wrap {
        kind: "shared key",
        spec,
        basis: Basis::Read,
        key_wrap: None,
        derivation: None,
        password: None,
        recipient: None,
        notes: Vec::new(),
    })
}

/// A `PasswordRecipientInfo`: `SEQUENCE { version, keyDerivationAlgorithm
/// [0] OPTIONAL, keyEncryptionAlgorithm, encryptedKey }`.
fn password(info: &Tlv<'_>) -> Option<Wrap> {
    let mut members = info.children();
    members.take(tag::INTEGER)?;
    let mut enc = Encryption::default();
    if let Some(kdf) = members.take_context(0) {
        // IMPLICIT [0] AlgorithmIdentifier: the members are those of the
        // SEQUENCE.
        let mut parts = kdf.children();
        if let Some(oid) = parts.next().and_then(|o| o.oid()) {
            let parameters = parts.next();
            let alg = AlgorithmIdentifier { oid, parameters };
            keys::read_kdf(&alg, &mut enc);
        }
    }
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    let key_wrap = match oids::meaning(&alg.oid) {
        Some(Meaning::PwriKek) => wrap_cipher(alg.parameters.as_ref()),
        _ => Some(keys::cipher_from_identifier(&alg).unwrap_or_else(|| {
            AlgorithmSpec::unknown(format!("key wrap algorithm OID {}", alg.oid))
        })),
    };
    let spec = enc
        .kdf
        .clone()
        .unwrap_or_else(|| AlgorithmSpec::unknown("password-based key derivation not read"));
    Some(Wrap {
        kind: "password",
        spec,
        basis: Basis::Read,
        key_wrap,
        derivation: None,
        password: Some(enc),
        recipient: None,
        notes: Vec::new(),
    })
}

/// HKDF identifiers from RFC 8619, section 2.
fn cms_derivation(alg: &AlgorithmIdentifier<'_>) -> AlgorithmSpec {
    let digest = match alg.oid.as_str() {
        "1.2.840.113549.1.9.16.3.28" => HashAlg::Sha256,
        "1.2.840.113549.1.9.16.3.29" => HashAlg::Sha384,
        "1.2.840.113549.1.9.16.3.30" => HashAlg::Sha512,
        _ => return AlgorithmSpec::unknown(format!("key derivation algorithm OID {}", alg.oid)),
    };
    AlgorithmSpec::new(Family::Hkdf).with_digest(digest)
}

/// An `OtherRecipientInfo`: `SEQUENCE { oriType, oriValue }`. With
/// `id-ori-kem` the value is a `KEMRecipientInfo`: `SEQUENCE { version, rid,
/// kem, kemct, kdf, kekLength, ukm [0] OPTIONAL, wrap }`.
fn other(info: &Tlv<'_>) -> Option<Wrap> {
    let mut members = info.children();
    let kind = members.next()?.oid()?;
    if kind != OID_ORI_KEM {
        return Some(Wrap {
            kind: "other",
            spec: AlgorithmSpec::unknown(format!("recipient type OID {kind}")),
            basis: Basis::Read,
            key_wrap: None,
            derivation: None,
            password: None,
            recipient: None,
            notes: Vec::new(),
        });
    }
    let value = members.take(tag::SEQUENCE)?;
    let mut parts = value.children();
    parts.take(tag::INTEGER)?;
    let _rid = parts.next()?;
    let kem = ber::algorithm_identifier(&parts.take(tag::SEQUENCE)?)?;
    let _kemct = parts.take(tag::OCTET_STRING)?;
    let kdf = ber::algorithm_identifier(&parts.take(tag::SEQUENCE)?)?;
    let _kek_length = parts.take(tag::INTEGER)?;
    let _ukm = parts.take_context(0);
    let wrap = wrap_cipher(parts.take(tag::SEQUENCE).as_ref())?;
    let (spec, basis) = match oids::meaning(&kem.oid) {
        Some(Meaning::Pq(family, set)) => (AlgorithmSpec::new(family).set(set), Basis::Read),
        Some(Meaning::Composite(name)) => (oids::composite(name), Basis::Read),
        // RSA-KEM and other encapsulation mechanisms.
        Some(Meaning::Rsa) => (AlgorithmSpec::new(Family::Rsa), Basis::FamilyOnly),
        _ => (
            AlgorithmSpec::unknown(format!("key encapsulation mechanism OID {}", kem.oid)),
            Basis::Read,
        ),
    };
    Some(Wrap {
        kind: "key encapsulation",
        spec,
        basis,
        key_wrap: Some(wrap),
        derivation: Some(cms_derivation(&kdf)),
        password: None,
        recipient: None,
        notes: Vec::new(),
    })
}

/// One `RecipientInfo`.
fn recipient(info: &Tlv<'_>) -> Option<Wrap> {
    if info.is(tag::SEQUENCE) {
        key_transport(info)
    } else if info.is_context(1) {
        key_agreement(info)
    } else if info.is_context(2) {
        shared_key(info)
    } else if info.is_context(3) {
        password(info)
    } else if info.is_context(4) {
        other(info)
    } else {
        None
    }
}

/// What an enveloped message states.
#[derive(Debug, Default)]
struct Envelope {
    wraps: Vec<Wrap>,
    recipients: usize,
    content_cipher: Option<AlgorithmSpec>,
    content_cipher_oid: Option<String>,
    password: Option<Encryption>,
    partly_read: bool,
}

/// `EncryptedContentInfo ::= SEQUENCE { contentType, contentEncryptionAlgorithm,
/// encryptedContent [0] IMPLICIT OPTIONAL }`: the cipher.
fn encrypted_content_info(cursor: &mut Prefix<'_>, envelope: &mut Envelope) {
    let Some((head, mut inside)) = cursor.enter() else {
        envelope.partly_read = true;
        return;
    };
    if !head.is(tag::SEQUENCE) {
        envelope.partly_read = true;
        return;
    }
    let _content_type = inside.take(tag::OID);
    match inside
        .take(tag::SEQUENCE)
        .and_then(|a| ber::algorithm_identifier(&a))
    {
        Some(alg) => match oids::meaning(&alg.oid) {
            // Password-based encryption of the content (EncryptedData).
            Some(Meaning::Pbes2 | Meaning::Pbe { .. }) => {
                let enc = keys::read_pbe(&alg);
                envelope.content_cipher = enc.cipher.clone().or_else(|| enc.unidentified_scheme());
                envelope.password = Some(enc);
            }
            _ => match keys::cipher_from_identifier(&alg) {
                Some(cipher) => envelope.content_cipher = Some(cipher),
                None => {
                    // A cipher this tool does not know: listed as not
                    // identified, with its object identifier, so that the
                    // data is not judged without it.
                    envelope.content_cipher = Some(AlgorithmSpec::unknown(format!(
                        "content encryption algorithm OID {}",
                        alg.oid
                    )));
                    envelope.content_cipher_oid = Some(alg.oid.clone());
                }
            },
        },
        None => envelope.partly_read = true,
    }
}

/// `EnvelopedData` and `AuthEnvelopedData`: `SEQUENCE { version,
/// originatorInfo [0] OPTIONAL, recipientInfos SET, encryptedContentInfo, ... }`.
fn enveloped(mut data: Prefix<'_>) -> Option<Envelope> {
    data.take(tag::INTEGER)?;
    let mut envelope = Envelope::default();
    if data.peek().is_some_and(|h| h.is_context(0)) {
        let _originator_info = data.enter();
    }
    let (head, mut set) = data.enter()?;
    if !head.is(tag::SET) {
        return None;
    }
    while let Some(info) = set.next() {
        envelope.recipients += 1;
        if envelope.wraps.len() >= MAX_RECIPIENTS {
            envelope.partly_read = true;
            break;
        }
        match recipient(&info) {
            Some(wrap) => envelope.wraps.push(wrap),
            None => envelope.partly_read = true,
        }
    }
    if !set.is_empty() {
        // A recipient that is cut short or cannot be read.
        envelope.partly_read = true;
    }
    encrypted_content_info(&mut data, &mut envelope);
    Some(envelope)
}

/// `EncryptedData ::= SEQUENCE { version, encryptedContentInfo, ... }`.
fn encrypted(mut data: Prefix<'_>) -> Option<Envelope> {
    data.take(tag::INTEGER)?;
    let mut envelope = Envelope::default();
    encrypted_content_info(&mut data, &mut envelope);
    Some(envelope)
}

fn emit_envelope(
    envelope: &Envelope,
    what: &str,
    format: &str,
    size_bytes: Option<u64>,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let mut material = MaterialAsset::new(MaterialType::Ciphertext);
    material.format = Some(format.to_string());
    material.size_bits = size_bytes.and_then(|s| s.checked_mul(8));
    let mut references: Vec<String> = Vec::new();
    let mut counts: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    let mut weakest = Basis::Read;
    let mut rounds = keys::Rounds::default();
    let mut add = |out: &mut Found,
                   material: &mut MaterialAsset,
                   spec: &AlgorithmSpec,
                   basis: Basis,
                   role: &str,
                   function: Function| {
        let reference = keys::emit_algorithm(out, spec, basis, occurrence, &[function], None);
        let related = Related::new(role, &reference);
        if !material.related.contains(&related) {
            material.related.push(related);
        }
        references.push(reference.clone());
        reference
    };
    for wrap in &envelope.wraps {
        *counts.entry(wrap.kind).or_insert(0) += 1;
        weakest = weakest.min(wrap.basis);
        let (role, function) = match wrap.kind {
            "password" => ("keyDerivation", Function::Keyderive),
            "key encapsulation" => ("keyEncryptionAlgorithm", Function::Encapsulate),
            _ => ("keyEncryptionAlgorithm", Function::Encrypt),
        };
        add(out, &mut material, &wrap.spec, wrap.basis, role, function);
        if let Some(derivation) = &wrap.derivation {
            let (role, function) = if wrap.kind == "key agreement"
                && derivation.family.class() == crate::model::Class::Hash
            {
                ("keyDerivationHash", Function::Digest)
            } else {
                ("keyDerivation", Function::Keyderive)
            };
            add(out, &mut material, derivation, Basis::Read, role, function);
            if role == "keyDerivation" {
                rounds.add(derivation, None);
            }
        }
        if let Some(cipher) = &wrap.key_wrap {
            add(
                out,
                &mut material,
                cipher,
                Basis::Read,
                "keyWrapAlgorithm",
                Function::Encrypt,
            );
        }
        if let Some(password) = &wrap.password {
            rounds.add(&wrap.spec, password.iterations);
        }
    }
    if let Some(enc) = &envelope.password {
        if let Some(kdf) = &enc.kdf {
            rounds.add(kdf, enc.iterations);
            add(
                out,
                &mut material,
                kdf,
                Basis::Read,
                "keyDerivation",
                Function::Keyderive,
            );
        }
    }
    if let Some(cipher) = &envelope.content_cipher {
        let reference = add(
            out,
            &mut material,
            cipher,
            Basis::Read,
            "contentEncryptionAlgorithm",
            Function::Encrypt,
        );
        material.algorithm = Some(reference);
    }
    let id = keys::id_by_place(
        out,
        &format!(
            "cms {what} at {} {}",
            occurrence.location,
            occurrence.line.map_or(String::new(), |l| l.to_string())
        ),
    );
    let bom_ref = format!("crypto/ciphertext/{id}");
    let name = occurrence
        .location
        .rsplit('/')
        .next()
        .unwrap_or(&occurrence.location);
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("CMS {what}: {name}"),
        AssetKind::Material(Box::new(material)),
        weakest,
        occurrence.clone(),
    )
    .with("kind", "encrypted-data")
    .with("cms.contentType", what.to_string())
    .with("cms.recipients", envelope.recipients.to_string())
    .described(
        "Data encrypted with the Cryptographic Message Syntax. The content key is wrapped once \
         per recipient; the wrapping algorithm decides whether a copy made today can be \
         decrypted later.",
    );
    for (kind, count) in counts {
        asset = asset.with(
            &format!("cms.recipients.{}", kind.replace(' ', "-")),
            count.to_string(),
        );
    }
    for (index, wrap) in envelope.wraps.iter().enumerate() {
        let number = index.saturating_add(1);
        if let Some(enc) = &wrap.password {
            for (key, value) in &enc.notes {
                asset = asset.with(&format!("cms.recipient.{number}.{key}"), value.clone());
            }
        }
        for (key, value) in &wrap.notes {
            asset = asset.with(&format!("cms.recipient.{number}.{key}"), value.clone());
        }
        match &wrap.recipient {
            Some(RecipientId::IssuerAndSerial {
                issuer_sha256,
                serial,
            }) => {
                asset = asset
                    .with(&format!("cms.recipient.{number}.serial"), serial.clone())
                    .with(
                        &format!("cms.recipient.{number}.issuerSha256"),
                        issuer_sha256.clone(),
                    );
            }
            Some(RecipientId::KeyIdentifier(identifier)) => {
                asset = asset.with(
                    &format!("cms.recipient.{number}.subjectKeyIdentifier"),
                    identifier.clone(),
                );
            }
            None => {}
        }
    }
    if let Some(enc) = &envelope.password {
        for (key, value) in &enc.notes {
            asset = asset.with(&format!("protection.{key}"), value.clone());
        }
    }
    if let Some(oid) = &envelope.content_cipher_oid {
        asset = asset.with("cms.contentEncryptionAlgorithmOid", oid.clone());
    }
    asset = rounds.written_on(asset);
    out.partly_read |= envelope.partly_read;
    out.add(asset);
    references.sort();
    references.dedup();
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// `SignedData ::= SEQUENCE { version, digestAlgorithms, encapContentInfo,
/// certificates [0] OPTIONAL, crls [1] OPTIONAL, signerInfos }`.
fn signed(
    mut data: Prefix<'_>,
    format: &str,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    if data.take(tag::INTEGER).is_none() {
        return false;
    }
    if data.take(tag::SET).is_none() {
        return false;
    }
    let depth = cx.limits.der_max_depth;
    // The signed content may be large or cut short: stepped over, but for the
    // statement of a time stamp.
    let Some((_, mut content)) = data.enter() else {
        out.partly_read = true;
        return true;
    };
    let content_type = content.take(tag::OID).and_then(|o| o.oid());
    let mut stamp = None;
    if content_type.as_deref() == Some(OID_TIME_STAMP) {
        stamp = stamped(content, depth);
        match &stamp {
            Some(hash) => emit_imprint(hash, occurrence, out),
            None => out.partly_read = true,
        }
    }
    let mut certificates = 0usize;
    if data.peek().is_some_and(|h| h.is_context(0)) {
        if let Some((_, mut set)) = data.enter() {
            while let Some(cert) = set.next() {
                if certificates >= MAX_CERTIFICATES {
                    out.partly_read = true;
                    break;
                }
                let place = noted(
                    occurrence,
                    &format!("certificate {} in signed data", certificates + 1),
                );
                let format = "X.509 (in CMS)";
                // An attribute certificate has a tag of its own, and is not
                // read.
                let read = cert.is(tag::SEQUENCE)
                    && x509::certificate(cert.raw, format, "", cx.now_unix, depth, &place, out)
                        .is_some();
                certificates += usize::from(read);
                out.partly_read |= !read;
            }
            out.partly_read |= !set.is_empty();
        }
    }
    let mut lists = 0usize;
    if data.peek().is_some_and(|h| h.is_context(1)) {
        if let Some((_, mut set)) = data.enter() {
            while let Some(list) = set.next() {
                if lists >= MAX_CERTIFICATES {
                    out.partly_read = true;
                    break;
                }
                let place = noted(
                    occurrence,
                    &format!("revocation list {} in signed data", lists + 1),
                );
                // Another form of revocation information, such as a response
                // of OCSP, has a tag of its own, and is not read.
                let read = list.is(tag::SEQUENCE)
                    && x509::revocation_list(list.raw, cx.now_unix, depth, &place, out).is_some();
                lists += usize::from(read);
                out.partly_read |= !read;
            }
            out.partly_read |= !set.is_empty();
        }
    }
    let mut signers = 0usize;
    if let Some((head, mut set)) = data.enter() {
        if head.is(tag::SET) {
            while let Some(info) = set.next() {
                if signers >= MAX_SIGNERS {
                    out.partly_read = true;
                    break;
                }
                let read = signer(&info, format, signers, occurrence, out);
                signers += usize::from(read);
                out.partly_read |= !read;
            }
            out.partly_read |= !set.is_empty();
        }
    } else {
        // The signer information was not reached (a large or cut file).
        out.partly_read = true;
    }
    // A bundle of certificates and revocation lists with no signer needs no
    // asset of its own: they are the content.
    signers > 0 || certificates > 0 || lists > 0 || stamp.is_some()
}

/// The hash of a `DigestAlgorithmIdentifier`. The two identifiers of SHAKE
/// with a length are the ones that RFC 8419 takes for Ed448.
fn message_digest(oid: &str) -> Option<HashAlg> {
    match oid {
        "2.16.840.1.101.3.4.2.17" => Some(HashAlg::Shake128),
        "2.16.840.1.101.3.4.2.18" => Some(HashAlg::Shake256),
        _ => oids::hash(oid),
    }
}

/// What there is to say about the digest beside a signature: that it has no
/// part in it, or that the standard of the signature asks for another one.
fn digest_note(
    spec: &AlgorithmSpec,
    digest: HashAlg,
    used: bool,
    attributes: bool,
) -> Option<String> {
    if !used {
        return Some(
            "has no part in this signature: it has no signed attributes, and its algorithm \
             takes the content as it is or by a hash of its own"
                .to_string(),
        );
    }
    let name = spec.name();
    if spec.rsa_scheme == Some(RsaScheme::Pss) && spec.digest.is_some_and(|own| own != digest) {
        return Some(
            "another hash than the one in the parameters of RSA-PSS: RFC 4056, section 3, asks \
             for the same one"
                .to_string(),
        );
    }
    let (needed, section) = if name.starts_with("Ed25519") {
        (HashAlg::Sha512, "3.1")
    } else if name.starts_with("Ed448") {
        (HashAlg::Shake256, "3.2")
    } else {
        return None;
    };
    (attributes && digest != needed).then(|| {
        format!(
            "RFC 8419, section {section}, asks for {} with {name}",
            needed.name()
        )
    })
}

/// `SignerInfo ::= SEQUENCE { version, sid, digestAlgorithm, signedAttrs [0]
/// OPTIONAL, signatureAlgorithm, signature, ... }`.
fn signer(
    info: &Tlv<'_>,
    format: &str,
    index: usize,
    occurrence: &Occurrence,
    out: &mut Found,
) -> bool {
    let parsed = (|| {
        let mut members = info.children();
        members.take(tag::INTEGER)?;
        let _sid = members.next()?;
        let digest = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
        let attributes = members.take_context(0).is_some();
        let signature = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
        Some((digest, attributes, signature))
    })();
    let Some((digest_alg, attributes, signature_alg)) = parsed else {
        return false;
    };
    let digest = message_digest(&digest_alg.oid);
    let spec = match oids::meaning(&signature_alg.oid) {
        // Plain rsaEncryption as the signature algorithm means PKCS #1 v1.5
        // with the digest named beside it.
        Some(Meaning::Rsa) => AlgorithmSpec::new(Family::Rsa)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .maybe_digest(digest),
        // Plain id-ecPublicKey is written by some software for ECDSA.
        Some(Meaning::EcPublicKey) => AlgorithmSpec::new(Family::Ecdsa).maybe_digest(digest),
        Some(Meaning::Dsa) => AlgorithmSpec::new(Family::Dsa).maybe_digest(digest),
        // The hash of RSA-PSS stands in its own parameters, whatever the
        // digest beside it is (RFC 4055, section 3.1).
        Some(Meaning::RsaPss) => keys::rsa_digest(
            &signature_alg,
            AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pss),
        ),
        _ => match oids::signature(&signature_alg.oid) {
            Some(mut spec) => {
                if spec.digest.is_none()
                    && matches!(spec.family, Family::Rsa | Family::Ecdsa | Family::Dsa)
                {
                    spec.digest = digest;
                }
                spec
            }
            None => {
                AlgorithmSpec::unknown(format!("signature algorithm OID {}", signature_alg.oid))
            }
        },
    };
    // Whether the digest has a part in this signature: with signed attributes
    // it alone ties the content to them (RFC 5652, sections 5.4 and 11.2), and
    // without them it counts only where the signature names no hash of its own
    // and takes this one.
    let hashes_itself = |spec: &AlgorithmSpec| {
        spec.family != Family::Unknown
            && (spec.digest.is_some()
                || !matches!(spec.family, Family::Rsa | Family::Ecdsa | Family::Dsa))
    };
    let used = attributes || !hashes_itself(&spec) || (digest.is_some() && spec.digest == digest);
    let reference = keys::emit_signature_algorithm(out, &spec, &signature_alg, occurrence);
    let mut material = MaterialAsset::new(MaterialType::Signature);
    material.format = Some(format.to_string());
    material.algorithm = Some(reference.clone());
    material.related.push(Related::new("algorithm", &reference));
    // A digest that the name of the signature does not say already.
    let beside = digest
        .filter(|digest| attributes && spec.digest != Some(*digest))
        .map(|digest| {
            keys::emit_algorithm(
                out,
                &digest.spec(),
                Basis::Read,
                occurrence,
                &[Function::Digest],
                Some(&digest_alg.oid),
            )
        });
    if let Some(beside) = &beside {
        material.related.push(Related::new("messageDigest", beside));
    }
    let id = keys::id_by_place(
        out,
        &format!(
            "cms signer {} at {} {}",
            index + 1,
            occurrence.location,
            occurrence.line.map_or(String::new(), |l| l.to_string())
        ),
    );
    let bom_ref = format!("crypto/signature/{id}");
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("CMS signature ({})", spec.name()),
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        occurrence.clone(),
    )
    .with("kind", "signature")
    .with("cms.signer", (index + 1).to_string())
    .with_all(keys::rsa_notes(&signature_alg));
    if let Some(digest) = digest {
        asset = asset.with("cms.digestAlgorithm", digest.name());
        if let Some(note) = digest_note(&spec, digest, used, attributes) {
            asset = asset.with("cms.digestAlgorithm.note", note);
        }
    } else {
        asset = asset.with("cms.digestAlgorithmOid", digest_alg.oid.clone());
    }
    if digest.is_none() && used {
        asset = asset.with(
            "cms.digestAlgorithm.notRecognised",
            format!(
                "digest algorithm with the object identifier {}",
                digest_alg.oid
            ),
        );
    }
    out.add(asset);
    out.uses(&bom_ref, &reference);
    if let Some(beside) = &beside {
        out.uses(&bom_ref, beside);
    }
    true
}

/// Read a CMS `ContentInfo`. Returns whether `der` is one of the content
/// types this reader knows.
pub fn content_info(
    der: &[u8],
    format: &str,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    read_content_info(der, format, None, occurrence, cx, out)
}

/// A place with a further note on what stands there.
fn noted(occurrence: &Occurrence, note: &str) -> Occurrence {
    let note = match &occurrence.context {
        Some(context) => format!("{context}, {note}"),
        None => note.to_string(),
    };
    occurrence.clone().context(note)
}

/// The hash function of a `MessageImprint ::= SEQUENCE { hashAlgorithm
/// AlgorithmIdentifier, hashedMessage OCTET STRING }` (RFC 3161, section
/// 2.4.1), by its object identifier.
fn imprint(imprint: &Tlv<'_>) -> Option<String> {
    let mut members = imprint.children();
    let hash = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    members.take(tag::OCTET_STRING)?;
    members.is_empty().then_some(hash.oid)
}

/// The hash in the statement that an authority signs, behind its content
/// type: `TSTInfo ::= SEQUENCE { version, policy, messageImprint, ... }`
/// (RFC 3161, section 2.4.2).
fn stamped(mut content: Prefix<'_>, depth: u32) -> Option<String> {
    let (_, mut wrapper) = content.enter()?;
    let statement = wrapper.take(tag::OCTET_STRING)?.octet_string()?;
    let mut members = ber::sequence(&statement, depth)?;
    members.take(tag::INTEGER)?;
    members.take(tag::OID)?;
    imprint(&members.take(tag::SEQUENCE)?)
}

/// Report the hash of the data that a time stamp is for.
fn emit_imprint(oid: &str, occurrence: &Occurrence, out: &mut Found) {
    let (spec, basis) = match oids::hash(oid) {
        Some(hash) => (hash.spec(), Basis::Read),
        None => (
            AlgorithmSpec::unknown(format!("hash algorithm OID {oid}")),
            Basis::Assumed,
        ),
    };
    let place = noted(occurrence, "hash of the data under the time stamp");
    keys::emit_algorithm(out, &spec, basis, &place, &[Function::Digest], Some(oid));
}

/// What stands behind the status in the answer of a time stamp authority:
/// `TimeStampResp ::= SEQUENCE { status PKIStatusInfo, timeStampToken
/// ContentInfo OPTIONAL }` (RFC 3161, section 2.4.2). The status begins with
/// a number.
fn behind_the_status(der: &[u8], depth: u32) -> Option<Prefix<'_>> {
    let (head, mut members) = Prefix::new(der, depth).enter()?;
    let status = members
        .take(tag::SEQUENCE)
        .filter(|_| head.is(tag::SEQUENCE))?;
    status.children().take(tag::INTEGER)?;
    Some(members)
}

/// Read the answer of a time stamp authority, whose token is signed data, or
/// a request to it: `TimeStampReq ::= SEQUENCE { version INTEGER { v1(1) },
/// messageImprint MessageImprint, ... }` (RFC 3161, section 2.4.1). Returns
/// whether `der` is one of them.
pub(super) fn time_stamp(
    der: &[u8],
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    let depth = cx.limits.der_max_depth;
    let requested = || {
        let (head, mut members) = Prefix::new(der, depth).enter()?;
        let version = members.take(tag::INTEGER)?.uint()?;
        let hash = imprint(&members.take(tag::SEQUENCE)?)?;
        // An identifier of something else says that this is no request.
        let other = oids::meaning(&hash).is_some() && oids::hash(&hash).is_none();
        (head.is(tag::SEQUENCE) && version == 1 && !other).then_some(hash)
    };
    let read = if let Some(token) = behind_the_status(der, depth) {
        read_message(token, "time stamp (RFC 3161)", None, occurrence, cx, out)
    } else if let Some(hash) = requested() {
        emit_imprint(&hash, occurrence, out);
        true
    } else {
        false
    };
    out.partly_read |= read && ber::parse(der, depth).is_none();
    read
}

/// Whether bytes start like a CMS message of a type that this reader knows,
/// or like the answer of a time stamp authority.
fn starts_a_message(der: &[u8], depth: u32) -> bool {
    let of_known_type = |mut top: Prefix<'_>| {
        let Some((head, mut info)) = top.enter() else {
            return false;
        };
        head.is(tag::SEQUENCE)
            && info
                .take(tag::OID)
                .and_then(|o| o.oid())
                .is_some_and(|oid| is_message_type(&oid))
    };
    of_known_type(Prefix::new(der, depth))
        || behind_the_status(der, depth).is_some_and(of_known_type)
}

fn is_message_type(content_type: &str) -> bool {
    matches!(
        content_type,
        OID_SIGNED
            | OID_ENVELOPED
            | OID_SIGNED_AND_ENVELOPED
            | OID_ENCRYPTED
            | OID_AUTH_ENVELOPED
            | OID_AUTHENTICATED
            | OID_DIGESTED
            | OID_COMPRESSED
            | OID_DATA
    )
}

fn read_content_info(
    der: &[u8],
    format: &str,
    size_bytes: Option<u64>,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    let depth = cx.limits.der_max_depth;
    let top = Prefix::new(der, depth);
    let read = read_message(top, format, size_bytes, occurrence, cx, out);
    // Bytes that end before the message does were cut off.
    out.partly_read |= read && ber::parse(der, depth).is_none();
    read
}

/// Read the `ContentInfo` at which `top` stands.
fn read_message(
    mut top: Prefix<'_>,
    format: &str,
    size_bytes: Option<u64>,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    let Some((head, mut info)) = top.enter() else {
        return false;
    };
    if !head.is(tag::SEQUENCE) {
        return false;
    }
    let Some(content_type) = info.take(tag::OID).and_then(|o| o.oid()) else {
        return false;
    };
    if !is_message_type(&content_type) {
        return false;
    }
    // content [0] EXPLICIT: the content type's own SEQUENCE is inside.
    let Some((wrapper, mut content)) = info.enter() else {
        return content_type != OID_DATA;
    };
    if !wrapper.is_context(0) {
        return false;
    }
    let Some((inner_head, inner)) = content.enter() else {
        return false;
    };
    if !inner_head.is(tag::SEQUENCE) {
        // Plain data, or a shape this reader does not know.
        return false;
    }
    match content_type.as_str() {
        OID_ENVELOPED | OID_AUTH_ENVELOPED => match enveloped(inner) {
            Some(envelope) => {
                let what = if content_type == OID_AUTH_ENVELOPED {
                    "authenticated-enveloped data"
                } else {
                    "enveloped data"
                };
                emit_envelope(&envelope, what, format, size_bytes, occurrence, out);
                true
            }
            None => false,
        },
        OID_ENCRYPTED => match encrypted(inner) {
            Some(envelope) => {
                emit_envelope(
                    &envelope,
                    "encrypted data",
                    format,
                    size_bytes,
                    occurrence,
                    out,
                );
                true
            }
            None => false,
        },
        OID_SIGNED => signed(inner, format, occurrence, cx, out),
        // Known content types that hold nothing this reader reports.
        _ => false,
    }
}

/// The most parts of one mail that are read.
const MAX_MAIL_PARTS: usize = 16;
/// The most places in one mail at which a part is looked for.
const MAX_MAIL_CANDIDATES: usize = 64;
/// The longest base64 body of a part that is read.
const MAX_MAIL_BODY: usize = 64 * 1024 * 1024;

/// A part of a mail whose `Content-Type` names PKCS #7.
#[derive(Debug)]
struct MailPart {
    /// The line the body starts at
    line: u32,
    /// The body in base64, without its line breaks
    body: String,
    /// The `smime-type` parameter of the part, when it has one
    smime_type: Option<String>,
}

/// The `smime-type` parameter in a header that is in lower case, such as
/// `enveloped-data` or `signed-data`.
fn smime_type(header: &str) -> Option<String> {
    let at = header.find("smime-type=")?;
    let value: String = header
        .get(at + 11..)?
        .trim_start_matches('"')
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '-')
        .take(40)
        .collect();
    (!value.is_empty()).then_some(value)
}

/// The parts of a mail that hold a CMS message in base64: for every
/// `Content-Type` that names PKCS #7 (`application/pkcs7-mime`,
/// `application/pkcs7-signature` and their `x-` forms), the text after the
/// next empty line, up to the next MIME boundary.
///
/// The header of a signed mail names the type of its signature part in its
/// `protocol` parameter, so a name with no base64 after it is passed over.
///
/// The second value is true when the mail has more parts than are read.
fn smime_parts(text: &str) -> (Vec<MailPart>, bool) {
    // Lower case keeps the place of every character.
    let lower = text.to_ascii_lowercase();
    let mut parts = Vec::new();
    let mut from = 0usize;
    let mut candidates = 0usize;
    while let Some(found) = lower
        .get(from..)
        .and_then(|rest| rest.find("pkcs7-"))
        .map(|at| from + at)
    {
        candidates += 1;
        if parts.len() >= MAX_MAIL_PARTS || candidates > MAX_MAIL_CANDIDATES {
            return (parts, true);
        }
        from = found + 6;
        let before = lower.get(..found).unwrap_or("");
        let named = (before.ends_with("application/") || before.ends_with("application/x-"))
            && lower
                .get(from..)
                .is_some_and(|rest| rest.starts_with("mime") || rest.starts_with("signature"));
        if !named {
            continue;
        }
        let after = text.get(found..).unwrap_or("");
        // The header of this part ends at the first empty line.
        let unix = after.find("\n\n").map(|i| i + 2);
        let mail = after.find("\r\n\r\n").map(|i| i + 4);
        let Some(blank) = unix.into_iter().chain(mail).min() else {
            break;
        };
        let body_start = found + blank;
        let mut body = String::new();
        let mut empty_before = 0usize;
        for l in text.get(body_start..).unwrap_or("").lines() {
            let l = l.trim();
            if l.is_empty() {
                // Empty lines before the body are passed over; one after it
                // ends it.
                if body.is_empty() {
                    empty_before += 1;
                    continue;
                }
                break;
            }
            // The body ends at the next MIME boundary, and at any other
            // line that is not base64: a mail system may add text after it.
            let base64 = l
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'='));
            if !base64 || body.len() + l.len() > MAX_MAIL_BODY {
                break;
            }
            body.push_str(l);
        }
        if body.len() < 16 {
            continue;
        }
        let line = text
            .get(..body_start)
            .map_or(0, |above| above.matches('\n').count() + 1)
            + empty_before;
        parts.push(MailPart {
            line: u32::try_from(line).unwrap_or(u32::MAX),
            body,
            smime_type: lower.get(found..body_start).and_then(smime_type),
        });
    }
    (parts, false)
}

/// A MIME entity whose body is the CMS message itself and not base64 of it
/// (`Content-Transfer-Encoding: binary`), as a transfer between systems
/// writes it: where the body starts, and the `smime-type` of the entity.
fn binary_entity(head: &[u8]) -> Option<(usize, Option<String>)> {
    let unix = pem::find(head, b"\n\n").map(|i| i + 2);
    let mail = pem::find(head, b"\r\n\r\n").map(|i| i + 4);
    let start = unix.into_iter().chain(mail).min()?;
    let header = std::str::from_utf8(head.get(..start)?)
        .ok()?
        .to_ascii_lowercase();
    let named =
        header.contains("application/pkcs7-mime") || header.contains("application/x-pkcs7-mime");
    let binary = header
        .lines()
        .filter_map(|line| line.strip_prefix("content-transfer-encoding:"))
        .any(|value| value.trim() == "binary");
    (named && binary).then(|| (start, smime_type(&header)))
}

/// Say on the message that was just read what kind its mail part says it is.
fn note_smime_type(out: &mut Found, before: usize, smime_type: Option<&str>) {
    let Some(smime_type) = smime_type else {
        return;
    };
    for asset in out.assets.iter_mut().skip(before) {
        if asset.properties.keys().any(|key| key.starts_with("cms.")) {
            asset
                .properties
                .entry("smime.type".to_string())
                .or_insert_with(|| smime_type.to_string());
        }
    }
}

/// Read a binary CMS file, or an S/MIME mail.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    let rel = view.rel().to_string();
    let size = view.size();
    if head.first() == Some(&0x30) {
        // A large enveloped file: its recipients are at the start.
        let whole = view.full(cx.limits.max_file_bytes)?;
        let (data, cut): (Vec<u8>, bool) = match whole {
            Some(bytes) => (bytes.to_vec(), false),
            None => (view.head().to_vec(), true),
        };
        let depth = cx.limits.der_max_depth;
        // A file that ends before its message does is cut off too.
        let cut = cut || ber::parse(&data, depth).is_none();
        let message = Occurrence::at(&rel).context("CMS message");
        let stamp = Occurrence::at(&rel).context("time stamp");
        let mut found = Found::new();
        if read_content_info(&data, "CMS (DER)", Some(size), &message, cx, &mut found)
            || time_stamp(&data, &stamp, cx, &mut found)
        {
            found.partly_read |= cut;
            out.absorb(found);
        } else if cut && starts_a_message(&data, depth) {
            // The signers and certificates of a signed message stand behind
            // what it signs: past the part of the file that is read.
            out.partly_read = true;
        }
        return Ok(());
    }
    if !looks_like_text(head) {
        // A MIME header, then the message as it is.
        let Some((start, smime_type)) = binary_entity(head) else {
            return Ok(());
        };
        let whole = view.full(cx.limits.max_file_bytes)?;
        let (data, cut): (Vec<u8>, bool) = match whole {
            Some(bytes) => (bytes.to_vec(), false),
            None => (view.head().to_vec(), true),
        };
        let occurrence = Occurrence::at(&rel)
            .offset(u64::try_from(start).unwrap_or(0))
            .context("S/MIME message body (binary)".to_string());
        let mut found = Found::new();
        let der = data.get(start..).unwrap_or(&[]);
        let cut = cut || ber::parse(der, cx.limits.der_max_depth).is_none();
        if read_content_info(
            der,
            "S/MIME (binary)",
            Some(size),
            &occurrence,
            cx,
            &mut found,
        ) {
            found.partly_read |= cut;
            note_smime_type(&mut found, 0, smime_type.as_deref());
            out.absorb(found);
        } else if cut && starts_a_message(der, cx.limits.der_max_depth) {
            out.partly_read = true;
        }
        return Ok(());
    }
    let lower = String::from_utf8_lossy(head).to_ascii_lowercase();
    if !lower.contains("pkcs7-mime") && !lower.contains("pkcs7-signature") {
        return Ok(());
    }
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let text = crate::parse::text(data);
    let (parts, cut) = smime_parts(&text);
    out.partly_read |= cut;
    for part in parts {
        let Some(der) = pem::decode_base64_run(&part.body) else {
            continue;
        };
        let occurrence = Occurrence::at(&rel)
            .line(part.line)
            .context("S/MIME message body".to_string());
        let depth = cx.limits.der_max_depth;
        out.partly_read |= ber::parse(&der, depth).is_none() && starts_a_message(&der, depth);
        let before = out.assets.len();
        if read_content_info(&der, "S/MIME", Some(size), &occurrence, cx, out) {
            note_smime_type(out, before, part.smime_type.as_deref());
            // The search for bare structures comes to this text too.
            if let Some(mark) = keys::structure_mark(&der) {
                out.mark_read(mark);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    fn smime_parts(text: &str) -> Vec<MailPart> {
        super::smime_parts(text).0
    }

    use super::*;
    use crate::limits::Limits;
    use crate::parse::derw;

    /// A message that is encrypted with AES-256-CBC for the owner of an RSA
    /// key, with filler for all that is encrypted.
    pub(crate) fn for_an_rsa_key(filler: u8) -> Vec<u8> {
        let recipient = ktri(alg(RSA, Some(&null())));
        enveloped_data(&[recipient], AES256_CBC, &[filler; 64])
    }

    fn int(bytes: &[u8]) -> Vec<u8> {
        derw::element(0x02, bytes)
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

    fn octets(bytes: &[u8]) -> Vec<u8> {
        derw::element(0x04, bytes)
    }

    fn rid() -> Vec<u8> {
        // IssuerAndSerialNumber { issuer Name (empty), serial }
        derw::sequence(&[&derw::sequence(&[]), &int(&[1])])
    }

    fn ktri(key_alg: Vec<u8>) -> Vec<u8> {
        derw::sequence(&[&int(&[0]), &rid(), &key_alg, &octets(&[0x42; 32])])
    }

    fn content_info_of(content_type: &str, body: &[u8]) -> Vec<u8> {
        derw::sequence(&[
            &derw::oid(content_type).unwrap(),
            &derw::element(0xa0, body),
        ])
    }

    fn enveloped_data(recipients: &[Vec<u8>], cipher_oid: &str, content: &[u8]) -> Vec<u8> {
        let set = derw::element(0x31, &recipients.concat());
        let eci = derw::sequence(&[
            &derw::oid(OID_DATA).unwrap(),
            &alg(cipher_oid, Some(&octets(&[0u8; 16]))),
            &derw::element(0x80, content),
        ]);
        let ed = derw::sequence(&[&int(&[0]), &set, &eci]);
        content_info_of(OID_ENVELOPED, &ed)
    }

    fn cx(limits: &Limits) -> Ctx<'_> {
        Ctx {
            limits,
            now_unix: 1_800_000_000,
        }
    }

    fn names(found: &Found) -> Vec<String> {
        found.assets.iter().map(|a| a.name.clone()).collect()
    }

    const AES256_CBC: &str = "2.16.840.1.101.3.4.1.42";
    const AES128_WRAP: &str = "2.16.840.1.101.3.4.1.5";
    const RSA: &str = "1.2.840.113549.1.1.1";
    const RSA_OAEP: &str = "1.2.840.113549.1.1.7";

    #[test]
    fn rsa_key_transport_is_read_from_an_enveloped_message() {
        let der = enveloped_data(&[ktri(alg(RSA, Some(&null())))], AES256_CBC, &[9u8; 64]);
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS (DER)",
            &Occurrence::at("mail/a.p7m"),
            &cx(&limits),
            &mut found
        ));
        let n = names(&found);
        assert!(n.contains(&"RSA-PKCS1-1.5".to_string()));
        assert!(n.contains(&"AES-256-CBC".to_string()));
        let file = found
            .assets
            .iter()
            .find(|a| a.name == "CMS enveloped data: a.p7m")
            .unwrap();
        assert_eq!(file.properties.get("cms.recipients").unwrap(), "1");
        assert_eq!(
            file.properties.get("cms.recipients.key-transport").unwrap(),
            "1"
        );
        // The recipient key's size is not in the message.
        assert_eq!(file.basis, Basis::FamilyOnly);
        assert!(!found.partly_read);
        // No byte of the wrapped key or the content reaches the result.
        assert!(!format!("{found:?}").contains("66, 66, 66, 66"));
        // The padding has a finding, once and at the message.
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let said: Vec<&str> = inv
            .findings
            .iter()
            .filter(|f| f.rule == "weak/rsa-encryption-padding")
            .map(|f| f.asset_name.as_str())
            .collect();
        assert_eq!(said, ["CMS enveloped data: a.p7m"]);
    }

    #[test]
    fn oaep_does_not_default_a_present_unknown_or_broken_hash() {
        for hash in [alg("1.2.3.99", None), derw::sequence(&[])] {
            let params = derw::sequence(&[&derw::element(0xa0, &hash)]);
            let a = alg(RSA_OAEP, Some(&params));
            let id = ber::algorithm_identifier(&ber::parse(&a, 16).unwrap().0).unwrap();
            let spec = rsa_transport(&id).unwrap();
            assert_eq!(spec.family, Family::Unknown);
            assert!(spec.digest.is_none());
        }
    }

    #[test]
    fn rsa_oaep_names_its_digest_and_defaults_to_sha1() {
        let sha256 = alg("2.16.840.1.101.3.4.2.1", None);
        let params = derw::sequence(&[&derw::element(0xa0, &sha256)]);
        let der = enveloped_data(&[ktri(alg(RSA_OAEP, Some(&params)))], AES256_CBC, &[]);
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("a.p7m"),
            &cx(&limits),
            &mut found
        ));
        assert!(names(&found).contains(&"RSA-OAEP-SHA-256".to_string()));

        let der = enveloped_data(
            &[ktri(alg(RSA_OAEP, Some(&derw::sequence(&[]))))],
            AES256_CBC,
            &[],
        );
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("a.p7m"),
            &cx(&limits),
            &mut found
        ));
        assert!(names(&found).contains(&"RSA-OAEP-SHA-1".to_string()));
    }

    #[test]
    fn ecdh_key_agreement_names_the_curve_and_the_key_wrap() {
        // originator [0] EXPLICIT { originatorKey [1] { algorithm, publicKey } }
        let p256 = derw::oid("1.2.840.10045.3.1.7").unwrap();
        let originator_key = derw::element(
            0xa1,
            &[
                alg("1.2.840.10045.2.1", Some(&p256)),
                derw::bit_string(&[4, 1, 2]),
            ]
            .concat(),
        );
        let originator = derw::element(0xa0, &originator_key);
        // dhSinglePass-stdDH-sha256kdf-scheme with AES-128 key wrap
        let key_enc = alg("1.3.132.1.11.1", Some(&alg(AES128_WRAP, None)));
        let kari = derw::element(
            0xa1,
            &[int(&[3]), originator, key_enc, derw::sequence(&[])].concat(),
        );
        let der = enveloped_data(&[kari], AES256_CBC, &[]);
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("a.p7m"),
            &cx(&limits),
            &mut found
        ));
        let n = names(&found);
        assert!(n.contains(&"ECDHE-P-256".to_string()), "{n:?}");
        assert!(n.contains(&"SHA-256".to_string()), "{n:?}");
        assert!(n.contains(&"AES-128-KW".to_string()));
    }

    #[test]
    fn a_post_quantum_recipient_is_read_from_kem_recipient_info() {
        let kemri = derw::sequence(&[
            &int(&[0]),
            &rid(),
            &alg("2.16.840.1.101.3.4.4.2", None),
            &octets(&[7u8; 16]),
            &alg("1.2.840.113549.1.9.16.3.28", None),
            &int(&[32]),
            &alg("2.16.840.1.101.3.4.1.45", None),
        ]);
        let ori = derw::element(0xa4, &[derw::oid(OID_ORI_KEM).unwrap(), kemri].concat());
        let der = enveloped_data(&[ori], "2.16.840.1.101.3.4.1.46", &[]);
        let limits = Limits::default();
        let mut found = Found::new();
        let content = content_info_of(OID_AUTH_ENVELOPED, &{
            // The same body under the authenticated-enveloped type.
            let (outer, _) = ber::parse(&der, 16).unwrap();
            let mut m = outer.children();
            m.next();
            m.next().unwrap().content.to_vec()
        });
        assert!(content_info(
            &content,
            "CMS",
            &Occurrence::at("pq.p7m"),
            &cx(&limits),
            &mut found
        ));
        let n = names(&found);
        assert!(n.contains(&"ML-KEM-768".to_string()), "{n:?}");
        assert!(n.contains(&"HKDF-SHA-256".to_string()), "{n:?}");
        assert!(n.contains(&"AES-256-KW".to_string()));
        assert!(n.contains(&"AES-256-GCM".to_string()));
        assert!(n.contains(&"CMS authenticated-enveloped data: pq.p7m".to_string()));
        let file = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("CMS auth"))
            .unwrap();
        assert_eq!(
            file.properties
                .get("cms.recipients.key-encapsulation")
                .unwrap(),
            "1"
        );
        assert_eq!(file.basis, Basis::Read);
    }

    #[test]
    fn a_large_message_is_read_from_its_start_alone() {
        let der = enveloped_data(
            &[ktri(alg(RSA, Some(&null())))],
            AES256_CBC,
            &vec![9u8; 100_000],
        );
        // Only the first kilobyte is at hand.
        let start = &der[..1024];
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            start,
            "CMS",
            &Occurrence::at("big.p7m"),
            &cx(&limits),
            &mut found
        ));
        let n = names(&found);
        assert!(n.contains(&"RSA-PKCS1-1.5".to_string()));
        assert!(n.contains(&"AES-256-CBC".to_string()));
    }

    /// Signed data with one signature by RSA over a hash.
    fn signed_with(hash_oid: &str) -> Vec<u8> {
        let content = derw::sequence(&[&derw::oid(OID_DATA).unwrap()]);
        signed_over(&content, hash_oid)
    }

    /// The same, for what is signed with its type.
    fn signed_over(content: &[u8], hash_oid: &str) -> Vec<u8> {
        let digest = alg(hash_oid, Some(&null()));
        let signer_info = derw::sequence(&[
            &int(&[1]),
            &rid(),
            &digest,
            &alg(RSA, Some(&null())),
            &octets(&[0x42; 64]),
        ]);
        let sd = derw::sequence(&[
            &int(&[1]),
            &derw::element(0x31, &digest),
            content,
            &derw::element(0x31, &signer_info),
        ]);
        content_info_of(OID_SIGNED, &sd)
    }

    fn imprint_by(hash_oid: &str) -> Vec<u8> {
        derw::sequence(&[&alg(hash_oid, Some(&null())), &octets(&[0x31; 20])])
    }

    /// The answer of a time stamp authority: a status, and a token for data
    /// with this hash. The authority signs over SHA-256.
    pub(crate) fn time_stamp_over(hash_oid: &str) -> Vec<u8> {
        let status = derw::sequence(&[&int(&[0])]);
        derw::sequence(&[&status, &token_over(hash_oid)])
    }

    fn token_over(hash_oid: &str) -> Vec<u8> {
        let statement = derw::sequence(&[
            &int(&[1]),
            &derw::oid("1.2.3.4").unwrap(),
            &imprint_by(hash_oid),
            &int(&[9]),
            &derw::element(0x18, b"20260101000000Z"),
        ]);
        let wrapped = derw::element(0xa0, &octets(&statement));
        let content = derw::sequence(&[&derw::oid(OID_TIME_STAMP).unwrap(), &wrapped]);
        signed_over(&content, SHA256)
    }

    #[test]
    fn a_time_stamp_gives_its_signature_and_the_hash_of_the_data() {
        use crate::readers::signify::tests::judged;
        let entries = [
            "CMS signature (RSA-PKCS1-1.5-SHA-256): quantum/signature",
            "RSA-PKCS1-1.5-SHA-256: ",
            "SHA-1: lifecycle/hash-function-ends",
        ];
        // The answer, the token alone, and an answer named like a key.
        for (name, der) in [
            ("a.tsr", time_stamp_over(SHA1)),
            ("a.tst", token_over(SHA1)),
            ("a.der", time_stamp_over(SHA1)),
        ] {
            let (said, partly) = judged(name, &der);
            assert_eq!(said, entries, "{name}");
            assert!(!partly, "{name}");
        }
        let request = |hash: &str| derw::sequence(&[&int(&[1]), &imprint_by(hash), &int(&[7])]);
        let (said, partly) = judged("a.tsq", &request(SHA1));
        assert_eq!((said, partly), (vec![entries[2].to_string()], false));
        // A hash that nobody knows, and an identifier of something else.
        let unknown = "Unknown (hash algorithm OID 1.2.3.4): review/not-identified";
        assert_eq!(judged("a.tsq", &request("1.2.3.4")).0, [unknown]);
        let (said, _) = judged("a.tsr", &time_stamp_over("1.2.3.4"));
        assert!(said.iter().any(|entry| entry == unknown), "{said:?}");
        assert_eq!(judged("a.bin", &request(RSA)), (vec![], false));
        // An answer that says "no" has no token.
        let no = derw::sequence(&[&derw::sequence(&[&int(&[2])])]);
        assert_eq!(judged("a.tsr", &no), (vec![], false));
    }

    #[test]
    fn a_message_that_was_cut_off_is_said() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let stamp = time_stamp_over(SHA1);
        for length in [60, stamp.len() / 2, stamp.len() - 1] {
            assert!(scan("a.tsr", &stamp[..length]).partly_read, "{length}");
        }
        // Behind the statement: its hash is known already.
        let found = scan("a.tsr", &stamp[..stamp.len() - 1]);
        assert!(names(&found).contains(&"SHA-1".to_string()));
        let header = "Content-Type: application/pkcs7-mime; smime-type=signed-data\n";
        let binary = format!("{header}Content-Transfer-Encoding: binary\n\n");
        let text = format!("{header}Content-Transfer-Encoding: base64\n\n");
        for der in [
            signed_with(SHA256),
            enveloped_data(&[ktri(alg(RSA, Some(&null())))], AES256_CBC, &[9; 64]),
        ] {
            assert!(!scan("a.p7m", &der).partly_read);
            for length in [40, der.len() / 2, der.len() - 1] {
                let cut = &der[..length];
                assert!(scan("a.p7m", cut).partly_read, "{length}");
                let body = [binary.as_bytes(), cut].concat();
                assert!(scan("a.eml", &body).partly_read, "{length}");
                let body = text.clone() + &STANDARD.encode(cut);
                assert!(scan("a.eml", body.as_bytes()).partly_read, "{length}");
            }
        }
    }

    #[test]
    fn a_certificate_or_a_signer_that_is_not_read_is_said() {
        // An attribute certificate has the tag [1] or [2].
        let digest = alg(SHA256, Some(&null()));
        let content = derw::sequence(&[&derw::oid(OID_DATA).unwrap()]);
        let signer = derw::sequence(&[
            &int(&[1]),
            &rid(),
            &digest,
            &alg(RSA, Some(&null())),
            &octets(&[0x42; 64]),
        ]);
        let message = |certificates: &[u8], signers: &[u8]| {
            let members = [
                &int(&[1])[..],
                &derw::element(0x31, &digest),
                &content,
                &derw::element(0xa0, certificates),
                &derw::element(0x31, signers),
            ];
            content_info_of(OID_SIGNED, &derw::sequence(&members))
        };
        let certificate = crate::readers::x509::tests::certificate_with(&[]);
        assert!(!scan("a.p7m", &message(&certificate, &signer)).partly_read);
        let attributes = derw::element(0xa2, &[0x02, 1, 1]);
        for (certificates, signers) in [
            ([certificate.clone(), attributes].concat(), signer.clone()),
            (
                certificate,
                [signer, derw::sequence(&[&int(&[9])])].concat(),
            ),
        ] {
            let found = scan("a.p7m", &message(&certificates, &signers));
            assert!(found.partly_read);
            let entries = names(&found);
            assert!(entries.iter().any(|name| name.starts_with("CMS signature")));
        }
    }

    /// `openssl crl2pkcs7` writes such a bundle, with certificates or without.
    #[test]
    fn a_revocation_list_in_signed_data_is_read() {
        let digest = alg(SHA256, Some(&null()));
        let signature = alg("1.2.840.113549.1.1.11", Some(&null()));
        let content = derw::sequence(&[&derw::oid(OID_DATA).unwrap()]);
        let list = |next: &[u8]| {
            let issuer = derw::sequence(&[&derw::element(
                0x31,
                &derw::sequence(&[&derw::oid("2.5.4.3").unwrap(), &derw::element(0x0c, b"CA")]),
            )]);
            let signed = derw::sequence(&[
                &int(&[1]),
                &signature,
                &issuer,
                &derw::element(0x17, b"200101000000Z"),
                &derw::element(0x17, next),
            ]);
            derw::sequence(&[&signed, &signature, &derw::element(3, &[0, 7, 7])])
        };
        let message = |certificates: &[u8], lists: &[u8]| {
            let certificates = if certificates.is_empty() {
                Vec::new()
            } else {
                derw::element(0xa0, certificates)
            };
            let members = [
                &int(&[1])[..],
                &derw::element(0x31, &digest),
                &content,
                &certificates,
                &derw::element(0xa1, lists),
                &derw::element(0x31, &[]),
            ];
            content_info_of(OID_SIGNED, &derw::sequence(&members))
        };
        let due = |found: &Found| -> Vec<Option<String>> {
            let lists = found.assets.iter();
            lists
                .filter(|asset| asset.name.starts_with("revocation list"))
                .map(|asset| asset.properties.get("crl.newerListDue").cloned())
                .collect()
        };
        let old = Some("2021-01-01T00:00:00Z".to_string());
        let (over, open) = (list(b"210101000000Z"), list(b"400101000000Z"));
        let certificate = crate::readers::x509::tests::certificate_with(&[]);
        for certificates in [&[][..], &certificate] {
            let both = [over.clone(), open.clone()].concat();
            let found = scan("a.p7b", &message(certificates, &both));
            assert_eq!(due(&found), [old.clone(), None]);
            assert!(!found.partly_read);
        }
        // A form of revocation information that is not read, and a list that
        // is none, are said.
        let other = derw::element(0xa1, &derw::oid("1.3.6.1.5.5.7.16.2").unwrap());
        for unread in [other, derw::sequence(&[&int(&[9])])] {
            let found = scan(
                "a.p7b",
                &message(&certificate, &[over.clone(), unread].concat()),
            );
            assert_eq!(due(&found), std::slice::from_ref(&old));
            assert!(found.partly_read);
        }
        assert!(!scan("a.p7b", &message(&certificate, &[])).partly_read);
    }

    const SHA1: &str = "1.3.14.3.2.26";
    const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    const TRIPLE_DES: &str = "1.2.840.113549.3.7";

    #[test]
    fn two_blocks_in_one_line_are_two_entries() {
        use base64::Engine;
        // The name, the blocks and the identifier of each entry, by block.
        let entries = |text: &str| -> Vec<(String, Vec<String>, String)> {
            let limits = Limits::default();
            let mut view = FileView::from_bytes("mails.json", text.as_bytes().to_vec(), &limits);
            let mut found = Found::new();
            crate::readers::pemfile::read(&mut view, &cx(&limits), &mut found).unwrap();
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(found);
            inventory.finish();
            let mut entries: Vec<(String, Vec<String>, String)> = inventory
                .assets()
                .filter(|a| a.name.starts_with("CMS "))
                .map(|a| {
                    let blocks = a.occurrences.iter().map(|o| {
                        assert_eq!(o.line, Some(1));
                        o.context.clone().unwrap_or_default()
                    });
                    (a.name.clone(), blocks.collect(), a.bom_ref.clone())
                })
                .collect();
            entries.sort_by(|a, b| a.1.cmp(&b.1));
            entries
        };
        let block = |der: &[u8]| {
            let body = base64::engine::general_purpose::STANDARD.encode(der);
            format!("-----BEGIN CMS-----\\n{body}\\n-----END CMS-----\\n")
        };
        let envelope =
            |cipher| enveloped_data(&[ktri(alg(RSA, Some(&null())))], cipher, &[9u8; 64]);
        for (one, two, names) in [
            (
                signed_with(SHA256),
                signed_with(SHA1),
                [
                    "CMS signature (RSA-PKCS1-1.5-SHA-256)",
                    "CMS signature (RSA-PKCS1-1.5-SHA-1)",
                ],
            ),
            (
                envelope(AES256_CBC),
                envelope(TRIPLE_DES),
                [
                    "CMS enveloped data: mails.json",
                    "CMS enveloped data: mails.json",
                ],
            ),
        ] {
            let (one, two) = (block(&one), block(&two));
            let both = entries(&format!("{{\"a\": \"{one}\", \"b\": \"{two}\"}}\n"));
            let said: Vec<_> = both.iter().map(|e| (e.0.as_str(), e.1.clone())).collect();
            assert_eq!(
                said,
                [
                    (names[0], vec!["PEM block 1: CMS".to_string()]),
                    (names[1], vec!["PEM block 2: CMS".to_string()])
                ]
            );
            // The first has the identifier that it has alone in its line.
            assert_eq!(entries(&format!("{{\"a\": \"{one}\"}}\n")), both[..1]);
        }
    }

    #[test]
    fn signed_data_gives_the_signers_algorithm_and_digest() {
        let der = signed_with(SHA256);
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("a.p7s"),
            &cx(&limits),
            &mut found
        ));
        let n = names(&found);
        assert!(n.contains(&"RSA-PKCS1-1.5-SHA-256".to_string()));
        assert!(n.contains(&"CMS signature (RSA-PKCS1-1.5-SHA-256)".to_string()));
    }

    /// One signer: its digest, whether it has signed attributes, and its
    /// signature algorithm.
    fn signer_info(digest: &str, attributes: bool, signature: &[u8]) -> Vec<u8> {
        let attributes = if attributes {
            derw::element(0xa0, &alg(OID_DATA, None))
        } else {
            Vec::new()
        };
        derw::sequence(&[
            &int(&[1]),
            &rid(),
            &alg(digest, None),
            &attributes,
            signature,
            &octets(&[0x42; 64]),
        ])
    }

    /// The entries and the findings of a message with these signers. Its list
    /// of digests at the start names SHA-256 only.
    fn signed_by(signers: &[Vec<u8>]) -> crate::model::Inventory {
        let sd = derw::sequence(&[
            &int(&[1]),
            &derw::element(0x31, &alg(SHA256, None)),
            &derw::sequence(&[&derw::oid(OID_DATA).unwrap()]),
            &derw::element(0x31, &signers.concat()),
        ]);
        let mut found = Found::new();
        assert!(content_info(
            &content_info_of(OID_SIGNED, &sd),
            "CMS",
            &Occurrence::at("a.p7s"),
            &cx(&Limits::default()),
            &mut found
        ));
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        crate::assess::assess(&mut inventory);
        inventory
    }

    /// The name, the properties and the weak rules of the signature of the
    /// signer with this number.
    fn signature(
        inventory: &crate::model::Inventory,
        number: usize,
    ) -> (
        String,
        std::collections::BTreeMap<String, String>,
        Vec<&'static str>,
    ) {
        let asset = inventory
            .assets()
            .find(|a| {
                a.properties
                    .get("cms.signer")
                    .is_some_and(|n| *n == number.to_string())
            })
            .unwrap();
        let mut rules: Vec<&'static str> = inventory
            .findings
            .iter()
            .filter(|f| f.asset == asset.bom_ref && !f.rule.starts_with("quantum/"))
            .map(|f| f.rule)
            .collect();
        rules.sort_unstable();
        (asset.name.clone(), asset.properties.clone(), rules)
    }

    const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
    const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";
    const ED25519: &str = "1.3.101.112";
    const ED448: &str = "1.3.101.113";
    const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
    const RSA_PSS: &str = "1.2.840.113549.1.1.10";
    const SHA512: &str = "2.16.840.1.101.3.4.2.3";

    #[test]
    fn the_message_digest_beside_a_signature_is_said_and_judged() {
        for (digest, name, algorithm, rules) in [
            (SHA512, "SHA-512", ML_DSA_65, vec![]),
            (SHA1, "SHA-1", ML_DSA_87, vec!["weak/sha1-signature"]),
            (SHA256, "SHA-256", ML_DSA_87, vec!["weak/pre-hash"]),
            (SHA1, "SHA-1", ED25519, vec!["weak/sha1-signature"]),
            (SHA512, "SHA-512", ED25519, vec![]),
            (SHA1, "SHA-1", RSA_SHA256, vec!["weak/sha1-signature"]),
            (
                "1.2.840.113549.2.5",
                "MD5",
                RSA_SHA256,
                vec!["weak/broken-hash"],
            ),
            (
                "2.16.840.1.101.3.4.2.4",
                "SHA-224",
                RSA_SHA256,
                vec!["lifecycle/hash-function-ends"],
            ),
        ] {
            let inventory = signed_by(&[signer_info(digest, true, &alg(algorithm, None))]);
            let (_, properties, found) = signature(&inventory, 1);
            assert_eq!(properties["cms.digestAlgorithm"], name);
            assert_eq!(found, rules, "{name} beside {algorithm}");
            // The digest is an entry of its own, and the signature uses it.
            let entry = inventory.assets().find(|a| a.name == name).unwrap();
            assert!(inventory.assets().any(|a| {
                a.properties.contains_key("cms.signer")
                    && a.references().contains(&entry.bom_ref.as_str())
            }));
            // It is said once, at the signature.
            assert!(!inventory.findings.iter().any(|f| f.asset == entry.bom_ref));
        }
    }

    /// RFC 9814, section 4: with signed attributes the hash has to be twice
    /// as long as the one in the tree of SLH-DSA; RFC 9882 speaks of ML-DSA.
    #[test]
    fn a_short_message_digest_names_the_standard_of_its_signature() {
        const SLH_128S: &str = "2.16.840.1.101.3.4.3.20";
        const SLH_256S: &str = "2.16.840.1.101.3.4.3.24";
        for (digest, algorithm, source) in [
            (SHA256, SLH_256S, Some("RFC 9814, section 4")),
            (SHA512, SLH_256S, None),
            (SHA256, SLH_128S, None),
            (SHA256, ML_DSA_65, Some("RFC 9882, section 3.3")),
        ] {
            let inventory = signed_by(&[signer_info(digest, true, &alg(algorithm, None))]);
            let sources: Vec<_> = inventory
                .findings
                .iter()
                .filter(|f| f.rule == "weak/pre-hash")
                .map(|f| f.source.to_string())
                .collect();
            assert_eq!(sources, source.into_iter().collect::<Vec<_>>());
        }
    }

    #[test]
    fn a_digest_that_the_signature_names_already_is_not_said_twice() {
        let inventory = signed_by(&[signer_info(SHA1, true, &alg(RSA, Some(&null())))]);
        let (name, properties, rules) = signature(&inventory, 1);
        assert_eq!(name, "CMS signature (RSA-PKCS1-1.5-SHA-1)");
        assert_eq!(properties["cms.digestAlgorithm"], "SHA-1");
        assert_eq!(rules, ["weak/sha1-signature"]);
        assert!(!inventory.assets().any(|a| a.name == "SHA-1"));
    }

    #[test]
    fn without_signed_attributes_the_digest_has_no_part() {
        for algorithm in [ML_DSA_87, ED25519, RSA_SHA256] {
            let inventory = signed_by(&[signer_info(SHA1, false, &alg(algorithm, None))]);
            let (_, properties, rules) = signature(&inventory, 1);
            assert_eq!(properties["cms.digestAlgorithm"], "SHA-1");
            assert!(properties["cms.digestAlgorithm.note"].starts_with("has no part"));
            assert!(rules.is_empty(), "{rules:?}");
            assert!(!inventory.assets().any(|a| a.name == "SHA-1"));
        }
        // An unknown one is not held against such a signature, but it is
        // against one that takes its hash from it, or has signed attributes.
        for (attributes, algorithm, asks) in [
            (false, ML_DSA_87, false),
            (true, ML_DSA_87, true),
            (false, RSA, true),
        ] {
            let inventory = signed_by(&[signer_info("1.2.3.4", attributes, &alg(algorithm, None))]);
            let (_, properties, rules) = signature(&inventory, 1);
            assert_eq!(properties["cms.digestAlgorithmOid"], "1.2.3.4");
            assert_eq!(rules.contains(&"review/not-identified"), asks);
        }
    }

    #[test]
    fn edwards_curves_have_the_digest_that_their_standard_asks_for() {
        let shake = "2.16.840.1.101.3.4.2.18";
        for (digest, algorithm, note) in [
            (SHA512, ED25519, None),
            (
                SHA256,
                ED25519,
                Some("RFC 8419, section 3.1, asks for SHA-512 with Ed25519"),
            ),
            (shake, ED448, None),
            (
                SHA512,
                ED448,
                Some("RFC 8419, section 3.2, asks for SHAKE256 with Ed448"),
            ),
        ] {
            let inventory = signed_by(&[signer_info(digest, true, &alg(algorithm, None))]);
            let (_, properties, rules) = signature(&inventory, 1);
            let said = properties.get("cms.digestAlgorithm.note");
            assert_eq!(said.map(String::as_str), note);
            assert!(rules.is_empty(), "{rules:?}");
        }
    }

    #[test]
    fn the_hash_of_rsa_pss_is_the_one_in_its_parameters() {
        let empty = derw::sequence(&[]);
        let sha256 = derw::sequence(&[&derw::element(0xa0, &alg(SHA256, None))]);
        let signers = [
            signer_info(SHA256, true, &alg(RSA_PSS, Some(&empty))),
            signer_info(SHA256, true, &alg(RSA_PSS, Some(&sha256))),
            signer_info(SHA512, false, &alg(ML_DSA_65, None)),
            signer_info(SHA256, true, &alg(RSA_PSS, None)),
        ];
        let inventory = signed_by(&signers);
        let (name, properties, rules) = signature(&inventory, 1);
        assert_eq!(name, "CMS signature (RSA-PSS-SHA-1)");
        assert_eq!(rules, ["weak/sha1-signature"]);
        assert_eq!(properties["cms.digestAlgorithm"], "SHA-256");
        assert!(properties["cms.digestAlgorithm.note"].contains("RFC 4056"));
        assert_eq!(properties["signature.pss.saltLength"], "20");
        let (name, properties, rules) = signature(&inventory, 2);
        assert_eq!(name, "CMS signature (RSA-PSS-SHA-256)");
        assert!(rules.is_empty());
        assert!(!properties.contains_key("cms.digestAlgorithm.note"));
        assert_eq!(properties["signature.pss.maskFunction"], "MGF1 with SHA-1");
        // Each signer has its own.
        let (name, properties, _) = signature(&inventory, 3);
        assert_eq!(name, "CMS signature (ML-DSA-65)");
        assert_eq!(properties["cms.digestAlgorithm"], "SHA-512");
        // Without parameters no hash is guessed.
        let (name, _, rules) = signature(&inventory, 4);
        assert!(name.contains("RSA-PSS hash parameters missing"), "{name}");
        assert_eq!(rules, ["review/not-identified"]);
    }

    #[test]
    fn a_message_says_the_mask_of_each_rsa_oaep_recipient() {
        let hash = derw::element(0xa0, &alg(SHA256, None));
        let mgf1 = alg("1.2.840.113549.1.1.8", Some(&alg(SHA256, None)));
        let one = derw::sequence(&[&hash]);
        let two = derw::sequence(&[&hash, &derw::element(0xa1, &mgf1)]);
        let der = enveloped_data(
            &[
                ktri(alg(RSA_OAEP, Some(&one))),
                ktri(alg(RSA_OAEP, Some(&two))),
                ktri(alg(RSA, Some(&null()))),
            ],
            AES256_CBC,
            &[],
        );
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("a.p7m"),
            &cx(&Limits::default()),
            &mut found
        ));
        let message = found
            .assets
            .iter()
            .find(|a| a.properties.contains_key("cms.recipients"))
            .unwrap();
        let mask = |n: usize| {
            let name = format!("cms.recipient.{n}.oaep.maskFunction");
            message.properties.get(&name).map(String::as_str)
        };
        assert_eq!(
            [mask(1), mask(2), mask(3)],
            [Some("MGF1 with SHA-1"), Some("MGF1 with SHA-256"), None]
        );
    }

    #[test]
    fn encrypted_data_gives_cipher_and_key_derivation() {
        let kdf_params = derw::sequence(&[&octets(&[1u8; 8]), &int(&[0x27, 0x10])]);
        let kdf = alg("1.2.840.113549.1.5.12", Some(&kdf_params));
        let scheme = alg(AES256_CBC, Some(&octets(&[0u8; 16])));
        let pbes2 = alg(
            "1.2.840.113549.1.5.13",
            Some(&derw::sequence(&[&kdf, &scheme])),
        );
        let eci = derw::sequence(&[
            &derw::oid(OID_DATA).unwrap(),
            &pbes2,
            &derw::element(0x80, &[1; 32]),
        ]);
        let ed = derw::sequence(&[&int(&[0]), &eci]);
        let der = content_info_of(OID_ENCRYPTED, &ed);
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("a.bin"),
            &cx(&limits),
            &mut found
        ));
        let n = names(&found);
        assert!(n.contains(&"PBKDF2-SHA-1".to_string()));
        assert!(n.contains(&"AES-256-CBC".to_string()));
        let file = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("CMS encrypted"))
            .unwrap();
        assert_eq!(
            file.properties.get("protection.kdf.iterations").unwrap(),
            "10000"
        );
    }

    #[test]
    fn an_unknown_derivation_cannot_hide_behind_a_known_content_cipher() {
        for cipher in [AES256_CBC, "1.2.3.98"] {
            let params = derw::sequence(&[&alg("1.2.3.99", None), &alg(cipher, None)]);
            let pbe = alg("1.2.840.113549.1.5.13", Some(&params));
            let eci = derw::sequence(&[
                &derw::oid(OID_DATA).unwrap(),
                &pbe,
                &derw::element(0x80, &[1; 32]),
            ]);
            let doc = content_info_of(OID_ENCRYPTED, &derw::sequence(&[&int(&[0]), &eci]));
            let mut found = Found::new();
            assert!(content_info(
                &doc,
                "CMS",
                &Occurrence::at("test.cms"),
                &cx(&Limits::default()),
                &mut found
            ));
            let n = names(&found);
            assert!(n.iter().any(|s| s.contains("1.2.3.99")), "{n:?}");
            assert!(n.iter().any(|s| s.contains(if cipher == AES256_CBC {
                "AES-256-CBC"
            } else {
                cipher
            })));
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            crate::assess::assess(&mut inv);
            let policy = crate::assess::policy::Policy::built_in("cnsa-2.0")
                .unwrap()
                .unwrap();
            crate::assess::policy::apply(&mut inv, &[policy]);
            assert!(inv
                .findings
                .iter()
                .any(|f| f.rule == "review/not-identified"));
            assert!(
                inv.findings
                    .iter()
                    .any(|f| f.rule == "policy/cnsa-2.0"
                        && f.severity == crate::model::Severity::High)
            );
        }
    }

    #[test]
    fn unknown_kem_and_password_wraps_are_kept_with_their_derivations() {
        let kemri = derw::sequence(&[
            &int(&[0]),
            &rid(),
            &alg("2.16.840.1.101.3.4.4.2", None),
            &octets(&[0; 16]),
            &alg("1.2.3.66", None),
            &int(&[32]),
            &alg("1.2.3.77", None),
            &octets(&[1; 16]),
        ]);
        let kem = derw::element(0xa4, &[derw::oid(OID_ORI_KEM).unwrap(), kemri].concat());
        let pw = derw::element(
            0xa3,
            &[
                int(&[0]),
                derw::element(0xa0, &derw::oid("1.2.3.88").unwrap()),
                alg("1.2.3.99", None),
                octets(&[1; 16]),
            ]
            .concat(),
        );
        let doc = enveloped_data(&[kem, pw], AES256_CBC, &[]);
        let mut found = Found::new();
        assert!(content_info(
            &doc,
            "CMS",
            &Occurrence::at("test.cms"),
            &cx(&Limits::default()),
            &mut found
        ));
        for oid in ["1.2.3.66", "1.2.3.77", "1.2.3.88", "1.2.3.99"] {
            assert!(names(&found).iter().any(|s| s.contains(oid)), "{oid}");
        }
    }

    #[test]
    fn what_is_not_cms_is_turned_away() {
        let limits = Limits::default();
        let mut found = Found::new();
        let occ = Occurrence::at("x");
        assert!(!content_info(&[], "CMS", &occ, &cx(&limits), &mut found));
        assert!(!content_info(
            &[0x30, 0x03, 0x02, 0x01, 0x00],
            "CMS",
            &occ,
            &cx(&limits),
            &mut found
        ));
        let other = content_info_of("1.2.3.4", &derw::sequence(&[]));
        assert!(!content_info(&other, "CMS", &occ, &cx(&limits), &mut found));
        assert!(found.assets.is_empty());
    }

    /// The first part of a mail that holds a CMS message.
    fn smime_body(text: &str) -> Option<(u32, String)> {
        smime_parts(text)
            .into_iter()
            .next()
            .map(|part| (part.line, part.body))
    }

    fn scan(name: &str, bytes: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let mut found = Found::new();
        read(&mut view, &cx(&limits), &mut found).unwrap();
        found
    }

    #[test]
    fn a_mail_with_more_parts_than_are_read_says_so() {
        let part = "Content-Type: application/pkcs7-mime\n\nMIIBAAAAAAAAAAAAAAAAAAAA\n\n";
        let read = |count: usize| {
            let (parts, cut) = super::smime_parts(&part.repeat(count));
            (parts.len(), cut)
        };
        assert_eq!(read(MAX_MAIL_PARTS), (MAX_MAIL_PARTS, false));
        assert_eq!(read(MAX_MAIL_PARTS + 1), (MAX_MAIL_PARTS, true));
        let names = "application/pkcs7-other ".repeat(MAX_MAIL_CANDIDATES + 1);
        assert!(super::smime_parts(&names).1);
    }

    #[test]
    fn every_part_of_a_mail_is_looked_at() {
        // A signed mail: its header names the type of the signature part,
        // the first part is the text, the second the signature.
        let mail = "MIME-Version: 1.0\nContent-Type: multipart/signed; \
                    protocol=\"application/x-pkcs7-signature\"; micalg=\"sha-256\"; boundary=\"b1\"\n\nThis is an S/MIME \
                    signed message\n\n--b1\nContent-Type: text/plain\n\nhello\n--b1\nContent-Type: \
                    application/x-pkcs7-signature; name=\"smime.p7s\"\nContent-Transfer-Encoding: \
                    base64\n\nMIIBAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBB\n--b1--\n";
        let parts = smime_parts(mail);
        assert_eq!(parts.len(), 1, "{parts:?}");
        assert_eq!(parts[0].body, "MIIBAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBB");
        assert_eq!(parts[0].line, 14);
        assert_eq!(parts[0].smime_type, None);
        // Two messages in one mail, with the line endings of mail.
        let two = "Content-Type: application/pkcs7-mime; smime-type=\"enveloped-data\"\r\n\r\nMIIBAAAAAAAAAAAAAAAA\r\n--x\r\nContent-Type: \
                   application/pkcs7-mime; smime-type=signed-data\r\n\r\nMIICBBBBBBBBBBBBBBBB\r\n";
        let parts = smime_parts(two);
        assert_eq!(parts.len(), 2);
        assert_eq!(parts[0].smime_type.as_deref(), Some("enveloped-data"));
        assert_eq!(parts[1].smime_type.as_deref(), Some("signed-data"));
        assert_eq!(parts[1].body, "MIICBBBBBBBBBBBBBBBB");
        // Text that a mail system added after the body does not hide it,
        // and an empty line more before the body does not move its place.
        let footer = "Content-Type: application/pkcs7-mime\n\n\nMIIBAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBB\n\n-- \nSent through a \
                      list\n";
        let parts = smime_parts(footer);
        assert_eq!(parts.len(), 1, "{parts:?}");
        assert_eq!(parts[0].body, "MIIBAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBB");
        assert_eq!(parts[0].line, 4);
        let direct =
            "Content-Type: application/pkcs7-mime\n\nMIIBAAAAAAAAAAAAAAAA\nScanned by a gateway.\n";
        assert_eq!(smime_parts(direct).len(), 1);
        // The words alone, with nothing after them.
        assert!(
            smime_parts("We send application/pkcs7-mime mail.\n\nAs written in the manual.\n")
                .is_empty()
        );
        assert!(smime_parts("application/pkcs7-mime").is_empty());
    }

    #[test]
    fn a_mail_part_is_read_with_its_place_and_its_kind() {
        use base64::engine::general_purpose::STANDARD;
        use base64::Engine;
        let der = enveloped_data(&[ktri(alg(RSA, Some(&null())))], AES256_CBC, &[9u8; 64]);
        let mail = format!(
            "From: a@example.org\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data\n\
             Content-Transfer-Encoding: base64\n\n{}\n",
            STANDARD.encode(&der)
        );
        let found = scan("mail/a.eml", mail.as_bytes());
        let file = found
            .assets
            .iter()
            .find(|a| a.name == "CMS enveloped data: a.eml")
            .unwrap();
        assert_eq!(file.occurrences[0].line, Some(5));
        assert_eq!(file.properties["smime.type"], "enveloped-data");
    }

    #[test]
    fn a_message_sent_as_it_is_after_a_mail_header_is_read() {
        let der = enveloped_data(
            &[ktri(alg(RSA_OAEP, Some(&derw::sequence(&[]))))],
            AES256_CBC,
            &[9u8; 64],
        );
        let mut file = b"MIME-Version: 1.0\r\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data; \
                         name=\"smime.p7m\"\r\nContent-Transfer-Encoding: binary\r\n\r\n"
            .to_vec();
        let start = file.len();
        file.extend(&der);
        let found = scan("as2/payload.p7m", &file);
        let message = found
            .assets
            .iter()
            .find(|a| a.name == "CMS enveloped data: payload.p7m")
            .unwrap();
        assert_eq!(message.occurrences[0].offset, Some(start as u64));
        assert_eq!(message.properties["smime.type"], "enveloped-data");
        assert!(names(&found).iter().any(|n| n.starts_with("RSA-OAEP")));
        // The same header before bytes that are no message, and a header
        // that does not say the body is binary.
        let mut other = file.get(..start).unwrap().to_vec();
        other.extend([0xFFu8; 200]);
        assert!(scan("as2/other.p7m", &other).is_empty());
        let mut base64_named =
            b"Content-Type: application/pkcs7-mime\r\nContent-Transfer-Encoding: base64\r\n\r\n"
                .to_vec();
        base64_named.extend(&der);
        assert!(scan("as2/odd.p7m", &base64_named).is_empty());
    }

    #[test]
    fn the_body_of_an_smime_mail_is_found() {
        let mail = "From: a@example.org\nMIME-Version: 1.0\nContent-Type: application/pkcs7-mime; smime-type=enveloped-data;\n name=smime.p7m\nContent-Transfer-Encoding: base64\n\nMIIBAAAAAAAAAAAAAAAA\nBBBBBBBBBBBBBBBBBBBB\n";
        let (line, body) = smime_body(mail).unwrap();
        assert_eq!(line, 7);
        assert_eq!(body, "MIIBAAAAAAAAAAAAAAAABBBBBBBBBBBBBBBBBBBB");
        assert!(smime_body("Content-Type: text/plain\n\nhello\n").is_none());
    }

    #[test]
    fn a_kem_recipient_that_names_no_key_wrap_is_not_passed_over() {
        let kemri = derw::sequence(&[
            &int(&[0]),
            &rid(),
            &alg("2.16.840.1.101.3.4.4.2", None),
            &octets(&[7u8; 16]),
            &alg("1.2.840.113549.1.9.16.3.28", None),
            &int(&[32]),
        ]);
        let recipient = derw::element(0xa4, &[derw::oid(OID_ORI_KEM).unwrap(), kemri].concat());
        let der = enveloped_data(&[recipient], AES256_CBC, &[]);
        let limits = Limits::default();
        let mut found = Found::new();
        assert!(content_info(
            &der,
            "CMS",
            &Occurrence::at("pq.p7m"),
            &cx(&limits),
            &mut found
        ));
        assert!(found.partly_read, "{:?}", names(&found));
    }

    #[test]
    fn each_password_of_a_message_keeps_its_own_rounds() {
        let recipient = |prf: &str, rounds: &[u8]| {
            let params = derw::sequence(&[&octets(&[1; 8]), &int(rounds), &alg(prf, None)]);
            let kdf = [derw::oid("1.2.840.113549.1.5.12").unwrap(), params].concat();
            let wrap = alg(
                "1.2.840.113549.1.9.16.3.9",
                Some(&alg(AES256_CBC, Some(&octets(&[0; 16])))),
            );
            derw::element(
                0xa3,
                &[
                    int(&[0]),
                    derw::element(0xa0, &kdf),
                    wrap,
                    octets(&[0x42; 32]),
                ]
                .concat(),
            )
        };
        let strong = recipient("1.2.840.113549.2.9", &[0x03, 0x0d, 0x40]);
        let weak = recipient("1.2.840.113549.2.11", &[100]);
        for both in [[strong.clone(), weak.clone()], [weak, strong]] {
            let der = enveloped_data(&both, AES256_CBC, &[9; 64]);
            let limits = Limits::default();
            let mut found = Found::new();
            let at = Occurrence::at("a.p7m");
            assert!(content_info(&der, "CMS", &at, &cx(&limits), &mut found));
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(found);
            inventory.finish();
            crate::assess::assess(&mut inventory);
            let said: Vec<&str> = inventory
                .findings
                .iter()
                .filter(|found| found.rule == "protection/low-iteration-count")
                .map(|found| found.message.as_str())
                .collect();
            assert_eq!(
                said,
                [
                    "The password-based protection uses PBKDF2-SHA-512 with 100 iterations, \
                     below the recommended minimum of 1000."
                ]
            );
        }
    }
}
