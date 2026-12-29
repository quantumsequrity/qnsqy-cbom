//! X.509 certificates, certification requests (PKCS #10) and certificate
//! revocation lists.
//!
//! Names, validity, serial number and extensions are read with the
//! `x509-parser` crate, for parsing only. The algorithms are read with this
//! tool's own reader, so that an algorithm the crate does not know is still
//! reported by its identifier. No trust decision is made: the one signature
//! that is looked at is that of a certificate on itself, to find out whether
//! its own RSA key has made it.

use super::keys::{self, KeyFacts};
use crate::knowledge::oids::{self, Meaning};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, CertExtension, CertState, CertificateAsset, Family,
    Fingerprint, Found, HashAlg, MaterialAsset, MaterialType, Occurrence, Related, RsaScheme,
};
use crate::parse::ber::{self, tag, AlgorithmIdentifier};
use crate::parse::{hex, prime, sha256_hex};
use ::time::format_description::well_known::Rfc3339;
use ::time::OffsetDateTime;
use x509_parser::asn1_rs::Tag;
use x509_parser::objects::{oid2abbrev, oid_registry};
use x509_parser::prelude::*;
use x509_parser::public_key::PublicKey;

/// A timestamp in RFC 3339, in UTC.
#[must_use]
pub fn rfc3339(unix: i64) -> Option<String> {
    OffsetDateTime::from_unix_timestamp(unix)
        .ok()?
        .format(&Rfc3339)
        .ok()
}

/// The signature algorithm of an `AlgorithmIdentifier`, refined by its
/// parameters (the digest of RSASSA-PSS) and by the signer's key when the
/// signer is known (a self-signed certificate, a request).
pub(super) fn signature_spec(
    alg: &AlgorithmIdentifier<'_>,
    signer: Option<&AlgorithmSpec>,
) -> AlgorithmSpec {
    let Some(mut spec) = oids::signature(&alg.oid) else {
        return AlgorithmSpec::unknown(format!("signature algorithm OID {}", alg.oid));
    };
    if oids::meaning(&alg.oid) == Some(Meaning::RsaPss) {
        spec = keys::rsa_digest(alg, spec.scheme(RsaScheme::Pss));
    }
    if let Some(key) = signer {
        if spec.family == key.family
            || (spec.family == Family::Ecdsa && key.family == Family::Ec)
            || (spec.family == Family::Lms && key.family == Family::Lms)
            || (spec.family == Family::Xmss && key.family == Family::Xmss)
        {
            if spec.key_bits.is_none() {
                spec.key_bits = key.key_bits;
            }
            if spec.curve.is_none() {
                spec.curve = key.curve;
            }
            if spec.parameter_set.is_none() {
                spec.parameter_set.clone_from(&key.parameter_set);
            }
        }
    }
    spec
}

/// The three parts of a signed structure (`SEQUENCE { toBeSigned,
/// signatureAlgorithm, signature }`): the bytes of the first part and the
/// algorithm identifier.
fn signed_parts(der: &[u8], depth: u32) -> Option<(&[u8], AlgorithmIdentifier<'_>)> {
    let (outer, _) = ber::parse(der, depth)?;
    if !outer.is(tag::SEQUENCE) {
        return None;
    }
    let mut members = outer.children();
    let tbs = members.take(tag::SEQUENCE)?;
    let alg = ber::algorithm_identifier(&members.take(tag::SEQUENCE)?)?;
    members.take(tag::BIT_STRING)?;
    Some((tbs.raw, alg))
}

fn general_name(name: &GeneralName<'_>) -> String {
    match name {
        GeneralName::DNSName(s) => format!("DNS:{s}"),
        GeneralName::RFC822Name(s) => format!("email:{s}"),
        GeneralName::URI(s) => format!("URI:{s}"),
        GeneralName::DirectoryName(n) => format!("DirName:{n}"),
        GeneralName::IPAddress(bytes) => match bytes.len() {
            4 => {
                let parts: Vec<String> = bytes.iter().map(u8::to_string).collect();
                format!("IP:{}", parts.join("."))
            }
            16 => {
                let groups: Vec<String> = bytes
                    .chunks(2)
                    .map(|pair| {
                        let hi = pair.first().copied().unwrap_or(0);
                        let lo = pair.get(1).copied().unwrap_or(0);
                        format!("{:x}", (u16::from(hi) << 8) | u16::from(lo))
                    })
                    .collect();
                format!("IP:{}", groups.join(":"))
            }
            _ => "IP:(unreadable)".to_string(),
        },
        GeneralName::RegisteredID(oid) => format!("RID:{}", oid.to_id_string()),
        GeneralName::OtherName(oid, _) => format!("otherName:{}", oid.to_id_string()),
        _ => "other".to_string(),
    }
}

fn key_usage_text(usage: &KeyUsage) -> String {
    let mut parts = Vec::new();
    for (set, name) in [
        (usage.digital_signature(), "digitalSignature"),
        (usage.non_repudiation(), "nonRepudiation"),
        (usage.key_encipherment(), "keyEncipherment"),
        (usage.data_encipherment(), "dataEncipherment"),
        (usage.key_agreement(), "keyAgreement"),
        (usage.key_cert_sign(), "keyCertSign"),
        (usage.crl_sign(), "cRLSign"),
        (usage.encipher_only(), "encipherOnly"),
        (usage.decipher_only(), "decipherOnly"),
    ] {
        if set {
            parts.push(name);
        }
    }
    parts.join(", ")
}

fn extended_key_usage_text(eku: &ExtendedKeyUsage<'_>) -> String {
    let mut parts: Vec<String> = Vec::new();
    for (set, name) in [
        (eku.any, "anyExtendedKeyUsage"),
        (eku.server_auth, "serverAuth"),
        (eku.client_auth, "clientAuth"),
        (eku.code_signing, "codeSigning"),
        (eku.email_protection, "emailProtection"),
        (eku.time_stamping, "timeStamping"),
        (eku.ocsp_signing, "OCSPSigning"),
    ] {
        if set {
            parts.push(name.to_string());
        }
    }
    parts.extend(eku.other.iter().map(|oid| oid.to_id_string()));
    parts.join(", ")
}

/// What the extensions say about how the key may be used.
#[derive(Debug, Default, Clone)]
struct Usage {
    key_usage: Option<String>,
    signs: bool,
    encrypts: bool,
    agrees: bool,
    ca: bool,
    /// The key identifiers the certificate gives, of its own key and of its
    /// issuer's key: one for each extension that has one
    own_key_ids: Vec<Vec<u8>>,
    issuer_key_ids: Vec<Vec<u8>>,
}

impl Usage {
    /// Whether the key identifiers say that the issuer's key is the
    /// certificate's own key. `None` when the certificate does not give both,
    /// or gives one of them more than once.
    fn same_key(&self) -> Option<bool> {
        match (self.own_key_ids.as_slice(), self.issuer_key_ids.as_slice()) {
            ([own], [issuer]) => Some(own == issuer),
            _ => None,
        }
    }
}

/// The most extensions read of one certificate: it may carry any number, and
/// a hostile one shall not grow the output.
const MAX_EXTENSIONS: usize = 200;

fn extensions(list: &[X509Extension<'_>], usage: &mut Usage) -> Vec<CertExtension> {
    const MAX_VALUE_CHARS: usize = 2000;
    // A list that is longer than what is shown says so.
    let shown = |mut items: Vec<String>, most: usize, all: usize| {
        if all > most {
            items.push(format!("... ({all} in all)"));
        }
        Some(items.join(", "))
    };
    let mut out = Vec::new();
    for ext in list.iter().take(MAX_EXTENSIONS) {
        let (name, value, common): (String, Option<String>, bool) = match ext.parsed_extension() {
            ParsedExtension::BasicConstraints(bc) => {
                usage.ca = bc.ca;
                let mut text = format!("CA:{}", if bc.ca { "TRUE" } else { "FALSE" });
                if let Some(len) = bc.path_len_constraint {
                    text.push_str(&format!(", pathlen:{len}"));
                }
                ("basicConstraints".to_string(), Some(text), true)
            }
            ParsedExtension::KeyUsage(ku) => {
                let text = key_usage_text(ku);
                usage.signs = ku.digital_signature() || ku.key_cert_sign() || ku.crl_sign();
                usage.encrypts = ku.key_encipherment() || ku.data_encipherment();
                usage.agrees = ku.key_agreement();
                usage.key_usage = Some(text.clone());
                ("keyUsage".to_string(), Some(text), true)
            }
            ParsedExtension::ExtendedKeyUsage(eku) => (
                "extendedKeyUsage".to_string(),
                Some(extended_key_usage_text(eku)),
                true,
            ),
            ParsedExtension::SubjectAlternativeName(san) => {
                let names: Vec<String> = san
                    .general_names
                    .iter()
                    .take(100)
                    .map(general_name)
                    .collect();
                (
                    "subjectAlternativeName".to_string(),
                    shown(names, 100, san.general_names.len()),
                    true,
                )
            }
            ParsedExtension::AuthorityKeyIdentifier(aki) => {
                usage
                    .issuer_key_ids
                    .extend(aki.key_identifier.as_ref().map(|k| k.0.to_vec()));
                (
                    "authorityKeyIdentifier".to_string(),
                    aki.key_identifier.as_ref().map(|k| hex(k.0)),
                    true,
                )
            }
            ParsedExtension::SubjectKeyIdentifier(ski) => {
                usage.own_key_ids.push(ski.0.to_vec());
                ("subjectKeyIdentifier".to_string(), Some(hex(ski.0)), true)
            }
            ParsedExtension::AuthorityInfoAccess(aia) => {
                let items: Vec<String> = aia
                    .accessdescs
                    .iter()
                    .take(20)
                    .map(|d| {
                        let method = match d.access_method.to_id_string().as_str() {
                            "1.3.6.1.5.5.7.48.1" => "OCSP".to_string(),
                            "1.3.6.1.5.5.7.48.2" => "CA Issuers".to_string(),
                            other => other.to_string(),
                        };
                        format!("{method} - {}", general_name(&d.access_location))
                    })
                    .collect();
                (
                    "authorityInformationAccess".to_string(),
                    shown(items, 20, aia.accessdescs.len()),
                    true,
                )
            }
            ParsedExtension::CertificatePolicies(policies) => {
                let ids: Vec<String> = policies
                    .iter()
                    .take(50)
                    .map(|p| p.policy_id.to_id_string())
                    .collect();
                (
                    "certificatePolicies".to_string(),
                    shown(ids, 50, policies.len()),
                    true,
                )
            }
            ParsedExtension::CRLDistributionPoints(points) => {
                let mut uris: Vec<String> = Vec::new();
                let mut all = 0usize;
                for point in points.iter() {
                    if let Some(DistributionPointName::FullName(names)) = &point.distribution_point
                    {
                        all += names.len();
                        let room = 50usize.saturating_sub(uris.len());
                        uris.extend(names.iter().take(room).map(general_name));
                    }
                }
                (
                    "crlDistributionPoints".to_string(),
                    shown(uris, 50, all),
                    true,
                )
            }
            ParsedExtension::SCT(list) => (
                "signedCertificateTimestamp".to_string(),
                Some(format!("{} timestamp(s)", list.len())),
                true,
            ),
            _ => (ext.oid.to_id_string(), None, false),
        };
        let value = value.map(|mut v| {
            if v.len() > MAX_VALUE_CHARS {
                let mut cut = MAX_VALUE_CHARS;
                while !v.is_char_boundary(cut) && cut > 0 {
                    cut -= 1;
                }
                v.truncate(cut);
                v.push_str(" ...");
            }
            v
        });
        out.push(CertExtension {
            name,
            value,
            common,
            critical: ext.critical,
        });
    }
    out
}

/// Refine an elliptic-curve key's family by the certificate's key usage: a
/// key limited to key agreement is an ECDH key, a key limited to signing is
/// an ECDSA key. A key with both uses, or none stated, stays as it is.
fn refine_by_usage(facts: &mut KeyFacts, usage: &Usage) {
    if facts.spec.family == Family::Ec {
        if usage.agrees && !usage.signs {
            facts.spec.family = Family::Ecdh;
        } else if usage.signs && !usage.agrees {
            facts.spec.family = Family::Ecdsa;
        }
    }
}

/// A distinguished name as text. Old certificates hold letters that the type
/// of their string does not allow, such as Latin-1 in a T61String. One such
/// letter does not lose the whole name: the bytes are read as Latin-1.
fn name_text(name: &X509Name<'_>) -> String {
    let registry = oid_registry();
    if let Ok(text) = name.to_string_with_registry(registry) {
        return text;
    }
    let attribute = |attribute: &AttributeTypeAndValue<'_>| {
        let kind = oid2abbrev(attribute.attr_type(), registry)
            .map_or_else(|_| attribute.attr_type().to_id_string(), str::to_string);
        let value = attribute.attr_value();
        let text = if value.tag() == Tag::BmpString {
            let units: Vec<u16> = value
                .data
                .as_chunks::<2>()
                .0
                .iter()
                .map(|pair| u16::from_be_bytes(*pair))
                .collect();
            String::from_utf16_lossy(&units)
        } else {
            match std::str::from_utf8(value.data) {
                Ok(text) => text.to_string(),
                Err(_) => value.data.iter().map(|b| char::from(*b)).collect(),
            }
        };
        format!("{kind}={text}")
    };
    name.iter_rdn()
        .map(|rdn| rdn.iter().map(attribute).collect::<Vec<_>>().join(" + "))
        .collect::<Vec<_>>()
        .join(", ")
}

/// How it is known whether a certificate is signed with its own key.
pub(crate) const SELF_SIGNED_BY: &str = "x509.selfSignedBy";
/// The value when the signature was tried with the key.
pub(crate) const BY_THE_SIGNATURE: &str = "signature";

/// The digest in these bytes, when they are the DER of a digest (`DigestInfo`
/// of RFC 8017, section 9.2) of this hash and nothing else: `SEQUENCE {
/// SEQUENCE { OID, NULL }, OCTET STRING }`, the NULL also left out. Every
/// length is short and has to fit. Whoever looks away from one of these points
/// takes a number that somebody without the key has made.
fn digest_info(bytes: &[u8], hash: HashAlg) -> Option<&[u8]> {
    let [0x30, whole, 0x30, first, rest @ ..] = bytes else {
        return None;
    };
    let (algorithm, digest) = rest.split_at_checked(usize::from(*first))?;
    let algorithm = algorithm.strip_suffix(&[0x05, 0]).unwrap_or(algorithm);
    let ([0x06, long, oid @ ..], [0x04, size, digest @ ..]) = (algorithm, digest) else {
        return None;
    };
    let fits = usize::from(*whole) == rest.len() + 2
        && usize::from(*long) == oid.len()
        && usize::from(*size) == digest.len()
        && u32::from(*size) * 8 == hash.output_bits()
        && ber::oid_to_string(oid).and_then(|oid| oids::hash(&oid)) == Some(hash);
    fits.then_some(digest)
}

/// The digest of these bytes, by the hashes that certificates are signed with.
/// `None` for one that this tool does not compute.
fn digest_of(bytes: &[u8], hash: HashAlg) -> Option<Vec<u8>> {
    use sha2::Digest;
    Some(match hash {
        HashAlg::Md2 => md2::Md2::digest(bytes).to_vec(),
        HashAlg::Md5 => md5::Md5::digest(bytes).to_vec(),
        HashAlg::Sha1 => sha1::Sha1::digest(bytes).to_vec(),
        HashAlg::Sha224 => sha2::Sha224::digest(bytes).to_vec(),
        HashAlg::Sha256 => sha2::Sha256::digest(bytes).to_vec(),
        HashAlg::Sha384 => sha2::Sha384::digest(bytes).to_vec(),
        HashAlg::Sha512 => sha2::Sha512::digest(bytes).to_vec(),
        HashAlg::Sha512_224 => sha2::Sha512_224::digest(bytes).to_vec(),
        HashAlg::Sha512_256 => sha2::Sha512_256::digest(bytes).to_vec(),
        _ => return None,
    })
}

/// Whether the key that a certificate carries has made the signature on it.
/// The right RSA key turns a signature of PKCS #1 v1.5 into the block of RFC
/// 8017, section 9.2: `00 01 FF ... FF 00` and the DER of the digest of the
/// certificate up to its end. Another key gives a number without a form.
/// `None` when this cannot be tried: another kind of signature, numbers that
/// are too large, or a hash that this tool does not compute, such as MD4.
fn made_with_own_key(cert: &X509Certificate<'_>, signature: &AlgorithmSpec) -> Option<bool> {
    if signature.rsa_scheme != Some(RsaScheme::Pkcs1v15Signature) {
        return None;
    }
    let hash = signature.digest?;
    let key = match cert.public_key().parsed().ok()? {
        PublicKey::RSA(key) => key,
        // A key that was not read may be the one.
        PublicKey::Unknown(_) => return None,
        // Such a signature is made with an RSA key, so with another one.
        _ => return Some(false),
    };
    let without_zeros = |number: &[u8]| -> Vec<u8> {
        number
            .iter()
            .copied()
            .skip_while(|byte| *byte == 0)
            .collect()
    };
    let (n, e) = (without_zeros(key.modulus), without_zeros(key.exponent));
    let made = without_zeros(&cert.signature_value.data);
    if (made.len(), &made) >= (n.len(), &n) {
        return Some(false);
    }
    if e.len() > 4 {
        return None;
    }
    let exponent = e.iter().fold(0, |all, byte| (all << 8) | u32::from(*byte));
    // The exponent of a valid key is at least 3 (RFC 8017, section 3.1). With 1
    // the signature is the block itself, and anybody can write it.
    if exponent < 3 {
        return Some(false);
    }
    let block = prime::power_modulo(&made, exponent, &n)?;
    let digest = block.strip_prefix(&[0, 1]).and_then(|rest| {
        let filled = rest.iter().take_while(|byte| **byte == 0xff).count();
        (filled >= 8)
            .then(|| rest.get(filled..))
            .flatten()?
            .strip_prefix(&[0])
    });
    let Some(digest) = digest.and_then(|digest| digest_info(digest, hash)) else {
        return Some(false);
    };
    digest_of(cert.tbs_certificate.as_ref(), hash).map(|own| own == digest)
}

/// Add an X.509 certificate to the result. Returns its identifier, or
/// `None` when `der` is not a certificate.
pub fn certificate(
    der: &[u8],
    format: &str,
    file_extension: &str,
    now_unix: i64,
    depth: u32,
    occurrence: &Occurrence,
    out: &mut Found,
) -> Option<String> {
    let (rest, cert) = X509Certificate::from_der(der).ok()?;
    let raw = der.get(..der.len().checked_sub(rest.len())?)?;
    let (tbs_raw, sig_alg) = signed_parts(raw, depth)?;
    let tbs = &cert.tbs_certificate;

    let mut usage = Usage::default();
    let exts = extensions(tbs.extensions(), &mut usage);
    out.partly_read |= tbs.extensions().len() > MAX_EXTENSIONS;

    // The subject's public key.
    let mut key = keys::read_spki(tbs.subject_pki.raw, depth).unwrap_or_else(|| KeyFacts {
        spec: AlgorithmSpec::unknown("certificate key not read"),
        basis: Basis::Assumed,
        oid: None,
        spki: Some(tbs.subject_pki.raw.to_vec()),
        public_bytes: None,
        public_name: None,
        notes: Vec::new(),
    });
    refine_by_usage(&mut key, &usage);
    let key_ref = keys::emit_public_key(out, &key, "X.509 SubjectPublicKeyInfo", occurrence);

    // The algorithm the issuer signed with. For a self-signed certificate the
    // signer's key is the subject's key, so its size or curve is known.
    // Matching names alone make a certificate self-issued, not self-signed:
    // RFC 5280, lines 1194 to 1196: "If the names in the issuer and subject
    // field in a certificate match ... then the certificate is self-issued",
    // and line 1500: "The signature on a self-signed certificate is generated
    // with the private key associated with the certificate's subject public
    // key ... In this case, the subject and authority key identifiers would be
    // identical". So it is called self-signed only when both identifiers are
    // there and equal, and another key is taken for the issuer's when they
    // differ.
    //
    // Identifiers are what a certificate says of itself. An RSA signature is
    // tried with the key, and what comes out counts.
    let self_issued = tbs.subject.as_raw() == tbs.issuer.as_raw();
    let tried = self_issued
        .then(|| made_with_own_key(&cert, &signature_spec(&sig_alg, None)))
        .flatten();
    let same_key = tried.or_else(|| usage.same_key());
    let own_key_signs = self_issued && same_key != Some(false);
    let sig_spec = signature_spec(&sig_alg, own_key_signs.then_some(&key.spec));
    // The scheme and digest are read from the certificate. The signer's key
    // size is not in it unless the certificate is self-signed, and the name
    // of the algorithm then simply carries no size.
    let sig_ref = keys::emit_signature_algorithm(out, &sig_spec, &sig_alg, occurrence);

    let not_before = tbs.validity.not_before.timestamp();
    let not_after = tbs.validity.not_after.timestamp();
    let state = if not_after < not_before {
        // Such a certificate did not expire and will not begin, on any day.
        (
            CertState::Deactivated,
            Some("never valid: its time ends before it begins".to_string()),
        )
    } else if now_unix < not_before {
        (
            CertState::PreActivation,
            Some("not yet valid at the time of the scan".to_string()),
        )
    } else if now_unix > not_after {
        (
            CertState::Deactivated,
            Some("expired at the time of the scan".to_string()),
        )
    } else {
        (CertState::Active, None)
    };

    let subject = name_text(&tbs.subject);
    let issuer = name_text(&tbs.issuer);
    let fingerprint = sha256_hex(raw);
    let bom_ref = format!(
        "crypto/certificate/{}",
        fingerprint.get(..32).unwrap_or(&fingerprint)
    );
    let cert_asset = CertificateAsset {
        serial: Some(hex(tbs.raw_serial()).to_uppercase()),
        subject: Some(subject.clone()),
        issuer: Some(issuer),
        not_before: rfc3339(not_before),
        not_after: rfc3339(not_after),
        signature_algorithm: Some(sig_ref.clone()),
        subject_public_key: Some(key_ref.clone()),
        format: Some(format.to_string()),
        file_extension: if file_extension.is_empty() {
            None
        } else {
            Some(file_extension.to_string())
        },
        fingerprint: Some(Fingerprint {
            alg: "SHA-256",
            hex: fingerprint,
        }),
        states: vec![state],
        extensions: exts,
        related: vec![
            Related::new("algorithm", &sig_ref),
            Related::new("publicKey", &key_ref),
        ],
    };
    let name = if subject.is_empty() {
        format!("certificate {}", hex(tbs.raw_serial()).to_uppercase())
    } else {
        subject
    };
    let mut asset = Asset::new(
        bom_ref.clone(),
        name,
        AssetKind::Certificate(Box::new(cert_asset)),
        Basis::Read,
        occurrence.clone(),
    )
    .with_all(keys::rsa_notes(&sig_alg))
    .with("x509.version", (tbs.version.0 + 1).to_string())
    .with("x509.selfIssued", self_issued.to_string())
    .with("x509.ca", usage.ca.to_string())
    .with(
        crate::output::cyclonedx::SIGNED_PART_SHA256,
        sha256_hex(tbs_raw),
    )
    // The names as the certificate encodes them. A CMS message names the
    // certificate of a recipient by the issuer's name and the serial
    // number, and a certificate names its issuer by the issuer's subject.
    .with(
        crate::link::ISSUER_NAME_SHA256,
        sha256_hex(tbs.issuer.as_raw()),
    )
    .with("x509.subjectNameSha256", sha256_hex(tbs.subject.as_raw()))
    .with("x509.signatureAlgorithmOid", sig_alg.oid.clone())
    .with("x509.notBeforeUnix", not_before.to_string())
    .with("x509.notAfterUnix", not_after.to_string());
    // Said only where the certificate shows it, one way or the other.
    if !self_issued || same_key.is_some() {
        asset = asset.with(
            "x509.selfSigned",
            (self_issued && same_key == Some(true)).to_string(),
        );
    }
    if self_issued && same_key.is_some() {
        let how = if tried.is_some() {
            BY_THE_SIGNATURE
        } else {
            "identifiers"
        };
        asset = asset.with(SELF_SIGNED_BY, how);
    }
    if let Some(ku) = &usage.key_usage {
        asset = asset.with("x509.keyUsage", ku.clone());
        // How the key may be used decides whether data encrypted with it can
        // be harvested now: recorded for the assessment. Only a certificate
        // that states its key usage says so. Without the extension the key
        // may be used for anything (RFC 5280, 4.2.1.3), and the assessment
        // then goes by the algorithm: an RSA key may encrypt.
        let confidentiality = usage.encrypts || usage.agrees;
        asset = asset.with("key.usedForConfidentiality", confidentiality.to_string());
    }
    out.add(asset);
    out.uses(&bom_ref, &sig_ref);
    out.uses(&bom_ref, &key_ref);
    Some(bom_ref)
}

/// Add a PKCS #10 certification request to the result.
pub fn request(der: &[u8], depth: u32, occurrence: &Occurrence, out: &mut Found) -> Option<String> {
    let (rest, csr) = X509CertificationRequest::from_der(der).ok()?;
    let raw = der.get(..der.len().checked_sub(rest.len())?)?;
    let (_, sig_alg) = signed_parts(raw, depth)?;
    let info = &csr.certification_request_info;
    let key = keys::read_spki(info.subject_pki.raw, depth)?;
    let key_ref = keys::emit_public_key(out, &key, "PKCS#10 SubjectPublicKeyInfo", occurrence);
    // A request is signed with the key it carries.
    let sig_spec = signature_spec(&sig_alg, Some(&key.spec));
    let sig_ref = keys::emit_signature_algorithm(out, &sig_spec, &sig_alg, occurrence);
    let id = sha256_hex(raw);
    let bom_ref = format!("crypto/certificate-request/{}", id.get(..32).unwrap_or(&id));
    let mut material = MaterialAsset::new(MaterialType::Other);
    material.format = Some("PKCS#10".to_string());
    material.algorithm = Some(sig_ref.clone());
    material.fingerprint = Some(Fingerprint {
        alg: "SHA-256",
        hex: id,
    });
    material.related = vec![
        Related::new("algorithm", &sig_ref),
        Related::new("publicKey", &key_ref),
    ];
    let subject = name_text(&info.subject);
    let asset = Asset::new(
        bom_ref.clone(),
        format!("certificate request: {subject}"),
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        occurrence.clone(),
    )
    .with_all(keys::rsa_notes(&sig_alg))
    .with("kind", "certificate-request")
    .with("pkcs10.subject", subject)
    .described("A request for a certificate. It carries the public key and is signed with it.");
    out.add(asset);
    out.uses(&bom_ref, &sig_ref);
    out.uses(&bom_ref, &key_ref);
    Some(bom_ref)
}

/// Add the public key that a browser has made and signed (`SPKAC`): a
/// `SignedPublicKeyAndChallenge`, whose first part holds the key and a text
/// chosen by the server. The text is not shown.
pub(super) fn signed_public_key(
    der: &[u8],
    depth: u32,
    occurrence: &Occurrence,
    out: &mut Found,
) -> Option<()> {
    let (signed, algorithm) = signed_parts(der, depth)?;
    let key = ber::sequence(signed, depth)?.take(tag::SEQUENCE)?;
    let facts = keys::read_spki(key.raw, depth)?;
    keys::emit_public_key(out, &facts, "Netscape SPKAC", occurrence);
    let signature = signature_spec(&algorithm, Some(&facts.spec));
    keys::emit_signature_algorithm(out, &signature, &algorithm, occurrence);
    Some(())
}

/// The property with the date on which a newer list than this one was due.
pub(crate) const NEWER_LIST_DUE: &str = "crl.newerListDue";

/// Add a certificate revocation list to the result. The next update is "the
/// date by which the next CRL will be issued" (RFC 5280, section 5.1.2.5):
/// after it a newer list was due, and the list has no end of its own.
pub fn revocation_list(
    der: &[u8],
    now_unix: i64,
    depth: u32,
    occurrence: &Occurrence,
    out: &mut Found,
) -> Option<String> {
    let (rest, crl) = CertificateRevocationList::from_der(der).ok()?;
    let raw = der.get(..der.len().checked_sub(rest.len())?)?;
    let (_, sig_alg) = signed_parts(raw, depth)?;
    let sig_spec = signature_spec(&sig_alg, None);
    let sig_ref = keys::emit_signature_algorithm(out, &sig_spec, &sig_alg, occurrence);
    let id = sha256_hex(raw);
    let bom_ref = format!("crypto/revocation-list/{}", id.get(..32).unwrap_or(&id));
    let mut material = MaterialAsset::new(MaterialType::Other);
    material.format = Some("X.509 CRL".to_string());
    material.algorithm = Some(sig_ref.clone());
    material.fingerprint = Some(Fingerprint {
        alg: "SHA-256",
        hex: id,
    });
    material.updated = rfc3339(crl.last_update().timestamp());
    let next = crl.next_update().map(|time| time.timestamp());
    material.expires = next.and_then(rfc3339);
    let due = next.filter(|next| now_unix > *next).and_then(rfc3339);
    let mut place = occurrence.clone();
    if let Some(due) = &due {
        let note = format!("a newer list was due on {due}");
        place.context = Some(match place.context.take() {
            Some(have) => format!("{have}, {note}"),
            None => note,
        });
    }
    material.related = vec![Related::new("algorithm", &sig_ref)];
    let issuer = name_text(crl.issuer());
    let revoked = crl.iter_revoked_certificates().count();
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("revocation list: {issuer}"),
        AssetKind::Material(Box::new(material)),
        Basis::Read,
        place,
    )
    .with_all(keys::rsa_notes(&sig_alg))
    .with("kind", "revocation-list")
    .with("crl.issuer", issuer)
    .with("crl.revokedCertificates", revoked.to_string())
    .described("A certificate revocation list, signed by its issuer.");
    if let Some(due) = due {
        asset = asset.with(NEWER_LIST_DUE, due);
    }
    if next.is_none() {
        asset = asset.with("crl.nextUpdate", "not stated");
    }
    out.add(asset);
    out.uses(&bom_ref, &sig_ref);
    Some(bom_ref)
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::parse::derw;

    fn oid(dotted: &str) -> Vec<u8> {
        derw::oid(dotted).unwrap()
    }

    /// A name made of one common name.
    fn name(common_name: &str) -> Vec<u8> {
        let attribute = derw::sequence(&[
            &oid("2.5.4.3"),
            &derw::element(0x0c, common_name.as_bytes()),
        ]);
        derw::sequence(&[&derw::element(0x31, &attribute)])
    }

    /// An extension: its identifier, whether it is critical, its value.
    fn extension(dotted: &str, critical: bool, value: &[u8]) -> Vec<u8> {
        let id = oid(dotted);
        let value = derw::element(0x04, value);
        if critical {
            derw::sequence(&[&id, &derw::element(0x01, &[0xff]), &value])
        } else {
            derw::sequence(&[&id, &value])
        }
    }

    /// Basic constraints that say "not a CA": an empty SEQUENCE.
    fn not_a_ca() -> Vec<u8> {
        extension("2.5.29.19", false, &derw::sequence(&[]))
    }

    /// The key usage extension with one byte of flags. The parser turns the
    /// byte around: 0x80 is digitalSignature, 0x08 is keyAgreement.
    fn key_usage(unused_bits: u8, flags: u8) -> Vec<u8> {
        extension(
            "2.5.29.15",
            true,
            &derw::element(0x03, &[unused_bits, flags]),
        )
    }

    /// RFC 5280, section 5.1.2.5: "the date by which the next CRL will be
    /// issued". A list has no end of its own.
    #[test]
    fn a_list_after_which_a_newer_one_was_due_says_so() {
        let algorithm = derw::sequence(&[&oid("1.2.840.113549.1.1.11"), &derw::element(5, &[])]);
        let list = |next: Option<&[u8]>| {
            let next = next.map(|next| derw::element(0x17, next));
            let signed = derw::sequence(&[
                &derw::element(2, &[1]),
                &algorithm,
                &name("CA"),
                &derw::element(0x17, b"200101000000Z"),
                &next.unwrap_or_default(),
            ]);
            derw::sequence(&[&signed, &algorithm, &derw::element(3, &[0, 7, 7])])
        };
        // 2021-01-01T00:00:00Z
        const DUE: i64 = 1_609_459_200;
        let stated = Some(&b"210101000000Z"[..]);
        for (next, now, due) in [
            (stated, DUE + 1, true),
            (stated, DUE, false),
            (stated, DUE - 1, false),
            (None, DUE + 1, false),
        ] {
            let mut found = Found::new();
            let place = Occurrence::at("a.crl");
            let reference = revocation_list(&list(next), now, 32, &place, &mut found).unwrap();
            let mut inventory = crate::model::Inventory::new(10);
            inventory.absorb(found);
            inventory.finish();
            crate::assess::assess(&mut inventory);
            let entry = inventory.get(&reference).unwrap();
            let AssetKind::Material(material) = &entry.kind else {
                panic!("a list");
            };
            let date = "2021-01-01T00:00:00Z";
            assert_eq!(material.expires.as_deref(), next.map(|_| date));
            assert_eq!(material.state, None);
            let said = entry.properties.get("crl.newerListDue");
            assert_eq!(said.map(String::as_str), due.then_some(date));
            let note = entry.occurrences[0].context.as_deref();
            let words = "a newer list was due on 2021-01-01T00:00:00Z";
            assert_eq!(note, due.then_some(words));
            let without = entry.properties.get("crl.nextUpdate");
            assert_eq!(without.is_some(), next.is_none());
            let of_the_list = inventory.findings.iter().filter(|f| f.asset == reference);
            let lifecycle: Vec<&str> = of_the_list
                .filter(|f| f.rule.starts_with("lifecycle/"))
                .map(|f| f.rule)
                .collect();
            let rule = due.then_some("lifecycle/newer-revocation-list-due");
            assert_eq!(lifecycle, Vec::from_iter(rule), "{now}");
        }
    }

    #[test]
    fn what_stands_behind_a_certificate_in_its_block_is_said() {
        use base64::Engine;
        let limits = crate::limits::Limits::default();
        let cx = crate::readers::Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let certificate = certificate_with(&[]);
        let scan = |label: &str, behind: &[u8]| {
            let whole = [certificate.as_slice(), behind].concat();
            let body = base64::engine::general_purpose::STANDARD.encode(whole);
            let lines: Vec<String> = body
                .as_bytes()
                .chunks(64)
                .map(|line| String::from_utf8_lossy(line).into_owned())
                .collect();
            let text = format!(
                "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
                lines.join("\n")
            );
            let mut view = crate::fsio::FileView::from_bytes("a.crt", text.into_bytes(), &limits);
            crate::readers::read_file(&mut view, &cx).0
        };
        let certificates = |found: &Found| {
            let list = found.assets.iter();
            list.filter(|a| matches!(a.kind, AssetKind::Certificate(_)))
                .count()
        };
        let more = certificate_with(&[]);
        for behind in [&b"what is this text?"[..], &more, &[0, 0, 7]] {
            let found = scan("CERTIFICATE", behind);
            assert!(certificates(&found) >= 1 && found.partly_read, "{behind:?}");
        }
        // Padding, and what OpenSSL writes behind a trusted certificate.
        for behind in [&b""[..], b"\n", b"\r\n", &[0, 0]] {
            let found = scan("CERTIFICATE", behind);
            assert!(
                certificates(&found) == 1 && !found.partly_read,
                "{behind:?}"
            );
        }
        let trust = [0x30, 0x03, 0x0c, 0x01, 0x61];
        assert!(!scan("TRUSTED CERTIFICATE", &trust).partly_read);
        assert!(scan("CERTIFICATE", &trust).partly_read);
        assert!(scan("TRUSTED CERTIFICATE", &[&trust[..], b"more"].concat()).partly_read);
        // Under a label that nobody knows the certificate is read by its form,
        // so the same holds there.
        let found = scan("DATA OF SOME TOOL", b"what is this text?");
        assert!(certificates(&found) == 1 && found.partly_read);
        let found = scan("DATA OF SOME TOOL", b"");
        assert!(certificates(&found) == 1 && !found.partly_read);
        // The body of an encrypted key is no structure, whatever its bytes
        // look like: it is said as not read, once.
        let body = base64::engine::general_purpose::STANDARD.encode([0x30, 0x03, 2, 1, 7, 9, 9, 9]);
        let label = "RSA PRIVATE KEY";
        let text = format!(
            "-----BEGIN {label}-----\nProc-Type: 4,ENCRYPTED\n\
             DEK-Info: AES-256-CBC,00112233445566778899AABBCCDDEEFF\n\n{body}\n\
             -----END {label}-----\n"
        );
        let mut view = crate::fsio::FileView::from_bytes("a.key", text.into_bytes(), &limits);
        let found = crate::readers::read_file(&mut view, &cx).0;
        assert!(!found.partly_read);
        let unread = |a: &Asset| a.properties.get("read").is_some_and(|v| v == "false");
        assert_eq!(found.assets.iter().filter(|a| unread(a)).count(), 1);
    }

    #[test]
    fn the_key_of_a_certificate_is_no_find_of_its_own_where_a_line_starts_with_it() {
        use base64::Engine;
        let limits = crate::limits::Limits::default();
        let cx = crate::readers::Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut starts_a_line = 0;
        // The name of the issuer moves the key by one byte at a time. A line
        // of 64 characters holds 48 bytes.
        for length in 1..=48 {
            let der = certificate_of(&"a".repeat(length), &[]);
            let body = base64::engine::general_purpose::STANDARD.encode(der);
            let lines: Vec<String> = body
                .as_bytes()
                .chunks(64)
                .map(|line| String::from_utf8_lossy(line).into_owned())
                .collect();
            starts_a_line += usize::from(lines.iter().any(|l| l.starts_with("MFkwEwYHKoZIzj0CAQ")));
            let text = format!(
                "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
                lines.join("\n")
            );
            let mut view = crate::fsio::FileView::from_bytes("a.pem", text.into_bytes(), &limits);
            let found = crate::readers::read_file(&mut view, &cx).0;
            assert!(!found.partly_read, "{length}");
            let places = found.assets.iter().flat_map(|a| &a.occurrences);
            assert!(
                places.into_iter().all(|o| o.location == "a.pem"),
                "{length}"
            );
        }
        assert_eq!(starts_a_line, 1);
    }

    /// A version 3 certificate made for this test with the extensions
    /// given: an EC key on P-256 (filler bytes, no real key), issued by
    /// another name, signed with filler bytes.
    pub(in crate::readers) fn certificate_with(extensions: &[Vec<u8>]) -> Vec<u8> {
        certificate_of("ca.test", extensions)
    }

    /// The same certificate with another issuer.
    fn certificate_of(issuer: &str, extensions: &[Vec<u8>]) -> Vec<u8> {
        let point = crate::parse::ecpoint::sample::point(crate::model::Curve::P256, 0x11);
        certificate_on("1.2.840.10045.3.1.7", &point, issuer, extensions)
    }

    /// The same certificate with a key on another curve.
    fn certificate_on(curve: &str, point: &[u8], issuer: &str, extensions: &[Vec<u8>]) -> Vec<u8> {
        let signature = derw::sequence(&[&oid("1.2.840.10045.4.3.3")]);
        let spki = derw::sequence(&[
            &derw::sequence(&[&oid("1.2.840.10045.2.1"), &oid(curve)]),
            &derw::bit_string(point),
        ]);
        let validity = derw::sequence(&[
            &derw::element(0x17, b"250101000000Z"),
            &derw::element(0x17, b"491231235959Z"),
        ]);
        let version = derw::element(0xa0, &derw::element(0x02, &[2]));
        let serial = derw::element(0x02, &[0x01]);
        let (issuer, subject) = (name(issuer), name("x509.test"));
        let mut members: Vec<&[u8]> = vec![
            &version, &serial, &signature, &issuer, &validity, &subject, &spki,
        ];
        // Extensions hold at least one extension, or are left out.
        let list: Vec<&[u8]> = extensions.iter().map(Vec::as_slice).collect();
        let wrapped = derw::element(0xa3, &derw::sequence(&list));
        if !list.is_empty() {
            members.push(&wrapped);
        }
        let tbs = derw::sequence(&members);
        derw::sequence(&[&tbs, &signature, &derw::bit_string(&[0x42; 64])])
    }

    #[test]
    fn the_key_of_a_certificate_has_the_size_of_its_curve() {
        for (curve, name, bits) in [
            ("1.3.36.3.3.2.8.1.1.7", "EC-brainpoolP256r1", Some(256)),
            ("1.3.36.3.3.2.8.1.1.9", "EC-brainpoolP320r1", Some(320)),
            ("1.3.132.0.16", "EC-sect283k1", Some(283)),
            ("1.2.3.4.5", "EC-curve OID 1.2.3.4.5", None),
        ] {
            // Filler. Only on a curve that this tool knows is a point checked.
            let mut point = vec![4];
            point.extend([0x11; 80]);
            if name == "EC-brainpoolP256r1" {
                let known = crate::model::Curve::BrainpoolP256r1;
                point = crate::parse::ecpoint::sample::point(known, 0x11);
            }
            let der = certificate_on(curve, &point, "ca.test", &[]);
            let mut found = Found::new();
            let at = Occurrence::at("c.der");
            assert!(certificate(&der, "X.509", "der", 1_800_000_000, 8, &at, &mut found).is_some());
            let keys: Vec<_> = found
                .assets
                .iter()
                .filter_map(|a| match &a.kind {
                    AssetKind::Material(m) => Some((a.name.clone(), m.size_bits)),
                    _ => None,
                })
                .collect();
            assert_eq!(keys, [(format!("{name} public key"), bits)]);
        }
    }

    /// What the certificate says about the use of its key: the name of the
    /// public key, and the properties `x509.keyUsage` and
    /// `key.usedForConfidentiality` of the certificate.
    fn read(der: &[u8]) -> (String, Option<String>, Option<String>) {
        let mut found = Found::new();
        let occurrence = Occurrence::at("c.der");
        let read = certificate(
            der,
            "X.509 (DER)",
            "der",
            1_800_000_000,
            8,
            &occurrence,
            &mut found,
        );
        assert!(read.is_some(), "the certificate was not read");
        let cert = found
            .assets
            .iter()
            .find(|a| matches!(a.kind, AssetKind::Certificate(_)))
            .unwrap();
        assert_eq!(cert.name, "CN=x509.test");
        let key = found
            .assets
            .iter()
            .find(|a| a.name.ends_with("public key"))
            .unwrap();
        (
            key.name.clone(),
            cert.properties.get("x509.keyUsage").cloned(),
            cert.properties.get("key.usedForConfidentiality").cloned(),
        )
    }

    /// A certificate that is signed by RSA-PSS with these parameters.
    fn signed_by_pss(parameters: &[u8]) -> Vec<u8> {
        let der = certificate_with(&[]);
        let old = derw::sequence(&[&oid("1.2.840.10045.4.3.3")]);
        let new = derw::sequence(&[&oid("1.2.840.113549.1.1.10"), parameters]);
        let whole = ber::parse(&der, 16).unwrap().0;
        let tbs = whole.children().next().unwrap();
        let members: Vec<Vec<u8>> = {
            let mut members = tbs.children();
            std::iter::from_fn(|| members.next().map(|m| m.raw.to_vec())).collect()
        };
        let members: Vec<&[u8]> = members
            .iter()
            .map(|m| if *m == old { &new[..] } else { &m[..] })
            .collect();
        derw::sequence(&[
            &derw::sequence(&members),
            &new,
            &derw::bit_string(&[0x42; 64]),
        ])
    }

    /// The parameters: SHA-256 for the hash and the mask, and this salt.
    fn pss_with_salt(salt: u8) -> Vec<u8> {
        let sha256 = derw::sequence(&[&oid("2.16.840.1.101.3.4.2.1")]);
        let mask = derw::sequence(&[&oid("1.2.840.113549.1.1.8"), &sha256]);
        derw::sequence(&[
            &derw::element(0xa0, &sha256),
            &derw::element(0xa1, &mask),
            &derw::element(0xa2, &derw::element(0x02, &[salt])),
        ])
    }

    #[test]
    fn a_salt_that_is_too_long_is_not_lost_in_a_full_list_of_places() {
        use crate::assess::fips::{remark, status_of_entry, Approval, SALT_TOO_LONG};
        // Two places are kept of each entry. The long salt comes at any place.
        for (salts, long, approval) in [
            (&[32u8, 32, 32, 64, 65][..], 1, Approval::Conditional),
            (&[32, 64, 32, 65][..], 1, Approval::Conditional),
            (&[64, 65, 32, 32][..], 2, Approval::Conditional),
            (&[64, 65][..], 2, Approval::NotApproved),
            (&[32, 32, 32][..], 0, Approval::Approved),
            // 200 in one byte is a negative number: no length of a salt.
            (&[32, 200, 32][..], 0, Approval::Conditional),
            (&[200, 200][..], 0, Approval::Conditional),
            (&[200, 64][..], 1, Approval::Conditional),
        ] {
            let mut inventory = crate::model::Inventory::new(2);
            for (n, salt) in salts.iter().enumerate() {
                let parameters = pss_with_salt(*salt);
                let alg = AlgorithmIdentifier {
                    oid: "1.2.840.113549.1.1.10".to_string(),
                    parameters: Some(ber::parse(&parameters, 16).unwrap().0),
                };
                let mut found = Found::new();
                let spec = AlgorithmSpec::new(Family::Rsa)
                    .scheme(RsaScheme::Pss)
                    .maybe_digest(Some(crate::model::HashAlg::Sha256))
                    .bits(2048);
                let place = Occurrence::at(&format!("{n}.der"));
                keys::emit_signature_algorithm(&mut found, &spec, &alg, &place);
                inventory.absorb(found);
            }
            let entry = inventory.assets().next().unwrap();
            assert_eq!(entry.occurrences.len(), 2);
            assert_eq!(entry.occurrence_total, salts.len() as u64);
            let long_salt = |o: &&Occurrence| remark(o) == Some(SALT_TOO_LONG);
            let kept = entry.occurrences.iter().filter(long_salt);
            assert_eq!(kept.count(), long, "{salts:?}");
            let status = status_of_entry(entry, entry.spec().unwrap());
            assert_eq!(status.approval, approval, "{salts:?}");
        }
    }

    #[test]
    fn a_salt_that_is_too_long_is_not_approved_where_it_stands() {
        use crate::assess::fips::{status_of_entry, Approval};
        let scan = |salts: &[u8]| {
            let mut inventory = crate::model::Inventory::new(100);
            for salt in salts {
                let mut found = Found::new();
                certificate(
                    &signed_by_pss(&pss_with_salt(*salt)),
                    "X.509 (DER)",
                    "der",
                    1_800_000_000,
                    16,
                    &Occurrence::at(&format!("{salt}.der")),
                    &mut found,
                )
                .unwrap();
                inventory.absorb(found);
            }
            let entry = inventory
                .assets()
                .find(|a| a.name == "RSA-PSS-SHA-256")
                .unwrap()
                .clone();
            let approval = status_of_entry(&entry, entry.spec().unwrap()).approval;
            let mut lengths: Vec<(String, bool)> = inventory
                .assets()
                .filter(|a| matches!(a.kind, AssetKind::Certificate(_)))
                .map(|a| {
                    assert_eq!(
                        a.properties["signature.pss.maskFunction"],
                        "MGF1 with SHA-256"
                    );
                    (
                        a.properties["signature.pss.saltLength"].clone(),
                        a.properties.contains_key("signature.pss.note"),
                    )
                })
                .collect();
            lengths.sort();
            (entry.bom_ref, approval, lengths)
        };
        let (reference, approval, lengths) = scan(&[32]);
        assert_eq!(reference, "crypto/algorithm/rsa-pss-sha-256-sig");
        // The size of the key of the issuer is not known.
        assert_eq!(approval, Approval::Conditional);
        assert_eq!(lengths, [("32".to_string(), false)]);
        let (long, approval, lengths) = scan(&[100]);
        assert_eq!(long, reference);
        assert_eq!(approval, Approval::NotApproved);
        assert_eq!(lengths, [("100".to_string(), true)]);
        // One place of two: the entry is the same, and each certificate has
        // its own length.
        let (_, approval, lengths) = scan(&[32, 100]);
        assert_eq!(approval, Approval::Conditional);
        assert_eq!(lengths.len(), 2);
    }

    #[test]
    fn pss_does_not_default_a_present_unknown_hash() {
        use crate::parse::derw;
        let hash = derw::sequence(&[&oid("1.2.3.99")]);
        let params = derw::sequence(&[&derw::element(0xa0, &hash)]);
        let raw = derw::sequence(&[&oid("1.2.840.113549.1.1.10"), &params]);
        let alg = ber::algorithm_identifier(&ber::parse(&raw, 16).unwrap().0).unwrap();
        let spec = signature_spec(&alg, None);
        assert!(spec.digest.is_none());
        assert!(spec.name().contains("1.2.3.99"));
    }

    #[test]
    fn the_fingerprint_is_without_the_signature_and_the_usual_one_is_a_property() {
        use crate::output::cyclonedx::{component, SpecVersion};
        let der = certificate_with(&[not_a_ca()]);
        // The outer sequence holds the signed part first.
        let whole = ber::parse(&der, 16).unwrap().0;
        let signed = whole.children().next().unwrap().raw;
        let mut found = Found::new();
        certificate(
            &der,
            "X.509 (DER)",
            "der",
            1_800_000_000,
            8,
            &Occurrence::at("c.der"),
            &mut found,
        )
        .unwrap();
        let asset = found
            .assets
            .iter()
            .find(|a| matches!(a.kind, AssetKind::Certificate(_)))
            .unwrap();
        let property = |written: &serde_json::Value, name: &str| {
            crate::output::parts::property(written, &format!("qnsqy-cbom:{name}"))
                .map(str::to_string)
        };
        let new = component(asset, &[], SpecVersion::V1_7);
        let field = &new["cryptoProperties"]["certificateProperties"]["fingerprint"];
        assert_eq!(field["alg"], "SHA-256");
        assert_eq!(field["content"], sha256_hex(signed));
        assert_ne!(sha256_hex(signed), sha256_hex(&der));
        assert_eq!(property(&new, "x509.sha256"), Some(sha256_hex(&der)));
        // Version 1.6 has no such field: both are properties.
        let old = component(asset, &[], SpecVersion::V1_6);
        assert!(old["cryptoProperties"]["certificateProperties"]
            .get("fingerprint")
            .is_none());
        assert_eq!(property(&old, "x509.sha256"), Some(sha256_hex(&der)));
        assert_eq!(property(&old, "x509.tbsSha256"), Some(sha256_hex(signed)));
        // The identifier is what it always was: made from the whole.
        assert_eq!(
            asset.bom_ref,
            format!("crypto/certificate/{}", &sha256_hex(&der)[..32])
        );
    }

    /// RFC 5280, section 4.1.2.5: a certificate is valid "from notBefore
    /// through notAfter, inclusive". One that ends before it begins neither
    /// expired nor waits for its first day.
    #[test]
    fn the_state_of_a_certificate_goes_by_both_of_its_dates() {
        use CertState::{Active, Deactivated, PreActivation};
        // The two times stand in the certificate one behind the other.
        let with = |begin: &[u8; 13], end: &[u8; 13]| {
            let mut der = certificate_with(&[]);
            let at = der.windows(2).position(|w| w == [0x17, 13]).unwrap();
            assert_eq!(der[at + 15..at + 17], [0x17, 13]);
            der[at + 2..at + 15].copy_from_slice(begin);
            der[at + 17..at + 30].copy_from_slice(end);
            der
        };
        // 2026-12-23T00:00:00Z
        let now = 1_797_984_000;
        let never = Some("never valid: its time ends before it begins");
        let expired = Some("expired at the time of the scan");
        let waits = Some("not yet valid at the time of the scan");
        for (begin, end, state, reason) in [
            (b"250601000000Z", b"240601000000Z", Deactivated, never),
            (b"400101000000Z", b"370101000000Z", Deactivated, never),
            (b"280101000000Z", b"260101000000Z", Deactivated, never),
            (b"240601000001Z", b"240601000000Z", Deactivated, never),
            // One second is a time.
            (b"240601000000Z", b"240601000000Z", Deactivated, expired),
            (b"240601000000Z", b"250601000000Z", Deactivated, expired),
            (b"270601000000Z", b"280601000000Z", PreActivation, waits),
            (b"250601000000Z", b"280601000000Z", Active, None),
        ] {
            let mut found = Found::new();
            let place = Occurrence::at("a.der");
            certificate(&with(begin, end), "DER", "der", now, 32, &place, &mut found).unwrap();
            let states = found.assets.iter().find_map(|asset| match &asset.kind {
                AssetKind::Certificate(certificate) => Some(certificate.states.clone()),
                _ => None,
            });
            let reason = reason.map(str::to_string);
            assert_eq!(states, Some(vec![(state, reason)]), "{begin:?} {end:?}");
        }
    }

    #[test]
    fn a_certificate_without_key_usage_states_no_use_of_its_key() {
        // The certificate states no use of its key: the key is not called a
        // signing key or a key-agreement key on a guess, and no use is stated.
        let (key, usage, confidentiality) = read(&certificate_with(&[not_a_ca()]));
        assert_eq!(key, "EC-P-256 public key");
        assert_eq!(usage, None);
        assert_eq!(confidentiality, None);
        // The same without any extension at all.
        let (key, usage, confidentiality) = read(&certificate_with(&[]));
        assert_eq!(key, "EC-P-256 public key");
        assert_eq!(usage, None);
        assert_eq!(confidentiality, None);
    }

    #[test]
    fn a_certificate_with_key_usage_states_the_use_of_its_key() {
        let (key, usage, confidentiality) =
            read(&certificate_with(&[not_a_ca(), key_usage(3, 0x08)]));
        assert_eq!(key, "ECDH-P-256 public key");
        assert!(usage.is_some());
        assert_eq!(confidentiality.as_deref(), Some("true"));
        let (key, usage, confidentiality) =
            read(&certificate_with(&[not_a_ca(), key_usage(7, 0x80)]));
        assert_eq!(key, "ECDSA-P-256 public key");
        assert!(usage.is_some());
        assert_eq!(confidentiality.as_deref(), Some("false"));
    }

    /// A certificate that OpenSSL has signed with its own key and SHA-1, without
    /// identifiers of keys.
    const SHA1: &str = "MIIBLTCB2KADAgECAgEBMA0GCSqGSIb3DQEBBQUAMBQxEjAQBgNVBAMMCXJvb3QudGVz\
         dDAgFw0yNjEyMjkxMTU4NDNaGA8yMDUxMDgyMDExNTg0M1owFDESMBAGA1UEAwwJcm9v\
         dC50ZXN0MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANJXHnO3uuLMPhJyvOy3yif20e9Q\
         sh4NG74TjK5T6g1tn3zfJYhXhhD2kqR2VWjcRTPiS1SepXVC5CA5HbSCK+ECAwEAAaMT\
         MBEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQUFAANBAF2iUs7AQ54Ms+ijsMfS\
         M9eyhnJQD9xl/eoa6/ATX6xRi64n3p9STTsqem9uWWzASErut6A6pepBJcdHSRFBCVA=";

    #[test]
    fn an_rsa_signature_shows_which_key_has_made_it() {
        // Two more of the same name and key: signed with that key and MD5, and
        // signed with another key (SHA-1) while the identifiers say that it
        // was its own. And one like the first, of another key, with MD2 as the
        // roots of the 1990s have it.
        const MD5: &str = "MIIBLTCB2KADAgECAgEBMA0GCSqGSIb3DQEBBAUAMBQxEjAQBgNVBAMMCXJvb3QudGVz\
             dDAgFw0yNjEyMjkxMTU4MjZaGA8yMDUxMDgyMDExNTgyNlowFDESMBAGA1UEAwwJcm9v\
             dC50ZXN0MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANJXHnO3uuLMPhJyvOy3yif20e9Q\
             sh4NG74TjK5T6g1tn3zfJYhXhhD2kqR2VWjcRTPiS1SepXVC5CA5HbSCK+ECAwEAAaMT\
             MBEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQQFAANBALvZo+4UPoGt5NBYckYJ\
             ZAvgM9JzbjNcduxEvVJj2qqcr50DsEqp40zwMJoM4s8CzbCNvDEHoP5mEIx1eMdeRoA=";
        const MD2: &str = "MIIBLTCB2KADAgECAgEBMA0GCSqGSIb3DQEBAgUAMBQxEjAQBgNVBAMMCXJvb3QudGVz\
             dDAgFw0yNjEyMjkxNjA2MzhaGA8yMDUxMDgyMDE2MDYzOFowFDESMBAGA1UEAwwJcm9v\
             dC50ZXN0MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANLIsDWh5JUWAURaGBDsIN+ccjO4\
             mfj42Jyw2PiXnOHf8pn91CCiTT/P3uPC5X1wvxwt73/0ZhWVDlYxCndPZQ8CAwEAAaMT\
             MBEwDwYDVR0TAQH/BAUwAwEB/zANBgkqhkiG9w0BAQIFAANBAHaISm27tGjwvzDmDxmK\
             Nre+X0VNUFIQTkEO993hs6jHkiLyH3MXMsKEh9JOoLKvFFbrDdI3lMoSFMDjzMkuSc0=";
        const BY_ANOTHER: &str =
            "MIIBPDCB56ADAgECAgECMA0GCSqGSIb3DQEBBQUAMBQxEjAQBgNVBAMMCXJvb3QudGVz\
             dDAgFw0yNjEyMjkxMTU4NDNaGA8yMDUxMDgyMDExNTg0M1owFDESMBAGA1UEAwwJcm9v\
             dC50ZXN0MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJBANJXHnO3uuLMPhJyvOy3yif20e9Q\
             sh4NG74TjK5T6g1tn3zfJYhXhhD2kqR2VWjcRTPiS1SepXVC5CA5HbSCK+ECAwEAAaMi\
             MCAwDQYDVR0OBAYEBAECAwQwDwYDVR0jBAgwBoAEAQIDBDANBgkqhkiG9w0BAQUFAANB\
             ABMLR+BSa1HcBxDALb/yA6UEBCOpJcZOHdsJhuZpUFbUJDnjIb4Q5j0CltmMxy5nwwbY\
             Ilikcde2RldJ2qzu60g=";
        let der_of =
            |text: &str| base64::Engine::decode(&base64::prelude::BASE64_STANDARD, text).unwrap();
        let said_of = |der: &[u8]| {
            let mut found = Found::new();
            let occurrence = Occurrence::at("c.der");
            certificate(der, "X.509 (DER)", "der", 0, 8, &occurrence, &mut found).unwrap();
            let is_one = |a: &&Asset| matches!(a.kind, AssetKind::Certificate(_));
            let cert = found.assets.iter().find(is_one).unwrap();
            let AssetKind::Certificate(c) = &cert.kind else {
                unreachable!()
            };
            let signature = Some(&found)
                .and_then(|f| {
                    f.assets
                        .iter()
                        .find(|a| Some(&a.bom_ref) == c.signature_algorithm.as_ref())
                })
                .unwrap();
            assert_eq!(cert.properties[SELF_SIGNED_BY], BY_THE_SIGNATURE);
            (
                cert.properties["x509.selfSigned"].clone(),
                signature.name.contains("512"),
            )
        };
        let said = |text: &str| said_of(&der_of(text));
        assert_eq!(said(MD5), ("true".to_string(), true));
        assert_eq!(said(MD2), ("true".to_string(), true));
        assert_eq!(said(SHA1), ("true".to_string(), true));
        assert_eq!(said(BY_ANOTHER), ("false".to_string(), false));
        // Changed after it was signed, here its serial number: the key has made
        // this signature, and not for this certificate.
        for text in [MD5, SHA1, MD2] {
            let mut der = der_of(text);
            let serial = der.windows(4).position(|part| part == [2, 1, 1, 0x30]);
            der[serial.unwrap() + 2] = 7;
            assert_eq!(said_of(&der), ("false".to_string(), false));
        }
        // The same key under an older name (2.5.8.1.1, X.509), which is not
        // read: nothing is said of who has signed.
        let mut der = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, SHA1).unwrap();
        let rsa = [
            0x30, 0x0d, 6, 9, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 1, 1, 1,
        ];
        let at = der.windows(rsa.len()).position(|part| part == rsa).unwrap();
        der.splice(at..at + rsa.len(), [0x30, 0x08, 6, 4, 0x55, 8, 1, 1]);
        for length in [3, 6, at - 1] {
            der[length] -= 5;
        }
        let mut found = Found::new();
        let occurrence = Occurrence::at("c.der");
        certificate(&der, "X.509 (DER)", "der", 0, 8, &occurrence, &mut found).unwrap();
        for asset in &found.assets {
            assert!(!asset.properties.contains_key(SELF_SIGNED_BY), "{asset:?}");
            assert!(!asset.properties.contains_key("x509.selfSigned"));
        }
    }

    /// With the exponent 1 a signature is its own block, and anybody makes one
    /// that fits.
    #[test]
    fn a_key_with_the_exponent_one_has_signed_nothing() {
        use sha1::Digest;
        let mut der = base64::Engine::decode(&base64::prelude::BASE64_STANDARD, SHA1).unwrap();
        let exponent = der.windows(5).position(|part| part == [2, 3, 1, 0, 1]);
        let exponent = exponent.unwrap();
        der.splice(exponent..exponent + 5, [2, 1, 1]);
        // It is two bytes shorter, and so is everything around it: the
        // certificate, what is signed, the public key, its bits and its numbers.
        let numbers = exponent - 67;
        assert_eq!(der[numbers - 22..numbers - 19], [0x30, 0x5c, 0x30]);
        assert_eq!(
            der[numbers - 5..numbers + 1],
            [0x03, 0x4b, 0, 0x30, 0x48, 2]
        );
        for length in [3, 6, numbers - 21, numbers - 4, numbers - 1] {
            der[length] -= 2;
        }
        // What is signed goes up to 82 bytes before the end: the name of the
        // algorithm, and a signature of 64 bytes.
        let (signed, end) = (4..der.len() - 82, der.len() - 64);
        let digest = sha1::Sha1::digest(&der[signed]);
        let block = [
            &[0, 1][..],
            &[0xff; 26],
            &[
                0, 0x30, 0x21, 0x30, 9, 6, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0, 4, 0x14,
            ],
            &digest,
        ]
        .concat();
        der.splice(end.., block);
        let mut found = Found::new();
        let occurrence = Occurrence::at("c.der");
        certificate(&der, "X.509 (DER)", "der", 0, 8, &occurrence, &mut found).unwrap();
        let is_one = |a: &&Asset| matches!(a.kind, AssetKind::Certificate(_));
        let cert = found.assets.iter().find(is_one).unwrap();
        assert_eq!(cert.properties["x509.selfSigned"], "false");
    }

    #[test]
    fn only_the_whole_digest_and_nothing_else_is_the_block_of_a_signature() {
        let is_info = |bytes: &[u8], hash| digest_info(bytes, hash).is_some();
        let md5 = [
            &[0x30, 0x20, 0x30, 0x0c, 0x06, 0x08][..],
            &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x02, 0x05],
            &[0x05, 0x00, 0x04, 0x10],
            &[7; 16],
        ]
        .concat();
        assert!(is_info(&md5, HashAlg::Md5));
        // Some programs leave the NULL out.
        let mut short = md5.clone();
        short.drain(14..16);
        short[1] = 0x1e;
        short[3] = 0x0a;
        assert!(is_info(&short, HashAlg::Md5));
        // Another hash than the certificate names, a digest of another length,
        // bytes after it, a length written in a longer way, and a sequence
        // that is filled with anything, as somebody without the key makes it.
        assert!(!is_info(&md5, HashAlg::Sha1));
        assert!(!is_info(md5.get(..33).unwrap(), HashAlg::Md5));
        assert!(!is_info(&[&md5[..], &[0]].concat(), HashAlg::Md5));
        let mut long = md5.clone();
        long.splice(1..2, [0x81, 0x20]);
        assert!(!is_info(&long, HashAlg::Md5));
        let mut filled = md5.clone();
        filled[1] = 0x40;
        filled.extend([9; 32]);
        assert!(!is_info(&filled, HashAlg::Md5));
        for end in 0..md5.len() {
            assert!(!is_info(&md5[..end], HashAlg::Md5), "{end}");
        }
    }

    #[test]
    fn matching_names_alone_do_not_make_a_certificate_self_signed() {
        let own = |id: &[u8]| extension("2.5.29.14", false, &derw::element(0x04, id));
        let issuers = |id: &[u8]| {
            extension(
                "2.5.29.35",
                false,
                &derw::sequence(&[&derw::element(0x80, id)]),
            )
        };
        // The properties `x509.selfIssued` and `x509.selfSigned`, and the
        // name of the algorithm of the issuer's signature.
        let said = |issuer: &str, extensions: &[Vec<u8>]| {
            let mut found = Found::new();
            let occurrence = Occurrence::at("c.der");
            let der = certificate_of(issuer, extensions);
            certificate(
                &der,
                "X.509 (DER)",
                "der",
                1_800_000_000,
                8,
                &occurrence,
                &mut found,
            )
            .unwrap();
            let cert = found
                .assets
                .iter()
                .find(|a| matches!(a.kind, AssetKind::Certificate(_)))
                .unwrap();
            let AssetKind::Certificate(c) = &cert.kind else {
                unreachable!()
            };
            let signature = found
                .assets
                .iter()
                .find(|a| Some(&a.bom_ref) == c.signature_algorithm.as_ref())
                .unwrap();
            (
                cert.properties["x509.selfIssued"].clone(),
                cert.properties.get("x509.selfSigned").cloned(),
                signature.name.clone(),
            )
        };
        let (yes, no) = (Some("true".to_string()), Some("false".to_string()));
        let on_curve = "ECDSA-P-256-SHA-384".to_string();
        let bare = "ECDSA-SHA-384".to_string();
        for (issuer, extensions, issued, signed, signature) in [
            // Both identifiers, and they are equal: self-signed.
            (
                "x509.test",
                vec![own(b"one"), issuers(b"one")],
                "true",
                &yes,
                &on_curve,
            ),
            // They differ: another key of the same name has signed, and
            // nothing is known of its curve.
            (
                "x509.test",
                vec![own(b"one"), issuers(b"two")],
                "true",
                &no,
                &bare,
            ),
            // One or both are missing, or one stands twice: not shown.
            ("x509.test", vec![own(b"one")], "true", &None, &on_curve),
            ("x509.test", vec![], "true", &None, &on_curve),
            // Another name: another issuer, whatever the identifiers say.
            (
                "ca.test",
                vec![own(b"one"), issuers(b"one")],
                "false",
                &no,
                &bare,
            ),
            ("ca.test", vec![], "false", &no, &bare),
        ] {
            assert_eq!(
                said(issuer, &extensions),
                (issued.to_string(), signed.clone(), signature.clone()),
                "{issuer} {}",
                extensions.len()
            );
        }
    }

    #[test]
    fn one_letter_of_an_old_encoding_does_not_lose_a_name() {
        let der = certificate_of("ca.test", &[]);
        let place = der.windows(7).position(|w| w == b"ca.test").unwrap();
        let read = |tag: u8, text: &[u8; 7]| {
            let mut der = der.clone();
            der[place - 2] = tag;
            der[place..place + 7].copy_from_slice(text);
            let mut found = Found::new();
            let occurrence = Occurrence::at("c.der");
            certificate(
                &der,
                "X.509 (DER)",
                "der",
                1_800_000_000,
                8,
                &occurrence,
                &mut found,
            )
            .unwrap();
            let AssetKind::Certificate(c) = found
                .assets
                .into_iter()
                .find_map(|a| matches!(a.kind, AssetKind::Certificate(_)).then_some(a.kind))
                .unwrap()
            else {
                unreachable!()
            };
            c.issuer.unwrap()
        };
        // UTF8String, T61String and PrintableString.
        assert_eq!(read(0x0c, b"ca.test"), "CN=ca.test");
        assert_eq!(read(0x14, b"M\xfcller "), "CN=M\u{fc}ller ");
        assert_eq!(read(0x13, b"Caf\xe9 AG"), "CN=Caf\u{e9} AG");
        assert_eq!(read(0x0c, b"M\xc3\xbcll.."), "CN=M\u{fc}ll..");
    }
}
