//! The CycloneDX writer: an inventory as a Cryptography Bill of Materials.
//!
//! CycloneDX 1.7 is the default. Version 1.6 is written for tools that read
//! only 1.6: the fields that 1.7 added are left out, and the older reference
//! fields carry the links.
//!
//! Rules this writer keeps:
//!
//! - No secret value is written. The `value` field of related cryptographic
//!   material is never filled.
//! - `algorithmFamily` and `ellipticCurve` come only from the registry
//!   table; a value the registry does not have is left out.
//! - A security level is written only when a published table gives one.
//! - Every reference points at a component of the same document.
//! - The completeness statement is "incomplete" when anything was skipped or
//!   could not be read, and "unknown" otherwise. It is never "complete".

use crate::about::system::cpe_form;
use crate::assess::classify::{deadline, quantum, quantum_of};
use crate::assess::fips;
use crate::assess::transitions::as_property;
use crate::knowledge::{names, oids, registry, strength};
use crate::model::{
    AlgorithmAsset, AlgorithmSpec, Asset, AssetKind, CertificateAsset, Family, Finding, Function,
    Inventory, MaterialAsset, ProtocolAsset, RelationKind, RsaScheme,
};
use crate::readers::packages::PURL;
use crate::readers::program::FILE_HASH;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};

/// The prefix of every property this tool writes.
pub const PROPERTY_PREFIX: &str = "qnsqy-cbom:";

/// The property that marks a component as written by this tool, so that a
/// later merge into the same SBOM replaces it.
pub const MANAGED_PROPERTY: &str = "qnsqy-cbom:managed";

/// The property with the dates that NIST gives an algorithm.
pub const NIST_DATES: &str = "nist-transition";
/// The same dates under the only name that the property had up to version
/// 1.2.0. It stays within version 1, for scripts that read it.
pub const NIST_DATES_UP_TO_1_2_0: &str = "nist-ir-8547";

/// The CycloneDX version to write.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpecVersion {
    /// CycloneDX 1.6 (ECMA-424, first edition)
    V1_6,
    /// CycloneDX 1.7 (ECMA-424, second edition)
    V1_7,
}

impl SpecVersion {
    /// The value of `specVersion`.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::V1_6 => "1.6",
            Self::V1_7 => "1.7",
        }
    }

    /// The version for a `specVersion` value.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "1.6" => Some(Self::V1_6),
            "1.7" => Some(Self::V1_7),
            _ => None,
        }
    }
}

/// What the writer needs besides the inventory.
#[derive(Debug, Clone)]
pub struct CdxOptions {
    /// The version to write
    pub spec: SpecVersion,
    /// The serial number (`urn:uuid:...`)
    pub serial: String,
    /// The timestamp of the document, RFC 3339
    pub timestamp: String,
    /// The SHA-256 of the running program, when it could be read
    pub tool_sha256: Option<String>,
    /// Also write the findings as `vulnerabilities` entries
    pub findings_as_vulnerabilities: bool,
}

fn put(map: &mut Map<String, Value>, key: &str, value: impl Into<Value>) {
    map.insert(key.to_string(), value.into());
}

fn put_opt<T: Into<Value>>(map: &mut Map<String, Value>, key: &str, value: Option<T>) {
    if let Some(v) = value {
        map.insert(key.to_string(), v.into());
    }
}

fn property(name: &str, value: &str) -> Value {
    #[cfg(test)]
    super::names::check(name);
    json!({ "name": format!("{PROPERTY_PREFIX}{name}"), "value": value })
}

/// What stands in front of the part that varies in the name of a parameter
/// set. The longer one of two that fit comes first.
const HEADS: &[&str] = &[
    "HashML-DSA-",
    "ML-DSA-",
    "ML-KEM-",
    "HashSLH-DSA-",
    "SLH-DSA-",
    "SPHINCS+-",
    "Falcon-",
    "FN-DSA-",
    "Kyber",
    "Dilithium",
    "HQC-",
    "sntrup",
    "XMSSMT-",
    "XMSS-",
    "LMS_",
    "SHA-",
    "BLAKE2b-",
    "BLAKE2s-",
    "SipHash-",
    "BLS",
    // The year of the hash.
    "GOSTR3411-",
];

/// Names that a spec holds in the place of a parameter set and that are none:
/// a variant of the algorithm, or the hash that it signs over.
const NO_SETS: &[&str] = &[
    "HashML-DSA",
    "HashSLH-DSA",
    "XMSSMT",
    "ChaCha20-Poly1305",
    "XChaCha20-Poly1305",
    "Argon2id",
    "Argon2i",
    "Argon2d",
    "ECMQV",
    "SRP",
    "ECCPWD",
    crate::model::MD5_AND_SHA1,
];

/// The `parameterSetIdentifier` of an algorithm: the part of its name that
/// varies, never the whole name. The schema says: "in AES128, '128'
/// identifies the key length in bits, in SHA256, '256' identifies the digest
/// length, '128' in SHAKE128 identifies its maximum security level in bits,
/// and 'SHA2-128s' identifies a parameter set used in SLH-DSA (FIPS205)".
/// A curve has a field of its own (`ellipticCurve` in 1.7, `curve` in 1.6),
/// so it is not repeated here, whether this tool knows it or holds it only by
/// its name. What that field cannot hold (a curve by its object identifier
/// alone, one written out by its numbers) stands here in both versions.
fn parameter_set_identifier(asset: &AlgorithmAsset) -> Option<String> {
    let spec = &asset.spec;
    // An HMAC and UMAC are named by the length of their tag. The size of the
    // key of an HMAC is a property of its own ([`KEY_BITS`]).
    let size = match spec.family {
        Family::Hmac | Family::Umac => spec.tag_bits,
        _ => spec.key_bits,
    }
    .map(|bits| bits.to_string());
    let set = spec
        .parameter_set
        .as_deref()
        .filter(|set| !NO_SETS.contains(set))
        .filter(|_| spec.curve.is_some() || registry::elliptic_curve(spec).is_none());
    let Some(set) = set else {
        return size;
    };
    if spec.family == Family::Gmac && set == "AES" {
        // The registry has it among the names of AES: `AES-256-GMAC`.
        return size;
    }
    if matches!(spec.family, Family::Cmac | Family::Gmac) {
        // The cipher under the code, with the size of its key.
        return Some(size.map_or_else(|| set.to_string(), |bits| format!("{set}-{bits}")));
    }
    match HEADS.iter().find_map(|head| set.strip_prefix(head)) {
        Some(part) => Some(part.to_string()),
        // `BLAKE2b` of no stated length, `XChaCha20`, `CTR_DRBG`.
        None if set == spec.name() => size,
        None => Some(set.to_string()),
    }
}

fn algorithm_properties(asset: &AlgorithmAsset, version: SpecVersion) -> Map<String, Value> {
    let spec = &asset.spec;
    let mut out = Map::new();
    // "key-wrap" was added in 1.7.
    let primitive = match (version, spec.primitive()) {
        (SpecVersion::V1_6, crate::model::Primitive::KeyWrap) => "other",
        (_, p) => p.as_str(),
    };
    put(&mut out, "primitive", primitive);
    if version == SpecVersion::V1_7 {
        put_opt(&mut out, "algorithmFamily", registry::family(spec));
    }
    put_opt(
        &mut out,
        "parameterSetIdentifier",
        parameter_set_identifier(asset),
    );
    match version {
        SpecVersion::V1_7 => put_opt(&mut out, "ellipticCurve", registry::elliptic_curve(spec)),
        // 1.6 has the curve as a free text: a curve of the registry by its
        // name there.
        SpecVersion::V1_6 => {
            let held = registry::elliptic_curve(spec)
                .and_then(|name| name.split_once('/').map(|(_, curve)| curve.to_string()));
            put_opt(
                &mut out,
                "curve",
                spec.curve.map(|c| c.name().to_string()).or(held),
            );
        }
    }
    put_opt(&mut out, "mode", spec.mode.map(|m| m.cdx()));
    let padding = match spec.rsa_scheme {
        Some(
            RsaScheme::Pkcs1v15Signature | RsaScheme::Pkcs1v15Encryption | RsaScheme::Pkcs1v15,
        ) => Some("pkcs1v15"),
        Some(RsaScheme::Oaep) => Some("oaep"),
        // The provider decides.
        Some(RsaScheme::NoHash) => None,
        Some(RsaScheme::Pss) => Some("other"),
        Some(RsaScheme::NoPadding) => Some("raw"),
        None => None,
    };
    put_opt(&mut out, "padding", padding);
    // "The cryptographic functions implemented by the cryptographic algorithm"
    // (the schema): those of its primitive, with what a reader saw besides
    // (the making of a key). The field has this one meaning everywhere. It
    // never says that a function was seen in use: a hash function that a
    // signature uses does not sign, and a key agreement does not encrypt.
    let own = spec.functions();
    let functions: BTreeSet<Function> = asset
        .functions
        .iter()
        .filter(|seen| own.is_empty() || **seen == Function::Keygen)
        .chain(own)
        .copied()
        .collect();
    if !functions.is_empty() {
        let functions: Vec<Value> = functions
            .iter()
            .map(|function| Value::from(function.as_str()))
            .collect();
        put(&mut out, "cryptoFunctions", functions);
    }
    put_opt(
        &mut out,
        "classicalSecurityLevel",
        strength::classical_bits(spec),
    );
    put_opt(
        &mut out,
        "nistQuantumSecurityLevel",
        strength::nist_quantum_level(spec),
    );
    out
}

fn related_assets(related: &[crate::model::Related]) -> Option<Value> {
    if related.is_empty() {
        return None;
    }
    let mut seen: Vec<(&str, &str)> = Vec::new();
    for r in related {
        let pair = (r.role.as_str(), r.reference.as_str());
        if !seen.contains(&pair) {
            seen.push(pair);
        }
    }
    Some(Value::Array(
        seen.into_iter()
            .map(|(role, reference)| json!({ "type": role, "ref": reference }))
            .collect(),
    ))
}

fn fingerprint(value: &crate::model::Fingerprint) -> Value {
    json!({ "alg": value.alg, "content": value.hex })
}

/// The property with the SHA-256 of a certificate without its signature: of
/// the part that the issuer signs.
pub const SIGNED_PART_SHA256: &str = "x509.tbsSha256";
/// The property with the SHA-256 of a whole certificate, the fingerprint that
/// common tools show.
pub const WHOLE_SHA256: &str = "x509.sha256";

/// `signed_part` is the value of [`SIGNED_PART_SHA256`], when it is known.
fn certificate_properties(
    cert: &CertificateAsset,
    signed_part: Option<&str>,
    version: SpecVersion,
) -> Map<String, Value> {
    let mut out = Map::new();
    let v17 = version == SpecVersion::V1_7;
    if v17 {
        put_opt(&mut out, "serialNumber", cert.serial.clone());
    }
    put_opt(&mut out, "subjectName", cert.subject.clone());
    put_opt(&mut out, "issuerName", cert.issuer.clone());
    put_opt(&mut out, "notValidBefore", cert.not_before.clone());
    put_opt(&mut out, "notValidAfter", cert.not_after.clone());
    put_opt(
        &mut out,
        "signatureAlgorithmRef",
        cert.signature_algorithm.clone(),
    );
    put_opt(
        &mut out,
        "subjectPublicKeyRef",
        cert.subject_public_key.clone(),
    );
    put_opt(&mut out, "certificateFormat", cert.format.clone());
    if v17 {
        put_opt(
            &mut out,
            "certificateFileExtension",
            cert.file_extension.clone(),
        );
        // "A cryptographic hash of the certificate excluding its signature"
        // (ECMA-424, the field `fingerprint` of a certificate). The hash of
        // the whole certificate is another one and has a property.
        put_opt(
            &mut out,
            "fingerprint",
            signed_part.map(|hex| json!({ "alg": "SHA-256", "content": hex })),
        );
        if !cert.states.is_empty() {
            let states: Vec<Value> = cert
                .states
                .iter()
                .map(|(state, reason)| {
                    let mut s = Map::new();
                    put(&mut s, "state", state.as_str());
                    put_opt(&mut s, "reason", reason.clone());
                    Value::Object(s)
                })
                .collect();
            put(&mut out, "certificateState", states);
        }
        if !cert.extensions.is_empty() {
            let extensions: Vec<Value> = cert
                .extensions
                .iter()
                .map(|e| {
                    let mut x = Map::new();
                    if e.common {
                        put(&mut x, "commonExtensionName", e.name.clone());
                        put(
                            &mut x,
                            "commonExtensionValue",
                            e.value.clone().unwrap_or_else(|| "present".to_string()),
                        );
                    } else {
                        put(&mut x, "customExtensionName", e.name.clone());
                        put_opt(&mut x, "customExtensionValue", e.value.clone());
                    }
                    Value::Object(x)
                })
                .collect();
            put(&mut out, "certificateExtensions", extensions);
        }
        put_opt(
            &mut out,
            "relatedCryptographicAssets",
            related_assets(&cert.related),
        );
    } else {
        put_opt(
            &mut out,
            "certificateExtension",
            cert.file_extension.clone(),
        );
    }
    out
}

fn material_properties(material: &MaterialAsset, version: SpecVersion) -> Map<String, Value> {
    let mut out = Map::new();
    let v17 = version == SpecVersion::V1_7;
    put(&mut out, "type", material.kind.as_str());
    put_opt(&mut out, "id", material.id.clone());
    put_opt(&mut out, "state", material.state.map(|s| s.as_str()));
    put_opt(&mut out, "algorithmRef", material.algorithm.clone());
    put_opt(&mut out, "creationDate", material.created.clone());
    put_opt(&mut out, "activationDate", material.activated.clone());
    put_opt(&mut out, "updateDate", material.updated.clone());
    put_opt(&mut out, "expirationDate", material.expires.clone());
    // "value" is never written: this tool does not put key material, or any
    // other secret, into a document.
    put_opt(&mut out, "size", material.size_bits);
    put_opt(&mut out, "format", material.format.clone());
    if let Some(protection) = &material.secured_by {
        let mut p = Map::new();
        put(&mut p, "mechanism", protection.mechanism.clone());
        put_opt(&mut p, "algorithmRef", protection.algorithm.clone());
        put(&mut out, "securedBy", Value::Object(p));
    }
    if v17 {
        put_opt(
            &mut out,
            "fingerprint",
            material.fingerprint.as_ref().map(fingerprint),
        );
        put_opt(
            &mut out,
            "relatedCryptographicAssets",
            related_assets(&material.related),
        );
    }
    out
}

fn protocol_properties(protocol: &ProtocolAsset, version: SpecVersion) -> Map<String, Value> {
    let mut out = Map::new();
    let v17 = version == SpecVersion::V1_7;
    // DTLS and QUIC were added to the list of protocol types in 1.7.
    let kind = match (v17, protocol.kind) {
        (false, crate::model::ProtocolType::Dtls | crate::model::ProtocolType::Quic) => "other",
        (_, k) => k.as_str(),
    };
    put(&mut out, "type", kind);
    // SSL 2.0 and 3.0 have the type of TLS: the number alone would name a
    // version of TLS that does not exist.
    let written = match (protocol.kind, protocol.version.as_deref()) {
        (crate::model::ProtocolType::Tls, Some(old @ ("2.0" | "3.0"))) => {
            Some(format!("SSL {old}"))
        }
        (_, version) => version.map(str::to_string),
    };
    put_opt(&mut out, "version", written);
    if !protocol.cipher_suites.is_empty() {
        let suites: Vec<Value> = protocol
            .cipher_suites
            .iter()
            .map(|suite| {
                let mut s = Map::new();
                put_opt(&mut s, "name", suite.name.clone());
                if !suite.algorithms.is_empty() {
                    put(&mut s, "algorithms", suite.algorithms.clone());
                }
                if !suite.identifiers.is_empty() {
                    put(&mut s, "identifiers", suite.identifiers.clone());
                }
                if v17 {
                    if !suite.groups.is_empty() {
                        put(&mut s, "tlsGroups", suite.groups.clone());
                    }
                    if !suite.signature_schemes.is_empty() {
                        put(
                            &mut s,
                            "tlsSignatureSchemes",
                            suite.signature_schemes.clone(),
                        );
                    }
                }
                Value::Object(s)
            })
            .collect();
        put(&mut out, "cipherSuites", suites);
    }
    if let Some(ike) = &protocol.ikev2 {
        let mut t = Map::new();
        let named = |list: &[crate::model::IkeTransform], with_length: bool| -> Value {
            Value::Array(
                list.iter()
                    .map(|x| {
                        let mut e = Map::new();
                        put(&mut e, "name", x.name.clone());
                        if with_length {
                            put_opt(&mut e, "keyLength", x.key_length);
                        }
                        put_opt(&mut e, "algorithm", x.algorithm.clone());
                        Value::Object(e)
                    })
                    .collect(),
            )
        };
        let refs = |list: &[crate::model::IkeTransform]| -> Value {
            Value::Array(
                list.iter()
                    .filter_map(|x| x.algorithm.clone())
                    .map(Value::from)
                    .collect(),
            )
        };
        if v17 {
            if !ike.encr.is_empty() {
                put(&mut t, "encr", named(&ike.encr, true));
            }
            if !ike.prf.is_empty() {
                put(&mut t, "prf", named(&ike.prf, false));
            }
            if !ike.integ.is_empty() {
                put(&mut t, "integ", named(&ike.integ, false));
            }
            if !ike.ke.is_empty() {
                let groups: Vec<Value> = ike
                    .ke
                    .iter()
                    .map(|x| {
                        let mut e = Map::new();
                        put_opt(&mut e, "group", x.group);
                        put_opt(&mut e, "algorithm", x.algorithm.clone());
                        Value::Object(e)
                    })
                    .collect();
                put(&mut t, "ke", groups);
            }
            put_opt(&mut t, "esn", ike.esn);
            if !ike.auth.is_empty() {
                put(&mut t, "auth", named(&ike.auth, false));
            }
        } else {
            for (key, list) in [
                ("encr", &ike.encr),
                ("prf", &ike.prf),
                ("integ", &ike.integ),
                ("ke", &ike.ke),
                ("auth", &ike.auth),
            ] {
                if list.iter().any(|x| x.algorithm.is_some()) {
                    put(&mut t, key, refs(list));
                }
            }
            put_opt(&mut t, "esn", ike.esn);
        }
        if !t.is_empty() {
            put(&mut out, "ikev2TransformTypes", Value::Object(t));
        }
    }
    if v17 {
        put_opt(
            &mut out,
            "relatedCryptographicAssets",
            related_assets(&protocol.related),
        );
    } else {
        let refs: Vec<Value> = protocol
            .related
            .iter()
            .map(|r| Value::from(r.reference.clone()))
            .collect();
        if !refs.is_empty() {
            put(&mut out, "cryptoRefArray", refs);
        }
    }
    out
}

/// The finding of an asset as one line of text.
#[must_use]
pub fn finding_line(finding: &Finding) -> String {
    format!(
        "{} [{}] {}",
        finding.rule,
        finding.severity.as_str(),
        finding.message
    )
}

/// The property that says which library a component of the kind `library`
/// is, whatever its file is called.
pub const LIBRARY: &str = "library";

/// The property that names the algorithms an entry that was not identified
/// still names. The verdict of such an entry rests on them, and its own name
/// does not always spell them out ("Unknown (RSA-OAEP hash OID 1.2.3)").
pub const PARTS: &str = "parts";
/// Between two names in [`PARTS`].
pub const PARTS_SEPARATOR: &str = "; ";
/// The most names [`PARTS`] holds.
pub const MAX_PARTS: usize = 64;
/// Behind a name in [`PARTS`] that is written alike for two uses of RSA.
pub const PART_SIGNS: &str = " (signature)";
/// See [`PART_SIGNS`].
pub const PART_ENCRYPTS: &str = " (encryption)";

/// The property that holds the size of a key which the name of its entry
/// states and no reader of names takes for a size: beside RSA or DH a number
/// below 128 may be the number of a group or a version (`DH-19`). This tool
/// finds such a modulus in a toy key or a damaged file (`RSA-104`). It also
/// holds the size that a name has no place for
/// ([`AlgorithmSpec::size_beside_the_name`]).
pub const KEY_BITS: &str = "keyBits";
/// The property that holds the length of the tag of a code whose name states
/// it (`HMAC-SHA-1-96`), so that nobody takes the number for a key size.
pub const TAG_BITS: &str = "tagBits";

/// See [`KEY_BITS`].
fn size_not_in_the_name(spec: &AlgorithmSpec) -> Option<u32> {
    let bits = spec.key_bits?;
    let sized = matches!(
        spec.family,
        Family::Rsa | Family::Dsa | Family::Dh | Family::ElGamal
    );
    let read = names::parse(&spec.name()).and_then(|read| read.key_bits);
    let unread = (sized && read != Some(bits)).then_some(bits);
    spec.size_beside_the_name().or(unread)
}

/// The text of [`PARTS`]. `None` for an entry that was identified, and for
/// one that names nothing.
fn parts_named(spec: &AlgorithmSpec) -> Option<String> {
    let pieces = spec
        .pieces
        .as_deref()
        .filter(|_| spec.family == Family::Unknown)?;
    let names: Vec<String> = pieces
        .named
        .iter()
        .take(MAX_PARTS)
        .map(|part| {
            let how = match part.rsa_scheme {
                Some(RsaScheme::Pkcs1v15Signature) => PART_SIGNS,
                Some(RsaScheme::Pkcs1v15Encryption) => PART_ENCRYPTS,
                _ => "",
            };
            format!("{}{how}", part.name())
        })
        .collect();
    (!names.is_empty()).then(|| names.join(PARTS_SEPARATOR))
}

/// One asset as a CycloneDX component.
#[must_use]
pub fn component(asset: &Asset, findings: &[&Finding], version: SpecVersion) -> Value {
    let mut out = Map::new();
    let library = matches!(asset.kind, AssetKind::Library(_));
    let kind = if library {
        "library"
    } else {
        "cryptographic-asset"
    };
    put(&mut out, "type", kind);
    put(&mut out, "bom-ref", asset.bom_ref.clone());
    put(&mut out, "name", asset.name.clone());
    if let AssetKind::Library(l) = &asset.kind {
        put_opt(&mut out, "version", l.version.clone());
        put_opt(&mut out, "purl", asset.properties.get(PURL).cloned());
    }
    put_opt(&mut out, "description", asset.description.clone());
    let hash = asset.properties.get(FILE_HASH);
    if let Some(hash) = hash.filter(|hash| library && hash.len() == 64) {
        put(
            &mut out,
            "hashes",
            json!([{ "alg": "SHA-256", "content": hash }]),
        );
    }
    let mut crypto = Map::new();
    put(&mut crypto, "assetType", asset.kind.asset_type());
    let mut oid: Option<String> = None;
    let mut properties: Vec<Value> = vec![
        property("managed", "true"),
        property("basis", asset.basis.as_str()),
        property("evidence", crate::plan::evidence(asset)),
    ];
    match &asset.kind {
        AssetKind::Algorithm(a) => {
            let mut written = algorithm_properties(a, version);
            let order = asset.properties.get(strength::SUBGROUP_BITS);
            if let Some(order) = order.and_then(|bits| bits.parse().ok()) {
                // Parameters that state both of their sizes.
                written.remove("classicalSecurityLevel");
                put_opt(
                    &mut written,
                    "classicalSecurityLevel",
                    strength::in_a_subgroup(&a.spec, order),
                );
            }
            put_opt(&mut written, "implementationPlatform", asset.platform);
            put(&mut crypto, "algorithmProperties", Value::Object(written));
            // The identifier that the file gave, else the one that names
            // exactly this algorithm.
            oid = a
                .oid
                .clone()
                .or_else(|| oids::of(&a.spec).map(str::to_string));
            // A JOSE value with a key wrap has the stricter class of its two
            // algorithms.
            let class = quantum_of(asset).unwrap_or_else(|| quantum(&a.spec));
            properties.push(property("quantum", class.as_str()));
            let status = fips::status_of_entry(asset, &a.spec);
            properties.push(property("fips", status.approval.code()));
            properties.push(property("fips.basis", status.basis));
            if let Some(parts) = parts_named(&a.spec) {
                properties.push(property(PARTS, &parts));
            }
            if let Some(bits) = size_not_in_the_name(&a.spec) {
                properties.push(property(KEY_BITS, &bits.to_string()));
            }
            if let Some(bits) = a.spec.tag_bits {
                properties.push(property(TAG_BITS, &bits.to_string()));
            }
            if let Some(dates) = deadline(&a.spec).and_then(as_property) {
                properties.push(property(NIST_DATES, &dates));
                properties.push(property(NIST_DATES_UP_TO_1_2_0, &dates));
            }
        }
        AssetKind::Certificate(c) => put(
            &mut crypto,
            "certificateProperties",
            Value::Object(certificate_properties(
                c,
                asset.properties.get(SIGNED_PART_SHA256).map(String::as_str),
                version,
            )),
        ),
        AssetKind::Material(m) => put(
            &mut crypto,
            "relatedCryptoMaterialProperties",
            Value::Object(material_properties(m, version)),
        ),
        AssetKind::Protocol(p) => put(
            &mut crypto,
            "protocolProperties",
            Value::Object(protocol_properties(p, version)),
        ),
        AssetKind::Library(l) => properties.push(property(LIBRARY, &l.library)),
    }
    put_opt(&mut crypto, "oid", oid);
    if !library {
        put(&mut out, "cryptoProperties", Value::Object(crypto));
    }
    let mut evidence = Map::new();
    put(&mut evidence, "identity", super::identity::identity(asset));
    if !asset.occurrences.is_empty() {
        let occurrences: Vec<Value> = asset
            .occurrences
            .iter()
            .map(|o| {
                let mut e = Map::new();
                put(&mut e, "location", o.location.clone());
                put_opt(&mut e, "line", o.line);
                put_opt(&mut e, "offset", o.offset);
                put_opt(&mut e, "symbol", o.symbol.clone());
                put_opt(&mut e, "additionalContext", o.context.clone());
                Value::Object(e)
            })
            .collect();
        put(&mut evidence, "occurrences", occurrences);
    }
    put(&mut out, "evidence", Value::Object(evidence));
    if asset.occurrence_total > asset.occurrences.len() as u64 {
        properties.push(property(
            "occurrences.total",
            &asset.occurrence_total.to_string(),
        ));
    }
    if let AssetKind::Certificate(c) = &asset.kind {
        if let Some(whole) = &c.fingerprint {
            properties.push(property(WHOLE_SHA256, &whole.hex));
        }
    }
    // In 1.6 the links that 1.7 keeps in relatedCryptographicAssets have no
    // field of their own: they are kept as properties.
    if version == SpecVersion::V1_6 {
        let related: &[crate::model::Related] = match &asset.kind {
            AssetKind::Certificate(c) => &c.related,
            AssetKind::Material(m) => &m.related,
            _ => &[],
        };
        for r in related {
            properties.push(property(&format!("related.{}", r.role), &r.reference));
        }
        if let AssetKind::Certificate(c) = &asset.kind {
            if let Some(serial) = &c.serial {
                properties.push(property("x509.serialNumber", serial));
            }
            for (state, _) in &c.states {
                properties.push(property("x509.state", state.as_str()));
            }
        }
        if let AssetKind::Material(m) = &asset.kind {
            if let Some(f) = &m.fingerprint {
                properties.push(property("sha256", &f.hex));
            }
        }
    }
    for (name, value) in &asset.properties {
        properties.push(property(name, value));
    }
    for finding in findings {
        properties.push(property("finding", &finding_line(finding)));
    }
    put(&mut out, "properties", properties);
    Value::Object(out)
}

/// The identifier of the component that stands for what was scanned.
pub const ROOT_REF: &str = "qnsqy-cbom/scan";

/// The properties that state what the scan covered.
#[must_use]
pub fn scan_properties(inv: &Inventory) -> Vec<Value> {
    let s = &inv.scan;
    let mut out = vec![
        property("scan.started", &s.started),
        property("scan.finished", &s.finished),
        property("scan.filesExamined", &s.files_examined.to_string()),
        property("scan.filesWithAssets", &s.files_with_assets.to_string()),
        property("scan.bytesRead", &s.bytes_read.to_string()),
        property("scan.linksNotFollowed", &s.links_skipped.to_string()),
        property("scan.specialFilesSkipped", &s.special_skipped.to_string()),
        property("scan.binaryNotSearched", &s.binary_not_searched.to_string()),
        property("scan.ignored", &s.ignored.to_string()),
        property("scan.partlyRead", &s.partly_read.to_string()),
        property("scan.notUnderstood", &s.not_understood.to_string()),
        property("scan.unreadable", &s.unreadable_total.to_string()),
        property("scan.internalErrors", &s.internal_errors.to_string()),
        property(
            "scan.complete",
            if s.is_incomplete() { "no" } else { "not known" },
        ),
        property("fips.sources", fips::SOURCES),
    ];
    for root in &s.roots {
        out.push(property("scan.root", root));
    }
    for limit in &s.limits_hit {
        out.push(property("scan.limitReached", limit));
    }
    for (kind, count) in &s.not_opened {
        out.push(property(
            &format!("scan.notOpened.{kind}"),
            &count.to_string(),
        ));
    }
    if s.program_files > 0 {
        out.push(property("scan.programFiles", &s.program_files.to_string()));
    }
    for (kind, count) in &s.programs_not_read {
        out.push(property(
            &format!("scan.programsNotTakenApart.{kind}"),
            &count.to_string(),
        ));
    }
    if let Some(statement) = crate::readers::program::statement(s) {
        out.push(property("scan.programsReadBy", &statement));
    }
    if s.code_files > 0 {
        out.push(property("scan.codeFiles", &s.code_files.to_string()));
        out.push(property(
            "scan.codeReadBy",
            &crate::readers::code::statement(s.code_files),
        ));
    }
    if s.package_files > 0 {
        out.push(property("scan.packageFiles", &s.package_files.to_string()));
        out.push(property(
            "scan.packagesReadBy",
            &crate::readers::packages::statement(s.package_files),
        ));
    }
    if let Some(statement) = crate::readers::unread::lists_statement(s.lists, &s.list_files) {
        out.push(property("scan.lists", &s.lists.to_string()));
        out.push(property("scan.listsReadBy", &statement));
    }
    for (language, count) in &s.code_not_read {
        out.push(property(
            &format!("scan.codeNotRead.{language}"),
            &count.to_string(),
        ));
    }
    for pattern in &s.ignore_patterns {
        out.push(property("scan.ignorePattern", pattern));
    }
    for (name, value) in &s.options {
        out.push(property(&format!("scan.option.{name}"), value));
    }
    for policy in &s.judged_by {
        out.push(property(
            &format!("scan.policy.{}", policy.id),
            &super::what_a_policy_is(policy),
        ));
    }
    for repository in &s.repositories {
        for (name, value) in [
            ("repository", repository.origin.as_ref()),
            ("branch", repository.branch.as_ref()),
            ("commit", repository.commit.as_ref()),
        ] {
            if let Some(value) = value {
                out.push(property(&format!("scan.source.{name}"), value));
            }
        }
        out.push(property(
            "scan.source.note",
            &format!(
                "{}: {}",
                repository.root,
                crate::about::repository::NOT_SEEN
            ),
        ));
    }
    for unreadable in &s.unreadable {
        out.push(property(
            "scan.unreadablePath",
            &format!("{}: {}", unreadable.path, unreadable.reason),
        ));
    }
    for path in &s.partly_read_files {
        out.push(property("scan.partlyReadPath", path));
    }
    for file in &s.not_understood_files {
        out.push(property(
            "scan.notUnderstoodPath",
            &format!("{}: {}", file.place(), file.says()),
        ));
    }
    out
}

/// This tool as a CycloneDX component.
#[must_use]
pub fn tool_component(sha256: Option<&str>) -> Value {
    let mut tool = Map::new();
    put(&mut tool, "type", "application");
    put(&mut tool, "name", crate::TOOL_NAME);
    put(&mut tool, "version", crate::TOOL_VERSION);
    if let Some(hash) = sha256 {
        put(
            &mut tool,
            "hashes",
            json!([{ "alg": "SHA-256", "content": hash }]),
        );
    }
    Value::Object(tool)
}

/// The components of an inventory, ordered by identifier.
#[must_use]
pub fn components(inv: &Inventory, version: SpecVersion) -> Vec<Value> {
    let mut by_asset: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for finding in &inv.findings {
        by_asset
            .entry(finding.asset.as_str())
            .or_default()
            .push(finding);
    }
    inv.assets()
        .map(|asset| {
            let findings = by_asset
                .get(asset.bom_ref.as_str())
                .map_or(&[][..], Vec::as_slice);
            component(asset, findings, version)
        })
        .collect()
}

/// The dependency entries of an inventory: what each asset uses and
/// implements. `root` adds an entry from the scanned root to every asset
/// that no other asset points at, and to those that were also found in a
/// place without an entry of its own. What a library implements is not in use
/// by that alone, so the root does not depend on it.
#[must_use]
pub fn dependencies(inv: &Inventory, root: Option<&str>) -> Vec<Value> {
    let mut uses: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut implements: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    let mut pointed_at: std::collections::BTreeSet<&str> = std::collections::BTreeSet::new();
    for relation in inv.relations() {
        let map = match relation.kind {
            RelationKind::Uses => &mut uses,
            RelationKind::Implements => &mut implements,
        };
        map.entry(relation.from.as_str())
            .or_default()
            .push(relation.to.as_str());
        pointed_at.insert(relation.to.as_str());
    }
    let mut out = Vec::new();
    if let Some(root) = root {
        let top: Vec<Value> = inv
            .assets()
            .filter(|a| a.used_directly || !pointed_at.contains(a.bom_ref.as_str()))
            .map(|a| Value::from(a.bom_ref.clone()))
            .collect();
        out.push(json!({ "ref": root, "dependsOn": top }));
    }
    for asset in inv.assets() {
        let id = asset.bom_ref.as_str();
        let mut entry = Map::new();
        put(&mut entry, "ref", id);
        if let Some(list) = uses.get(id) {
            let mut list: Vec<&str> = list.clone();
            list.sort_unstable();
            list.dedup();
            put(&mut entry, "dependsOn", list);
        }
        if let Some(list) = implements.get(id) {
            let mut list: Vec<&str> = list.clone();
            list.sort_unstable();
            list.dedup();
            put(&mut entry, "provides", list);
        }
        if entry.len() > 1 {
            out.push(Value::Object(entry));
        }
    }
    out
}

/// What a finding of a scan says of its own analysis.
const NOT_LOOKED_AT: &str =
    "Found by a scan. Nobody has looked yet at whether it matters in this place.";

/// The findings as CycloneDX `vulnerabilities` entries, for tools that show
/// that list. They are weaknesses of configuration and algorithm choice, not
/// CVEs: the identifier is this tool's rule name. The state of their analysis
/// is `in_triage`: a scan can say that something is there, and not whether it
/// can be exploited or does not matter.
#[must_use]
pub fn vulnerabilities(inv: &Inventory) -> Vec<Value> {
    let mut grouped: BTreeMap<(&str, &str), Vec<&Finding>> = BTreeMap::new();
    for finding in &inv.findings {
        if finding.severity == crate::model::Severity::Info {
            continue;
        }
        grouped
            .entry((finding.rule, finding.message.as_str()))
            .or_default()
            .push(finding);
    }
    let mut out = Vec::new();
    for ((rule, message), list) in grouped {
        let Some(first) = list.first() else {
            continue;
        };
        let mut v = Map::new();
        put(&mut v, "id", rule);
        put(&mut v, "source", json!({ "name": crate::TOOL_NAME }));
        put(
            &mut v,
            "ratings",
            json!([{ "severity": first.severity.as_str(), "method": "other" }]),
        );
        if let Some(cwe) = first.cwe {
            put(&mut v, "cwes", json!([cwe]));
        }
        put(&mut v, "description", message);
        put(&mut v, "recommendation", first.advice.clone());
        put(
            &mut v,
            "analysis",
            json!({ "state": "in_triage", "detail": NOT_LOOKED_AT }),
        );
        let mut refs: Vec<&str> = list.iter().map(|f| f.asset.as_str()).collect();
        refs.sort_unstable();
        refs.dedup();
        let affects: Vec<Value> = refs.into_iter().map(|r| json!({ "ref": r })).collect();
        put(&mut v, "affects", affects);
        let mut props = vec![property("category", first.category.as_str())];
        if !first.source.is_empty() {
            props.push(property("source", first.source));
        }
        put(&mut v, "properties", props);
        out.push(Value::Object(v));
    }
    out
}

/// The name of what was scanned: the one given, else the path.
#[must_use]
pub fn root_name(inv: &Inventory) -> String {
    match (&inv.scan.about.name, inv.scan.roots.as_slice()) {
        (Some(name), _) => name.clone(),
        (None, [one]) => one.clone(),
        (None, []) => "scan".to_string(),
        (None, many) => format!("{} roots", many.len()),
    }
}

/// An organisation, with its address as a contact.
fn organisation(party: &crate::about::Author) -> Value {
    match &party.email {
        Some(email) => json!({ "name": party.name, "contact": [{ "email": email }] }),
        None => json!({ "name": party.name }),
    }
}

/// What was scanned, as the component that the document is about.
fn root_component(inv: &Inventory) -> Value {
    let about = &inv.scan.about;
    let mut out = Map::new();
    put(&mut out, "type", "file");
    put(&mut out, "bom-ref", ROOT_REF);
    if let Some(producer) = &about.producer {
        put(&mut out, "manufacturer", organisation(producer));
    }
    put(&mut out, "name", root_name(inv));
    put_opt(&mut out, "version", about.version.clone());
    put(
        &mut out,
        "description",
        "What was scanned. The components of this document are the cryptographic assets found in it.",
    );
    let repositories: Vec<Value> = inv
        .scan
        .repositories
        .iter()
        .filter_map(|repository| {
            let mut link = Map::new();
            put(&mut link, "type", "vcs");
            put(&mut link, "url", repository.url()?);
            put(&mut link, "comment", repository.line());
            Some(Value::Object(link))
        })
        .collect();
    if !repositories.is_empty() {
        put(&mut out, "externalReferences", repositories);
    }
    Value::Object(out)
}

/// The start of the identifier of an operating system.
pub const SYSTEM_REF: &str = "qnsqy-cbom/operating-system/";

/// The operating systems of what was scanned, as components.
#[must_use]
pub fn systems(inv: &Inventory) -> Vec<Value> {
    let word = |text: &str| -> String {
        text.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '.' {
                    c.to_ascii_lowercase()
                } else {
                    '-'
                }
            })
            .collect()
    };
    let mut out = Vec::new();
    let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    for system in &inv.scan.systems {
        let mut reference = format!("{SYSTEM_REF}{}", word(&system.name));
        if let Some(version) = &system.version {
            reference.push('-');
            reference.push_str(&word(version));
        }
        if !seen.insert(reference.clone()) {
            reference = format!("{reference}/{}", out.len());
            seen.insert(reference.clone());
        }
        let mut c = Map::new();
        put(&mut c, "type", "operating-system");
        put(&mut c, "bom-ref", reference);
        put(&mut c, "name", system.name.clone());
        put_opt(&mut c, "version", system.version.clone());
        put(
            &mut c,
            "description",
            "The operating system of what was scanned, as its own file names it.",
        );
        let known = system
            .cpe
            .as_deref()
            .filter(|name| cpe_form(name).is_some());
        put_opt(&mut c, "cpe", known.map(str::to_string));
        let places: Vec<Value> = system
            .places
            .iter()
            .map(|place| json!({ "location": place }))
            .collect();
        put(&mut c, "evidence", json!({ "occurrences": places }));
        // A CPE name in neither of the two forms is kept as it was found.
        if let (None, Some(other)) = (known, &system.cpe) {
            put(
                &mut c,
                "properties",
                vec![property("os.cpeAsWritten", other)],
            );
        }
        out.push(Value::Object(c));
    }
    out
}

/// The whole inventory as a CycloneDX document.
#[must_use]
pub fn document(inv: &Inventory, options: &CdxOptions) -> Value {
    let version = options.spec;
    let mut doc = Map::new();
    put(
        &mut doc,
        "$schema",
        format!(
            "http://cyclonedx.org/schema/bom-{}.schema.json",
            version.as_str()
        ),
    );
    put(&mut doc, "bomFormat", "CycloneDX");
    put(&mut doc, "specVersion", version.as_str());
    put(&mut doc, "serialNumber", options.serial.clone());
    put(&mut doc, "version", 1);

    let mut metadata = Map::new();
    put(&mut metadata, "timestamp", options.timestamp.clone());
    let phases: Vec<Value> = crate::about::phases(inv)
        .into_iter()
        .map(|phase| json!({ "phase": phase }))
        .collect();
    if !phases.is_empty() {
        put(&mut metadata, "lifecycles", phases);
    }
    put(
        &mut metadata,
        "tools",
        json!({ "components": [tool_component(options.tool_sha256.as_deref())] }),
    );
    let about = &inv.scan.about;
    let authors: Vec<Value> = about
        .authors
        .iter()
        .map(|author| {
            let mut person = Map::new();
            put(&mut person, "name", author.name.clone());
            put_opt(&mut person, "email", author.email.clone());
            Value::Object(person)
        })
        .collect();
    if !authors.is_empty() {
        put(&mut metadata, "authors", authors);
    }
    if let Some(maker) = &about.organization {
        put(&mut metadata, "manufacturer", organisation(maker));
    }
    put(&mut metadata, "component", root_component(inv));
    put(&mut metadata, "properties", scan_properties(inv));
    put(&mut doc, "metadata", Value::Object(metadata));

    let mut list = components(inv, version);
    list.extend(systems(inv));
    put(&mut doc, "components", list);
    put(&mut doc, "dependencies", dependencies(inv, Some(ROOT_REF)));
    put(
        &mut doc,
        "compositions",
        json!([{
            "aggregate": if inv.scan.is_incomplete() { "incomplete" } else { "unknown" },
            "assemblies": [ROOT_REF]
        }]),
    );
    if options.findings_as_vulnerabilities {
        let list = vulnerabilities(inv);
        if !list.is_empty() {
            put(&mut doc, "vulnerabilities", list);
        }
    }
    Value::Object(doc)
}

/// A serial number from 16 bytes: `urn:uuid:` and the UUID. The version and
/// variant bits are set as RFC 9562 asks (`version` is 4 for random bytes,
/// 8 for bytes derived from content).
#[must_use]
pub fn serial_from_bytes(mut bytes: [u8; 16], version: u8) -> String {
    bytes[6] = (bytes[6] & 0x0f) | (version << 4);
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let h = crate::parse::hex(&bytes);
    format!(
        "urn:uuid:{}-{}-{}-{}-{}",
        h.get(0..8).unwrap_or(""),
        h.get(8..12).unwrap_or(""),
        h.get(12..16).unwrap_or(""),
        h.get(16..20).unwrap_or(""),
        h.get(20..32).unwrap_or("")
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Basis, Curve, HashAlg, Mode, Occurrence, ProtocolType};

    fn algorithm(spec: AlgorithmSpec) -> Value {
        let asset = Asset::algorithm(spec, Basis::Read, Occurrence::at("f").line(3));
        component(&asset, &[], SpecVersion::V1_7)
    }

    /// A version of SSL is not written as a version of TLS.
    #[test]
    fn a_version_of_ssl_has_its_name() {
        for (kind, held, written) in [
            (ProtocolType::Tls, Some("3.0"), Some("SSL 3.0")),
            (ProtocolType::Tls, Some("2.0"), Some("SSL 2.0")),
            (ProtocolType::Tls, Some("1.2"), Some("1.2")),
            (ProtocolType::Ssh, Some("2.0"), Some("2.0")),
            (ProtocolType::Tls, None, None),
        ] {
            for version in [SpecVersion::V1_6, SpecVersion::V1_7] {
                let out = protocol_properties(&ProtocolAsset::new(kind, held), version);
                assert_eq!(out.get("version").and_then(Value::as_str), written);
            }
        }
    }

    #[test]
    fn an_algorithm_names_the_functions_it_implements() {
        let functions = |spec: AlgorithmSpec, seen: &[Function], version| {
            let asset = AlgorithmAsset {
                spec,
                functions: seen.iter().copied().collect(),
                oid: None,
            };
            let written = algorithm_properties(&asset, version);
            written.get("cryptoFunctions").map(ToString::to_string)
        };
        let aes = || AlgorithmSpec::new(Family::Aes).bits(256);
        for version in [SpecVersion::V1_6, SpecVersion::V1_7] {
            for (spec, seen, want) in [
                // Nothing seen: the primitive says it.
                (aes(), &[][..], Some(r#"["encrypt","decrypt"]"#)),
                (
                    aes().mode(Mode::Gcm),
                    &[],
                    Some(r#"["encrypt","decrypt","tag"]"#),
                ),
                // Version 1.6 has no word for the primitive key-wrap.
                (aes().mode(Mode::Kw), &[], Some(r#"["encrypt","decrypt"]"#)),
                // One function seen: the algorithm implements both.
                (
                    AlgorithmSpec::new(Family::Ecdsa).on(Curve::P256),
                    &[Function::Sign],
                    Some(r#"["sign","verify"]"#),
                ),
                (
                    AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
                    &[Function::Keygen],
                    Some(r#"["keygen","encapsulate","decapsulate"]"#),
                ),
                // What is made with it is not what it does.
                (
                    AlgorithmSpec::new(Family::Sha1),
                    &[Function::Sign, Function::Tag, Function::Keyderive],
                    Some(r#"["digest"]"#),
                ),
                (
                    AlgorithmSpec::new(Family::Ecdh).ephemeral(),
                    &[Function::Encrypt],
                    Some(r#"["keyderive"]"#),
                ),
                // An RSA key of unstated use: only what was seen.
                (
                    AlgorithmSpec::new(Family::Rsa),
                    &[Function::Sign, Function::Encrypt],
                    Some(r#"["encrypt","sign"]"#),
                ),
                (AlgorithmSpec::new(Family::Rsa).bits(2048), &[], None),
                (
                    AlgorithmSpec::new(Family::Rsa).bits(2048),
                    &[Function::Keygen],
                    Some(r#"["keygen"]"#),
                ),
                (AlgorithmSpec::unknown("Threefish-512"), &[], None),
            ] {
                let name = spec.name();
                assert_eq!(
                    functions(spec, seen, version).as_deref(),
                    want,
                    "{name} {seen:?}"
                );
            }
        }
    }

    #[test]
    fn an_ecdsa_algorithm_component() {
        let c = algorithm(
            AlgorithmSpec::new(Family::Ecdsa)
                .on(Curve::P256)
                .with_digest(HashAlg::Sha256),
        );
        assert_eq!(c["type"], "cryptographic-asset");
        assert_eq!(c["name"], "ECDSA-P-256-SHA-256");
        let p = &c["cryptoProperties"]["algorithmProperties"];
        assert_eq!(c["cryptoProperties"]["assetType"], "algorithm");
        assert_eq!(p["primitive"], "signature");
        assert_eq!(p["algorithmFamily"], "ECDSA");
        assert_eq!(p["ellipticCurve"], "nist/P-256");
        assert_eq!(p["classicalSecurityLevel"], 128);
        assert_eq!(p["nistQuantumSecurityLevel"], 0);
        assert!(p.get("curve").is_none());
        assert_eq!(c["evidence"]["occurrences"][0]["location"], "f");
        assert_eq!(c["evidence"]["occurrences"][0]["line"], 3);
    }

    #[test]
    fn parameter_set_identifiers_follow_the_schema_text() {
        let id = |spec: AlgorithmSpec| {
            algorithm(spec)["cryptoProperties"]["algorithmProperties"]["parameterSetIdentifier"]
                .clone()
        };
        for (name, set) in [
            // The examples of the schema.
            ("AES-128-GCM", Some("128")),
            ("SHA-256", Some("256")),
            ("SHAKE128", Some("128")),
            ("SLH-DSA-SHA2-128s", Some("SHA2-128s")),
            // The same for every other algorithm: what varies, not the name.
            ("SHA-512", Some("512")),
            ("SHA-512/256", Some("512/256")),
            ("SHA-512/224", Some("512/224")),
            ("SHA3-384", Some("384")),
            ("BLAKE2b-512", Some("512")),
            ("BLAKE2s-256", Some("256")),
            ("RIPEMD-160", Some("160")),
            ("HashSLH-DSA-SHAKE-256f", Some("SHAKE-256f")),
            ("ML-KEM-768", Some("768")),
            ("ML-DSA-65", Some("65")),
            ("HashML-DSA-87", Some("87")),
            ("Falcon-512", Some("512")),
            ("FN-DSA-1024", Some("1024")),
            ("Kyber768", Some("768")),
            ("Dilithium3", Some("3")),
            ("HQC-256", Some("256")),
            ("sntrup761", Some("761")),
            ("LMS_SHA256_M32_H10", Some("SHA256_M32_H10")),
            ("XMSS-SHA2_10_256", Some("SHA2_10_256")),
            ("XMSSMT-SHA2_20/2_256", Some("SHA2_20/2_256")),
            ("RSA-2048", Some("2048")),
            ("ffdhe3072", Some("ffdhe3072")),
            ("CMAC-AES-128", Some("AES-128")),
            ("CMAC-3DES", Some("3DES")),
            ("AES-256-GMAC", Some("256")),
            ("AES-GMAC", None),
            ("HMAC-SHA-1-96", Some("96")),
            ("UMAC-64", Some("64")),
            ("Camellia-256-CBC", Some("256")),
            ("Salsa20-128", Some("128")),
            ("GOST R 34.11-94", Some("94")),
            ("GOST R 34.11-2012", Some("2012")),
            // Nothing varies, or what varies has a field of its own.
            ("SHA-1", None),
            ("MD5", None),
            ("BLAKE2b", None),
            ("XChaCha20", None),
            ("CTR_DRBG", None),
            ("ChaCha20-Poly1305", None),
            ("XChaCha20-Poly1305", None),
            ("Argon2id", None),
            ("XMSSMT", None),
            ("HashML-DSA", None),
            ("ECDSA-P-256-SHA-256", None),
            ("Ed25519", None),
            ("RSA", None),
        ] {
            let spec = crate::knowledge::names::parse(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(id(spec), json!(set), "{name}");
        }
        // A reader names the cipher of a GMAC, or it does not: it is the same.
        for spec in [
            AlgorithmSpec::new(Family::Gmac).set("AES").bits(256),
            AlgorithmSpec::new(Family::Gmac).bits(256),
        ] {
            assert_eq!(id(spec), json!("256"));
        }
    }

    /// Every curve stands in the field that the version has for a curve, and
    /// nowhere else, so that keys on two curves have the same fields.
    #[test]
    fn a_curve_stands_in_its_own_field_alone_whichever_curve_it_is() {
        let fields = |spec: &AlgorithmSpec, version: SpecVersion| {
            let asset = Asset::algorithm(spec.clone(), Basis::Read, Occurrence::at("f"));
            let c = component(&asset, &[], version);
            let p = &c["cryptoProperties"]["algorithmProperties"];
            let text = |key: &str| p[key].as_str().map(str::to_string);
            (
                text("parameterSetIdentifier"),
                text("ellipticCurve"),
                text("curve"),
            )
        };
        let some = |text: &str| Some(text.to_string());
        for family in [Family::Ec, Family::Ecdsa, Family::Ecdh, Family::Ecies] {
            let named = |set: &str| AlgorithmSpec::new(family).set(set);
            for (spec, in_1_7, in_1_6) in [
                (
                    AlgorithmSpec::new(family).on(Curve::BrainpoolP256r1),
                    "brainpool/brainpoolP256r1",
                    "brainpoolP256r1",
                ),
                (
                    named("brainpoolP320r1"),
                    "brainpool/brainpoolP320r1",
                    "brainpoolP320r1",
                ),
                (
                    named("brainpoolP160t1"),
                    "brainpool/brainpoolP160t1",
                    "brainpoolP160t1",
                ),
                (named("sect571k1"), "secg/sect571k1", "sect571k1"),
                (named("prime239v1"), "x962/prime239v1", "prime239v1"),
                (
                    named("wap-wsg-idm-ecid-wtls9"),
                    "wtls/wap-wsg-idm-ecid-wtls9",
                    "wap-wsg-idm-ecid-wtls9",
                ),
            ] {
                let name = spec.name();
                assert_eq!(
                    fields(&spec, SpecVersion::V1_7),
                    (None, some(in_1_7), None),
                    "{name}"
                );
                assert_eq!(
                    fields(&spec, SpecVersion::V1_6),
                    (None, None, some(in_1_6)),
                    "{name}"
                );
            }
            // No list of curves holds these: the fact stays where it can stand.
            for set in ["curve OID 1.2.3.4.5", "explicit curve parameters"] {
                for version in [SpecVersion::V1_7, SpecVersion::V1_6] {
                    assert_eq!(
                        fields(&named(set), version),
                        (some(set), None, None),
                        "{set}"
                    );
                }
            }
        }
        let bls = AlgorithmSpec::new(Family::Ec).set("BLS12-381");
        let written = fields(&bls, SpecVersion::V1_7);
        assert_eq!(written, (None, some("bls/BLS12-381"), None));
        let written = fields(&bls, SpecVersion::V1_6);
        assert_eq!(written, (None, None, some("BLS12-381")));
        // A group of Diffie-Hellman is no curve.
        let group = AlgorithmSpec::new(Family::Dh).set("ffdhe3072").bits(3072);
        assert_eq!(
            fields(&group, SpecVersion::V1_7),
            (some("ffdhe3072"), None, None)
        );
    }

    /// No algorithm that a list or a table of this tool names repeats its
    /// whole name, or the name of its family, as its parameter set.
    #[test]
    fn a_parameter_set_never_repeats_the_name_of_the_algorithm() {
        let letters = |text: &str| -> String {
            text.chars()
                .filter(char::is_ascii_alphanumeric)
                .collect::<String>()
                .to_ascii_uppercase()
        };
        let mut seen = 0;
        for spec in crate::knowledge::registered::every_algorithm() {
            let name = spec.name();
            let asset = Asset::algorithm(spec.clone(), Basis::Read, Occurrence::at("f"));
            let AssetKind::Algorithm(asset) = &asset.kind else {
                panic!("an algorithm");
            };
            let Some(set) = parameter_set_identifier(asset) else {
                continue;
            };
            seen += 1;
            // A group of Diffie-Hellman and a curve have names of their own.
            if matches!(
                spec.family,
                Family::Dh | Family::Ec | Family::Ecdsa | Family::Ecdh | Family::Ecies
            ) {
                continue;
            }
            assert_ne!(letters(&set), letters(&name), "{name}");
            let family = format!("{:?}", spec.family);
            assert!(
                !letters(&set).starts_with(&letters(&family)),
                "{name}: {set}"
            );
        }
        assert!(seen > 100, "{seen}");
    }

    #[test]
    fn levels_are_left_out_where_no_table_gives_one() {
        let c = algorithm(AlgorithmSpec::new(Family::Lms).set("LMS_SHA256_M32_H10"));
        let p = &c["cryptoProperties"]["algorithmProperties"];
        assert!(p.get("classicalSecurityLevel").is_none());
        assert!(p.get("nistQuantumSecurityLevel").is_none());
        assert_eq!(p["algorithmFamily"], "LMS");
        // A family the registry lacks is left out, not invented.
        let c = algorithm(AlgorithmSpec::new(Family::Scrypt));
        assert!(c["cryptoProperties"]["algorithmProperties"]
            .get("algorithmFamily")
            .is_none());
    }

    #[test]
    fn version_1_6_has_no_1_7_fields() {
        let asset = Asset::algorithm(
            AlgorithmSpec::new(Family::Ecdsa).on(Curve::P384),
            Basis::Read,
            Occurrence::at("f"),
        );
        let c = component(&asset, &[], SpecVersion::V1_6);
        let p = &c["cryptoProperties"]["algorithmProperties"];
        assert!(p.get("algorithmFamily").is_none());
        assert!(p.get("ellipticCurve").is_none());
        assert_eq!(p["curve"], "P-384");
    }

    #[test]
    fn serial_numbers_have_the_uuid_shape() {
        let s = serial_from_bytes([0xff; 16], 4);
        assert_eq!(s, "urn:uuid:ffffffff-ffff-4fff-bfff-ffffffffffff");
        let s = serial_from_bytes([0; 16], 8);
        assert_eq!(s, "urn:uuid:00000000-0000-8000-8000-000000000000");
    }
}
