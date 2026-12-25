//! Offline service inventories. Labels and key values never contribute to
//! output, and neither do the names of keys, unless they are asked for. No name
//! contributes to a reference. Capabilities are kept separate.
use super::times::{self, Times};
use super::{keys, Ctx};
use crate::{
    error::Result,
    fsio::FileView,
    knowledge::{names, oids, registered},
    model::{
        AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, HashAlg, KeyState,
        MaterialAsset, MaterialType, Occurrence, Protection, ProtocolAsset, ProtocolType,
    },
};
use serde_json::Value;

pub(super) const ABOUT:&str="Saved AWS KMS, Azure Key Vault, Google Cloud KMS, Vault transit, PKCS #11 and TPM 2 listings. Capability lists describe what is offered.";
const UNKNOWN: &str = "not stated";
const CAP: usize = 4096;
/// What stands for the name of a key that the list has and the result has not.
/// The name of a key in a service holds the number of an account, the name of
/// a project or the address of a vault.
const WITHHELD: &str = "withheld: the list names this key, and --key-names writes the name";
/// The longest name of a key that is written.
const LONGEST_NAME: usize = 1024;

/// What all records of one file share.
#[derive(Clone, Copy)]
struct File<'a> {
    rel: &'a str,
    /// The time of the scan: what is over by then is over
    now: i64,
    /// Whether the names of the keys are written
    names: bool,
}

struct Record {
    provider: &'static str,
    kind: MaterialType,
    spec: Option<AlgorithmSpec>,
    hardware: &'static str,
    rotation: &'static str,
    /// Whether the key can leave the service or the device
    exportable: &'static str,
    /// Whether the list lets the key encrypt, unwrap or agree on another key
    /// (`true`), or only sign and check (`false`)
    secrecy: Option<bool>,
    state: Option<KeyState>,
    unrecognised_state: bool,
    times: Times,
    /// What the list says of a key that is destroyed only in part
    remark: Option<&'static str>,
    /// The size of a secret of which the list states no algorithm
    secret_bits: Option<u32>,
    /// What describes the key, where that is not the service itself
    source: Option<&'static str>,
    /// The name that the list gives the key
    id: Option<String>,
}

impl Record {
    fn new(provider: &'static str) -> Self {
        Self {
            provider,
            kind: MaterialType::Key,
            spec: None,
            hardware: UNKNOWN,
            rotation: UNKNOWN,
            exportable: UNKNOWN,
            secrecy: None,
            state: None,
            unrecognised_state: false,
            times: Times::default(),
            remark: None,
            secret_bits: None,
            source: None,
            id: None,
        }
    }

    fn emit(self, file: File<'_>, n: u32, index: usize, out: &mut Found) {
        let File { rel, now, names } = file;
        let at = Occurrence::at(rel).line(n).symbol(self.provider);
        let mut key = MaterialAsset::new(self.kind);
        key.format = Some(self.provider.into());
        // The word for it in the examples of the CycloneDX schema
        // (`securedBy.mechanism`).
        if self.hardware == "yes" {
            key.secured_by = Some(Protection {
                mechanism: "HSM".to_string(),
                algorithm: None,
            });
        }
        key.size_bits = self.secret_bits.map(u64::from);
        let stated = self.id.is_some();
        key.id = self.id.filter(|id| {
            names && id.len() <= LONGEST_NAME && !id.is_empty() && !id.chars().any(char::is_control)
        });
        let written = key.id.is_some();
        let id = keys::public_id(format!("{rel}\0{n}\0{index}").as_bytes());
        let reference = format!("crypto/key/list/{id}");
        let what = match self.kind {
            MaterialType::PublicKey => "public key",
            MaterialType::PrivateKey => "private key",
            _ => "key",
        };
        let mut name = format!("{} {what}", self.provider);
        if let Some(spec) = self.spec {
            key.size_bits = crate::knowledge::strength::key_size(&spec).map(u64::from);
            let basis = if key.size_bits.is_some() || spec.parameter_set.is_some() {
                Basis::Read
            } else {
                Basis::FamilyOnly
            };
            name.push_str(&format!(" ({})", spec.name()));
            let alg = keys::emit_algorithm(out, &spec, basis, &at, &[], None);
            out.uses(&reference, &alg);
            key.algorithm = Some(alg);
        }
        // A secret of a size without an algorithm is stated as such. Of any
        // other key the list should say what it is.
        let unknown = key.algorithm.is_none() && key.size_bits.is_none();
        let mut asset = Asset::new(
            reference.clone(),
            name,
            AssetKind::Material(Box::new(key)),
            Basis::Read,
            at,
        )
        .with("key.provider", self.provider)
        .with("key.hardware", self.hardware)
        .with("key.rotation", self.rotation);
        if self.exportable != UNKNOWN {
            asset = asset.with("key.exportable", self.exportable);
        }
        if let Some(secrecy) = self.secrecy {
            asset = asset.with("key.usedForConfidentiality", secrecy.to_string());
        }
        if unknown {
            let why = if self
                .source
                .is_some_and(|source| PLANNED_IN.contains(&source))
            {
                "not identified in the settings of the key"
            } else {
                "not identified in the listing"
            };
            asset = asset.with("key.algorithm.notRecognised", why);
        }
        if self.unrecognised_state {
            asset = asset.with("key.state.notRecognised", "unrecognised state in listing");
        }
        if let Some(source) = self.source {
            asset = asset.with(SOURCE, source);
        }
        if stated && !written {
            asset = asset.with("key.id", WITHHELD);
        }
        if let Some(remark) = self.remark {
            asset = asset.with("key.state.remark", remark);
        }
        out.add(asset);
        self.times.put(out, &reference, self.state, now);
    }
}

/// The property that says what describes a key.
const SOURCE: &str = "key.source";
/// The languages in which a file has a key service make a key.
const PLANNED_IN: [&str; 2] = ["Terraform", "CloudFormation"];

/// Whether an entry is a key that a file has a key service make: the file
/// says what the key is to be, not that it is there.
pub(crate) fn is_planned(asset: &Asset) -> bool {
    let source = asset.properties.get(SOURCE);
    source.is_some_and(|source| PLANNED_IN.contains(&source.as_str()))
}

/// A key that a file of Terraform or CloudFormation has a key service make.
pub(super) struct Planned<'a> {
    pub(super) provider: &'static str,
    /// One of [`PLANNED_IN`]
    pub(super) source: &'static str,
    /// The line of the setting, or of the resource that leaves it out
    pub(super) line: u32,
    /// The kind of the key, by the name that the service gives it
    pub(super) kind: Option<&'a str>,
    /// What several settings say together, where the service has no such name
    pub(super) spec: Option<AlgorithmSpec>,
    /// What the key may be used for, in the words of the service
    pub(super) uses: Vec<&'a str>,
    pub(super) hardware: Option<bool>,
    pub(super) rotated: bool,
    pub(super) switched_off: bool,
}

impl Planned<'_> {
    pub(super) fn emit(self, rel: &str, out: &mut Found) {
        let spec = self.spec.or_else(|| self.kind.and_then(service_spec));
        let mut record = Record::new(self.provider);
        if spec.as_ref().is_some_and(|spec| spec.family == Family::Aes) {
            record.kind = MaterialType::SecretKey;
        }
        record.spec = spec.map(|spec| by_use(spec, &self.uses));
        record.secrecy = secrecy(&self.uses);
        record.source = Some(self.source);
        record.hardware = match self.hardware {
            Some(true) => "yes",
            Some(false) => "no",
            None => UNKNOWN,
        };
        if self.rotated {
            record.rotation = "configured";
        }
        record.state = self.switched_off.then_some(KeyState::Suspended);
        let file = File {
            rel,
            now: 0,
            names: false,
        };
        record.emit(file, self.line, 0, out);
    }
}

/// An elliptic-curve key by the name that Azure gives its curve.
pub(super) fn on_curve(name: &str) -> AlgorithmSpec {
    AlgorithmSpec::new(Family::Ec).maybe_on(curve(name))
}

fn text<'a>(value: &'a Value, key: &str) -> Option<&'a str> {
    value.get(key)?.as_str()
}
fn size(value: &Value) -> Option<u32> {
    ["key_size", "keySize", "keySizeInBits"]
        .iter()
        .find_map(|k| {
            u32::try_from(value.get(k)?.as_u64()?)
                .ok()
                .filter(|bits| *bits > 0)
        })
}
fn curve(v: &str) -> Option<Curve> {
    Some(match v {
        "P-256" | "P256" | "ECC_NIST_P256" => Curve::P256,
        "P-384" | "P384" | "ECC_NIST_P384" => Curve::P384,
        "P-521" | "P521" | "ECC_NIST_P521" => Curve::P521,
        "P-256K" | "SECP256K1" | "ECC_SECG_P256K1" => Curve::Secp256k1,
        "ECC_NIST_EDWARDS25519" => Curve::Ed25519,
        _ => return None,
    })
}

/// The algorithm of a name that a key service uses: the lists `KeySpec` of AWS
/// KMS, `CryptoKeyVersionAlgorithm` of Google Cloud KMS and the key types of
/// Vault's transit engine.
pub(super) fn service_spec(name: &str) -> Option<AlgorithmSpec> {
    let spec = AlgorithmSpec::new;
    if let Some(c) = curve(name) {
        return Some(match c {
            Curve::Ed25519 => spec(Family::EdDsa).on(c),
            _ => spec(Family::Ec).on(c),
        });
    }
    // Names that say less than the documents of the services say about them.
    let known = match name {
        // Both of Google are "256-bit Advanced Encryption Standard (AES-256)
        // keys in Galois Counter Mode (GCM)".
        "SYMMETRIC_DEFAULT"
        | "GOOGLE_SYMMETRIC_ENCRYPTION"
        | "EXTERNAL_SYMMETRIC_ENCRYPTION"
        | "aes256-gcm96" => "AES-256-GCM",
        "aes128-gcm96" => "AES-128-GCM",
        _ => name,
    };
    let parts: Vec<_> = known.split('_').take(8).collect();
    match parts.as_slice() {
        ["RSA", n]
        | ["RSA", "SIGN", "PSS" | "PKCS1" | "RAW", n, "SHA256" | "SHA384" | "SHA512"]
        | ["RSA", "DECRYPT", "OAEP", n, "SHA1" | "SHA256" | "SHA512"]
        | ["RSA", "SIGN", "RAW", "PKCS1", n] => {
            return Some(
                spec(Family::Rsa).bits(n.parse().ok().filter(|b| matches!(b, 2048 | 3072 | 4096))?),
            )
        }
        ["EC", "SIGN", c, "SHA256" | "SHA384"] => return Some(spec(Family::Ecdsa).on(curve(c)?)),
        ["EC", "SIGN", "ED25519"] => return Some(spec(Family::EdDsa).on(Curve::Ed25519)),
        ["KEM", "ECDH", c] => return Some(spec(Family::Ecdh).on(curve(c)?)),
        ["PQ", "SIGN", "ML", "DSA", level @ ("44" | "65" | "87"), ..]
        | ["ML", "DSA", level @ ("44" | "65" | "87")] => {
            return Some(spec(Family::MlDsa).set(format!("ML-DSA-{level}")))
        }
        // "HMAC key spec HMAC_256, MAC algorithm HMAC_SHA_256" (AWS, Key spec
        // reference): the number is the size of the key and names the hash.
        ["HMAC", bits @ ("224" | "256" | "384" | "512")] => {
            let digest = match *bits {
                "224" => HashAlg::Sha224,
                "256" => HashAlg::Sha256,
                "384" => HashAlg::Sha384,
                _ => HashAlg::Sha512,
            };
            return Some(
                spec(Family::Hmac)
                    .bits(bits.parse().ok()?)
                    .with_digest(digest),
            );
        }
        ["HMAC", hash @ ("SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512")] => {
            let digest = super::network::digest(&hash.to_ascii_lowercase())?;
            return Some(
                spec(Family::Hmac)
                    .bits(digest.output_bits())
                    .with_digest(digest),
            );
        }
        _ => {}
    }
    names::parse(registered::same_as(known).unwrap_or(known))
        .filter(|spec| spec.family != Family::Unknown)
}

pub(super) fn azure_record(v: &Value) -> bool {
    let key = v.get("key").unwrap_or(v);
    let wrapped = v.get("key").is_some();
    let attributes = v.get("attributes").is_some_and(Value::is_object);
    (wrapped && attributes && text(key, "kty").is_some())
        || (text(key, "kid").is_some_and(|id| id.starts_with("https://") && id.contains("/keys/"))
            && (attributes || wrapped))
}

fn rotation(v: &Value) -> &'static str {
    if let Some(enabled) = v.get("KeyRotationEnabled").and_then(Value::as_bool) {
        return if enabled { "enabled" } else { "disabled" };
    }
    if let Some(seconds) = v.get("auto_rotate_period").and_then(Value::as_u64) {
        return if seconds > 0 {
            "configured"
        } else {
            "disabled"
        };
    }
    if text(v, "rotationPeriod").is_some_and(|p| {
        p.strip_suffix('s')
            .and_then(|s| s.parse::<u64>().ok())
            .is_some_and(|secs| secs > 0)
    }) || text(v, "nextRotationTime").is_some()
    {
        return "configured";
    }
    if v.pointer("/rotationPolicy/lifetimeActions")
        .and_then(Value::as_array)
        .is_some_and(|list| {
            list.iter()
                .any(|a| a.pointer("/action/type").and_then(Value::as_str) == Some("Rotate"))
        })
    {
        return "configured";
    }
    UNKNOWN
}

/// What the words of a list let a key do: `true` when it may keep something
/// secret, `false` when it only signs, checks or authenticates.
fn secrecy(words: &[&str]) -> Option<bool> {
    let keeps = |word: &&str| {
        matches!(
            *word,
            "ENCRYPT_DECRYPT"
                | "KEY_AGREEMENT"
                | "ENCAPSULATE_DECAPSULATE"
                | "ASYMMETRIC_DECRYPT"
                | "RAW_ENCRYPT_DECRYPT"
                | "KEY_ENCAPSULATION"
                | "encrypt"
                | "decrypt"
                | "wrap"
                | "unwrap"
                | "wrapKey"
                | "unwrapKey"
                | "derive"
                | "encapsulate"
                | "decapsulate"
        )
    };
    let signs = |word: &&str| {
        matches!(
            *word,
            "SIGN_VERIFY"
                | "GENERATE_VERIFY_MAC"
                | "ASYMMETRIC_SIGN"
                | "MAC"
                | "sign"
                | "verify"
                | "signRecover"
                | "verifyRecover"
                | "non-repudiation"
        )
    };
    if words.iter().any(keeps) {
        return Some(true);
    }
    (!words.is_empty() && words.iter().all(signs)).then_some(false)
}

/// An elliptic-curve key by what a list lets it do: it signs (ECDSA) or it
/// agrees on another key (ECDH). AWS, "Key spec reference": "signing and
/// verification -or- deriving shared secrets". Any other key stays as it is.
fn by_use(spec: AlgorithmSpec, words: &[&str]) -> AlgorithmSpec {
    let all = |known: &[&str]| !words.is_empty() && words.iter().all(|word| known.contains(word));
    let family = match spec.family {
        Family::Ec if all(&["SIGN_VERIFY", "sign", "verify"]) => Family::Ecdsa,
        Family::Ec if all(&["KEY_AGREEMENT"]) => Family::Ecdh,
        other => other,
    };
    AlgorithmSpec { family, ..spec }
}

/// The word of a value that is `true` or `false`.
fn yes_or_no(v: &Value, key: &str) -> &'static str {
    match v.get(key).and_then(Value::as_bool) {
        Some(true) => "yes",
        Some(false) => "no",
        None => UNKNOWN,
    }
}

// Only the length of the public modulus is retained.
fn modulus_size(key: &Value) -> Option<u32> {
    let encoded = text(key, "n")?;
    if encoded.len() > 8192 {
        return None;
    }
    // A program that writes the bytes in hexadecimal: as base64 the same
    // digits would give a size half as large again.
    if encoded.len() >= 128 && encoded.bytes().all(|b| b.is_ascii_hexdigit()) {
        let digits = encoded.trim_start_matches('0');
        let first = char::to_digit(digits.chars().next()?, 16)?;
        return u32::try_from(digits.len())
            .ok()?
            .checked_mul(4)?
            .checked_sub(first.leading_zeros().checked_sub(28)?);
    }
    let bytes = crate::parse::pem::decode_base64(encoded)?;
    let start = bytes.iter().position(|b| *b != 0)?;
    let first = bytes.get(start)?;
    let bits = u32::try_from(bytes.len().checked_sub(start)?)
        .ok()?
        .checked_mul(8)?;
    bits.checked_sub(first.leading_zeros())
}

/// The name of a key: the first of these members that is there.
fn named(value: &Value, members: &[&str]) -> Option<String> {
    members
        .iter()
        .find_map(|member| text(value, member))
        .map(str::to_string)
}

fn json_record(v: &Value, aws_list: bool) -> Option<Record> {
    let mut r;
    if aws_list || v.get("KeyMetadata").is_some() {
        let m = if aws_list { v } else { v.get("KeyMetadata")? };
        if !m.is_object()
            || (!aws_list
                && text(m, "KeySpec").is_none()
                && text(m, "CustomerMasterKeySpec").is_none()
                && text(m, "KeyId").is_none())
            || (aws_list && (text(m, "KeyId").is_none() || text(m, "KeyArn").is_none()))
        {
            return None;
        }
        r = Record::new("AWS KMS");
        let name = text(m, "KeySpec").or_else(|| text(m, "CustomerMasterKeySpec"));
        r.spec = name.and_then(service_spec);
        if name == Some("SYMMETRIC_DEFAULT") {
            r.kind = MaterialType::SecretKey;
            // In the regions of China the same name stands for a key of SM4.
            if ["Arn", "KeyArn"]
                .iter()
                .any(|field| text(m, field).is_some_and(|arn| arn.starts_with("arn:aws-cn:")))
            {
                r.spec = Some(AlgorithmSpec::new(Family::Sm4).bits(128));
            }
        }
        if text(m, "Origin") == Some("AWS_CLOUDHSM") || text(m, "CloudHsmClusterId").is_some() {
            r.hardware = "yes";
        }
        r.id = named(m, &["Arn", "KeyArn", "KeyId"]);
        r.rotation = rotation(m);
        r.secrecy = secrecy(text(m, "KeyUsage").as_slice());
        r.spec = r
            .spec
            .map(|spec| by_use(spec, text(m, "KeyUsage").as_slice()));
        // `DeletionDate` is "the date and time after which AWS KMS deletes
        // this KMS key", and `ValidTo` "the earliest time at which any
        // imported key material ... expires" (KeyMetadata).
        r.times = Times {
            created: times::of_value(m.get("CreationDate")),
            expires: times::of_value(m.get("ValidTo")),
            deleted: times::of_value(m.get("DeletionDate")),
            ..Times::default()
        };
        r.state = match text(m, "KeyState") {
            Some("Creating" | "PendingImport") => Some(KeyState::PreActivation),
            Some("Enabled" | "Updating") => Some(KeyState::Active),
            Some("Disabled") => Some(KeyState::Suspended),
            Some("PendingDeletion" | "PendingReplicaDeletion") => Some(KeyState::Deactivated),
            Some(_) => None,
            None => match m.get("Enabled").and_then(Value::as_bool) {
                Some(true) => Some(KeyState::Active),
                Some(false) => Some(KeyState::Suspended),
                None => None,
            },
        };
    } else if azure_record(v) {
        let key = v.get("key").unwrap_or(v);
        let nothing = Value::Null;
        let attributes = v.get("attributes").unwrap_or(&nothing);
        r = Record::new("Azure Key Vault");
        r.id = named(key, &["kid"]).or_else(|| named(v, &["kid", "id", "name"]));
        // The types with `-HSM` are kept in hardware, the others in software.
        let kty = text(key, "kty").unwrap_or_default();
        r.hardware = match kty {
            "RSA-HSM" | "EC-HSM" | "oct-HSM" => "yes",
            "RSA" | "EC" | "oct" => "no",
            _ => UNKNOWN,
        };
        r.exportable = yes_or_no(attributes, "exportable");
        // Over REST `nbf` and `exp`, on the command line `notBefore` and
        // `expires`: "the time before which the key MUST NOT be used for
        // cryptographic operations" and "the expiration time on or after
        // which" the same holds (About keys).
        let time = |short: &str, long: &str| {
            times::of_value(attributes.get(short)).or_else(|| times::of_value(attributes.get(long)))
        };
        r.times = Times {
            created: times::of_value(attributes.get("created")),
            activated: time("nbf", "notBefore"),
            updated: times::of_value(attributes.get("updated")),
            expires: time("exp", "expires"),
            deleted: times::of_value(v.get("scheduledPurgeDate")),
            ..Times::default()
        };
        r.state = if text(v, "deletedDate").is_some() || v.get("scheduledPurgeDate").is_some() {
            Some(KeyState::Deactivated)
        } else {
            match attributes.get("enabled").and_then(Value::as_bool) {
                Some(true) => Some(KeyState::Active),
                Some(false) => Some(KeyState::Suspended),
                None => None,
            }
        };
        let operations: Vec<&str> = ["keyOps", "key_ops"]
            .iter()
            .find_map(|field| key.get(field)?.as_array())
            .map(|list| list.iter().filter_map(Value::as_str).collect())
            .unwrap_or_default();
        r.secrecy = secrecy(&operations);
        r.spec = match kty.trim_end_matches("-HSM") {
            "RSA" => Some(
                AlgorithmSpec::new(Family::Rsa).maybe_bits(
                    size(attributes)
                        .or_else(|| size(key))
                        .or_else(|| size(v))
                        .or_else(|| modulus_size(key)),
                ),
            ),
            "EC" => Some(AlgorithmSpec::new(Family::Ec).maybe_on(text(key, "crv").and_then(curve))),
            // Azure keeps symmetric keys for AES only.
            "oct" => {
                r.kind = MaterialType::SecretKey;
                Some(
                    AlgorithmSpec::new(Family::Aes)
                        .maybe_bits(size(attributes).or_else(|| size(key)).or_else(|| size(v))),
                )
            }
            _ => None,
        };
        r.spec = r.spec.map(|spec| by_use(spec, &operations));
        r.rotation = rotation(v);
    } else if text(v, "name").is_some_and(|s| {
        s.starts_with("projects/") && s.contains("/keyRings/") && s.contains("/cryptoKeys/")
    }) {
        let key = v
            .get("primary")
            .or_else(|| v.get("versionTemplate"))
            .unwrap_or(v);
        r = Record::new("Google Cloud KMS");
        r.id = named(key, &["name"]).or_else(|| named(v, &["name"]));
        r.state = match text(key, "state") {
            // No key material exists (any more).
            Some("DESTROYED" | "GENERATION_FAILED" | "IMPORT_FAILED") => return None,
            Some("ENABLED") => Some(KeyState::Active),
            Some("DISABLED") => Some(KeyState::Suspended),
            Some("DESTROY_SCHEDULED") => Some(KeyState::Deactivated),
            // "This version was destroyed, and it may not be used or enabled
            // again": the key that another system holds may still be there
            // (CryptoKeyVersionState).
            Some("PENDING_EXTERNAL_DESTRUCTION" | "EXTERNAL_DESTRUCTION_FAILED") => {
                r.remark = Some(
                    "destroyed in this service; that the key in the external key manager is \
                     destroyed is not confirmed",
                );
                Some(KeyState::Destroyed)
            }
            Some("PENDING_GENERATION" | "PENDING_IMPORT") => Some(KeyState::PreActivation),
            _ => {
                r.unrecognised_state = key.get("state").is_some();
                None
            }
        };
        // The times of the version, and before it of the key it belongs to.
        // `destroyTime` is the time at which a version is "scheduled for
        // destruction" (CryptoKeyVersion).
        r.times = Times {
            created: times::of_value(key.get("createTime"))
                .or_else(|| times::of_value(v.get("createTime"))),
            deleted: times::of_value(key.get("destroyTime")),
            ..Times::default()
        };
        r.secrecy = secrecy(text(v, "purpose").as_slice());
        r.source = (v.get("primary").is_none() && v.get("versionTemplate").is_some())
            .then_some("version template");
        r.spec = text(key, "algorithm").and_then(service_spec);
        if text(key, "algorithm").is_some_and(|name| name.ends_with("_SYMMETRIC_ENCRYPTION")) {
            r.kind = MaterialType::SecretKey;
        }
        r.hardware = match text(key, "protectionLevel") {
            Some("HSM" | "HSM_SINGLE_TENANT") => "yes",
            Some("SOFTWARE") => "no",
            _ => UNKNOWN,
        };
        r.rotation = rotation(v);
    } else {
        let m = v.get("data")?;
        if m.get("latest_version").is_none() || m.get("keys").is_none() || text(m, "type").is_none()
        {
            return None;
        }
        r = Record::new("Vault transit");
        r.id = named(m, &["name"]);
        let set = text(m, "parameter_set");
        r.spec = match text(m, "type") {
            Some("ml-dsa") => Some(match set {
                Some(level @ ("44" | "65" | "87")) => {
                    AlgorithmSpec::new(Family::MlDsa).set(format!("ML-DSA-{level}"))
                }
                _ => AlgorithmSpec::new(Family::MlDsa),
            }),
            Some("slh-dsa") => Some(
                set.and_then(names::parse)
                    .filter(|spec| spec.family == Family::SlhDsa)
                    .unwrap_or_else(|| AlgorithmSpec::new(Family::SlhDsa)),
            ),
            // The service says the size of such a key in bytes.
            Some("hmac") => Some(
                AlgorithmSpec::new(Family::Hmac)
                    .maybe_bits(size(m).and_then(|bytes| bytes.checked_mul(8))),
            ),
            name => name.and_then(service_spec),
        };
        r.rotation = rotation(m);
        r.exportable = yes_or_no(m, "exportable");
        // The time at which each version was made: a number for a symmetric
        // key, an object with the public key for the others (transit, Read
        // key). The version in use is the latest.
        let version = m
            .get("latest_version")
            .and_then(Value::as_u64)
            .and_then(|latest| m.get("keys")?.get(latest.to_string()));
        r.times.created = times::of_value(version)
            .or_else(|| times::of_value(version.and_then(|version| version.get("creation_time"))));
    }
    Some(r)
}

// Object start lines, ignoring braces inside quoted JSON strings. The
// depth selects records and excludes their fields, labels and nested tags.
fn starts(data: &str, level: usize) -> Vec<u32> {
    let (mut quoted, mut escape, mut depth, mut line) = (false, false, 0usize, 1u32);
    let mut result = Vec::new();
    for b in data.bytes() {
        if b == b'\n' {
            line += 1;
        }
        if escape {
            escape = false;
            continue;
        }
        if b == b'"' {
            quoted = !quoted;
            continue;
        }
        if quoted {
            escape = b == b'\\';
            continue;
        }
        match b {
            b'{' | b'[' => {
                if b == b'{' && depth == level {
                    result.push(line);
                    if result.len() >= CAP {
                        break;
                    }
                }
                depth += 1;
            }
            b'}' | b']' => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    result
}

/// One value, or one behind another: the answers for several keys that were
/// written into one file.
fn json(data: &str, file: File<'_>, out: &mut Found) {
    let mut values = serde_json::Deserializer::from_str(data).into_iter::<Value>();
    let (mut from, mut line, mut number) = (0usize, 0u32, 0usize);
    while let Some(value) = values.next() {
        let Ok(mut value) = value else {
            out.partly_read = true;
            break;
        };
        let end = values.byte_offset();
        let text = data.get(from..end).unwrap_or_default();
        listing(&value, text, line, file, &mut number, out);
        super::jose::wipe(&mut value);
        let lines = text.bytes().filter(|b| *b == b'\n').count();
        line = line.saturating_add(u32::try_from(lines).unwrap_or(u32::MAX));
        from = end;
    }
}

/// The records of one JSON value. `above` is the number of lines before its
/// text, `number` the number of records before it.
fn listing(
    root: &Value,
    text: &str,
    above: u32,
    file: File<'_>,
    number: &mut usize,
    out: &mut Found,
) {
    let under = |name: &str| root.get(name).and_then(Value::as_array);
    let keys = under("Keys");
    // The answers of the services themselves: KeyListResult of Azure, and the
    // lists of keys and of versions of Google Cloud KMS.
    let answer = ["value", "cryptoKeys", "cryptoKeyVersions"]
        .into_iter()
        .find_map(under)
        .filter(|_| json_record(root, false).is_none());
    let (list, level) = if let Some(array) = root.as_array() {
        (array.as_slice(), 1)
    } else if let Some(array) = keys.or(answer) {
        (array.as_slice(), 2)
    } else {
        (std::slice::from_ref(root), 0)
    };
    let mut positions = starts(text, level);
    let objects = list.iter().filter(|v| v.is_object()).count();
    if positions.len() > objects {
        // Other objects of the answer stand as deep as the keys: the line of
        // a key is not known then, and the answer itself is named.
        positions = vec![1; objects];
    }
    let before = out.assets.len();
    for (index, v) in list.iter().filter(|v| v.is_object()).enumerate() {
        *number += 1;
        if *number > CAP {
            out.partly_read = true;
            break;
        }
        if let Some(record) = json_record(v, keys.is_some()) {
            if let Some(n) = positions.get(index) {
                record.emit(file, above.saturating_add(*n), *number, out);
            } else {
                out.partly_read = true;
            }
        }
    }
    if out.assets.len() > before && goes_on(root) {
        out.partly_read = true;
    }
}

/// Whether an answer says that it holds only a part of the list: `Truncated`
/// (AWS KMS, ListKeys), or the mark to ask with for the next part. An empty
/// mark is the end.
fn goes_on(root: &Value) -> bool {
    root.get("Truncated").and_then(Value::as_bool) == Some(true)
        || ["NextMarker", "NextToken", "nextLink", "nextPageToken"]
            .iter()
            .any(|name| text(root, name).is_some_and(|mark| !mark.is_empty()))
}

/// The name of a mechanism as the listing writes it, where it looks like one:
/// what a program that lists them has in its own table, or a number.
fn listed_name(name: &str) -> Option<&str> {
    (name.len() <= 48
        && name.starts_with(|c: char| c.is_ascii_alphabetic())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')))
    .then_some(name)
}

/// An offered mechanism does not establish that there is a key or that an
/// operation occurred.
fn offer(
    provider: &'static str,
    canonical: Option<&'static str>,
    listed: &str,
    rel: &str,
    n: u32,
    out: &mut Found,
) {
    let id = keys::public_id(format!("{rel}\0{n}").as_bytes());
    let shown = canonical
        .or_else(|| listed_name(listed))
        .unwrap_or("a mechanism that was not identified");
    let mut asset = Asset::new(
        format!("crypto/protocol/offer/{id}"),
        format!("{provider} offers {shown}"),
        AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Other, None))),
        Basis::Read,
        Occurrence::at(rel).line(n).symbol(provider),
    )
    .with("key.capability", "offered");
    if let Some(name) = canonical {
        asset = asset.with("key.offeredAlgorithm", name);
    }
    out.add(asset);
}

/// The first line of an object in the list of `pkcs11-tool --list-objects`:
/// `Public Key Object; EC  EC_POINT 256 bits`.
fn object(line: &str) -> Option<Record> {
    let (kind, description) = line.split_once(';')?;
    let mut r = Record::new("PKCS #11");
    r.kind = match kind {
        "Public Key Object" => MaterialType::PublicKey,
        "Private Key Object" => MaterialType::PrivateKey,
        "Secret Key Object" => MaterialType::SecretKey,
        _ => return None,
    };
    let words: Vec<&str> = description.split_ascii_whitespace().collect();
    let bits = words
        .windows(2)
        .find_map(|pair| match pair {
            [n, "bits" | "bit"] => n.parse::<u32>().ok(),
            // A secret key is given in bytes.
            ["length", n] => n.parse::<u32>().ok()?.checked_mul(8),
            _ => None,
        })
        .filter(|bits| *bits > 0);
    let of = |family| AlgorithmSpec::new(family).maybe_bits(bits);
    r.spec = match words.first().copied().unwrap_or_default() {
        "RSA" => Some(of(Family::Rsa)),
        "DSA" => Some(of(Family::Dsa)),
        "EC" | "ECDSA" => Some(of(Family::Ec)),
        "EC_EDWARDS" => Some(AlgorithmSpec::new(Family::EdDsa).maybe_on(match bits {
            Some(255 | 256) => Some(Curve::Ed25519),
            Some(448 | 456) => Some(Curve::Ed448),
            _ => None,
        })),
        "EC_MONTGOMERY" => Some(AlgorithmSpec::new(Family::Xdh).maybe_on(match bits {
            Some(255 | 256) => Some(Curve::Curve25519),
            Some(448) => Some(Curve::Curve448),
            _ => None,
        })),
        "AES" => Some(of(Family::Aes)),
        "DES" => Some(AlgorithmSpec::new(Family::Des)),
        // One bit of each byte is not part of the key.
        "DES3" => Some(
            AlgorithmSpec::new(Family::TripleDes).maybe_bits(match bits {
                Some(128) => Some(112),
                Some(192) => Some(168),
                _ => None,
            }),
        ),
        "CHACHA20" => Some(AlgorithmSpec::new(Family::ChaCha20)),
        "POLY1305" => Some(AlgorithmSpec::new(Family::Poly1305)),
        // A secret of which the token keeps no algorithm.
        "Generic" | "HKDF" => {
            r.secret_bits = bits;
            None
        }
        "unknown" => None,
        name => names::parse(name).filter(|spec| spec.family != Family::Unknown),
    };
    Some(r)
}

impl Record {
    /// One of the lines that belong to an object: its curve, what it may be
    /// used for, and whether it can leave the token. Its label, its number
    /// and its value are not looked at.
    fn detail(&mut self, line: &str) {
        let Some((field, value)) = line.split_once(':') else {
            return;
        };
        match field {
            "EC Params" | "EC_PARAMS" => {
                let dotted = value.split_once("OID").map(|(_, behind)| {
                    behind
                        .trim_start_matches([':', ' ', '"'])
                        .split(|c: char| !(c.is_ascii_digit() || c == '.'))
                        .next()
                        .unwrap_or_default()
                });
                let curve = dotted.and_then(oids::curve).and_then(|(curve, _)| curve);
                if let (Some(curve), Some(spec)) = (curve, &mut self.spec) {
                    if spec.family == Family::Ec {
                        *spec = AlgorithmSpec::new(Family::Ec).on(curve);
                    }
                }
            }
            "Usage" => {
                let words: Vec<&str> = value.split(',').map(str::trim).collect();
                self.secrecy = secrecy(&words);
            }
            "Access" if self.kind != MaterialType::PublicKey => {
                let has = |wanted: &str| value.split(',').any(|word| word.trim() == wanted);
                self.exportable = if has("never extractable") {
                    "never"
                } else if has("extractable") {
                    "yes"
                } else {
                    "no"
                };
            }
            _ => {}
        }
    }
}

fn device(data: &str, rel: &str, now: i64, out: &mut Found) {
    let file = File {
        rel,
        now,
        names: false,
    };
    let tpm_fields = data.contains("asymmetric:") && data.contains("hash:");
    let mut offered = false;
    let mut heading: Option<(u32, &str)> = None;
    // The object whose lines are being read: its line, its number, itself.
    let mut current: Option<(u32, usize, Record)> = None;
    for (i, raw) in data.lines().enumerate() {
        if out.assets.len() >= CAP {
            out.partly_read = true;
            break;
        }
        let n = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let l = raw.trim();
        if l.is_empty() {
            continue;
        }
        let indented = raw.starts_with(char::is_whitespace);
        if indented {
            if let Some((_, _, record)) = &mut current {
                record.detail(l);
                continue;
            }
        } else if let Some((at, index, record)) = current.take() {
            record.emit(file, at, index, out);
        }
        if l == "Supported mechanisms:" {
            offered = true;
            continue;
        }
        if let Some(record) = object(l).filter(|_| !indented) {
            offered = false;
            current = Some((n, i, record));
            continue;
        }
        if offered && indented {
            if let Some((name, _)) = l.split_once(',') {
                let canonical = registered::mechanism(name).or_else(|| registered::same_as(name));
                offer("PKCS #11", canonical, name, rel, n, out);
            } else {
                out.partly_read = true;
            }
            continue;
        }
        offered = false;
        if let Some((curve, value)) = l.split_once(':') {
            if curve.starts_with("TPM2_ECC_") && value.trim().starts_with("0x") {
                offer("TPM 2", registered::same_as(curve), curve, rel, n, out);
                continue;
            }
        }
        if !indented && l.ends_with(':') {
            heading = Some((n, l.trim_end_matches(':')));
        } else if let Some((start, name)) = heading.take() {
            // The number stands behind several spaces.
            let mut words = l.split_ascii_whitespace();
            let numbered =
                words.next() == Some("value:") && words.next().is_some_and(|v| v.starts_with("0x"));
            if tpm_fields && indented && numbered && name.len() <= 64 {
                let known = registered::same_as(&format!("TPM_ALG_{}", name.to_ascii_uppercase()));
                offer("TPM 2", known, name, rel, start, out);
            }
        }
    }
    if let Some((at, index, record)) = current {
        record.emit(file, at, index, out);
    }
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !matches!(
        view.ext(),
        "json" | "txt" | "log" | "out" | "yaml" | "yml" | "list" | ""
    ) {
        return Ok(());
    }
    if !crate::parse::looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes.min(4 * 1024 * 1024))? else {
        if view.ext() == "json" {
            out.partly_read = true;
        }
        return Ok(());
    };
    let Ok(data) = std::str::from_utf8(data) else {
        return Ok(());
    };
    if data.trim_start().starts_with(['{', '[']) {
        if [
            "\"KeyMetadata\"",
            "\"KeyArn\"",
            "\"kid\"",
            "\"latest_version\"",
            "/cryptoKeys/",
        ]
        .iter()
        .any(|s| data.contains(s))
        {
            let file = File {
                rel: &rel,
                now: cx.now_unix,
                names: cx.limits.key_names,
            };
            json(data, file, out);
        }
    } else if data.contains("Supported mechanisms:")
        || data.contains("Key Object;")
        || data.contains("TPM2_ECC_")
        || (data.contains("value:") && data.contains("asymmetric:"))
    {
        device(data, &rel, cx.now_unix, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn service_key_sizes_are_read_without_disclosing_the_material() {
        let aws = scan(
            "kms.json",
            r#"{"KeyMetadata":{"KeyId":"FILLER","KeySpec":"SYMMETRIC_DEFAULT"}}"#,
        );
        assert!(aws.assets.iter().any(|a| a.name == "AES-256-GCM"));
        let google = scan(
            "gcp.json",
            r#"[{"name":"projects/FILLER/locations/FILLER/keyRings/FILLER/cryptoKeys/FILLER","algorithm":"HMAC_SHA256"}]"#,
        );
        assert!(google
            .assets
            .iter()
            .any(|a| matches!(&a.kind,AssetKind::Material(m) if m.size_bits==Some(256))));
        let azure = scan(
            "vault.json",
            r#"{"attributes":{"enabled":true},"key":{"kid":"FILLER","kty":"RSA-HSM","key_size":3072}}"#,
        );
        assert!(azure.assets.iter().any(|a| a.name == "RSA-3072"));
        let invalid = scan(
            "unknown.json",
            r#"{"KeyMetadata":{"description":"FILLER"}}"#,
        );
        assert!(invalid.assets.is_empty());
    }

    #[test]
    fn metadata_and_bare_words_do_not_create_keys() {
        for text in [
            r#"{"name":"FILLER","type":"aes256-gcm96","attributes":{"enabled":true}}"#,
            r#"{"KeySpec":"RSA_2048","kid":"FILLER","keys":[{"label":"FILLER"}]}"#,
        ] {
            assert!(scan("export.json", text).assets.is_empty());
        }
        assert!(scan("notes.txt","An example of Supported mechanisms:\nAES-CBC, encrypt\n# Public Key Object; RSA 2048 bits").assets.is_empty());
    }

    #[test]
    fn names_and_numeric_values_alone_do_not_prove_a_device_capability() {
        assert!(scan("notes.txt", "sha256:\n  value: 0xB\n")
            .assets
            .is_empty());
        let kind = ["RSA_2048", "FILLER"].join("_");
        let text = format!(r#"{{"KeyMetadata":{{"KeyId":"FILLER","KeySpec":"{kind}"}}}}"#);
        let found = scan("kms.json", &text);
        assert!(!found.assets.iter().any(|a| a.spec().is_some()));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("key.algorithm.notRecognised")));
    }

    #[test]
    fn nested_strings_do_not_shift_record_locations() {
        let found=scan("export.json","[\n {\"kid\":\"https://FILLER.vault.azure.net/keys/FILLER\",\"attributes\":{\"enabled\":false},\"tags\":{\"label\":\"{FILLER}\"}},\n {\"kid\":\"https://FILLER.vault.azure.net/keys/FILLER\",\"attributes\":{\"enabled\":true}}\n]");
        let lines: Vec<_> = found.assets.iter().map(|a| a.occurrences[0].line).collect();
        assert_eq!(lines, [Some(2), Some(3)]);
    }
    use super::{json, WITHHELD};
    use crate::model::{Asset, AssetKind, Family, Found};
    use crate::readers::network::{at, scan};

    #[test]
    fn service_exports_keep_one_key_per_record_without_identifiers() {
        for (input, family, hw, rotation) in [
            (
                r#"{"KeyMetadata":{"KeyId":"FILLER","KeySpec":"RSA_2048","AWSAccountId":"FILLER","KeyRotationEnabled":true,"Origin":"AWS_CLOUDHSM"}}"#,
                Family::Rsa,
                "yes",
                "enabled",
            ),
            (
                r#"{"attributes":{"enabled":true},"key":{"kid":"https://FILLER.vault.azure.net/keys/FILLER","kty":"RSA-HSM","key_size":3072}}"#,
                Family::Rsa,
                "yes",
                "not stated",
            ),
            (
                r#"[{"name":"projects/FILLER/locations/FILLER/keyRings/FILLER/cryptoKeys/FILLER","versionTemplate":{"algorithm":"RSA_SIGN_PKCS1_3072_SHA256","protectionLevel":"HSM"},"rotationPeriod":"86400s"}]"#,
                Family::Rsa,
                "yes",
                "configured",
            ),
            (
                r#"[{"name":"projects/FILLER/locations/FILLER/keyRings/FILLER/cryptoKeys/FILLER/cryptoKeyVersions/1","algorithm":"EC_SIGN_P256_SHA256","protectionLevel":"SOFTWARE"}]"#,
                Family::Ecdsa,
                "no",
                "not stated",
            ),
            (
                r#"{"data":{"name":"FILLER","type":"aes256-gcm96","latest_version":3,"auto_rotate_period":0,"keys":{"1":123}}}"#,
                Family::Aes,
                "not stated",
                "disabled",
            ),
        ] {
            let found = scan("export.json", input);
            assert!(at(&found, 1, family), "{family:?}");
            let keys: Vec<_> = found
                .assets
                .iter()
                .filter(|a| matches!(a.kind, AssetKind::Material(_)))
                .collect();
            assert_eq!(keys.len(), 1);
            assert_eq!(keys[0].properties["key.hardware"], hw);
            assert_eq!(keys[0].properties["key.rotation"], rotation);
            // The name was in the list, is in no part of the result, and the
            // result says so.
            assert_eq!(keys[0].properties["key.id"], WITHHELD);
            assert!(!format!("{found:?}").contains("FILLER"));
            // Asked for, it stands in the field for it and nowhere else.
            let shown = asked_for_names(input);
            let AssetKind::Material(key) = &shown.kind else {
                panic!("no key");
            };
            assert!(key.id.as_deref().unwrap().contains("FILLER"));
            assert!(!shown.properties.contains_key("key.id"));
            assert_eq!(shown.bom_ref, keys[0].bom_ref);
        }
        // A list without a name has nothing that was withheld.
        let found = scan(
            "export.json",
            r#"{"KeyMetadata":{"KeySpec":"RSA_2048","Origin":"AWS_KMS"}}"#,
        );
        assert!(found
            .assets
            .iter()
            .all(|asset| !asset.properties.contains_key("key.id")));
    }

    /// The only key of a list, read with the option for names.
    fn asked_for_names(input: &str) -> Asset {
        let mut found = Found::new();
        let file = super::File {
            rel: "export.json",
            now: 0,
            names: true,
        };
        json(input, file, &mut found);
        found
            .assets
            .into_iter()
            .find(|asset| matches!(asset.kind, AssetKind::Material(_)))
            .unwrap()
    }

    #[test]
    fn list_only_results_do_not_invent_algorithms_or_merge_two_keys() {
        for input in [
            r#"{"Keys":[{"KeyId":"FILLER","KeyArn":"FILLER"},{"KeyId":"FILLER","KeyArn":"FILLER"}],"Truncated":false}"#,
            r#"[{"kid":"https://FILLER.vault.azure.net/keys/FILLER","attributes":{"enabled":true}},{"kid":"https://FILLER.vault.azure.net/keys/FILLER","attributes":{"enabled":true}}]"#,
        ] {
            let found = scan("export.json", input);
            assert_eq!(
                found
                    .assets
                    .iter()
                    .filter(|a| a.properties.contains_key("key.algorithm.notRecognised"))
                    .count(),
                2
            );
            assert!(!found.assets.iter().any(|a| a.spec().is_some()));
        }
    }

    #[test]
    fn the_answers_of_the_services_are_read_and_a_cut_list_is_said() {
        let azure = r#"{"value":[{"kid":"https://FILLER.vault.azure.net/keys/FILLER",
            "attributes":{"enabled":true}}],"nextLink":NEXT}"#;
        let google = r#"{"cryptoKeys":[
            {"name":"projects/FILLER/locations/l/keyRings/r/cryptoKeys/k",
             "purpose":"ASYMMETRIC_SIGN",
             "versionTemplate":{"algorithm":"RSA_SIGN_PKCS1_2048_SHA256","protectionLevel":"SOFTWARE"}}],
            "nextPageToken":NEXT,"totalSize":1}"#;
        let versions = r#"{"cryptoKeyVersions":[
            {"name":"projects/FILLER/locations/l/keyRings/r/cryptoKeys/k/cryptoKeyVersions/1",
             "state":"ENABLED","algorithm":"EC_SIGN_P256_SHA256"}],"nextPageToken":NEXT}"#;
        let aws = r#"{"Keys":[{"KeyId":"FILLER","KeyArn":"FILLER"}],"NextMarker":NEXT}"#;
        for input in [azure, google, versions, aws] {
            for (next, whole) in [("null", true), ("\"\"", true), ("\"FILLER\"", false)] {
                let found = scan("export.json", &input.replace("NEXT", next));
                let keys = found.assets.iter();
                let keys = keys.filter(|a| matches!(a.kind, AssetKind::Material(_)));
                assert_eq!(keys.count(), 1, "{input}");
                assert_eq!(found.partly_read, !whole, "{next}: {input}");
            }
        }
        assert!(at(
            &scan("a.json", &google.replace("NEXT", "null")),
            2,
            Family::Rsa
        ));
        let cut = r#"{"Keys":[{"KeyId":"FILLER","KeyArn":"FILLER"}],"Truncated":true}"#;
        assert!(scan("export.json", cut).partly_read);
        // Other answers with a list under one of these names are no key lists.
        let other = r#"{"value":[{"kid":"FILLER","name":"/cryptoKeys/"}],"nextLink":"FILLER"}"#;
        let found = scan("export.json", other);
        assert!(found.assets.is_empty() && !found.partly_read);
    }

    #[test]
    fn offered_mechanisms_are_distinct_from_stored_objects() {
        for (file,listing) in [
            ("mechanisms.txt","Supported mechanisms:\n  AES-CBC, keySize={16,32}, encrypt, decrypt\n  RSA-PKCS, keySize={1024,4096}, sign\n"),
            ("algorithms.txt","sha256:\n  value:      0xB\n  asymmetric: 0\n  symmetric:  0\n  hash:       1\n"),
            ("curves.txt","TPM2_ECC_NIST_P256: 0x3\nTPM2_ECC_NIST_P384: 0x4\n")
        ]{
            let found=scan(file,listing);
            assert!(found.assets.iter().any(|a|a.properties.get("key.capability").is_some_and(|v|v=="offered")),"{file}");
            assert!(!found.assets.iter().any(|a|matches!(a.kind,AssetKind::Material(_))));
        }
        let found=scan("objects.txt","Public Key Object; RSA 2048 bits\n  label: FILLER\n  ID: FILLER\nPrivate Key Object; EC\n  label: FILLER\n");
        assert!(at(&found, 1, Family::Rsa));
        assert!(at(&found, 4, Family::Ec));
    }

    /// The one key of a listing that names one.
    fn key(found: &crate::model::Found) -> (&crate::model::Asset, &crate::model::MaterialAsset) {
        let mut keys = found.assets.iter().filter_map(|a| match &a.kind {
            AssetKind::Material(m) => Some((a, m.as_ref())),
            _ => None,
        });
        let key = keys.next().expect("a key");
        assert!(keys.next().is_none(), "one key");
        key
    }

    #[test]
    fn repair_formats_external_versions_cannot_be_used_after_destruction() {
        for (state, want) in [
            ("ENABLED", "active"),
            ("DISABLED", "suspended"),
            ("DESTROY_SCHEDULED", "deactivated"),
            ("PENDING_GENERATION", "pre-activation"),
            ("PENDING_IMPORT", "pre-activation"),
            ("PENDING_EXTERNAL_DESTRUCTION", "destroyed"),
            ("EXTERNAL_DESTRUCTION_FAILED", "destroyed"),
            ("DESTROYED", ""),
            ("GENERATION_FAILED", ""),
            ("IMPORT_FAILED", ""),
            ("FILLER", "unknown"),
        ] {
            let input = format!(
                r#"[{{"name":"projects/F/locations/F/keyRings/F/cryptoKeys/F/cryptoKeyVersions/1","algorithm":"EC_SIGN_P256_SHA256","state":"{state}"}}]"#
            );
            let found = scan("export.json", &input);
            if want.is_empty() {
                assert!(found.assets.is_empty());
                continue;
            }
            let (asset, version) = key(&found);
            if want == "unknown" {
                assert!(asset.properties.contains_key("key.state.notRecognised"));
                assert!(!format!("{asset:?}").contains("FILLER"));
            } else {
                assert_eq!(version.state.map(|s| s.as_str()), Some(want));
            }
        }
    }

    #[test]
    fn a_key_that_is_switched_off_is_listed_with_its_state() {
        const NAME: &str = "projects/F/locations/F/keyRings/F/cryptoKeys/F";
        for (input, state) in [
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","Enabled":false,"KeyState":"Disabled"}}"#.to_string(),
                Some("suspended"),
            ),
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","Enabled":false,"KeyState":"PendingDeletion"}}"#.to_string(),
                Some("deactivated"),
            ),
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","Enabled":false,"KeyState":"Unavailable"}}"#.to_string(),
                None,
            ),
            (
                r#"{"key":{"kid":"https://F.vault.azure.net/keys/F","kty":"RSA-HSM"},"attributes":{"enabled":false}}"#.to_string(),
                Some("suspended"),
            ),
            (
                format!(r#"[{{"name":"{NAME}/cryptoKeyVersions/1","algorithm":"EC_SIGN_P256_SHA256","state":"DISABLED"}}]"#),
                Some("suspended"),
            ),
        ] {
            let found = scan("export.json", &input);
            assert_eq!(key(&found).1.state.map(|s| s.as_str()), state, "{input}");
        }
        // Of a version that was destroyed there is no key.
        let gone = format!(
            r#"[{{"name":"{NAME}/cryptoKeyVersions/1","algorithm":"EC_SIGN_P256_SHA256","state":"DESTROYED"}}]"#
        );
        assert!(scan("export.json", &gone).assets.is_empty());
    }

    /// The times that a list states are in the entry, and a key whose time is
    /// over is not active. The scan is on 15 January 2027.
    #[test]
    fn a_key_has_the_times_and_the_state_that_its_list_gives() {
        const AZURE: &str =
            r#""key":{"kid":"https://F.vault.azure.net/keys/F","kty":"RSA-HSM","key_size":3072}"#;
        const NAME: &str = "projects/F/locations/F/keyRings/F/cryptoKeys/F";
        let azure = |attributes: &str| format!("{{{AZURE},\"attributes\":{{{attributes}}}}}");
        let aws = |fields: &str| {
            format!(r#"{{"KeyMetadata":{{"KeyId":"F","KeySpec":"RSA_2048",{fields}}}}}"#)
        };
        for (input, state, reason) in [
            // The command line writes the times as text, REST as numbers.
            (
                azure(
                    r#""enabled":true,"created":"2023-01-02T03:04:05+00:00","updated":"2023-01-02T03:04:05+00:00","expires":"2025-02-01T00:00:00+00:00","notBefore":null"#,
                ),
                Some("deactivated"),
                Some("expired at the time of the scan"),
            ),
            (
                azure(r#""enabled":true,"exp":1577836800,"nbf":1546300800"#),
                Some("deactivated"),
                Some("expired at the time of the scan"),
            ),
            (
                azure(r#""enabled":true,"nbf":1893456000"#),
                Some("pre-activation"),
                Some("not yet valid at the time of the scan"),
            ),
            (
                azure(r#""enabled":true,"nbf":1577836800,"exp":1893456000"#),
                Some("active"),
                None,
            ),
            (
                azure(r#""enabled":false,"exp":1577836800"#),
                Some("deactivated"),
                Some("expired at the time of the scan"),
            ),
            (
                azure(r#""enabled":false,"exp":1893456000"#),
                Some("suspended"),
                None,
            ),
            (
                aws(
                    r#""KeyState":"Enabled","Origin":"EXTERNAL","ValidTo":"2026-01-02T03:04:05-07:00""#,
                ),
                Some("deactivated"),
                Some("expired at the time of the scan"),
            ),
            (
                aws(r#""KeyState":"Enabled","CreationDate":1521566396.518"#),
                Some("active"),
                None,
            ),
        ] {
            let found = scan("export.json", &input);
            let (asset, key) = key(&found);
            assert_eq!(key.state.map(|s| s.as_str()), state, "{input}");
            assert_eq!(
                asset.properties.get("key.state.reason").map(String::as_str),
                reason,
                "{input}"
            );
        }
        // A day of deletion is no expiry.
        let found = scan(
            "export.json",
            &aws(
                r#""KeyState":"PendingDeletion","CreationDate":"2017-07-05T14:04:55-07:00","DeletionDate":"2027-02-01T00:00:00Z""#,
            ),
        );
        let (asset, aws) = key(&found);
        assert_eq!(aws.created.as_deref(), Some("2017-07-05T21:04:55Z"));
        assert_eq!(aws.expires, None);
        assert_eq!(asset.properties["key.deletionDate"], "2027-02-01T00:00:00Z");
        // Google: the times of the version, then those of the key.
        for (input, state, created, deleted) in [
            (
                format!(
                    r#"[{{"name":"{NAME}","createTime":"2020-01-01T00:00:00Z","primary":{{"algorithm":"GOOGLE_SYMMETRIC_ENCRYPTION","state":"ENABLED","createTime":"2024-05-06T07:08:09.123456789Z"}}}}]"#
                ),
                "active",
                "2024-05-06T07:08:09Z",
                None,
            ),
            (
                format!(
                    r#"[{{"name":"{NAME}/cryptoKeyVersions/1","algorithm":"EC_SIGN_P256_SHA256","state":"DESTROY_SCHEDULED","createTime":"2024-05-06T07:08:09Z","destroyTime":"2027-02-01T00:00:00Z"}}]"#
                ),
                "deactivated",
                "2024-05-06T07:08:09Z",
                Some("2027-02-01T00:00:00Z"),
            ),
            (
                format!(
                    r#"[{{"name":"{NAME}/cryptoKeyVersions/1","algorithm":"EXTERNAL_SYMMETRIC_ENCRYPTION","state":"EXTERNAL_DESTRUCTION_FAILED","createTime":"2024-05-06T07:08:09Z"}}]"#
                ),
                "destroyed",
                "2024-05-06T07:08:09Z",
                None,
            ),
        ] {
            let found = scan("export.json", &input);
            let (asset, key) = key(&found);
            assert_eq!(key.state.map(|s| s.as_str()), Some(state), "{input}");
            assert_eq!(key.created.as_deref(), Some(created), "{input}");
            assert_eq!(
                asset.properties.get("key.deletionDate").map(String::as_str),
                deleted
            );
        }
        // Vault: the time of the latest version, in both of its forms.
        for keys in [
            r#"{"1":1442851412,"2":1700000000}"#,
            r#"{"1":{"creation_time":"2015-09-21T16:03:32Z"},"2":{"creation_time":"2023-11-14T22:13:20.5Z","public_key":"FILLER"}}"#,
        ] {
            let input =
                format!(r#"{{"data":{{"type":"rsa-2048","latest_version":2,"keys":{keys}}}}}"#);
            let found = scan("export.json", &input);
            assert_eq!(
                key(&found).1.created.as_deref(),
                Some("2023-11-14T22:13:20Z")
            );
        }
        // What is no time is not taken for one.
        for odd in [
            r#""exp":"soon""#,
            r#""exp":-5"#,
            r#""exp":1e300"#,
            r#""exp":{}"#,
        ] {
            let found = scan("export.json", &azure(&format!(r#""enabled":true,{odd}"#)));
            assert_eq!(key(&found).1.expires, None, "{odd}");
            assert_eq!(key(&found).1.state.map(|s| s.as_str()), Some("active"));
        }
    }

    #[test]
    fn a_key_in_a_hardware_module_is_secured_by_it() {
        for (input, mechanism) in [
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","Origin":"AWS_CLOUDHSM"}}"#,
                Some("HSM"),
            ),
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","Origin":"AWS_KMS"}}"#,
                None,
            ),
            (
                r#"{"key":{"kid":"https://F.vault.azure.net/keys/F","kty":"EC-HSM","crv":"P-256"},"attributes":{}}"#,
                Some("HSM"),
            ),
            (
                r#"{"key":{"kid":"https://F.vault.azure.net/keys/F","kty":"EC","crv":"P-256"},"attributes":{}}"#,
                None,
            ),
            (
                r#"[{"name":"projects/F/locations/F/keyRings/F/cryptoKeys/F/cryptoKeyVersions/1","algorithm":"EC_SIGN_P256_SHA256","protectionLevel":"HSM"}]"#,
                Some("HSM"),
            ),
        ] {
            let found = scan("export.json", input);
            let secured = key(&found).1.secured_by.as_ref();
            assert_eq!(
                secured.map(|by| by.mechanism.as_str()),
                mechanism,
                "{input}"
            );
        }
    }

    /// AWS writes one name for a key that signs and for a key that agrees on
    /// another one, and says in another field which it is.
    #[test]
    fn the_use_that_a_list_states_decides_between_signing_and_key_agreement() {
        let aws = |spec: &str, usage: &str| {
            format!(
                r#"{{"KeyMetadata":{{"KeyId":"F","KeySpec":"{spec}","KeyUsage":"{usage}","Enabled":true}}}}"#
            )
        };
        let azure = |operations: &str| {
            format!(
                r#"{{"key":{{"kid":"https://F.vault.azure.net/keys/F","kty":"EC","crv":"P-256","keyOps":{operations}}},"attributes":{{}}}}"#
            )
        };
        for (input, name) in [
            (aws("ECC_NIST_P256", "SIGN_VERIFY"), "ECDSA-P-256"),
            (aws("ECC_NIST_P384", "KEY_AGREEMENT"), "ECDH-P-384"),
            (aws("ECC_NIST_P256", ""), "EC-P-256"),
            (aws("ECC_NIST_EDWARDS25519", "SIGN_VERIFY"), "Ed25519"),
            (aws("ML_DSA_65", "SIGN_VERIFY"), "ML-DSA-65"),
            (aws("HMAC_256", "GENERATE_VERIFY_MAC"), "HMAC-SHA-256"),
            (azure(r#"["sign","verify"]"#), "ECDSA-P-256"),
            (azure(r#"["verify"]"#), "ECDSA-P-256"),
            (azure("[]"), "EC-P-256"),
        ] {
            let found = scan("export.json", &input);
            let names: Vec<String> = found
                .assets
                .iter()
                .filter_map(|asset| asset.spec().map(|spec| spec.name()))
                .collect();
            assert_eq!(names, [name], "{input}");
        }
    }

    #[test]
    fn the_names_of_the_services_are_known_by_their_documents() {
        use super::service_spec;
        for (name, ours) in [
            ("SYMMETRIC_DEFAULT", "AES-256-GCM"),
            ("ECC_NIST_EDWARDS25519", "Ed25519"),
            ("ML_KEM_1024", "ML-KEM-1024"),
            ("ML_DSA_87", "ML-DSA-87"),
            ("GOOGLE_SYMMETRIC_ENCRYPTION", "AES-256-GCM"),
            ("PQ_SIGN_ML_DSA_65", "ML-DSA-65"),
            ("PQ_SIGN_ML_DSA_65_EXTERNAL_MU", "ML-DSA-65"),
            ("KEM_ECDH_P384", "ECDH-P-384"),
            ("AES_256_CTR", "AES-256-CTR"),
            ("aes128-gcm96", "AES-128-GCM"),
            ("aes192-cmac", "CMAC-AES-192"),
            ("aes256-cbc", "AES-256-CBC"),
            ("ecdsa-p521", "ECDSA-P-521"),
            ("rsa-4096", "RSA-4096"),
        ] {
            assert_eq!(
                service_spec(name).map(|s| s.name()).as_deref(),
                Some(ours),
                "{name}"
            );
        }
        for name in ["PQ_SIGN_SLH_DSA_SHA2_128S", "KEM_XWING", "ML_KEM_768"] {
            let class = service_spec(name).map(|s| crate::assess::classify::quantum(&s));
            assert!(
                matches!(
                    class,
                    Some(
                        crate::assess::classify::Quantum::PostQuantum
                            | crate::assess::classify::Quantum::Hybrid
                    )
                ),
                "{name}: {class:?}"
            );
        }
        for name in [
            "RSA_1234",
            "RSA_2048_FILLER",
            "managed_key",
            "hybrid",
            "FILLER",
        ] {
            assert!(service_spec(name).is_none(), "{name}");
        }
        // In China the same name of AWS stands for another algorithm.
        let china = scan(
            "kms.json",
            r#"{"KeyMetadata":{"KeyId":"F","Arn":"arn:aws-cn:kms:cn-north-1:F:key/F","KeySpec":"SYMMETRIC_DEFAULT"}}"#,
        );
        assert!(at(&china, 1, Family::Sm4) && !at(&china, 1, Family::Aes));
        let vault = scan(
            "vault.json",
            r#"{"data":{"type":"ml-dsa","parameter_set":"65","latest_version":1,"exportable":true,"keys":{"1":{}}}}"#,
        );
        assert!(vault.assets.iter().any(|a| a.name == "ML-DSA-65"));
        assert_eq!(key(&vault).0.properties["key.exportable"], "yes");
    }

    #[test]
    fn what_a_key_may_be_used_for_is_taken_from_the_list() {
        for (input, secret) in [
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","KeyUsage":"SIGN_VERIFY"}}"#,
                "false",
            ),
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048","KeyUsage":"ENCRYPT_DECRYPT"}}"#,
                "true",
            ),
            (
                r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"ECC_NIST_P256","KeyUsage":"KEY_AGREEMENT"}}"#,
                "true",
            ),
            (
                r#"{"key":{"kid":"https://F.vault.azure.net/keys/F","kty":"EC","crv":"P-256","keyOps":["sign","verify"]},"attributes":{"enabled":true}}"#,
                "false",
            ),
        ] {
            let found = scan("export.json", input);
            assert_eq!(
                key(&found).0.properties["key.usedForConfidentiality"],
                secret,
                "{input}"
            );
        }
        let open = scan(
            "export.json",
            r#"{"KeyMetadata":{"KeyId":"F","KeySpec":"RSA_2048"}}"#,
        );
        assert!(!key(&open)
            .0
            .properties
            .contains_key("key.usedForConfidentiality"));
    }

    #[test]
    fn answers_for_several_keys_in_one_file_are_all_read() {
        let one = "{\n \"KeyMetadata\": {\"KeyId\":\"F\",\"KeySpec\":\"RSA_2048\"}\n}\n";
        let found = scan("keys.json", &one.repeat(3));
        let lines: Vec<_> = found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Material(_)))
            .map(|a| a.occurrences[0].line)
            .collect();
        assert_eq!(lines, [Some(1), Some(4), Some(7)]);
        assert!(!found.partly_read);
        let broken = scan("keys.json", &format!("{one}{{\"KeyMetadata\":"));
        assert!(broken.partly_read && at(&broken, 1, Family::Rsa));
    }

    #[test]
    fn the_size_of_an_azure_key_is_that_of_its_modulus() {
        // 2,048 bits, once as base64 and once in hexadecimal.
        let base64 = format!("gA{}", "A".repeat(340));
        let hex = format!("80{}", "0".repeat(510));
        for modulus in [base64, hex, format!("00{}80{}", "", "0".repeat(510))] {
            let text = format!(
                r#"{{"key":{{"kid":"https://F.vault.azure.net/keys/F","kty":"RSA","n":"{modulus}"}},"attributes":{{"enabled":true}}}}"#
            );
            let found = scan("key.json", &text);
            assert_eq!(key(&found).1.size_bits, Some(2048), "{}", modulus.len());
            assert_eq!(key(&found).0.properties["key.hardware"], "no");
        }
    }

    /// What `pkcs11-tool --list-objects` of OpenSC 0.26 writes, with filler
    /// for every value.
    const OBJECTS: &str = "\
Public Key Object; EC  EC_POINT 256 bits
  EC Point:   044100
  EC Params:  06:08:2a:86:48:ce:3d:03:01:07 (\"prime256v1\" OID:\"1.2.840.10045.3.1.7\")
  label:      FILLERNAME
  Usage:      encrypt, verify, verifyRecover, wrap, derive
  Access:     local
Private Key Object; EC_EDWARDS  EC_POINT 255 bits
  label:      FILLERNAME
  Usage:      sign, signRecover
  Access:     sensitive, always sensitive, never extractable, local
Private Key Object; RSA  2048 bits
  Modulus:    00
              00
  label:      FILLERNAME
  Usage:      decrypt, sign, unwrap
  Access:     sensitive, extractable
Secret Key Object; AES length 32
  label:      FILLERNAME
  Usage:      encrypt, decrypt
  Access:     none
Secret Key Object; Generic secret length 20
  label:      FILLERNAME
Secret Key Object; DES3 length 24
  label:      FILLERNAME
Public Key Object; ML-DSA-65
  label:      FILLERNAME
Public Key Object; unknown key algorithm 99
  label:      FILLERNAME
";

    #[test]
    fn the_objects_of_a_token_are_read_as_the_tool_writes_them() {
        let found = scan("objects.txt", OBJECTS);
        let of = |line: u32| {
            found
                .assets
                .iter()
                .find_map(|a| match &a.kind {
                    AssetKind::Material(m) if a.occurrences[0].line == Some(line) => {
                        Some((a, m.as_ref()))
                    }
                    _ => None,
                })
                .unwrap_or_else(|| panic!("line {line}"))
        };
        assert_eq!(of(1).0.name, "PKCS #11 public key (EC-P-256)");
        assert!(!of(1).0.properties.contains_key("key.exportable"));
        assert_eq!(of(7).0.name, "PKCS #11 private key (Ed25519)");
        assert_eq!(of(7).0.properties["key.exportable"], "never");
        assert_eq!(of(7).0.properties["key.usedForConfidentiality"], "false");
        assert_eq!(of(11).0.name, "PKCS #11 private key (RSA-2048)");
        assert_eq!(of(11).0.properties["key.exportable"], "yes");
        assert_eq!(of(11).0.properties["key.usedForConfidentiality"], "true");
        assert_eq!(of(17).1.size_bits, Some(256));
        assert_eq!(of(17).0.properties["key.exportable"], "no");
        // A secret without an algorithm has a size and is no riddle.
        assert_eq!(of(21).1.size_bits, Some(160));
        assert!(!of(21)
            .0
            .properties
            .keys()
            .any(|k| k.ends_with(".notRecognised")));
        assert_eq!(of(23).1.size_bits, Some(168));
        assert!(of(25).0.name.contains("ML-DSA-65"));
        assert!(of(27)
            .0
            .properties
            .contains_key("key.algorithm.notRecognised"));
        assert!(!format!("{:?}", found.assets).contains("FILLERNAME"));
    }

    #[test]
    fn an_offered_mechanism_has_its_name_and_is_no_task() {
        let found = scan(
            "mechanisms.txt",
            "Supported mechanisms:\n  AES-CBC, keySize={16,32}, encrypt\n  mechtype-0x1054, sign\n  !, sign\n",
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names.len(), 3);
        assert!(names[1].ends_with("offers mechtype-0x1054"), "{names:?}");
        assert!(names[2].ends_with("offers a mechanism that was not identified"));
        for asset in &found.assets {
            assert!(asset.is_offered());
            assert!(!asset
                .properties
                .keys()
                .any(|k| k.ends_with(".notRecognised")));
        }
    }
}
