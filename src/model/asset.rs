//! Cryptographic assets: the four kinds CycloneDX describes (algorithm,
//! certificate, related cryptographic material, protocol), with where each
//! was found and how the tool knows it.

use super::algorithm::AlgorithmSpec;
use std::collections::{BTreeMap, BTreeSet};

/// How the tool knows what it states about an asset. Ordered from the weakest
/// evidence to the strongest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Basis {
    /// A name seen in text or source code. Nothing was parsed.
    Mentioned,
    /// Not read from the file: the usual algorithm for this kind of file, or
    /// a file recognised only by its name or extension.
    Assumed,
    /// Stated by a CBOM that another tool wrote. This tool did not see the
    /// file the asset was found in.
    Reported,
    /// The file names the algorithm family, but the parameter (key size,
    /// curve, parameter set) was not read.
    FamilyOnly,
    /// The algorithm and its parameters were read from the file's own
    /// structure.
    Read,
}

impl Basis {
    /// The word used for this basis in every output.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mentioned => "mentioned",
            Self::Assumed => "assumed",
            Self::Reported => "reported",
            Self::FamilyOnly => "family-only",
            Self::Read => "read",
        }
    }

    /// The basis for a word written by [`Basis::as_str`].
    #[must_use]
    pub fn from_word(word: &str) -> Option<Self> {
        match word {
            "mentioned" => Some(Self::Mentioned),
            "assumed" => Some(Self::Assumed),
            "reported" => Some(Self::Reported),
            "family-only" => Some(Self::FamilyOnly),
            "read" => Some(Self::Read),
            _ => None,
        }
    }
}

/// One place where an asset was found.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Occurrence {
    /// Path relative to the scan root, with `/` separators. A file inside an
    /// archive is written `archive.zip!/inner/path`.
    pub location: String,
    /// Line number, starting at 1, for text files
    pub line: Option<u32>,
    /// Byte offset in the file, for binary structures
    pub offset: Option<u64>,
    /// A named place: a directive, a field, a block
    pub symbol: Option<String>,
    /// A short note on what was found there. Never file content.
    pub context: Option<String>,
}

impl Occurrence {
    /// An occurrence at a file, with no position.
    #[must_use]
    pub fn at(location: &str) -> Self {
        Self {
            location: location.to_string(),
            line: None,
            offset: None,
            symbol: None,
            context: None,
        }
    }

    /// With a line number.
    #[must_use]
    pub fn line(mut self, line: u32) -> Self {
        self.line = Some(line);
        self
    }

    /// With a byte offset.
    #[must_use]
    pub fn offset(mut self, offset: u64) -> Self {
        self.offset = Some(offset);
        self
    }

    /// With a named place.
    #[must_use]
    pub fn symbol(mut self, symbol: impl Into<String>) -> Self {
        self.symbol = Some(symbol.into());
        self
    }

    /// With a short note.
    #[must_use]
    pub fn context(mut self, context: impl Into<String>) -> Self {
        self.context = Some(context.into());
        self
    }

    /// What a later layer of a container image did to the file of this place:
    /// the note begins with one of these words and stands at the end.
    #[must_use]
    pub fn taken_away(&self) -> Option<&str> {
        let context = self.context.as_deref()?;
        [Self::REMOVED, Self::REPLACED]
            .iter()
            .filter_map(|words| context.find(words))
            .min()
            .and_then(|at| context.get(at..))
    }

    /// A later layer of an image removed the file.
    pub const REMOVED: &'static str = "removed by layer ";
    /// A later layer of an image has another file of this name.
    pub const REPLACED: &'static str = "replaced by layer ";

    /// The place in words: the file, the line, and what a later layer of a
    /// container image did to it.
    #[must_use]
    pub fn place(&self) -> String {
        let mut place = self.location.clone();
        if let Some(line) = self.line {
            place.push_str(&format!(":{line}"));
        }
        if let Some(layers) = self.taken_away() {
            place.push_str(&format!(" ({layers})"));
        }
        place
    }
}

/// A function that an algorithm implements (CycloneDX `cryptoFunctions`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum Function {
    Generate,
    Keygen,
    Encrypt,
    Decrypt,
    Digest,
    Tag,
    Keyderive,
    Sign,
    Verify,
    Encapsulate,
    Decapsulate,
    Other,
}

impl Function {
    /// The CycloneDX value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Generate => "generate",
            Self::Keygen => "keygen",
            Self::Encrypt => "encrypt",
            Self::Decrypt => "decrypt",
            Self::Digest => "digest",
            Self::Tag => "tag",
            Self::Keyderive => "keyderive",
            Self::Sign => "sign",
            Self::Verify => "verify",
            Self::Encapsulate => "encapsulate",
            Self::Decapsulate => "decapsulate",
            Self::Other => "other",
        }
    }

    /// The function for a CycloneDX value.
    #[must_use]
    pub fn from_cdx(value: &str) -> Option<Self> {
        Some(match value {
            "generate" => Self::Generate,
            "keygen" => Self::Keygen,
            "encrypt" => Self::Encrypt,
            "decrypt" => Self::Decrypt,
            "digest" => Self::Digest,
            "tag" => Self::Tag,
            "keyderive" => Self::Keyderive,
            "sign" => Self::Sign,
            "verify" => Self::Verify,
            "encapsulate" => Self::Encapsulate,
            "decapsulate" => Self::Decapsulate,
            "other" => Self::Other,
            _ => return None,
        })
    }
}

/// An algorithm asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlgorithmAsset {
    /// The identity of the algorithm
    pub spec: AlgorithmSpec,
    /// The functions that a call or a key showed. The CBOM adds those that
    /// follow from the primitive ([`AlgorithmSpec::functions`])
    pub functions: BTreeSet<Function>,
    /// Its object identifier in dotted form, when the file gave one
    pub oid: Option<String>,
}

/// A hash value with the name of its hash function.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Fingerprint {
    /// The hash function, in CycloneDX spelling (`SHA-256`)
    pub alg: &'static str,
    /// The value in lower-case hexadecimal
    pub hex: String,
}

/// A link from one asset to another, with the role the other asset plays.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Related {
    /// The role: `algorithm`, `publicKey`, `privateKey`, `certificate`,
    /// `keyEncryptionAlgorithm`, `contentEncryptionAlgorithm` and so on
    pub role: String,
    /// The identifier of the other asset
    pub reference: String,
}

impl Related {
    /// A link with a role.
    #[must_use]
    pub fn new(role: &str, reference: &str) -> Self {
        Self {
            role: role.to_string(),
            reference: reference.to_string(),
        }
    }
}

/// The lifecycle state of a certificate (CycloneDX `certificateState`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum CertState {
    PreActivation,
    Active,
    Suspended,
    Deactivated,
    Revoked,
    Destroyed,
}

impl CertState {
    /// The CycloneDX value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreActivation => "pre-activation",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deactivated => "deactivated",
            Self::Revoked => "revoked",
            Self::Destroyed => "destroyed",
        }
    }
}

/// One extension of a certificate.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CertExtension {
    /// The extension's name: one of the CycloneDX common names when `common`
    /// is set, otherwise the object identifier or another name
    pub name: String,
    /// A readable form of its value
    pub value: Option<String>,
    /// Whether `name` is one of the ten common names of the schema
    pub common: bool,
    /// Whether the certificate marks the extension critical
    pub critical: bool,
}

/// A certificate.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CertificateAsset {
    /// Serial number in upper-case hexadecimal
    pub serial: Option<String>,
    /// Subject name
    pub subject: Option<String>,
    /// Issuer name
    pub issuer: Option<String>,
    /// Start of validity, RFC 3339 in UTC
    pub not_before: Option<String>,
    /// End of validity, RFC 3339 in UTC
    pub not_after: Option<String>,
    /// Identifier of the algorithm the issuer signed with
    pub signature_algorithm: Option<String>,
    /// Identifier of the subject's public key
    pub subject_public_key: Option<String>,
    /// The format (`X.509`)
    pub format: Option<String>,
    /// The file's extension, without the dot
    pub file_extension: Option<String>,
    /// SHA-256 over the whole encoded certificate
    pub fingerprint: Option<Fingerprint>,
    /// States, each with an optional reason
    pub states: Vec<(CertState, Option<String>)>,
    /// Extensions
    pub extensions: Vec<CertExtension>,
    /// Links to other assets
    pub related: Vec<Related>,
}

/// The type of a piece of cryptographic material (CycloneDX
/// `relatedCryptoMaterialProperties.type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum MaterialType {
    PrivateKey,
    PublicKey,
    SecretKey,
    Key,
    Ciphertext,
    Signature,
    Digest,
    InitializationVector,
    Nonce,
    Seed,
    Salt,
    SharedSecret,
    Tag,
    AdditionalData,
    Password,
    Credential,
    Token,
    Other,
    Unknown,
}

impl MaterialType {
    /// The CycloneDX value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PrivateKey => "private-key",
            Self::PublicKey => "public-key",
            Self::SecretKey => "secret-key",
            Self::Key => "key",
            Self::Ciphertext => "ciphertext",
            Self::Signature => "signature",
            Self::Digest => "digest",
            Self::InitializationVector => "initialization-vector",
            Self::Nonce => "nonce",
            Self::Seed => "seed",
            Self::Salt => "salt",
            Self::SharedSecret => "shared-secret",
            Self::Tag => "tag",
            Self::AdditionalData => "additional-data",
            Self::Password => "password",
            Self::Credential => "credential",
            Self::Token => "token",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }

    /// The type for a CycloneDX value; `Unknown` for a value this tool does
    /// not know.
    #[must_use]
    pub fn from_cdx(value: &str) -> Self {
        match value {
            "private-key" => Self::PrivateKey,
            "public-key" => Self::PublicKey,
            "secret-key" => Self::SecretKey,
            "key" => Self::Key,
            "ciphertext" => Self::Ciphertext,
            "signature" => Self::Signature,
            "digest" => Self::Digest,
            "initialization-vector" => Self::InitializationVector,
            "nonce" => Self::Nonce,
            "seed" => Self::Seed,
            "salt" => Self::Salt,
            "shared-secret" => Self::SharedSecret,
            "tag" => Self::Tag,
            "additional-data" => Self::AdditionalData,
            "password" => Self::Password,
            "credential" => Self::Credential,
            "token" => Self::Token,
            "other" => Self::Other,
            _ => Self::Unknown,
        }
    }
}

/// The lifecycle state of key material (CycloneDX
/// `relatedCryptoMaterialProperties.state`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum KeyState {
    PreActivation,
    Active,
    Suspended,
    Deactivated,
    Compromised,
    Destroyed,
}

impl KeyState {
    /// The CycloneDX value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::PreActivation => "pre-activation",
            Self::Active => "active",
            Self::Suspended => "suspended",
            Self::Deactivated => "deactivated",
            Self::Compromised => "compromised",
            Self::Destroyed => "destroyed",
        }
    }
}

/// How a piece of material is protected where it is stored (CycloneDX
/// `securedBy`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Protection {
    /// The mechanism: `None` for material stored in the clear, `Software`
    /// for password-based encryption in the file
    pub mechanism: String,
    /// Identifier of the cipher that protects it
    pub algorithm: Option<String>,
}

/// Related cryptographic material: a key, a ciphertext, a signature, a
/// password hash, a token.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MaterialAsset {
    /// What it is
    pub kind: MaterialType,
    /// An identifier the format itself gives it: a key ID, a `kid`, a comment
    pub id: Option<String>,
    /// Its state, when the file states it
    pub state: Option<KeyState>,
    /// Its size in bits (the key size for a key)
    pub size_bits: Option<u64>,
    /// Its format (`PKCS#8`, `OpenSSH`, `JWK`, `OpenPGP`)
    pub format: Option<String>,
    /// Identifier of its algorithm
    pub algorithm: Option<String>,
    /// How it is protected at rest
    pub secured_by: Option<Protection>,
    /// A hash that identifies it
    pub fingerprint: Option<Fingerprint>,
    /// Creation time, RFC 3339 in UTC
    pub created: Option<String>,
    /// Activation time
    pub activated: Option<String>,
    /// Last update time
    pub updated: Option<String>,
    /// Expiry time
    pub expires: Option<String>,
    /// Links to other assets
    pub related: Vec<Related>,
}

impl MaterialAsset {
    /// Material of a kind, with every other field empty.
    #[must_use]
    pub fn new(kind: MaterialType) -> Self {
        Self {
            kind,
            id: None,
            state: None,
            size_bits: None,
            format: None,
            algorithm: None,
            secured_by: None,
            fingerprint: None,
            created: None,
            activated: None,
            updated: None,
            expires: None,
            related: Vec::new(),
        }
    }
}

/// The type of a protocol (CycloneDX `protocolProperties.type`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[allow(missing_docs)]
pub enum ProtocolType {
    Tls,
    Ssh,
    Ipsec,
    Ike,
    Sstp,
    Wpa,
    Dtls,
    Quic,
    Other,
    Unknown,
}

impl ProtocolType {
    /// The CycloneDX value.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Tls => "tls",
            Self::Ssh => "ssh",
            Self::Ipsec => "ipsec",
            Self::Ike => "ike",
            Self::Sstp => "sstp",
            Self::Wpa => "wpa",
            Self::Dtls => "dtls",
            Self::Quic => "quic",
            Self::Other => "other",
            Self::Unknown => "unknown",
        }
    }

    /// The type for a CycloneDX value; `Unknown` for a value this tool does
    /// not know.
    #[must_use]
    pub fn from_cdx(value: &str) -> Self {
        match value {
            "tls" => Self::Tls,
            "ssh" => Self::Ssh,
            "ipsec" => Self::Ipsec,
            "ike" => Self::Ike,
            "sstp" => Self::Sstp,
            "wpa" => Self::Wpa,
            "dtls" => Self::Dtls,
            "quic" => Self::Quic,
            "other" | "eap-aka" | "eap-aka-prime" | "prins" | "5g-aka" => Self::Other,
            _ => Self::Unknown,
        }
    }
}

/// One cipher suite of a protocol.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct CipherSuite {
    /// The suite's name (the IANA name for TLS)
    pub name: Option<String>,
    /// Identifiers of the algorithms the suite is made of
    pub algorithms: Vec<String>,
    /// Common identifiers (for TLS the two bytes, `0xC0` and `0x2F`)
    pub identifiers: Vec<String>,
    /// TLS named groups configured with the suite
    pub groups: Vec<String>,
    /// TLS signature schemes configured with the suite
    pub signature_schemes: Vec<String>,
}

/// One IKEv2 transform.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct IkeTransform {
    /// The transform's name as configured
    pub name: String,
    /// Key length in bits, for encryption transforms
    pub key_length: Option<u32>,
    /// Diffie-Hellman group number, for key-exchange transforms
    pub group: Option<u32>,
    /// Identifier of the algorithm
    pub algorithm: Option<String>,
}

/// The IKEv2 transform types of an IPsec configuration.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Ikev2 {
    /// Encryption algorithms (ENCR)
    pub encr: Vec<IkeTransform>,
    /// Pseudorandom functions (PRF)
    pub prf: Vec<IkeTransform>,
    /// Integrity algorithms (INTEG)
    pub integ: Vec<IkeTransform>,
    /// Key exchange methods (KE)
    pub ke: Vec<IkeTransform>,
    /// Extended sequence numbers
    pub esn: Option<bool>,
    /// Authentication methods
    pub auth: Vec<IkeTransform>,
}

/// A protocol and its configured cryptography.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtocolAsset {
    /// The protocol
    pub kind: ProtocolType,
    /// The version (`1.2`, `1.3`, `2`)
    pub version: Option<String>,
    /// Configured cipher suites
    pub cipher_suites: Vec<CipherSuite>,
    /// IKEv2 transforms
    pub ikev2: Option<Ikev2>,
    /// Links to other assets
    pub related: Vec<Related>,
}

impl ProtocolAsset {
    /// A protocol of a kind and version, with nothing else set.
    #[must_use]
    pub fn new(kind: ProtocolType, version: Option<&str>) -> Self {
        Self {
            kind,
            version: version.map(str::to_string),
            cipher_suites: Vec::new(),
            ikev2: None,
            related: Vec::new(),
        }
    }
}

/// A cryptographic library that a compiled program is linked with or that is
/// built into it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LibraryAsset {
    /// The library (`OpenSSL`), whatever its file is called
    pub library: String,
    /// Its version, where the file or its name tells it
    pub version: Option<String>,
}

/// The kind of an asset, with the fields of that kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssetKind {
    /// An algorithm
    Algorithm(AlgorithmAsset),
    /// A certificate
    Certificate(Box<CertificateAsset>),
    /// Related cryptographic material
    Material(Box<MaterialAsset>),
    /// A protocol
    Protocol(Box<ProtocolAsset>),
    /// A library of a compiled program
    Library(LibraryAsset),
}

impl AssetKind {
    /// The CycloneDX `assetType`; `library` for a library, which CycloneDX
    /// has as a component of its own kind.
    #[must_use]
    pub fn asset_type(&self) -> &'static str {
        match self {
            Self::Algorithm(_) => "algorithm",
            Self::Certificate(_) => "certificate",
            Self::Material(_) => "related-crypto-material",
            Self::Protocol(_) => "protocol",
            Self::Library(_) => "library",
        }
    }
}

/// A mark that is equal for equal secret material within one run of the
/// program and means nothing outside it: it is computed under keys that are
/// drawn at random for the process and live only in memory. It is how the
/// inventory recognises one secret in several places. It is never written
/// to an output, and it does not show its value when printed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SecretMark(u128);

impl SecretMark {
    /// A mark with a value.
    #[must_use]
    pub const fn new(value: u128) -> Self {
        Self(value)
    }
}

impl std::fmt::Debug for SecretMark {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SecretMark(..)")
    }
}

/// One cryptographic asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asset {
    /// A stable identifier derived from the asset's content
    pub bom_ref: String,
    /// A readable name
    pub name: String,
    /// The kind, with its fields
    pub kind: AssetKind,
    /// How the tool knows what it states
    pub basis: Basis,
    /// Where it was found (the list is capped; see `occurrence_total`)
    pub occurrences: Vec<Occurrence>,
    /// The number of places it was found, also when the list is capped
    pub occurrence_total: u64,
    /// Further facts, as name and value. Never secret values.
    pub properties: BTreeMap<String, String>,
    /// A sentence on what the asset is, for reports
    pub description: Option<String>,
    /// For secret material whose identifier comes from its place: the mark
    /// that tells whether two such assets hold the same secret. Kept in
    /// memory only; no writer reads it.
    pub same_secret: Option<SecretMark>,
    /// Whether it was found in a place that has no entry of its own, such as
    /// a program that calls it. What was scanned then depends on it, also
    /// when a library in the same scan implements it or uses it.
    pub used_directly: bool,
    /// The files that a setting names for certificates and private keys, to
    /// be linked when the scan is complete. Kept in memory only.
    pub names_files: Vec<NamedFile>,
    /// The processor for which the programs are made that this was found in,
    /// as CycloneDX names it, when every place is a program for the same one
    pub platform: Option<&'static str>,
}

/// What a setting names a file for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Holds {
    /// The certificate
    Certificate,
    /// The private key
    PrivateKey,
    /// The certificate and its private key in one file
    Both,
}

/// A file that a setting names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct NamedFile {
    /// What it is named for
    pub holds: Holds,
    /// Its path, as the setting has it
    pub path: String,
}

impl Asset {
    /// Whether this is something that a device, a kernel or a processor could
    /// do. It says nothing about whether anybody uses it.
    #[must_use]
    pub fn is_offered(&self) -> bool {
        let is = |name: &str, value: &str| self.properties.get(name).is_some_and(|v| v == value);
        is("key.capability", "offered")
            || (self.properties.contains_key("running.state") && !is("running.state", "loaded"))
    }

    /// The identifier of the algorithm asset for a spec.
    #[must_use]
    pub fn algorithm_ref(spec: &AlgorithmSpec) -> String {
        format!("crypto/algorithm/{}", spec.slug())
    }

    /// An algorithm asset found at one place.
    #[must_use]
    pub fn algorithm(spec: AlgorithmSpec, basis: Basis, occurrence: Occurrence) -> Self {
        Self {
            bom_ref: Self::algorithm_ref(&spec),
            name: spec.name(),
            kind: AssetKind::Algorithm(AlgorithmAsset {
                spec,
                functions: BTreeSet::new(),
                oid: None,
            }),
            basis,
            occurrences: vec![occurrence],
            occurrence_total: 1,
            properties: BTreeMap::new(),
            description: None,
            same_secret: None,
            used_directly: false,
            names_files: Vec::new(),
            platform: None,
        }
    }

    /// An asset of another kind found at one place.
    #[must_use]
    pub fn new(
        bom_ref: String,
        name: String,
        kind: AssetKind,
        basis: Basis,
        occurrence: Occurrence,
    ) -> Self {
        Self {
            bom_ref,
            name,
            kind,
            basis,
            occurrences: vec![occurrence],
            occurrence_total: 1,
            properties: BTreeMap::new(),
            description: None,
            same_secret: None,
            used_directly: false,
            names_files: Vec::new(),
            platform: None,
        }
    }

    /// The same asset with these properties as well.
    #[must_use]
    pub fn with_all(mut self, properties: Vec<(String, String)>) -> Self {
        self.properties.extend(properties);
        self
    }

    /// With one more fact.
    #[must_use]
    pub fn with(mut self, name: &str, value: impl Into<String>) -> Self {
        #[cfg(test)]
        crate::output::names::check(name);
        self.properties.insert(name.to_string(), value.into());
        self
    }

    /// Holding secret material with this mark.
    #[must_use]
    pub fn holding_secret(mut self, mark: SecretMark) -> Self {
        self.same_secret = Some(mark);
        self
    }

    /// With a description.
    #[must_use]
    pub fn described(mut self, text: impl Into<String>) -> Self {
        self.description = Some(text.into());
        self
    }

    /// The algorithm spec, for an algorithm asset.
    #[must_use]
    pub fn spec(&self) -> Option<&AlgorithmSpec> {
        match &self.kind {
            AssetKind::Algorithm(a) => Some(&a.spec),
            _ => None,
        }
    }

    /// The identifiers of the other assets this asset points to.
    #[must_use]
    pub fn references(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        match &self.kind {
            AssetKind::Algorithm(_) | AssetKind::Library(_) => {}
            AssetKind::Certificate(c) => {
                out.extend(c.signature_algorithm.as_deref());
                out.extend(c.subject_public_key.as_deref());
                out.extend(c.related.iter().map(|r| r.reference.as_str()));
            }
            AssetKind::Material(m) => {
                out.extend(m.algorithm.as_deref());
                if let Some(p) = &m.secured_by {
                    out.extend(p.algorithm.as_deref());
                }
                out.extend(m.related.iter().map(|r| r.reference.as_str()));
            }
            AssetKind::Protocol(p) => {
                for suite in &p.cipher_suites {
                    out.extend(suite.algorithms.iter().map(String::as_str));
                }
                if let Some(ike) = &p.ikev2 {
                    for list in [&ike.encr, &ike.prf, &ike.integ, &ike.ke, &ike.auth] {
                        out.extend(list.iter().filter_map(|t| t.algorithm.as_deref()));
                    }
                }
                out.extend(p.related.iter().map(|r| r.reference.as_str()));
            }
        }
        out.sort_unstable();
        out.dedup();
        out
    }

    /// Take out what this asset says of the assets with these identifiers.
    pub(crate) fn forget(&mut self, missing: &BTreeSet<String>) {
        let gone = |reference: &mut String| missing.contains(reference);
        match &mut self.kind {
            AssetKind::Algorithm(_) | AssetKind::Library(_) => {}
            AssetKind::Certificate(c) => {
                c.signature_algorithm.take_if(gone);
                c.subject_public_key.take_if(gone);
                c.related.retain_mut(|r| !gone(&mut r.reference));
            }
            AssetKind::Material(m) => {
                m.algorithm.take_if(gone);
                if let Some(protection) = &mut m.secured_by {
                    protection.algorithm.take_if(gone);
                }
                m.related.retain_mut(|r| !gone(&mut r.reference));
            }
            AssetKind::Protocol(p) => {
                for suite in &mut p.cipher_suites {
                    suite.algorithms.retain_mut(|reference| !gone(reference));
                }
                if let Some(ike) = &mut p.ikev2 {
                    let lists = [
                        &mut ike.encr,
                        &mut ike.prf,
                        &mut ike.integ,
                        &mut ike.ke,
                        &mut ike.auth,
                    ];
                    for transform in lists.into_iter().flatten() {
                        transform.algorithm.take_if(gone);
                    }
                }
                p.related.retain_mut(|r| !gone(&mut r.reference));
            }
        }
    }

    /// The same identifiers, to change them.
    pub(crate) fn references_mut(&mut self) -> Vec<&mut String> {
        let mut out: Vec<&mut String> = Vec::new();
        match &mut self.kind {
            AssetKind::Algorithm(_) | AssetKind::Library(_) => {}
            AssetKind::Certificate(c) => {
                out.extend(c.signature_algorithm.as_mut());
                out.extend(c.subject_public_key.as_mut());
                out.extend(c.related.iter_mut().map(|r| &mut r.reference));
            }
            AssetKind::Material(m) => {
                out.extend(m.algorithm.as_mut());
                out.extend(m.secured_by.as_mut().and_then(|p| p.algorithm.as_mut()));
                out.extend(m.related.iter_mut().map(|r| &mut r.reference));
            }
            AssetKind::Protocol(p) => {
                for suite in &mut p.cipher_suites {
                    out.extend(suite.algorithms.iter_mut());
                }
                if let Some(ike) = &mut p.ikev2 {
                    let lists = [
                        &mut ike.encr,
                        &mut ike.prf,
                        &mut ike.integ,
                        &mut ike.ke,
                        &mut ike.auth,
                    ];
                    for list in lists {
                        out.extend(list.iter_mut().filter_map(|t| t.algorithm.as_mut()));
                    }
                }
                out.extend(p.related.iter_mut().map(|r| &mut r.reference));
            }
        }
        out
    }
}

/// How one asset depends on another (CycloneDX `dependencies`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum RelationKind {
    /// The first asset uses the second (`dependsOn`)
    Uses,
    /// The first asset implements the second (`provides`)
    Implements,
}

/// A dependency between two assets.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Relation {
    /// Identifier of the asset that depends
    pub from: String,
    /// The kind of dependency
    pub kind: RelationKind,
    /// Identifier of the asset depended on
    pub to: String,
}
