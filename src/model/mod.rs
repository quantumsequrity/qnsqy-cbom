//! The data model: algorithms, assets, findings and the inventory that holds
//! them. Every reader fills this model and every writer reads only from it.

pub mod algorithm;
pub mod asset;
pub mod finding;
pub mod inventory;

pub use algorithm::{
    AlgorithmSpec, Beside, Class, Curve, Family, HashAlg, Mode, Pieces, Primitive, RsaScheme,
    MD5_AND_SHA1,
};
pub use asset::{
    AlgorithmAsset, Asset, AssetKind, Basis, CertExtension, CertState, CertificateAsset,
    CipherSuite, Fingerprint, Function, Holds, IkeTransform, Ikev2, KeyState, LibraryAsset,
    MaterialAsset, MaterialType, NamedFile, Occurrence, Protection, ProtocolAsset, ProtocolType,
    Related, Relation, RelationKind, SecretMark,
};
pub use finding::{Category, Deadline, Finding, Severity};
pub(crate) use inventory::LOCKS_A_COPY;
pub use inventory::{
    Found, Inventory, JudgedBy, NotUnderstood, ScanFacts, Unread, Unreadable, MOST_IN_A_FILE,
};
