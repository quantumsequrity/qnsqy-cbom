//! Encrypted containers: KeePass databases, volumes of LUKS and BitLocker, ZIP
//! archives with encrypted entries, encrypted PDF documents, Office files with
//! a password, and 7z archives whose header shows that they are encrypted.
//!
//! Each of these states in its own header how it is encrypted and how the
//! key is derived from a password. This reader reads that header. It opens
//! nothing: no password is tried and no content is decrypted.
//!
//! A container that a password opens is symmetric, and a quantum computer does
//! not break it. It is in the inventory for the ones that are weak today (the
//! traditional ZIP encryption, RC4 in older PDF files) and so that a plan
//! knows where password-encrypted data lies. PDF documents and Office files
//! can be encrypted for the key of a certificate too, which a quantum computer
//! breaks.
//!
//! Sources: the KeePass source code (file signatures, header field numbers,
//! the identifiers of ciphers and key derivation functions); the ZIP
//! application note (general purpose flag, method 99 and extra field 0x9901
//! of the WinZip AES format); ISO 32000 (the PDF encryption dictionary).

pub(in crate::readers) mod bitlocker;
pub(in crate::readers) mod luks;
mod office;
mod pdf;

pub(super) use luks::dmcrypt_cipher;

use super::{keys, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Mode, Occurrence, Related,
};
use crate::parse::{le_u16, le_u32};

/// What this reader looks for.
pub const ABOUT: &str =
    "Encrypted containers, read from their headers without a password: KeePass \
     databases, volumes of LUKS and BitLocker, ZIP archives with encrypted entries, encrypted \
     PDF documents, 7z archives whose header shows the encryption";

/// What an algorithm does for the data of a container.
const CONTENT: &str = "contentEncryptionAlgorithm";
const DERIVATION: &str = "keyDerivation";
const INTEGRITY: &str = "integrityAlgorithm";

/// How KeePass makes a key without Argon2.
pub(crate) const AES_KDF: &str = "AES-KDF: the key is transformed by rounds of AES (KeePass)";
/// What a 7z archive says whose password is not hashed.
pub(crate) const PASSWORD_IS_THE_KEY: &str =
    "none: the key is the password itself, not a hash of it";

/// One container to report.
struct Container {
    name: String,
    format: &'static str,
    cipher: Option<(AlgorithmSpec, Basis)>,
    /// How its password becomes a key: of several the one with the fewest
    /// rounds, which are `iterations`
    kdf: Option<(AlgorithmSpec, Basis)>,
    mac: Option<(AlgorithmSpec, Basis)>,
    /// More algorithms, where it has several of one kind: what each does, its
    /// function, and the algorithm
    further: Vec<(&'static str, Function, AlgorithmSpec, Basis)>,
    /// The entries of what lies in it and opens it
    within: Vec<String>,
    iterations: Option<u64>,
    /// The rounds of each function, where several passwords can open it
    rounds: keys::Rounds,
    /// What opens it
    protection: String,
    facts: Vec<(String, String)>,
    /// What could not be read, when the header was understood only in part
    unread: Option<String>,
}

impl Container {
    fn new(name: String, format: &'static str) -> Self {
        Self {
            name,
            format,
            cipher: None,
            kdf: None,
            mac: None,
            further: Vec::new(),
            within: Vec::new(),
            iterations: None,
            rounds: keys::Rounds::default(),
            protection: "password".to_string(),
            facts: Vec::new(),
            unread: None,
        }
    }

    fn fact(&mut self, name: &str, value: impl Into<String>) {
        self.facts.push((name.to_string(), value.into()));
    }

    /// Say that a volume, or a part of it, is not encrypted.
    fn not_encrypted(&mut self, all: bool, why: &str) {
        let what = if all {
            self.protection = "none".to_string();
            "The volume is not encrypted"
        } else {
            "Part of the volume is not encrypted"
        };
        self.fact("container.noEncryption", format!("{what}: {why}"));
    }

    /// Say why something was not read. The first reason stands.
    fn not_read(&mut self, why: &str) {
        self.unread.get_or_insert_with(|| why.to_string());
    }

    fn emit(self, size: u64, occurrence: &Occurrence, out: &mut Found) {
        let mut material = MaterialAsset::new(MaterialType::Ciphertext);
        material.format = Some(self.format.to_string());
        material.size_bits = size.checked_mul(8);
        let mut references = self.within;
        let mut basis = Basis::Read;
        let own = [
            (CONTENT, Function::Encrypt, self.cipher),
            (DERIVATION, Function::Keyderive, self.kdf),
            (INTEGRITY, Function::Tag, self.mac),
        ];
        let own = own.into_iter().filter_map(|(role, function, entry)| {
            entry.map(|(spec, spec_basis)| (role, function, spec, spec_basis))
        });
        for (role, function, spec, spec_basis) in own.chain(self.further) {
            let reference =
                keys::emit_algorithm(out, &spec, spec_basis, occurrence, &[function], None);
            let related = Related::new(role, &reference);
            if !material.related.contains(&related) {
                material.related.push(related);
            }
            if role == CONTENT {
                material.algorithm.get_or_insert_with(|| reference.clone());
                basis = basis.min(spec_basis);
            }
            references.push(reference);
        }
        let id = keys::public_id(format!("{} at {}", self.format, occurrence.location).as_bytes());
        let bom_ref = format!("crypto/ciphertext/{id}");
        let mut asset = Asset::new(
            bom_ref.clone(),
            self.name,
            AssetKind::Material(Box::new(material)),
            basis,
            occurrence.clone(),
        )
        .with("kind", "encrypted-data")
        .with("protection", self.protection);
        if let Some(n) = self.iterations {
            asset = asset.with("protection.kdf.iterations", n.to_string());
        }
        asset = self.rounds.written_on(asset);
        for (name, value) in self.facts {
            asset = asset.with(&name, value);
        }
        if let Some(reason) = self.unread {
            asset = asset.with("read", "false").with("read.reason", reason);
        }
        out.add(asset);
        for reference in references {
            out.uses(&bom_ref, &reference);
        }
    }
}

// ---------------------------------------------------------------- KeePass

const KDBX_SIGNATURE_1: [u8; 4] = [0x03, 0xD9, 0xA2, 0x9A];
const KDBX_SIGNATURE_2: [u8; 4] = [0x67, 0xFB, 0x4B, 0xB5];
const KDB_SIGNATURE_2: [u8; 4] = [0x65, 0xFB, 0x4B, 0xB5];

const CIPHER_AES: [u8; 16] = [
    0x31, 0xC1, 0xF2, 0xE6, 0xBF, 0x71, 0x43, 0x50, 0xBE, 0x58, 0x05, 0x21, 0x6A, 0xFC, 0x5A, 0xFF,
];
const CIPHER_CHACHA20: [u8; 16] = [
    0xD6, 0x03, 0x8A, 0x2B, 0x8B, 0x6F, 0x4C, 0xB5, 0xA5, 0x24, 0x33, 0x9A, 0x31, 0xDB, 0xB5, 0x9A,
];
const CIPHER_AES128: [u8; 16] = [
    0x61, 0xAB, 0x05, 0xA1, 0x94, 0x64, 0x41, 0xC3, 0x8D, 0x74, 0x3A, 0x56, 0x3D, 0xF8, 0xDD, 0x35,
];
const CIPHER_TWOFISH: [u8; 16] = [
    0xAD, 0x68, 0xF2, 0x9F, 0x57, 0x6F, 0x4B, 0xB9, 0xA3, 0x6A, 0xD4, 0x7A, 0xF9, 0x65, 0x34, 0x6C,
];
const KDF_AES: [u8; 16] = [
    0xC9, 0xD9, 0xF3, 0x9A, 0x62, 0x8A, 0x44, 0x60, 0xBF, 0x74, 0x0D, 0x08, 0xC1, 0x8A, 0x4F, 0xEA,
];
/// The second identifier of the same function: KeePassXC reads it, and writes
/// the first one (`KDF_AES_KDBX4` in its `src/format/KeePass2.cpp`).
const KDF_AES_KDBX4: [u8; 16] = [
    0x7C, 0x02, 0xBB, 0x82, 0x79, 0xA7, 0x4A, 0xC0, 0x92, 0x7D, 0x11, 0x4A, 0x00, 0x64, 0x82, 0x38,
];
const KDF_ARGON2D: [u8; 16] = [
    0xEF, 0x63, 0x6D, 0xDF, 0x8C, 0x29, 0x44, 0x4B, 0x91, 0xF7, 0xA9, 0xA4, 0x03, 0xE3, 0x0A, 0x0C,
];
const KDF_ARGON2ID: [u8; 16] = [
    0x9E, 0x29, 0x8B, 0x19, 0x56, 0xDB, 0x47, 0x73, 0xB2, 0x3D, 0xFC, 0x3E, 0xC6, 0xF0, 0xA1, 0xE6,
];

/// Why the cost of the key derivation of a KeePass database is not known.
const NO_ROUNDS: &str = "the header does not say how many rounds make the key";

fn le_u64(bytes: &[u8]) -> Option<u64> {
    let b: [u8; 8] = bytes.get(..8)?.try_into().ok()?;
    Some(u64::from_le_bytes(b))
}

/// The cipher of a KDBX file with this identifier (KeePassXC,
/// `src/format/KeePass2.cpp` and `src/crypto/SymmetricCipher.cpp`). KeePass
/// itself has Twofish through a plugin.
fn kdbx_cipher(id: [u8; 16]) -> (AlgorithmSpec, Basis) {
    let cbc = |family, bits| AlgorithmSpec::new(family).bits(bits).mode(Mode::Cbc);
    let spec = match id {
        CIPHER_AES => cbc(Family::Aes, 256),
        CIPHER_AES128 => cbc(Family::Aes, 128),
        CIPHER_TWOFISH => cbc(Family::Twofish, 256),
        CIPHER_CHACHA20 => AlgorithmSpec::new(Family::ChaCha20),
        other => {
            let label = format!("KeePass cipher {}", crate::parse::hex(&other));
            return (AlgorithmSpec::unknown(label), Basis::Assumed);
        }
    };
    (spec, Basis::Read)
}

/// The second cipher of a KDBX 3 file, which hides the passwords within the
/// decrypted content. Its key stands in the same header.
fn kdbx_inner_cipher(data: &[u8], container: &mut Container) {
    let number = <[u8; 4]>::try_from(data).ok().map(u32::from_le_bytes);
    let (name, family) = match number {
        Some(0) => ("none", None),
        Some(1) => ("a variant of RC4 that KeePass made", None),
        Some(2) => ("Salsa20", Some(Family::Salsa20)),
        Some(3) => ("ChaCha20", Some(Family::ChaCha20)),
        Some(other) => {
            container.fact(
                "keepass.innerCipher.notRecognised",
                format!("the inner cipher with the number {other}"),
            );
            return;
        }
        None => {
            container.not_read("the inner cipher in the header has a wrong length");
            return;
        }
    };
    container.fact("keepass.innerCipher", name);
    if let Some(family) = family {
        container.further.push((
            "innerEncryptionAlgorithm",
            Function::Encrypt,
            AlgorithmSpec::new(family),
            Basis::Read,
        ));
    }
}

/// The key derivation parameters of a KDBX 4 header: a dictionary of typed
/// values, each with a name.
fn kdbx_kdf(data: &[u8], container: &mut Container) {
    let mut at = 2usize; // a two-byte version comes first
    let mut uuid: Option<[u8; 16]> = None;
    let mut ended = false;
    // A field that is set twice: the last one counts, all of it.
    container.kdf = None;
    container.iterations = None;
    container
        .facts
        .retain(|(name, _)| !name.starts_with("protection.kdf"));
    for _ in 0..64 {
        let Some(kind) = data.get(at).copied() else {
            break;
        };
        if kind == 0 {
            ended = true;
            break;
        }
        let Some(name_len) = data
            .get(at + 1..)
            .and_then(le_u32)
            .and_then(|n| usize::try_from(n).ok())
        else {
            break;
        };
        let name_at = at + 5;
        let Some(name) = name_at
            .checked_add(name_len)
            .and_then(|end| data.get(name_at..end))
        else {
            break;
        };
        let value_len_at = name_at + name_len;
        let Some(value_len) = data
            .get(value_len_at..)
            .and_then(le_u32)
            .and_then(|n| usize::try_from(n).ok())
        else {
            break;
        };
        let value_at = value_len_at + 4;
        let Some(value) = value_at
            .checked_add(value_len)
            .and_then(|end| data.get(value_at..end))
        else {
            break;
        };
        at = value_at + value_len;
        match (name, kind) {
            (b"$UUID", 0x42) => uuid = value.try_into().ok(),
            (b"R", 0x05) => {
                container.iterations = le_u64(value);
            }
            (b"I", 0x05) => {
                if let Some(n) = le_u64(value) {
                    container.fact("protection.kdf.passes", n.to_string());
                }
            }
            (b"M", 0x05) => {
                if let Some(n) = le_u64(value) {
                    container.fact("protection.kdf.memoryBytes", n.to_string());
                }
            }
            (b"P", 0x04) => {
                if let Some(n) = le_u32(value) {
                    container.fact("protection.kdf.parallelism", n.to_string());
                }
            }
            _ => {}
        }
    }
    if !ended {
        container.not_read("the parameters of the key derivation were not read to their end");
    }
    match uuid {
        Some(KDF_ARGON2D) => {
            container.kdf = Some((
                AlgorithmSpec::new(Family::Argon2).set("Argon2d"),
                Basis::Read,
            ));
        }
        Some(KDF_ARGON2ID) => {
            container.kdf = Some((
                AlgorithmSpec::new(Family::Argon2).set("Argon2id"),
                Basis::Read,
            ));
        }
        Some(KDF_AES | KDF_AES_KDBX4) => {
            container.fact("protection.kdf", AES_KDF);
            if container.iterations.is_none() {
                container.not_read(NO_ROUNDS);
            }
        }
        Some(other) => container.fact("protection.kdf.notRecognised", crate::parse::hex(&other)),
        None => {}
    }
}

/// The header of KeePass 1 (124 bytes, all of it in the clear): two marks, a
/// number whose bits name the cipher, the version, two seeds, the count of
/// groups and entries, a hash, and the rounds of the key transformation.
fn keepass1(head: &[u8], file: &str) -> Container {
    let mut container = Container::new(
        format!("KeePass database: {file}"),
        "KeePass 1 database (KDB)",
    );
    let number = |at: usize| head.get(at..).and_then(le_u32);
    let (Some(flags), Some(version), Some(rounds)) = (number(8), number(12), number(120)) else {
        container.unread = Some("the header was not read to its end".to_string());
        return container;
    };
    container.fact(
        "keepass.formatVersion",
        format!("{}.{}", version >> 16, version & 0xFFFF),
    );
    let family = match flags & 0b1110 {
        2 => Some(Family::Aes),
        8 => Some(Family::Twofish),
        _ => None,
    };
    container.cipher = Some(match family {
        Some(family) => (
            AlgorithmSpec::new(family).bits(256).mode(Mode::Cbc),
            Basis::Read,
        ),
        None => (
            AlgorithmSpec::unknown(format!("KeePass 1 cipher with the number {flags}")),
            Basis::Assumed,
        ),
    });
    container.iterations = Some(u64::from(rounds));
    container.fact("protection.kdf", AES_KDF);
    container
}

fn keepass(head: &[u8], file: &str) -> Option<Container> {
    // The older format has another second mark.
    if !head.starts_with(&KDBX_SIGNATURE_1) {
        return None;
    }
    let second = head.get(4..8)?;
    if second == KDB_SIGNATURE_2 {
        return Some(keepass1(head, file));
    }
    if second != KDBX_SIGNATURE_2 {
        return None;
    }
    let version = le_u32(head.get(8..)?)?;
    let major = version >> 16;
    let mut container = Container::new(
        format!("KeePass database: {file}"),
        "KeePass database (KDBX)",
    );
    container.fact(
        "keepass.formatVersion",
        format!("{major}.{}", version & 0xFFFF),
    );
    let mut at = 12usize;
    let mut ended = false;
    for _ in 0..64 {
        let Some(id) = head.get(at).copied() else {
            break;
        };
        // The length of a field has two bytes up to version 3 and four from
        // version 4 on.
        let (length, data_at) = if major >= 4 {
            (
                head.get(at + 1..).and_then(le_u32).map(|n| n as usize),
                at + 5,
            )
        } else {
            (head.get(at + 1..).and_then(le_u16).map(usize::from), at + 3)
        };
        let Some(length) = length else {
            break;
        };
        let Some(data) = data_at
            .checked_add(length)
            .and_then(|end| head.get(data_at..end))
        else {
            break;
        };
        at = data_at + length;
        match id {
            0 => {
                ended = true;
                break;
            }
            // Set twice, the last one counts. One of a wrong length is
            // refused by the programs that open the file.
            2 => {
                container.cipher = <[u8; 16]>::try_from(data).ok().map(kdbx_cipher);
                if container.cipher.is_none() {
                    container
                        .not_read("the identifier of the cipher in the header has a wrong length");
                }
            }
            // Version 3: the rounds of the AES key transformation.
            6 => {
                container.iterations = le_u64(data);
                container.fact("protection.kdf", AES_KDF);
                if container.iterations.is_none() {
                    container.not_read(NO_ROUNDS);
                }
            }
            // Up to version 3; from version 4 on it is encrypted.
            10 if major < 4 => {
                container.further.clear();
                container
                    .facts
                    .retain(|(name, _)| !name.starts_with("keepass.innerCipher"));
                kdbx_inner_cipher(data, &mut container);
            }
            11 => kdbx_kdf(data, &mut container),
            _ => {}
        }
    }
    if major >= 4 {
        // Fixed by the format, not written in the header.
        container.mac = Some((
            AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256),
            Basis::Assumed,
        ));
    }
    if !ended {
        container.not_read("the header was not read to its end");
    } else if container.cipher.is_none() {
        container.not_read("the header names no cipher");
    } else if container.kdf.is_none()
        && !container
            .facts
            .iter()
            .any(|(name, _)| name.starts_with("protection.kdf"))
    {
        container.not_read("the header does not say how the key is derived");
    }
    Some(container)
}

// ----------------------------------------------------------------- Office

/// The mark of a compound file, in which Office keeps its old documents and
/// every document with a password.
const COMPOUND: [u8; 8] = [0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];

// -------------------------------------------------------------------- ZIP

/// The most directory entries of a ZIP archive that are looked at.
const ZIP_MAX_ENTRIES: usize = 200_000;
/// The largest central directory read.
const ZIP_MAX_DIRECTORY: usize = 32 * 1024 * 1024;

/// The most different ciphers of PKWARE's strong encryption that are listed
/// for one archive.
const ZIP_MAX_CIPHERS: usize = 16;

/// The data of the extra field with this number.
fn zip_extra(extra: &[u8], wanted: u16) -> Option<&[u8]> {
    let mut at = 0usize;
    loop {
        let id = extra.get(at..).and_then(le_u16)?;
        let len = usize::from(extra.get(at + 2..).and_then(le_u16)?);
        let data = extra.get(at + 4..at + 4 + len)?;
        if id == wanted {
            return Some(data);
        }
        at += 4 + len;
    }
}

/// The cipher of PKWARE's strong encryption with this number, for a key of
/// so many bits (APPNOTE, section 7.2.3). The mode is not stated.
fn zip_strong_cipher(number: u16, bits: u16) -> Option<AlgorithmSpec> {
    let stated = (bits > 0).then_some(u32::from(bits));
    let (family, bits) = match number {
        0x6601 => (Family::Des, Some(56)),
        0x6602 | 0x6702 => (Family::Rc2, stated),
        0x6603 => (Family::TripleDes, Some(168)),
        0x6609 => (Family::TripleDes, Some(112)),
        0x660E => (Family::Aes, Some(128)),
        0x660F => (Family::Aes, Some(192)),
        0x6610 => (Family::Aes, Some(256)),
        0x6720 => (Family::Blowfish, stated),
        0x6721 => (Family::Twofish, stated),
        0x6801 => (Family::Rc4, stated),
        _ => return None,
    };
    Some(AlgorithmSpec::new(family).maybe_bits(bits))
}

/// What the entries with PKWARE's strong encryption say of it.
#[derive(Default)]
struct ZipStrong {
    entries: u64,
    /// Entries that do not state their cipher
    silent: u64,
    /// Entries that a password opens, and entries that a certificate opens
    passwords: u64,
    certificates: u64,
    /// The number of each cipher and the size of its key
    ciphers: std::collections::BTreeSet<(u16, u16)>,
    more: bool,
}

impl ZipStrong {
    /// Take in the extra field 0x0017 of one entry: the layout (2), the
    /// cipher, the bits of the key, and what opens the entry.
    fn take(&mut self, field: Option<&[u8]>) {
        self.entries += 1;
        let number = |at: usize| field.and_then(|f| f.get(at..)).and_then(le_u16);
        let (Some(2), Some(cipher), Some(bits), Some(flags)) =
            (number(0), number(2), number(4), number(6))
        else {
            self.silent += 1;
            return;
        };
        self.passwords += u64::from(flags & 1 != 0);
        self.certificates += u64::from(flags & 2 != 0);
        if self.ciphers.len() < ZIP_MAX_CIPHERS {
            self.ciphers.insert((cipher, bits));
        } else {
            self.more |= !self.ciphers.contains(&(cipher, bits));
        }
    }

    /// Write it on the archive. `others` says that a password opens other
    /// entries too.
    fn write_on(&self, others: bool, container: &mut Container) {
        if self.entries == 0 {
            return;
        }
        container.fact("zip.entries.strongEncryption", self.entries.to_string());
        let mut unknown = Vec::new();
        for (cipher, bits) in &self.ciphers {
            match zip_strong_cipher(*cipher, *bits) {
                Some(spec) => container.also_encrypts(spec, Basis::Read),
                None => unknown.push(format!("the cipher with the number 0x{cipher:04X}")),
            }
        }
        unknown.dedup();
        if !unknown.is_empty() {
            container.fact(
                "zip.strongEncryption.cipher.notRecognised",
                unknown.join(", "),
            );
        }
        if self.silent > 0 {
            container.not_read("the cipher of entries with the strong encryption was not read");
        }
        if self.more {
            container.not_read("the entries name more ciphers than are listed");
        }
        container.protection = match (others || self.passwords > 0, self.certificates > 0) {
            (true, true) => "password and certificates",
            (true, false) => "password",
            (false, true) => "certificates",
            (false, false) => "not read",
        }
        .to_string();
        if self.certificates > 0 {
            container.not_read("the certificates that open the entries were not read");
        }
    }
}

fn zip(view: &mut FileView, file: &str, out: &mut Found) -> Result<Option<Container>> {
    let Some(info) = crate::archive::zip_directory(view)? else {
        if view.head().starts_with(b"PK\x03\x04") {
            out.partly_read = true;
        }
        return Ok(None);
    };
    let mut container = Container::new(
        format!("ZIP archive with encrypted entries: {file}"),
        "ZIP archive",
    );
    if info.length > ZIP_MAX_DIRECTORY {
        out.partly_read = true;
        return Ok(None);
    }
    let directory = view.read_at(info.offset, info.length)?;
    let mut at = 0usize;
    let (mut entries, mut traditional) = (0u64, 0u64);
    let mut strong = ZipStrong::default();
    let mut aes = [0u64; 4];
    while let Some(entry) = directory.get(at..).filter(|e| e.starts_with(b"PK\x01\x02")) {
        if entries as usize >= ZIP_MAX_ENTRIES {
            break;
        }
        let (Some(flags), Some(method), Some(name_len), Some(extra_len), Some(comment_len)) = (
            entry.get(8..).and_then(le_u16),
            entry.get(10..).and_then(le_u16),
            entry.get(28..).and_then(le_u16),
            entry.get(30..).and_then(le_u16),
            entry.get(32..).and_then(le_u16),
        ) else {
            break;
        };
        entries += 1;
        let extra_at = 46 + usize::from(name_len);
        let extra = entry
            .get(extra_at..extra_at + usize::from(extra_len))
            .unwrap_or(&[]);
        if flags & 1 != 0 {
            if method == 99 {
                // The WinZip AES extra field: its strength byte is 1, 2 or 3
                // for 128, 192 or 256 bits.
                let strength = zip_extra(extra, 0x9901)
                    .and_then(|field| field.get(4))
                    .map_or(0, |strength| usize::from(*strength));
                if let Some(slot) = aes.get_mut(if strength <= 3 { strength } else { 0 }) {
                    *slot += 1;
                }
            } else if flags & 0x40 != 0 {
                strong.take(zip_extra(extra, 0x0017));
            } else {
                traditional += 1;
            }
        }
        at += extra_at + usize::from(extra_len) + usize::from(comment_len);
    }
    out.partly_read |= entries != info.total || at != info.length;
    let encrypted = traditional + strong.entries + aes.iter().sum::<u64>();
    if encrypted == 0 {
        return Ok(None);
    }
    container.fact("zip.entries", entries.to_string());
    container.fact("zip.entries.encrypted", encrypted.to_string());
    let [aes_unknown, aes128, aes192, aes256] = aes;
    for (bits, count) in [(128u32, aes128), (192, aes192), (256, aes256)] {
        if count > 0 {
            container.fact(&format!("zip.entries.aes{bits}"), count.to_string());
        }
    }
    // Each entry has a strength of its own: all are listed, the strongest
    // first.
    let strengths = [
        (Some(256), aes256),
        (Some(192), aes192),
        (Some(128), aes128),
        (None, aes_unknown),
    ];
    for (bits, _) in strengths.into_iter().filter(|(_, count)| *count > 0) {
        let spec = AlgorithmSpec::new(Family::Aes).maybe_bits(bits);
        container.also_encrypts(spec.mode(Mode::Ctr), Basis::Read);
    }
    if aes_unknown > 0 {
        container.not_read("the size of the AES key of some entries was not read");
    }
    if container.cipher.is_some() {
        // Fixed by the WinZip AES format, not written in the archive.
        container.kdf = Some((
            AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha1),
            Basis::Assumed,
        ));
        container.mac = Some((
            AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha1),
            Basis::Assumed,
        ));
        container.iterations = Some(1000);
        container.fact(
            "protection.kdf.basis",
            "fixed by the WinZip AES format, not stated in the archive",
        );
    }
    strong.write_on(encrypted > strong.entries, &mut container);
    if traditional > 0 {
        container.fact("zip.entries.traditional", traditional.to_string());
        container.fact(
            "container.weakEncryption",
            format!(
                "{traditional} of {entries} entries use the traditional ZIP encryption (ZipCrypto), \
                 which a known-plaintext attack breaks"
            ),
        );
        container.also_encrypts(AlgorithmSpec::new(Family::ZipCrypto), Basis::Read);
    }
    Ok(Some(container))
}

// --------------------------------------------------------------------- 7z

/// How a 7z archive starts (7-Zip, `DOC/7zFormat.txt`).
const SEVENZ_SIGNATURE: [u8; 6] = [b'7', b'z', 0xBC, 0xAF, 0x27, 0x1C];
/// The identifier of 7-Zip's encryption, "7zAES (AES-256 + SHA-256)" (7-Zip,
/// `DOC/Methods.txt`).
const SEVENZ_AES: [u8; 4] = [0x06, 0xF1, 0x07, 0x01];
/// The largest header of a 7z archive that is read.
const SEVENZ_MAX_HEADER: usize = 16 * 1024 * 1024;
/// The most coders of one folder that are read.
const SEVENZ_MAX_CODERS: u64 = 64;
/// The value of n that stands for "no hashing": the key is the password.
const SEVENZ_NO_HASH: u8 = 0x3F;

/// A place in the header of a 7z archive.
struct SevenzCursor<'a> {
    data: &'a [u8],
    at: usize,
}

impl<'a> SevenzCursor<'a> {
    fn byte(&mut self) -> Option<u8> {
        let byte = *self.data.get(self.at)?;
        self.at += 1;
        Some(byte)
    }

    fn take(&mut self, count: u64) -> Option<&'a [u8]> {
        let end = self.at.checked_add(usize::try_from(count).ok()?)?;
        let bytes = self.data.get(self.at..end)?;
        self.at = end;
        Some(bytes)
    }

    /// A number as the format writes it: the first byte starts with as many
    /// one bits as bytes follow, and its other bits are the high part of
    /// the number (7-Zip, `DOC/7zFormat.txt`).
    fn number(&mut self) -> Option<u64> {
        let first = self.byte()?;
        let extra = first.leading_ones();
        let mut value = 0u64;
        for index in 0..extra {
            value |= u64::from(self.byte()?) << (8 * index);
        }
        if extra < 8 {
            value |= u64::from(first & (0x7Fu8 >> extra)) << (8 * extra);
        }
        Some(value)
    }
}

/// The key of 7-Zip's encryption, as the properties of its coder give it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SevenzKey {
    /// n: SHA-256 is run 2^n times; 63 stands for no hashing at all
    power: u8,
    /// The size of the salt in bytes
    salt_bytes: u8,
}

impl SevenzKey {
    /// How often SHA-256 is run; `None`, the least of all, for no hashing.
    fn rounds(self) -> Option<u64> {
        1u64.checked_shl(u32::from(self.power))
            .filter(|_| self.power != SEVENZ_NO_HASH)
    }
}

/// What the properties of 7-Zip's encryption say (7-Zip,
/// `CPP/7zip/Crypto/7zAes.cpp`): the low six bits of the first byte are n,
/// and the sizes of the salt and of the start value are spread over the
/// first two bytes. No properties stand for n = 0 and no salt. `None` for
/// properties that 7-Zip itself refuses.
fn sevenz_key(properties: &[u8]) -> Option<SevenzKey> {
    let Some(&first) = properties.first() else {
        return Some(SevenzKey {
            power: 0,
            salt_bytes: 0,
        });
    };
    let power = first & 0x3F;
    if first & 0xC0 == 0 {
        return (properties.len() == 1).then_some(SevenzKey {
            power,
            salt_bytes: 0,
        });
    }
    let second = *properties.get(1)?;
    let salt_bytes = ((first >> 7) & 1) + (second >> 4);
    let start_bytes = ((first >> 6) & 1) + (second & 0x0F);
    (properties.len() == 2 + usize::from(salt_bytes) + usize::from(start_bytes))
        .then_some(SevenzKey { power, salt_bytes })
}

/// What the coders of one folder say about encryption.
enum SevenzFolder {
    /// 7-Zip's encryption is not among them
    Open,
    /// It is, with this key; `None` when its properties are not as defined
    Encrypted(Option<SevenzKey>),
}

/// Read one folder: a group of entries that are packed together, and the
/// coders they pass through (7-Zip, `DOC/7zFormat.txt`, "Folder"). `None`
/// when the bytes are not a folder as the format defines it.
fn sevenz_folder(cursor: &mut SevenzCursor<'_>) -> Option<SevenzFolder> {
    let coders = cursor.number()?;
    if coders == 0 || coders > SEVENZ_MAX_CODERS {
        return None;
    }
    let mut ins = 0u64;
    let mut outs = 0u64;
    let mut folder = SevenzFolder::Open;
    for _ in 0..coders {
        let flags = cursor.byte()?;
        // The two high bits are not in use, and 7-Zip refuses a coder that
        // sets them.
        if flags & 0xC0 != 0 {
            return None;
        }
        let id = cursor.take(u64::from(flags & 0x0F))?;
        // A coder with more than one stream says how many it has.
        let (coder_ins, coder_outs) = if flags & 0x10 != 0 {
            (cursor.number()?, cursor.number()?)
        } else {
            (1, 1)
        };
        ins = ins.checked_add(coder_ins)?;
        outs = outs.checked_add(coder_outs)?;
        let properties: &[u8] = if flags & 0x20 != 0 {
            let size = cursor.number()?;
            cursor.take(size)?
        } else {
            &[]
        };
        if id == SEVENZ_AES.as_slice() {
            folder = SevenzFolder::Encrypted(sevenz_key(properties));
        }
    }
    // How the coders are joined, and which packed streams the folder reads.
    // Every number takes at least one byte, so a count that is too large
    // ends at the end of the header.
    let pairs = outs.checked_sub(1)?;
    for _ in 0..pairs {
        cursor.number()?;
        cursor.number()?;
    }
    let packed = ins.checked_sub(pairs)?;
    if packed > 1 {
        for _ in 0..packed {
            cursor.number()?;
        }
    }
    Some(folder)
}

/// What the folders of a header say about encryption.
#[derive(Debug, Default)]
struct SevenzCoders {
    /// How many folders the header lists
    folders: u64,
    /// How many of them are encrypted
    encrypted: u64,
    /// The key of the encrypted folder with the fewest rounds, when the
    /// properties of the first one are as the format defines them
    key: Option<SevenzKey>,
}

/// Pass over the checksums of `count` streams (7-Zip, `DOC/7zFormat.txt`,
/// "Digests"): one byte says whether all have one, else one bit for each
/// says which; then four bytes for each that has one.
fn sevenz_digests(cursor: &mut SevenzCursor<'_>, count: u64) -> Option<()> {
    let defined = if cursor.byte()? != 0 {
        count
    } else {
        let bits = cursor.take(count.div_ceil(8))?;
        let whole = usize::try_from(count / 8).ok()?;
        let mut ones: u64 = bits
            .iter()
            .take(whole)
            .map(|b| u64::from(b.count_ones()))
            .sum();
        let left = count % 8;
        if left > 0 {
            let last = *bits.get(whole)?;
            ones += u64::from((last >> (8 - left)).count_ones());
        }
        ones
    };
    cursor.take(defined.checked_mul(4)?)?;
    Some(())
}

/// Read the part of a header that says how data is packed (7-Zip,
/// `DOC/7zFormat.txt`, "Streams Info"), as far as its folders. `None` when
/// the bytes are not as the format defines them, or the folders stand in
/// another stream, which this reader does not follow.
fn sevenz_streams(cursor: &mut SevenzCursor<'_>) -> Option<SevenzCoders> {
    let mut id = cursor.byte()?;
    if id == 0x06 {
        // Pack info: where the packed streams lie, and their sizes.
        cursor.number()?;
        let streams = cursor.number()?;
        id = cursor.byte()?;
        if id == 0x09 {
            for _ in 0..streams {
                cursor.number()?;
            }
            id = cursor.byte()?;
        }
        if id == 0x0A {
            sevenz_digests(cursor, streams)?;
            id = cursor.byte()?;
        }
        if id != 0x00 {
            return None;
        }
        id = cursor.byte()?;
    }
    let mut coders = SevenzCoders::default();
    if id != 0x07 {
        // No coders: nothing is packed.
        return Some(coders);
    }
    if cursor.byte()? != 0x0B {
        return None;
    }
    coders.folders = cursor.number()?;
    if cursor.byte()? != 0 {
        return None;
    }
    for _ in 0..coders.folders {
        if let SevenzFolder::Encrypted(key) = sevenz_folder(cursor)? {
            coders.key = match (coders.key, key) {
                _ if coders.encrypted == 0 => key,
                // The password is guessed where it is cheapest.
                (Some(have), Some(other)) if other.rounds() < have.rounds() => Some(other),
                (have, _) => have,
            };
            coders.encrypted += 1;
        }
    }
    Some(coders)
}

/// What the header of a 7z archive says about encryption, and whether the
/// header is packed. `None` when it is not a header as the format defines
/// it, or has a part this reader does not follow.
fn sevenz_coders(header: &[u8]) -> Option<(bool, SevenzCoders)> {
    let mut cursor = SevenzCursor {
        data: header,
        at: 0,
    };
    match cursor.byte()? {
        // The header is packed, and these bytes say how.
        0x17 => Some((true, sevenz_streams(&mut cursor)?)),
        // The header as it is.
        0x01 => {
            let mut id = cursor.byte()?;
            if id == 0x02 {
                // Properties of the archive: each a type, a size and data.
                while cursor.byte()? != 0 {
                    let size = cursor.number()?;
                    cursor.take(size)?;
                }
                id = cursor.byte()?;
            }
            match id {
                // How the data of the entries is packed.
                0x04 => Some((false, sevenz_streams(&mut cursor)?)),
                // Entries without data, or no entry at all: nothing is
                // packed.
                0x05 | 0x00 => Some((false, SevenzCoders::default())),
                // Streams beside the main ones (0x03), which this reader
                // does not follow, and anything else.
                _ => None,
            }
        }
        _ => None,
    }
}

/// A 7z archive whose header shows that it is encrypted.
///
/// The archive ends with a header that lists its entries and says how each
/// is packed. This reader follows the structure of that header as far as
/// the coders (7-Zip, `DOC/7zFormat.txt`) and looks among them for 7-Zip's
/// encryption. It finds it in two cases: the header is stored as it is and
/// names the encryption of the entries, or the header is itself encrypted.
/// In the case that is most common the header is packed and not encrypted,
/// and what it says about the entries cannot be read without unpacking it,
/// which this tool does not do: such an archive is not reported here, and
/// the scan counts it among the archives it does not open.
fn sevenz(view: &mut FileView, head: &[u8], file: &str) -> Result<Option<Container>> {
    // After the signature, the version and a checksum: where the header
    // lies after the first 32 bytes, and how long it is.
    let offset = head.get(12..20).and_then(le_u64);
    let length = head
        .get(20..28)
        .and_then(le_u64)
        .and_then(|n| usize::try_from(n).ok());
    let (Some(start), Some(length)) = (offset.and_then(|o| o.checked_add(32)), length) else {
        return Ok(None);
    };
    if length == 0 || length > SEVENZ_MAX_HEADER {
        return Ok(None);
    }
    let header = view.read_at(start, length)?;
    if header.len() < length {
        // The archive is cut.
        return Ok(None);
    }
    let Some((packed, coders)) = sevenz_coders(&header) else {
        return Ok(None);
    };
    if coders.encrypted == 0 {
        // A header as it is: the data of no entry is encrypted. A packed
        // header: what it says about the entries cannot be read here.
        return Ok(None);
    }
    let mut container = Container::new(format!("7z archive: {file}"), "7z");
    container.cipher = Some((
        AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Cbc),
        Basis::Read,
    ));
    match coders.key {
        Some(key) if key.power == SEVENZ_NO_HASH => {
            container.fact("sevenz.keyDerivation", PASSWORD_IS_THE_KEY);
        }
        Some(key) => {
            // The key is SHA-256 over the salt and the password, run 2^n
            // times (7-Zip, `Crypto/7zAes.cpp`).
            container.kdf = Some((HashAlg::Sha256.spec(), Basis::Read));
            container.iterations = key.rounds();
            container.fact(
                "sevenz.keyDerivation",
                format!("SHA-256, 2^{} rounds", key.power),
            );
        }
        None => {
            container.unread = Some(
                "the properties of the encryption are not as the format defines them".to_string(),
            );
        }
    }
    if let Some(key) = coders.key {
        container.fact("sevenz.saltBytes", key.salt_bytes.to_string());
    }
    container.fact(
        "sevenz.encrypted",
        if packed {
            "the header, which lists the entries: what it says of them cannot be read without the password".to_string()
        } else if coders.encrypted == coders.folders {
            "the data of the entries; the list of their names is not".to_string()
        } else {
            format!(
                "the data of some entries ({} of {} packed groups); the list of their names is not",
                coders.encrypted, coders.folders
            )
        },
    );
    Ok(Some(container))
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    let size = view.size();
    // Most files are none of these: look at the first bytes before taking a
    // copy of the head.
    let first = view.head();
    let by_start = first.starts_with(&KDBX_SIGNATURE_1)
        || first.starts_with(luks::MAGIC)
        || crate::archive::is_bitlocker(first)
        || first.starts_with(b"%PDF-")
        || first.starts_with(&COMPOUND)
        || first.starts_with(&SEVENZ_SIGNATURE);
    if !by_start && !crate::archive::may_have_zip(view)? {
        return Ok(());
    }
    let head = view.head().to_vec();
    let occurrence = Occurrence::at(&rel).offset(0);
    if head.starts_with(&KDBX_SIGNATURE_1) {
        if let Some(container) = keepass(&head, &name) {
            container.emit(size, &occurrence, out);
        }
    } else if head.starts_with(&COMPOUND) {
        if !super::byname::locked_office_file(view)? {
            return Ok(());
        }
        let Some(data) = view.full(cx.limits.max_file_bytes)? else {
            out.partly_read = true;
            return Ok(());
        };
        if let Some(container) = office::read(data, &name, &occurrence, cx, out) {
            container.emit(size, &occurrence, out);
        }
    } else if head.starts_with(luks::MAGIC) {
        luks::read(view, &head, &name).emit(size, &occurrence, out);
    } else if crate::archive::is_bitlocker(&head) {
        bitlocker::read(view, &name).emit(size, &occurrence, out);
    } else if !by_start {
        if let Some(container) = zip(view, &name, out)? {
            container.emit(size, &occurrence, out);
        }
    } else if head.starts_with(&SEVENZ_SIGNATURE) {
        if let Some(container) = sevenz(view, &head, &name)? {
            container.emit(size, &occurrence, out);
        }
    } else if head.starts_with(b"%PDF-") {
        if size > cx.limits.max_file_bytes {
            // The encryption dictionary may lie anywhere in a file this
            // large: it is not searched.
            out.partly_read = true;
            return Ok(());
        }
        let Some(data) = view.full(cx.limits.max_file_bytes)? else {
            return Ok(());
        };
        pdf::read(data, &name, size, &occurrence, cx, out);
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    pub(crate) use super::bitlocker::tests::volume as bitlocker;
    use super::*;
    use crate::limits::Limits;

    pub(super) fn scan(name: &str, bytes: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    pub(super) fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    pub(super) fn names(found: &Found) -> Vec<&str> {
        found.assets.iter().map(|a| a.name.as_str()).collect()
    }

    fn field3(id: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        out.extend_from_slice(&u16::try_from(data.len()).unwrap().to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn field4(id: u8, data: &[u8]) -> Vec<u8> {
        let mut out = vec![id];
        out.extend_from_slice(&u32::try_from(data.len()).unwrap().to_le_bytes());
        out.extend_from_slice(data);
        out
    }

    fn entry(kind: u8, name: &[u8], value: &[u8]) -> Vec<u8> {
        let mut out = vec![kind];
        out.extend_from_slice(&u32::try_from(name.len()).unwrap().to_le_bytes());
        out.extend_from_slice(name);
        out.extend_from_slice(&u32::try_from(value.len()).unwrap().to_le_bytes());
        out.extend_from_slice(value);
        out
    }

    #[test]
    fn a_keepass_3_database_gives_its_cipher_and_rounds() {
        let mut file = KDBX_SIGNATURE_1.to_vec();
        file.extend_from_slice(&KDBX_SIGNATURE_2);
        file.extend_from_slice(&0x0003_0001u32.to_le_bytes());
        file.extend(field3(2, &CIPHER_AES));
        file.extend(field3(6, &60_000u64.to_le_bytes()));
        file.extend(field3(0, b"\r\n\r\n"));
        file.extend_from_slice(&[0x55; 64]);
        let found = scan("passwords.kdbx", &file);
        let db = found
            .assets
            .iter()
            .find(|a| a.name == "KeePass database: passwords.kdbx")
            .unwrap();
        assert_eq!(db.properties["keepass.formatVersion"], "3.1");
        assert_eq!(db.properties["protection.kdf.iterations"], "60000");
        assert!(db.properties["protection.kdf"].starts_with("AES-KDF"));
        assert!(!db.properties.contains_key("read"));
        assert!(names(&found).contains(&"AES-256-CBC"));
    }

    #[test]
    fn a_keepass_4_database_gives_its_key_derivation() {
        let mut kdf = vec![0x00, 0x01];
        kdf.extend(entry(0x42, b"$UUID", &KDF_ARGON2ID));
        kdf.extend(entry(0x05, b"I", &2u64.to_le_bytes()));
        kdf.extend(entry(0x05, b"M", &(64u64 * 1024 * 1024).to_le_bytes()));
        kdf.extend(entry(0x04, b"P", &4u32.to_le_bytes()));
        kdf.push(0);
        let mut file = KDBX_SIGNATURE_1.to_vec();
        file.extend_from_slice(&KDBX_SIGNATURE_2);
        file.extend_from_slice(&0x0004_0001u32.to_le_bytes());
        file.extend(field4(2, &CIPHER_CHACHA20));
        file.extend(field4(11, &kdf));
        file.extend(field4(0, b"\r\n\r\n"));
        let found = scan("vault.kdbx", &file);
        let db = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("KeePass database"))
            .unwrap();
        assert_eq!(db.properties["keepass.formatVersion"], "4.1");
        assert_eq!(db.properties["protection.kdf.passes"], "2");
        assert_eq!(db.properties["protection.kdf.memoryBytes"], "67108864");
        assert_eq!(db.properties["protection.kdf.parallelism"], "4");
        let all = names(&found);
        assert!(all.contains(&"Argon2id"));
        assert!(all.contains(&"ChaCha20"));
        // A header that stops early is reported as not read to its end.
        let cut = scan("cut.kdbx", file.get(..40).unwrap());
        assert_eq!(cut.assets.last().unwrap().properties["read"], "false");
    }

    pub(super) fn luks1_header(
        cipher: &[u8],
        mode: &[u8],
        hash: &[u8],
        key_bytes: u32,
        slots: &[u32],
    ) -> Vec<u8> {
        let mut h = vec![0u8; 592];
        h[..6].copy_from_slice(luks::MAGIC);
        h[6..8].copy_from_slice(&1u16.to_be_bytes());
        h[8..8 + cipher.len()].copy_from_slice(cipher);
        h[40..40 + mode.len()].copy_from_slice(mode);
        h[72..72 + hash.len()].copy_from_slice(hash);
        h[108..112].copy_from_slice(&key_bytes.to_be_bytes());
        h[164..168].copy_from_slice(&120_000u32.to_be_bytes());
        for (index, iterations) in slots.iter().enumerate() {
            let at = 208 + index * 48;
            h[at..at + 4].copy_from_slice(&0x00AC_71F3u32.to_be_bytes());
            h[at + 4..at + 8].copy_from_slice(&iterations.to_be_bytes());
        }
        h
    }

    #[test]
    fn a_luks1_header() {
        let found = scan(
            "disk.img",
            &luks1_header(b"aes", b"xts-plain64", b"sha256", 64, &[900_000, 400_000]),
        );
        let volume = found
            .assets
            .iter()
            .find(|a| a.name == "LUKS volume: disk.img")
            .unwrap();
        assert_eq!(volume.properties["luks.cipher"], "aes-xts-plain64");
        assert_eq!(volume.properties["luks.keySlots.active"], "2");
        assert_eq!(volume.properties["protection.kdf.iterations"], "400000");
        let all = names(&found);
        // A 512-bit XTS key is two 256-bit AES keys.
        assert!(all.contains(&"AES-256-XTS"), "{all:?}");
        assert!(all.contains(&"PBKDF2-SHA-256"));
        let old = scan(
            "old.img",
            &luks1_header(b"aes", b"cbc-essiv:sha256", b"sha1", 16, &[1000]),
        );
        assert!(names(&old).contains(&"AES-128-CBC"));
    }

    #[test]
    fn a_hash_of_luks_is_named_or_said_to_be_unknown() {
        let first = |hash: &str| {
            let head = luks1_header(b"aes", b"xts-plain64", hash.as_bytes(), 64, &[400_000]);
            scan("disk.img", &head)
        };
        let second = |hash: &str| {
            let meta = format!(
                r#"{{"keyslots":{{"0":{{"type":"luks2","key_size":64,"kdf":{{"type":"pbkdf2","hash":"{hash}","iterations":400000}}}}}},"segments":{{"0":{{"type":"crypt","encryption":"aes-xts-plain64"}}}}}}"#
            );
            let mut file = vec![0u8; 16384];
            file[..6].copy_from_slice(luks::MAGIC);
            file[6..8].copy_from_slice(&2u16.to_be_bytes());
            file[8..16].copy_from_slice(&16384u64.to_be_bytes());
            file[4096..4096 + meta.len()].copy_from_slice(meta.as_bytes());
            scan("disk.img", &file)
        };
        for (hash, name) in [
            ("sha1", "PBKDF2-SHA-1"),
            ("sha256", "PBKDF2-SHA-256"),
            ("sha384", "PBKDF2-SHA-384"),
            ("sha512", "PBKDF2-SHA-512"),
            ("ripemd160", "PBKDF2-RIPEMD-160"),
            ("whirlpool", "PBKDF2-Whirlpool"),
        ] {
            for found in [first(hash), second(hash)] {
                let all = names(&found);
                assert!(all.contains(&name), "{all:?}");
                assert!(!rules(found).contains(&"review/not-identified"));
            }
        }
        for found in [first("frob-9"), second("frob-9")] {
            assert!(names(&found).contains(&"PBKDF2"));
            let said = |name: &str| {
                let of = |a: &Asset| a.properties.get(name).cloned();
                found.assets.iter().find_map(of)
            };
            assert_eq!(
                said("protection.kdf.notRecognised").as_deref(),
                Some("the hash \"frob-9\" of PBKDF2")
            );
            assert_eq!(said("luks.hash").as_deref(), Some("frob-9"));
            assert!(rules(found).contains(&"review/not-identified"));
        }
    }

    #[test]
    fn a_luks2_header() {
        let meta = br#"{"keyslots":{"0":{"type":"luks2","key_size":64,"kdf":{"type":"argon2id","time":4,"memory":1048576,"cpus":4},"area":{"encryption":"aes-xts-plain64","key_size":64}},"1":{"type":"luks2","key_size":64,"kdf":{"type":"pbkdf2","hash":"sha256","iterations":1500000}}},"segments":{"0":{"type":"crypt","encryption":"aes-xts-plain64"}}}"#;
        let mut file = vec![0u8; 16384];
        file[..6].copy_from_slice(luks::MAGIC);
        file[6..8].copy_from_slice(&2u16.to_be_bytes());
        file[8..16].copy_from_slice(&16384u64.to_be_bytes());
        file[4096..4096 + meta.len()].copy_from_slice(meta);
        let found = scan("vol.img", &file);
        let volume = found
            .assets
            .iter()
            .find(|a| a.name == "LUKS volume: vol.img")
            .unwrap();
        assert_eq!(volume.properties["luks.keySlots.active"], "2");
        assert_eq!(volume.properties["luks.keySlots.kdf"], "argon2id, pbkdf2");
        assert_eq!(volume.properties["protection.kdf.iterations"], "1500000");
        assert_eq!(volume.properties["protection.kdf.memoryKiB"], "1048576");
        assert!(names(&found).contains(&"AES-256-XTS"));
        let text = String::from_utf8(meta.to_vec()).unwrap();
        let cast6 = text.replace("aes-xts-plain64", "cast6-xts-plain64");
        let mut other = file.clone();
        other[4096..4096 + cast6.len()].copy_from_slice(cast6.as_bytes());
        assert!(names(&scan("c.img", &other)).contains(&"CAST6-256-XTS"));
        let mut broken = file.clone();
        broken[4096] = b'[';
        assert_eq!(scan("b.img", &broken).assets[0].properties["read"], "false");
    }

    /// A ZIP archive of entries without content: each is a name, its flags,
    /// its method and its extra field.
    fn zip_archive(entries: &[(&str, u16, u16, Vec<u8>)]) -> Vec<u8> {
        let mut file = Vec::new();
        let mut directory = Vec::new();
        for (name, flags, method, extra) in entries {
            let offset = u32::try_from(file.len()).unwrap();
            file.extend_from_slice(b"PK\x03\x04");
            file.extend_from_slice(&[20, 0]);
            file.extend_from_slice(&flags.to_le_bytes());
            file.extend_from_slice(&method.to_le_bytes());
            file.extend_from_slice(&[0u8; 16]);
            file.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            file.extend_from_slice(&u16::try_from(extra.len()).unwrap().to_le_bytes());
            file.extend_from_slice(name.as_bytes());
            file.extend_from_slice(extra);
            directory.extend_from_slice(b"PK\x01\x02");
            directory.extend_from_slice(&[20, 0, 20, 0]);
            directory.extend_from_slice(&flags.to_le_bytes());
            directory.extend_from_slice(&method.to_le_bytes());
            directory.extend_from_slice(&[0u8; 16]);
            directory.extend_from_slice(&u16::try_from(name.len()).unwrap().to_le_bytes());
            directory.extend_from_slice(&u16::try_from(extra.len()).unwrap().to_le_bytes());
            directory.extend_from_slice(&[0u8; 10]);
            directory.extend_from_slice(&offset.to_le_bytes());
            directory.extend_from_slice(name.as_bytes());
            directory.extend_from_slice(extra);
        }
        let start = u32::try_from(file.len()).unwrap();
        let count = u16::try_from(entries.len()).unwrap();
        file.extend_from_slice(&directory);
        file.extend_from_slice(b"PK\x05\x06");
        file.extend_from_slice(&[0u8; 4]);
        file.extend_from_slice(&count.to_le_bytes());
        file.extend_from_slice(&count.to_le_bytes());
        file.extend_from_slice(&u32::try_from(directory.len()).unwrap().to_le_bytes());
        file.extend_from_slice(&start.to_le_bytes());
        file.extend_from_slice(&[0u8; 2]);
        file
    }

    fn winzip_aes(strength: u8) -> Vec<u8> {
        vec![0x01, 0x99, 7, 0, 2, 0, b'A', b'E', strength, 8, 0]
    }

    #[test]
    fn zip_entries_are_counted_by_how_they_are_encrypted() {
        let archive = zip_archive(&[
            ("plain.txt", 0, 8, Vec::new()),
            ("old-secret.txt", 1, 8, Vec::new()),
            ("new-secret.txt", 1, 99, winzip_aes(3)),
            ("other-secret.txt", 1, 99, winzip_aes(1)),
        ]);
        let found = scan("backup.zip", &archive);
        let zip = found
            .assets
            .iter()
            .find(|a| a.name == "ZIP archive with encrypted entries: backup.zip")
            .unwrap();
        assert_eq!(zip.properties["zip.entries"], "4");
        assert_eq!(zip.properties["zip.entries.encrypted"], "3");
        assert_eq!(zip.properties["zip.entries.aes256"], "1");
        assert_eq!(zip.properties["zip.entries.aes128"], "1");
        assert_eq!(zip.properties["zip.entries.traditional"], "1");
        assert!(zip.properties["container.weakEncryption"].starts_with("1 of 4 entries"));
        assert!(names(&found).contains(&"AES-256-CTR"));
        let r = rules(found);
        assert!(r.contains(&"weak/legacy-cipher"), "{r:?}");
        // An archive without encrypted entries is not reported.
        assert!(scan("plain.zip", &zip_archive(&[("a.txt", 0, 8, Vec::new())])).is_empty());
        assert!(scan("empty.zip", b"PK\x03\x04 not really a zip").is_empty());
    }

    #[test]
    fn pdf_encryption_dictionaries() {
        let modern = b"%PDF-2.0\n1 0 obj\n<< /Type /Catalog >>\nendobj\n12 0 obj\n<< /Filter /Standard /V 5 /R 6 /Length 256 /CF << /StdCF << /AuthEvent /DocOpen /CFM /AESV3 /Length 32 >> >> /StmF /StdCF /StrF /StdCF >>\nendobj\ntrailer\n<< /Root 1 0 R /Encrypt 12 0 R >>\n%%EOF\n";
        let found = scan("report.pdf", modern);
        let doc = found
            .assets
            .iter()
            .find(|a| a.name == "Encrypted PDF document: report.pdf")
            .unwrap();
        assert_eq!(doc.properties["pdf.encryption.V"], "5");
        assert_eq!(doc.properties["pdf.encryption.R"], "6");
        assert!(names(&found).contains(&"AES-256-CBC"));
        assert!(!doc.properties.contains_key("pdf.encryption.keyDerivation"));
        // A key of the dictionary whose name starts like the name of the
        // dictionary does not hide it.
        let with_metadata_key =
            b"%PDF-1.6\ntrailer\n<< /Root 1 0 R /Encrypt << /Filter /Standard /V 4 /R 4 /Length 128 /EncryptMetadata false >> >>\n%%EOF\n";
        // It names no crypt filter, so nothing is encrypted.
        assert_eq!(
            names(&scan("m.pdf", with_metadata_key)),
            ["PDF document that encrypts nothing by default: m.pdf"]
        );
        let old = b"%PDF-1.4\ntrailer\n<< /Root 1 0 R /Encrypt << /Filter /Standard /V 1 /R 2 /O (x) /U (y) /P -44 >> >>\n%%EOF\n";
        let found = scan("old.pdf", old);
        assert!(names(&found).contains(&"RC4-40"));
        let r = rules(found);
        assert!(r.contains(&"weak/rc4"), "{r:?}");
        let v4 = b"%PDF-1.6\n112 0 obj\n<< /Wrong true >>\nendobj\n12 0 obj\n<</Filter/Standard/V 4/R 4/Length 128/CF<</StdCF<</CFM/AESV2/Length 16>>>>/StmF/StdCF>>\nendobj\ntrailer\n<</Encrypt 12 0 R>>\n";
        let found = scan("v4.pdf", v4);
        assert!(names(&found).contains(&"AES-128-CBC"));
        // It names no crypt filter for its strings, so they are readable.
        let doc = found
            .assets
            .iter()
            .find(|a| a.name == "Partly encrypted PDF document: v4.pdf")
            .unwrap();
        assert!(doc.properties.contains_key("pdf.encryption.keyDerivation"));
        assert!(scan(
            "plain.pdf",
            b"%PDF-1.7\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n"
        )
        .is_empty());
    }

    /// A 7z archive: the first 32 bytes, packed data, and the header.
    fn sevenz_archive(header: &[u8]) -> Vec<u8> {
        let packed = [0x5Au8; 40];
        let mut out = SEVENZ_SIGNATURE.to_vec();
        out.extend([0, 4, 0xAA, 0xBB, 0xCC, 0xDD]);
        out.extend((packed.len() as u64).to_le_bytes());
        out.extend((header.len() as u64).to_le_bytes());
        out.extend([0x11, 0x22, 0x33, 0x44]);
        out.extend(packed);
        out.extend(header);
        out
    }

    /// The coder of 7-Zip's encryption as it stands in a header: its
    /// identifier, then 18 bytes of properties (the cost, the sizes, a
    /// 16-byte start value).
    fn sevenz_aes(cycles_power: u8) -> Vec<u8> {
        let mut coder = vec![
            0x24,
            0x06,
            0xF1,
            0x07,
            0x01,
            0x12,
            0x40 | cycles_power,
            0x0F,
        ];
        coder.extend([0x77u8; 16]);
        coder
    }

    /// The start of a header as it is, up to the coders of its one folder:
    /// the main streams, one packed stream of 48 bytes, one folder.
    const SEVENZ_PLAIN: [u8; 12] = [
        0x01, 0x04, 0x06, 0x00, 0x01, 0x09, 0x30, 0x00, 0x07, 0x0B, 0x01, 0x00,
    ];
    /// The start of what says how a packed header is packed, up to the
    /// coders of its one folder.
    const SEVENZ_PACKED: [u8; 11] = [
        0x17, 0x06, 0x30, 0x01, 0x09, 0x40, 0x00, 0x07, 0x0B, 0x01, 0x00,
    ];
    /// LZMA2 as a coder: one byte of identifier and one of properties.
    const SEVENZ_LZMA2: [u8; 4] = [0x21, 0x21, 0x01, 0x18];
    /// LZMA as a coder: three bytes of identifier and five of properties.
    const SEVENZ_LZMA: [u8; 10] = [0x23, 0x03, 0x01, 0x01, 0x05, 0x5D, 0x00, 0x00, 0x10, 0x00];
    /// Two coders joined, then the start of the sizes after the folders.
    const SEVENZ_JOINED: [u8; 5] = [0x01, 0x00, 0x0C, 0x30, 0x00];

    #[test]
    fn the_numbers_of_a_7z_header_are_read_as_7zip_writes_them() {
        let read = |bytes: &[u8]| SevenzCursor { data: bytes, at: 0 }.number();
        assert_eq!(read(&[0x00]), Some(0));
        assert_eq!(read(&[0x7F]), Some(127));
        // One byte follows; the six low bits of the first are the high part.
        assert_eq!(read(&[0x80, 0x80]), Some(0x80));
        assert_eq!(read(&[0xBF, 0xFF]), Some(0x3FFF));
        assert_eq!(read(&[0xC1, 0x34, 0x12]), Some(0x01_1234));
        // Eight bytes follow, and the first holds no part of the number.
        assert_eq!(
            read(&[0xFF, 1, 2, 3, 4, 5, 6, 7, 8]),
            Some(0x0807_0605_0403_0201)
        );
        assert_eq!(
            read(&[0xFE, 1, 2, 3, 4, 5, 6, 7]),
            Some(0x0007_0605_0403_0201)
        );
        // A number that is cut.
        assert_eq!(read(&[0xC1, 0x34]), None);
        assert_eq!(read(&[]), None);
    }

    #[test]
    fn the_key_of_a_7z_archive_is_read_from_the_properties_of_its_coder() {
        // n = 19, no salt, a start value of 16 bytes.
        let mut usual = vec![0x40 | 19, 0x0F];
        usual.extend([0u8; 16]);
        assert_eq!(
            sevenz_key(&usual),
            Some(SevenzKey {
                power: 19,
                salt_bytes: 0
            })
        );
        // A salt of 16 bytes and a start value of 16 bytes.
        let mut salted = vec![0xC0 | 19, 0xFF];
        salted.extend([0u8; 32]);
        assert_eq!(
            sevenz_key(&salted),
            Some(SevenzKey {
                power: 19,
                salt_bytes: 16
            })
        );
        assert_eq!(
            sevenz_key(&[0x13]),
            Some(SevenzKey {
                power: 19,
                salt_bytes: 0
            })
        );
        assert_eq!(
            sevenz_key(&[]),
            Some(SevenzKey {
                power: 0,
                salt_bytes: 0
            })
        );
        // Sizes that do not fit what follows.
        assert_eq!(sevenz_key(&[0x53, 0x0F, 0x00]), None);
        assert_eq!(sevenz_key(&[0x13, 0x00]), None);
        assert_eq!(sevenz_key(&[0x53]), None);
    }

    #[test]
    fn a_7z_archive_is_reported_when_its_header_shows_the_encryption() {
        // The header as it is, with the encryption of the entries.
        let mut plain = SEVENZ_PLAIN.to_vec();
        plain.push(0x02);
        plain.extend(sevenz_aes(19));
        plain.extend(SEVENZ_LZMA2);
        plain.extend(SEVENZ_JOINED);
        let found = scan("backup.7z", &sevenz_archive(&plain));
        let archive = found
            .assets
            .iter()
            .find(|a| a.name == "7z archive: backup.7z")
            .unwrap();
        assert_eq!(
            archive.properties["protection.kdf.iterations"],
            (1u64 << 19).to_string()
        );
        assert_eq!(
            archive.properties["sevenz.keyDerivation"],
            "SHA-256, 2^19 rounds"
        );
        assert_eq!(archive.properties["sevenz.saltBytes"], "0");
        assert!(archive.properties["sevenz.encrypted"].starts_with("the data of the entries;"));
        assert!(names(&found).contains(&"AES-256-CBC"));
        assert!(rules(found).is_empty());
        // The header itself encrypted.
        let mut hidden = SEVENZ_PACKED.to_vec();
        hidden.push(0x02);
        hidden.extend(sevenz_aes(19));
        hidden.extend(SEVENZ_LZMA);
        hidden.extend(SEVENZ_JOINED);
        let found = scan("hidden.7z", &sevenz_archive(&hidden));
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("sevenz.encrypted")
            .is_some_and(|v| v.starts_with("the header, which lists the entries"))));
        // No hash at all: the key is the password.
        let mut weak = SEVENZ_PLAIN.to_vec();
        weak.push(0x01);
        weak.extend(sevenz_aes(0x3F));
        let found = scan("weak.7z", &sevenz_archive(&weak));
        let archive = found
            .assets
            .iter()
            .find(|a| a.name == "7z archive: weak.7z")
            .unwrap();
        assert!(archive.properties["sevenz.keyDerivation"].starts_with("none"));
        assert!(!archive.properties.contains_key("protection.kdf.iterations"));
        assert!(!names(&found).contains(&"SHA-256"));
        // Two folders, one of them encrypted.
        let mut mixed = vec![
            0x01, 0x04, 0x06, 0x00, 0x02, 0x09, 0x30, 0x30, 0x00, 0x07, 0x0B, 0x02, 0x00,
        ];
        mixed.push(0x01);
        mixed.extend(SEVENZ_LZMA2);
        mixed.push(0x01);
        mixed.extend(sevenz_aes(19));
        let found = scan("mixed.7z", &sevenz_archive(&mixed));
        let archive = found
            .assets
            .iter()
            .find(|a| a.name == "7z archive: mixed.7z")
            .unwrap();
        assert!(archive.properties["sevenz.encrypted"]
            .starts_with("the data of some entries (1 of 2 packed groups)"));
        // Properties of the encryption that 7-Zip itself would refuse: the
        // archive is reported, and so is what could not be read.
        let mut odd = SEVENZ_PLAIN.to_vec();
        odd.extend([0x01, 0x24]);
        odd.extend(SEVENZ_AES);
        odd.extend([0x03, 0x53, 0x0F, 0x00]);
        let found = scan("odd.7z", &sevenz_archive(&odd));
        let archive = found
            .assets
            .iter()
            .find(|a| a.name == "7z archive: odd.7z")
            .unwrap();
        assert_eq!(archive.properties["read"], "false");
        assert!(!archive.properties.contains_key("sevenz.keyDerivation"));
    }

    #[test]
    fn a_7z_archive_that_does_not_show_encryption_is_not_reported() {
        // A header as it is, with no encryption: the entries are not
        // encrypted.
        let mut open = SEVENZ_PLAIN.to_vec();
        open.push(0x01);
        open.extend(SEVENZ_LZMA2);
        open.extend([0x0C, 0x30, 0x00]);
        assert!(scan("open.7z", &sevenz_archive(&open)).is_empty());
        // A packed header: what it says cannot be read here.
        let mut packed = SEVENZ_PACKED.to_vec();
        packed.push(0x01);
        packed.extend(SEVENZ_LZMA);
        packed.extend([0x0C, 0x60, 0x00]);
        assert!(scan("packed.7z", &sevenz_archive(&packed)).is_empty());
        // Entries without data: nothing is packed.
        assert!(scan("empty.7z", &sevenz_archive(&[0x01, 0x05, 0x01, 0x00, 0x00])).is_empty());
        // The bytes of the encryption's coder where they are no coder: in
        // the properties of the archive, and after the folders (where the
        // names of the entries stand). The entries are not encrypted.
        let mut stray = vec![0x01, 0x02, 0x41, 0x18];
        stray.extend(sevenz_aes(19));
        stray.push(0x00);
        stray.extend(SEVENZ_PLAIN.get(1..).unwrap());
        stray.push(0x01);
        stray.extend(SEVENZ_LZMA2);
        stray.extend([0x0C, 0x30, 0x00, 0x00, 0x05]);
        stray.extend(sevenz_aes(19));
        assert!(scan("stray.7z", &sevenz_archive(&stray)).is_empty());
        // A coder that sets a bit the format does not use, more folders
        // than the header holds, and a part this reader does not follow.
        let mut reserved = SEVENZ_PLAIN.to_vec();
        reserved.extend([0x01, 0xA4]);
        reserved.extend(SEVENZ_AES);
        assert!(scan("reserved.7z", &sevenz_archive(&reserved)).is_empty());
        let mut fewer = vec![0x01, 0x04, 0x07, 0x0B, 0x05, 0x00, 0x01];
        fewer.extend(sevenz_aes(19));
        assert!(scan("fewer.7z", &sevenz_archive(&fewer)).is_empty());
        let mut beside = vec![0x01, 0x03];
        beside.extend(SEVENZ_PLAIN.get(2..).unwrap());
        beside.push(0x01);
        beside.extend(sevenz_aes(19));
        assert!(scan("beside.7z", &sevenz_archive(&beside)).is_empty());
        // A cut archive, and one that is only its first bytes.
        let mut cut = sevenz_archive(&[0x01, 0x24, 0x06, 0xF1, 0x07, 0x01, 0x12, 0x53]);
        cut.truncate(cut.len() - 3);
        assert!(scan("cut.7z", &cut).is_empty());
        assert!(scan("short.7z", &SEVENZ_SIGNATURE).is_empty());
    }

    #[test]
    fn other_files_give_nothing() {
        assert!(scan("a.bin", &[0x03, 0xD9, 0xA2, 0x9A, 1, 2, 3, 4]).is_empty());
        assert!(scan("a.txt", b"plain text").is_empty());
        // A volume of LUKS in a version that is not known is a volume, and
        // it was not read.
        let found = scan("a.img", b"LUKS\xBA\xBE\x00\x09");
        assert_eq!(found.assets.len(), 1);
        assert_eq!(
            found.assets[0].properties["read.reason"],
            "version 9 of the header is not known"
        );
        assert_eq!(rules(found), ["review/not-identified"]);
    }

    #[test]
    fn keepass_1_says_its_cipher_and_its_rounds() {
        let file = |flags: u32| {
            let mut out = vec![0x03, 0xD9, 0xA2, 0x9A];
            out.extend_from_slice(&KDB_SIGNATURE_2);
            out.extend(flags.to_le_bytes());
            out.extend(0x0003_0003_u32.to_le_bytes());
            out.extend([0x11; 104]);
            out.extend(6000u32.to_le_bytes());
            out.extend([0x77; 64]);
            out
        };
        for (flags, name) in [(3, "AES-256-CBC"), (9, "Twofish-256-CBC")] {
            let assets = scan("old.kdb", &file(flags)).assets;
            let database = assets
                .iter()
                .find(|a| a.name == "KeePass database: old.kdb")
                .unwrap();
            assert_eq!(database.properties["protection.kdf.iterations"], "6000");
            assert_eq!(database.properties["keepass.formatVersion"], "3.3");
            assert!(!database.properties.contains_key("read"));
            assert!(assets
                .iter()
                .any(|a| a.spec().is_some_and(|spec| spec.name() == name)));
        }
        // Cut short: said as not read to its end.
        let cut = scan("old.kdb", &file(3)[..40]).assets;
        assert_eq!(cut[0].properties["read"], "false");
    }

    fn kdbx(version: u32, fields: &[(u8, &[u8])]) -> Vec<u8> {
        let mut file = KDBX_SIGNATURE_1.to_vec();
        file.extend_from_slice(&KDBX_SIGNATURE_2);
        file.extend_from_slice(&version.to_le_bytes());
        for (id, data) in fields {
            file.extend(if version >> 16 >= 4 {
                field4(*id, data)
            } else {
                field3(*id, data)
            });
        }
        file
    }

    fn argon2d() -> Vec<u8> {
        let mut kdf = vec![0x00, 0x01];
        kdf.extend(entry(0x42, b"$UUID", &KDF_ARGON2D));
        kdf.extend(entry(0x05, b"I", &2u64.to_le_bytes()));
        kdf.push(0);
        kdf
    }

    const ROUNDS: [u8; 8] = 60_000u64.to_le_bytes();
    const END: (u8, &[u8]) = (0, b"\r\n\r\n");

    /// The names of the algorithms, the reason why something was not read,
    /// and whether something was not identified.
    fn told(name: &str, file: &[u8]) -> (Vec<String>, Option<String>, bool) {
        let found = scan(name, file);
        let mut algorithms: Vec<String> = found
            .assets
            .iter()
            .filter_map(|a| a.spec().map(AlgorithmSpec::name))
            .collect();
        algorithms.sort();
        let reason = found
            .assets
            .iter()
            .find_map(|a| a.properties.get("read.reason").cloned());
        let unknown = rules(found).contains(&"review/not-identified");
        (algorithms, reason, unknown)
    }

    #[test]
    fn the_ciphers_of_keepass_2_are_named_in_both_versions() {
        for (id, name) in [
            (CIPHER_TWOFISH, "Twofish-256-CBC"),
            (CIPHER_AES, "AES-256-CBC"),
            (CIPHER_AES128, "AES-128-CBC"),
            (CIPHER_CHACHA20, "ChaCha20"),
        ] {
            let three = kdbx(0x0003_0001, &[(2, &id), (6, &ROUNDS), END]);
            assert_eq!(
                told("a.kdbx", &three),
                (vec![name.to_string()], None, false)
            );
            let four = kdbx(0x0004_0001, &[(2, &id), (11, &argon2d()), END]);
            let mut all = vec!["Argon2d".into(), "HMAC-SHA-256".into(), name.to_string()];
            all.sort();
            assert_eq!(told("a.kdbx", &four), (all, None, false));
        }
        // The number as it is written: ad68f29f-576f-4bb9-a36a-d47af965346c.
        assert_eq!(
            crate::parse::hex(&CIPHER_TWOFISH),
            "ad68f29f576f4bb9a36ad47af965346c"
        );
    }

    #[test]
    fn a_keepass_cipher_that_is_unknown_missing_or_damaged_is_said() {
        let three = |fields: &[(u8, &[u8])]| told("a.kdbx", &kdbx(0x0003_0001, fields));
        let twofish = || vec!["Twofish-256-CBC".to_string()];
        let (names, reason, unknown) = three(&[(2, &[0xAB; 16]), (6, &ROUNDS), END]);
        assert_eq!(
            names,
            ["Unknown (KeePass cipher abababababababababababababababab)"]
        );
        assert_eq!((reason, unknown), (None, true));
        // Set twice: the last one counts.
        let twice = [
            (2, &CIPHER_AES[..]),
            (2, &CIPHER_TWOFISH),
            (6, &ROUNDS),
            END,
        ];
        assert_eq!(three(&twice), (twofish(), None, false));
        let missing = three(&[(6, &ROUNDS), END]);
        assert_eq!(missing.0, Vec::<String>::new());
        assert_eq!(missing.1.as_deref(), Some("the header names no cipher"));
        // Also behind a good one, a wrong length is refused by KeePass.
        for size in [0, 15] {
            let wrong = three(&[(2, &CIPHER_AES), (2, &CIPHER_TWOFISH[..size]), END]);
            assert_eq!(wrong.0, Vec::<String>::new());
            assert_eq!(
                wrong.1.as_deref(),
                Some("the identifier of the cipher in the header has a wrong length")
            );
        }
        // Cut off at every place: never a wrong name, and always said.
        let four = kdbx(0x0004_0000, &[(2, &CIPHER_TWOFISH), (11, &argon2d()), END]);
        for end in 12..four.len() {
            let (names, reason, _) = told("a.kdbx", &four[..end]);
            assert_eq!(
                names.contains(&"Twofish-256-CBC".to_string()),
                end >= 12 + 5 + 16,
                "{end}"
            );
            assert!(names.iter().all(|n| !n.starts_with("Unknown")), "{end}");
            assert_eq!(
                reason.as_deref(),
                Some("the header was not read to its end"),
                "{end}"
            );
        }
    }

    #[test]
    fn the_key_derivation_of_keepass_4_is_named_or_said_to_be_missing() {
        let database = |kdf: &[&[u8]]| {
            let mut fields: Vec<(u8, &[u8])> = vec![(2, &CIPHER_TWOFISH)];
            fields.extend(kdf.iter().map(|k| (11, *k)));
            fields.push(END);
            let assets = scan("a.kdbx", &kdbx(0x0004_0000, &fields)).assets;
            assets.last().unwrap().properties.clone()
        };
        let aes = |id: &[u8]| {
            let mut kdf = vec![0x00, 0x01];
            kdf.extend(entry(0x42, b"$UUID", id));
            kdf.extend(entry(0x05, b"R", &ROUNDS));
            kdf.push(0);
            kdf
        };
        for id in [KDF_AES, KDF_AES_KDBX4] {
            let said = database(&[&aes(&id)]);
            assert_eq!(
                said["protection.kdf"],
                "AES-KDF: the key is transformed by rounds of AES (KeePass)"
            );
            assert_eq!(said["protection.kdf.iterations"], "60000");
            assert!(!said.contains_key("protection.kdf.notRecognised"));
            assert!(!said.contains_key("read"));
        }
        let other = database(&[&aes(&[0xAB; 16])]);
        assert_eq!(
            other["protection.kdf.notRecognised"],
            "abababababababababababababababab"
        );
        // Set twice: nothing of the first one is left.
        let twice = database(&[&aes(&KDF_AES), &argon2d()]);
        assert!(!twice.contains_key("protection.kdf"));
        assert!(!twice.contains_key("protection.kdf.iterations"));
        assert_eq!(twice["protection.kdf.passes"], "2");
        assert_eq!(
            database(&[])["read.reason"],
            "the header does not say how the key is derived"
        );
        assert_eq!(
            database(&[&argon2d()[..30]])["read.reason"],
            "the parameters of the key derivation were not read to their end"
        );
    }

    #[test]
    fn the_inner_cipher_of_keepass_3_is_said() {
        let database = |number: &[u8]| {
            let fields = [(2, &CIPHER_AES[..]), (6, &ROUNDS), (10, number), END];
            let file = kdbx(0x0003_0001, &fields);
            let properties = scan("a.kdbx", &file)
                .assets
                .last()
                .unwrap()
                .properties
                .clone();
            (told("a.kdbx", &file), properties)
        };
        for (number, name) in [(2u32, "Salsa20"), (3, "ChaCha20")] {
            let (told, properties) = database(&number.to_le_bytes());
            assert_eq!(
                told,
                (
                    vec!["AES-256-CBC".to_string(), name.to_string()],
                    None,
                    false
                )
            );
            assert_eq!(properties["keepass.innerCipher"], name);
        }
        let (told, properties) = database(&1u32.to_le_bytes());
        assert_eq!(told, (vec!["AES-256-CBC".to_string()], None, false));
        assert_eq!(
            properties["keepass.innerCipher"],
            "a variant of RC4 that KeePass made"
        );
        let (told, properties) = database(&9u32.to_le_bytes());
        assert!(told.2);
        assert_eq!(
            properties["keepass.innerCipher.notRecognised"],
            "the inner cipher with the number 9"
        );
        assert_eq!(
            database(&[2]).0 .1.as_deref(),
            Some("the inner cipher in the header has a wrong length")
        );
    }

    /// The extra field of PKWARE's strong encryption.
    fn strong(cipher: u16, bits: u16, flags: u16) -> Vec<u8> {
        let mut out = vec![0x17, 0x00, 8, 0, 2, 0];
        for number in [cipher, bits, flags] {
            out.extend(number.to_le_bytes());
        }
        out
    }

    #[test]
    fn the_strong_encryption_of_a_zip_archive_names_its_ciphers() {
        let one = |extra: Vec<u8>| zip_archive(&[("a.txt", 0x41, 8, extra)]);
        let opens = |file: &[u8]| {
            let assets = scan("a.zip", file).assets;
            assets.last().unwrap().properties["protection"].clone()
        };
        for (cipher, bits, name, rule) in [
            (0x6601, 56, "DES", Some("weak/des")),
            (0x6603, 168, "3DES-168", Some("weak/triple-des")),
            (0x6702, 40, "RC2-40", Some("weak/rc2")),
            (0x6801, 40, "RC4-40", Some("weak/rc4")),
            (0x6610, 256, "AES-256", None),
            (0x6721, 256, "Twofish-256", None),
        ] {
            let file = one(strong(cipher, bits, 1));
            assert_eq!(told("a.zip", &file), (vec![name.into()], None, false));
            let found = rules(scan("a.zip", &file));
            match rule {
                Some(rule) => assert!(found.contains(&rule), "{name}: {found:?}"),
                None => assert!(!found.iter().any(|r| r.starts_with("weak/")), "{found:?}"),
            }
            assert_eq!(opens(&file), "password");
        }
        // Another field before it does not hide it.
        let mut behind = vec![0x01, 0x00, 2, 0, 9, 9];
        behind.extend(strong(0x660E, 128, 1));
        assert_eq!(told("a.zip", &one(behind)).0, ["AES-128"]);
        // A certificate opens it, alone or beside a password.
        let certificate = one(strong(0x6610, 256, 2));
        assert_eq!(opens(&certificate), "certificates");
        assert_eq!(
            told("a.zip", &certificate).1.as_deref(),
            Some("the certificates that open the entries were not read")
        );
        assert_eq!(
            opens(&one(strong(0x6610, 256, 3))),
            "password and certificates"
        );
        // A number that is not known, no field, and a field cut short.
        let assets = scan("a.zip", &one(strong(0x6999, 128, 1))).assets;
        assert_eq!(
            assets[0].properties["zip.strongEncryption.cipher.notRecognised"],
            "the cipher with the number 0x6999"
        );
        for extra in [Vec::new(), strong(0x6610, 256, 1)[..9].to_vec()] {
            let file = one(extra);
            assert_eq!(opens(&file), "not read");
            assert_eq!(
                told("a.zip", &file).1.as_deref(),
                Some("the cipher of entries with the strong encryption was not read")
            );
        }
    }

    #[test]
    fn a_zip_archive_lists_the_cipher_of_every_entry() {
        let mixed = zip_archive(&[
            ("a.txt", 1, 99, winzip_aes(1)),
            ("b.txt", 1, 99, winzip_aes(3)),
            ("c.txt", 1, 8, Vec::new()),
            ("d.txt", 0x41, 8, strong(0x6601, 56, 1)),
        ]);
        let found = scan("a.zip", &mixed);
        let zip = found.assets.last().unwrap();
        let AssetKind::Material(material) = &zip.kind else {
            panic!("{zip:?}");
        };
        let content: Vec<&str> = material
            .related
            .iter()
            .filter(|r| r.role == "contentEncryptionAlgorithm")
            .filter_map(|r| found.assets.iter().find(|a| a.bom_ref == r.reference))
            .map(|a| a.name.as_str())
            .collect();
        assert_eq!(content, ["AES-256-CTR", "AES-128-CTR", "DES", "ZipCrypto"]);
        assert_eq!(zip.properties["protection"], "password");
        assert!(!zip.properties.contains_key("read"));
        // One finding for the traditional encryption, not two.
        let weak = rules(found);
        let count = weak.iter().filter(|r| **r == "weak/legacy-cipher").count();
        assert_eq!(count, 1, "{weak:?}");
        assert!(weak.contains(&"weak/des"), "{weak:?}");
        // A strength that the format does not have.
        let odd = told("a.zip", &zip_archive(&[("a.txt", 1, 99, winzip_aes(7))]));
        assert!(odd.0.contains(&"AES-CTR".to_string()));
        assert_eq!(
            odd.1.as_deref(),
            Some("the size of the AES key of some entries was not read")
        );
    }

    fn luks2_volume(meta: &str) -> Vec<u8> {
        let mut file = vec![0u8; 16384];
        file[..6].copy_from_slice(luks::MAGIC);
        file[6..8].copy_from_slice(&2u16.to_be_bytes());
        file[8..16].copy_from_slice(&16384u64.to_be_bytes());
        file[4096..4096 + meta.len()].copy_from_slice(meta.as_bytes());
        file
    }

    /// A volume of AES-256-XTS with key slots that have these derivations.
    fn luks2_with(kdfs: &[&str]) -> Vec<u8> {
        let slots: Vec<String> = kdfs
            .iter()
            .enumerate()
            .map(|(n, kdf)| {
                format!(
                    r#""{n}":{{"type":"luks2","key_size":64,"kdf":{kdf},"area":{{"encryption":"aes-xts-plain64","key_size":64}}}}"#
                )
            })
            .collect();
        luks2_volume(&format!(
            r#"{{"keyslots":{{{}}},"segments":{{"0":{{"type":"crypt","encryption":"aes-xts-plain64"}}}}}}"#,
            slots.join(",")
        ))
    }

    type Properties = std::collections::BTreeMap<String, String>;

    /// The names of the algorithms, the properties of the volume, and the
    /// message of the finding on few rounds.
    fn volume(file: &[u8]) -> (Vec<String>, Properties, Option<String>) {
        let (algorithms, ..) = told("v.img", file);
        let found = scan("v.img", file);
        let properties = found.assets.last().unwrap().properties.clone();
        (algorithms, properties, few_rounds(found))
    }

    fn few_rounds(found: Found) -> Option<String> {
        let mut inventory = crate::model::Inventory::new(10);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        inventory
            .findings
            .iter()
            .find(|f| f.rule == "protection/low-iteration-count")
            .map(|f| f.message.clone())
    }

    fn below(what: &str) -> Option<String> {
        Some(format!(
            "The password-based protection uses {what}, below the recommended minimum of 1000."
        ))
    }

    #[test]
    fn every_key_slot_of_a_luks2_volume_counts_in_either_order() {
        let old = r#"{"type":"pbkdf2","hash":"sha1","iterations":999}"#;
        let limit = r#"{"type":"pbkdf2","hash":"sha1","iterations":1000}"#;
        let usual = r#"{"type":"pbkdf2","hash":"sha512","iterations":400000}"#;
        let argon = r#"{"type":"argon2id","time":4,"memory":1048576,"cpus":4}"#;
        let weak = r#"{"type":"argon2id","time":1,"memory":32,"cpus":1}"#;
        // One slot, exactly on the limit and usual: as they are, no finding.
        let (algorithms, said, few) = volume(&luks2_with(&[limit]));
        assert_eq!(algorithms, ["AES-256-XTS", "PBKDF2-SHA-1"]);
        assert_eq!(said["protection.kdf.iterations"], "1000");
        assert!(!said.contains_key("protection.kdf.iterationsByFunction"));
        assert!(!said.contains_key("luks.keySlots.cipher"));
        assert!(!said.contains_key("luks.reencryption"));
        assert!(!said.contains_key("read"));
        assert_eq!(few, None);
        // A weak slot first and last.
        for slots in [[old, usual], [usual, old]] {
            let (algorithms, said, few) = volume(&luks2_with(&slots));
            assert_eq!(
                algorithms,
                ["AES-256-XTS", "PBKDF2-SHA-1", "PBKDF2-SHA-512"]
            );
            assert_eq!(said["protection.kdf.iterations"], "999");
            assert_eq!(few, below("PBKDF2-SHA-1 with 999 iterations"));
        }
        for slots in [[old, argon], [argon, old]] {
            let (algorithms, said, few) = volume(&luks2_with(&slots));
            assert_eq!(algorithms, ["AES-256-XTS", "Argon2id", "PBKDF2-SHA-1"]);
            assert_eq!(said["protection.kdf.memoryKiB"], "1048576");
            assert_eq!(few, below("PBKDF2-SHA-1 with 999 iterations"));
        }
        for slots in [[weak, argon], [argon, weak]] {
            let (algorithms, said, few) = volume(&luks2_with(&slots));
            assert_eq!(algorithms, ["AES-256-XTS", "Argon2id"]);
            assert_eq!(said["protection.kdf.memoryKiB"], "32");
            assert_eq!(said["protection.kdf.passes"], "1");
            assert_eq!(said["luks.keySlots.active"], "2");
            assert_eq!(few, None);
        }
    }

    #[test]
    fn a_luks2_key_slot_that_is_damaged_is_said_and_the_others_are_read() {
        let usual = r#"{"type":"pbkdf2","hash":"sha256","iterations":400000}"#;
        for (kdf, reason) in [
            ("{}", "a key slot names no key derivation"),
            (
                r#"{"type":"pbkdf2","hash":"sha256"}"#,
                "a key slot does not state the cost of its key derivation",
            ),
            (
                r#"{"type":"argon2id","time":4}"#,
                "a key slot does not state the cost of its key derivation",
            ),
        ] {
            for slots in [[kdf, usual], [usual, kdf]] {
                let (algorithms, said, _) = volume(&luks2_with(&slots));
                assert!(algorithms.contains(&"PBKDF2-SHA-256".to_string()));
                assert_eq!(said["read.reason"], reason);
                assert_eq!(said["protection.kdf.iterations"], "400000");
            }
        }
        let zero = r#"{"type":"pbkdf2","hash":"sha256","iterations":0}"#;
        assert_eq!(
            volume(&luks2_with(&[zero])).2,
            below("PBKDF2-SHA-256 with 0 iterations")
        );
        let (algorithms, _, unknown) = told("v.img", &luks2_with(&[usual, r#"{"type":"frob"}"#]));
        assert!(algorithms.iter().any(|name| name.contains("frob")));
        assert!(unknown);
        // The description ends within the slots.
        let whole = luks2_with(&[usual, usual]);
        let mut cut = whole.clone();
        cut[4096 + 150..].fill(0);
        assert_eq!(volume(&cut).1["read"], "false");
        assert_eq!(volume(&whole[..4096 + 150]).1["read"], "false");
    }

    #[test]
    fn the_cipher_of_a_luks2_key_slot_is_said_where_it_is_another() {
        let kdf = r#""kdf":{"type":"pbkdf2","hash":"sha256","iterations":400000}"#;
        let file = |first: &str, second: &str| {
            luks2_volume(&format!(
                r#"{{"keyslots":{{"0":{{"type":"luks2","key_size":64,{kdf},"area":{first}}},"1":{{"type":"luks2","key_size":64,{kdf},"area":{second}}}}},"segments":{{"0":{{"type":"crypt","encryption":"aes-xts-plain64"}}}}}}"#
            ))
        };
        let same = r#"{"encryption":"aes-xts-plain64","key_size":64}"#;
        let des = r#"{"encryption":"des3_ede-cbc-plain","key_size":24}"#;
        for slots in [(same, des), (des, same)] {
            let file = file(slots.0, slots.1);
            let (algorithms, said, _) = volume(&file);
            assert_eq!(
                algorithms,
                ["3DES-168-CBC", "AES-256-XTS", "PBKDF2-SHA-256"]
            );
            assert_eq!(said["luks.keySlots.cipher"], "des3_ede-cbc-plain");
            assert_eq!(said["luks.cipher"], "aes-xts-plain64");
            assert!(rules(scan("v.img", &file)).contains(&"weak/triple-des"));
        }
        assert!(rules(scan("v.img", &file(same, same))).is_empty());
    }

    #[test]
    fn a_luks2_volume_whose_encryption_is_being_changed() {
        let slot = |size: u32| {
            format!(
                r#"{{"type":"luks2","key_size":{size},"kdf":{{"type":"pbkdf2","hash":"sha256","iterations":400000}},"area":{{"encryption":"aes-xts-plain64","key_size":64}}}}"#
            )
        };
        let state = r#"{"type":"reencrypt","key_size":1,"mode":"reencrypt","direction":"forward","area":{"type":"checksum"}}"#;
        let digests = r#""digests":{"0":{"type":"pbkdf2","keyslots":["0"],"segments":["1","2"]},"1":{"type":"pbkdf2","keyslots":["1"],"segments":["0","3"]}}"#;
        let file = |segments: &str| {
            luks2_volume(&format!(
                r#"{{"keyslots":{{"0":{},"1":{},"2":{state}}},"segments":{{{segments}}},{digests}}}"#,
                slot(64),
                slot(32)
            ))
        };
        let both = r#""0":{"type":"crypt","encryption":"serpent-xts-plain64"},"1":{"type":"crypt","encryption":"aes-xts-plain64"}"#;
        let (algorithms, said, _) = volume(&file(both));
        assert_eq!(
            algorithms,
            ["AES-256-XTS", "PBKDF2-SHA-256", "Serpent-128-XTS"]
        );
        assert_eq!(said["luks.keySlots.active"], "2");
        assert_eq!(said["luks.cipher"], "serpent-xts-plain64, aes-xts-plain64");
        assert_eq!(said["luks.reencryption"], "reencrypt");
        assert!(!said.contains_key("container.noEncryption"));
        assert!(!said.contains_key("read"));
        // What the data was and will be is no part of it.
        let aside = r#""1":{"type":"crypt","encryption":"aes-xts-plain64"},"3":{"type":"crypt","encryption":"serpent-xts-plain64","flags":["backup-final"]}"#;
        let (algorithms, said, _) = volume(&file(aside));
        assert_eq!(algorithms, ["AES-256-XTS", "PBKDF2-SHA-256"]);
        assert_eq!(said["luks.cipher"], "aes-xts-plain64");
        // A part in clear text.
        let half = r#""0":{"type":"linear"},"1":{"type":"crypt","encryption":"aes-xts-plain64"}"#;
        let (_, said, _) = volume(&file(half));
        let why = "a change by cryptsetup reencrypt was begun and is not finished";
        assert_eq!(
            said["container.noEncryption"],
            format!("Part of the volume is not encrypted: {why}")
        );
        assert_eq!(said["protection"], "password");
        assert!(!said.contains_key("read"));
        let (_, said, _) = volume(&file(r#""0":{"type":"linear"}"#));
        assert_eq!(
            said["container.noEncryption"],
            format!("The volume is not encrypted: {why}")
        );
        assert_eq!(said["protection"], "none");
    }

    #[test]
    fn few_rounds_of_a_keepass_database_are_a_finding() {
        let third = |rounds: &[u8]| kdbx(0x0003_0001, &[(2, &CIPHER_AES), (6, rounds), END]);
        let fourth = |rounds: &[u8]| {
            let mut kdf = vec![0x00, 0x01];
            kdf.extend(entry(0x42, b"$UUID", &KDF_AES));
            kdf.extend(entry(0x05, b"R", rounds));
            kdf.push(0);
            kdbx(0x0004_0001, &[(2, &CIPHER_AES), (11, &kdf), END])
        };
        let first = |rounds: &[u8]| {
            let mut out = KDBX_SIGNATURE_1.to_vec();
            out.extend_from_slice(&KDB_SIGNATURE_2);
            out.extend(3u32.to_le_bytes());
            out.extend(0x0003_0003_u32.to_le_bytes());
            out.extend([0x11; 104]);
            out.extend(&rounds[..4]);
            out
        };
        for (rounds, few) in [
            (0u64, true),
            (1, true),
            (100, true),
            (999, true),
            (1000, false),
            (60_000, false),
        ] {
            let bytes = rounds.to_le_bytes();
            let times = if rounds == 1 {
                "iteration"
            } else {
                "iterations"
            };
            for file in [first(&bytes), third(&bytes), fourth(&bytes)] {
                assert_eq!(
                    few_rounds(scan("a.kdbx", &file)),
                    below(&format!("AES-KDF of KeePass with {rounds} {times}")).filter(|_| few)
                );
            }
        }
        for file in [third(&[1, 2]), fourth(&[1, 2])] {
            assert_eq!(
                told("a.kdbx", &file).1.as_deref(),
                Some("the header does not say how many rounds make the key")
            );
        }
    }

    #[test]
    fn a_7z_archive_with_little_or_no_hashing_is_a_finding() {
        let file = |powers: &[u8]| {
            let mut header = SEVENZ_PLAIN.to_vec();
            header[10] = u8::try_from(powers.len()).unwrap();
            for power in powers {
                header.push(0x01);
                header.extend(sevenz_aes(*power));
            }
            header.extend([0x0C, 0x30, 0x00]);
            scan("a.7z", &sevenz_archive(&header))
        };
        assert!(rules(file(&[19])).is_empty());
        assert!(rules(file(&[10])).is_empty());
        assert_eq!(few_rounds(file(&[9])), below("SHA-256 with 512 iterations"));
        assert_eq!(few_rounds(file(&[0])), below("SHA-256 with 1 iteration"));
        assert_eq!(rules(file(&[0x3F])), ["weak/key-derivation"]);
        for powers in [[19, 0], [0, 19]] {
            assert_eq!(few_rounds(file(&powers)), below("SHA-256 with 1 iteration"));
        }
        for powers in [[0, 0x3F], [0x3F, 0]] {
            assert_eq!(rules(file(&powers)), ["weak/key-derivation"]);
        }
    }
}
