//! Files recognised by their name or their first bytes only.
//!
//! This reader runs last. When no other reader found anything in a file,
//! and the file's name says it holds a key, a certificate, a keystore or
//! encrypted data, the file is reported as such: by its name, with its
//! content not read. A person then has to look, and until someone has, the
//! file counts as if it used a classical public-key algorithm.
//!
//! A name is weak evidence, so two things are checked before a file is
//! reported. The file is not empty. And a file whose name says it holds
//! encrypted data, a signature or a keystore has to hold binary data: a file
//! named `.enc` or `.gpg` that holds plain text is not reported (many
//! programs use those endings for other things). A file named like a key or
//! a certificate is reported whatever it holds, because a key can be stored
//! in a text form this tool does not read.
//!
//! The same goes for a few old forms of keys and of locked files that show
//! what they are by their first bytes, whatever their name: the keys of SSH
//! version 1 and of ssh.com, a signed public key of a browser, the password
//! file of Samba, and an Office file with a password.

use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{Asset, AssetKind, Basis, Found, MaterialAsset, MaterialType, Occurrence};
use crate::parse::looks_like_text;
use crate::readers::keys;

/// What this reader looks for.
pub const ABOUT: &str = "Files that no other reader could read and whose name or first bytes say \
     they hold a key, a certificate, a keystore or encrypted data: reported as not read";

/// What the content of a file with such a name is expected to be.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Content {
    /// Bytes that are not text
    Binary,
    /// Text or binary
    Any,
}

/// File endings: the ending, what a file with it is, the kind of material,
/// and what its content has to be.
static ENDINGS: &[(&str, &str, MaterialType, Content)] = &[
    (
        "gpg",
        "an OpenPGP file",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "pgp",
        "an OpenPGP file",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "age",
        "an age encrypted file",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "enc",
        "an encrypted file",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "encrypted",
        "an encrypted file",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "crypt",
        "an encrypted file",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "p7m",
        "a CMS message (encrypted or signed)",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "sig",
        "a signature",
        MaterialType::Signature,
        Content::Binary,
    ),
    (
        "p7s",
        "a CMS signature",
        MaterialType::Signature,
        Content::Binary,
    ),
    (
        "p7b",
        "a PKCS #7 certificate bundle",
        MaterialType::Other,
        Content::Any,
    ),
    (
        "p7c",
        "a PKCS #7 certificate bundle",
        MaterialType::Other,
        Content::Any,
    ),
    (
        "pem",
        "a PEM key or certificate",
        MaterialType::Key,
        Content::Any,
    ),
    ("crt", "a certificate", MaterialType::Other, Content::Any),
    ("cer", "a certificate", MaterialType::Other, Content::Any),
    (
        "der",
        "a DER key or certificate",
        MaterialType::Key,
        Content::Binary,
    ),
    (
        "p8",
        "a PKCS #8 private key",
        MaterialType::PrivateKey,
        Content::Any,
    ),
    (
        "ppk",
        "a PuTTY private key",
        MaterialType::PrivateKey,
        Content::Any,
    ),
    (
        "pk8",
        "a PKCS #8 private key",
        MaterialType::PrivateKey,
        Content::Any,
    ),
    (
        "pkcs8",
        "a PKCS #8 private key",
        MaterialType::PrivateKey,
        Content::Any,
    ),
    (
        "pvk",
        "a private key file of Microsoft (PVK)",
        MaterialType::PrivateKey,
        Content::Binary,
    ),
    (
        "snk",
        "a strong name key of .NET",
        MaterialType::Key,
        Content::Binary,
    ),
    // The usual ending of a private key beside a certificate, and also of
    // public keys, licence keys and registry exports: the name says "a
    // key" and no more, so that is what is reported.
    ("key", "a key", MaterialType::Key, Content::Any),
    (
        "p12",
        "a PKCS #12 keystore",
        MaterialType::Other,
        Content::Binary,
    ),
    (
        "pfx",
        "a PKCS #12 keystore",
        MaterialType::Other,
        Content::Binary,
    ),
    (
        "jks",
        "a Java keystore",
        MaterialType::Other,
        Content::Binary,
    ),
    (
        "keystore",
        "a Java keystore",
        MaterialType::Other,
        Content::Binary,
    ),
    (
        "esl",
        "a UEFI signature list",
        MaterialType::Other,
        Content::Binary,
    ),
    (
        "kdbx",
        "a KeePass database",
        MaterialType::Ciphertext,
        Content::Binary,
    ),
    (
        "keytab",
        "a Kerberos key table",
        MaterialType::SecretKey,
        Content::Binary,
    ),
    // IBM's key databases, and KeePass 1 where its own mark is missing.
    (
        "kdb",
        "a key database",
        MaterialType::Other,
        Content::Binary,
    ),
];

/// File names that say what the file is.
static NAMES: &[(&str, &str, MaterialType)] = &[
    ("id_rsa", "an SSH private key", MaterialType::PrivateKey),
    ("id_ecdsa", "an SSH private key", MaterialType::PrivateKey),
    ("id_ed25519", "an SSH private key", MaterialType::PrivateKey),
    ("id_dsa", "an SSH private key", MaterialType::PrivateKey),
    ("private.key", "a private key", MaterialType::PrivateKey),
    ("private.pem", "a private key", MaterialType::PrivateKey),
    ("server.key", "a private key", MaterialType::PrivateKey),
    ("client.key", "a private key", MaterialType::PrivateKey),
];

/// The databases of NSS (Firefox, Thunderbird, 389 Directory Server): the
/// names are fixed, and the files are binary.
static DATABASES: &[(&str, &str)] = &[
    ("cert9.db", "an NSS certificate database"),
    ("key4.db", "an NSS key database"),
    ("cert8.db", "an NSS certificate database"),
    ("key3.db", "an NSS key database"),
    ("cert7.db", "an NSS certificate database"),
];

/// What a file is by its first bytes, for forms that show it and that no
/// reader of this tool reads.
fn by_content(view: &mut FileView) -> Result<Option<(&'static str, MaterialType)>> {
    let head = view.head();
    if head.starts_with(b"SSH PRIVATE KEY FILE FORMAT 1.1\n") {
        return Ok(Some((
            "an SSH version 1 private key",
            MaterialType::PrivateKey,
        )));
    }
    // `KRL_MAGIC` of `PROTOCOL.krl` of OpenSSH.
    if head.starts_with(b"SSHKRL\n\0") {
        return Ok(Some((
            "a list of revoked keys of OpenSSH (KRL)",
            MaterialType::Other,
        )));
    }
    // Of a text the first line that is not empty counts.
    let text = head.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(head);
    let text = text.trim_ascii_start();
    if text.starts_with(b"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----") {
        return Ok(Some(("a private key of ssh.com", MaterialType::PrivateKey)));
    }
    if text.starts_with(b"SPKAC=MI") {
        return Ok(Some((
            "a signed public key of a browser (SPKAC)",
            MaterialType::PublicKey,
        )));
    }
    if head.starts_with(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]) {
        return Ok(locked_office_file(view)?
            .then_some(("an Office file with a password", MaterialType::Ciphertext)));
    }
    if !looks_like_text(head) {
        return Ok(None);
    }
    for line in head.split(|b| *b == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        // The smallest such key has 512 bits, which is 154 digits.
        if line.len() > 154 && ssh1_public_key(line) {
            return Ok(Some((
                "an SSH version 1 public key",
                MaterialType::PublicKey,
            )));
        }
        // Two hashes of 32 digits, and what stands around them.
        if line.len() > 64 && samba_password(line) {
            return Ok(Some((
                "a password file of Samba (LM and NT hashes)",
                MaterialType::Other,
            )));
        }
    }
    Ok(None)
}

/// Whether a line holds a public key of SSH version 1: the size in bits, the
/// exponent and the modulus as decimal numbers, with a host name or options in
/// front in some files (sshd(8) of OpenSSH before 7.6).
fn ssh1_public_key(line: &[u8]) -> bool {
    let words = || {
        line.split(|b| matches!(b, b' ' | b'\t'))
            .filter(|w| !w.is_empty())
    };
    let number = |word: &[u8]| word.iter().all(u8::is_ascii_digit);
    // The options in front may have any number of words.
    let mut threes = words().zip(words().skip(1)).zip(words().skip(2));
    threes.any(|((bits, exponent), modulus)| {
        if !number(bits) || !number(exponent) || !number(modulus) || exponent.len() > 10 {
            return false;
        }
        let bits = std::str::from_utf8(bits)
            .ok()
            .and_then(|b| b.parse::<usize>().ok())
            .unwrap_or(0);
        // A number of n bits has about 0.30103 n digits.
        (512..=16_384).contains(&bits)
            && (bits * 30 / 100..=bits * 31 / 100 + 1).contains(&modulus.len())
    })
}

/// Whether a line is an entry of the password file of Samba: name, number,
/// LM hash, NT hash, flags (smbpasswd(5)).
fn samba_password(line: &[u8]) -> bool {
    let fields: Vec<&[u8]> = line.split(|b| *b == b':').take(6).collect();
    let [name, number, lm, nt, flags, ..] = fields.as_slice() else {
        return false;
    };
    // `X` stands for "no hash".
    let hash = |field: &[u8]| {
        field.len() == 32 && field.iter().all(|b| b.is_ascii_hexdigit() || *b == b'X')
    };
    !name.is_empty()
        && !number.is_empty()
        && number.iter().all(u8::is_ascii_digit)
        && hash(lm)
        && hash(nt)
        && flags.starts_with(b"[")
}

/// Whether a file of Office in the old container (a compound file, \[MS-CFB\])
/// is locked with a password: it holds the stream `EncryptedPackage`
/// (\[MS-OFFCRYPTO\] 2.3.4), or a Word document whose first record says so
/// (\[MS-DOC\] 2.5.2, `fEncrypted`), or a workbook whose second record is
/// `FilePass` (\[MS-XLS\] 2.4.117).
pub(super) fn locked_office_file(view: &mut FileView) -> Result<bool> {
    const PACKAGE: &str = "EncryptedPackage";
    let head = view.head();
    let number = |at: usize, len: usize| {
        head.get(at..at + len)
            .map(|b| b.iter().rev().fold(0_u64, |n, b| n << 8 | u64::from(*b)))
    };
    let (Some(shift), Some(directory)) = (number(0x1E, 2), number(0x30, 4)) else {
        return Ok(false);
    };
    // The streams start at a sector, the first sector follows the header.
    for sector in head.chunks(512).skip(1) {
        let locked_document =
            sector.starts_with(&[0xEC, 0xA5]) && sector.get(0x0B).is_some_and(|b| b & 1 == 1);
        let after_the_first_record = match sector.get(..4) {
            Some([0x09, 0x08, length, 0]) => sector.get(4 + usize::from(*length)..),
            _ => None,
        };
        if locked_document || after_the_first_record.is_some_and(|r| r.starts_with(&[0x2F, 0])) {
            return Ok(true);
        }
    }
    if !matches!(shift, 9 | 12) {
        return Ok(false);
    }
    let name: Vec<u8> = PACKAGE.bytes().flat_map(|b| [b, 0]).collect();
    let entries = view.read_at((directory + 1) << shift, 4096)?;
    Ok(entries.chunks(128).any(|entry| entry.starts_with(&name)))
}

/// Whether the name of a file says that it holds a key or a certificate as
/// text or in any form (`server.pem`, `id_rsa`).
pub(super) fn is_named_like_a_key(name: &str, extension: &str) -> bool {
    named(name, extension).is_some_and(|(_, _, expected)| expected != Content::Binary)
}

/// What a file's name says it is.
fn named(name: &str, extension: &str) -> Option<(&'static str, MaterialType, Content)> {
    let lower = name.to_ascii_lowercase();
    if let Some((_, what, kind)) = NAMES.iter().find(|n| n.0 == lower) {
        return Some((what, *kind, Content::Any));
    }
    if let Some((_, what)) = DATABASES.iter().find(|n| n.0 == lower) {
        return Some((what, MaterialType::Other, Content::Binary));
    }
    // An SSH public key by its usual names.
    if lower.ends_with(".pub") && (lower.starts_with("id_") || lower.contains("ssh")) {
        return Some(("an SSH public key", MaterialType::PublicKey, Content::Any));
    }
    let extension = extension.to_ascii_lowercase();
    ENDINGS
        .iter()
        .find(|e| e.0 == extension)
        .map(|e| (e.1, e.2, e.3))
}

/// Read one file. Does nothing when another reader found something in it.
pub fn read(view: &mut FileView, _cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !out.assets.is_empty() || view.size() == 0 {
        return Ok(());
    }
    if let Some((what, kind)) = by_content(view)? {
        report(view, out, what, kind, "its first bytes");
        return Ok(());
    }
    let Some((what, kind, expected)) = named(view.name(), view.ext()) else {
        return Ok(());
    };
    let head = view.head();
    // A file of white space only holds nothing.
    if head.iter().all(u8::is_ascii_whitespace) && view.size() <= head.len() as u64 {
        return Ok(());
    }
    // GnuPG's trust database is named like an OpenPGP file and holds no
    // OpenPGP data: it starts with a version record that spells "gpg".
    if head.starts_with(b"\x01gpg") {
        return Ok(());
    }
    if expected == Content::Binary && looks_like_text(head) {
        return Ok(());
    }
    // The classes of older versions of Java, which a JDK keeps in its file
    // `ct.sym` for the compiler, end in ".sig" and have the form of a class.
    if view.ext().eq_ignore_ascii_case("sig") && head.starts_with(b"\xca\xfe\xba\xbe") {
        return Ok(());
    }
    // A presentation of Apple's Keynote ends in ".key" too. It is a ZIP
    // archive, which a key file is not.
    if view.ext().eq_ignore_ascii_case("key")
        && (head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06"))
    {
        return Ok(());
    }
    report(view, out, what, kind, "its name");
    Ok(())
}

/// Add the asset for a file whose content was not read. `by` says what it is
/// recognised by.
fn report(view: &FileView, out: &mut Found, what: &str, kind: MaterialType, by: &str) {
    let rel = view.rel().to_string();
    let occurrence = Occurrence::at(&rel);
    // The size of the file is not the size of the key in it, which was not
    // read: a property of its own holds it.
    let material = MaterialAsset::new(kind);
    let id = keys::public_id(format!("named {what} at {rel}").as_bytes());
    let by_name = by == "its name";
    out.add(
        Asset::new(
            format!("crypto/by-name/{id}"),
            if by_name {
                format!("File named like {what}: {}", view.written_name())
            } else {
                format!("File that starts like {what}: {}", view.written_name())
            },
            AssetKind::Material(Box::new(material)),
            Basis::Assumed,
            occurrence,
        )
        .with("kind", "named-only")
        .with("file.sizeBytes", view.size().to_string())
        .with("read", "false")
        .with(
            "read.reason",
            format!(
                "the file is recognised by {by} as {what}, and no reader could read its content"
            ),
        )
        .described(if by_name {
            "A file reported for its name alone. What it holds was not read: it may be damaged, \
             in a format this tool does not read, or not what its name says."
        } else {
            "A file reported for its first bytes alone. What it holds was not read: it is in a \
             format this tool does not read."
        }),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn scan(name: &str, bytes: &[u8]) -> Found {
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

    fn rules(found: Found) -> Vec<(&'static str, crate::model::Severity)> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| (f.rule, f.severity)).collect()
    }

    const BINARY: &[u8] = &[0x00, 0x9F, 0x13, 0x00, 0xFF, 0xD1, 0x07, 0x00, 0x00, 0x42];

    #[test]
    fn a_binary_file_with_an_encrypted_name_is_reported_as_not_read() {
        let found = scan("backups/db.sql.enc", BINARY);
        assert_eq!(found.assets.len(), 1);
        let asset = &found.assets[0];
        assert_eq!(asset.name, "File named like an encrypted file: db.sql.enc");
        assert_eq!(asset.basis, Basis::Assumed);
        assert_eq!(asset.properties["read"], "false");
        assert!(asset.properties["read.reason"].contains("by its name"));
        // The size of the file says nothing of the size of a key.
        let AssetKind::Material(material) = &asset.kind else {
            panic!("not material: {:?}", asset.kind);
        };
        assert_eq!(material.size_bits, None);
        assert_eq!(asset.properties["file.sizeBytes"], BINARY.len().to_string());
        assert_eq!(
            rules(found),
            vec![("review/not-identified", crate::model::Severity::Medium)]
        );
    }

    #[test]
    fn a_file_named_like_a_private_key_needs_a_look_soon() {
        let found = scan(
            "home/.ssh/id_rsa",
            b"this is not a key, but the name says so\n",
        );
        assert_eq!(
            found.assets[0].name,
            "File named like an SSH private key: id_rsa"
        );
        assert_eq!(
            rules(found),
            vec![("review/not-identified", crate::model::Severity::High)]
        );
        assert_eq!(scan("etc/server.key", b"placeholder\n").assets.len(), 1);
        assert_eq!(scan("id_ed25519.pub", b"not a key line\n").assets.len(), 1);
    }

    #[test]
    fn content_that_does_not_fit_the_name_is_not_reported() {
        // Text in a file named as if encrypted: font encodings, notes.
        assert!(scan(
            "fonts/8r.enc",
            b"% TeX font encoding\n/TeXBase1Encoding [\n"
        )
        .is_empty());
        assert!(scan("notes.gpg", b"remember to encrypt this\n").is_empty());
        assert!(scan("release.sig", b"signed by hand\n").is_empty());
        // The signatures of the classes of older versions of Java, in the
        // file `ct.sym` of every JDK: 17,000 files of the form of a class.
        let class = b"\xca\xfe\xba\xbe\x00\x00\x00\x34\x00\x1f\x07\x00";
        assert!(scan("lib/ct.sym!/89A/java.base/java/lang/String.sig", class).is_empty());
        assert_eq!(scan("release.sig", BINARY).assets.len(), 1);
        // GnuPG's trust database.
        assert!(scan(
            "home/.gnupg/trustdb.gpg",
            b"\x01gpg\x03\x03\x01\x05\x01\x02\x00\x00"
        )
        .is_empty());
        // Empty files and files of white space.
        assert!(scan("empty.p12", b"").is_empty());
        assert!(scan("blank.pem", b"  \n\n").is_empty());
        // A presentation with the ending of a key file: a ZIP archive.
        assert!(scan("talk.key", b"PK\x03\x04\x14\x00\x00\x00\x08\x00index.apxl").is_empty());
        assert!(scan("empty.key", b"PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00").is_empty());
        // A file that ends in ".key" and that no reader could read: a key
        // of a kind the name does not tell (it may be a public key or a
        // licence key), so it is not called a private key.
        let named = scan("tls/wildcard.key", b"not a form this tool reads\n");
        assert_eq!(named.assets.len(), 1);
        assert_eq!(named.assets[0].name, "File named like a key: wildcard.key");
        assert!(
            matches!(&named.assets[0].kind, AssetKind::Material(m) if m.kind == MaterialType::Key)
        );
        // Names that do say "private key".
        for name in ["etc/server.key", "backup/app.pk8", "old/signing.pvk"] {
            let found = scan(name, BINARY);
            assert_eq!(found.assets.len(), 1, "{name}");
            assert!(
                matches!(&found.assets[0].kind, AssetKind::Material(m) if m.kind == MaterialType::PrivateKey),
                "{name}: {}",
                found.assets[0].name
            );
        }
        // Names that say nothing.
        assert!(scan("data.bin", BINARY).is_empty());
        assert!(scan("report.pub", b"a publisher file\n").is_empty());
    }

    #[test]
    fn nothing_is_added_when_another_reader_found_something() {
        let limits = Limits::default();
        let mut view = FileView::from_bytes("x.enc", BINARY.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 0,
        };
        let mut out = Found::new();
        out.add(Asset::new(
            "other".to_string(),
            "other".to_string(),
            AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::Ciphertext))),
            Basis::Read,
            Occurrence::at("x.enc"),
        ));
        read(&mut view, &cx, &mut out).unwrap();
        assert_eq!(out.assets.len(), 1);
    }

    #[test]
    fn old_keys_and_locked_files_are_reported_by_their_first_bytes() {
        let digits = "7".repeat(308);
        // A compound file: the header, and one sector for each part.
        let office = |part: &[u8]| {
            let mut file = vec![0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1];
            file.resize(0x1E, 0);
            file.extend([9, 0]);
            file.resize(0x30, 0);
            file.extend([1, 0, 0, 0]);
            file.resize(1024, 0);
            file.extend(part);
            file.resize(2048, 0);
            file
        };
        let mut word = vec![0xEC, 0xA5, 0xC1, 0, 0, 0, 0, 0, 0, 0, 0, 0x13];
        let mut sheet = vec![0x09, 0x08, 0x10, 0];
        sheet.extend([0; 16]);
        sheet.extend([0x2F, 0, 0x36, 0]);
        let package: Vec<u8> = "EncryptedPackage".bytes().flat_map(|b| [b, 0]).collect();
        for (name, content, what) in [
            (
                "identity",
                b"SSH PRIVATE KEY FILE FORMAT 1.1\n\0\x03\0\0\0\0\0\0\x04\0".to_vec(),
                "an SSH version 1 private key",
            ),
            (
                "revoked_keys",
                b"SSHKRL\n\0\0\0\0\x01\0\0\0\0\0\0\0\x05".to_vec(),
                "a list of revoked keys of OpenSSH (KRL)",
            ),
            (
                "id_old",
                b"---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nP2/56wAAA\n".to_vec(),
                "a private key of ssh.com",
            ),
            (
                "id_old",
                b"\xEF\xBB\xBF\r\n\n---- BEGIN SSH2 ENCRYPTED PRIVATE KEY ----\nP2/5\n".to_vec(),
                "a private key of ssh.com",
            ),
            (
                "k.spkac",
                b"SPKAC=MIIBQDCBqjCBnzANBgkq\n".to_vec(),
                "a signed public key of a browser (SPKAC)",
            ),
            (
                "identity.pub",
                format!("1024 65537 {digits} old@host\n").into_bytes(),
                "an SSH version 1 public key",
            ),
            (
                "known_hosts",
                format!("# old\nhost.example,192.0.2.1 1024 35 {digits}\r\n").into_bytes(),
                "an SSH version 1 public key",
            ),
            (
                "smbpasswd",
                format!(
                    "old:500:{}:{}:[U          ]:LCT-3B9ACA00:\n",
                    "0A".repeat(16),
                    "X".repeat(32)
                )
                .into_bytes(),
                "a password file of Samba (LM and NT hashes)",
            ),
            ("old.doc", office(&word), "an Office file with a password"),
            ("old.xls", office(&sheet), "an Office file with a password"),
            (
                "new.docx",
                office(&package),
                "an Office file with a password",
            ),
        ] {
            let found = scan(name, &content);
            assert_eq!(found.assets.len(), 1, "{name}");
            let asset = &found.assets[0];
            assert_eq!(asset.name, format!("File that starts like {what}: {name}"));
            assert_eq!(asset.properties["read"], "false");
            assert!(asset.properties["read.reason"].contains("first bytes"));
            assert!(
                rules(found)
                    .iter()
                    .any(|(rule, _)| *rule == "review/not-identified"),
                "{name}"
            );
        }
        // The databases of NSS and of IBM, by their names.
        for name in ["cert9.db", "key4.db", "cert8.db", "key3.db", "key.kdb"] {
            assert_eq!(scan(name, BINARY).assets.len(), 1, "{name}");
            assert!(scan(name, b"a note\n").is_empty(), "{name}");
        }
        // What only looks like one of them.
        word[0x0B] = 0x12;
        for (name, content) in [
            ("open.doc", office(&word)),
            ("open.xls", office(&[0x09, 0x08, 0x10, 0, 1, 1])),
            (
                "smbpasswd",
                b"smbpasswd:x:500:500:a program:/:/bin/sh\n".to_vec(),
            ),
            (
                "numbers.txt",
                b"1024 65537 12345678901234567890\n1 2 3\n".to_vec(),
            ),
        ] {
            assert!(scan(name, &content).is_empty(), "{name}");
        }
    }

    #[test]
    fn every_ending_follows_its_content_rule() {
        for (ending, what, _, expected) in ENDINGS {
            let name = format!("file.{ending}");
            let binary = scan(&name, BINARY);
            let text = scan(&name, b"some plain text\n");
            assert_eq!(binary.assets.len(), 1, "{ending} binary");
            assert_eq!(!text.is_empty(), *expected == Content::Any, "{ending} text");
            assert!(binary.assets[0].name.contains(what));
        }
    }
}
