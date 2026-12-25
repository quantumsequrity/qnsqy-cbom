//! Office files with a password (\[MS-OFFCRYPTO\]).
//!
//! Since 2010 such a file says in XML what it is encrypted with (2.3.4.10):
//! the cipher of the content, the hash function of its check against changes,
//! and each way to the key of the content. One way is the password, which is
//! hashed many times over. Others are certificates: the key is encrypted once
//! more for the owner of each. In 2007, and in the files with RC4 of the
//! `CryptoAPI`, a header with the name of a provider says it (2.3.2).
//!
//! Both lie in one piece in every file that Office writes. Where they do not,
//! and where an older form is used, the file is said to be not read. The
//! values with which a password could be tried are stepped over.

use super::Container;
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Basis, Family, Found, Function, HashAlg, Mode, Occurrence};
use crate::parse::pem::{decode_base64, find};
use crate::parse::{le_u32, shown};
use crate::readers::services::xml::{self, Element};
use crate::readers::{keystore, x509, Ctx};

/// What stands before the XML: the version of this form, 4 and 4, and a
/// number that is always the same (2.3.4.10).
const START: &[u8] = &[4, 0, 4, 0, 0x40, 0, 0, 0];
/// The longest description that is read, in bytes. One takes about 1 KB, and
/// a few more for each certificate.
const MAX_DESCRIPTION: usize = 1024 * 1024;
/// The most ways to the key of one file that are read.
const MAX_WAYS: usize = 64;

/// Read what the Office file `data` says of its encryption. `None` when
/// nothing of it could be read.
pub(super) fn read(
    data: &[u8],
    file: &str,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> Option<Container> {
    let mut container = Container::new(
        format!("Office file with a password: {file}"),
        "Office document (encrypted)",
    );
    match descriptions(data).as_slice() {
        [] => by_provider(data, &mut container)?,
        [text] => by_description(text, &mut container, occurrence, cx, out)?,
        // One of them is left over from before, and which one is not known.
        _ => {
            container.protection = "not read".to_string();
            container.not_read("the file holds more than one description of its encryption");
        }
    }
    Some(container)
}

// ------------------------------------------------------------ in XML (2010)

/// The descriptions in XML that the file holds, each up to the end of its
/// outermost element. A file has one.
fn descriptions(data: &[u8]) -> Vec<&str> {
    const END: &[u8] = b"encryption>";
    let mut found: Vec<&str> = Vec::new();
    let mut rest = data;
    while let Some(at) = find(rest, START).filter(|_| found.len() < 2) {
        rest = rest.get(at + START.len()..).unwrap_or_default();
        let text = rest.get(..MAX_DESCRIPTION).unwrap_or(rest);
        let text = text.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(text);
        // Behind the XML the sector is filled up with zeros.
        let text = text.split(|b| *b == 0).next().unwrap_or_default();
        let end = text.windows(END.len()).rposition(|part| part == END);
        let text = end.and_then(|end| std::str::from_utf8(text.get(..end + END.len())?).ok());
        if let Some(text) = text.filter(|text| text.trim_start().starts_with('<')) {
            if !found.contains(&text) {
                found.push(text);
            }
        }
    }
    found
}

/// The elements of this name in another one. The prefix of a name says only
/// where it is defined, and each program may choose its own.
fn children<'e, 'a>(
    element: &'e Element<'a>,
    name: &'static str,
) -> impl Iterator<Item = &'e Element<'a>> {
    element
        .children
        .iter()
        .filter(move |child| child.name.rsplit(':').next() == Some(name))
}

/// What the description leaves open: the names that are not known.
#[derive(Default)]
struct Unknown(Vec<String>);

impl Unknown {
    fn add(&mut self, what: &str, name: &str) {
        let said = format!("the {what} {}", shown(name, 64));
        if !self.0.contains(&said) {
            self.0.push(said);
        }
    }
}

/// A value that every description must have.
fn stated<'a>(element: &Element<'a>, name: &str, container: &mut Container) -> Option<&'a str> {
    let value = element
        .attr(name)
        .map(str::trim)
        .filter(|value| !value.is_empty());
    if value.is_none() {
        container.not_read(&format!("the file does not state its {name}"));
    }
    value
}

/// A number that every description must have.
fn number(element: &Element<'_>, name: &str, container: &mut Container) -> Option<u32> {
    let number = stated(element, name, container)?.parse().ok();
    if number.is_none() {
        container.not_read(&format!("the {name} of the file is not a number"));
    }
    number
}

/// The cipher that an element states, with the size of its key and its
/// chaining (`CipherAlgorithm`, `KeyBits` and `CipherChaining`).
fn cipher(
    element: &Element<'_>,
    container: &mut Container,
    unknown: &mut Unknown,
) -> AlgorithmSpec {
    let name = stated(element, "cipherAlgorithm", container).unwrap_or("not stated");
    let family = match name {
        "AES" => Family::Aes,
        "DES" => Family::Des,
        "DESX" => Family::DesX,
        "3DES" | "3DES_112" => Family::TripleDes,
        "RC2" => Family::Rc2,
        "RC4" => Family::Rc4,
        _ => {
            let label = format!("cipher {} of an Office file", shown(name, 64));
            return AlgorithmSpec::unknown(label);
        }
    };
    let spec = AlgorithmSpec::new(family).maybe_bits(number(element, "keyBits", container));
    // A stream cipher chains nothing.
    if family == Family::Rc4 {
        return spec;
    }
    match stated(element, "cipherChaining", container) {
        Some("ChainingModeCBC") => spec.mode(Mode::Cbc),
        Some("ChainingModeCFB") => spec.mode(Mode::Cfb),
        Some(other) => {
            unknown.add("chaining mode", other);
            spec
        }
        None => spec,
    }
}

/// The hash function that an element states (`HashAlgorithm`).
fn hash(
    element: &Element<'_>,
    container: &mut Container,
    unknown: &mut Unknown,
) -> Option<HashAlg> {
    let name = stated(element, "hashAlgorithm", container)?;
    let hash = names::digest(name);
    if hash.is_none() {
        unknown.add("hash function", name);
    }
    hash
}

/// What the content of the file is encrypted with.
struct Content {
    cipher: AlgorithmSpec,
    hash: Option<HashAlg>,
}

/// Read a description in XML (2.3.4.10). `None` when it is not one.
fn by_description(
    text: &str,
    container: &mut Container,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> Option<()> {
    let roots = xml::parse(text)?;
    let [root] = roots.as_slice() else {
        return None;
    };
    let mut unknown = Unknown::default();
    let mut data = children(root, "keyData");
    let (Some(data), None) = (data.next(), data.next()) else {
        return None;
    };
    let content = Content {
        cipher: cipher(data, container, &mut unknown),
        hash: hash(data, container, &mut unknown),
    };
    container.cipher = Some((content.cipher.clone(), Basis::Read));
    if children(root, "dataIntegrity").next().is_some() {
        container.mac = content.hash.map(|hash| {
            let mac = AlgorithmSpec::new(Family::Hmac).with_digest(hash);
            (mac, Basis::Read)
        });
    } else {
        container.fact("integrity", "none");
    }
    let mut passwords = 0u32;
    let mut certificates = 0u32;
    let ways = children(root, "keyEncryptors").flat_map(|all| children(all, "keyEncryptor"));
    for (at, way) in ways.enumerate() {
        if at == MAX_WAYS {
            container.not_read(&format!(
                "only the first {MAX_WAYS} ways to its key were read"
            ));
            break;
        }
        let kind = way.attr("uri").unwrap_or_default();
        let mut known = false;
        for lock in children(way, "encryptedKey") {
            known = true;
            if kind.ends_with("/certificate") || lock.attr("X509Certificate").is_some() {
                certificates += 1;
                for_certificate(lock, container, occurrence, cx, out);
            } else if kind.ends_with("/password") || lock.attr("spinCount").is_some() {
                passwords += 1;
                for_password(lock, &content, container, &mut unknown);
            } else {
                known = false;
            }
        }
        // Any program may define a way of its own.
        if !known {
            let own = way.children.first().map_or("without a name", |e| e.name);
            unknown.add("way to its key", if kind.is_empty() { own } else { kind });
        }
    }
    container.protection = match (passwords, certificates) {
        (0, 0) => {
            container.not_read("the way to its key was not read");
            "not read"
        }
        (0, _) => "certificates",
        (_, 0) => "password",
        _ => "password and certificates",
    }
    .to_string();
    if certificates > 0 {
        container.fact("office.encryption.certificates", certificates.to_string());
    }
    if !unknown.0.is_empty() {
        container.fact("office.encryption.notRecognised", unknown.0.join(" and "));
    }
    Some(())
}

/// The way by a password (`PasswordKeyEncryptor`): how it is hashed, and what
/// the key of the content is encrypted with under the result.
fn for_password(
    lock: &Element<'_>,
    content: &Content,
    container: &mut Container,
    unknown: &mut Unknown,
) {
    let own = cipher(lock, container, unknown);
    let hash = hash(lock, container, unknown);
    // The standard wants one cipher and one hash function for both parts. The
    // size of the key and the chaining may differ, and the weaker part counts.
    let mut other = Vec::new();
    if own.family != content.cipher.family {
        other.push("another cipher");
    }
    if hash != content.hash {
        other.push("another hash function");
    }
    if !other.is_empty() {
        container.fact(
            "office.encryption.contradiction",
            format!(
                "the password part names {} than the content, which the standard does not allow",
                other.join(" and ")
            ),
        );
    }
    if own != content.cipher {
        container.fact("office.encryption.keyCipher", own.name());
        container
            .further
            .push(("keyWrapAlgorithm", Function::Encrypt, own, Basis::Read));
    }
    // Of several passwords the one with the fewest rounds is the weakest. It is
    // the one that is told, and its number stands with its own hash function.
    let rounds = number(lock, "spinCount", container).map(u64::from);
    let has_fewer =
        rounds.is_some_and(|rounds| container.iterations.is_none_or(|before| rounds < before));
    let mut other = hash.map(|hash| (hash.spec(), Basis::Read));
    if has_fewer || container.kdf.is_none() {
        std::mem::swap(&mut container.kdf, &mut other);
    }
    if has_fewer {
        container.iterations = rounds;
    }
    if let Some((spec, basis)) = other {
        let further = ("keyDerivation", Function::Keyderive, spec, basis);
        container.further.push(further);
    }
}

/// The way by a certificate (`CertificateKeyEncryptor`): the key of the
/// content is encrypted for the key in it.
fn for_certificate(
    lock: &Element<'_>,
    container: &mut Container,
    occurrence: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) {
    let depth = cx.limits.der_max_depth;
    let read = lock.attr("X509Certificate").and_then(|text| {
        let der = decode_base64(text)?;
        let key = keystore::certificate_key(&der, depth)?;
        let format = "X.509 (in an Office file)";
        let entry = x509::certificate(&der, format, "", cx.now_unix, depth, occurrence, out)?;
        Some((key, entry))
    });
    let Some((key, entry)) = read else {
        container.not_read("a certificate that opens the file was not read");
        return;
    };
    container.further.push((
        "keyEncryptionAlgorithm",
        Function::Encrypt,
        key,
        Basis::Read,
    ));
    if !container.within.contains(&entry) {
        container.within.push(entry);
    }
}

// ----------------------------------------- with the name of a provider (2007)

/// Read the header with the name of a provider (2.3.2): the name in UTF-16
/// stands behind eight numbers.
fn by_provider(data: &[u8], container: &mut Container) -> Option<()> {
    let name: Vec<u8> = "Microsoft ".bytes().flat_map(|b| [b, 0]).collect();
    let mut from = 0usize;
    for _ in 0..64 {
        let at = from + find(data.get(from..)?, &name)?;
        from = at + name.len();
        let number = |back: usize| data.get(at.checked_sub(back)?..).and_then(le_u32);
        let (Some(cipher), Some(hash), Some(bits)) = (number(24), number(20), number(16)) else {
            continue;
        };
        let spec = match cipher {
            0x6801 => {
                // No size stands for 40 bits.
                AlgorithmSpec::new(Family::Rc4).bits(if bits == 0 { 40 } else { bits })
            }
            0x660E => AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Ecb),
            0x660F => AlgorithmSpec::new(Family::Aes).bits(192).mode(Mode::Ecb),
            0x6610 => AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Ecb),
            _ => continue,
        };
        // SHA-1 is the only hash of this form, and 0 stands for it.
        if !matches!(hash, 0 | 0x8004) {
            continue;
        }
        container.kdf = Some((HashAlg::Sha1.spec(), Basis::Read));
        // Files with AES hash the password 50,000 times, those with RC4 once.
        container.iterations = Some(if spec.family == Family::Rc4 {
            1
        } else {
            50_000
        });
        container.cipher = Some((spec, Basis::Read));
        return Some(());
    }
    None
}

#[cfg(test)]
mod tests {
    use super::super::tests::{names, rules, scan};
    use super::super::COMPOUND;
    use super::*;
    use crate::model::{Asset, AssetKind};
    use crate::readers::x509::tests::certificate_with;
    use base64::Engine as _;

    /// A compound file with the stream `EncryptedPackage` in its directory,
    /// and these bytes behind it.
    fn compound(content: &[u8]) -> Vec<u8> {
        let mut out = vec![0; 1024];
        out[..8].copy_from_slice(&COMPOUND);
        out[0x1E] = 9;
        for (at, byte) in "EncryptedPackage".bytes().enumerate() {
            out[512 + at * 2] = byte;
        }
        out.extend(content);
        out
    }

    /// A file with this description, the rest of its sector filled up.
    fn file(xml: &str) -> Vec<u8> {
        let mut content = [START, xml.as_bytes()].concat();
        content.resize(content.len().next_multiple_of(512) + 512, 0);
        compound(&content)
    }

    /// The attributes that both parts have.
    fn part(cipher: &str, bits: &str, chaining: &str, hash: &str) -> String {
        format!(
            "saltSize=\"16\" blockSize=\"16\" keyBits=\"{bits}\" hashSize=\"64\" \
             cipherAlgorithm=\"{cipher}\" cipherChaining=\"ChainingMode{chaining}\" \
             hashAlgorithm=\"{hash}\" saltValue=\"AAAA\""
        )
    }

    fn password(rounds: &str, part: &str) -> String {
        format!(
            "<keyEncryptor uri=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\">\
             <p:encryptedKey spinCount=\"{rounds}\" {part} encryptedVerifierHashInput=\"AAAA\" \
             encryptedVerifierHashValue=\"AAAA\" encryptedKeyValue=\"AAAA\"/></keyEncryptor>"
        )
    }

    fn for_key_of(certificate: &str) -> String {
        format!(
            "<keyEncryptor uri=\"http://schemas.microsoft.com/office/2006/keyEncryptor/certificate\">\
             <c:encryptedKey encryptedKeyValue=\"AAAA\" X509Certificate=\"{certificate}\" \
             certVerifier=\"AAAA\"/></keyEncryptor>"
        )
    }

    /// A description as Office writes it.
    fn described(data: &str, ways: &str) -> String {
        format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<encryption \
             xmlns=\"http://schemas.microsoft.com/office/2006/encryption\" \
             xmlns:p=\"http://schemas.microsoft.com/office/2006/keyEncryptor/password\" \
             xmlns:c=\"http://schemas.microsoft.com/office/2006/keyEncryptor/certificate\">\
             <keyData {data}/><dataIntegrity encryptedHmacKey=\"AAAA\" \
             encryptedHmacValue=\"AAAA\"/><keyEncryptors>{ways}</keyEncryptors></encryption>"
        )
    }

    /// The usual one: AES-256 and SHA-512 in both parts.
    fn usual() -> String {
        let part = part("AES", "256", "CBC", "SHA512");
        described(&part, &password("100000", &part))
    }

    fn document(found: &Found) -> &Asset {
        let mut documents = found
            .assets
            .iter()
            .filter(|a| a.name.starts_with("Office file with a password: "));
        let document = documents.next().unwrap();
        assert!(documents.next().is_none());
        document
    }

    /// The parts of a document, each with its role, and what is said of it
    /// beside its number of rounds.
    fn told(xml: &str) -> String {
        let found = scan("a.docx", &file(xml));
        let document = document(&found);
        let AssetKind::Material(material) = &document.kind else {
            panic!("{document:?}");
        };
        let name_of = |reference: &str| {
            let entry = found.assets.iter().find(|a| a.bom_ref == reference);
            entry.map_or("?", |a| a.name.as_str())
        };
        let mut told: Vec<String> = material
            .related
            .iter()
            .map(|r| {
                let role = r.role.trim_end_matches("Algorithm");
                format!("{role} {}", name_of(&r.reference))
            })
            .collect();
        for (name, value) in &document.properties {
            if name.starts_with("office.") || matches!(name.as_str(), "integrity" | "read.reason") {
                told.push(format!("{name}={value}"));
            }
        }
        told.push(document.properties["protection"].clone());
        told.join(" | ")
    }

    const USUAL: &str = "contentEncryption AES-256-CBC | keyDerivation SHA-512 | integrity \
                         HMAC-SHA-512 | password";

    #[test]
    fn a_file_says_its_cipher_its_hash_and_its_rounds() {
        assert_eq!(told(&usual()), USUAL);
        let found = scan("a.docx", &file(&usual()));
        assert_eq!(
            document(&found).properties["protection.kdf.iterations"],
            "100000"
        );
        assert!(rules(found).is_empty());
        // The form of 2007, and RC4 of the CryptoAPI in the older files.
        let header = |cipher: u32, bits: u32| {
            let mut out: Vec<u8> = [0x24, 0, cipher, 0x8004, bits, 0x18, 0, 0]
                .iter()
                .flat_map(|n: &u32| n.to_le_bytes())
                .collect();
            let provider = "Microsoft Enhanced RSA and AES Cryptographic Provider";
            out.extend(provider.bytes().flat_map(|b| [b, 0]));
            scan("old.docx", &compound(&out))
        };
        let of = |found: &Found| {
            let rounds = document(found).properties["protection.kdf.iterations"].clone();
            let ciphers = names(found).into_iter().take(2).collect::<Vec<_>>();
            format!("{} {rounds}", ciphers.join(" "))
        };
        assert_eq!(of(&header(0x660E, 128)), "AES-128-ECB SHA-1 50000");
        assert_eq!(of(&header(0x6801, 40)), "RC4-40 SHA-1 1");
        // Another form: left to the reader that says what the file is.
        assert!(scan("old.docx", &compound(&[1, 0, 1, 0, 9, 9])).is_empty());
    }

    #[test]
    fn the_part_for_the_password_says_its_own_cipher() {
        let data = part("AES", "256", "CBC", "SHA512");
        let with = |own: &str, rounds: &str| described(&data, &password(rounds, own));
        // A shorter key around a longer one, which the standard allows.
        let shorter = with(&part("AES", "128", "CBC", "SHA512"), "100000");
        assert_eq!(
            told(&shorter),
            "contentEncryption AES-256-CBC | keyDerivation SHA-512 | integrity HMAC-SHA-512 | \
             keyWrap AES-128-CBC | office.encryption.keyCipher=AES-128-CBC | password"
        );
        assert_eq!(
            rules(scan("a.docx", &file(&shorter))),
            ["quantum/reduced"],
            "the key of 128 bits is all that protects the other one"
        );
        let chained = with(&part("AES", "256", "CFB", "SHA512"), "100000");
        assert!(told(&chained).contains(" | keyWrap AES-256-CFB | "));
        // Another cipher and another hash function are against the standard.
        let other = with(&part("3DES", "168", "CBC", "SHA1"), "500");
        assert_eq!(
            told(&other),
            "contentEncryption AES-256-CBC | keyDerivation SHA-1 | integrity HMAC-SHA-512 | \
             keyWrap 3DES-168-CBC | office.encryption.contradiction=the password part names \
             another cipher and another hash function than the content, which the standard does \
             not allow | office.encryption.keyCipher=3DES-168-CBC | password"
        );
        assert_eq!(
            rules(scan("a.docx", &file(&other))),
            [
                "weak/triple-des",
                "protection/low-iteration-count",
                "lifecycle/hash-function-ends",
            ]
        );
    }

    #[test]
    fn the_fewest_rounds_stand_with_their_own_hash_function() {
        let data = part("AES", "256", "CBC", "SHA512");
        let strong = password("100000", &data);
        let weak = password("200", &part("AES", "256", "CBC", "SHA1"));
        for ways in [format!("{strong}{weak}"), format!("{weak}{strong}")] {
            let found = scan("a.docx", &file(&described(&data, &ways)));
            let rounds = &document(&found).properties["protection.kdf.iterations"];
            assert_eq!(rounds, "200", "{ways}");
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            crate::assess::assess(&mut inv);
            let said = inv
                .findings
                .iter()
                .find(|finding| finding.rule == "protection/low-iteration-count")
                .map(|finding| finding.message.as_str())
                .unwrap_or_default();
            assert!(said.contains("SHA-1 with 200"), "{said}");
            assert!(inv.assets().any(|asset| asset.name == "SHA-512"), "{ways}");
        }
    }

    #[test]
    fn few_rounds_get_a_finding() {
        let part = part("AES", "256", "CBC", "SHA512");
        for (rounds, few) in [
            ("0", true),
            ("1", true),
            ("999", true),
            ("1000", false),
            ("100000", false),
            ("10000000", false),
        ] {
            let found = scan("a.docx", &file(&described(&part, &password(rounds, &part))));
            assert_eq!(
                document(&found).properties["protection.kdf.iterations"],
                rounds
            );
            let expected: &[&str] = if few {
                &["protection/low-iteration-count"]
            } else {
                &[]
            };
            assert_eq!(rules(found), expected, "{rounds}");
        }
    }

    #[test]
    fn every_name_of_the_standard_is_known_and_another_one_is_said() {
        let of = |cipher: &str, bits: &str, hash: &str| {
            let part = part(cipher, bits, "CBC", hash);
            told(&described(&part, &password("100000", &part)))
        };
        for (name, hash) in [
            ("SHA-1", "SHA-1"),
            ("SHA1", "SHA-1"),
            ("SHA256", "SHA-256"),
            ("SHA384", "SHA-384"),
            ("SHA512", "SHA-512"),
            ("MD5", "MD5"),
            ("MD4", "MD4"),
            ("MD2", "MD2"),
            ("RIPEMD-128", "RIPEMD-128"),
            ("RIPEMD-160", "RIPEMD-160"),
            ("WHIRLPOOL", "Whirlpool"),
        ] {
            assert_eq!(
                of("AES", "256", name),
                format!(
                    "contentEncryption AES-256-CBC | keyDerivation {hash} | integrity \
                     HMAC-{hash} | password"
                )
            );
        }
        for (name, bits, cipher) in [
            ("AES", "128", "AES-128-CBC"),
            ("AES", "192", "AES-192-CBC"),
            ("RC2", "128", "RC2-128-CBC"),
            ("RC4", "128", "RC4-128"),
            ("DES", "56", "DES-CBC"),
            ("DESX", "184", "DESX-CBC"),
            ("3DES", "168", "3DES-168-CBC"),
            ("3DES_112", "112", "3DES-112-CBC"),
        ] {
            let told = of(name, bits, "SHA512");
            let start = format!("contentEncryption {cipher} | ");
            assert!(told.starts_with(&start), "{name}: {told}");
        }
        // A hash that breaks gets its finding for the key and for the check of
        // integrity, and a name that is not known is said once, with the
        // finding for review.
        let md5 = part("AES", "256", "CBC", "MD5");
        let md5 = described(&md5, &password("100000", &md5));
        assert_eq!(
            rules(scan("a.docx", &file(&md5))),
            ["weak/broken-hash", "weak/broken-hash"]
        );
        assert_eq!(
            of("AES", "256", "SHAKE999"),
            "contentEncryption AES-256-CBC | office.encryption.notRecognised=the hash function \
             SHAKE999 | password"
        );
        assert!(of("CAMELLIA", "256", "SHA512").starts_with(
            "contentEncryption Unknown (cipher CAMELLIA of an Office file) | keyDerivation SHA-512"
        ));
        let odd = part("AES", "256", "XYZ", "SHA512");
        let odd = described(&odd, &password("100000", &odd));
        assert_eq!(
            told(&odd),
            "contentEncryption AES-256 | keyDerivation SHA-512 | integrity HMAC-SHA-512 | \
             office.encryption.notRecognised=the chaining mode ChainingModeXYZ | password"
        );
        for (cipher, bits, hash) in [("AES", "256", "SHAKE999"), ("CAMELLIA", "256", "SHA512")] {
            let part = part(cipher, bits, "CBC", hash);
            let found = scan("a.docx", &file(&described(&part, &password("9999", &part))));
            assert_eq!(rules(found), ["review/not-identified"], "{cipher} {hash}");
        }
        assert_eq!(
            rules(scan("a.docx", &file(&odd))),
            ["review/not-identified"]
        );
    }

    #[test]
    fn a_certificate_that_opens_the_file_is_named_with_its_key() {
        let part = part("AES", "256", "CBC", "SHA512");
        let base64 = |der: &[u8]| base64::engine::general_purpose::STANDARD.encode(der);
        let one = base64(&certificate_with(&[]));
        let ways = |more: &str| password("100000", &part) + more;
        let xml = described(&part, &ways(&for_key_of(&one)));
        assert_eq!(
            told(&xml),
            "contentEncryption AES-256-CBC | keyDerivation SHA-512 | integrity HMAC-SHA-512 | \
             keyEncryption EC-P-256 | office.encryption.certificates=1 | password and certificates"
        );
        let found = scan("a.docx", &file(&xml));
        let certificate = found
            .assets
            .iter()
            .find(|a| matches!(a.kind, AssetKind::Certificate(_)))
            .unwrap();
        let document = document(&found);
        let named =
            |r: &&crate::model::Relation| r.from == document.bom_ref && r.to == certificate.bom_ref;
        assert_eq!(found.relations.iter().filter(named).count(), 1);
        assert!(rules(found).contains(&"quantum/harvest-now-decrypt-later"));
        // The same certificate twice, lines in its text, and one that is none.
        let twice = for_key_of(&one).repeat(2);
        assert!(told(&described(&part, &ways(&twice))).contains("certificates=2"));
        let (start, end) = one.split_at(64);
        let folded = for_key_of(&format!("{start}\r\n  {end}"));
        assert!(told(&described(&part, &ways(&folded))).contains(" | keyEncryption EC-P-256 | "));
        for none in ["", "AAAA", &one[..one.len() / 2]] {
            assert_eq!(
                told(&described(&part, &ways(&for_key_of(none)))),
                "contentEncryption AES-256-CBC | keyDerivation SHA-512 | integrity HMAC-SHA-512 | \
                 office.encryption.certificates=1 | read.reason=a certificate that opens the file \
                 was not read | password and certificates"
            );
        }
        // Without a password, which no program should write.
        assert!(told(&described(&part, &for_key_of(&one))).ends_with(" | certificates"));
        // A way that another maker has defined.
        let own =
            "<keyEncryptor uri=\"http://vendor.example/token\"><v:key a=\"1\"/></keyEncryptor>";
        assert_eq!(
            told(&described(&part, &ways(own))),
            "contentEncryption AES-256-CBC | keyDerivation SHA-512 | integrity HMAC-SHA-512 | \
             office.encryption.notRecognised=the way to its key http://vendor.example/token | \
             password"
        );
        let many = described(&part, &password("100000", &part).repeat(100));
        assert!(told(&many).contains("only the first 64 ways to its key were read"));
    }

    #[test]
    fn an_unusual_way_to_write_the_xml_changes_nothing() {
        let xml = usual();
        for other in [
            xml.replace(" keyBits", "\r\n\t\tkeyBits")
                .replace("/>", "\n/>"),
            xml.replace('"', "'"),
            xml.replace("=\"256\"", " = \" 256 \""),
            xml.replace("<p:", "<pw:").replace("xmlns:p", "xmlns:pw"),
            // Without the address of the kind, which the schema leaves open.
            xml.replace("uri=", "x="),
            xml.replace("<keyData", "<e:keyData")
                .replace("<encryption ", "<e:encryption ")
                .replace("</encryption>", "</e:encryption>"),
            format!("\u{feff}{xml}"),
            // A comment is no part of it, whatever it says.
            xml.replace(
                "<keyData",
                "<!-- <keyData cipherAlgorithm=\"3DES\" hashAlgorithm=\"MD5\"/> --><keyData",
            ),
        ] {
            assert_ne!(other, xml);
            assert_eq!(told(&other), USUAL, "{other}");
        }
        // The text that stands behind it in the file does not belong to it.
        let mut beside = compound(&[START, xml.as_bytes(), b"<\0\0\0M\0i\0"].concat());
        beside.extend([0x5A; 700]);
        assert_eq!(names(&scan("a.docx", &beside)).len(), 4);
    }

    #[test]
    fn what_the_description_leaves_out_is_said() {
        let xml = usual();
        let reason = |xml: &str| {
            let told = told(xml);
            let (_, rest) = told.split_once("read.reason=").unwrap_or(("", "nothing"));
            rest.split(" | ").next().unwrap().to_string()
        };
        for (from, to, why) in [
            (
                " keyBits=\"256\"",
                "",
                "the file does not state its keyBits",
            ),
            (
                "\"256\"",
                "\"many\"",
                "the keyBits of the file is not a number",
            ),
            (
                "hashAlgorithm=\"SHA512\"",
                "",
                "the file does not state its hashAlgorithm",
            ),
            (
                "spinCount=\"100000\"",
                "",
                "the file does not state its spinCount",
            ),
            (
                "\"100000\"",
                "\"-1\"",
                "the spinCount of the file is not a number",
            ),
            (
                " cipherChaining=\"ChainingModeCBC\"",
                "",
                "the file does not state its cipherChaining",
            ),
        ] {
            let changed = xml.replace(from, to);
            assert_ne!(changed, xml, "{from}");
            assert_eq!(reason(&changed), why, "{from}");
        }
        let part = part("AES", "256", "CBC", "SHA512");
        assert_eq!(
            told(&described(&part, "")),
            "contentEncryption AES-256-CBC | integrity HMAC-SHA-512 | read.reason=the way to its \
             key was not read | not read"
        );
        // The check against changes should be there, and need not.
        let (before, behind) = xml.split_once("<dataIntegrity").unwrap();
        let (_, behind) = behind.split_once("/>").unwrap();
        let open = format!("{before}{behind}");
        assert_eq!(
            told(&open),
            "contentEncryption AES-256-CBC | keyDerivation SHA-512 | integrity=none | password"
        );
        assert_eq!(rules(scan("a.docx", &file(&open))), ["weak/no-integrity"]);
    }

    #[test]
    fn a_file_that_is_cut_off_or_holds_two_descriptions_is_not_guessed_at() {
        let xml = usual();
        let whole = file(&xml);
        let end = 1024 + START.len() + xml.len();
        for length in 1024..whole.len() {
            let found = scan("a.docx", &whole[..length]);
            if length < end {
                assert!(found.is_empty(), "{length}");
            } else {
                assert_eq!(names(&found).len(), 4, "{length}");
            }
        }
        // A value or an element that stands there twice.
        for twice in [
            xml.replace("keyBits=\"256\"", "keyBits=\"256\" keyBits=\"128\""),
            xml.replace("<dataIntegrity", "<keyData keyBits=\"128\"/><dataIntegrity"),
            xml.replace("</keyEncryptors>", ""),
        ] {
            assert_ne!(twice, xml);
            assert!(scan("a.docx", &file(&twice)).is_empty(), "{twice}");
        }
        // The same description twice is one, and two that differ are not read.
        let two = |other: &str| {
            let mut both = file(&xml);
            both.extend([START, other.as_bytes(), &[0; 100]].concat());
            scan("a.docx", &both)
        };
        assert_eq!(names(&two(&xml)).len(), 4);
        let found = two(&xml.replace("SHA512", "SHA1"));
        assert_eq!(names(&found), ["Office file with a password: a.docx"]);
        assert_eq!(
            document(&found).properties["read.reason"],
            "the file holds more than one description of its encryption"
        );
        assert_eq!(rules(found), ["review/not-identified"]);
    }
}
