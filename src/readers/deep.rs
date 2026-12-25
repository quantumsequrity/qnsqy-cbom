//! Certificates and keys inside binary files: the deep scan.
//!
//! A program, a firmware image or a database can hold a certificate or a
//! key somewhere in its bytes: a pinned certificate, a public key that
//! checks an update, a private key that was built in. No reader for a file
//! format finds those. With `--deep`, this reader searches the binary files
//! in which nothing else was found for the two forms such an object has:
//! PEM text, and DER.
//!
//! The object has to lie there in one piece. In a capture of network
//! traffic a certificate is mostly split over several packets, and such a
//! certificate is not found.
//!
//! DER has no marker. A place is a candidate when it starts like a SEQUENCE
//! whose length fits the file and goes on like a certificate, a public key
//! or a private key. A candidate counts only when the reader for that
//! structure reads it in full, so bytes that merely start like one, and a
//! structure that is damaged, are not reported. The bytes of a key also have
//! to look like one: libraries hold the first bytes of such structures as
//! constants, and what stands behind those is no key.
//!
//! The deep scan reads every binary file whole, up to the file size limit,
//! which makes a scan much slower. It is off unless asked for.

use super::{derfile, keys, pemfile, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{AssetKind, Basis, Found, Occurrence};
use crate::parse::ber::tag;
use crate::parse::looks_like_text;
use crate::parse::pem::find;

/// What this reader looks for.
pub const ABOUT: &str =
    "With --deep: certificates and keys that lie in one piece inside binary files \
     (programs, firmware, databases), as PEM text or as DER";

/// The most finds in one file.
const MAX_FINDS: usize = 1_000;
/// The most places in one file at which a structure is tried.
const MAX_ATTEMPTS: usize = 500_000;
/// The longest PEM block taken out of a binary file.
const MAX_PEM_BLOCK: usize = 64 * 1024;
/// The smallest DER structure looked for, in bytes: a public key of 32
/// bytes in its `SubjectPublicKeyInfo` is 44.
const MIN_DER: usize = 40;

/// How the content of a structure that is looked for starts.
const INNER_STARTS: &[&[u8]] = &[
    // A SEQUENCE in a SEQUENCE: a certificate, a certificate request, a
    // revocation list, a public key with long parameters.
    &[0x30, 0x82],
    &[0x30, 0x81],
    // A public key: RSA, then the keys of RFC 8410 (Ed25519, X25519, Ed448,
    // X448).
    &[
        0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01,
    ],
    &[0x30, 0x05, 0x06, 0x03, 0x2B, 0x65],
    // A private key: PKCS #8, then RSA and DSA as OpenSSL writes them.
    &[0x02, 0x01, 0x00, 0x30],
    &[0x02, 0x01, 0x01, 0x30],
    &[0x02, 0x01, 0x00, 0x02],
];
/// How a SEC 1 private key of an elliptic curve starts.
const SEC1_START: &[u8] = &[0x02, 0x01, 0x01, 0x04];
/// The identifier of an elliptic-curve public key (1.2.840.10045.2.1), which
/// stands two bytes into the content of its `SubjectPublicKeyInfo`.
const EC_PUBLIC_KEY: &[u8] = &[0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01];
/// The identifier of password-based encryption, PBES2 (1.2.840.113549.1.5.13),
/// which stands two bytes into the content of an encrypted private key.
const PBES2: &[u8] = &[
    0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x05, 0x0D,
];

/// The length of a structure that may start here, and whether it starts
/// like a SEC 1 key: a SEQUENCE whose length fits what is left of the file
/// and whose content starts like one of the structures looked for.
fn candidate(rest: &[u8]) -> Option<(usize, bool)> {
    let (header, total) = match *rest.get(1)? {
        short @ 0..=0x7F => (2usize, 2 + usize::from(short)),
        0x81 => {
            let length = rest.get(2).copied().filter(|n| *n >= 0x80)?;
            (3, 3 + usize::from(length))
        }
        0x82 => {
            let length = usize::from(*rest.get(2)?) << 8 | usize::from(*rest.get(3)?);
            if length < 0x100 {
                return None;
            }
            (4, 4 + length)
        }
        0x83 => {
            let b = rest.get(2..5)?;
            let length = b.iter().fold(0usize, |n, &v| n * 256 + usize::from(v));
            if length < 65536 {
                return None;
            }
            (5, 5 + length)
        }
        _ => return None,
    };
    if total < MIN_DER {
        return None;
    }
    let inner = rest.get(header..total)?;
    if inner.starts_with(SEC1_START) {
        return Some((total, true));
    }
    let known = INNER_STARTS.iter().any(|start| inner.starts_with(start))
        || (inner.first() == Some(&0x30)
            && (inner.get(2..11) == Some(EC_PUBLIC_KEY) || inner.get(2..13) == Some(PBES2)));
    let registered = || {
        if inner.first() != Some(&0x30) {
            return None;
        }
        let (seq, _) = crate::parse::ber::parse(inner, 4)?;
        let id = crate::parse::ber::algorithm_identifier(&seq)?;
        crate::knowledge::oids::meaning(&id.oid)
    };
    (known || registered().is_some()).then_some((total, false))
}

/// The identifier of HSS and LMS keys (RFC 9708). Their first bytes are
/// numbers of parameter sets, which the reader for them checks.
const HSS_LMS: &str = "1.2.840.113549.1.9.16.3.17";

/// How many different values the bytes of a key have at least. A key is made
/// at random: 32 random bytes with less than 23 different values, or 57 with
/// less than 41, come about three times in a million.
fn least_different(length: usize) -> usize {
    match length {
        0..=64 => (5 * length).div_ceil(7),
        65..=255 => 46 + (length - 64) * 82 / 192,
        _ => 128,
    }
}

/// Whether the bytes of the key in this structure can be a key. Programs that
/// write keys hold the first bytes of such a structure as a constant and put
/// them in front of a key later. What stands behind the constant in the file
/// has the length that it states, and is no key. For the kinds of keys that
/// every value is valid for, only the look of the bytes tells the two apart.
fn holds_a_key(der: &[u8], depth: u32) -> bool {
    let Some(mut members) = crate::parse::ber::sequence(der, depth) else {
        return true;
    };
    let mut longest: &[u8] = &[];
    while let Some(member) = members.next() {
        let string = member.is(tag::OCTET_STRING) || member.is(tag::BIT_STRING);
        if string && member.content.len() > longest.len() {
            longest = member.content;
        }
        let identifier = crate::parse::ber::algorithm_identifier(&member);
        if identifier.is_some_and(|id| id.oid == HSS_LMS) {
            return true;
        }
    }
    if longest.is_empty() {
        return true;
    }
    let mut seen = [false; 256];
    for byte in longest {
        if let Some(seen) = seen.get_mut(usize::from(*byte)) {
            *seen = true;
        }
    }
    seen.iter().filter(|seen| **seen).count() >= least_different(longest.len())
}

/// Say on every asset added since `before` that the deep scan found it.
fn mark(out: &mut Found, before: usize) {
    for asset in out.assets.iter_mut().skip(before) {
        asset
            .properties
            .entry("found.by".to_string())
            .or_insert_with(|| "deep scan".to_string());
    }
}

/// Try one candidate. Returns whether it was a structure this tool reads.
fn structure(
    der: &[u8],
    sec1: bool,
    rel: &str,
    offset: usize,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    let occurrence = Occurrence::at(rel)
        .offset(u64::try_from(offset).unwrap_or(0))
        .context("inside the file (deep scan)".to_string());
    let before = out.assets.len();
    let read = if sec1 {
        // An elliptic-curve private key counts only when it names its curve:
        // without that, the shape is too plain to trust in a binary file.
        match keys::read_sec1_private(der, cx.limits.der_max_depth) {
            Some(facts)
                if facts.basis == Basis::Read && holds_a_key(der, cx.limits.der_max_depth) =>
            {
                keys::emit_private_key(
                    out,
                    &facts,
                    "SEC1 (DER)",
                    keys::KeyProtection::Clear,
                    der,
                    &occurrence,
                );
                true
            }
            _ => false,
        }
    } else {
        let relations = out.relations.len();
        let known = derfile::structure(der, "", cx, &occurrence, out);
        // In its own file, a key whose inner parts cannot be read is still
        // reported, as a key of its family. Inside a binary file that is
        // not enough: a find counts when it is a certificate, which the
        // certificate parser has read whole, or when every key in it was
        // read exactly.
        let added = out.assets.get(before..).unwrap_or(&[]);
        let certificate = added
            .iter()
            .any(|a| matches!(a.kind, AssetKind::Certificate(_)));
        let exact = added
            .iter()
            .all(|a| matches!(a.kind, AssetKind::Algorithm(_)) || a.basis == Basis::Read);
        let kept = certificate || (exact && holds_a_key(der, cx.limits.der_max_depth));
        if known && !kept {
            out.assets.truncate(before);
            out.relations.truncate(relations);
            false
        } else {
            known
        }
    };
    if read {
        mark(out, before);
    }
    read
}

/// Read one PEM block that stands in a binary file. Returns its length when
/// something was found in it.
fn pem_block(
    rest: &[u8],
    rel: &str,
    offset: usize,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> Result<Option<usize>> {
    let window = rest.get(..MAX_PEM_BLOCK.min(rest.len())).unwrap_or(rest);
    let Some(end) = find(window, b"-----END ") else {
        return Ok(None);
    };
    // The END line closes with five dashes after its label.
    let label_at = end + 9;
    let after = window.get(label_at..).unwrap_or(&[]);
    let Some(close) = find(after.get(..after.len().min(80)).unwrap_or(after), b"-----") else {
        return Ok(None);
    };
    let length = label_at + close + 5;
    let Some(block) = window.get(..length) else {
        return Ok(None);
    };
    if !looks_like_text(block) {
        return Ok(None);
    }
    let mut text = block.to_vec();
    text.push(b'\n');
    let name = format!("{rel}!/embedded-pem-at-{offset}");
    let mut sub = FileView::from_bytes(&name, text, cx.limits);
    let before = out.assets.len();
    pemfile::read(&mut sub, cx, out)?;
    if out.assets.len() == before {
        return Ok(None);
    }
    mark(out, before);
    Ok(Some(length))
}

/// Read one file. Does nothing unless the deep scan was asked for, and
/// nothing in a file in which another reader found something.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    // The certificate databases of NSS hold their certificates as DER. They
    // are few and small, so they are searched in every scan.
    let certificates = matches!(view.name(), "cert9.db" | "cert8.db" | "cert7.db");
    if !(cx.limits.deep || certificates) || !out.assets.is_empty() {
        return Ok(());
    }
    // A script with an archive or a program behind it starts as text.
    let starts_as_text = looks_like_text(view.head());
    if starts_as_text && view.size() <= u64::try_from(view.head().len()).unwrap_or(0) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        // Asked to search this file, and it is too large to: said so.
        out.partly_read = true;
        return Ok(());
    };
    if starts_as_text && !data.contains(&0) && std::str::from_utf8(data).is_ok() {
        return Ok(());
    }
    let mut index = 0usize;
    let mut finds = 0usize;
    let mut attempts = 0usize;
    while let Some(step) = data
        .get(index..)
        .and_then(|rest| rest.iter().position(|b| matches!(*b, 0x30 | b'-')))
    {
        index += step;
        let rest = data.get(index..).unwrap_or(&[]);
        let length = if rest.starts_with(b"-----BEGIN ") {
            attempts += 1;
            pem_block(rest, &rel, index, cx, out)?
        } else if let Some((total, sec1)) = candidate(rest) {
            attempts += 1;
            let der = rest.get(..total).unwrap_or(&[]);
            structure(der, sec1, &rel, index, cx, out).then_some(total)
        } else {
            None
        };
        match length {
            Some(length) => {
                finds += 1;
                index += length.max(1);
            }
            None => index += 1,
        }
        if finds >= MAX_FINDS || attempts >= MAX_ATTEMPTS {
            out.partly_read = true;
            break;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::{AlgorithmSpec, AssetKind, Curve, Family, MaterialType};
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine;

    fn scan_with(deep: bool, name: &str, bytes: &[u8]) -> Found {
        let limits = Limits {
            deep,
            ..Limits::default()
        };
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    /// Filler in the place of a key: no key, but as different as its bytes.
    fn like_a_key(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 167 + i / 256 + 13) as u8).collect()
    }

    /// Bytes of a binary file that are no structure.
    fn filler(len: usize) -> Vec<u8> {
        (0..len).map(|i| (i * 31 + 7) as u8 | 0x80).collect()
    }

    /// The `SubjectPublicKeyInfo` of an RSA key made of filler bytes.
    fn rsa_public_key() -> Vec<u8> {
        let mut n = like_a_key(256);
        n[0] = 0xC3;
        n[255] = 0x01;
        keys::rsa_from_magnitudes(&n, &[1, 0, 1])
            .unwrap()
            .spki
            .unwrap()
    }

    /// The `SubjectPublicKeyInfo` of an Ed25519 key made of filler bytes.
    fn ed25519_public_key() -> Vec<u8> {
        keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            "1.3.101.112",
            &like_a_key(32),
        )
        .spki
        .unwrap()
    }

    /// A PKCS #8 structure for Ed25519 around filler bytes: no key.
    fn ed25519_private_key() -> Vec<u8> {
        let mut der = vec![
            0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04, 0x22,
            0x04, 0x20,
        ];
        der.extend(like_a_key(32));
        der
    }

    fn kinds(found: &Found, kind: MaterialType) -> usize {
        found
            .assets
            .iter()
            .filter(|a| matches!(&a.kind, AssetKind::Material(m) if m.kind == kind))
            .count()
    }

    #[test]
    fn known_identifiers_are_candidates_without_a_fixed_byte_prefix() {
        use crate::parse::derw;
        for (oid, size) in [
            ("2.16.840.1.101.3.4.4.2", 1184),
            ("1.2.840.113549.1.9.16.3.17", 60),
        ] {
            let alg = derw::sequence(&[&derw::oid(oid).unwrap()]);
            let mut public = like_a_key(size);
            if size == 60 {
                for (word, value) in public.as_chunks_mut::<4>().0.iter_mut().zip([1u32, 5, 4]) {
                    word.copy_from_slice(&value.to_be_bytes());
                }
            }
            let spki = derw::sequence(&[&alg, &derw::bit_string(&public)]);
            assert!(candidate(&spki).is_some(), "{oid}");
            let mut file = vec![0; 20];
            file.extend(spki);
            assert!(!scan_with(true, "firmware.bin", &file).is_empty(), "{oid}");
        }
    }

    #[test]
    fn keys_inside_a_binary_file_are_found_with_their_place() {
        let mut file = filler(3000);
        let first = file.len();
        file.extend(rsa_public_key());
        file.extend(filler(500));
        let second = file.len();
        file.extend(ed25519_private_key());
        file.extend(filler(100));
        let found = scan_with(true, "firmware.bin", &file);
        assert_eq!(kinds(&found, MaterialType::PrivateKey), 1);
        // The RSA key, and the public half of the private key.
        assert!(found.assets.iter().any(|a| a.name.contains("RSA-2048")));
        assert!(found.assets.iter().any(|a| a.name.contains("Ed25519")));
        let offsets: Vec<u64> = found
            .assets
            .iter()
            .flat_map(|a| a.occurrences.iter())
            .filter_map(|o| o.offset)
            .collect();
        assert!(offsets.contains(&(first as u64)), "{offsets:?}");
        assert!(offsets.contains(&(second as u64)), "{offsets:?}");
        assert!(found
            .assets
            .iter()
            .all(|a| a.properties["found.by"] == "deep scan"));
        assert!(!found.partly_read);
    }

    #[test]
    fn a_pem_block_inside_a_binary_file_is_read() {
        let mut file = filler(700);
        let at = file.len();
        file.extend(
            format!(
                "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
                STANDARD.encode(ed25519_public_key())
            )
            .as_bytes(),
        );
        file.extend(filler(300));
        let found = scan_with(true, "app.exe", &file);
        let key = found
            .assets
            .iter()
            .find(|a| a.name.ends_with("public key"))
            .unwrap();
        assert_eq!(
            key.occurrences[0].location,
            format!("app.exe!/embedded-pem-at-{at}")
        );
        assert_eq!(key.properties["found.by"], "deep scan");
    }

    #[test]
    fn nothing_is_searched_without_the_option_or_where_another_reader_found_something() {
        let mut file = filler(100);
        file.extend(rsa_public_key());
        assert!(scan_with(false, "a.bin", &file).is_empty());
        // Text files are read by the other readers.
        let text = format!("key: {}\n", STANDARD.encode(rsa_public_key()));
        assert!(scan_with(true, "a.txt", text.as_bytes()).is_empty());
    }

    #[test]
    fn bytes_that_only_start_like_a_structure_are_not_reported() {
        // The start of a public key, then filler.
        let mut cut = filler(64);
        cut.extend(&rsa_public_key()[..40]);
        cut.extend(filler(400));
        assert!(scan_with(true, "a.bin", &cut).is_empty());
        // A structure that says it is longer than the file.
        let mut short = filler(64);
        short.extend(&rsa_public_key()[..200]);
        assert!(scan_with(true, "b.bin", &short).is_empty());
        // The shape of an elliptic-curve private key with no curve named.
        let mut plain = filler(64);
        plain.extend([0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x21]);
        plain.extend([0x5Au8; 33]);
        plain.extend(filler(64));
        assert!(scan_with(true, "c.bin", &plain).is_empty());
        // Dashes and the digit zero, which the search stops at.
        let mut noise = filler(64);
        noise.extend(b"-----BEGIN nothing that ends, 0000 and 0\x82\x01\x0A0\x82");
        noise.extend(filler(300));
        assert!(scan_with(true, "d.bin", &noise).is_empty());
    }

    #[test]
    fn a_candidate_is_a_sequence_that_fits_and_starts_like_a_known_structure() {
        let key = rsa_public_key();
        assert_eq!(candidate(&key), Some((key.len(), false)));
        assert_eq!(candidate(&key[..key.len() - 1]), None);
        let private = ed25519_private_key();
        assert_eq!(candidate(&private), Some((private.len(), false)));
        // A SEQUENCE of two integers: a signature, which is not looked for.
        let mut signature = vec![0x30, 0x44, 0x02, 0x20];
        signature.extend([0x11u8; 32]);
        signature.extend([0x02, 0x20]);
        signature.extend([0x22u8; 32]);
        assert_eq!(candidate(&signature), None);
        // A length written in more bytes than it needs is not DER.
        assert_eq!(candidate(&[0x30, 0x81, 0x30, 0x30, 0x82]), None);
    }

    #[test]
    fn a_binary_file_that_starts_as_a_long_text_is_searched() {
        let mut bytes = b"#!/bin/sh\necho unpacking\n".repeat(4_000);
        let text = bytes.clone();
        bytes.extend(filler(4_096));
        bytes.extend(rsa_public_key());
        bytes.extend(filler(64));
        let found = scan_with(true, "install.run", &bytes);
        assert_eq!(kinds(&found, MaterialType::PublicKey), 1);
        assert!(scan_with(false, "install.run", &bytes).assets.is_empty());
        assert!(scan_with(true, "install.sh", &text).assets.is_empty());
    }

    #[test]
    fn the_first_bytes_of_a_key_in_a_library_are_no_key() {
        // Libraries hold these constants and put them in front of a key that
        // they write. In the file something else stands behind them: the
        // next constant, texts, zero bytes.
        let headers: [(&str, &[u8], usize); 6] = [
            (
                "Ed25519 private key",
                &[
                    0x30, 0x2E, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x70, 0x04,
                    0x22, 0x04, 0x20,
                ],
                32,
            ),
            (
                "x448 private key",
                &[
                    0x30, 0x46, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6F, 0x04,
                    0x3A, 0x04, 0x38,
                ],
                56,
            ),
            (
                "Ed448 public key",
                &[
                    0x30, 0x43, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x71, 0x03, 0x3A, 0x00,
                ],
                57,
            ),
            (
                "x25519 public key",
                &[
                    0x30, 0x2A, 0x30, 0x05, 0x06, 0x03, 0x2B, 0x65, 0x6E, 0x03, 0x21, 0x00,
                ],
                32,
            ),
            (
                "ML-DSA-87 public key",
                &[
                    0x30, 0x82, 0x0A, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                    0x03, 0x04, 0x03, 0x13, 0x03, 0x82, 0x0A, 0x21, 0x00,
                ],
                2592,
            ),
            (
                "ML-KEM-1024 public key",
                &[
                    0x30, 0x82, 0x06, 0x32, 0x30, 0x0B, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65,
                    0x03, 0x04, 0x04, 0x03, 0x03, 0x82, 0x06, 0x21, 0x00,
                ],
                1568,
            ),
        ];
        let table: Vec<u8> = headers.iter().flat_map(|(_, h, _)| h.to_vec()).collect();
        let behind: [(&str, Vec<u8>); 4] = [
            ("the next constants", table.repeat(40)),
            ("zero bytes", vec![0; 4000]),
            (
                "text",
                b"the key could not be written: no memory left\0".repeat(90),
            ),
            (
                "numbers of four bytes",
                (0u32..1000).flat_map(|n| (n * 16).to_le_bytes()).collect(),
            ),
        ];
        for (name, header, length) in headers {
            for (what, bytes) in &behind {
                let mut file = filler(200);
                file.extend(header);
                file.extend(bytes);
                file.extend(filler(100));
                let found = scan_with(true, "lib.so", &file);
                assert!(found.is_empty(), "{name} before {what}: {:?}", found.assets);
            }
            // The same constant before the bytes of a key is a key.
            let mut file = filler(200);
            file.extend(header);
            file.extend(like_a_key(length));
            file.extend(filler(100));
            let found = scan_with(true, "app", &file);
            assert!(
                found.assets.iter().any(|a| a.name == name),
                "{name}: {:?}",
                found.assets
            );
        }
    }

    #[test]
    fn random_bytes_look_like_a_key() {
        // A plain generator of numbers, so that the test is the same each time.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state >> 32) as u8
        };
        for length in [32usize, 48, 56, 57, 64, 114, 133, 256, 897, 1184, 2592] {
            for _ in 0..400 {
                let key: Vec<u8> = (0..length).map(|_| next()).collect();
                let mut seen = key.clone();
                seen.sort_unstable();
                seen.dedup();
                assert!(
                    seen.len() >= least_different(length),
                    "{length}: {}",
                    seen.len()
                );
            }
        }
    }
}
