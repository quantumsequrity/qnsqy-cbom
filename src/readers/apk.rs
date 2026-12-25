//! The signature of an Android app (APK) from scheme v2 on. It stands in a
//! block of its own in front of the directory of the ZIP archive, and not in
//! a file of the archive as the signature of a JAR does.
//!
//! Of each signer the certificates are read and the numbers of the signature
//! algorithms. Whether a signature is right is not checked.
//!
//! Sources, read on 22 December 2026: Android Open Source Project, APK
//! Signature Scheme v2, v3 and v3.1 (the block, the numbers of v2 and v3 and
//! of the algorithms), and the constants of `apksig` (the number of v3.1,
//! those of the source stamp and of filling, and the algorithms whose digest
//! serves fs-verity).

use super::{keys, x509, Ctx};
use crate::archive::zip_directory;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::names;
use crate::model::{
    Asset, AssetKind, Basis, Found, Function, MaterialAsset, MaterialType, Occurrence, Related,
};

pub(super) const ABOUT: &str =
    "Signatures of Android apps (APK) of scheme v2, v3 and v3.1: certificates and algorithms";

const MAGIC: &[u8] = b"APK Sig Block 42";
/// The number that fills a block up to a whole page and says nothing.
const FILLING: u32 = 0x4272_6577;
/// Larger blocks do not come from the tools that sign apps.
const MOST_BLOCK: u64 = 16 * 1024 * 1024;
const MOST_PAIRS: usize = 1_000;
const MOST_SIGNERS: usize = 100;
const MOST_CERTIFICATES: usize = 100;

/// The schemes that are read, by the number of their block.
const SCHEMES: &[(u32, &str)] = &[
    (0x7109_871a, "v2"),
    (0xf053_68c0, "v3"),
    (0x1b93_ad61, "v3.1"),
];
/// The signature algorithms by their numbers.
const ALGORITHMS: &[(u32, &str)] = &[
    (0x0101, "RSASSA-PSS-SHA-256"),
    (0x0102, "RSASSA-PSS-SHA-512"),
    (0x0103, "SHA256withRSA"),
    (0x0104, "SHA512withRSA"),
    (0x0201, "SHA256withECDSA"),
    (0x0202, "SHA512withECDSA"),
    (0x0301, "SHA256withDSA"),
    (0x0421, "SHA256withRSA"),
    (0x0423, "SHA256withECDSA"),
    (0x0425, "SHA256withDSA"),
];

/// Numbers and lists of the block, the least significant byte first.
struct Rest<'a>(&'a [u8]);

impl<'a> Rest<'a> {
    fn take(&mut self, len: usize) -> Option<&'a [u8]> {
        let (taken, rest) = self.0.split_at_checked(len)?;
        self.0 = rest;
        Some(taken)
    }

    fn u32(&mut self) -> Option<u32> {
        self.take(4)?.try_into().ok().map(u32::from_le_bytes)
    }

    fn u64(&mut self) -> Option<u64> {
        self.take(8)?.try_into().ok().map(u64::from_le_bytes)
    }

    /// A piece with its length in front.
    fn list(&mut self) -> Option<Rest<'a>> {
        let len = usize::try_from(self.u32()?).ok()?;
        self.take(len).map(Rest)
    }
}

/// What a signer states: the certificates, and the numbers of the algorithms.
#[derive(Debug, Default, PartialEq, Eq)]
struct Signer<'a> {
    certificates: Vec<&'a [u8]>,
    algorithms: Vec<u32>,
}

fn signer<'a>(mut content: Rest<'a>, scheme: &str) -> Option<Signer<'a>> {
    let mut out = Signer::default();
    let mut signed = content.list()?;
    // The digests of the app stand first. Their algorithms are those of the
    // signatures below.
    signed.list()?;
    let mut certificates = signed.list()?;
    while !certificates.0.is_empty() {
        if out.certificates.len() >= MOST_CERTIFICATES {
            return None;
        }
        out.certificates.push(certificates.list()?.0);
    }
    if scheme != "v2" {
        // The oldest and the newest release of Android that it is for.
        content.take(8)?;
    }
    let mut signatures = content.list()?;
    while !signatures.0.is_empty() {
        let number = signatures.list()?.u32()?;
        if !out.algorithms.contains(&number) {
            out.algorithms.push(number);
        }
        if out.algorithms.len() > 32 {
            return None;
        }
    }
    (!out.certificates.is_empty() && !out.algorithms.is_empty()).then_some(out)
}

/// Report one signer. `false` when something of it could not be read.
fn report(
    signer: &Signer<'_>,
    scheme: &str,
    number: usize,
    place: &Occurrence,
    cx: &Ctx<'_>,
    out: &mut Found,
) -> bool {
    let mut whole = true;
    let mut certificates = Vec::new();
    for der in &signer.certificates {
        let depth = cx.limits.der_max_depth;
        match x509::certificate(der, "X.509 (DER)", "", cx.now_unix, depth, place, out) {
            Some(reference) => certificates.push(reference),
            None => whole = false,
        }
    }
    for algorithm in &signer.algorithms {
        let known = ALGORITHMS
            .iter()
            .find(|(id, _)| id == algorithm)
            .and_then(|(_, name)| names::parse(name));
        let Some(spec) = known else {
            whole = false;
            continue;
        };
        let reference =
            keys::emit_algorithm(out, &spec, Basis::Read, place, &[Function::Sign], None);
        let mut material = MaterialAsset::new(MaterialType::Signature);
        material.format = Some(format!("APK Signature Scheme {scheme}"));
        material.algorithm = Some(reference.clone());
        material.related.push(Related::new("algorithm", &reference));
        // The first certificate is the one of the key that signs.
        if let Some(own) = certificates.first() {
            material.related.push(Related::new("certificate", own));
        }
        let id = keys::public_id(
            format!(
                "apk {scheme} signer {number} {algorithm} at {}",
                place.location
            )
            .as_bytes(),
        );
        let bom_ref = format!("crypto/signature/{id}");
        out.add(
            Asset::new(
                bom_ref.clone(),
                format!("APK signature, scheme {scheme} ({})", spec.name()),
                AssetKind::Material(Box::new(material)),
                Basis::Read,
                place.clone(),
            )
            .with("kind", "signature")
            .with("apk.scheme", scheme)
            .with("apk.signer", number.to_string()),
        );
        out.uses(&bom_ref, &reference);
        if let Some(own) = certificates.first() {
            out.uses(&bom_ref, own);
        }
    }
    whole
}

/// Read the pairs of a block. `false` when a part of it was not read.
fn block(pairs: &[u8], start: u64, rel: &str, cx: &Ctx<'_>, out: &mut Found) -> bool {
    let mut rest = Rest(pairs);
    let mut whole = true;
    for _ in 0..MOST_PAIRS {
        if rest.0.is_empty() {
            return whole;
        }
        let at = pairs.len() - rest.0.len();
        let Some(mut pair) = rest
            .u64()
            .and_then(|len| rest.take(usize::try_from(len).ok()?))
            .map(Rest)
        else {
            return false;
        };
        let Some(id) = pair.u32() else {
            return false;
        };
        let Some((_, scheme)) = SCHEMES.iter().find(|(known, _)| *known == id) else {
            // The source stamp, the list of dependencies and others.
            whole &= id == FILLING;
            continue;
        };
        let place = Occurrence::at(rel)
            .offset(start.saturating_add(at as u64))
            .context(format!("APK Signature Scheme {scheme}"));
        let Some(mut signers) = pair.list() else {
            whole = false;
            continue;
        };
        let mut number = 0usize;
        while !signers.0.is_empty() {
            number += 1;
            let read = (number <= MOST_SIGNERS)
                .then(|| signers.list())
                .flatten()
                .and_then(|content| signer(content, scheme));
            let Some(read) = read else {
                whole = false;
                break;
            };
            whole &= report(&read, scheme, number, &place, cx, out);
        }
        whole &= number > 0;
    }
    whole && rest.0.is_empty()
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !matches!(view.ext(), "apk" | "apex") || !view.head().starts_with(b"PK\x03\x04") {
        return Ok(());
    }
    let Some(directory) = zip_directory(view)? else {
        return Ok(());
    };
    // The length without itself, and the mark, right before the directory.
    let Some(tail_at) = directory.offset.checked_sub(24) else {
        return Ok(());
    };
    let tail = view.read_at(tail_at, 24)?;
    if tail.get(8..) != Some(MAGIC) {
        return Ok(());
    }
    let length = Rest(&tail).u64().unwrap_or(0);
    // The same length stands in front too.
    let start = length
        .checked_add(8)
        .filter(|_| (24..=MOST_BLOCK).contains(&length))
        .and_then(|all| directory.offset.checked_sub(all));
    let Some(start) = start else {
        out.partly_read = true;
        return Ok(());
    };
    let bytes = view.read_at(start, usize::try_from(length - 16).unwrap_or(0))?;
    let mut rest = Rest(&bytes);
    let same = rest.u64() == Some(length);
    let rel = view.rel().to_string();
    // What is left are the pairs: they end where the second length begins.
    if !same || !block(rest.0, start + 8, &rel, cx, out) {
        out.partly_read = true;
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::Family;

    fn long(bytes: &[u8]) -> Vec<u8> {
        [
            &u32::try_from(bytes.len()).unwrap().to_le_bytes()[..],
            bytes,
        ]
        .concat()
    }

    fn one_signer(scheme: u32, algorithm: u32, certificate: &[u8]) -> Vec<u8> {
        let id = algorithm.to_le_bytes();
        let digest = long(&long(&[&id[..], &long(&[7; 32])].concat()));
        let signed = long(&[digest, long(&long(certificate)), long(&[])].concat());
        let range: &[u8] = if scheme == 0x7109_871a { &[] } else { &[0; 8] };
        let signature = long(&long(&[&id[..], &long(&[9; 64])].concat()));
        let content = [&signed, range, &signature, &long(&[5; 40])].concat();
        pair(scheme, &long(&long(&content)))
    }

    fn pair(id: u32, value: &[u8]) -> Vec<u8> {
        let length = (value.len() as u64 + 4).to_le_bytes();
        [&length[..], &id.to_le_bytes(), value].concat()
    }

    /// An app with a block in front of the directory of its archive.
    fn app(pairs: &[u8]) -> Vec<u8> {
        let zip = crate::archive::testing::zip_deflated(&[("a.txt", b"nothing")]);
        let directory = zip.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
        let length = (pairs.len() as u64 + 24).to_le_bytes();
        let block = [&length[..], pairs, &length, MAGIC].concat();
        let mut out = [&zip[..directory], &block, &zip[directory..]].concat();
        // The end record says where the directory begins.
        let end = out.len() - 6;
        let place = u32::try_from(directory + block.len()).unwrap();
        out[end..end + 4].copy_from_slice(&place.to_le_bytes());
        out
    }

    /// An app that is signed by schemes v2 and v3, for the tests with damaged
    /// input.
    pub(crate) fn example() -> Vec<u8> {
        let der = crate::readers::x509::tests::certificate_with(&[]);
        let pairs = [
            one_signer(0x7109_871a, 0x0103, &der),
            one_signer(0xf053_68c0, 0x0201, &der),
        ];
        app(&pairs.concat())
    }

    fn scan(name: &str, bytes: Vec<u8>) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes, &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let (found, error) = crate::readers::read_file(&mut view, &cx);
        assert!(error.is_none(), "{error:?}");
        found
    }

    fn names(found: &Found) -> Vec<&str> {
        found.assets.iter().map(|a| a.name.as_str()).collect()
    }

    #[test]
    fn every_algorithm_of_the_table_is_known() {
        for (id, name) in ALGORITHMS {
            let spec = names::parse(name).unwrap();
            assert!(
                matches!(spec.family, Family::Rsa | Family::Ecdsa | Family::Dsa),
                "{id:#x} {name}: {spec:?}"
            );
            assert!(spec.digest.is_some(), "{name}");
        }
    }

    #[test]
    fn the_signer_of_each_scheme_is_read() {
        let der = crate::readers::x509::tests::certificate_with(&[]);
        for (scheme, name) in SCHEMES {
            let found = scan("a.apk", app(&one_signer(*scheme, 0x0201, &der)));
            assert!(!found.partly_read, "{name}");
            let certificates = found.assets.iter();
            let certificates = certificates.filter(|a| matches!(a.kind, AssetKind::Certificate(_)));
            assert_eq!(certificates.count(), 1, "{name}");
            let wanted = format!("APK signature, scheme {name} (");
            assert!(names(&found).iter().any(|n| n.starts_with(&wanted)));
            // What the signature names is also what it depends on.
            let id = |wanted: &str| {
                let asset = found.assets.iter().find(|a| a.bom_ref.starts_with(wanted));
                asset.unwrap().bom_ref.clone()
            };
            let (signature, certificate) = (id("crypto/signature/"), id("crypto/certificate/"));
            let links = found.relations.iter();
            let links = links.filter(|r| r.from == signature && r.to == certificate);
            assert_eq!(links.count(), 1, "{name}");
        }
        // Filling says nothing. Two schemes in one block are both read.
        let both = [
            one_signer(0x7109_871a, 0x0103, &der),
            one_signer(0xf053_68c0, 0x0103, &der),
            pair(FILLING, &[0; 50]),
        ]
        .concat();
        let found = scan("a.apk", app(&both));
        assert!(!found.partly_read);
        let signatures = names(&found);
        let signatures = signatures.iter().filter(|n| n.starts_with("APK signature"));
        assert_eq!(signatures.count(), 2);
    }

    #[test]
    fn what_is_not_read_of_a_block_is_said() {
        let der = crate::readers::x509::tests::certificate_with(&[]);
        let good = one_signer(0x7109_871a, 0x0103, &der);
        for (what, pairs) in [
            (
                "the source stamp",
                [&good[..], &pair(0x6dff_800d, &[1; 9])].concat(),
            ),
            ("a new algorithm", one_signer(0x7109_871a, 0x0999, &der)),
            ("no certificate", one_signer(0x7109_871a, 0x0103, &[1; 20])),
            ("no signer", pair(0x7109_871a, &long(&[]))),
            ("a length that is too long", pair(0x7109_871a, &[0xFF; 8])),
            ("a cut pair", good[..good.len() - 5].to_vec()),
        ] {
            assert!(scan("a.apk", app(&pairs)).partly_read, "{what}");
        }
        // The two lengths differ, or the length goes beyond the file.
        let whole = app(&good);
        let mark = whole.windows(16).position(|w| w == MAGIC).unwrap();
        for value in [0u64, 23, 25, 1 << 40, u64::MAX] {
            let mut bad = whole.clone();
            bad[mark - 8..mark].copy_from_slice(&value.to_le_bytes());
            assert!(scan("a.apk", bad).partly_read, "{value}");
        }
        // An app without the block, and another file with one.
        let zip = crate::archive::testing::zip_deflated(&[("a.txt", b"nothing")]);
        let found = scan("a.apk", zip);
        assert!(found.assets.is_empty() && !found.partly_read);
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] ^= 0xFF;
            scan("a.apk", app(&bad));
        }
    }
}
