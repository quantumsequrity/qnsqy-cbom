//! Binary ASN.1 files: certificates, requests, revocation lists and keys in
//! DER, one structure after another.

use super::keys;
use super::{ocsp, pemfile, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{AlgorithmSpec, Asset, Basis, Family, Found, Occurrence};
use crate::parse::ber::{self, tag};

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "Binary ASN.1 (DER and BER) files: X.509 certificates, certificate \
     requests, revocation lists, requests and responses of OCSP, PKCS#8 and encrypted PKCS#8 \
     keys, PKCS#1 and SEC1 keys, public keys, parameters of Diffie-Hellman (PKCS#3 and X9.42)";

/// Extensions that say a file is meant to hold a key or a certificate. A file
/// with one of these that cannot be read is recorded as not read.
const KEY_EXTENSIONS: &[&str] = &[
    "der", "cer", "crt", "key", "p8", "pk8", "pkcs8", "spki", "csr", "crl", "cert",
];

/// Extensions that say a file is meant to hold parameters of Diffie-Hellman.
const PARAMETER_EXTENSIONS: &[&str] = &["dh", "dhp", "dhparam", "dhparams"];

/// The most structures read from one file.
const MAX_STRUCTURES: usize = 1000;

/// Read a binary ASN.1 file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    // Every structure this reader knows is a SEQUENCE.
    if head.first() != Some(&0x30) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let ext = view.ext().to_string();
    let known_extension =
        KEY_EXTENSIONS.contains(&ext.as_str()) || PARAMETER_EXTENSIONS.contains(&ext.as_str());
    let depth = cx.limits.der_max_depth;
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        if known_extension {
            out.partly_read = true;
        }
        return Ok(());
    };
    let data = zeroize::Zeroizing::new(data.to_vec());
    let mut rest: &[u8] = &data;
    let mut index = 0usize;
    let mut read_any = false;
    while !rest.is_empty() && index < MAX_STRUCTURES {
        let Some((element, after)) = ber::parse(rest, depth) else {
            break;
        };
        if !element.is(tag::SEQUENCE) {
            break;
        }
        let offset = u64::try_from(data.len() - rest.len()).unwrap_or(0);
        let occurrence = Occurrence::at(&rel)
            .offset(offset)
            .context(format!("DER structure {}", index + 1));
        if !structure(element.raw, &ext, cx, &occurrence, out) {
            break;
        }
        read_any = true;
        index += 1;
        rest = after;
    }
    // Zero bytes and a line end that a tool or a transfer added are padding.
    if read_any && rest.iter().any(|b| *b != 0 && !b.is_ascii_whitespace()) {
        out.partly_read = true;
    }
    // An answer of OCSP is known by its start alone.
    if !read_any && ocsp::starts_an_answer(&data, depth) {
        out.partly_read = true;
    }
    // CMS messages and keystores are read by their own readers, which run
    // before this one: a file they understood is not "not recognised".
    if !read_any && known_extension && out.assets.is_empty() {
        // A file named like a key or certificate whose content is none of
        // the structures this tool reads: said so, not guessed.
        let spec = AlgorithmSpec::unknown("ASN.1 structure not recognised");
        let asset = Asset::algorithm(spec, Basis::Assumed, Occurrence::at(&rel))
            .with("read", "false")
            .with(
                "read.reason",
                "the file has a key or certificate extension, but its content is not a \
                 structure this tool reads",
            );
        out.add(asset);
    }
    Ok(())
}

/// Read one structure. Returns whether it was one this reader knows.
pub(crate) fn structure(
    der: &[u8],
    ext: &str,
    cx: &Ctx<'_>,
    occurrence: &Occurrence,
    out: &mut Found,
) -> bool {
    let depth = cx.limits.der_max_depth;
    if x509::certificate(der, "X.509 (DER)", ext, cx.now_unix, depth, occurrence, out).is_some() {
        return true;
    }
    if x509::revocation_list(der, cx.now_unix, depth, occurrence, out).is_some() {
        return true;
    }
    if x509::request(der, depth, occurrence, out).is_some() {
        return true;
    }
    if ocsp::read(der, cx, occurrence, out) {
        return true;
    }
    if let Some(facts) = keys::read_pkcs8(der, depth) {
        keys::emit_private_key(
            out,
            &facts,
            "PKCS#8 (DER)",
            keys::KeyProtection::Clear,
            der,
            occurrence,
        );
        return true;
    }
    if let Some(protection) = keys::read_encrypted_pkcs8(der, depth) {
        keys::emit_encrypted_private_key(
            out,
            None,
            "PKCS#8 encrypted (DER)",
            &protection,
            der,
            occurrence,
        );
        return true;
    }
    if let Some(facts) = keys::read_spki(der, depth) {
        keys::emit_public_key(out, &facts, "SubjectPublicKeyInfo (DER)", occurrence);
        return true;
    }
    if let Some(facts) = keys::read_pkcs1_private(der, depth) {
        keys::emit_private_key(
            out,
            &facts,
            "PKCS#1 (DER)",
            keys::KeyProtection::Clear,
            der,
            occurrence,
        );
        return true;
    }
    if let Some(facts) = keys::read_sec1_private(der, depth) {
        keys::emit_private_key(
            out,
            &facts,
            "SEC1 (DER)",
            keys::KeyProtection::Clear,
            der,
            occurrence,
        );
        return true;
    }
    if let Some(facts) = keys::read_dsa_private(der, depth) {
        keys::emit_private_key(
            out,
            &facts,
            "OpenSSL DSA (DER)",
            keys::KeyProtection::Clear,
            der,
            occurrence,
        );
        return true;
    }
    // Parameters of Diffie-Hellman are two or more integers without a name.
    // They come before the RSA key: the prime tells the two apart.
    // To see it takes a while, so it is done for the first structure of a
    // file and not for a thousand of them.
    let of_a_key = matches!(ext, "der" | "key" | "pub");
    let may_test = occurrence.offset.is_none_or(|at| at == 0);
    let any_prime = may_test && (of_a_key || PARAMETER_EXTENSIONS.contains(&ext));
    if let Some((p, q)) = keys::bare_dh_parameters(der, depth, any_prime) {
        let known = keys::known_dh_group(der, depth);
        out.add(pemfile::field_parameters(
            Family::Dh,
            p,
            q,
            known,
            occurrence,
        ));
        return true;
    }
    // An RSAPublicKey is two integers and nothing else: checked last, and
    // only for files that are named as keys, because the shape is too plain
    // to trust on its own.
    if of_a_key {
        if let Some(facts) = keys::bare_rsa_public(der, depth, may_test) {
            keys::emit_public_key(out, &facts, "PKCS#1 (DER)", occurrence);
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{modp::sample, strength::SUBGROUP_BITS};
    use crate::parse::derw;

    const NOT_READ: &str = "Unknown (ASN.1 structure not recognised)";

    fn found_in(name: &str, bytes: &[u8]) -> Found {
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    /// The same body in PEM, by the reader of PEM.
    fn found_in_pem(label: &str, der: &[u8]) -> Found {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let text = format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n");
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes("p.pem", text.into_bytes(), &limits);
        let mut out = Found::new();
        pemfile::read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn int(magnitude: &[u8]) -> Vec<u8> {
        let mut content = magnitude.to_vec();
        if content.first().is_some_and(|b| b & 0x80 != 0) {
            content.insert(0, 0);
        }
        derw::element(0x02, &content)
    }

    /// 2^bits - 1, a prime for 521, 1279 and 2203.
    fn ones(bits: usize) -> Vec<u8> {
        let mut bytes = vec![0xff; bits.div_ceil(8)];
        bytes[0] = 0xff >> (bytes.len() * 8 - bits);
        bytes
    }

    fn strength_of(found: Found) -> (Option<u64>, Vec<String>) {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let rules = inv.findings.iter().map(|f| f.rule.to_string()).collect();
        let spec = inv.assets().find_map(|a| match &a.kind {
            crate::model::AssetKind::Algorithm(algorithm) => {
                let order = a.properties.get(SUBGROUP_BITS).and_then(|q| q.parse().ok());
                Some(match order {
                    Some(q) => crate::knowledge::strength::in_a_subgroup(&algorithm.spec, q),
                    None => crate::knowledge::strength::classical_bits(&algorithm.spec),
                })
            }
            _ => None,
        });
        (spec.flatten().map(u64::from), rules)
    }

    /// The label in PEM, the name, the body, the size of q and the strength.
    type Case<'a> = (&'a str, String, Vec<u8>, Option<&'a str>, Option<u64>);

    #[test]
    fn dh_parameters_in_der_and_in_pem_give_the_same_answer() {
        const OLD: &str = "DH PARAMETERS";
        const X942: &str = "X9.42 DH PARAMETERS";
        let mut cases: Vec<Case<'_>> = Vec::new();
        for ((set, numbers), q_bits) in sample::GROUPS.into_iter().zip(["160", "224", "256"]) {
            let [p, g, q] = numbers.map(|hex| int(&sample::bytes(hex)));
            let name = format!("FFDH-{set}");
            let changed = format!("{name}-prime-only");
            let two = int(&[2]);
            let length = int(&[0x00, 0xe0]);
            let seed = derw::sequence(&[&derw::bit_string(&[0x33; 20]), &int(&[7])]);
            for (label, name, body, q) in [
                (OLD, &name, vec![&p, &g], None),
                (OLD, &name, vec![&p, &g, &length], None),
                (X942, &name, vec![&p, &g, &q], Some(q_bits)),
                (X942, &name, vec![&p, &g, &q, &two, &seed], Some(q_bits)),
                (X942, &name, vec![&p, &g, &q, &seed], Some(q_bits)),
                (OLD, &changed, vec![&p, &two], None),
                (X942, &changed, vec![&p, &two, &q], Some(q_bits)),
            ] {
                let body: Vec<&[u8]> = body.into_iter().map(Vec::as_slice).collect();
                cases.push((label, name.clone(), derw::sequence(&body), q, None));
            }
        }
        let safe = int(&sample::bytes(sample::MODP1024));
        for (g, name) in [(2, "FFDH-modp1024"), (5, "FFDH-1024")] {
            let der = derw::sequence(&[&safe, &int(&[g])]);
            cases.push((OLD, name.to_string(), der, None, Some(80)));
        }
        // Primes that are no known group, with the generators of OpenSSL.
        for g in [2, 3, 5] {
            let der = derw::sequence(&[&int(&ones(2203)), &int(&[g])]);
            cases.push((OLD, "FFDH-2203".to_string(), der, None, Some(112)));
        }
        for (label, name, der, q, strength) in cases {
            let bare = found_in("dh.der", &der);
            let pem = found_in_pem(label, &der);
            for found in [&bare, &pem] {
                assert_eq!(found.assets.len(), 1, "{name}");
                assert!(!found.partly_read);
                let asset = &found.assets[0];
                assert_eq!(asset.name, name);
                assert_eq!(asset.basis, Basis::Read);
                assert_eq!(asset.properties["kind"], "parameters");
                assert_eq!(asset.properties.get(SUBGROUP_BITS).map(String::as_str), q);
            }
            assert_eq!(bare.assets[0].bom_ref, pem.assets[0].bom_ref);
            let place = &bare.assets[0].occurrences[0];
            assert_eq!(place.location, "dh.der");
            assert_eq!(place.offset, Some(0));
            let bare = strength_of(bare);
            assert_eq!(bare, strength_of(pem), "{name}");
            assert_eq!(bare.0, strength, "{name}");
            let small = name.contains("1024");
            assert_eq!(bare.1.iter().any(|r| r == "weak/key-size"), small, "{name}");
        }
    }

    #[test]
    fn a_dh_key_has_the_group_of_its_parameters() {
        let [p, g, q] = sample::GROUPS[1].1.map(|hex| int(&sample::bytes(hex)));
        let spki = |oid: &str, numbers: &[&[u8]]| {
            let algorithm = derw::sequence(&[&derw::oid(oid).unwrap(), &derw::sequence(numbers)]);
            derw::sequence(&[&algorithm, &derw::bit_string(&int(&[0x44; 255]))])
        };
        let (old, x942) = ("1.2.840.113549.1.3.1", "1.2.840.10046.2.1");
        for (der, name) in [
            (spki(old, &[&p, &g]), "FFDH-modp2048s224"),
            (
                spki(old, &[&p, &g, &int(&[0x00, 0xe0])]),
                "FFDH-modp2048s224",
            ),
            (spki(x942, &[&p, &g, &q]), "FFDH-modp2048s224"),
            (spki(old, &[&p, &int(&[2])]), "FFDH-modp2048s224-prime-only"),
            (spki(old, &[&int(&ones(2203)), &int(&[2])]), "FFDH-2203"),
        ] {
            for found in [found_in("k.der", &der), found_in_pem("PUBLIC KEY", &der)] {
                let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
                assert_eq!(names, [name, &format!("{name} public key")]);
            }
        }
    }

    #[test]
    fn numbers_that_are_no_parameters_are_not_claimed() {
        let [p, g, q] = sample::GROUPS[1].1.map(|hex| int(&sample::bytes(hex)));
        let mut product = ones(2203);
        product[20] ^= 0x10;
        let (prime, product) = (int(&ones(2203)), int(&product));
        let two = int(&[2]);
        let text = derw::element(0x0c, b"text");
        for body in [
            // No prime, or a prime with nothing, one or itself beside it.
            vec![&product, &two],
            vec![&prime],
            vec![&prime, &int(&[1])],
            vec![&prime, &prime],
            vec![&int(&ones(127)), &two],
            // Something more, something else, or the order of DSA.
            vec![&prime, &two, &text],
            vec![&p, &g, &text],
            vec![&p, &g, &int(&[0x10, 0x00])],
            vec![&p, &q, &g],
            vec![&two, &p],
        ] {
            let body: Vec<&[u8]> = body.into_iter().map(Vec::as_slice).collect();
            let der = derw::sequence(&body);
            let found = found_in("n.der", &der);
            assert_eq!(found.assets.len(), 1);
            assert_eq!(found.assets[0].name, NOT_READ);
            assert!(found_in("n.bin", &der).assets.is_empty());
        }
        // Only a known group is told in a file that is not named for keys.
        let der = derw::sequence(&[&prime, &two]);
        assert!(found_in("n.bin", &der).assets.is_empty());
        assert_eq!(found_in("n.dh", &der).assets[0].name, "FFDH-2203");
        let der = derw::sequence(&[&p, &g]);
        assert_eq!(found_in("n.bin", &der).assets[0].name, "FFDH-modp2048s224");
        // An RSA key stays one, whatever its exponent.
        for e in [&[3][..], &[5], &[1, 0, 1]] {
            let found = found_in("n.der", &derw::sequence(&[&product, &int(e)]));
            assert_eq!(found.assets[1].name, "RSA-2203 public key");
        }
        // An even number is no modulus, not even beside the usual exponent.
        let mut even = ones(2048);
        *even.last_mut().unwrap() = 0xfe;
        for e in [&[7][..], &[1, 0, 1]] {
            let found = found_in("n.der", &derw::sequence(&[&int(&even), &int(e)]));
            assert_eq!(found.assets.len(), 1);
            assert_eq!(found.assets[0].name, NOT_READ);
        }
    }

    #[test]
    fn a_signature_of_ecdsa_is_no_key_and_no_parameters() {
        // r and s of P-256, P-384 and P-521, with s odd and the smaller one.
        let of = |bits: usize, last: u8| {
            let mut bytes = ones(bits);
            *bytes.last_mut().unwrap() = last;
            int(&bytes)
        };
        for body in [
            [of(256, 0x7d), of(255, 0x31)],
            [of(160, 0x7d), of(158, 0x31)],
            [of(384, 0x7d), of(384, 0x31)],
            [of(521, 0x7d), of(520, 0x31)],
            // The first number is a prime.
            [int(&ones(521)), of(520, 0x31)],
        ] {
            let der = derw::sequence(&[&body[0], &body[1]]);
            for name in ["sig.der", "sig.key", "sig.dh"] {
                let found = found_in(name, &der);
                assert_eq!(found.assets.len(), 1, "{name}");
                assert_eq!(found.assets[0].name, NOT_READ, "{name}");
            }
            assert!(found_in("sig.bin", &der).assets.is_empty());
        }
        // Small keys and small parameters stay what they are.
        for (n, e, name) in [
            (of(512, 0x7d), int(&[3]), "RSA-512 public key"),
            (of(256, 0x7d), int(&[1, 0, 1]), "RSA-256 public key"),
            (of(1024, 0x7d), of(1000, 0x31), "RSA-1024 public key"),
            (int(&ones(521)), int(&[2]), "FFDH-521"),
        ] {
            let found = found_in("k.der", &derw::sequence(&[&n, &e]));
            assert_eq!(found.assets.last().unwrap().name, name);
        }
    }

    #[test]
    fn a_file_of_parameters_cut_off_or_with_more_behind_it_says_so() {
        let [p, g, q] = sample::GROUPS[1].1.map(|hex| int(&sample::bytes(hex)));
        for der in [derw::sequence(&[&p, &g]), derw::sequence(&[&p, &g, &q])] {
            for at in 1..der.len() {
                let found = found_in("dh.der", &der[..at]);
                assert_eq!(found.assets.len(), 1, "{at}");
                assert_eq!(found.assets[0].name, NOT_READ);
            }
            for (behind, partly) in [(&b"\0\0\n"[..], false), (b"more", true), (b"\x30", true)] {
                let found = found_in("dh.der", &[&der, behind].concat());
                assert_eq!(found.assets.len(), 1);
                assert_eq!(found.assets[0].name, "FFDH-modp2048s224");
                assert_eq!(found.partly_read, partly);
            }
        }
    }
}
