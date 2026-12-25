//! PEM blocks in any text file: certificates, requests, revocation lists,
//! keys in every usual encoding, parameters, and blocks that other readers
//! own (OpenPGP armor, OpenSSH keys, CMS).

use super::forbidden::{self, Forbidden, Refused};
use super::keys::{self, KeyProtection};
use super::{byname, cms, derfile, unread as other_texts, withheld, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::strength::SUBGROUP_BITS;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, CertificateAsset, Curve, Family, Fingerprint, Found,
    MaterialAsset, MaterialType, Occurrence, Protection,
};
use crate::parse::pem::{self, PemBlock};
use crate::parse::{ber, looks_like_text, sha256_hex};

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "PEM blocks in any text file: X.509 certificates, certificate requests, \
     revocation lists, private and public keys (PKCS#8, encrypted PKCS#8, PKCS#1, SEC1, DSA), \
     parameters of Diffie-Hellman (PKCS#3 and X9.42), DSA and elliptic curves; a block under \
     another label by its form (time stamps, OCSP, messages), or it is said not to be read";

/// Why a key under a label that is not one of the standard ones is not read:
/// this reader does not know the format of its body, whatever algorithm the
/// label names.
const KEY_FORMAT_NOT_READ: &str = "the key is in a format this tool does not read";

/// The reason of a private key block that decoded and is no key structure.
const KEY_NOT_READ: &str = "the key structure could not be read";

/// Why a block under another label is not read.
const LABEL_NOT_KNOWN: &str = "this tool does not know what stands under this label";

/// Why a key under the old OpenSSL encryption is not read: its body is the
/// key encrypted, so only the label names the type of the key.
pub(super) const ENCRYPTED_NOT_READ: &str =
    "the key is encrypted, and only its label names its type";

/// Read every PEM block of a text file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let ext = view.ext().to_string();
    let whole = view.full(cx.limits.max_file_bytes)?;
    let (text, cut): (Vec<u8>, bool) = match whole {
        Some(bytes) => {
            if !pem::may_contain(bytes) {
                return Ok(());
            }
            (bytes.to_vec(), false)
        }
        // A text file over the size limit: only its head is searched.
        None => {
            let head = view.head();
            if !pem::may_contain(head) {
                return Ok(());
            }
            (head.to_vec(), true)
        }
    };
    let text = zeroize::Zeroizing::new(text);
    let scan = pem::scan(&text, cx.limits);
    out.partly_read |= scan.partly_read || cut;
    let told = scan.blocks.iter().any(|block| block.stands_in.is_some())
        && tells_of_keys(&rel, view.head());
    let marked = forbidden::marked_objects(&text);
    let mut not_trusted = Forbidden::default();
    for (index, block) in scan.blocks.iter().enumerate() {
        // The cleartext framework has no END marker of its own. The next
        // armored block contains the signature (RFC 9580, section 7).
        if block.label == "PGP SIGNED MESSAGE"
            && scan
                .blocks
                .get(index + 1)
                .is_some_and(|next| next.label == "PGP SIGNATURE")
        {
            continue;
        }
        let refused = if block.label == "TRUSTED CERTIFICATE" && block.decoded {
            forbidden::trust_settings(&block.data, cx.limits.der_max_depth)
        } else {
            Refused::No
        };
        let occurrence = Occurrence::at(&rel).line(block.line).context(format!(
            "PEM block {}: {}{}",
            index + 1,
            withheld::label(&block.label),
            if refused == Refused::ForSomeUses {
                ", not trusted for some uses"
            } else {
                ""
            }
        ));
        let said_by = if refused == Refused::ForAll {
            Some("trust settings")
        } else {
            let is_marked = marked.iter().any(|lines| lines.contains(&block.line));
            is_marked.then_some("x-distrusted")
        };
        if let Some(said_by) = said_by {
            let mut found = Found::new();
            out.swap_counts(&mut found);
            read_block(block, &ext, cx, &occurrence, &mut found);
            out.swap_counts(&mut found);
            not_trusted.take(&mut found, said_by);
            out.absorb(found);
            continue;
        }
        let Some(standing) = block.stands_in else {
            read_block(block, &ext, cx, &occurrence, out);
            continue;
        };
        // A key with something beside it is a key: what can be read is read
        // first, and only what cannot be is a placeholder.
        let mut found = Found::new();
        out.swap_counts(&mut found);
        read_block(block, &ext, cx, &occurrence, &mut found);
        out.swap_counts(&mut found);
        if !nothing_read(block, &found) {
            out.absorb(found);
        } else if !told {
            out.add(placeholder(block, standing, occurrence));
        }
    }
    not_trusted.report(&rel, out);
    Ok(())
}

/// Whether a block gave nothing but the word that it was not read. The entry
/// for the algorithm that the label of a key names says nothing by itself.
/// The body of a key under the old encryption is never read: there only the
/// header fields were.
fn nothing_read(block: &PemBlock, found: &Found) -> bool {
    let not_read = |a: &&Asset| a.properties.get("read").is_some_and(|v| v == "false");
    let is_algorithm = |a: &&Asset| matches!(a.kind, AssetKind::Algorithm(_));
    let things = || found.assets.iter().filter(|a| !is_algorithm(a));
    if things().next().is_none() {
        // Parameters, and a block whose label names no kind of key.
        return !found.assets.is_empty() && found.assets.iter().all(|a| not_read(&a));
    }
    legacy_encrypted(block) || things().all(|a| not_read(&a))
}

/// Whether a file tells of keys and is not meant to hold one: a document, a
/// text, program code or a script. A placeholder in it is an example, or a key
/// is put in its place when the program runs. A file that is named like a key
/// is meant to hold one, wherever it stands.
fn tells_of_keys(rel: &str, head: &[u8]) -> bool {
    // A text that was decoded from a value of a file, or found in a program.
    let (file, in_a_program) = match rel.rsplit_once("!/embedded-pem-") {
        Some((file, number)) => (file, number.starts_with("at-")),
        None => (rel, false),
    };
    let name = file.rsplit(['/', '\\']).next().unwrap_or(file);
    let ending = name.rsplit_once('.').map_or("", |(_, ending)| ending);
    if byname::is_named_like_a_key(name, ending) {
        return false;
    }
    in_a_program
        || ["txt", "text", "log"]
            .iter()
            .any(|text| ending.eq_ignore_ascii_case(text))
        || other_texts::tells_of_settings(file, head)
}

/// The entry for a block in a file that is meant to hold a key, in which
/// something stands in the place of the key. It was read, and it is no key.
fn placeholder(block: &PemBlock, standing: &str, occurrence: Occurrence) -> Asset {
    let id = keys::public_id(format!("placeholder {} {standing}", block.label).as_bytes());
    Asset::new(
        format!("crypto/placeholder/{id}"),
        format!("Placeholder for {}", withheld::label(&block.label)),
        AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::Other))),
        Basis::Read,
        occurrence,
    )
    .with("kind", "placeholder")
    .with("placeholder.reason", standing)
    .described(
        "A PEM block without a key: something stands in its place, as in an example or in a \
         template that was not filled in.",
    )
}

/// Whether a block's body is encrypted the old OpenSSL way (`Proc-Type:
/// 4,ENCRYPTED`).
fn legacy_encrypted(block: &PemBlock) -> bool {
    block
        .header("proc-type")
        .is_some_and(|v| v.to_ascii_uppercase().contains("ENCRYPTED"))
}

/// Whether more stands in a block than the one structure that its label names:
/// zero bytes and a line end are padding. OpenSSL writes what a certificate is
/// trusted for behind it, under a label of its own.
fn text_behind(der: &[u8], label: &str, depth: u32) -> bool {
    let known = if label == "TRUSTED CERTIFICATE" { 2 } else { 1 };
    let mut rest = der;
    for _ in 0..known {
        let Some((_, after)) = ber::parse(rest, depth) else {
            break;
        };
        rest = after;
    }
    rest.len() < der.len() && rest.iter().any(|b| *b != 0 && !b.is_ascii_whitespace())
}

fn read_block(block: &PemBlock, ext: &str, cx: &Ctx<'_>, occurrence: &Occurrence, out: &mut Found) {
    let depth = cx.limits.der_max_depth;
    let label = block.label.as_str();
    if let Some(reason) = block.not_read {
        // The text of the block was not put together: nothing is read from
        // it, whatever its label says.
        unread(block, occurrence, out, reason);
        return;
    }
    // Blocks owned by other readers.
    if label.starts_with("PGP ") {
        super::openpgp::armored_block(block, occurrence, cx, out);
        return;
    }
    if label == "OPENSSH PRIVATE KEY" {
        super::ssh::openssh_private_key(block, occurrence, out);
        return;
    }
    if label == "AGE ENCRYPTED FILE" {
        super::age::armored_block(block, occurrence, out);
        return;
    }
    if label == "SSH SIGNATURE" {
        if !super::ssh::signature(block, cx.now_unix, occurrence, out) {
            unread(
                block,
                occurrence,
                out,
                "the SSH signature could not be read",
            );
        }
        return;
    }
    if label.starts_with("OPENVPN ") && shared_key_of_openvpn(block, occurrence, out) {
        return;
    }
    let before = out.assets.len();
    read_structure(block, ext, cx, occurrence, out);
    // What stands in a block behind the structure that was read is read by
    // nobody. A block that was not read is said as such, and the body of an
    // encrypted key is no structure.
    let given = out.assets.get(before..).unwrap_or(&[]);
    let not_read = |a: &Asset| a.properties.get("read").is_some_and(|v| v == "false");
    let something_read = !given.iter().all(not_read);
    if !given.is_empty() && !given.iter().any(not_read) && text_behind(&block.data, label, depth) {
        out.partly_read = true;
    }
    if something_read {
        // The search for bare structures comes to the text of this block too.
        if let Some(mark) = keys::structure_mark(&block.data) {
            out.mark_read(mark);
        }
    }
}

/// The key that the two sides of an OpenVPN tunnel share, as `openvpn --genkey`
/// writes it: `struct key` of `crypto.h` has 128 bytes, a static key is one or
/// two of them in hexadecimal digits (`read_key_file` in `crypto.c`), and the
/// key of a client for `--tls-crypt-v2` is two of them in front of the same
/// ones wrapped for the server (`tls_crypt.c`). False when the block is none.
fn shared_key_of_openvpn(block: &PemBlock, occurrence: &Occurrence, out: &mut Found) -> bool {
    // The digits were decoded as Base64: four of them stand in three bytes.
    let is_hex = || {
        block.data.as_chunks::<3>().0.iter().all(|three| {
            let bits = three.iter().fold(0u32, |bits, b| bits << 8 | u32::from(*b));
            [18, 12, 6, 0]
                .iter()
                .all(|at| matches!(bits >> at & 63, 0..=5 | 26..=31 | 52..=61))
        })
    };
    let bits = match (block.label.as_str(), block.data.len()) {
        ("OPENVPN STATIC KEY V1", 192) if is_hex() => 1024,
        ("OPENVPN STATIC KEY V1", 384) if is_hex() => 2048,
        ("OPENVPN TLS-CRYPT-V2 SERVER KEY", 128) => 1024,
        ("OPENVPN TLS-CRYPT-V2 CLIENT KEY", 257..=1280) => 2048,
        _ => return false,
    };
    let mut material = MaterialAsset::new(MaterialType::SecretKey);
    material.format = Some("OpenVPN".to_string());
    material.size_bits = Some(bits);
    material.secured_by = Some(Protection {
        mechanism: "None".to_string(),
        algorithm: None,
    });
    let (place, mark) = keys::secret_ref(out, "secret-key", occurrence, &block.data);
    out.add(
        Asset::new(
            place,
            format!("{bits}-bit secret key"),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            occurrence.clone(),
        )
        .holding_secret(mark)
        .with("kind", "secret-key")
        .with("protection", "none")
        .described(
            "A key that the two sides of an OpenVPN tunnel share. The keys of its cipher and of \
             its hash function are parts of it.",
        ),
    );
    true
}

/// Read the structure of a block whose text was put together.
fn read_structure(
    block: &PemBlock,
    ext: &str,
    cx: &Ctx<'_>,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let depth = cx.limits.der_max_depth;
    let label = block.label.as_str();
    if matches!(label, "PKCS7" | "CMS" | "PKCS #7 SIGNED DATA") {
        if !block.decoded || !cms::content_info(&block.data, "CMS (PEM)", occurrence, cx, out) {
            unread(
                block,
                occurrence,
                out,
                "the CMS structure could not be read",
            );
        }
        return;
    }
    if !block.decoded {
        unread(block, occurrence, out, "the block is not valid base64");
        return;
    }
    let der: &[u8] = &block.data;
    match label {
        "CERTIFICATE" | "X509 CERTIFICATE" | "X.509 CERTIFICATE" | "TRUSTED CERTIFICATE" => {
            if x509::certificate(der, "X.509 (PEM)", ext, cx.now_unix, depth, occurrence, out)
                .is_none()
            {
                unread_certificate(der, ext, occurrence, out);
            }
        }
        "CERTIFICATE REQUEST" | "NEW CERTIFICATE REQUEST" => {
            if x509::request(der, depth, occurrence, out).is_none() {
                unread(
                    block,
                    occurrence,
                    out,
                    "the certificate request could not be read",
                );
            }
        }
        "X509 CRL" => {
            if x509::revocation_list(der, cx.now_unix, depth, occurrence, out).is_none() {
                unread(
                    block,
                    occurrence,
                    out,
                    "the revocation list could not be read",
                );
            }
        }
        "PUBLIC KEY" => match keys::read_spki(der, depth) {
            Some(facts) => {
                keys::emit_public_key(out, &facts, "SubjectPublicKeyInfo (PEM)", occurrence);
            }
            None => unread(block, occurrence, out, "the public key could not be read"),
        },
        "RSA PUBLIC KEY" => match keys::read_pkcs1_public(der, depth) {
            Some(facts) => {
                keys::emit_public_key(out, &facts, "PKCS#1 (PEM)", occurrence);
            }
            None => unread(
                block,
                occurrence,
                out,
                "the RSA public key could not be read",
            ),
        },
        "PRIVATE KEY" | "ANY PRIVATE KEY" => match keys::read_pkcs8(der, depth) {
            Some(facts) => {
                keys::emit_private_key(
                    out,
                    &facts,
                    "PKCS#8 (PEM)",
                    KeyProtection::Clear,
                    der,
                    occurrence,
                );
            }
            None => unread(block, occurrence, out, KEY_NOT_READ),
        },
        "ENCRYPTED PRIVATE KEY" => match keys::read_encrypted_pkcs8(der, depth) {
            Some(protection) => {
                keys::emit_encrypted_private_key(
                    out,
                    None,
                    "PKCS#8 encrypted (PEM)",
                    &protection,
                    der,
                    occurrence,
                );
            }
            None => unread(block, occurrence, out, KEY_NOT_READ),
        },
        "RSA PRIVATE KEY" | "EC PRIVATE KEY" | "DSA PRIVATE KEY" => {
            // Traditional labels from AWS-LC include/openssl/pem.h:36-40
            // (aws-lc-sys 0.40.0). They give no size or curve.
            let (family, format) = match label {
                "RSA PRIVATE KEY" => (Family::Rsa, "PKCS#1 (PEM)"),
                "EC PRIVATE KEY" => (Family::Ec, "SEC1 (PEM)"),
                _ => (Family::Dsa, "OpenSSL DSA (PEM)"),
            };
            if legacy_encrypted(block) {
                // The body is the key encrypted: it cannot be parsed, and only
                // the label names the type of the key. The protection is read
                // from the headers.
                let protection = keys::read_dek_info(block.header("dek-info").unwrap_or(""));
                let mut facts = keys::bare_facts(AlgorithmSpec::new(family), Basis::FamilyOnly);
                if block.header("dek-info").is_some() {
                    facts
                        .notes
                        .push(("key.familyFromLabel".into(), "true".into()));
                }
                facts.notes.push(("read".to_string(), "false".to_string()));
                facts
                    .notes
                    .push(("read.reason".to_string(), ENCRYPTED_NOT_READ.to_string()));
                keys::emit_private_key(
                    out,
                    &facts,
                    &format!("{format}, legacy encryption"),
                    KeyProtection::Password(&protection),
                    der,
                    occurrence,
                );
                return;
            }
            let facts = match family {
                Family::Rsa => keys::read_pkcs1_private(der, depth),
                Family::Ec => keys::read_sec1_private(der, depth),
                _ => keys::read_dsa_private(der, depth),
            };
            match facts {
                Some(facts) => {
                    keys::emit_private_key(
                        out,
                        &facts,
                        format,
                        KeyProtection::Clear,
                        der,
                        occurrence,
                    );
                }
                None => unread_private(block, family, occurrence, out),
            }
        }
        "DH PARAMETERS" | "X9.42 DH PARAMETERS" | "DSA PARAMETERS" => {
            let family = if label == "DSA PARAMETERS" {
                Family::Dsa
            } else {
                Family::Dh
            };
            // Under the label of X9.42 a file may hold the older form, which
            // has the prime alone.
            let old = || keys::read_dh_parameters(der, depth).map(|p| (p, None));
            let sizes = match label {
                "DSA PARAMETERS" => {
                    keys::read_dsa_parameters(der, depth).map(|(p, q)| (p, Some(q)))
                }
                "X9.42 DH PARAMETERS" => keys::read_x942_parameters(der, depth)
                    .map(|(p, q)| (p, Some(q)))
                    .or_else(old),
                _ => old(),
            };
            match sizes {
                Some((p, q)) => {
                    let known = (family == Family::Dh)
                        .then(|| keys::known_dh_group(der, depth))
                        .flatten();
                    out.add(field_parameters(family, p, q, known, occurrence))
                }
                None => {
                    unread(block, occurrence, out, "the parameters could not be read");
                    String::new()
                }
            };
        }
        "EC PARAMETERS" => match keys::read_ec_parameters(der, depth) {
            Some((spec, basis)) => {
                let asset =
                    Asset::algorithm(spec, basis, occurrence.clone()).with("kind", "parameters");
                out.add(asset);
            }
            None => unread(block, occurrence, out, "the parameters could not be read"),
        },
        _ => {
            if label.ends_with("PRIVATE KEY") || label.ends_with("PUBLIC KEY") {
                // A key under a label that is not one of the standard ones:
                // its body is in a format this reader does not know, so it
                // is not read, whatever algorithm the label names.
                unread(block, occurrence, out, KEY_FORMAT_NOT_READ);
                return;
            }
            // A label that this reader does not know (a time stamp, an
            // answer of OCSP, a label of a program's own): the form of the
            // body says what it is. What no reader knows is said
            // (attribute certificates, the session of a TLS client).
            let known = cms::content_info(der, "CMS (PEM)", occurrence, cx, out)
                || cms::time_stamp(der, occurrence, cx, out)
                || derfile::structure(der, "", cx, occurrence, out);
            if !known {
                unread(block, occurrence, out, LABEL_NOT_KNOWN);
            }
        }
    }
}

/// The entry for parameters over a finite field: the size of p, and of q
/// where it stands in the file. The size of q is that of these parameters and
/// not of every key of the same size, so such parameters have an entry of
/// their own.
pub(super) fn field_parameters(
    family: Family,
    p: u32,
    q: Option<u32>,
    known: Option<AlgorithmSpec>,
    occurrence: &Occurrence,
) -> Asset {
    let spec = known.unwrap_or_else(|| AlgorithmSpec::new(family).bits(p));
    let mut asset =
        Asset::algorithm(spec, Basis::Read, occurrence.clone()).with("kind", "parameters");
    if let Some(q) = q {
        asset.bom_ref = format!("{}-q{q}", asset.bom_ref);
        asset = asset.with(SUBGROUP_BITS, q.to_string());
    }
    asset
}

/// The algorithm a PEM label names, for labels that carry the parameter set
/// in words (`ML-DSA-65 PRIVATE KEY`, `<VENDOR> ML-KEM-768 PUBLIC KEY`,
/// `SLH-DSA-128F + ED25519 PUBLIC KEY`).
#[must_use]
pub fn algorithm_from_label(label: &str) -> Option<AlgorithmSpec> {
    let upper = label.to_ascii_uppercase();
    let words: Vec<&str> = upper
        .split(|c: char| c.is_whitespace() || c == '+')
        .filter(|w| !w.is_empty())
        .collect();
    let mut post_quantum: Option<AlgorithmSpec> = None;
    let mut classical: Option<AlgorithmSpec> = None;
    for word in &words {
        let found = match *word {
            "ML-KEM-512" | "ML-KEM-768" | "ML-KEM-1024" => {
                Some(AlgorithmSpec::new(Family::MlKem).set(*word))
            }
            "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => {
                Some(AlgorithmSpec::new(Family::MlDsa).set(*word))
            }
            w if w.starts_with("SLH-DSA") => {
                Some(AlgorithmSpec::new(Family::SlhDsa).set(slh_set(w)))
            }
            "FN-DSA-512" | "FN-DSA-1024" | "FALCON-512" | "FALCON-1024" => {
                Some(AlgorithmSpec::new(Family::Falcon).set(word.replace("FALCON", "FN-DSA")))
            }
            "HQC-128" | "HQC-192" | "HQC-256" => Some(AlgorithmSpec::new(Family::Hqc).set(*word)),
            w if w.starts_with("LMS") || w.starts_with("HSS") => {
                Some(AlgorithmSpec::new(Family::Lms).set(w.to_string()))
            }
            w if w.starts_with("XMSS") => Some(AlgorithmSpec::new(Family::Xmss).set(w.to_string())),
            w if w.starts_with("KYBER") => {
                Some(AlgorithmSpec::new(Family::Kyber).set(w.to_string()))
            }
            w if w.starts_with("DILITHIUM") => {
                Some(AlgorithmSpec::new(Family::Dilithium).set(w.to_string()))
            }
            w if w.starts_with("SPHINCS") => {
                Some(AlgorithmSpec::new(Family::SphincsPlus).set(w.to_string()))
            }
            _ => None,
        };
        if found.is_some() && post_quantum.is_none() {
            post_quantum = found;
            continue;
        }
        let other = match *word {
            "ED25519" => Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519)),
            "ED448" => Some(AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448)),
            "X25519" => Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519)),
            "X448" => Some(AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448)),
            _ => None,
        };
        if other.is_some() && classical.is_none() {
            classical = other;
        }
    }
    match (post_quantum, classical) {
        (Some(pq), Some(c)) => {
            let mut spec = AlgorithmSpec::new(Family::Hybrid);
            spec.label = Some(format!("{}+{}", pq.name(), c.name()));
            Some(spec)
        }
        (Some(pq), None) => Some(pq),
        (None, Some(c)) => Some(c),
        (None, None) => None,
    }
}

/// The registry spelling of an SLH-DSA parameter set written in a label
/// (`SLH-DSA-128F`, `SLH-DSA-SHA2-128S`, `SLH-DSA-SHAKE-256F`).
fn slh_set(word: &str) -> String {
    let rest = word.trim_start_matches("SLH-DSA").trim_start_matches('-');
    let (hash, size) = if let Some(s) = rest.strip_prefix("SHA2-") {
        ("SHA2", s)
    } else if let Some(s) = rest.strip_prefix("SHAKE-") {
        ("SHAKE", s)
    } else {
        ("", rest)
    };
    let size = size.to_ascii_lowercase();
    let valid = matches!(
        size.as_str(),
        "128s" | "128f" | "192s" | "192f" | "256s" | "256f"
    );
    match (hash, valid) {
        ("", true) => format!("SLH-DSA-{size}"),
        (h, true) => format!("SLH-DSA-{h}-{size}"),
        _ => "SLH-DSA".to_string(),
    }
}

/// A private key block whose label names one algorithm and whose body could
/// not be read: the family comes from the label. Under a label that names no
/// algorithm there is no key to report, only a block that was not read.
fn unread_private(block: &PemBlock, family: Family, occurrence: &Occurrence, out: &mut Found) {
    let mut facts = keys::bare_facts(AlgorithmSpec::new(family), Basis::FamilyOnly);
    facts.notes.push(("read".to_string(), "false".to_string()));
    facts
        .notes
        .push(("read.reason".to_string(), KEY_NOT_READ.to_string()));
    keys::emit_private_key(
        out,
        &facts,
        &format!("PEM ({})", withheld::label(&block.label)),
        KeyProtection::NotRead,
        &block.data,
        occurrence,
    );
}

/// A certificate block that could not be parsed.
fn unread_certificate(der: &[u8], ext: &str, occurrence: &Occurrence, out: &mut Found) {
    let fingerprint = sha256_hex(der);
    let bom_ref = format!(
        "crypto/certificate/{}",
        fingerprint.get(..32).unwrap_or(&fingerprint)
    );
    let cert = CertificateAsset {
        format: Some("X.509 (PEM)".to_string()),
        file_extension: if ext.is_empty() {
            None
        } else {
            Some(ext.to_string())
        },
        fingerprint: Some(Fingerprint {
            alg: "SHA-256",
            hex: fingerprint,
        }),
        ..CertificateAsset::default()
    };
    let asset = Asset::new(
        bom_ref,
        "certificate (not read)".to_string(),
        AssetKind::Certificate(Box::new(cert)),
        Basis::Assumed,
        occurrence.clone(),
    )
    .with("read", "false")
    .with("read.reason", "the certificate structure could not be read");
    out.add(asset);
}

/// A block of a known kind whose content could not be read: recorded as an
/// algorithm of unknown identity at that place, so it is not lost.
fn unread(block: &PemBlock, occurrence: &Occurrence, out: &mut Found, reason: &str) {
    let spec = AlgorithmSpec::unknown(format!(
        "PEM block {} not read",
        withheld::label(&block.label)
    ));
    let asset = Asset::algorithm(spec, Basis::Assumed, occurrence.clone())
        .with("read", "false")
        .with("read.reason", reason);
    out.add(asset);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_that_name_a_parameter_set() {
        let cases = [
            ("VENDOR ML-DSA-65 PUBLIC KEY", "ML-DSA-65"),
            ("ML-KEM-768 PRIVATE KEY", "ML-KEM-768"),
            ("VENDOR SLH-DSA-SHA2-128S PUBLIC KEY", "SLH-DSA-SHA2-128s"),
            ("VENDOR SLH-DSA-128F PUBLIC KEY", "SLH-DSA-128f"),
            ("VENDOR FN-DSA-512 PUBLIC KEY", "FN-DSA-512"),
            ("VENDOR HQC-192 PUBLIC KEY", "HQC-192"),
            ("VENDOR LMS-SHA256-H10-W2 PRIVATE KEY", "LMS-SHA256-H10-W2"),
            ("ED25519 PRIVATE KEY", "Ed25519"),
        ];
        for (label, want) in cases {
            assert_eq!(algorithm_from_label(label).unwrap().name(), want, "{label}");
        }
    }

    #[test]
    fn a_label_with_two_algorithms_is_a_hybrid() {
        let spec = algorithm_from_label("VENDOR SLH-DSA-128F + ED25519 PUBLIC KEY").unwrap();
        assert_eq!(spec.family, Family::Hybrid);
        assert_eq!(spec.name(), "SLH-DSA-128f+Ed25519");
        let spec = algorithm_from_label("VENDOR ML-KEM-768 + X25519 PUBLIC KEY").unwrap();
        assert_eq!(spec.name(), "ML-KEM-768+x25519");
    }

    /// What this reader finds in a text file.
    fn found_in(name: &str, text: &str) -> Found {
        let limits = crate::limits::Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    #[test]
    fn parameters_of_a_subgroup_have_the_sizes_of_p_and_q() {
        use crate::parse::derw;
        let number = |bits: usize| {
            let mut bytes = vec![0x91u8; bits / 8];
            bytes.insert(0, 0);
            derw::element(0x02, &bytes)
        };
        for (family, label, p, q, weak, said) in [
            ("DSA", "DSA PARAMETERS", 1024, 160, true, "1024-bit modulus"),
            (
                "DSA",
                "DSA PARAMETERS",
                2048,
                160,
                true,
                "order q has 160 bits",
            ),
            ("DSA", "DSA PARAMETERS", 2048, 224, false, ""),
            ("DSA", "DSA PARAMETERS", 3072, 256, false, ""),
            (
                "FFDH",
                "X9.42 DH PARAMETERS",
                1024,
                160,
                true,
                "1024-bit modulus",
            ),
            (
                "FFDH",
                "X9.42 DH PARAMETERS",
                2048,
                160,
                true,
                "order q has 160 bits",
            ),
            ("FFDH", "X9.42 DH PARAMETERS", 2048, 256, false, ""),
        ] {
            let g = derw::element(0x02, &vec![0x44; p / 8]);
            let der = if family == "DSA" {
                derw::sequence(&[&number(p), &number(q), &g])
            } else {
                derw::sequence(&[&number(p), &g, &number(q)])
            };
            let found = found_in("p.pem", &pem_lines(label, &der).join("\n"));
            assert_eq!(found.assets.len(), 1, "{label} {p} {q}");
            let asset = &found.assets[0];
            assert_eq!(asset.name, format!("{family}-{p}"));
            assert_eq!(asset.basis, Basis::Read);
            assert_eq!(asset.properties["kind"], "parameters");
            assert_eq!(asset.properties[SUBGROUP_BITS], q.to_string());
            assert!(!found.partly_read);
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(found);
            inv.finish();
            crate::assess::assess(&mut inv);
            let sizes: Vec<&str> = inv
                .findings
                .iter()
                .filter(|f| f.rule == "weak/key-size")
                .map(|f| f.message.as_str())
                .collect();
            assert_eq!(sizes.len(), usize::from(weak), "{label} {p} {q}: {sizes:?}");
            assert!(sizes.iter().all(|text| text.contains(said)), "{sizes:?}");
        }
        // Two sets of parameters with one modulus and two subgroups are two
        // entries: the finding on the one is not said of the other.
        let two: Vec<String> = [160, 256]
            .into_iter()
            .map(|q| {
                let g = derw::element(0x02, &[0x44; 256]);
                let der = derw::sequence(&[&number(2048), &number(q), &g]);
                pem_lines("DSA PARAMETERS", &der).join("\n")
            })
            .collect();
        let found = found_in("p.pem", &two.join("\n"));
        let refs: std::collections::BTreeSet<&str> =
            found.assets.iter().map(|a| a.bom_ref.as_str()).collect();
        assert_eq!(refs.len(), 2);
        // Numbers in an order that is none of the two are not read.
        let wrong = derw::sequence(&[&number(160), &number(1024), &number(1024)]);
        let found = found_in("p.pem", &pem_lines("DSA PARAMETERS", &wrong).join("\n"));
        assert_eq!(the_unread(&found).1, "the parameters could not be read");
    }

    /// `der` in base64 between the markers of `label`, written as lines of
    /// Visual Basic of 48 characters each.
    fn visual_basic(label: &str, der: &[u8]) -> String {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let mut text = format!("Dim key As String = \"-----BEGIN {label}-----\" & vbCrLf & _\n");
        for piece in body.as_bytes().chunks(48) {
            let piece = std::str::from_utf8(piece).unwrap();
            text.push_str(&format!("    \"{piece}\" & vbCrLf & _\n"));
        }
        text.push_str(&format!("    \"-----END {label}-----\"\n"));
        text
    }

    #[test]
    fn a_key_written_as_visual_basic_lines_is_found_and_judged_by_the_parser() {
        use crate::parse::derw;
        // A public key on P-256 made for this test (a filler point).
        let point = crate::parse::ecpoint::sample::point(crate::model::Curve::P256, 0x11);
        let spki = derw::sequence(&[
            &derw::sequence(&[
                &derw::oid("1.2.840.10045.2.1").unwrap(),
                &derw::oid("1.2.840.10045.3.1.7").unwrap(),
            ]),
            &derw::bit_string(&point),
        ]);
        let found = found_in("Keys.vb", &visual_basic("PUBLIC KEY", &spki));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"EC-P-256 public key"), "{names:?}");
        // Filler that is no key structure is put together, then refused by
        // the parser: reported as not read, never passed over.
        let filler: Vec<u8> = [0x30, 0x5e, 0x02].into_iter().chain(7u8..100).collect();
        let found = found_in("Keys.vb", &visual_basic("PRIVATE KEY", &filler));
        let unread: Vec<&Asset> = found
            .assets
            .iter()
            .filter(|a| a.properties.get("read").map(String::as_str) == Some("false"))
            .collect();
        assert_eq!(unread.len(), 1, "{:?}", found.assets);
        assert_eq!(
            unread[0].properties.get("read.reason").map(String::as_str),
            Some("the key structure could not be read")
        );
    }

    /// The keys are made of one digit or one byte again and again.
    #[test]
    fn the_shared_keys_of_openvpn_are_known() {
        let line = "2".repeat(32);
        let digits = |lines: usize| format!("{line}\n").repeat(lines);
        let coded = |bytes: usize| {
            let whole = crate::robustness::pem("X", &vec![7u8; bytes]);
            let text = String::from_utf8(whole).unwrap();
            let body: Vec<&str> = text.lines().filter(|l| !l.starts_with("--")).collect();
            format!("{}\n", body.join("\n"))
        };
        let of = |label: &str, body: &str| {
            let text = format!(
                "#\n# 2048 bit OpenVPN static key\n#\n-----BEGIN OpenVPN {label}-----\n{body}\
                 -----END OpenVPN {label}-----\n"
            );
            found_in("ta.key", &text)
        };
        for (label, body, bits) in [
            ("Static key V1", digits(16), 2048),
            ("Static key V1", digits(8), 1024),
            ("tls-crypt-v2 server key", coded(128), 1024),
            ("tls-crypt-v2 client key", coded(256 + 300), 2048),
        ] {
            let found = of(label, &body);
            assert_eq!(found.assets.len(), 1, "{label}: {:?}", found.assets);
            let key = &found.assets[0];
            assert_eq!(key.name, format!("{bits}-bit secret key"), "{label}");
            assert_eq!(key.properties["protection"], "none");
            assert!(!found.partly_read, "{label}");
            let AssetKind::Material(material) = &key.kind else {
                panic!("{label}");
            };
            assert_eq!(material.size_bits, Some(bits));
            let shown = format!("{:?}", found.assets);
            assert!(
                !shown.contains("2222") && !shown.contains("BwcH"),
                "{shown}"
            );
        }
        // Not whole, with other letters, or of another size.
        for (label, body) in [
            ("Static key V1", digits(15)),
            ("Static key V1", digits(17)),
            (
                "Static key V1",
                format!("{}{}\n", digits(15), "z".repeat(32)),
            ),
            ("tls-crypt-v2 server key", coded(127)),
            ("tls-crypt-v2 client key", coded(256)),
            ("Static key V9", digits(16)),
        ] {
            let found = of(label, &body);
            assert_eq!(found.assets.len(), 1, "{label}");
            assert_eq!(found.assets[0].properties["read"], "false", "{label}");
        }
    }

    #[test]
    fn a_label_this_tool_does_not_know_names_nothing() {
        assert!(algorithm_from_label("VENDOR FUTURE-ALG PUBLIC KEY").is_none());
        assert!(algorithm_from_label("PRIVATE KEY").is_none());
    }

    /// A public key on P-256 made for these tests (a filler point).
    fn ec_spki() -> Vec<u8> {
        use crate::parse::derw;
        let point = crate::parse::ecpoint::sample::point(crate::model::Curve::P256, 0x11);
        derw::sequence(&[
            &derw::sequence(&[
                &derw::oid("1.2.840.10045.2.1").unwrap(),
                &derw::oid("1.2.840.10045.3.1.7").unwrap(),
            ]),
            &derw::bit_string(&point),
        ])
    }

    /// `der` in base64 between the markers of `label`, in lines of 48
    /// characters.
    fn pem_lines(label: &str, der: &[u8]) -> Vec<String> {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode(der);
        let mut lines = vec![format!("-----BEGIN {label}-----")];
        lines.extend(
            body.as_bytes()
                .chunks(48)
                .map(|c| String::from_utf8_lossy(c).into_owned()),
        );
        lines.push(format!("-----END {label}-----"));
        lines
    }

    /// The names and reasons of what was found, for messages.
    fn said(found: &Found) -> Vec<(String, Option<String>)> {
        found
            .assets
            .iter()
            .map(|a| (a.name.clone(), a.properties.get("read.reason").cloned()))
            .collect()
    }

    /// The identifier of the EC public key found in a file, or what was
    /// found instead.
    fn ec_identifier(name: &str, text: &str) -> String {
        let found = found_in(name, text);
        found
            .assets
            .iter()
            .find(|a| a.name == "EC-P-256 public key")
            .map_or_else(
                || format!("no key: {:?}", said(&found)),
                |a| a.bom_ref.clone(),
            )
    }

    /// `lines` (a BEGIN line, base64 lines and an END line) in the forms of
    /// source code and data that the reader read before string pieces were
    /// put together.
    fn forms_read_before(lines: &[String]) -> Vec<(&'static str, String)> {
        let each = |f: &dyn Fn(&String) -> String| lines.iter().map(f).collect::<String>();
        let join = |f: &dyn Fn(&String) -> String, sep: &str| {
            lines.iter().map(f).collect::<Vec<String>>().join(sep)
        };
        let quotes = ['"', '\'', '`'];
        let mixed = |escape: &str| {
            lines
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    let q = quotes[i % 3];
                    format!("{q}{x}{escape}{q}")
                })
                .collect::<Vec<String>>()
                .join(" +\n  ")
        };
        let java = format!(
            "String key = {};\n",
            join(&|x| format!("\"{x}\\n\""), " +\n    ")
        );
        let (first, rest) = lines.split_first().unwrap();
        let (end, body) = rest.split_last().unwrap();
        vec![
            (
                "Key.json",
                format!(
                    "{{\"private_key\": \"{}\"}}\n",
                    each(&|x| format!("{x}\\n"))
                ),
            ),
            (
                "key.yaml",
                format!("tls:\n  key: |\n{}", each(&|x| format!("    {x}\n"))),
            ),
            (
                "key.go",
                format!("package k\n\nvar key = `{}`\n", each(&|x| format!("{x}\n"))),
            ),
            (
                "concat.go",
                format!(
                    "package k\n\nvar key = {}\n",
                    join(&|x| format!("\"{x}\\n\""), " +\n\t")
                ),
            ),
            ("Key.java", java.clone()),
            (
                "key.py",
                format!("KEY = (\n{})\n", each(&|x| format!("    \"{x}\\n\"\n"))),
            ),
            (
                "triple.py",
                format!("KEY = \"\"\"{}\"\"\"\n", each(&|x| format!("{x}\n"))),
            ),
            (
                "key.php",
                format!(
                    "<?php\n$key = {};\n",
                    join(&|x| format!("\"{x}\\n\""), " .\n    ")
                ),
            ),
            (
                "key.c",
                format!(
                    "const char *key =\n{};\n",
                    join(&|x| format!("    \"{x}\\n\""), "\n")
                ),
            ),
            (
                "Verbatim.cs",
                format!("string key = @\"{}\";\n", join(&|x| x.clone(), "\n")),
            ),
            (
                "Concat.cs",
                format!(
                    "string key = {};\n",
                    join(&|x| format!("\"{x}\\r\\n\""), " +\n    ")
                ),
            ),
            (
                "key.rs.txt",
                format!(
                    "const KEY: &str = r#\"{}\"#;\n",
                    each(&|x| format!("{x}\n"))
                ),
            ),
            (
                "template.js",
                format!("const key = `{}`;\n", join(&|x| x.clone(), "\n")),
            ),
            (
                "array.json",
                format!(
                    "{{\"key\": [\n{}\n]}}\n",
                    join(&|x| format!("  \"{x}\""), ",\n")
                ),
            ),
            (
                "key.sh",
                format!("KEY=\"{}\"\n", join(&|x| x.clone(), "\n")),
            ),
            (
                "noescape.py",
                format!("KEY = ({})\n", join(&|x| format!("\"{x}\""), "\n       ")),
            ),
            (
                "one.js",
                format!("const key = {};\n", join(&|x| format!("\"{x}\\n\""), " + ")),
            ),
            (
                "single.js",
                format!(
                    "const key = {};\n",
                    join(&|x| format!("'{x}\\n'"), " +\n  ")
                ),
            ),
            (
                "backtick.js",
                format!(
                    "const key = {};\n",
                    join(&|x| format!("`{x}\\n`"), " +\n  ")
                ),
            ),
            (
                "key.rb",
                format!("KEY = {}\n", join(&|x| format!("\"{x}\\n\""), " \\\n  ")),
            ),
            ("mixed.js", format!("const key = {};\n", mixed("\\n"))),
            ("mixed2.js", format!("const key = {};\n", mixed(""))),
            (
                "single.py",
                format!("KEY = ({})\n", join(&|x| format!("'{x}'"), "\n       ")),
            ),
            (
                "backtick2.js",
                format!("const key = {};\n", join(&|x| format!("`{x}`"), " +\n  ")),
            ),
            (
                "packed.py",
                format!("KEY = {}\n", join(&|x| format!("\"{x}\\n\""), " + ")),
            ),
            (
                "twice.json",
                format!(
                    "{{\"config\": \"{{\\\"key\\\": \\\"{}\\\"}}\"}}\n",
                    each(&|x| format!("{x}\\\\n"))
                ),
            ),
            ("Crlf.java", java.replace('\n', "\r\n")),
            ("crlf.pem", each(&|x| format!("{x}\r\n"))),
            (
                "bom.pem",
                format!("\u{feff}{}", each(&|x| format!("{x}\n"))),
            ),
            (
                "Bom.java",
                format!(
                    "\u{feff}\"{first}\\n\" +\n{}\"{end}\\n\";\n",
                    body.iter()
                        .map(|x| format!("\"{x}\\n\" +\n"))
                        .collect::<String>()
                ),
            ),
            (
                "key.xml",
                format!(
                    "<config>\n  <key>{}</key>\n</config>\n",
                    join(&|x| x.clone(), "\n")
                ),
            ),
            (
                "two.json",
                format!(
                    "{{\"a\": \"{0}\", \"b\": \"{0}\"}}\n",
                    each(&|x| format!("{x}\\n"))
                ),
            ),
            (
                "indent.json",
                format!("{{\"cert\": \"{}\"}}\n", each(&|x| format!("  {x}\\n"))),
            ),
        ]
    }

    /// `lines` in forms of source code that are read since the text of
    /// string pieces is put together, whatever code stands around them.
    fn forms_of_pieces(lines: &[String]) -> Vec<(&'static str, String)> {
        let each = |f: &dyn Fn(&String) -> String| lines.iter().map(f).collect::<String>();
        let join = |f: &dyn Fn(&String) -> String, sep: &str| {
            lines.iter().map(f).collect::<Vec<String>>().join(sep)
        };
        let (first, rest) = lines.split_first().unwrap();
        let (end, body) = rest.split_last().unwrap();
        let vb = format!(
            "Dim key As String = \"{first}\" & vbCrLf & _\n{}      \"{end}\"\n",
            body.iter()
                .map(|x| format!("      \"{x}\" & vbCrLf & _\n"))
                .collect::<String>()
        );
        let numbered = |f: &dyn Fn(usize, &String) -> String| {
            lines
                .iter()
                .enumerate()
                .map(|(i, x)| f(i, x))
                .collect::<String>()
        };
        let cout = |between: &str| {
            let mut text = String::new();
            for (i, x) in lines.iter().enumerate() {
                text.push_str(&format!("out << \"{x}\" << std::endl;\n"));
                if i == 1 {
                    text.push_str(between);
                }
            }
            text
        };
        vec![
            ("Builder.java", each(&|x| format!("sb.append(\"{x}\\n\");\n"))),
            ("Builder2.java", each(&|x| format!("sb.append(\"{x}\");\n"))),
            (
                "add.js",
                format!(
                    "let key = \"{first}\\n\";\n{}",
                    rest.iter().map(|x| format!("key += \"{x}\\n\";\n")).collect::<String>()
                ),
            ),
            (
                "add.py",
                format!(
                    "key = \"{first}\"\n{}",
                    rest.iter().map(|x| format!("key += \"{x}\"\n")).collect::<String>()
                ),
            ),
            ("Key.vb", vb.clone()),
            ("Crlf.vb", vb.replace('\n', "\r\n")),
            ("Bom.vb", format!("\u{feff}{vb}")),
            (
                "Newline.vb",
                format!(
                    "key = \"{first}\" & Environment.NewLine & _\n{}      \"{end}\"\n",
                    body.iter().map(|x| format!("      \"{x}\" & vbNewLine & _\n")).collect::<String>()
                ),
            ),
            (
                "Comment.vb",
                format!(
                    "key = \"{first}\" & vbCrLf & _ ' the \"first\" line\n{}      \"{end}\"\n",
                    body.iter().map(|x| format!("      \"{x}\" & vbCrLf & _\n")).collect::<String>()
                ),
            ),
            ("packed.py", format!("KEY = {}\n", join(&|x| format!("\"{x}\""), " + "))),
            ("key.cpp", each(&|x| format!("std::cout << \"{x}\" << std::endl;\n"))),
            ("endl.cpp", cout("out << std::endl;\n")),
            ("flush.cpp", cout("out << std::flush;\n")),
            ("key.sh", each(&|x| format!("echo \"{x}\" >> key.pem\n"))),
            ("printf.sh", format!("printf '%s\\n' {} > key.pem\n", join(&|x| format!("\"{x}\""), " "))),
            ("bytes.py", format!("KEY = (\n{})\n", each(&|x| format!("    b\"{x}\\n\"\n")))),
            ("raw.py", format!("KEY = (\n{})\n", each(&|x| format!("    r\"{x}\"\n")))),
            ("u8.cpp", format!("const char *k =\n{};\n", join(&|x| format!("  u8\"{x}\\n\""), "\n"))),
            (
                "Newline.cs",
                format!("string k = {};\n", join(&|x| format!("@\"{x}\""), " + Environment.NewLine +\n  ")),
            ),
            (
                "Slashes.java",
                format!(
                    "String key =\n{}  \"{end}\\n\"; // end\n",
                    numbered(&|i, x| if i + 1 < lines.len() {
                        format!("  \"{x}\\n\" + // part {i}\n")
                    } else {
                        String::new()
                    })
                ),
            ),
            (
                "Block.java",
                format!(
                    "String key =\n{}  \"{end}\\n\"; /* end */\n",
                    numbered(&|i, x| if i + 1 < lines.len() {
                        format!("  \"{x}\\n\" + /* part {i} */\n")
                    } else {
                        String::new()
                    })
                ),
            ),
            ("hash.py", format!("KEY = (\n{})\n", numbered(&|i, x| format!("    \"{x}\\n\"  # part {i}\n")))),
            ("brackets.js", format!("const key = [\n{}].join(\"\");\n", each(&|x| format!("  (\"{x}\\n\"),\n")))),
            (
                "Brackets.java",
                format!(
                    "String key = (\"{first}\\n\"\n{});\n",
                    rest.iter().map(|x| format!("  + (\"{x}\\n\")\n")).collect::<String>()
                ),
            ),
            (
                "Plus.java",
                format!(
                    "String key =\n    \"{first}\\n\"\n    + \"{}\\n\"\n    +\n    \"{}\\n\"\n{}    + \"{end}\\n\";\n",
                    body[0],
                    body[1],
                    body[2..].iter().map(|x| format!("    + \"{x}\\n\"\n")).collect::<String>()
                ),
            ),
            (
                "Lines.java",
                format!(
                    "String key = \"{first}\\n\" +\n    \"{}\\n\" +\n    // the second line\n    \"{}\\n\" +\n    System.lineSeparator() +\n{}    \"{end}\\n\";\n",
                    body[0],
                    body[1],
                    body[2..].iter().map(|x| format!("    \"{x}\\n\" +\n")).collect::<String>()
                ),
            ),
            ("key.kt", format!("val key = \"\"\"\n    |{}\n\"\"\".trimMargin()\n", join(&|x| x.clone(), "\n    |"))),
            ("Doc.java", format!("/**\n{} */\n", each(&|x| format!(" * {x}\n")))),
            ("key.lua", format!("local key = [[{}]]\n", join(&|x| x.clone(), "\n"))),
            ("reply.txt", each(&|x| format!("> {x}\n"))),
            (
                "chars.js",
                format!(
                    "k = \"{first}\" +\n{}\"{end}\";\n",
                    body.iter()
                        .map(|x| x.chars().map(|c| format!("\"{c}\"+")).collect::<String>() + "\n")
                        .collect::<String>()
                ),
            ),
            (
                "Goes.java",
                format!(
                    "String key = \"{first}\\n{}\\n\"\n{}    +\n    \"{end}\\n\";\n",
                    body[0],
                    body[1..].iter().map(|x| format!("    +\n    \"{x}\\n\"\n")).collect::<String>()
                ),
            ),
        ]
    }

    #[test]
    fn a_key_in_every_form_read_before_is_still_read_to_the_same_key() {
        let lines = pem_lines("PUBLIC KEY", &ec_spki());
        let plain = ec_identifier("key.pem", &lines.join("\n"));
        assert!(plain.starts_with("crypto/public-key/"), "{plain}");
        for (name, text) in forms_read_before(&lines) {
            assert_eq!(ec_identifier(name, &text), plain, "{name}:\n{text}");
        }
    }

    #[test]
    fn a_key_written_in_string_pieces_is_read_to_the_same_key() {
        let lines = pem_lines("PUBLIC KEY", &ec_spki());
        let plain = ec_identifier("key.pem", &lines.join("\n"));
        for (name, text) in forms_of_pieces(&lines) {
            assert_eq!(ec_identifier(name, &text), plain, "{name}:\n{text}");
        }
    }

    #[test]
    fn two_encrypted_keys_in_one_line_are_two_entries() {
        use crate::parse::derw;
        /// The lines and numbers of the blocks of one key.
        type Blocks = Vec<(Option<u32>, String)>;
        let lines_of = |filler: u8| {
            let scheme = derw::sequence(&[
                &derw::oid("1.2.840.113549.1.12.1.3").unwrap(),
                &derw::sequence(&[&derw::element(0x04, &[1; 8]), &derw::element(0x02, &[8, 0])]),
            ]);
            let key = derw::sequence(&[&scheme, &derw::element(0x04, &[filler; 48])]);
            pem_lines("ENCRYPTED PRIVATE KEY", &key)
        };
        let sealed = |filler: u8| lines_of(filler).join("\\n");
        // The identifiers of the private keys, each with its blocks.
        let keys = |text: &str| -> Vec<(String, Blocks)> {
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(found_in("keys.json", text));
            inventory.finish();
            inventory
                .assets()
                .filter(|a| a.name == "private key (encrypted key, type not read)")
                .map(|a| {
                    let blocks = a.occurrences.iter().map(|o| {
                        let note = o.context.clone().unwrap_or_default();
                        let block = note.split(':').next().unwrap_or_default();
                        (o.line, block.to_string())
                    });
                    (a.bom_ref.clone(), blocks.collect())
                })
                .collect()
        };
        let block = |line: u32, n: u8| (Some(line), format!("PEM block {n}"));
        let (one, two) = (sealed(1), sealed(2));
        let mut found = keys(&format!("{{\"a\": \"{one}\\n\", \"b\": \"{two}\\n\"}}\n"));
        found.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(found.len(), 2, "{found:?}");
        assert_ne!(found[0].0, found[1].0);
        assert_eq!(found[0].1, [block(1, 1)]);
        assert_eq!(found[1].1, [block(1, 2)]);
        // The first has the identifier that it has alone in its line, and
        // the same key twice in one line is one entry.
        let alone = keys(&format!("{{\"a\": \"{one}\\n\"}}\n"));
        assert_eq!(alone, [(found[0].0.clone(), vec![block(1, 1)])]);
        let twice = keys(&format!("{{\"a\": \"{one}\\n\", \"b\": \"{one}\\n\"}}\n"));
        assert_eq!(
            twice,
            [(found[0].0.clone(), vec![block(1, 1), block(1, 2)])]
        );
        // On lines of their own they are two entries as well.
        let lines = keys(&format!("{{\"a\": \"{one}\\n\",\n \"b\": \"{two}\\n\"}}\n"));
        assert_eq!(lines.len(), 2, "{lines:?}");
        // So are keys that have dots beside them, which are looked at by
        // themselves before they are kept.
        let dotted = |filler: u8| {
            let mut lines = lines_of(filler);
            lines.insert(lines.len() - 1, "...".to_string());
            lines.join("\\n")
        };
        let mut beside = keys(&format!("A={}\\n B={}\\n\n", dotted(1), dotted(2)));
        beside.sort_by(|a, b| a.1.cmp(&b.1));
        assert_eq!(beside, found);
    }

    #[test]
    fn damaged_cms_and_trailing_key_bytes_are_explicitly_unread() {
        for label in ["CMS", "PKCS7", "PUBLIC KEY"] {
            let mut bytes = ec_spki();
            bytes.push(1);
            let text = pem_lines(label, &bytes).join("\n");
            let found = found_in("x.pem", &text);
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.get("read").is_some_and(|s| s == "false")
                        && a.properties.contains_key("read.reason")),
                "{label}"
            );
        }
    }

    /// The entries of a PEM block, with its file called `a`, and whether it
    /// was read in part.
    fn judged_in(name: &str, label: &str, der: &[u8]) -> (Vec<String>, bool) {
        let text = pem_lines(label, der).join("\n") + "\n";
        let (said, partly) = crate::readers::signify::tests::judged(name, text.as_bytes());
        let said = said.iter().map(|entry| entry.replace(name, "a")).collect();
        (said, partly)
    }

    #[test]
    fn a_block_under_another_label_is_read_by_its_form_and_once() {
        use crate::readers::cms::tests::{for_an_rsa_key, time_stamp_over};
        use crate::readers::signify::tests::judged;
        for (label, der) in [
            ("TIME STAMP", time_stamp_over("1.3.14.3.2.26")),
            ("OCSP RESPONSE", crate::readers::ocsp::tests::an_answer()),
            ("SIGNED MESSAGE", for_an_rsa_key(7)),
            ("SERVER", crate::readers::x509::tests::certificate_with(&[])),
        ] {
            // The same as for the bytes alone.
            let (bare, _) = judged("a", &der);
            assert!(!bare.is_empty(), "{label}");
            for name in ["x.pem", "x.txt", "x.yaml"] {
                let said = judged_in(name, label, &der);
                assert_eq!(said, (bare.clone(), false), "{label} in {name}");
            }
            // Cut off.
            let short = judged_in("x.pem", label, &der[..der.len() - 9]);
            let unread = |entry: &String| entry.ends_with("not read): review/not-identified");
            assert!(short.1 || short.0.iter().any(unread), "{label}: {short:?}");
        }
    }

    #[test]
    fn a_block_under_a_label_of_nobody_is_said_and_shows_nothing() {
        use crate::parse::derw;
        let int = |value: &[u8]| derw::element(0x02, value);
        let bytes = |length: usize| derw::element(0x04, &vec![0x5E; length]);
        // SSL_SESSION of OpenSSL, which holds a secret: version, protocol,
        // cipher, identifier, the secret.
        let session = derw::sequence(&[
            &int(&[1]),
            &int(&[3, 4]),
            &derw::element(0x04, &[0x13, 2]),
            &bytes(32),
            &bytes(48),
        ]);
        // RFC 5755, section 4.1: the version, who holds it, who gave it.
        let name = derw::element(0xA4, &derw::sequence(&[]));
        let algorithm = derw::sequence(&[&derw::oid("1.2.840.10045.4.3.2").unwrap()]);
        let attributes = derw::sequence(&[
            &derw::sequence(&[
                &int(&[1]),
                &derw::sequence(&[&derw::element(0xA1, &name)]),
                &derw::element(0xA0, &derw::sequence(&[&name])),
                &algorithm,
                &int(&[5]),
            ]),
            &algorithm,
            &derw::bit_string(&[4; 64]),
        ]);
        for (label, der) in [
            ("SSL SESSION PARAMETERS", &session),
            ("ATTRIBUTE CERTIFICATE", &attributes),
        ] {
            let want = format!("Unknown (PEM block {label} not read): review/not-identified");
            for name in ["x.pem", "x.txt"] {
                let (said, _) = judged_in(name, label, der);
                assert_eq!(said, std::slice::from_ref(&want), "{name}");
            }
        }
    }

    #[test]
    fn a_marker_that_is_only_quoted_gives_nothing() {
        for (name, text) in [
            ("notes.txt", "Look for \"-----BEGIN PRIVATE KEY-----\" in your files.\n"),
            (
                "keys.md",
                "Keys start with \"-----BEGIN ML-DSA-65 PRIVATE KEY-----\" in that format.\nKeep this file safe.\n",
            ),
            (
                "public.md",
                "A public key file begins with \"-----BEGIN ML-KEM-768 PUBLIC KEY-----\" here.\nThis holds the encapsulation key.\n",
            ),
            (
                "legacy.md",
                "An old encrypted key starts with \"-----BEGIN RSA PRIVATE KEY-----\" and two header lines:\nProc-Type: 4,ENCRYPTED\nDEK-Info: DES-EDE3-CBC,0011223344556677\n\nThen the base64 body follows x x\n",
            ),
            ("check.sh", "#!/bin/sh\nset -eu\ngrep -r \"-----BEGIN PRIVATE KEY-----\" .\necho done\n"),
            ("pem.py", "BEGIN = \"-----BEGIN CERTIFICATE-----\"\nEND = \"-----END CERTIFICATE-----\"\n"),
        ] {
            let found = found_in(name, text);
            assert!(found.assets.is_empty(), "{name}: {:?}", said(&found));
        }
    }

    /// The one asset of `found` that is marked as not read, and its reason.
    fn the_unread(found: &Found) -> (String, String) {
        let unread: Vec<&Asset> = found
            .assets
            .iter()
            .filter(|a| a.properties.get("read").map(String::as_str) == Some("false"))
            .collect();
        assert_eq!(unread.len(), 1, "{:?}", said(found));
        let reason = unread[0]
            .properties
            .get("read.reason")
            .cloned()
            .unwrap_or_default();
        (unread[0].name.clone(), reason)
    }

    #[test]
    fn a_key_whose_pieces_cannot_be_put_together_is_reported_as_not_read() {
        // One body line stands outside the strings.
        let lines = pem_lines("PUBLIC KEY", &ec_spki());
        let text = format!(
            "String key =\n    \"{}\\n\" +\n    \"{}\\n\" +\n    {} +\n    \"{}\\n\" +\n    \"{}\\n\";\n",
            lines[0], lines[1], lines[2], lines[3], lines[4]
        );
        // The END marker in a comment line before the real END line.
        let ended = format!(
            "String key = \"{}\\n\" +\n    \"{}\\n\" +\n    // \"{}\\n\" +\n    \"{}\\n\" +\n    \"{}\\n\" +\n    \"{}\\n\";\n",
            lines[0], lines[1], lines[4], lines[2], lines[3], lines[4]
        );
        // A comment that holds a lone quote of the block after a piece.
        let rem = format!(
            "key = \"{}\" & vbCrLf & _\n      \"{}\" & vbCrLf & _ REM the \"first line\n      \"{}\" & vbCrLf & _\n      \"{}\" & vbCrLf & _\n      \"{}\"\n",
            lines[0], lines[1], lines[2], lines[3], lines[4]
        );
        for (name, text) in [("Key.java", text), ("Ended.java", ended), ("Rem.vb", rem)] {
            let found = found_in(name, &text);
            assert!(
                !found.assets.iter().any(|a| a.name.contains("public key")),
                "{name}: {:?}",
                said(&found)
            );
            let (unread, reason) = the_unread(&found);
            assert_eq!(unread, "Unknown (PEM block PUBLIC KEY not read)", "{name}");
            assert_eq!(
                reason,
                "the block is written in source code in a way this tool does not put together",
                "{name}"
            );
        }
    }

    #[test]
    fn a_block_in_a_form_that_is_not_put_together_is_reported_as_not_read() {
        let packet: Vec<u8> = [0xC6, 0x5B, 4].into_iter().chain(7u8..97).collect();
        for (label, body) in [("PUBLIC KEY", ec_spki()), ("PGP PUBLIC KEY BLOCK", packet)] {
            let lines = pem_lines(label, &body);
            let text = format!("<p>{}</p>\n", lines.join("<br>\n"));
            let found = found_in("key.html", &text);
            assert_eq!(found.assets.len(), 1, "{:?}", said(&found));
            let (name, reason) = the_unread(&found);
            assert_eq!(name, format!("Unknown (PEM block {label} not read)"));
            assert_eq!(
                reason,
                "the text around the block is in a form this tool does not put together"
            );
        }
        // A marker split over two strings is not in the text: nothing.
        let lines = pem_lines("PRIVATE KEY", &(7u8..103).collect::<Vec<u8>>());
        let mut text = String::from("const key = \"-----BEGIN \" + \"PRIVATE KEY-----\\n\" +\n");
        for l in &lines[1..] {
            text.push_str(&format!("  \"{l}\\n\" +\n"));
        }
        let found = found_in("key.js", &text);
        assert!(found.assets.is_empty(), "{:?}", said(&found));
    }

    #[test]
    fn a_plain_block_with_a_plus_sign_alone_on_a_line_is_read_as_it_stands() {
        // 95 filler bytes give 127 base64 characters and one `=`; with the
        // `+` the body is 128 characters, which decode, to no key.
        let lines = pem_lines("PRIVATE KEY", &(7u8..102).collect::<Vec<u8>>());
        let mut text = String::new();
        for (i, l) in lines.iter().enumerate() {
            text.push_str(l);
            text.push('\n');
            if i == 1 {
                text.push_str("+\n");
            }
        }
        let found = found_in("key.pem", &text);
        let (_, reason) = the_unread(&found);
        assert_eq!(reason, "the key structure could not be read");
    }

    #[test]
    fn a_key_with_a_label_this_tool_does_not_read_is_not_called_a_key() {
        for label in ["ML-DSA-65 PRIVATE KEY", "ML-KEM-768 PUBLIC KEY"] {
            let text = format!(
                "-----BEGIN {label}-----\nS2VlcCB0aGlzIGZpbGUgc2FmZS4=\n-----END {label}-----\n"
            );
            let found = found_in("key.pem", &text);
            assert_eq!(found.assets.len(), 1, "{label}: {:?}", said(&found));
            let (name, reason) = the_unread(&found);
            assert_eq!(name, format!("Unknown (PEM block {label} not read)"));
            assert_eq!(reason, "the key is in a format this tool does not read");
        }
    }

    #[test]
    fn encrypted_legacy_families_remain_assessable_without_reading_the_body() {
        for family in ["RSA", "DSA", "EC"] {
            let text = format!(
                "-----BEGIN {family} PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\nQUJDRA==\n-----END {family} PRIVATE KEY-----\n"
            );
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(found_in("old.key", &text));
            inv.finish();
            crate::assess::assess(&mut inv);
            let rule = |prefix: &str| inv.findings.iter().any(|f| f.rule.starts_with(prefix));
            assert!(rule("review/not-identified"), "{family}");
            assert!(rule("quantum/"), "{family}");
            assert_eq!(rule("weak/dsa"), family == "DSA");
        }
    }

    #[test]
    fn a_key_under_the_old_openssl_encryption_is_not_read_and_its_protection_is_kept() {
        use base64::Engine;
        let body =
            base64::engine::general_purpose::STANDARD.encode((7u8..103).collect::<Vec<u8>>());
        let text = format!(
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF\n\n{body}\n-----END RSA PRIVATE KEY-----\n"
        );
        let found = found_in("old.key", &text);
        let key = found
            .assets
            .iter()
            .find(|a| a.name == "RSA private key")
            .unwrap_or_else(|| panic!("{:?}", said(&found)));
        assert_eq!(
            key.properties.get("read").map(String::as_str),
            Some("false")
        );
        assert_eq!(
            key.properties.get("read.reason").map(String::as_str),
            Some("the key is encrypted, and only its label names its type")
        );
        assert_eq!(
            key.properties.get("protection").map(String::as_str),
            Some("password")
        );
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(
            names.contains(&"AES-128-CBC") && names.contains(&"EVP_BytesToKey-MD5"),
            "{names:?}"
        );
    }

    #[test]
    fn a_key_under_the_old_encryption_in_program_code_is_named_and_not_read() {
        use base64::Engine;
        let body = base64::engine::general_purpose::STANDARD.encode([0x5a; 48]);
        let lines = [
            "-----BEGIN RSA PRIVATE KEY-----",
            "Proc-Type: 4,ENCRYPTED",
            "DEK-Info: AES-128-CBC,00112233445566778899AABBCCDDEEFF",
            "",
            &body,
            "-----END RSA PRIVATE KEY-----",
        ];
        let written = |open: &str, close: &str| -> String {
            lines
                .iter()
                .map(|line| format!("{open}{line}{close}\n"))
                .collect()
        };
        for (name, text) in [
            (
                "k.c",
                format!("const char *k =\n{};\n", written("  \"", "\\n\"")),
            ),
            ("k.go", format!("const k = `{}`\n", written("", ""))),
            (
                "k.json",
                format!("{{\"k\": \"{}\\n\"}}\n", lines.join("\\n")),
            ),
        ] {
            let found = found_in(name, &text);
            let key = found.assets.iter().find(|a| a.name == "RSA private key");
            let key = key.unwrap_or_else(|| panic!("{name}: {:?}", said(&found)));
            assert_eq!(key.properties["read"], "false", "{name}");
            assert_eq!(
                key.properties["read.reason"],
                "the key is encrypted, and only its label names its type",
                "{name}"
            );
            assert_eq!(key.properties["protection"], "password", "{name}");
        }
        // Between marks that no reader of text knows the block is said.
        let found = found_in("k.html", &format!("<p>{}</p>\n", written("", "<br>")));
        let (name, _) = the_unread(&found);
        assert_eq!(name, "Unknown (PEM block RSA PRIVATE KEY not read)");
    }

    #[test]
    fn a_block_that_goes_on_behind_the_last_line_that_is_read_is_said() {
        let limits = crate::limits::Limits {
            text_max_lines: 5,
            ..crate::limits::Limits::default()
        };
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let read_text = |text: String| {
            let mut view = FileView::from_bytes("notes.txt", text.into_bytes(), &limits);
            let mut out = Found::new();
            read(&mut view, &cx, &mut out).unwrap();
            out
        };
        let body = "QUJDRA==\n".repeat(6);
        let found = read_text(format!(
            "one\ntwo\n-----BEGIN PRIVATE KEY-----\n{body}-----END PRIVATE KEY-----\n"
        ));
        assert!(found.partly_read);
        // Six lines without a block hold nothing that was left out.
        let found = read_text("one\n".repeat(4));
        assert!(!found.partly_read && found.is_empty());
    }
}
