//! age files (C2SP `age.md`): encrypted files, binary or armored, and
//! identity files.
//!
//! The header of an age file lists one stanza per recipient. The stanza type
//! says how the file key is wrapped for that recipient, which is what
//! decides whether the file can be harvested now and decrypted later. The
//! payload is always ChaCha20-Poly1305.

use super::keys::{self, KeyProtection};
use super::{signify, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Occurrence, Related, RsaScheme,
};
use crate::parse::looks_like_text;
use crate::parse::pem::{find, PemBlock};

/// What this reader looks for, for the `rules` listing.
pub const ABOUT: &str = "age encrypted files (binary or armored): how the file key is wrapped \
     for each recipient, including post-quantum recipients; age identity files; the keys and \
     signatures of minisign and signify, and whether a private key has a password";

const MAGIC: &[u8] = b"age-encryption.org/v1\n";

/// Distinct stanza types read; a hostile header cannot make a longer result.
const MAX_KINDS: usize = 16;

/// Bytes of a file searched for the end of the header.
const MAX_HEADER: usize = 1024 * 1024;

/// A stanza type as an output may show it: printable ASCII, bounded.
fn shown(kind: &[u8]) -> Option<&str> {
    if kind.is_empty() || kind.len() > 64 || !kind.iter().all(u8::is_ascii_graphic) {
        return None;
    }
    std::str::from_utf8(kind).ok()
}

/// The algorithm one recipient stanza type names.
fn stanza(kind: &[u8]) -> (AlgorithmSpec, Basis) {
    match kind {
        // X25519, and an SSH Ed25519 key, which age converts to X25519.
        b"X25519" | b"ssh-ed25519" => (
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
            Basis::Read,
        ),
        // The post-quantum recipient: ML-KEM-768 combined with X25519.
        b"mlkem768x25519" => {
            let mut spec = AlgorithmSpec::new(Family::Hybrid);
            spec.label = Some("mlkem768x25519".to_string());
            (spec, Basis::Read)
        }
        // RSA-OAEP to an SSH RSA key, whose size the stanza does not state.
        b"ssh-rsa" => (
            AlgorithmSpec::new(Family::Rsa)
                .scheme(RsaScheme::Oaep)
                .with_digest(HashAlg::Sha256),
            Basis::FamilyOnly,
        ),
        // ECDH on P-256: hardware keys and the tag recipients of plugins.
        b"piv-p256" | b"p256tag" => (
            AlgorithmSpec::new(Family::Ecdh).on(Curve::P256),
            Basis::Read,
        ),
        // A password: the file key is wrapped under a key that scrypt
        // derives from it. No public key is involved.
        b"scrypt" => (AlgorithmSpec::new(Family::Scrypt), Basis::Read),
        other => (
            AlgorithmSpec::unknown(match shown(other) {
                Some(name) => format!("age recipient stanza type {name} not recognised"),
                None => "age recipient stanza of a type not recognised".to_string(),
            }),
            Basis::Assumed,
        ),
    }
}

/// What the header of an age file states.
#[derive(Debug)]
struct Header {
    /// The stanza types, each once, in order
    kinds: Vec<Vec<u8>>,
    /// The number of recipient stanzas
    stanzas: usize,
    /// The scrypt work factor (log2 of N) of a password stanza
    scrypt_log_n: Option<u32>,
    /// The end of the header was not reached, or there were more stanza
    /// types than are read
    partly_read: bool,
}

/// The recipient stanzas of the age v1 header at the start of `data`.
fn header(data: &[u8]) -> Option<Header> {
    let rest = data.strip_prefix(MAGIC)?;
    let rest = rest.get(..rest.len().min(MAX_HEADER)).unwrap_or(rest);
    let mut out = Header {
        kinds: Vec::new(),
        stanzas: 0,
        scrypt_log_n: None,
        partly_read: false,
    };
    let mut ended = false;
    for line in rest.split(|b| *b == b'\n') {
        // The MAC line ends the header. A stanza body is base64, which has
        // no '-', so no other line starts like this.
        if line.starts_with(b"---") {
            ended = true;
            break;
        }
        let Some(arguments) = line.strip_prefix(b"-> ") else {
            continue;
        };
        let mut words = arguments.split(|b| *b == b' ');
        let kind = words.next().unwrap_or_default();
        if kind.is_empty() {
            return None;
        }
        if kind.ends_with(b"-grease") {
            // Random stanzas written so that readers skip unknown types.
            continue;
        }
        out.stanzas += 1;
        if kind == b"scrypt" {
            // "-> scrypt <salt> <log2 N>"
            out.scrypt_log_n = words
                .nth(1)
                .and_then(|w| std::str::from_utf8(w).ok())
                .and_then(|w| w.parse().ok());
        }
        if !out.kinds.iter().any(|k| k == kind) {
            if out.kinds.len() == MAX_KINDS {
                out.partly_read = true;
                break;
            }
            out.kinds.push(kind.to_vec());
        }
    }
    if out.kinds.is_empty() {
        return None;
    }
    out.partly_read |= !ended;
    Some(out)
}

fn emit(header: &Header, format: &str, size_bytes: u64, occurrence: &Occurrence, out: &mut Found) {
    let mut material = MaterialAsset::new(MaterialType::Ciphertext);
    material.format = Some(format.to_string());
    material.size_bits = size_bytes.checked_mul(8);
    let mut references = Vec::new();
    let mut weakest = Basis::Read;
    let mut names = Vec::new();
    for kind in &header.kinds {
        let (spec, basis) = stanza(kind);
        weakest = weakest.min(basis);
        names.push(shown(kind).unwrap_or("a type not shown").to_string());
        let password = spec.family == Family::Scrypt;
        let function = if password {
            Function::Keyderive
        } else {
            Function::Encapsulate
        };
        let reference = keys::emit_algorithm(out, &spec, basis, occurrence, &[function], None);
        let role = if password {
            "keyDerivation"
        } else {
            "keyEncryptionAlgorithm"
        };
        material.related.push(Related::new(role, &reference));
        references.push(reference);
    }
    // The payload cipher is fixed by the format.
    let payload = AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305");
    let payload_ref = keys::emit_algorithm(
        out,
        &payload,
        Basis::Read,
        occurrence,
        &[Function::Encrypt],
        None,
    );
    material.algorithm = Some(payload_ref.clone());
    material
        .related
        .push(Related::new("contentEncryptionAlgorithm", &payload_ref));
    references.push(payload_ref);
    let id = keys::id_by_place(out, &format!("age file at {}", occurrence.location));
    let bom_ref = format!("crypto/ciphertext/{id}");
    let name = occurrence
        .location
        .rsplit('/')
        .next()
        .unwrap_or(&occurrence.location);
    let mut asset = Asset::new(
        bom_ref.clone(),
        format!("age encrypted data: {name}"),
        AssetKind::Material(Box::new(material)),
        weakest,
        occurrence.clone(),
    )
    .with("kind", "encrypted-data")
    .with("age.recipientStanzas", header.stanzas.to_string())
    .with("age.stanzaTypes", names.join(", "))
    .with("integrity", "authenticated encryption")
    .described(
        "Data encrypted with age. The file key is wrapped once per recipient; the wrapping \
         algorithm decides whether a copy made today can be decrypted later.",
    );
    if let Some(log_n) = header.scrypt_log_n {
        asset = asset.with("kdf.scrypt.logN", log_n.to_string());
    }
    out.partly_read |= header.partly_read;
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// An armored age file found by the PEM reader.
pub fn armored_block(block: &PemBlock, occurrence: &Occurrence, out: &mut Found) {
    let size = u64::try_from(block.data.len()).unwrap_or(u64::MAX);
    match header(&block.data) {
        Some(h) => emit(&h, "age v1 (armored)", size, occurrence, out),
        None => {
            let spec = AlgorithmSpec::unknown("age armor not read");
            let asset = Asset::algorithm(spec, Basis::Assumed, occurrence.clone())
                .with("read", "false")
                .with("read.reason", "the armored age header could not be read");
            out.add(asset);
        }
    }
}

/// Identity files: lines that hold an age secret key.
fn identities(text: &str, rel: &str, cx: &Ctx<'_>, out: &mut Found) {
    for (index, line) in text.lines().enumerate() {
        if index >= cx.limits.text_max_lines {
            out.partly_read = true;
            break;
        }
        let line = line.trim();
        let (spec, what) = if line.starts_with("AGE-SECRET-KEY-PQ-1") {
            let mut spec = AlgorithmSpec::new(Family::Hybrid);
            spec.label = Some("mlkem768x25519".to_string());
            (spec, "age post-quantum identity")
        } else if line.starts_with("AGE-SECRET-KEY-1") {
            (
                AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
                "age identity",
            )
        } else if line.starts_with("AGE-PLUGIN-") {
            (
                AlgorithmSpec::unknown("age plugin identity, type not read"),
                "age plugin identity",
            )
        } else {
            continue;
        };
        // An identity is at least a few dozen characters of Bech32.
        if line.len() < 40 || !line.is_ascii() {
            continue;
        }
        let line_no = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let occurrence = Occurrence::at(rel).line(line_no).context(what.to_string());
        let basis = if spec.family == Family::Unknown {
            Basis::Assumed
        } else {
            Basis::Read
        };
        let facts = keys::bare_facts(spec, basis);
        // A plugin identity is a pointer to a key held elsewhere, so nothing
        // is said about its protection.
        let how = if line.starts_with("AGE-PLUGIN-") {
            KeyProtection::NotRead
        } else {
            KeyProtection::Clear
        };
        keys::emit_private_key(
            out,
            &facts,
            "age identity",
            how,
            line.as_bytes(),
            &occurrence,
        );
    }
}

/// Read an age file or an age identity file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    if head.starts_with(MAGIC) {
        let rel = view.rel().to_string();
        let size = view.size();
        let occurrence = Occurrence::at(&rel).context("age header".to_string());
        // The header is at the start: the head is enough unless a file has
        // very many recipients.
        let data = if crate::parse::pem::find(head, b"\n---").is_some() {
            head.to_vec()
        } else {
            view.read_at(0, MAX_HEADER)?.to_vec()
        };
        match header(&data) {
            Some(h) => emit(&h, "age v1", size, &occurrence, out),
            None => {
                let spec = AlgorithmSpec::unknown("age header not read");
                let asset = Asset::algorithm(spec, Basis::Assumed, occurrence)
                    .with("read", "false")
                    .with(
                        "read.reason",
                        "the age header has no recipient stanza that could be read",
                    );
                out.add(asset);
            }
        }
        return Ok(());
    }
    if !looks_like_text(head) {
        return Ok(());
    }
    let marked = |text: &[u8]| {
        (
            find(text, b"AGE-").is_some(),
            find(text, signify::COMMENT.as_bytes()).is_some(),
        )
    };
    let in_head = marked(head);
    let rel = view.rel().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read |= in_head.0 || in_head.1;
        return Ok(());
    };
    // A key may stand anywhere in a text, also far behind its start.
    let (identity, comment) = marked(data);
    if identity || comment {
        let text = zeroize::Zeroizing::new(String::from_utf8_lossy(data).into_owned());
        if identity {
            identities(&text, &rel, cx, out);
        }
        if comment {
            signify::read_text(&text, &rel, cx, out);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;

    fn file(stanzas: &[&str]) -> Vec<u8> {
        let mut text = String::from("age-encryption.org/v1\n");
        for s in stanzas {
            text.push_str("-> ");
            text.push_str(s);
            text.push_str("\nYWJjZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXo\n");
        }
        text.push_str("--- bWFjbWFjbWFjbWFj\n");
        let mut bytes = text.into_bytes();
        bytes.extend([0x42; 64]);
        bytes
    }

    fn names(found: &Found) -> Vec<String> {
        found.assets.iter().map(|a| a.name.clone()).collect()
    }

    #[test]
    fn a_classical_recipient_is_x25519() {
        let h = header(&file(&["X25519 abcdef"])).unwrap();
        let mut found = Found::new();
        emit(
            &h,
            "age v1",
            1000,
            &Occurrence::at("d/backup.age"),
            &mut found,
        );
        let n = names(&found);
        assert!(n.contains(&"x25519".to_string()));
        assert!(n.contains(&"ChaCha20-Poly1305".to_string()));
        assert!(n.contains(&"age encrypted data: backup.age".to_string()));
        assert!(!found.partly_read);
    }

    #[test]
    fn a_post_quantum_recipient_is_a_hybrid_not_x25519() {
        let h = header(&file(&["mlkem768x25519 abc"])).unwrap();
        let mut found = Found::new();
        emit(&h, "age v1", 1000, &Occurrence::at("a.age"), &mut found);
        let n = names(&found);
        assert!(n.contains(&"mlkem768x25519".to_string()));
        assert!(!n.contains(&"x25519".to_string()));
    }

    #[test]
    fn mixed_recipients_are_all_listed_and_grease_is_ignored() {
        let h = header(&file(&[
            "X25519 a",
            "ssh-rsa b c",
            "abc-grease x",
            "scrypt c2FsdA 18",
            "X25519 d",
        ]))
        .unwrap();
        assert_eq!(h.stanzas, 4);
        assert_eq!(h.kinds.len(), 3);
        assert_eq!(h.scrypt_log_n, Some(18));
        let mut found = Found::new();
        emit(&h, "age v1", 10, &Occurrence::at("a.age"), &mut found);
        let n = names(&found);
        assert!(n.contains(&"RSA-OAEP-SHA-256".to_string()));
        assert!(n.contains(&"scrypt".to_string()));
        let file_asset = found
            .assets
            .iter()
            .find(|a| a.name.starts_with("age encrypted"))
            .unwrap();
        assert_eq!(file_asset.properties.get("kdf.scrypt.logN").unwrap(), "18");
        // The RSA key's size is not in the stanza: the weakest basis wins.
        assert_eq!(file_asset.basis, Basis::FamilyOnly);
    }

    #[test]
    fn an_unknown_stanza_type_is_reported_as_unknown() {
        let h = header(&file(&["future-kem abc"])).unwrap();
        let mut found = Found::new();
        emit(&h, "age v1", 10, &Occurrence::at("a.age"), &mut found);
        assert!(names(&found)
            .iter()
            .any(|n| n.contains("future-kem not recognised")));
    }

    #[test]
    fn a_header_without_its_end_is_partly_read() {
        let mut data = b"age-encryption.org/v1\n-> X25519 abc\nYWJj\n".to_vec();
        data.extend([0x41; 10]);
        let h = header(&data).unwrap();
        assert!(h.partly_read);
    }

    #[test]
    fn what_is_not_an_age_header_is_not_read() {
        assert!(header(b"age-encryption.org/v2\n-> X25519 a\n--- x\n").is_none());
        assert!(header(b"age-encryption.org/v1\n--- x\n").is_none());
        assert!(header(b"age-encryption.org/v1\n->  \n--- x\n").is_none());
        assert!(header(b"").is_none());
    }

    /// SOPS writes one armored age file for each recipient, all in the
    /// settings at the end of the file that it encrypts.
    #[test]
    fn two_armored_files_in_one_text_are_two_entries() {
        use base64::Engine;
        let armored = |stanzas: &[&str]| {
            let body = base64::engine::general_purpose::STANDARD.encode(file(stanzas));
            let lines: Vec<&str> = (0..body.len())
                .step_by(64)
                .map(|at| &body[at..body.len().min(at + 64)])
                .collect();
            format!(
                "        - recipient: name\n          enc: |\n            -----BEGIN AGE ENCRYPTED \
                 FILE-----\n            {}\n            -----END AGE ENCRYPTED FILE-----\n",
                lines.join("\n            ")
            )
        };
        let entries = |blocks: &[&str]| {
            let text = format!("data: ENC\nsops:\n    age:\n{}", blocks.concat());
            let limits = Limits::default();
            let cx = Ctx {
                limits: &limits,
                now_unix: 0,
            };
            let mut view = FileView::from_bytes("secret.yaml", text.into_bytes(), &limits);
            let mut found = Found::new();
            crate::readers::pemfile::read(&mut view, &cx, &mut found).unwrap();
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(found);
            inventory.finish();
            let mut entries: Vec<(Option<u32>, String, String, String)> = inventory
                .assets()
                .filter(|a| a.name.starts_with("age encrypted data"))
                .map(|a| {
                    assert_eq!(a.occurrences.len(), 1, "{:?}", a.occurrences);
                    (
                        a.occurrences[0].line,
                        a.properties["age.stanzaTypes"].clone(),
                        a.properties["age.recipientStanzas"].clone(),
                        a.bom_ref.clone(),
                    )
                })
                .collect();
            entries.sort();
            entries
        };
        let (key, password) = (armored(&["X25519 abcdef"]), armored(&["scrypt c2FsdA 18"]));
        let two = entries(&[&key, &password]);
        let said: Vec<_> = two
            .iter()
            .map(|e| (e.0, e.1.as_str(), e.2.as_str()))
            .collect();
        assert_eq!(said, [(Some(6), "X25519", "1"), (Some(14), "scrypt", "1")]);
        // The first has the identifier that it has alone.
        assert_eq!(entries(&[&key]), two[..1]);
    }

    #[test]
    fn identity_files_are_private_keys_stored_in_the_clear() {
        let text = "# created: 2026-01-01\n# public key: age1qqqq\nAGE-SECRET-KEY-1QQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQQ\n";
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 0,
        };
        let mut found = Found::new();
        identities(text, "key.txt", &cx, &mut found);
        let key = found
            .assets
            .iter()
            .find(|a| a.name == "x25519 private key")
            .unwrap();
        assert_eq!(key.properties.get("protection").unwrap(), "none");
        assert_eq!(key.occurrences[0].line, Some(3));
        // The identity itself is nowhere in the result.
        assert!(!format!("{found:?}").contains("AGE-SECRET-KEY"));
    }
}
