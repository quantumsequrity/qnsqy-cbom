//! Keys and signatures of minisign and of signify, with which OpenBSD signs
//! its releases.
//!
//! Both write a line that begins with `untrusted comment: ` and a line of
//! base64 under it. The first two bytes in the base64 name the algorithm, and
//! its length says what it is. A private key without a password lies there in
//! the clear, and nothing in the file says so in words.
//!
//! Sources: "Signature format", "Public key format" and "Secret key format" on
//! the page of minisign, and `minisign.h` of its source; `signify.c` of
//! OpenBSD (`struct pubkey`, `struct sig`, `struct enckey`) and signify(1).

use super::keys::{self, Encryption, KeyProtection};
use super::Ctx;
use crate::model::{AlgorithmSpec, Asset, Basis, Curve, Family, Found, HashAlg, Occurrence};
use crate::parse::{be_u32, pem};
use zeroize::Zeroizing;

/// What the line above the base64 begins with.
pub const COMMENT: &str = "untrusted comment: ";
/// What the line under a signature of minisign begins with. It is signed too.
const TRUSTED: &str = "trusted comment: ";

/// The lengths of what the base64 holds. Each begins with the algorithm (2
/// bytes); a public key and a signature go on with the number of the key (8).
const PUBLIC_KEY: usize = 2 + 8 + 32;
const SIGNATURE: usize = 2 + 8 + 64;
/// With SLH-DSA-SHA2-128s, whose signatures have 7856 bytes (FIPS 205, table 2).
const LONG_SIGNATURE: usize = 2 + 8 + 7856;
/// minisign: key derivation, checksum, salt, two limits, then the number of
/// the key, both halves of the key and the checksum.
const MINISIGN_KEY: usize = 2 + 2 + 2 + 32 + 8 + 8 + 8 + 64 + 32;
/// signify: key derivation, rounds, salt, checksum, the number of the key,
/// both halves of the key.
const SIGNIFY_KEY: usize = 2 + 2 + 4 + 16 + 8 + 8 + 64;

const EITHER: &str = "minisign or signify";
const MINISIGN: &str = "minisign";
const SIGNIFY: &str = "signify";

/// The algorithm that the first two bytes name, with its object identifier.
fn algorithm(data: &[u8]) -> Option<(AlgorithmSpec, &'static str)> {
    match data.get(..2)? {
        // With `ED` the signature is made over a hash of the file.
        b"Ed" | b"ED" => {
            let spec = AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519);
            Some((spec, "1.3.101.112"))
        }
        b"SL" => {
            let spec = AlgorithmSpec::new(Family::SlhDsa).set("SLH-DSA-SHA2-128s");
            Some((spec, "2.16.840.1.101.3.4.3.20"))
        }
        _ => None,
    }
}

/// A line without what stands before each line of its text: spaces, or the
/// mark of a comment.
fn under<'t>(line: &'t str, before: &str) -> &'t str {
    line.strip_prefix(before).unwrap_or(line).trim_start()
}

/// The bytes in the base64 at the start of a line.
fn decoded(line: &str) -> Zeroizing<Vec<u8>> {
    let of_base64 = |c: char| c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '=');
    let end = line.find(|c| !of_base64(c)).unwrap_or(line.len());
    let run = line.get(..end).and_then(pem::decode_base64_run);
    run.unwrap_or_default()
}

/// Read each key and each signature in a text.
pub fn read_text(text: &str, rel: &str, cx: &Ctx<'_>, out: &mut Found) {
    let mut lines = text.lines();
    let mut number = 0u32;
    let mut at_start = true;
    while let Some(line) = lines.next() {
        number = number.saturating_add(1);
        if number as usize > cx.limits.text_max_lines {
            out.partly_read = true;
            return;
        }
        let line = line.trim_start_matches('\u{feff}');
        let Some((before, comment)) = line.split_once(COMMENT) else {
            at_start &= line.trim().is_empty();
            continue;
        };
        // Both programs want the comment at the very start of a file.
        let own_file = at_start && before.is_empty();
        at_start = false;
        // In a string the line breaks may be written as `\n`.
        let written = comment.contains("\\n");
        let written = written.then(|| Zeroizing::new(comment.replace("\\n", "\n")));
        let below: Vec<&str> = match &written {
            Some(text) => text.lines().skip(1).take(3).collect(),
            None => lines.clone().take(3).collect(),
        };
        let below = |nth: usize| under(below.get(nth).copied().unwrap_or_default(), before);
        let data = decoded(below(0));
        let trusted = below(1).starts_with(TRUSTED);
        let place = Occurrence::at(rel).line(number);
        if one(&data, trusted, &place, out) {
            // The signature over the comment stands under it.
            if trusted && data.len() == SIGNATURE {
                out.partly_read |= decoded(below(2)).len() != 64;
            }
        } else if own_file || (algorithm(&data).is_some() && data.len() > 10) {
            not_read(&data, place, out);
        }
    }
}

/// Report what the base64 holds. Returns false when its first bytes and its
/// length are those of nothing that this reader knows.
fn one(data: &[u8], trusted: bool, place: &Occurrence, out: &mut Found) -> bool {
    let Some((spec, oid)) = algorithm(data) else {
        return false;
    };
    let hashed = data.starts_with(b"ED");
    let long = data.starts_with(b"SL");
    let part = |from: usize, to: usize| data.get(from..to).unwrap_or_default();
    match data.len() {
        PUBLIC_KEY if !hashed => {
            let facts = keys::raw_public_key(spec, oid, part(10, 42));
            let place = place.clone().context(format!("{EITHER} public key"));
            keys::emit_public_key(out, &facts, EITHER, &place);
        }
        SIGNATURE | LONG_SIGNATURE if (data.len() == LONG_SIGNATURE) == long => {
            let form = if hashed || long || trusted {
                MINISIGN
            } else {
                SIGNIFY
            };
            let what = format!("{form} signature");
            let place = place.clone().context(what.as_str());
            let made = keys::emit_signature(out, (&spec, Some(oid)), (&what, form), &place);
            let hash = match (hashed, long) {
                (true, _) => HashAlg::Blake2b512,
                (_, true) => HashAlg::Sha256,
                // The file itself is signed.
                _ => return true,
            };
            let place = place.context(format!("{what}, hash of the file"));
            keys::emit_hash_under(out, &made, (&hash.spec(), None), &place);
        }
        MINISIGN_KEY if !hashed => {
            let kdf = match part(2, 4) {
                b"\0\0" => None,
                b"Sc" => Some(AlgorithmSpec::new(Family::Scrypt)),
                _ => Some(AlgorithmSpec::unknown("key derivation of a minisign key")),
            };
            let password = kdf.map(|kdf| (kdf, None));
            private_key(
                (spec, oid),
                part(94, 126),
                password,
                MINISIGN,
                data,
                place,
                out,
            );
        }
        SIGNIFY_KEY if data.starts_with(b"EdBK") => {
            // Without a password the key is written with no rounds.
            let rounds = be_u32(part(4, 8)).map(u64::from).filter(|n| *n > 0);
            let password = rounds.map(|n| (AlgorithmSpec::new(Family::BcryptPbkdf), Some(n)));
            private_key(
                (spec, oid),
                part(72, 104),
                password,
                SIGNIFY,
                data,
                place,
                out,
            );
        }
        _ => return false,
    }
    true
}

/// Report a private key: `public` is its other half as the file has it when
/// there is no password, and `password` how a key is made from one.
fn private_key(
    (spec, oid): (AlgorithmSpec, &str),
    public: &[u8],
    password: Option<(AlgorithmSpec, Option<u64>)>,
    format: &str,
    data: &[u8],
    place: &Occurrence,
    out: &mut Found,
) {
    let place = place.clone().context(format!("{format} private key"));
    let Some((kdf, iterations)) = password else {
        let facts = keys::raw_public_key(spec, oid, public);
        keys::emit_private_key(out, &facts, format, KeyProtection::Clear, data, &place);
        return;
    };
    let note = "the key is joined (XOR) with what the key derivation gives: there is no cipher";
    let protection = Encryption {
        kdf: Some(kdf),
        iterations,
        notes: vec![("note".to_string(), note.to_string())],
        ..Encryption::default()
    };
    let facts = keys::bare_facts(spec, Basis::Read);
    let how = KeyProtection::Password(&protection);
    keys::emit_private_key(out, &facts, format, how, data, &place);
}

/// Say that a key or a signature was not read. The start of a private key can
/// be told: behind the algorithm it names a key derivation.
fn not_read(data: &[u8], place: Occurrence, out: &mut Found) {
    const WHY: &str = "what stands under the comment was cut off, or has a form that this tool \
                       does not know";
    let behind = data.get(2..).unwrap_or_default();
    let private = [&b"BK"[..], b"ScB2", b"\0\0B2"]
        .iter()
        .any(|start| behind.starts_with(start));
    if let (true, Some((spec, _))) = (private, algorithm(data)) {
        let mut facts = keys::bare_facts(spec, Basis::Read);
        for (name, value) in [
            ("read", "false"),
            ("read.reason", WHY),
            // The first bytes name the algorithm: more is not known.
            ("key.familyFromLabel", "true"),
        ] {
            facts.notes.push((name.to_string(), value.to_string()));
        }
        let place = place.context(format!("{EITHER} private key"));
        keys::emit_private_key(out, &facts, EITHER, KeyProtection::NotRead, data, &place);
        return;
    }
    let spec = AlgorithmSpec::unknown(format!("key or signature of {EITHER}, not read"));
    let place = place.context(format!("{EITHER} key or signature"));
    let asset = Asset::algorithm(spec, Basis::Assumed, place)
        .with("read", "false")
        .with("read.reason", WHY);
    out.add(asset);
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use crate::model::Inventory;
    use base64::engine::general_purpose::STANDARD;
    use base64::Engine as _;

    /// The entries of a file, each with the rules of its findings, and whether
    /// the file was read only in part.
    pub(in crate::readers) fn judged(name: &str, bytes: &[u8]) -> (Vec<String>, bool) {
        let found = crate::readers::tests::scan(name, bytes.to_vec());
        let partly = found.partly_read;
        let mut inventory = Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let mut said = Vec::new();
        for asset in inventory.assets() {
            let mut rules: Vec<&str> = inventory
                .findings
                .iter()
                .filter(|finding| finding.asset == asset.bom_ref)
                .map(|finding| finding.rule)
                .collect();
            rules.sort_unstable();
            rules.dedup();
            said.push(format!("{}: {}", asset.name, rules.join(", ")));
        }
        said.sort();
        (said, partly)
    }

    fn base64(parts: &[&[u8]]) -> String {
        STANDARD.encode(parts.concat())
    }

    /// A key file or a signature: the comment, and the base64 of the parts.
    fn file(comment: &str, parts: &[&[u8]]) -> String {
        format!("{COMMENT}{comment}\n{}\n", base64(parts))
    }

    /// The private key files of both programs, with the rounds or the name of
    /// the key derivation.
    fn of_minisign(algorithm: &[u8], kdf: &[u8]) -> String {
        let halves = [[0x21; 32], [0x22; 32]].concat();
        let parts = [algorithm, kdf, b"B2", &[7; 48], &[8; 8], &halves, &[9; 32]];
        file("minisign secret key", &parts)
    }

    fn of_signify(rounds: u32) -> String {
        let halves = [[0x23; 32], [0x24; 32]].concat();
        let parts = [
            &b"EdBK"[..],
            &rounds.to_be_bytes(),
            &[7; 24],
            &[8; 8],
            &halves,
        ];
        file("signify secret key", &parts)
    }

    fn a_signature_of_minisign(algorithm: &[u8], length: usize) -> String {
        let signature = vec![5; length];
        file("signature", &[algorithm, &[8; 8], &signature])
    }

    #[test]
    fn a_private_key_without_a_password_is_said_to_lie_open() {
        // The public half is judged with the private key.
        let entries = [
            "Ed25519 private key: protection/unencrypted-private-key, quantum/signature",
            "Ed25519 public key: ",
            "Ed25519: ",
        ];
        for text in [of_minisign(b"Ed", b"\0\0"), of_signify(0)] {
            let (said, partly) = judged("a.sec", text.as_bytes());
            assert_eq!(said, entries);
            assert!(!partly);
        }
        // With a password: scrypt, and the rounds of bcrypt.
        for (text, kdf, rounds) in [
            (of_minisign(b"Ed", b"Sc"), "scrypt", None),
            (of_signify(42), "bcrypt-pbkdf", Some("42")),
        ] {
            let found = crate::readers::tests::scan("a.sec", text.clone().into_bytes());
            let key = found.assets.iter().find(|a| a.name.contains("private"));
            let key = &key.unwrap().properties;
            assert_eq!(key["protection"], "password");
            assert_eq!(
                key.get("protection.kdf.iterations").map(String::as_str),
                rounds
            );
            let (said, _) = judged("a.sec", text.as_bytes());
            assert!(said.iter().any(|name| name.starts_with(kdf)), "{said:?}");
            assert!(said.contains(&"Ed25519 private key: quantum/signature".to_string()));
            assert!(!said.iter().any(|name| name.contains("unencrypted")));
        }
        // A key derivation that nobody knows is said on the key.
        let (said, _) = judged("a.sec", of_minisign(b"Ed", b"Xy").as_bytes());
        assert_eq!(
            said,
            [
                "Ed25519 private key: quantum/signature, review/not-identified",
                "Ed25519: ",
                "Unknown (key derivation of a minisign key): ",
            ]
        );
    }

    #[test]
    fn the_open_private_key_and_its_public_key_file_are_one_key() {
        let public = file("minisign public key", &[b"Ed", &[8; 8], &[0x22; 32]]);
        let reference = |text: &str, name: &str| {
            let found = crate::readers::tests::scan("a", text.as_bytes().to_vec());
            let of_name = found.assets.iter().find(|asset| asset.name == name);
            of_name.unwrap().bom_ref.clone()
        };
        let name = "Ed25519 public key";
        let private = of_minisign(b"Ed", b"\0\0");
        assert_eq!(reference(&public, name), reference(&private, name));
    }

    #[test]
    fn signatures_say_which_program_made_them_and_the_hash_they_state() {
        let trusted = format!("{TRUSTED}timestamp:1\n{}\n", base64(&[&[6; 64]]));
        let mini = |algorithm: &[u8]| a_signature_of_minisign(algorithm, 64) + &trusted;
        let signature = "signature (Ed25519): quantum/signature";
        for (text, want) in [
            (
                mini(b"ED"),
                vec![
                    "BLAKE2b-512: ".to_string(),
                    "Ed25519: ".to_string(),
                    format!("minisign {signature}"),
                ],
            ),
            (
                mini(b"Ed"),
                vec!["Ed25519: ".to_string(), format!("minisign {signature}")],
            ),
            (
                a_signature_of_minisign(b"Ed", 64),
                vec!["Ed25519: ".to_string(), format!("signify {signature}")],
            ),
        ] {
            assert_eq!(judged("a.sig", text.as_bytes()), (want, false));
        }
        // The signature over the trusted comment is missing.
        let short = a_signature_of_minisign(b"ED", 64) + TRUSTED + "timestamp:1\n";
        assert!(judged("a.minisig", short.as_bytes()).1);
        // The list of hashes that OpenBSD signs stands under the signature.
        let list = a_signature_of_minisign(b"Ed", 64) + "SHA256 (a.tgz) = 0123\n";
        assert!(judged("SHA256.sig", list.as_bytes())
            .0
            .contains(&format!("signify {signature}")));
    }

    #[test]
    fn keys_and_signatures_with_slh_dsa_are_post_quantum() {
        let name = "SLH-DSA-SHA2-128s";
        let signature = a_signature_of_minisign(b"SL", 7856) + TRUSTED + "timestamp:1\n";
        let public = file("minisign2 public key", &[b"SL", &[8; 8], &[1; 32]]);
        let rule = "quantum/post-quantum";
        let open = "protection/unencrypted-private-key";
        for (text, what) in [
            (public, format!("{name} public key: {rule}")),
            (signature, format!("minisign signature ({name}): {rule}")),
            (
                of_minisign(b"SL", b"\0\0"),
                format!("{name} private key: {open}, {rule}"),
            ),
        ] {
            let (said, partly) = judged("a", text.as_bytes());
            assert!(said.contains(&what), "{what}: {said:?}");
            assert!(!partly);
        }
    }

    #[test]
    fn a_key_in_another_text_is_found_and_each_key_is_an_entry() {
        let key = of_minisign(b"Ed", b"\0\0");
        let open = "protection/unencrypted-private-key";
        let count = |name: &str, text: &str| {
            let (said, _) = judged(name, text.as_bytes());
            said.iter().filter(|entry| entry.contains(open)).count()
        };
        let lines: Vec<&str> = key.lines().collect();
        for (name, text) in [
            (
                "secret.yaml",
                format!("key: |\n  {}\n  {}\n", lines[0], lines[1]),
            ),
            ("sign.sh", format!("# {}\n# {}\necho\n", lines[0], lines[1])),
            ("sign.go", format!("// {}\n// {}\n", lines[0], lines[1])),
            (
                "a.json",
                format!("{{\"key\": \"{}\"}}\n", key.replace('\n', "\\n")),
            ),
            ("a.env", format!("KEY=\"{}\n{}\"\n", lines[0], lines[1])),
            ("a.key", key.replace('\n', "\r\n")),
            ("a.key", format!("\u{feff}{key}")),
        ] {
            assert_eq!(count(name, &text), 1, "{name}: {text}");
        }
        // Two keys in one file, and the same key twice.
        assert_eq!(count("a.key", &(key.clone() + &of_signify(0))), 2);
        assert_eq!(count("a.key", &(key.clone() + &key)), 1);
    }

    #[test]
    fn what_was_cut_off_or_is_not_known_is_said_and_an_example_is_not() {
        let unread = "review/not-identified";
        let nothing = format!("Unknown (key or signature of {EITHER}, not read): {unread}");
        let private = format!("Ed25519 private key: quantum/signature, {unread}");
        let key = of_minisign(b"Ed", b"\0\0");
        let start = |text: &str, length: usize| text[..length].to_string();
        for (text, want) in [
            // The comment alone, a word, and an algorithm that is not known.
            (format!("{COMMENT}minisign public key\n"), &nothing),
            (format!("{COMMENT}a\nnot base64!\n"), &nothing),
            (file("a", &[b"XY", &[8; 40]]), &nothing),
            (file("a", &[b"ED", &[8; 40]]), &nothing),
            (start(&a_signature_of_minisign(b"Ed", 64), 80), &nothing),
            (start(&key, key.len() / 2), &private),
            (start(&of_signify(0), 100), &private),
        ] {
            let (said, _) = judged("a.key", text.as_bytes());
            assert!(said.contains(want), "{text}: {said:?}");
        }
        // In a document that explains the format nothing stands under it.
        for text in [
            "The file:\n\nuntrusted comment: minisign public key\nRWQ...\n",
            "untrusted comment: <arbitrary text>\nbase64(<signature_algorithm> || <key_id>)\n",
            "#define COMMENTHDR \"untrusted comment: \"\n#define COMMENTHDRLEN 19\n",
        ] {
            let text = format!("Notes\n{text}");
            assert_eq!(
                judged("notes.md", text.as_bytes()),
                (vec![], false),
                "{text}"
            );
        }
    }
}
