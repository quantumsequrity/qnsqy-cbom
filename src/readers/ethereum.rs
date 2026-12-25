//! Ethereum keystore files.
//!
//! A version 3 keystore (the "Web3 Secret Storage Definition") holds one
//! account key, encrypted under a password: the file names the cipher, the
//! key derivation function and its cost. The account key itself is a
//! secp256k1 key used for ECDSA signatures; that follows from the format,
//! not from a field of the file, and the asset says so.
//!
//! A version 4 keystore (EIP-2335) holds a validator key on the curve
//! BLS12-381 in the same way.
//!
//! Both kinds of key sign transactions: a large quantum computer that
//! recovers the private key from the public key can sign in the owner's
//! name.

use super::keys::{self, Encryption, KeyProtection};
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{AlgorithmSpec, Basis, Curve, Family, Found, HashAlg, Mode, Occurrence};
use crate::parse::looks_like_text;
use crate::parse::pem::find;
use serde_json::{Map, Value};

/// What this reader looks for.
pub const ABOUT: &str = "Ethereum keystore files: Web3 Secret Storage version 3 (account keys) \
     and EIP-2335 version 4 (validator keys)";

/// The largest keystore file read.
const MAX_TEXT: u64 = 1024 * 1024;

fn text<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a str> {
    obj.get(name).and_then(Value::as_str)
}

fn object<'a>(obj: &'a Map<String, Value>, name: &str) -> Option<&'a Map<String, Value>> {
    obj.get(name).and_then(Value::as_object)
}

fn clip(text: &str) -> String {
    text.chars().take(120).collect()
}

/// The bytes of a hexadecimal text, with or without `0x`.
fn unhex(text: &str) -> Option<Vec<u8>> {
    let digits = text.strip_prefix("0x").unwrap_or(text);
    if digits.is_empty() || !digits.len().is_multiple_of(2) || digits.len() > 4096 {
        return None;
    }
    let mut out = Vec::with_capacity(digits.len() / 2);
    let mut chars = digits.chars();
    while let (Some(high), Some(low)) = (chars.next(), chars.next()) {
        let byte = high.to_digit(16)? * 16 + low.to_digit(16)?;
        out.push(u8::try_from(byte).ok()?);
    }
    Some(out)
}

/// The cipher a keystore names (`aes-128-ctr`).
fn cipher(name: &str) -> AlgorithmSpec {
    let aes = |bits, mode| AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode);
    match name.to_ascii_lowercase().as_str() {
        "aes-128-ctr" => aes(128, Mode::Ctr),
        "aes-256-ctr" => aes(256, Mode::Ctr),
        "aes-128-cbc" => aes(128, Mode::Cbc),
        "aes-256-cbc" => aes(256, Mode::Cbc),
        other => AlgorithmSpec::unknown(format!("keystore cipher {}", clip(other))),
    }
}

/// The password protection a keystore describes: the function, its
/// parameters, and the cipher.
fn protection(
    function: &str,
    params: Option<&Map<String, Value>>,
    cipher_name: &str,
) -> Encryption {
    let number = |name: &str| params.and_then(|p| p.get(name)).and_then(Value::as_u64);
    let mut notes: Vec<(String, String)> = Vec::new();
    let mut iterations = None;
    let kdf = match function.to_ascii_lowercase().as_str() {
        "scrypt" => {
            // The cost of scrypt is its three parameters, not a count of
            // iterations.
            for (param, name) in [
                ("n", "kdf.n"),
                ("r", "kdf.r"),
                ("p", "kdf.p"),
                ("dklen", "kdf.dklen"),
            ] {
                if let Some(value) = number(param) {
                    notes.push((name.to_string(), value.to_string()));
                }
            }
            AlgorithmSpec::new(Family::Scrypt)
        }
        "pbkdf2" => {
            iterations = number("c");
            let prf = params.and_then(|p| text(p, "prf")).unwrap_or("");
            let digest = match prf.to_ascii_lowercase().as_str() {
                "hmac-sha256" => Some(HashAlg::Sha256),
                "hmac-sha512" => Some(HashAlg::Sha512),
                "hmac-sha1" => Some(HashAlg::Sha1),
                _ => None,
            };
            if digest.is_none() && !prf.is_empty() {
                notes.push(("kdf.prf".to_string(), clip(prf)));
            }
            AlgorithmSpec::new(Family::Pbkdf2).maybe_digest(digest)
        }
        other => AlgorithmSpec::unknown(format!("keystore key derivation {}", clip(other))),
    };
    Encryption {
        kdf: Some(kdf),
        cipher: Some(cipher(cipher_name)),
        iterations,
        unknown_oid: None,
        notes,
    }
}

/// A version 3 keystore: one account key.
fn version3(
    obj: &Map<String, Value>,
    crypto: &Map<String, Value>,
    occurrence: &Occurrence,
    out: &mut Found,
) -> bool {
    let (Some(cipher_name), Some(kdf_name), Some(ciphertext)) = (
        text(crypto, "cipher"),
        text(crypto, "kdf"),
        text(crypto, "ciphertext"),
    ) else {
        return false;
    };
    let mut enc = protection(kdf_name, object(crypto, "kdfparams"), cipher_name);
    enc.notes.push((
        "integrity".to_string(),
        "Keccak-256 over part of the derived key and the ciphertext".to_string(),
    ));
    let mut facts = keys::bare_facts(
        AlgorithmSpec::new(Family::Ecdsa).on(Curve::Secp256k1),
        Basis::Read,
    );
    facts
        .notes
        .push(("ethereum.keystoreVersion".to_string(), "3".to_string()));
    facts.notes.push((
        "key.type.basis".to_string(),
        "defined by the format: a version 3 keystore holds a secp256k1 account key".to_string(),
    ));
    facts.notes.push((
        "key.usedForConfidentiality".to_string(),
        "false".to_string(),
    ));
    // The address names the account in public. It also tells two copies of
    // one key apart from two keys, whatever the password and salt.
    let address = text(obj, "address")
        .and_then(unhex)
        .filter(|a| a.len() == 20);
    if let Some(a) = &address {
        facts.notes.push((
            "ethereum.address".to_string(),
            format!("0x{}", crate::parse::hex(a)),
        ));
    }
    if let Some(id) = text(obj, "id") {
        facts
            .notes
            .push(("ethereum.keystoreId".to_string(), clip(id)));
    }
    // The address is public: it gives the key its identifier.
    facts.public_name = address;
    let stored = unhex(ciphertext).unwrap_or_else(|| ciphertext.as_bytes().to_vec());
    keys::emit_private_key(
        out,
        &facts,
        "Ethereum keystore (version 3)",
        KeyProtection::Password(&enc),
        &stored,
        occurrence,
    );
    true
}

/// A version 4 keystore (EIP-2335): one validator key.
fn version4(
    obj: &Map<String, Value>,
    crypto: &Map<String, Value>,
    occurrence: &Occurrence,
    out: &mut Found,
) -> bool {
    let (Some(kdf), Some(cipher_module)) = (object(crypto, "kdf"), object(crypto, "cipher")) else {
        return false;
    };
    let (Some(kdf_name), Some(cipher_name)) =
        (text(kdf, "function"), text(cipher_module, "function"))
    else {
        return false;
    };
    let mut enc = protection(kdf_name, object(kdf, "params"), cipher_name);
    if let Some(checksum) = object(crypto, "checksum").and_then(|c| text(c, "function")) {
        enc.notes.push(("integrity".to_string(), clip(checksum)));
    }
    let mut facts = keys::bare_facts(AlgorithmSpec::new(Family::Ec).set("BLS12-381"), Basis::Read);
    facts
        .notes
        .push(("ethereum.keystoreVersion".to_string(), "4".to_string()));
    facts.notes.push((
        "key.type.basis".to_string(),
        "defined by the format: a version 4 keystore (EIP-2335) holds a BLS12-381 key".to_string(),
    ));
    facts.notes.push((
        "key.usedForConfidentiality".to_string(),
        "false".to_string(),
    ));
    if let Some(path) = text(obj, "path") {
        facts
            .notes
            .push(("ethereum.derivationPath".to_string(), clip(path)));
    }
    // The public key is in the file: it identifies the key.
    let public = text(obj, "pubkey")
        .and_then(unhex)
        .filter(|p| p.len() == 48);
    let stored = public
        .clone()
        .or_else(|| text(cipher_module, "message").and_then(unhex))
        .unwrap_or_default();
    facts.public_bytes = public;
    keys::emit_private_key(
        out,
        &facts,
        "Ethereum keystore (version 4, EIP-2335)",
        KeyProtection::Password(&enc),
        &stored,
        occurrence,
    );
    true
}

/// Read one file.
pub fn read(view: &mut FileView, _cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if view.size() > MAX_TEXT || !looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let Some(data) = view.full(MAX_TEXT)? else {
        return Ok(());
    };
    let json_like = data
        .iter()
        .find(|b| !b.is_ascii_whitespace())
        .is_some_and(|b| *b == b'{');
    let has = |needle: &[u8]| find(data, needle).is_some();
    if !json_like
        || !has(b"\"version\"")
        || !(has(b"\"crypto\"") || has(b"\"Crypto\""))
        || !has(b"\"kdf\"")
    {
        return Ok(());
    }
    let Ok(Value::Object(obj)) = serde_json::from_slice::<Value>(data) else {
        return Ok(());
    };
    let Some(crypto) = object(&obj, "crypto").or_else(|| object(&obj, "Crypto")) else {
        return Ok(());
    };
    let occurrence = Occurrence::at(&rel).context("keystore".to_string());
    match obj.get("version").and_then(Value::as_u64) {
        Some(3) => version3(&obj, crypto, &occurrence, out),
        Some(4) => version4(&obj, crypto, &occurrence, out),
        _ => false,
    };
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::{Asset, AssetKind};

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn key(found: &Found) -> &Asset {
        found
            .assets
            .iter()
            .find(|a| a.name.ends_with("private key"))
            .unwrap()
    }

    const SCRYPT_V3: &str = r#"{
  "address": "00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3",
  "crypto": {
    "cipher": "aes-128-ctr",
    "cipherparams": {"iv": "000102030405060708090a0b0c0d0e0f"},
    "ciphertext": "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899",
    "kdf": "scrypt",
    "kdfparams": {"dklen": 32, "n": 262144, "p": 1, "r": 8, "salt": "0011"},
    "mac": "ffeeddccbbaa99887766554433221100ffeeddccbbaa99887766554433221100"
  },
  "id": "3198bc9c-6672-5ab3-d995-4942343ae5b6",
  "version": 3
}"#;

    #[test]
    fn a_scrypt_keystore() {
        let found = scan("UTC--2024-01-01T00-00-00Z--00a1", SCRYPT_V3);
        let asset = key(&found);
        assert_eq!(asset.name, "ECDSA-secp256k1 private key");
        assert_eq!(asset.properties["protection"], "password");
        assert_eq!(asset.properties["protection.kdf.n"], "262144");
        assert_eq!(asset.properties["protection.kdf.r"], "8");
        assert_eq!(
            asset.properties["ethereum.address"],
            "0x00a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3"
        );
        assert_eq!(asset.properties["ethereum.keystoreVersion"], "3");
        assert!(asset.properties["key.type.basis"].contains("secp256k1"));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"scrypt"));
        assert!(names.contains(&"AES-128-CTR"));
        match &asset.kind {
            AssetKind::Material(m) => {
                assert_eq!(m.format.as_deref(), Some("Ethereum keystore (version 3)"));
            }
            _ => panic!("not material"),
        }
        // The ciphertext and the MAC are not in the result.
        let dump = format!("{:?}", found.assets);
        assert!(!dump.contains("aabbccddeeff0011"));
        assert!(!dump.contains("ffeeddccbbaa9988"));
    }

    #[test]
    fn two_copies_of_one_account_are_one_asset() {
        let other = SCRYPT_V3
            .replace("aabbccddeeff0011", "1111111111111111")
            .replace("\"n\": 262144", "\"n\": 4096");
        let a = scan("one.json", SCRYPT_V3);
        let b = scan("two.json", &other);
        assert_eq!(key(&a).bom_ref, key(&b).bom_ref);
    }

    #[test]
    fn a_pbkdf2_keystore_gives_its_iteration_count() {
        let text = r#"{"Crypto":{"cipher":"aes-128-ctr","ciphertext":"aabb","cipherparams":{"iv":"00"},
            "kdf":"pbkdf2","kdfparams":{"c":262144,"dklen":32,"prf":"hmac-sha256","salt":"00"},"mac":"00"},
            "version":3}"#;
        let found = scan("key.json", text);
        let asset = key(&found);
        assert_eq!(asset.properties["protection.kdf.iterations"], "262144");
        assert!(found.assets.iter().any(|a| a.name == "PBKDF2-SHA-256"));
    }

    #[test]
    fn a_validator_keystore() {
        let pubkey = "ab".repeat(48);
        let text = format!(
            r#"{{"crypto":{{"kdf":{{"function":"scrypt","params":{{"dklen":32,"n":262144,"p":1,"r":8,"salt":"00"}},"message":""}},
            "checksum":{{"function":"sha256","params":{{}},"message":"00"}},
            "cipher":{{"function":"aes-128-ctr","params":{{"iv":"00"}},"message":"aabb"}}}},
            "pubkey":"{pubkey}","path":"m/12381/60/0/0","uuid":"x","version":4}}"#
        );
        let found = scan("keystore-m_12381_60_0_0.json", &text);
        let asset = key(&found);
        assert_eq!(asset.name, "EC-BLS12-381 private key");
        assert_eq!(
            asset.properties["ethereum.derivationPath"],
            "m/12381/60/0/0"
        );
        assert_eq!(asset.properties["protection.integrity"], "sha256");
        assert!(found
            .assets
            .iter()
            .any(|a| a.name == "EC-BLS12-381 public key"));
    }

    #[test]
    fn other_json_is_left_alone() {
        assert!(scan("a.json", r#"{"version": 3, "crypto": {"kdf": "scrypt"}}"#).is_empty());
        assert!(scan(
            "a.json",
            r#"{"version": 2, "crypto": {"kdf": "scrypt", "cipher": "x", "ciphertext": "00"}}"#
        )
        .is_empty());
        assert!(scan("a.json", r#"{"version": "3", "name": "crypto"}"#).is_empty());
        assert!(scan("a.json", "[1, 2, 3]").is_empty());
    }

    /// A keystore of one account with this function.
    fn account(kdf: &str, params: &str) -> String {
        format!(
            r#"{{"version":3,"address":"{}","crypto":{{"cipher":"aes-128-ctr","ciphertext":"{}","kdf":"{kdf}","kdfparams":{{{params}}},"mac":"00"}}}}"#,
            "ab".repeat(20),
            "11".repeat(32)
        )
    }

    /// The properties of the key that lies in these files, and the message on
    /// few rounds.
    fn copies(files: &[&String]) -> (std::collections::BTreeMap<String, String>, Option<String>) {
        let mut inventory = crate::model::Inventory::new(10);
        for (number, text) in files.iter().enumerate() {
            inventory.absorb(scan(&format!("{number}.json"), text));
        }
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let said = inventory
            .assets()
            .find(|asset| asset.properties.contains_key("ethereum.address"))
            .unwrap()
            .properties
            .clone();
        let few = inventory
            .findings
            .iter()
            .find(|found| found.rule == "protection/low-iteration-count")
            .map(|found| found.message.clone());
        (said, few)
    }

    #[test]
    fn the_copy_of_a_key_with_the_lowest_cost_counts_in_either_order() {
        let pbkdf2 = |rounds: u32, prf: &str| {
            account(
                "pbkdf2",
                &format!(r#""c":{rounds},"dklen":32,"prf":"{prf}""#),
            )
        };
        let scrypt =
            |n: u32, p: u32| account("scrypt", &format!(r#""n":{n},"r":8,"p":{p},"dklen":32"#));
        let below = |what: &str| {
            Some(format!(
                "The password-based protection uses {what}, below the recommended minimum of 1000."
            ))
        };
        let many = pbkdf2(262_144, "hmac-sha256");
        let few = pbkdf2(500, "hmac-sha256");
        let limit = pbkdf2(1000, "hmac-sha256");
        for files in [[&many, &few], [&few, &many]] {
            let (said, message) = copies(&files);
            assert_eq!(said["protection.kdf.iterations"], "500");
            assert!(!said.contains_key("protection.kdf.iterationsByFunction"));
            assert_eq!(message, below("PBKDF2-SHA-256 with 500 iterations"));
        }
        for files in [[&many, &limit], [&limit, &many]] {
            let (said, message) = copies(&files);
            assert_eq!(said["protection.kdf.iterations"], "1000");
            assert_eq!(message, None);
        }
        // A copy with another function keeps its own count.
        let other = pbkdf2(262_144, "hmac-sha512");
        let dear = scrypt(262_144, 1);
        for files in [[&other, &few], [&few, &other]] {
            let (said, message) = copies(&files);
            assert_eq!(
                said["protection.kdf.iterationsByFunction"],
                "PBKDF2-SHA-256: 500; PBKDF2-SHA-512: 262144"
            );
            assert_eq!(message, below("PBKDF2-SHA-256 with 500 iterations"));
        }
        for files in [
            [&dear, &few, &many],
            [&many, &dear, &few],
            [&few, &many, &dear],
        ] {
            let (said, message) = copies(&files);
            assert_eq!(said["protection.kdf.iterations"], "500");
            assert_eq!(message, below("PBKDF2-SHA-256 with 500 iterations"));
        }
        // The parameters of scrypt stay together: they are one cost.
        let light = scrypt(4096, 6);
        for files in [[&dear, &light], [&light, &dear]] {
            let (said, message) = copies(&files);
            assert_eq!(said["protection.kdf.n"], "4096");
            assert_eq!(said["protection.kdf.p"], "6");
            assert_eq!(message, None);
        }
        // They do so beside a copy with another function, wherever it stands.
        for files in [
            [&dear, &many, &light],
            [&dear, &light, &many],
            [&many, &dear, &light],
            [&many, &light, &dear],
            [&light, &many, &dear],
            [&light, &dear, &many],
        ] {
            let (said, message) = copies(&files);
            assert_eq!(said["protection.kdf.n"], "4096");
            assert_eq!(said["protection.kdf.r"], "8");
            assert_eq!(said["protection.kdf.p"], "6");
            assert_eq!(
                said["protection.kdf.iterationsByFunction"],
                "PBKDF2-SHA-256: 262144"
            );
            assert_eq!(message, None);
        }
    }
}
