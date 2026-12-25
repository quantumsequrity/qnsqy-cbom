//! Data encrypted under a password by two common tools: Ansible Vault and
//! `openssl enc`.
//!
//! An Ansible Vault file says which cipher it uses in its first line
//! (`$ANSIBLE_VAULT;1.1;AES256`). How the key is derived from the password
//! is not in the file: the format fixes it.
//!
//! The output of `openssl enc` starts with `Salted__` and a salt. Neither
//! the cipher nor the key derivation is in the file: both were options on
//! the command line that wrote it. The data is reported as encrypted, with
//! the algorithm not known.
//!
//! Both are symmetric: a quantum computer does not break them. They are in
//! the inventory because a migration plan needs to know where password-
//! encrypted data lies and which of it uses an old key derivation.

use super::{keys, withheld, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, Function, HashAlg, MaterialAsset,
    MaterialType, Mode, Occurrence, Related,
};
use crate::parse::looks_like_text;
use crate::parse::pem::find;

/// What this reader looks for.
pub const ABOUT: &str = "Data encrypted under a password by Ansible Vault or by `openssl enc`";

/// Why the cipher of a vault is not known
pub(super) const CIPHER_NOT_KNOWN: &str = "the vault names a cipher this tool does not know";
/// Why nothing is known of what `openssl enc` wrote
pub(super) const NOTHING_STATED: &str = "the file states neither its cipher nor how the key was \
     derived from the password: both were options of the command that wrote it";
/// The first bytes of `openssl enc` output with a salt.
const OPENSSL_MAGIC: &[u8] = b"Salted__";
/// The same, in the base64 that `openssl enc -a` writes.
const OPENSSL_MAGIC_BASE64: &[u8] = b"U2FsdGVkX1";
/// The start of an Ansible Vault header.
const ANSIBLE: &[u8] = b"$ANSIBLE_VAULT;";
/// The most vault blocks reported from one file.
const MAX_BLOCKS: usize = 200;

fn ciphertext(
    name: String,
    format: &str,
    what: &str,
    size_bytes: Option<u64>,
    occurrence: &Occurrence,
) -> (String, MaterialAsset, Asset) {
    let mut material = MaterialAsset::new(MaterialType::Ciphertext);
    material.format = Some(format.to_string());
    material.size_bits = size_bytes.and_then(|s| s.checked_mul(8));
    let id = keys::public_id(
        format!(
            "{what} at {} {}",
            occurrence.location,
            occurrence.line.map_or(String::new(), |l| l.to_string())
        )
        .as_bytes(),
    );
    let bom_ref = format!("crypto/ciphertext/{id}");
    let asset = Asset::new(
        bom_ref.clone(),
        name,
        AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::Ciphertext))),
        Basis::Read,
        occurrence.clone(),
    )
    .with("kind", "encrypted-data");
    (bom_ref, material, asset)
}

/// One Ansible Vault block. `header` is its first line.
fn ansible(
    header: &str,
    file: &str,
    whole_file: bool,
    size: u64,
    occurrence: &Occurrence,
    out: &mut Found,
) {
    // $ANSIBLE_VAULT;<format version>;<cipher>[;<vault id>]
    let mut fields = header.trim().split(';');
    let _magic = fields.next();
    let version = fields.next().unwrap_or("");
    let cipher_name = fields.next().unwrap_or("");
    let (bom_ref, mut material, mut asset) = ciphertext(
        format!("Ansible Vault encrypted data: {file}"),
        "Ansible Vault",
        "ansible vault",
        whole_file.then_some(size),
        occurrence,
    );
    let mut references = Vec::new();
    let cipher = match cipher_name {
        // The format's AES256 is AES-256 in counter mode with an HMAC.
        "AES256" => AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Ctr),
        // The first format: the header says AES and no more.
        "AES" => AlgorithmSpec::new(Family::Aes),
        other => AlgorithmSpec::unknown(format!(
            "Ansible Vault cipher {}",
            withheld::name_only(other).unwrap_or(withheld::NOT_SHOWN)
        )),
    };
    let stated = cipher.family != Family::Unknown;
    let reference = keys::emit_algorithm(
        out,
        &cipher,
        Basis::Read,
        occurrence,
        &[Function::Encrypt],
        None,
    );
    material
        .related
        .push(Related::new("contentEncryptionAlgorithm", &reference));
    material.algorithm = Some(reference.clone());
    references.push(reference);
    if cipher_name == "AES256" {
        // Fixed by the format for versions 1.1 and 1.2, not written in the
        // file.
        for (role, function, spec) in [
            (
                "keyDerivation",
                Function::Keyderive,
                AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha256),
            ),
            (
                "integrityAlgorithm",
                Function::Tag,
                AlgorithmSpec::new(Family::Hmac).with_digest(HashAlg::Sha256),
            ),
        ] {
            let reference =
                keys::emit_algorithm(out, &spec, Basis::Assumed, occurrence, &[function], None);
            material.related.push(Related::new(role, &reference));
            references.push(reference);
        }
        asset = asset.with("protection.kdf.iterations", "10000").with(
            "protection.kdf.basis",
            "fixed by the Ansible Vault format, not stated in the file",
        );
    }
    asset.kind = AssetKind::Material(Box::new(material));
    asset = asset
        .with(
            "vault.formatVersion",
            version.chars().take(10).collect::<String>(),
        )
        .with("protection", "password");
    if !stated {
        asset = asset
            .with("read", "false")
            .with("read.reason", CIPHER_NOT_KNOWN);
    }
    out.add(asset);
    for reference in references {
        out.uses(&bom_ref, &reference);
    }
}

/// The output of `openssl enc`.
fn openssl_enc(file: &str, size: u64, encoded: bool, occurrence: &Occurrence, out: &mut Found) {
    let (_, material, mut asset) = ciphertext(
        format!("OpenSSL enc encrypted data: {file}"),
        if encoded {
            "OpenSSL enc (base64)"
        } else {
            "OpenSSL enc"
        },
        "openssl enc",
        (!encoded).then_some(size),
        occurrence,
    );
    asset.kind = AssetKind::Material(Box::new(material));
    asset.basis = Basis::Assumed;
    out.add(
        asset
            .with("protection", "password")
            .with("read", "false")
            .with("read.reason", NOTHING_STATED),
    );
}

/// Read one file.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let name = view.written_name().to_string();
    let size = view.size();
    let head = view.head();
    if head.starts_with(OPENSSL_MAGIC) && size >= 16 {
        let occurrence = Occurrence::at(&rel).offset(0);
        openssl_enc(&name, size, false, &occurrence, out);
        return Ok(());
    }
    if !looks_like_text(head) {
        return Ok(());
    }
    if head.starts_with(OPENSSL_MAGIC_BASE64) {
        let occurrence = Occurrence::at(&rel).line(1);
        openssl_enc(&name, size, true, &occurrence, out);
        return Ok(());
    }
    let whole_file = head.starts_with(ANSIBLE);
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        return Ok(());
    };
    if find(data, ANSIBLE).is_none() {
        return Ok(());
    }
    let text = crate::parse::text(data);
    let mut blocks = 0usize;
    for (index, line) in text.lines().enumerate() {
        let Some(position) = line.find("$ANSIBLE_VAULT;") else {
            continue;
        };
        let header = line.get(position..).unwrap_or(line);
        // The version of the format follows the mark. Without one, a text
        // names the mark, and holds nothing that is encrypted.
        let stated = (whole_file && index == 0)
            || header
                .get(ANSIBLE.len()..)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()));
        if !stated {
            continue;
        }
        if blocks >= MAX_BLOCKS {
            out.partly_read = true;
            break;
        }
        blocks += 1;
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let occurrence = Occurrence::at(&rel).line(number);
        ansible(
            header,
            &name,
            whole_file && index == 0,
            size,
            &occurrence,
            out,
        );
    }
    Ok(())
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

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    #[test]
    fn a_vault_file_names_its_cipher() {
        let found = scan(
            "secrets.yml",
            b"$ANSIBLE_VAULT;1.1;AES256\n62313365396662343061393464336163383764373764613633653634306231386433626436623361\n",
        );
        let data = found
            .assets
            .iter()
            .find(|a| a.name == "Ansible Vault encrypted data: secrets.yml")
            .unwrap();
        assert_eq!(data.properties["vault.formatVersion"], "1.1");
        assert_eq!(data.properties["protection.kdf.iterations"], "10000");
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.contains(&"AES-256-CTR"));
        assert!(names.contains(&"PBKDF2-SHA-256"));
        assert!(names.contains(&"HMAC-SHA-256"));
        match &data.kind {
            AssetKind::Material(m) => {
                assert_eq!(m.kind, MaterialType::Ciphertext);
                assert!(m.size_bits.is_some());
                assert_eq!(m.related.len(), 3);
            }
            _ => panic!("not material"),
        }
        // Symmetric and password-based: no quantum finding.
        assert!(rules(found)
            .iter()
            .all(|r| !r.starts_with("quantum/harvest")));
    }

    #[test]
    fn vault_values_inside_a_file_are_found_with_their_lines() {
        let text = "db_user: app\ndb_password: !vault |\n          $ANSIBLE_VAULT;1.2;AES256;prod\n          6231336539666234\napi_key: !vault |\n          $ANSIBLE_VAULT;1.1;AES256\n          6231336539666234\n";
        let found = scan("group_vars/all.yml", text.as_bytes());
        let blocks: Vec<&Asset> = found
            .assets
            .iter()
            .filter(|a| a.name.starts_with("Ansible Vault"))
            .collect();
        assert_eq!(blocks.len(), 2);
        assert_eq!(blocks[0].occurrences[0].line, Some(3));
        assert_eq!(blocks[1].occurrences[0].line, Some(6));
        assert_eq!(blocks[0].properties["vault.formatVersion"], "1.2");
        assert_ne!(blocks[0].bom_ref, blocks[1].bom_ref);
    }

    #[test]
    fn openssl_enc_output_is_encrypted_data_with_the_algorithm_not_known() {
        let mut bytes = b"Salted__".to_vec();
        bytes.extend_from_slice(&[7u8; 40]);
        let found = scan("backup.enc", &bytes);
        assert_eq!(found.assets.len(), 1);
        let data = &found.assets[0];
        assert_eq!(data.name, "OpenSSL enc encrypted data: backup.enc");
        assert_eq!(data.properties["read"], "false");
        assert_eq!(data.basis, Basis::Assumed);
        assert_eq!(rules(found), vec!["review/not-identified"]);
        let encoded = scan(
            "backup.txt",
            b"U2FsdGVkX1+abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG=\n",
        );
        assert_eq!(encoded.assets.len(), 1);
        assert_eq!(encoded.assets[0].occurrences[0].line, Some(1));
    }

    #[test]
    fn other_files_give_nothing() {
        assert!(scan("a.txt", b"Salted").is_empty());
        assert!(scan("a.txt", b"plain text about ANSIBLE_VAULT\n").is_empty());
        assert!(scan("a.bin", &[0u8, 1, 2, 3]).is_empty());
    }
}
