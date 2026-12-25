//! Links between assets that lie in different files.
//!
//! An encrypted file names the key it was encrypted for: OpenPGP by a key
//! identifier, CMS by the issuer and the serial number of the recipient's
//! certificate, or by its subject key identifier. When that key or
//! certificate was found in the same scan, the two are linked. The CBOM then
//! answers the question a migration asks first: which data needs which key,
//! and so what has to be decrypted and encrypted again before a key can be
//! retired.
//!
//! A link is made only when it is not in doubt: one key with that
//! identifier, one certificate of that issuer with that serial number.
//! Otherwise the identifier stays on the asset as a fact and no link is
//! made. A serial number alone names no certificate: every issuer numbers
//! its certificates on its own, and two issuers both have a certificate
//! number 1.

pub mod files;
pub mod issuers;
pub mod stored_password;

use crate::model::{AssetKind, Inventory, MaterialType, Related, Relation, RelationKind};
use std::collections::BTreeMap;

/// The role of a linked private or public key of a recipient.
pub const RECIPIENT_KEY: &str = "recipientKey";
/// The role of a linked certificate of a recipient.
pub const RECIPIENT_CERTIFICATE: &str = "recipientCertificate";
/// The role of the linked key of a signer.
pub const SIGNER_KEY: &str = "signerKey";
/// The property of a certificate that holds the SHA-256 of its issuer's
/// name as the certificate encodes it. A CMS message names a recipient's
/// certificate by that name and the serial number.
pub const ISSUER_NAME_SHA256: &str = "x509.issuerNameSha256";

/// One key for an issuer and a serial number.
fn issuer_and_serial(issuer_sha256: &str, serial: &str) -> String {
    format!(
        "{}/{}",
        issuer_sha256.to_ascii_lowercase(),
        serial.to_ascii_uppercase()
    )
}

/// Link encrypted data and signatures to the keys and certificates they
/// name, certificates to those of their issuers, the settings of servers to
/// the files they name, and a stored password to the key store beside it,
/// where those are in the inventory. Returns the number of links made.
pub fn link(inv: &mut Inventory) -> usize {
    encrypted_data(inv) + issuers::link(inv) + files::link(inv) + stored_password::link(inv)
}

fn encrypted_data(inv: &mut Inventory) -> usize {
    // OpenPGP keys by key identifier: the private key when there is one,
    // else the public key. An identifier seen on two different keys is in
    // doubt and is not used.
    let mut pgp_private: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut pgp_public: BTreeMap<String, Option<String>> = BTreeMap::new();
    // Certificates by issuer and serial number and by subject key
    // identifier, and the private key that belongs to a public key.
    let mut by_issuer_and_serial: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut by_key_identifier: BTreeMap<String, Option<String>> = BTreeMap::new();
    let mut certificate_key: BTreeMap<String, String> = BTreeMap::new();
    let mut private_of_public: BTreeMap<String, String> = BTreeMap::new();
    let once = |map: &mut BTreeMap<String, Option<String>>, key: String, reference: &str| {
        map.entry(key)
            .and_modify(|held| {
                if held.as_deref() != Some(reference) {
                    *held = None;
                }
            })
            .or_insert_with(|| Some(reference.to_string()));
    };
    for asset in inv.assets() {
        match &asset.kind {
            AssetKind::Material(m) => {
                if let Some(id) = asset.properties.get("openpgp.keyId") {
                    let id = id.to_ascii_uppercase();
                    match m.kind {
                        MaterialType::PrivateKey => once(&mut pgp_private, id, &asset.bom_ref),
                        MaterialType::PublicKey => once(&mut pgp_public, id, &asset.bom_ref),
                        _ => {}
                    }
                }
                if m.kind == MaterialType::PrivateKey {
                    for related in m.related.iter().filter(|r| r.role == "publicKey") {
                        private_of_public.insert(related.reference.clone(), asset.bom_ref.clone());
                    }
                }
            }
            AssetKind::Certificate(cert) => {
                if let (Some(issuer), Some(serial)) =
                    (asset.properties.get(ISSUER_NAME_SHA256), &cert.serial)
                {
                    once(
                        &mut by_issuer_and_serial,
                        issuer_and_serial(issuer, serial),
                        &asset.bom_ref,
                    );
                }
                for extension in &cert.extensions {
                    if extension.name == "subjectKeyIdentifier" {
                        if let Some(identifier) = &extension.value {
                            once(
                                &mut by_key_identifier,
                                identifier.to_ascii_uppercase(),
                                &asset.bom_ref,
                            );
                        }
                    }
                }
                if let Some(key) = &cert.subject_public_key {
                    certificate_key.insert(asset.bom_ref.clone(), key.clone());
                }
            }
            _ => {}
        }
    }
    let pgp_key = |id: &str, prefer_private: bool| -> Option<String> {
        let id = id.to_ascii_uppercase();
        let private = pgp_private.get(&id).cloned().flatten();
        let public = pgp_public.get(&id).cloned().flatten();
        if prefer_private {
            private.or(public)
        } else {
            public.or(private)
        }
    };

    let mut links: Vec<(String, &'static str, String)> = Vec::new();
    for asset in inv.assets() {
        let AssetKind::Material(m) = &asset.kind else {
            continue;
        };
        for (name, value) in &asset.properties {
            let target: Option<(&'static str, String)> = match m.kind {
                MaterialType::Ciphertext
                    if name.starts_with("openpgp.recipient.") && name.ends_with(".keyId") =>
                {
                    pgp_key(value, true).map(|key| (RECIPIENT_KEY, key))
                }
                MaterialType::Ciphertext
                    if name.starts_with("cms.recipient.") && name.ends_with(".serial") =>
                {
                    // The issuer of the same recipient, stated beside the
                    // serial number. Without it there is no link.
                    name.strip_suffix("serial")
                        .and_then(|stem| asset.properties.get(&format!("{stem}issuerSha256")))
                        .and_then(|issuer| {
                            by_issuer_and_serial.get(&issuer_and_serial(issuer, value))
                        })
                        .cloned()
                        .flatten()
                        .map(|certificate| (RECIPIENT_CERTIFICATE, certificate))
                }
                MaterialType::Ciphertext
                    if name.starts_with("cms.recipient.")
                        && name.ends_with(".subjectKeyIdentifier") =>
                {
                    by_key_identifier
                        .get(&value.to_ascii_uppercase())
                        .cloned()
                        .flatten()
                        .map(|certificate| (RECIPIENT_CERTIFICATE, certificate))
                }
                MaterialType::Signature if name == "openpgp.issuerKeyId" => {
                    pgp_key(value, false).map(|key| (SIGNER_KEY, key))
                }
                _ => None,
            };
            let Some((role, to)) = target else {
                continue;
            };
            if to == asset.bom_ref {
                continue;
            }
            // The private key that goes with a recipient's certificate is
            // what decrypts the data.
            if role == RECIPIENT_CERTIFICATE {
                if let Some(private) = certificate_key
                    .get(&to)
                    .and_then(|public| private_of_public.get(public))
                {
                    links.push((asset.bom_ref.clone(), RECIPIENT_KEY, private.clone()));
                }
            }
            links.push((asset.bom_ref.clone(), role, to));
        }
    }
    links.sort();
    links.dedup();
    let count = links.len();
    for (from, role, to) in links {
        if let Some(asset) = inv.asset_mut(&from) {
            if let AssetKind::Material(m) = &mut asset.kind {
                let related = Related::new(role, &to);
                if !m.related.contains(&related) {
                    m.related.push(related);
                }
            }
        }
        inv.relate(Relation {
            from,
            kind: RelationKind::Uses,
            to,
        });
    }
    count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Asset, Basis, CertificateAsset, Found, MaterialAsset, Occurrence};
    use crate::readers::keys::{self, KeyProtection};

    fn material(reference: &str, kind: MaterialType, facts: &[(&str, &str)]) -> Asset {
        let mut asset = Asset::new(
            reference.to_string(),
            reference.to_string(),
            AssetKind::Material(Box::new(MaterialAsset::new(kind))),
            Basis::Read,
            Occurrence::at("f"),
        );
        for (name, value) in facts {
            asset = asset.with(name, *value);
        }
        asset
    }

    fn related(inv: &Inventory, reference: &str) -> Vec<(String, String)> {
        match &inv.get(reference).unwrap().kind {
            AssetKind::Material(m) => m
                .related
                .iter()
                .map(|r| (r.role.clone(), r.reference.clone()))
                .collect(),
            _ => Vec::new(),
        }
    }

    fn uses(inv: &Inventory, from: &str, to: &str) -> bool {
        inv.relations()
            .any(|r| r.from == from && r.to == to && r.kind == RelationKind::Uses)
    }

    #[test]
    fn openpgp_data_is_linked_to_the_private_key_it_was_encrypted_for() {
        let mut found = Found::new();
        found.add(material(
            "key/private",
            MaterialType::PrivateKey,
            &[("openpgp.keyId", "1122334455667788")],
        ));
        found.add(material(
            "key/public",
            MaterialType::PublicKey,
            &[("openpgp.keyId", "1122334455667788")],
        ));
        found.add(material(
            "data/1",
            MaterialType::Ciphertext,
            &[
                ("openpgp.recipient.1.keyId", "1122334455667788"),
                ("openpgp.recipient.2.keyId", "hidden"),
            ],
        ));
        found.add(material(
            "sig/1",
            MaterialType::Signature,
            &[("openpgp.issuerKeyId", "1122334455667788")],
        ));
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        assert_eq!(link(&mut inv), 2);
        assert_eq!(
            related(&inv, "data/1"),
            vec![(RECIPIENT_KEY.to_string(), "key/private".to_string())]
        );
        assert!(uses(&inv, "data/1", "key/private"));
        // A signature is checked with the public key.
        assert_eq!(
            related(&inv, "sig/1"),
            vec![(SIGNER_KEY.to_string(), "key/public".to_string())]
        );
        assert!(inv.dangling_references().is_empty());
        // Linking again changes nothing.
        assert_eq!(link(&mut inv), 2);
        assert_eq!(related(&inv, "data/1").len(), 1);
    }

    #[test]
    fn an_identifier_on_two_keys_is_in_doubt_and_makes_no_link() {
        let mut found = Found::new();
        found.add(material(
            "key/a",
            MaterialType::PublicKey,
            &[("openpgp.keyId", "AAAAAAAAAAAAAAAA")],
        ));
        found.add(material(
            "key/b",
            MaterialType::PublicKey,
            &[("openpgp.keyId", "aaaaaaaaaaaaaaaa")],
        ));
        found.add(material(
            "data/1",
            MaterialType::Ciphertext,
            &[("openpgp.recipient.1.keyId", "AAAAAAAAAAAAAAAA")],
        ));
        found.add(material(
            "data/2",
            MaterialType::Ciphertext,
            &[("openpgp.recipient.1.keyId", "BBBBBBBBBBBBBBBB")],
        ));
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        assert_eq!(link(&mut inv), 0);
        assert!(related(&inv, "data/1").is_empty());
    }

    #[test]
    fn cms_data_is_linked_to_the_certificate_and_to_its_private_key() {
        let mut found = Found::new();
        // A private key with its public half, and a certificate for that key.
        let facts = keys::rsa_from_magnitudes(&[0xC3; 256], &[1, 0, 1]).unwrap();
        let private = keys::emit_private_key(
            &mut found,
            &facts,
            "PKCS#8",
            KeyProtection::Clear,
            b"x",
            &Occurrence::at("k.pem"),
        );
        let public = keys::emit_public_key(&mut found, &facts, "PKCS#8", &Occurrence::at("k.pem"));
        let certificate = CertificateAsset {
            serial: Some("0A1B2C".to_string()),
            subject_public_key: Some(public.clone()),
            ..CertificateAsset::default()
        };
        found.add(
            Asset::new(
                "cert/1".to_string(),
                "certificate".to_string(),
                AssetKind::Certificate(Box::new(certificate)),
                Basis::Read,
                Occurrence::at("c.pem"),
            )
            .with(ISSUER_NAME_SHA256, "aa11"),
        );
        found.add(material(
            "data/1",
            MaterialType::Ciphertext,
            &[
                ("cms.recipient.1.serial", "0a1b2c"),
                ("cms.recipient.1.issuerSha256", "AA11"),
            ],
        ));
        found.add(material(
            "data/2",
            MaterialType::Ciphertext,
            &[
                ("cms.recipient.1.serial", "FFFF"),
                ("cms.recipient.1.issuerSha256", "aa11"),
            ],
        ));
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        assert_eq!(link(&mut inv), 2);
        let links = related(&inv, "data/1");
        assert!(links.contains(&(RECIPIENT_CERTIFICATE.to_string(), "cert/1".to_string())));
        assert!(links.contains(&(RECIPIENT_KEY.to_string(), private.clone())));
        assert!(uses(&inv, "data/1", &private));
        assert!(related(&inv, "data/2").is_empty());
    }

    fn certificate(
        reference: &str,
        issuer: &str,
        serial: &str,
        key_identifier: Option<&str>,
    ) -> Asset {
        let mut held = CertificateAsset {
            serial: Some(serial.to_string()),
            ..CertificateAsset::default()
        };
        if let Some(identifier) = key_identifier {
            held.extensions.push(crate::model::CertExtension {
                name: "subjectKeyIdentifier".to_string(),
                value: Some(identifier.to_string()),
                common: true,
                critical: false,
            });
        }
        Asset::new(
            reference.to_string(),
            reference.to_string(),
            AssetKind::Certificate(Box::new(held)),
            Basis::Read,
            Occurrence::at("c.pem"),
        )
        .with(ISSUER_NAME_SHA256, issuer)
    }

    #[test]
    fn the_same_serial_number_of_another_issuer_is_another_certificate() {
        // Every issuer numbers its certificates on its own: a message for
        // number 01 of issuer A is not for number 01 of issuer B.
        let mut found = Found::new();
        found.add(certificate("cert/b", "bb22", "01", None));
        found.add(material(
            "data/for-a",
            MaterialType::Ciphertext,
            &[
                ("cms.recipient.1.serial", "01"),
                ("cms.recipient.1.issuerSha256", "aa11"),
            ],
        ));
        // A serial number with no issuer beside it (a document of an older
        // version of this tool) makes no link either.
        found.add(material(
            "data/old",
            MaterialType::Ciphertext,
            &[("cms.recipient.1.serial", "01")],
        ));
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        assert_eq!(link(&mut inv), 0);
        assert!(related(&inv, "data/for-a").is_empty());
        assert!(related(&inv, "data/old").is_empty());

        // With the certificate of issuer A in the inventory, that one is linked.
        let mut found = Found::new();
        found.add(certificate("cert/a", "aa11", "01", None));
        found.add(certificate("cert/b", "bb22", "01", None));
        found.add(material(
            "data/for-a",
            MaterialType::Ciphertext,
            &[
                ("cms.recipient.1.serial", "01"),
                ("cms.recipient.1.issuerSha256", "aa11"),
            ],
        ));
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        assert_eq!(link(&mut inv), 1);
        assert_eq!(
            related(&inv, "data/for-a"),
            vec![(RECIPIENT_CERTIFICATE.to_string(), "cert/a".to_string())]
        );
    }

    #[test]
    fn a_recipient_named_by_key_identifier_is_linked_by_it() {
        let mut found = Found::new();
        found.add(certificate("cert/a", "aa11", "01", Some("0102ab")));
        found.add(certificate("cert/b", "bb22", "02", Some("ffff")));
        found.add(material(
            "data/1",
            MaterialType::Ciphertext,
            &[("cms.recipient.1.subjectKeyIdentifier", "0102AB")],
        ));
        // Two certificates with one key identifier: in doubt, no link.
        found.add(certificate("cert/c", "cc33", "03", Some("eeee")));
        found.add(certificate("cert/d", "dd44", "04", Some("EEEE")));
        found.add(material(
            "data/2",
            MaterialType::Ciphertext,
            &[("cms.recipient.1.subjectKeyIdentifier", "eeee")],
        ));
        let mut inv = Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        assert_eq!(link(&mut inv), 1);
        assert_eq!(
            related(&inv, "data/1"),
            vec![(RECIPIENT_CERTIFICATE.to_string(), "cert/a".to_string())]
        );
        assert!(related(&inv, "data/2").is_empty());
    }
}
