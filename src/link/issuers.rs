//! Links from a certificate to the certificate of its issuer in the same scan.
//!
//! A certificate names its issuer (RFC 5280, 4.1.2.4), and by an extension the
//! key of the issuer (4.2.1.1), which the issuer states of itself (4.2.1.2).
//! Where the names are equal, and the identifiers too when both are there, the
//! two belong together. The signature is not checked: this tool has no code
//! for that. So the link is by name and key identifier, and says so. A
//! certificate with the right name and another key is no issuer, and of two
//! that fit it is not known which one signed.
//!
//! A certificate under its own name is signed by itself as a rule, and only
//! then may it leave out the key of its issuer (4.2.1.1). Two roots of one name
//! are not the issuers of each other, so there the name alone gives no link.

use crate::model::{Asset, AssetKind, Inventory, Related, Relation, RelationKind};
use std::collections::BTreeMap;

/// The role of the linked certificate of the issuer.
pub const ISSUER_CERTIFICATE: &str = "issuerCertificate";
/// The property that says what the link rests on.
pub const ISSUER_LINK: &str = "x509.issuerLink";
/// The property with the SHA-256 of the name of a certificate, as it encodes
/// it.
pub const SUBJECT_NAME_SHA256: &str = "x509.subjectNameSha256";

const BY_BOTH: &str = "by name and key identifier; the signature was not checked";
const BY_NAME: &str = "by name only, a key identifier is missing; the signature was not checked";

/// The value of an extension with a key identifier.
fn key_identifier<'a>(asset: &'a Asset, name: &str) -> Option<&'a str> {
    let AssetKind::Certificate(certificate) = &asset.kind else {
        return None;
    };
    certificate
        .extensions
        .iter()
        .find(|extension| extension.name == name)
        .and_then(|extension| extension.value.as_deref())
        .filter(|value| !value.is_empty() && value.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Whether a certificate with the right name can be the one of the issuer:
/// not when both state the key of the issuer and the two differ.
#[must_use]
pub fn may_be_issuer(certificate: &Asset, issuer: &Asset) -> bool {
    match (
        key_identifier(certificate, "authorityKeyIdentifier"),
        key_identifier(issuer, "subjectKeyIdentifier"),
    ) {
        (Some(of_issuer), Some(own)) => of_issuer.eq_ignore_ascii_case(own),
        _ => true,
    }
}

/// Whether a certificate is one that signs others. One of version 1 or 2
/// cannot say so.
fn signs_others(asset: &Asset) -> bool {
    let says = |name: &str, value: &str| asset.properties.get(name).is_some_and(|v| v == value);
    says("x509.ca", "true") || says("x509.version", "1") || says("x509.version", "2")
}

/// The certificates of one name. Of each kind the first three are enough: the
/// one that is looked at itself, the one that fits, and one more, which leaves
/// it open.
#[derive(Default)]
struct OfOneName<'a> {
    all: Vec<&'a Asset>,
    /// Those that state no key identifier
    without: Vec<&'a Asset>,
    by_key: BTreeMap<String, Vec<&'a Asset>>,
}

impl<'a> OfOneName<'a> {
    fn add(&mut self, asset: &'a Asset) {
        let by_key = match key_identifier(asset, "subjectKeyIdentifier") {
            Some(key) => self.by_key.entry(key.to_ascii_lowercase()).or_default(),
            None => &mut self.without,
        };
        for list in [by_key, &mut self.all] {
            if list.len() < 3 {
                list.push(asset);
            }
        }
    }

    /// The only one that can have signed a certificate.
    fn issuer_of(&self, asset: &Asset) -> Option<&'a Asset> {
        let empty = Vec::new();
        let (first, second) = match key_identifier(asset, "authorityKeyIdentifier") {
            Some(key) => (
                self.by_key.get(&key.to_ascii_lowercase()).unwrap_or(&empty),
                &self.without,
            ),
            None => (&self.all, &empty),
        };
        let mut fitting = first
            .iter()
            .chain(second)
            .filter(|issuer| issuer.bom_ref != asset.bom_ref);
        match (fitting.next(), fitting.next()) {
            (Some(issuer), None) => Some(issuer),
            _ => None,
        }
    }
}

/// Link the certificates. Returns the number of links made.
pub(super) fn link(inv: &mut Inventory) -> usize {
    let mut by_name: BTreeMap<&str, OfOneName<'_>> = BTreeMap::new();
    for asset in inv.assets() {
        if matches!(asset.kind, AssetKind::Certificate(_)) && signs_others(asset) {
            if let Some(name) = asset.properties.get(SUBJECT_NAME_SHA256) {
                by_name.entry(name).or_default().add(asset);
            }
        }
    }
    let mut links: Vec<(String, String, &'static str)> = Vec::new();
    for asset in inv.assets() {
        let own = |name: &str| asset.properties.get(name).map(String::as_str);
        if !matches!(asset.kind, AssetKind::Certificate(_))
            || own("x509.selfSigned") == Some("true")
        {
            continue;
        }
        let issuer = own(super::ISSUER_NAME_SHA256)
            .and_then(|name| by_name.get(name))
            .and_then(|named| named.issuer_of(asset));
        if let Some(issuer) = issuer {
            let both = key_identifier(asset, "authorityKeyIdentifier").is_some()
                && key_identifier(issuer, "subjectKeyIdentifier").is_some();
            if !both && own(SUBJECT_NAME_SHA256) == own(super::ISSUER_NAME_SHA256) {
                continue;
            }
            links.push((
                asset.bom_ref.clone(),
                issuer.bom_ref.clone(),
                if both { BY_BOTH } else { BY_NAME },
            ));
        }
    }
    let count = links.len();
    for (from, to, how) in links {
        if let Some(asset) = inv.asset_mut(&from) {
            if let AssetKind::Certificate(certificate) = &mut asset.kind {
                certificate
                    .related
                    .push(Related::new(ISSUER_CERTIFICATE, &to));
            }
            asset
                .properties
                .insert(ISSUER_LINK.to_string(), how.to_string());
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
    use crate::model::{Basis, CertExtension, CertificateAsset, Found, Occurrence};

    /// A certificate with the names of itself and of its issuer, and the key
    /// identifiers of both, none where empty.
    fn certificate(
        id: &str,
        (subject, own_key): (&str, &str),
        (issuer, issuer_key): (&str, &str),
        ca: bool,
    ) -> Asset {
        let extension = |name: &str, value: &str| CertExtension {
            name: name.to_string(),
            value: Some(value.to_string()),
            common: true,
            critical: false,
        };
        let mut body = CertificateAsset::default();
        if !own_key.is_empty() {
            body.extensions
                .push(extension("subjectKeyIdentifier", own_key));
        }
        if !issuer_key.is_empty() {
            body.extensions
                .push(extension("authorityKeyIdentifier", issuer_key));
        }
        Asset::new(
            format!("crypto/certificate/{id}"),
            id.to_string(),
            AssetKind::Certificate(Box::new(body)),
            Basis::Read,
            Occurrence::at(id),
        )
        .with("x509.ca", ca.to_string())
        .with("x509.version", "3")
        .with(
            "x509.selfSigned",
            (subject == issuer && own_key == issuer_key && !own_key.is_empty()).to_string(),
        )
        .with(SUBJECT_NAME_SHA256, subject)
        .with(super::super::ISSUER_NAME_SHA256, issuer)
    }

    /// The links that are made, as `leaf -> issuer: how`.
    fn links(certificates: &[Asset]) -> Vec<String> {
        let mut inv = Inventory::new(10);
        let mut found = Found::new();
        for certificate in certificates {
            found.add(certificate.clone());
        }
        inv.absorb(found);
        inv.finish();
        let count = link(&mut inv);
        assert!(inv.dangling_references().is_empty());
        assert_eq!(count, inv.relations().count());
        inv.assets()
            .filter_map(|asset| {
                let AssetKind::Certificate(body) = &asset.kind else {
                    return None;
                };
                let issuer = body
                    .related
                    .iter()
                    .find(|related| related.role == ISSUER_CERTIFICATE)?;
                let how = asset.properties.get(ISSUER_LINK)?;
                Some(format!(
                    "{} -> {}: {}",
                    asset.name,
                    issuer.reference.rsplit('/').next()?,
                    how.split(['.', ';', ',']).next()?
                ))
            })
            .collect()
    }

    #[test]
    fn a_certificate_is_linked_with_the_one_of_its_issuer() {
        let root = certificate("root", ("r", "aa01"), ("r", "aa01"), true);
        let middle = certificate("middle", ("m", "bb02"), ("r", "AA01"), true);
        let leaf = certificate("leaf", ("l", "cc03"), ("m", "bb02"), false);
        assert_eq!(
            links(&[root, middle, leaf]),
            [
                "leaf -> middle: by name and key identifier",
                "middle -> root: by name and key identifier",
            ]
        );
    }

    #[test]
    fn the_right_name_with_another_key_is_no_issuer() {
        let other = certificate("other", ("m", "dd04"), ("m", "dd04"), true);
        let leaf = certificate("leaf", ("l", ""), ("m", "bb02"), false);
        assert!(links(&[other.clone(), leaf.clone()]).is_empty());
        let true_one = certificate("true", ("m", "bb02"), ("r", ""), true);
        assert_eq!(
            links(&[other, leaf, true_one]),
            ["leaf -> true: by name and key identifier"]
        );
    }

    #[test]
    fn what_leaves_a_doubt_is_not_linked() {
        let leaf = certificate("leaf", ("l", ""), ("m", "bb02"), false);
        // Two certificates of one authority: the old one and the new one.
        let old = certificate("old", ("m", "bb02"), ("m", "bb02"), true);
        let new = certificate("new", ("m", "bb02"), ("r", "aa01"), true);
        assert!(links(&[leaf.clone(), old.clone(), new]).is_empty());
        // One that states its key, and one that does not.
        let unstated = certificate("unstated", ("m", ""), ("m", ""), true);
        assert!(links(&[leaf.clone(), old, unstated.clone()]).is_empty());
        // Without the identifier the name has to do, and the link says so.
        assert_eq!(links(&[leaf, unstated]), ["leaf -> unstated: by name only"]);
        // The name of a certificate that signs no others.
        let leaf = certificate("leaf", ("l", ""), ("m", ""), false);
        let end = certificate("end", ("m", ""), ("r", ""), false);
        assert!(links(&[leaf, end]).is_empty());
        // Two roots of one name that state no key of an issuer: each is its
        // own, whether they share the key or not.
        let first = certificate("first", ("m", "bb02"), ("m", ""), true);
        let second = certificate("second", ("m", "dd04"), ("m", ""), true);
        assert!(links(&[first.clone(), second]).is_empty());
        let same_key = certificate("same key", ("m", "bb02"), ("m", ""), true);
        assert!(links(&[first.clone(), same_key]).is_empty());
        // The new key of an authority, signed with the old one, says so.
        let next = certificate("next", ("m", "ee05"), ("m", "bb02"), true);
        assert_eq!(
            links(&[first, next]),
            ["next -> first: by name and key identifier"]
        );
        // A name that leads to itself.
        let own = certificate("own", ("m", "bb02"), ("m", "bb02"), true);
        assert!(links(&[own.with("x509.selfSigned", "false")]).is_empty());
    }

    #[test]
    fn very_many_certificates_of_one_name_end_quickly() {
        let mut all: Vec<Asset> = (0..20_000)
            .map(|n| {
                certificate(
                    &format!("ca{n}"),
                    ("m", &format!("{n:08x}")),
                    ("r", ""),
                    true,
                )
            })
            .collect();
        for n in 0..20_000 {
            all.push(certificate(
                &format!("leaf{n}"),
                ("l", ""),
                ("m", &format!("{n:08x}")),
                false,
            ));
        }
        let start = crate::worktime::used();
        assert_eq!(links(&all).len(), 20_000);
        assert!((crate::worktime::used() - start).as_secs() < 20);
    }
}
