//! The certificates that Windows keeps in the registry.
//!
//! Each has a key of its own in its store, with one value: a list of
//! properties, of which one is the certificate. Of the others it is only read
//! whether the entry names a private key. Its container is not reported.
//!
//! What stands in a store `Disallowed` is counted and not listed: a forbidden
//! certificate is not in use. Microsoft, "Display Certificate Stores": these
//! are certificates "that you have explicitly decided not to trust".
//!
//! Source of the layout: \[MS-OSHARED\] 2.3.2.5.1 (`SerializedCertificateEntry`)
//! and 2.3.2.5.3 (`SerializedPropertyEntry`). The numbers of the properties:
//! `CertGetCertificateContextProperty` of Microsoft.

use super::{Data, Section, Source, What};
use crate::model::{Asset, AssetKind, Basis, Found, MaterialAsset, MaterialType, Occurrence};
use crate::parse::le_u32;
use crate::readers::{keys, x509, Ctx};
use std::collections::{BTreeMap, BTreeSet};

/// The store of the certificates that are not trusted.
const FORBIDDEN: &str = "Disallowed";
const FORMAT: &str = "X.509 (certificate store of Windows)";
/// The certificate itself.
const CERTIFICATE: u32 = 32;
/// Where the private key is kept (`CERT_KEY_PROV_INFO_PROP_ID`).
const KEY_INFORMATION: u32 = 2;
/// The most properties that are looked at. Windows knows about a hundred.
const MOST_PROPERTIES: usize = 1_000;

/// The names of the stores that Windows has by itself. Another name is one
/// that a program gave, and is not shown.
const STORES: [(&str, &str); 15] = [
    ("my", "MY"),
    ("root", "Root"),
    ("ca", "CA"),
    ("authroot", "AuthRoot"),
    ("disallowed", FORBIDDEN),
    ("trust", "Trust"),
    ("trustedpublisher", "TrustedPublisher"),
    ("trustedpeople", "TrustedPeople"),
    ("trusteddevices", "TrustedDevices"),
    ("smartcardroot", "SmartCardRoot"),
    ("clientauthissuer", "ClientAuthIssuer"),
    ("remote desktop", "Remote Desktop"),
    ("webhosting", "WebHosting"),
    ("addressbook", "AddressBook"),
    ("request", "REQUEST"),
];

/// The certificate in a value, and whether a private key belongs to it.
fn read(blob: &[u8]) -> Option<(&[u8], bool)> {
    let (mut at, mut found, mut key) = (0usize, None, false);
    for _ in 0..MOST_PROPERTIES {
        let rest = blob.get(at..)?;
        if rest.is_empty() {
            break;
        }
        // Its number, the kind of its encoding, its length, its content.
        let number = le_u32(rest)?;
        let length = usize::try_from(le_u32(rest.get(8..)?)?).ok()?;
        let end = length.checked_add(12)?;
        let content = rest.get(12..end)?;
        match number {
            CERTIFICATE => found = Some(content),
            KEY_INFORMATION => key = true,
            _ => {}
        }
        at = at.checked_add(end)?;
    }
    found.map(|der| (der, key))
}

/// The forbidden certificates of one file, by whose store they are in: the
/// first place, and the certificates. One that stands there twice counts once.
#[derive(Default)]
pub(super) struct Forbidden(BTreeMap<&'static str, (u32, BTreeSet<String>)>);

impl Forbidden {
    fn count(&mut self, whose: &'static str, at: u32, id: String) {
        let (first, ids) = self.0.entry(whose).or_insert((at, BTreeSet::new()));
        *first = at.min(*first);
        ids.insert(id);
    }

    /// One entry for each store. They stand in front of all others: there can
    /// be more certificates than one file may add to the report.
    pub(super) fn report(self, source: Source<'_>, out: &mut Found) {
        let entries = self.0.into_iter().map(|(whose, (first, ids))| {
            let count = ids.len();
            let what = if count == 1 {
                "certificate"
            } else {
                "certificates"
            };
            let mut material = MaterialAsset::new(MaterialType::Other);
            material.format = Some("Certificate store of Windows".to_string());
            let id = format!("Windows {FORBIDDEN} of {whose} at {}", source.rel);
            Asset::new(
                format!(
                    "crypto/windows-store/{}",
                    keys::public_id(id.as_bytes())
                ),
                format!("Certificate store {FORBIDDEN} of {whose}: {count} {what}, forbidden"),
                AssetKind::Material(Box::new(material)),
                Basis::Read,
                place(source, first, Some(FORBIDDEN), whose)
                    .context("Windows does not trust the certificates in this store"),
            )
            .with("kind", "windows-store")
            .with("windows.store", format!("{FORBIDDEN} of {whose}"))
            .with("windows.certificates", count.to_string())
            .with("windows.standing", "forbidden")
            .described(
                "Certificates that Windows is told not to trust. They are counted, not listed one by one.",
            )
        });
        out.assets.splice(0..0, entries);
    }
}

/// The name of a store, when Windows has it by itself, from the names in a
/// place that stand at a `*`: the last is the one of the entry.
fn store(names: &[String]) -> Option<&'static str> {
    let name = names.get(names.len().checked_sub(2)?)?;
    let known = STORES.iter().find(|(lower, _)| lower == name)?;
    Some(known.1)
}

/// Whether these names lead to a forbidden certificate.
pub(super) fn is_forbidden(names: &[String]) -> bool {
    store(names) == Some(FORBIDDEN)
}

/// The place of an entry of a store.
fn place(source: Source<'_>, at: u32, store: Option<&str>, whose: &str) -> Occurrence {
    let place = Occurrence::at(source.rel).symbol(match store {
        Some(store) => format!("certificate store {store} of {whose}"),
        None => format!("a certificate store of {whose}"),
    });
    if source.hive {
        place.offset(u64::from(at))
    } else {
        place.line(at)
    }
}

/// Report the certificate of an entry of a store, or count it when it is a
/// forbidden one.
pub(super) fn certificate(
    section: &Section,
    source: Source<'_>,
    cx: &Ctx<'_>,
    forbidden: &mut Forbidden,
    out: &mut Found,
) {
    let What::Certificate(whose) = section.place.what else {
        return;
    };
    // The entry of a certificate that was taken out of the store can be left
    // without its value.
    let Some((at, data)) = section.values.get("blob") else {
        return;
    };
    let store = store(&section.names);
    let place = place(source, *at, store, whose);
    let depth = cx.limits.der_max_depth;
    let read = match data {
        Data::Bytes(blob) => read(blob),
        _ => None,
    };
    if store == Some(FORBIDDEN) {
        // Read like any other, so that a damaged one is not counted.
        let mut aside = Found::new();
        let id = read.and_then(|(der, _)| {
            x509::certificate(der, FORMAT, "", cx.now_unix, depth, &place, &mut aside)
        });
        match id {
            Some(id) => forbidden.count(whose, *at, id),
            None => out.partly_read = true,
        }
        return;
    }
    let entry = read.and_then(|(der, key)| {
        let id = x509::certificate(der, FORMAT, "", cx.now_unix, depth, &place, out)?;
        Some((id, key))
    });
    let Some((id, key)) = entry else {
        out.partly_read = true;
        return;
    };
    if key {
        if let Some(asset) = out.assets.iter_mut().rev().find(|a| a.bom_ref == id) {
            asset.properties.insert(
                "windows.privateKey".to_string(),
                "Windows keeps a private key for it".to_string(),
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn property(number: u32, content: &[u8]) -> Vec<u8> {
        let length = u32::try_from(content.len()).unwrap();
        let mut property = Vec::new();
        for part in [number, 1, length] {
            property.extend(part.to_le_bytes());
        }
        property.extend(content);
        property
    }

    #[test]
    fn the_certificate_is_found_among_the_properties() {
        let certificate = property(CERTIFICATE, b"certificate");
        let hash = property(3, &[7; 20]);
        let key = property(KEY_INFORMATION, b"name of a container");
        let found = Some((&b"certificate"[..], false));
        assert_eq!(read(&certificate), found);
        assert_eq!(read(&[&hash[..], &certificate].concat()), found);
        assert_eq!(read(&[&certificate[..], &hash].concat()), found);
        let with_key = [&key[..], &certificate].concat();
        assert_eq!(read(&with_key), Some((&b"certificate"[..], true)));
        assert_eq!(read(&hash), None);
        assert_eq!(read(b""), None);
        // Cut, or with a length that is not true.
        for end in 0..with_key.len() {
            assert_eq!(read(&with_key[..end]), None, "{end}");
        }
        let mut long = certificate.clone();
        long[8..12].copy_from_slice(&u32::MAX.to_le_bytes());
        assert_eq!(read(&long), None);
        // More properties than there are.
        assert_eq!(
            read(&[property(9, b"").repeat(2_000), certificate].concat()),
            None
        );
    }
}
