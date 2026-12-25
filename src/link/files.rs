//! Links from the settings of a server to the certificate and to the private
//! key that they name, where the file is in the same scan.
//!
//! A path is looked for where the setting can mean it: as an absolute path of
//! this computer, from the top of what was scanned (the root of an image or of
//! a copied system), and from the folder of the file with the setting. A link
//! is made only when exactly one of these places holds a certificate or a
//! private key. Otherwise the setting says that its file was not found.

use crate::model::{
    Asset, AssetKind, Holds, Inventory, MaterialType, Related, Relation, RelationKind,
};
use std::collections::{BTreeMap, BTreeSet};

/// The role of a linked certificate.
pub const CERTIFICATE: &str = "certificate";
/// The role of a linked private key.
pub const PRIVATE_KEY: &str = "privateKey";
/// The property of the settings with the files they name for the certificate.
pub const CERTIFICATE_FILE: &str = "tls.certificateFile";
/// The property of the settings with the files they name for the private key.
pub const KEY_FILE: &str = "tls.keyFile";
/// The property of the settings with the files they name that were not linked.
pub const NOT_LINKED: &str = "tls.filesNotLinked";

/// The products, by the property `tls.product`, whose settings name the
/// certificate that the program itself shows as a server. The settings of the
/// others can name that of a client (OpenVPN, stunnel, Redis, MySQL, a proxy
/// on its way to the servers behind it): there the other side, and not this
/// certificate, has the key that a cipher suite speaks of.
pub(crate) const SERVERS: &[&str] = &[
    "nginx",
    "Apache httpd",
    "HAProxy",
    "Postfix (server)",
    "Dovecot",
    "PostgreSQL",
    "lighttpd",
    "vsftpd",
];

/// Why the file of a private key was not linked. The certificate beside it
/// tells the same of the key.
const NO_KEY: &str = "no private key was found there in this scan";

/// Whether the certificates that are linked with the settings are those of
/// the server itself, and all that the settings name.
#[must_use]
pub fn are_of_the_server(settings: &Asset) -> bool {
    let product = settings.properties.get("tls.product");
    let left_out = settings.properties.get(NOT_LINKED);
    product.is_some_and(|product| SERVERS.contains(&product.as_str()))
        && left_out.is_none_or(|files| {
            let mut files = files.split(" | ");
            files.all(|file| file.ends_with(&format!("({NO_KEY})")))
        })
}

/// The most certificates of one file that are linked: a chain has a few, and a
/// file with many is a list of authorities.
const MOST_IN_ONE_FILE: usize = 16;

/// What the files of a scan hold: the assets of one kind by place, in the
/// order in which they stand in the file.
type Held<'a> = BTreeMap<&'a str, BTreeSet<(Option<u32>, Option<u64>, &'a str)>>;

/// Link the settings. Returns the number of links made.
pub(super) fn link(inv: &mut Inventory) -> usize {
    let naming: Vec<&Asset> = inv
        .assets()
        .filter(|asset| !asset.names_files.is_empty())
        .collect();
    if naming.is_empty() {
        return 0;
    }
    let mut certificates: Held<'_> = BTreeMap::new();
    let mut keys: Held<'_> = BTreeMap::new();
    for asset in inv.assets() {
        let held = match &asset.kind {
            AssetKind::Certificate(_) => &mut certificates,
            AssetKind::Material(m) if m.kind == MaterialType::PrivateKey => &mut keys,
            _ => continue,
        };
        for place in &asset.occurrences {
            held.entry(&place.location).or_default().insert((
                place.line,
                place.offset,
                &asset.bom_ref,
            ));
        }
    }
    let roots = &inv.scan.roots;
    let mut links: Vec<(String, &'static str, String)> = Vec::new();
    let mut not_linked: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for asset in naming {
        let places: BTreeSet<&str> = asset
            .occurrences
            .iter()
            .map(|place| place.location.as_str())
            .collect();
        for file in &asset.names_files {
            let candidates: BTreeSet<String> = places
                .iter()
                .flat_map(|location| meant(&file.path, location, roots))
                .collect();
            let mut why_not = |why: &str| {
                let list = not_linked.entry(asset.bom_ref.clone()).or_default();
                let words = format!("{} ({why})", file.path);
                if !list.contains(&words) {
                    list.push(words);
                }
            };
            let wanted: &[(&Held<'_>, &'static str)] = match file.holds {
                Holds::Certificate => &[(&certificates, CERTIFICATE)],
                Holds::PrivateKey => &[(&keys, PRIVATE_KEY)],
                Holds::Both => &[(&certificates, CERTIFICATE), (&keys, PRIVATE_KEY)],
            };
            for (held, role) in wanted {
                let mut found = candidates
                    .iter()
                    .filter_map(|candidate| held.get(candidate.as_str()));
                match (found.next(), found.next()) {
                    (Some(one), None) if one.len() <= MOST_IN_ONE_FILE => {
                        for (_, _, to) in one {
                            links.push((asset.bom_ref.clone(), role, (*to).to_string()));
                        }
                    }
                    (Some(_), None) => why_not("it holds many certificates"),
                    (Some(_), Some(_)) => why_not("two files of this scan fit"),
                    // The key may lie in the same file as the certificate, and
                    // need not.
                    (None, _) if file.holds == Holds::Both && *role == PRIVATE_KEY => {}
                    (None, _) => why_not(if *role == PRIVATE_KEY {
                        NO_KEY
                    } else {
                        "no certificate was found there in this scan"
                    }),
                }
            }
        }
    }
    links.sort();
    links.dedup();
    let count = links.len();
    for (from, role, to) in links {
        if let Some(asset) = inv.asset_mut(&from) {
            if let AssetKind::Protocol(protocol) = &mut asset.kind {
                let related = Related::new(role, &to);
                if !protocol.related.contains(&related) {
                    protocol.related.push(related);
                }
            }
        }
        inv.relate(Relation {
            from,
            kind: RelationKind::Uses,
            to,
        });
    }
    for (reference, files) in not_linked {
        if let Some(asset) = inv.asset_mut(&reference) {
            asset
                .properties
                .insert(NOT_LINKED.to_string(), files.join(" | "));
        }
    }
    count
}

/// The places in a scan that a path can mean which stands in the file at
/// `location`.
fn meant(path: &str, location: &str, roots: &[String]) -> Vec<String> {
    let path = path.replace('\\', "/");
    // What stands in front of the path inside the archive or the root.
    let (before, inner) = match location.rfind("!/") {
        Some(at) => location.split_at(at + 2),
        None => {
            // With several roots each place starts with its root.
            let root = roots
                .iter()
                .filter(|_| roots.len() > 1)
                .filter(|root| {
                    location
                        .strip_prefix(root.as_str())
                        .is_some_and(|rest| rest.starts_with('/'))
                })
                .map(|root| root.len() + 1)
                .max()
                .unwrap_or(0);
            location.split_at(root)
        }
    };
    let mut out = Vec::new();
    let mut add = |before: &str, folder: &str, path: &str| {
        if let Some(whole) = joined(folder, path) {
            out.push(format!("{before}{whole}"));
        }
    };
    if path.starts_with('/') {
        add(before, "", &path);
        if !location.contains("!/") {
            if let [root] = roots {
                // The root is itself an absolute path of this computer.
                let below = path
                    .strip_prefix(root.trim_end_matches('/'))
                    .filter(|rest| root.starts_with('/') && rest.starts_with('/'));
                if let Some(below) = below {
                    add("", "", below);
                }
            } else {
                for root in roots.iter().filter(|root| root.starts_with('/')) {
                    let below = path
                        .strip_prefix(root.as_str())
                        .filter(|rest| rest.starts_with('/'));
                    if let Some(below) = below {
                        add(&format!("{root}/"), "", below);
                    }
                }
            }
        }
    } else {
        let folder = inner.rsplit_once('/').map_or("", |(folder, _)| folder);
        add(before, folder, &path);
        add(before, "", &path);
    }
    out
}

/// A path without `.` and `..`; `None` for one that leaves its top.
fn joined(folder: &str, path: &str) -> Option<String> {
    let mut parts: Vec<&str> = Vec::new();
    for part in folder.split('/').chain(path.split('/')) {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
            }
            part => parts.push(part),
        }
    }
    (!parts.is_empty()).then(|| parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn places(path: &str, location: &str, roots: &[&str]) -> BTreeSet<String> {
        let roots: Vec<String> = roots.iter().map(|root| (*root).to_string()).collect();
        meant(path, location, &roots).into_iter().collect()
    }

    fn set(all: &[&str]) -> BTreeSet<String> {
        all.iter().map(|one| (*one).to_string()).collect()
    }

    #[test]
    fn a_path_is_looked_for_where_the_setting_can_mean_it() {
        let conf = "etc/nginx/nginx.conf";
        // A copied system or an image that was unpacked.
        assert_eq!(
            places("/etc/ssl/a.crt", conf, &["rootfs"]),
            set(&["etc/ssl/a.crt"])
        );
        // The computer itself, whole and in part.
        assert_eq!(
            places("/etc/ssl/a.crt", conf, &["/"]),
            set(&["etc/ssl/a.crt"])
        );
        assert_eq!(
            places("/etc/ssl/a.crt", "nginx/nginx.conf", &["/etc"]),
            set(&["etc/ssl/a.crt", "ssl/a.crt"])
        );
        assert_eq!(
            places("/etcetera/a.crt", "nginx/nginx.conf", &["/etc"]),
            set(&["etcetera/a.crt"])
        );
        // Beside the file, and from the top.
        assert_eq!(
            places("ssl/a.crt", conf, &["."]),
            set(&["etc/nginx/ssl/a.crt", "ssl/a.crt"])
        );
        assert_eq!(
            places("../ssl/./a.crt", conf, &["."]),
            set(&["etc/ssl/a.crt"])
        );
        // Out of the top: nowhere.
        assert_eq!(places("../../../a.crt", conf, &["."]), set(&[]));
        assert_eq!(places("/", conf, &["."]), set(&[]));
        // Several roots, each with its name in front.
        assert_eq!(
            places(
                "/etc/ssl/a.crt",
                "/etc/nginx/nginx.conf",
                &["/etc/nginx", "/etc/ssl"]
            ),
            set(&["/etc/nginx/etc/ssl/a.crt", "/etc/ssl/a.crt"])
        );
        assert_eq!(
            places("a.crt", "one/nginx.conf", &["one", "two"]),
            set(&["one/a.crt"])
        );
        // Inside an archive nothing outside of it is meant.
        assert_eq!(
            places("/etc/ssl/a.crt", "image.tar!/etc/nginx/nginx.conf", &["/"]),
            set(&["image.tar!/etc/ssl/a.crt"])
        );
        assert_eq!(
            places("a.crt", "x.zip!/image.tar!/etc/nginx.conf", &["."]),
            set(&["x.zip!/image.tar!/etc/a.crt", "x.zip!/image.tar!/a.crt"])
        );
    }

    /// The settings of an nginx with the paths of its certificate and key, and
    /// a certificate and a key at places of the scan.
    fn scanned(named: &[(Holds, &str)], certificates: &[&str], keys: &[&str]) -> Inventory {
        use crate::model::{
            Basis, Found, MaterialAsset, NamedFile, Occurrence, ProtocolAsset, ProtocolType,
        };
        let mut found = Found::new();
        let mut settings = Asset::new(
            "crypto/protocol/tls/one".to_string(),
            "TLS settings".to_string(),
            AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Tls, None))),
            Basis::Read,
            Occurrence::at("etc/nginx/nginx.conf").line(3),
        );
        settings.names_files = named
            .iter()
            .map(|(holds, path)| NamedFile {
                holds: *holds,
                path: (*path).to_string(),
            })
            .collect();
        found.add(settings);
        for (number, place) in certificates.iter().enumerate() {
            found.add(Asset::new(
                format!("crypto/certificate/{number:03}"),
                (*place).to_string(),
                AssetKind::Certificate(Box::default()),
                Basis::Read,
                Occurrence::at(place),
            ));
        }
        for (number, place) in keys.iter().enumerate() {
            found.add(Asset::new(
                format!("crypto/private-key/{number}"),
                (*place).to_string(),
                AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::PrivateKey))),
                Basis::Read,
                Occurrence::at(place),
            ));
        }
        let mut inv = Inventory::new(100);
        inv.scan.roots = vec!["rootfs".to_string()];
        inv.absorb(found);
        inv.finish();
        link(&mut inv);
        assert!(inv.dangling_references().is_empty());
        inv
    }

    /// The links and the words for what was not linked.
    fn said(inv: &Inventory) -> (Vec<String>, Option<String>) {
        let settings = inv.get("crypto/protocol/tls/one").unwrap();
        let AssetKind::Protocol(protocol) = &settings.kind else {
            panic!("no settings");
        };
        (
            protocol
                .related
                .iter()
                .map(|related| format!("{}: {}", related.role, related.reference))
                .collect(),
            settings.properties.get(NOT_LINKED).cloned(),
        )
    }

    #[test]
    fn settings_are_linked_with_the_certificate_and_the_key_they_name() {
        let inv = scanned(
            &[
                (Holds::Certificate, "/etc/ssl/site.crt"),
                (Holds::PrivateKey, "site.key"),
            ],
            &["etc/ssl/site.crt", "etc/ssl/other.crt"],
            &["etc/nginx/site.key"],
        );
        assert_eq!(
            said(&inv),
            (
                vec![
                    "certificate: crypto/certificate/000".to_string(),
                    "privateKey: crypto/private-key/0".to_string()
                ],
                None
            )
        );
        assert_eq!(inv.relations().count(), 2);
        // A chain, and the key in the same file.
        let inv = scanned(
            &[(Holds::Both, "/etc/a.pem")],
            &["etc/a.pem", "etc/a.pem"],
            &["etc/a.pem"],
        );
        assert_eq!(said(&inv).0.len(), 3);
        // The key may lie elsewhere: that is no word worth.
        let inv = scanned(&[(Holds::Both, "/etc/a.pem")], &["etc/a.pem"], &[]);
        assert_eq!(said(&inv).0.len(), 1);
        assert_eq!(said(&inv).1, None);
    }

    #[test]
    fn a_file_that_is_not_there_or_in_doubt_is_said_and_not_linked() {
        let inv = scanned(
            &[
                (Holds::Certificate, "/etc/ssl/gone.crt"),
                (Holds::PrivateKey, "/etc/ssl/gone.key"),
            ],
            &["etc/ssl/site.crt"],
            &[],
        );
        assert_eq!(
            said(&inv),
            (
                vec![],
                Some(
                    "/etc/ssl/gone.crt (no certificate was found there in this scan) | \
                     /etc/ssl/gone.key (no private key was found there in this scan)"
                        .to_string()
                )
            )
        );
        let inv = scanned(
            &[(Holds::Certificate, "ssl/a.crt")],
            &["etc/nginx/ssl/a.crt", "ssl/a.crt"],
            &[],
        );
        assert!(said(&inv).0.is_empty());
        assert!(said(&inv).1.unwrap().contains("two files of this scan fit"));
        let inv = scanned(
            &[(Holds::Certificate, "/etc/all.pem")],
            &["etc/all.pem"; 40],
            &[],
        );
        assert!(said(&inv).0.is_empty());
        assert!(said(&inv).1.unwrap().contains("many certificates"));
    }
}
