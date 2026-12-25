//! The kind of place that each find was made in (`crate::seen`), by the reader
//! that made it.
//!
//! A settings file, a capture and a program are told by their reader. What
//! the readers of keys and of encrypted data find is told by what it is: a
//! file with a private key holds a key, whatever its name is. An algorithm
//! goes with the entry that names it.

use super::keylists;
use crate::model::{Asset, AssetKind, Found};
use crate::seen::{self, SeenIn, SEEN_IN};
use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;

/// The finds of one reader.
pub(super) struct Part {
    reader: &'static str,
    /// Their numbers in the list of the file
    finds: Range<usize>,
    /// Whether they are settings that a text or a program tells of
    in_a_text: bool,
}

impl Part {
    pub(super) fn new(reader: &'static str, finds: Range<usize>, in_a_text: bool) -> Self {
        Self {
            reader,
            finds,
            in_a_text,
        }
    }
}

/// The readers of data that was protected with cryptography. An algorithm that
/// nothing names there belongs to the data, and to a key anywhere else.
const OF_DATA: &[&str] = &[
    "cms",
    "dnssec",
    "password-hashes",
    "password-encrypted",
    "apk-signatures",
    "containers",
];

/// The kind of place that a reader tells by itself.
fn by_reader(part: &Part, code: bool) -> Option<SeenIn> {
    Some(match part.reader {
        "key-lists" => SeenIn::KeyService,
        "network-scans" | "network-captures" => SeenIn::Network,
        "programs" => SeenIn::Program,
        "packages" => SeenIn::Packages,
        "program-code" => SeenIn::Code,
        // A key in the text of a program is one in program code.
        "embedded-pem" if code => SeenIn::Code,
        reader if super::OF_SETTINGS.contains(&reader) => match (part.in_a_text, code) {
            (true, true) => SeenIn::Code,
            (true, false) => SeenIn::Text,
            (false, _) => SeenIn::Settings,
        },
        _ => return None,
    })
}

/// Note on every find of a file which kind of place it was made in.
pub(super) fn mark(found: &mut Found, parts: &[Part]) {
    let code = found.code_read || found.code_not_read.is_some();
    for part in parts {
        let Some(finds) = found.assets.get_mut(part.finds.clone()) else {
            continue;
        };
        if let Some(place) = by_reader(part, code) {
            for asset in finds {
                let planned = keylists::is_planned(asset) && !part.in_a_text;
                let place = if planned { SeenIn::Settings } else { place };
                note(asset, &BTreeSet::from([place]));
            }
            continue;
        }
        // The entries that name an algorithm say what it is there for.
        let mut named: BTreeMap<String, BTreeSet<SeenIn>> = BTreeMap::new();
        for asset in finds.iter() {
            let Some(place) = seen::held_as(asset) else {
                continue;
            };
            for reference in asset.references() {
                named
                    .entry(reference.to_string())
                    .or_default()
                    .insert(place);
            }
        }
        let otherwise = if OF_DATA.contains(&part.reader) {
            SeenIn::Data
        } else {
            SeenIn::Keys
        };
        for asset in finds {
            // A text inside this file was read like a file of its own.
            if asset.properties.contains_key(SEEN_IN) {
                continue;
            }
            let places = match (seen::held_as(asset), &asset.kind) {
                (Some(place), _) => BTreeSet::from([place]),
                (None, AssetKind::Protocol(_)) => BTreeSet::from([SeenIn::Settings]),
                _ => named
                    .get(&asset.bom_ref)
                    .cloned()
                    .unwrap_or_else(|| BTreeSet::from([otherwise])),
            };
            note(asset, &places);
        }
    }
}

fn note(asset: &mut Asset, places: &BTreeSet<SeenIn>) {
    asset
        .properties
        .insert(SEEN_IN.to_string(), seen::ids(places));
}

#[cfg(test)]
mod tests {
    use crate::seen::{self, SeenIn};

    /// The kinds of places of each find in one file, by the identifier.
    fn places(name: &str, content: &[u8]) -> Vec<(String, Vec<SeenIn>)> {
        let limits = crate::limits::Limits::default();
        let mut view = crate::fsio::FileView::from_bytes(name, content.to_vec(), &limits);
        let cx = crate::readers::Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let (found, error) = crate::readers::read_file(&mut view, &cx);
        assert!(error.is_none(), "{error:?}");
        found
            .assets
            .iter()
            .map(|asset| {
                assert!(asset.properties.contains_key(seen::SEEN_IN), "{asset:?}");
                let kinds = seen::kinds(asset).into_iter().collect();
                (asset.bom_ref.clone(), kinds)
            })
            .collect()
    }

    fn all_in(name: &str, content: &[u8], place: SeenIn) {
        let found = places(name, content);
        assert!(!found.is_empty(), "nothing in {name}");
        for (reference, kinds) in found {
            assert_eq!(kinds, [place], "{name}: {reference}");
        }
    }

    #[test]
    fn a_setting_is_told_apart_from_one_in_a_text_or_in_a_program() {
        let nginx = b"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  \
                      ssl_ciphers AES128-SHA;\n}\n";
        all_in("etc/nginx/nginx.conf", nginx, SeenIn::Settings);
        let told = b"# How to\n\n```nginx\nserver {\n  ssl_protocols TLSv1.1;\n  \
                     ssl_ciphers AES128-SHA;\n}\n```\n";
        all_in("doc/README.md", told, SeenIn::Text);
        let go = b"package main\n\nimport \"crypto/tls\"\n\nvar c = &tls.Config{\n\t\
                   MinVersion: tls.VersionTLS10,\n}\n";
        all_in("main.go", go, SeenIn::Code);
    }

    #[test]
    fn a_call_a_password_and_a_key_of_a_service_have_their_own_places() {
        let call = b"import hashlib\nhashlib.md5(b'x').hexdigest()\n";
        all_in("a.py", call, SeenIn::Code);
        let key = b"{\"KeyMetadata\":{\"KeyId\":\"filler\",\"KeySpec\":\"RSA_2048\",\
                    \"KeyUsage\":\"SIGN_VERIFY\",\"KeyState\":\"Enabled\"}}";
        all_in("keys.json", key, SeenIn::KeyService);
        // A file that has a key made says what the key is to be.
        let planned = b"resource \"aws_kms_key\" \"a\" {\n  customer_master_key_spec = \
                        \"RSA_2048\"\n  key_usage = \"SIGN_VERIFY\"\n}\n";
        all_in("kms.tf", planned, SeenIn::Settings);
        // The hash of a password is protected data and no key. This one is
        // made of filler characters.
        let shadow = format!(
            "root:$6$saltsaltsaltsalt${}:19000:0:99999:7:::\n",
            "A".repeat(86)
        );
        all_in("etc/shadow", shadow.as_bytes(), SeenIn::Data);
    }

    /// A file of the samples in the documentation.
    fn sample(name: &str) -> Vec<u8> {
        std::fs::read(format!(
            "{}/docs/samples/{name}",
            env!("CARGO_MANIFEST_DIR")
        ))
        .unwrap()
    }

    #[test]
    fn a_certificate_and_what_it_names_lie_in_a_key_file() {
        let pem = sample("server/etc/ssl/shop.pem");
        assert!(places("shop.pem", &pem).len() > 2);
        all_in("shop.pem", &pem, SeenIn::Keys);
        // The same text inside a program is in program code.
        let text = String::from_utf8(pem).unwrap();
        let code = format!("package main\n\nconst c = `{text}`\n");
        for (reference, kinds) in places("main.go", code.as_bytes()) {
            assert!(
                kinds == [SeenIn::Keys] || kinds == [SeenIn::Code],
                "{reference}: {kinds:?}"
            );
        }
    }

    #[test]
    fn a_capture_is_the_network_for_all_that_it_shows() {
        all_in("shop.pcap", &sample("shop.pcap"), SeenIn::Network);
    }
}
