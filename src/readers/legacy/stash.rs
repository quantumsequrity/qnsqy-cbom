//! Files that keep the password of a key store beside it, so that a server
//! opens the store without asking anybody.
//!
//! * `key.sth` beside `key.kdb`: the stash file of GSKit, the library of IBM
//!   for TLS. "Each key database file has an associated password stash file.
//!   This file holds encoded passwords that allow programs to access the key
//!   database. The password stash file must be in the same directory and have
//!   the same file stem as the key database, and must end with the suffix
//!   .sth" (IBM, Securing IBM MQ, version 9.0, the SSL/TLS key repository).
//! * `cred_v2` in the folder of the `.pse` files of SAP: the credentials that
//!   open a PSE for the account of a server without its PIN. "Make sure that
//!   only the user under which the server runs has access to this file" (SAP
//!   Help Portal, Creating the Server's Credentials Using SAPGENPSE).
//!
//! Such a file is known by its name. Nothing of what stands in it is looked
//! at, shown or used for an identifier: it is a password.

use crate::fsio::FileView;
use crate::model::{Asset, AssetKind, Basis, Found, MaterialAsset, MaterialType, Occurrence};
use crate::readers::keys;

/// The property that says what the password in the file opens.
pub(crate) const OPENS: &str = "password.opens";
/// The property with the names of those files, where they are in the same scan.
pub(crate) const OPENS_FILE: &str = "password.opensFile";

/// The largest file of this kind: a larger one is something else that has the
/// same name.
const MOST_BYTES: u64 = 64 * 1024;

/// What a file holds the password of, by its name, and what it is called.
fn kind(name: &str) -> Option<(&'static str, &'static str)> {
    let lower = name.to_ascii_lowercase();
    if lower.len() > 4 && lower.ends_with(".sth") {
        return Some(("a key database of IBM", "stash file of GSKit"));
    }
    (lower == "cred_v2").then_some(("the PSE files of a server of SAP", "credentials of SAP"))
}

/// Report such a file by its name. Returns whether it is one.
pub(crate) fn read(view: &FileView, out: &mut Found) -> bool {
    let Some((opens, called)) = kind(view.name()) else {
        return false;
    };
    if view.size() == 0 || view.size() > MOST_BYTES {
        return false;
    }
    let rel = view.rel().to_string();
    let id = keys::public_id(format!("stored password at {rel}").as_bytes());
    let mut material = MaterialAsset::new(MaterialType::Password);
    material.format = Some(called.to_string());
    out.add(
        Asset::new(
            format!("crypto/stored-password/{id}"),
            format!("Stored password ({called}): {}", view.name()),
            AssetKind::Material(Box::new(material)),
            Basis::Assumed,
            Occurrence::at(&rel),
        )
        .with("kind", "stored-password")
        .with(OPENS, opens)
        .with("content", "not looked at: it is a password")
        .described(
            "A file that keeps the password of a key store, so that a server opens the store \
             without asking. It is known by its name, and nothing of its content was looked at.",
        ),
    );
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::readers::{read_file, Ctx};

    fn scan(name: &str, content: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, content.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let (found, error) = read_file(&mut view, &cx);
        assert!(error.is_none(), "{name}: {error:?}");
        found
    }

    #[test]
    fn a_stash_file_is_named_and_nothing_of_it_is_told() {
        // As text and as bytes: what stands in it is not looked at.
        for content in [&b"FILLERfillerFILLER"[..], &[0xA5, 0x90, 0xF5, 0xC1][..]] {
            for name in ["ssl/key.sth", "mqm/Stash.STH", "sec/cred_v2"] {
                let found = scan(name, content);
                assert_eq!(found.assets.len(), 1, "{name}");
                let asset = &found.assets[0];
                assert!(
                    asset.name.starts_with("Stored password ("),
                    "{}",
                    asset.name
                );
                assert_eq!(asset.basis, Basis::Assumed);
                assert!(asset.properties.contains_key(OPENS));
                let all = format!("{asset:?}").to_ascii_lowercase();
                assert!(
                    !all.contains("filler") && !all.contains("a590f5c1"),
                    "{all}"
                );
            }
        }
        // The identifier comes from the place, never from the content.
        assert_eq!(
            scan("key.sth", b"one").assets[0].bom_ref,
            scan("key.sth", b"two").assets[0].bom_ref
        );
        // Only the name counts, and an empty file holds no password.
        for name in ["key.sth.txt", "sth", ".sth", "cred_v2.bak", "a.kdb.html"] {
            assert!(scan(name, b"FILLER").assets.is_empty(), "{name}");
        }
        assert!(scan("key.sth", b"").assets.is_empty());
        assert!(scan("key.sth", &vec![b'a'; 100_000]).assets.is_empty());
    }
}
