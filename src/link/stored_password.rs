//! Links from the stored password of a key store to the store beside it:
//! `key.sth` to `key.kdb` of the same folder, `cred_v2` to the `.pse` files of
//! its folder. Only the names of the files count. Nothing of the password is
//! known here, and nothing of it is needed.

use crate::model::{Asset, AssetKind, Inventory, Related, Relation, RelationKind};
use crate::readers::stored_password::{OPENS, OPENS_FILE};
use std::collections::{BTreeMap, BTreeSet};

/// The role of a linked key store.
pub const KEY_STORE: &str = "keyStore";
/// The endings of the stores that a stash file opens.
const STORES: &[&str] = &["kdb", "p12", "pfx", "jks"];
/// The most stores that one password is linked to.
const MOST_STORES: usize = 50;

/// The folder of a place, and the name of the file in small letters.
fn parted(place: &str) -> (&str, String) {
    let (folder, name) = place.rsplit_once('/').unwrap_or(("", place));
    (folder, name.to_ascii_lowercase())
}

/// Whether the password in the file `password` opens the file `store`.
fn opens(password: &str, store: &str) -> bool {
    let Some((stem, ending)) = store.rsplit_once('.') else {
        return false;
    };
    match password.strip_suffix(".sth") {
        Some(own) => own == stem && STORES.contains(&ending),
        None => password == "cred_v2" && ending == "pse",
    }
}

/// Whether an asset stands for a key store as a whole.
fn is_store(asset: &Asset) -> bool {
    matches!(asset.kind, AssetKind::Material(_))
        && asset
            .properties
            .get("kind")
            .is_some_and(|kind| kind == "keystore" || kind == "named-only")
}

/// Link the stored passwords. Returns the number of links made.
pub(super) fn link(inv: &mut Inventory) -> usize {
    let passwords: Vec<(String, Vec<String>)> = inv
        .assets()
        .filter(|asset| asset.properties.contains_key(OPENS))
        .map(|asset| {
            let places = asset.occurrences.iter().map(|o| o.location.clone());
            (asset.bom_ref.clone(), places.collect())
        })
        .collect();
    if passwords.is_empty() {
        return 0;
    }
    let mut stores: BTreeMap<&str, BTreeSet<(String, &str)>> = BTreeMap::new();
    for asset in inv.assets().filter(|asset| is_store(asset)) {
        for place in &asset.occurrences {
            let (folder, name) = parted(&place.location);
            stores
                .entry(folder)
                .or_default()
                .insert((name, &asset.bom_ref));
        }
    }
    let mut links: Vec<(String, String, String)> = Vec::new();
    for (password, places) in &passwords {
        let fitting = places.iter().flat_map(|place| {
            let (folder, name) = parted(place);
            stores
                .get(folder)
                .into_iter()
                .flatten()
                .filter(move |(store, _)| opens(&name, store))
        });
        for (name, store) in fitting.take(MOST_STORES) {
            links.push((password.clone(), (*store).to_string(), name.clone()));
        }
    }
    let count = links.len();
    for (from, to, name) in links {
        if let Some(asset) = inv.asset_mut(&from) {
            let named = asset.properties.entry(OPENS_FILE.to_string()).or_default();
            if !named.is_empty() {
                named.push_str(", ");
            }
            named.push_str(&name);
            if let AssetKind::Material(material) = &mut asset.kind {
                material.related.push(Related::new(KEY_STORE, &to));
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
    use crate::fsio::FileView;
    use crate::limits::Limits;
    use crate::readers::{read_file, Ctx};

    /// An inventory of files that hold filler bytes only.
    fn inventory(files: &[&str]) -> Inventory {
        let limits = Limits::default();
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut inv = Inventory::new(100);
        for name in files {
            let bytes = [0u8, 1, 2, 0xC3, 0xFF].repeat(30);
            let mut view = FileView::from_bytes(name, bytes, &limits);
            inv.absorb(read_file(&mut view, &cx).0);
        }
        inv
    }

    fn opened(inv: &Inventory) -> Vec<(String, String)> {
        inv.assets()
            .filter_map(|a| {
                let files = a.properties.get(OPENS_FILE)?;
                Some((a.occurrences[0].location.clone(), files.clone()))
            })
            .collect()
    }

    #[test]
    fn a_stored_password_is_linked_to_the_store_of_its_name_and_folder() {
        let mut inv = inventory(&[
            "a/key.kdb",
            "a/key.sth",
            "a/other.kdb",
            "b/key.sth",
            "c.zip!/x/KEY.KDB",
            "c.zip!/x/key.sth",
        ]);
        assert_eq!(super::super::link(&mut inv), 2);
        let mut found = opened(&inv);
        found.sort();
        assert_eq!(
            found,
            [
                ("a/key.sth".to_string(), "key.kdb".to_string()),
                ("c.zip!/x/key.sth".to_string(), "key.kdb".to_string())
            ]
        );
        inv.finish();
        crate::assess::assess(&mut inv);
        let of_rule: Vec<_> = inv
            .findings
            .iter()
            .filter(|f| f.rule == "protection/password-beside-keys")
            .collect();
        // Beside its store it gives the keys away. Alone, that is not known.
        assert_eq!(of_rule.len(), 3);
        let high = |f: &&&crate::model::Finding| f.severity == crate::model::Severity::High;
        assert_eq!(of_rule.iter().filter(high).count(), 2);
    }
}
