//! The parts of a hybrid as entries of their own.
//!
//! A combination of a post-quantum algorithm with a classical one is one
//! algorithm, and is judged as one. The CycloneDX guide to CBOMs writes it as
//! a `combiner` that depends on its two parts, so that a reader who looks for
//! X25519 or ML-KEM-768 finds both. A part that is in the scan anyway is only
//! linked. Any other gets an entry with the places of the combination and a
//! mark that it stands for a part. Such an entry is not judged and not
//! counted: X25519 inside X25519MLKEM768 is no use of X25519 alone.

use crate::knowledge::hybrids;
use crate::model::inventory::merge_properties;
use crate::model::{Asset, AssetKind, Inventory, Relation, RelationKind};
use std::collections::{BTreeMap, BTreeSet};

/// The property of an entry that only stands for a part of combinations: their
/// names.
pub const PART_OF: &str = "part.of";
/// The most combinations that such an entry names.
const MOST_NAMED: usize = 8;

/// Whether an entry only stands for a part of a combination.
#[must_use]
pub fn is_part(asset: &Asset) -> bool {
    asset.properties.contains_key(PART_OF)
}

/// Whether an identifier belongs to an entry that stands for itself.
#[must_use]
pub fn stands_for_itself(inv: &Inventory, reference: &str) -> bool {
    inv.get(reference).is_some_and(|asset| !is_part(asset))
}

/// Link each combination with its two parts, and add those that are not there.
pub fn add_parts(inv: &mut Inventory) {
    let mut links: Vec<(String, String)> = Vec::new();
    let mut missing: BTreeMap<String, (Asset, BTreeSet<String>)> = BTreeMap::new();
    for asset in inv.assets() {
        let AssetKind::Algorithm(algorithm) = &asset.kind else {
            continue;
        };
        let Some(parts) = hybrids::parts(&algorithm.spec) else {
            continue;
        };
        // An entry of a program or of source code has parts of the same kind.
        let Some((kind, _)) = asset.bom_ref.rsplit_once('/') else {
            continue;
        };
        for part in [parts.post_quantum, parts.classical] {
            let reference = format!("{kind}/{}", part.slug());
            links.push((asset.bom_ref.clone(), reference.clone()));
            if inv.get(&reference).is_some() {
                continue;
            }
            for place in &asset.occurrences {
                let mut entry = Asset::algorithm(part.clone(), asset.basis, place.clone());
                entry.bom_ref.clone_from(&reference);
                let (held, names) = missing
                    .entry(reference.clone())
                    .or_insert_with(|| (entry, BTreeSet::new()));
                if held.occurrences.last() != Some(place) {
                    held.occurrences.push(place.clone());
                }
                held.basis = held.basis.max(asset.basis);
                if names.len() < MOST_NAMED {
                    names.insert(asset.name.clone());
                }
                if let Some(found_by) = asset.properties.get(crate::readers::program::FOUND_BY) {
                    held.properties.insert(
                        crate::readers::program::FOUND_BY.to_string(),
                        found_by.clone(),
                    );
                }
                if let Some(seen) = asset.properties.get(crate::seen::SEEN_IN) {
                    merge_properties(
                        &mut held.properties,
                        BTreeMap::from([(crate::seen::SEEN_IN.to_string(), seen.clone())]),
                    );
                }
            }
        }
    }
    for (mut part, names) in missing.into_values() {
        let names: Vec<String> = names.into_iter().collect();
        part.occurrence_total = part.occurrences.len() as u64;
        inv.insert(part.with(PART_OF, names.join(", ")));
    }
    for (from, to) in links {
        if inv.get(&to).is_some() {
            inv.relate(Relation {
                from,
                kind: RelationKind::Uses,
                to,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::tls_names;
    use crate::model::{Basis, Found, Occurrence};

    fn scanned(names: &[&str]) -> Inventory {
        let mut inv = Inventory::new(100);
        for (line, name) in names.iter().enumerate() {
            let line = u32::try_from(line + 1).unwrap();
            let mut found = Found::new();
            found.add(Asset::algorithm(
                tls_names::group(name).unwrap(),
                Basis::Read,
                Occurrence::at("etc/nginx.conf").line(line),
            ));
            inv.absorb(found);
        }
        inv.finish();
        add_parts(&mut inv);
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn a_part_that_stands_nowhere_else_gets_an_entry_that_is_not_judged() {
        let inv = scanned(&["X25519MLKEM768", "SecP256r1MLKEM768"]);
        let names: Vec<&str> = inv.assets().map(|asset| asset.bom_ref.as_str()).collect();
        assert_eq!(
            names,
            [
                "crypto/algorithm/ecdhe-p-256",
                "crypto/algorithm/ml-kem-768",
                "crypto/algorithm/secp256r1mlkem768",
                "crypto/algorithm/x25519",
                "crypto/algorithm/x25519mlkem768",
            ]
        );
        let kem = inv.get("crypto/algorithm/ml-kem-768").unwrap();
        assert_eq!(
            kem.properties.get(PART_OF).unwrap(),
            "SecP256r1MLKEM768, X25519MLKEM768"
        );
        assert_eq!(kem.occurrences.len(), 2);
        // Only the two combinations are judged: neither part is a finding.
        for finding in &inv.findings {
            assert!(finding.asset.ends_with("mlkem768"), "{finding:?}");
        }
        assert!(!inv.findings.is_empty());
        let counts = crate::output::text::counts(&inv);
        assert_eq!(counts.algorithms, 2);
        let quantum = crate::output::text::quantum_counts(&inv);
        assert_eq!(quantum.values().sum::<usize>(), 2);
        assert_eq!(inv.relations().count(), 4);
    }

    #[test]
    fn a_part_that_is_also_in_use_alone_keeps_its_own_entry_and_its_findings() {
        let alone = scanned(&["x25519"]);
        let both = scanned(&["x25519", "X25519MLKEM768"]);
        let entry = |inv: &Inventory| inv.get("crypto/algorithm/x25519").unwrap().clone();
        assert_eq!(entry(&alone), entry(&both));
        assert!(!is_part(&entry(&both)));
        let of = |inv: &Inventory| {
            inv.findings
                .iter()
                .filter(|finding| finding.asset == "crypto/algorithm/x25519")
                .cloned()
                .collect::<Vec<_>>()
        };
        assert!(!of(&alone).is_empty());
        assert_eq!(of(&alone), of(&both));
        assert!(is_part(both.get("crypto/algorithm/ml-kem-768").unwrap()));
    }

    #[test]
    fn the_written_document_links_the_combination_with_both_parts() {
        let inv = scanned(&["X25519MLKEM768"]);
        let entries = crate::output::cyclonedx::dependencies(&inv, Some("root"));
        assert_eq!(
            entries,
            [
                serde_json::json!({
                    "ref": "root",
                    "dependsOn": ["crypto/algorithm/x25519mlkem768"]
                }),
                serde_json::json!({
                    "ref": "crypto/algorithm/x25519mlkem768",
                    "dependsOn": ["crypto/algorithm/ml-kem-768", "crypto/algorithm/x25519"]
                }),
            ]
        );
    }
}
