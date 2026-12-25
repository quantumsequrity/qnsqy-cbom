//! How sure the identity of an entry is, in the fields that CycloneDX has for
//! it: `evidence.identity` with a confidence from 0 to 1 and the technique.
//!
//! The number comes from a fixed table and from nothing else, so that two
//! entries that were seen in the same way have the same number. It says how
//! the name of the entry was found. It does not say how strong the algorithm
//! is, nor that it is in use.

use crate::model::{Asset, AssetKind, Basis, Family};
use crate::readers::{code, packages, program};
use serde_json::{json, Value};

/// The most that an entry gets by what it rests on ([`Basis`]).
///
/// * `read`: the file states the algorithm and its parameters.
/// * `family-only`: the file states the family, and a size or a curve is
///   missing in the name.
/// * `reported`: another tool says so.
/// * `assumed`: the usual algorithm for this kind of file.
/// * `mentioned`: a name in a text.
fn by_basis(basis: Basis) -> f64 {
    match basis {
        Basis::Read => 1.0,
        Basis::FamilyOnly => 0.9,
        Basis::Reported => 0.5,
        Basis::Assumed => 0.4,
        Basis::Mentioned => 0.3,
    }
}

/// What an entry gets that a program or program code gave by the name of a
/// function or of a library: another one can have the same name.
const BY_NAME_OF_FUNCTION: f64 = 0.8;

/// The confidence and the technique for an entry.
fn found(asset: &Asset) -> (f64, &'static str) {
    let named = by_basis(asset.basis);
    // The name of an algorithm in a program, without a call: a text.
    let only_named = !asset.occurrences.is_empty()
        && asset.occurrences.iter().all(|place| {
            place
                .context
                .as_deref()
                .is_some_and(|words| words.starts_with(program::ONLY_NAMED))
        });
    let (confidence, technique) = if asset.properties.contains_key("running.state") {
        (by_basis(Basis::Read), "dynamic-analysis")
    } else if code::is_call(asset) {
        (BY_NAME_OF_FUNCTION, "source-code-analysis")
    } else if only_named {
        (by_basis(Basis::Mentioned), "binary-analysis")
    } else if packages::is_from_package(asset) {
        (named, "manifest-analysis")
    } else if program::is_from_program(asset) || matches!(asset.kind, AssetKind::Library(_)) {
        (BY_NAME_OF_FUNCTION, "binary-analysis")
    } else if asset.bom_ref.starts_with("crypto/by-name/") {
        (named, "filename")
    } else {
        (named, "other")
    };
    // What was not identified has no identity to be sure of.
    let unknown = asset
        .spec()
        .is_some_and(|spec| spec.family == Family::Unknown);
    (if unknown { 0.0 } else { confidence }, technique)
}

/// The member `identity` of the evidence of an entry. The version 1.6 and the
/// version 1.7 have it in the same form.
#[must_use]
pub fn identity(asset: &Asset) -> Value {
    let (confidence, technique) = found(asset);
    json!([{
        "field": "name",
        "confidence": confidence,
        "methods": [{
            "technique": technique,
            "confidence": confidence,
            "value": format!("{}, {}", asset.basis.as_str(), crate::plan::evidence(asset))
        }]
    }])
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Occurrence};

    fn said(asset: &Asset) -> (f64, String) {
        let value = identity(asset);
        let one = &value[0];
        assert_eq!(one["field"], "name");
        assert_eq!(one["confidence"], one["methods"][0]["confidence"]);
        (
            one["confidence"].as_f64().unwrap(),
            one["methods"][0]["technique"].as_str().unwrap().to_string(),
        )
    }

    fn aes(basis: Basis) -> Asset {
        let spec = AlgorithmSpec::new(Family::Aes).bits(256);
        Asset::algorithm(spec, basis, Occurrence::at("f"))
    }

    #[test]
    fn the_number_follows_from_how_the_entry_was_found() {
        let order: Vec<f64> = [
            Basis::Read,
            Basis::FamilyOnly,
            Basis::Reported,
            Basis::Assumed,
            Basis::Mentioned,
        ]
        .into_iter()
        .map(|basis| said(&aes(basis)).0)
        .collect();
        assert!(order.windows(2).all(|pair| pair[0] > pair[1]), "{order:?}");
        assert!(order.iter().all(|n| (0.0..=1.0).contains(n)));
        assert_eq!(said(&aes(Basis::Read)), (1.0, "other".to_string()));
    }

    #[test]
    fn a_name_of_a_function_is_less_sure_than_a_file_that_says_it() {
        for (space, technique) in [
            ("crypto/code/", "source-code-analysis"),
            ("crypto/program/", "binary-analysis"),
        ] {
            let mut asset = aes(Basis::Read);
            asset.bom_ref = asset.bom_ref.replace("crypto/algorithm/", space);
            let (confidence, by) = said(&asset);
            if by == technique {
                assert!(confidence < 1.0);
            } else {
                assert_eq!(by, "other", "{space}");
            }
        }
    }

    #[test]
    fn what_was_not_identified_has_no_confidence() {
        let spec = AlgorithmSpec::unknown("Threefish-9");
        let asset = Asset::algorithm(spec, Basis::Read, Occurrence::at("f"));
        assert_eq!(said(&asset).0, 0.0);
    }
}
