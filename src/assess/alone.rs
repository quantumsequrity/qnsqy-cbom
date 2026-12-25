//! Where an entry is judged with another one, and where it stands alone.
//!
//! An algorithm that a certificate, a key or a setting uses is judged there,
//! and so is the public key that a certificate or a private key carries: what
//! is to say of it is said once, at the thing that has it. That holds for the
//! files in which such a thing stands. In another file (a line of
//! `authorized_keys`, a request for a certificate) nothing else speaks for the
//! same algorithm or key, so there it speaks for itself. What a file gives
//! does then not depend on the other files of a scan.

use crate::model::{Asset, Occurrence};
use std::collections::{BTreeMap, BTreeSet};

/// The most places that are looked at for all entries together. Beyond it an
/// entry that is referred to counts as judged there, wherever it stands.
const MOST_PLACES: usize = 4_000_000;

/// The files in which something stands that an entry is judged with.
enum Files<'a> {
    /// Not all of them are known
    NotKnown,
    /// These
    These(BTreeSet<&'a str>),
}

/// For each entry that is judged with others, where these stand.
pub(super) struct JudgedWith<'a> {
    files: BTreeMap<&'a str, Files<'a>>,
    left: usize,
}

impl<'a> JudgedWith<'a> {
    pub(super) fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            left: MOST_PLACES,
        }
    }

    /// Notes that the entry with this identifier is judged with `other`.
    pub(super) fn note(&mut self, entry: &'a str, other: &'a Asset) {
        let held = self
            .files
            .entry(entry)
            .or_insert_with(|| Files::These(BTreeSet::new()));
        let Files::These(files) = held else {
            return;
        };
        let places = other.occurrences.len();
        if places == 0 || other.occurrence_total > places as u64 || places > self.left {
            *held = Files::NotKnown;
            return;
        }
        self.left -= places;
        files.extend(
            other
                .occurrences
                .iter()
                .map(|place| place.location.as_str()),
        );
    }

    /// Whether nothing else speaks for the entry at this place.
    pub(super) fn is_alone_at(&self, asset: &Asset, place: &Occurrence) -> bool {
        match self.files.get(asset.bom_ref.as_str()) {
            None => true,
            Some(Files::NotKnown) => false,
            Some(Files::These(files)) => !files.contains(place.location.as_str()),
        }
    }

    /// Whether the entry speaks for itself at one of its places at least.
    pub(super) fn is_alone_somewhere(&self, asset: &Asset) -> bool {
        !self.files.contains_key(asset.bom_ref.as_str())
            || asset
                .occurrences
                .iter()
                .any(|place| self.is_alone_at(asset, place))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Basis;
    use crate::model::{AlgorithmSpec, Family};

    fn at(places: &[&str]) -> Asset {
        let mut places = places.iter().map(|place| Occurrence::at(place));
        let first = places.next().unwrap();
        let mut asset = Asset::algorithm(AlgorithmSpec::new(Family::Sha1), Basis::Read, first);
        asset.occurrences.extend(places);
        asset.occurrence_total = asset.occurrences.len() as u64;
        asset
    }

    #[test]
    fn an_entry_speaks_for_itself_where_nothing_else_does() {
        let asset = at(&["a.crt", "b.conf"]);
        let alone = |beside: &JudgedWith<'_>| -> Vec<bool> {
            asset
                .occurrences
                .iter()
                .map(|place| beside.is_alone_at(&asset, place))
                .collect()
        };
        let mut beside = JudgedWith::new();
        assert_eq!(alone(&beside), [true, true]);
        assert!(beside.is_alone_somewhere(&asset));
        let first = at(&["a.crt", "c.crt"]);
        beside.note(&asset.bom_ref, &first);
        assert_eq!(alone(&beside), [false, true]);
        assert!(beside.is_alone_somewhere(&asset));
        let second = at(&["b.conf"]);
        beside.note(&asset.bom_ref, &second);
        assert_eq!(alone(&beside), [false, false]);
        assert!(!beside.is_alone_somewhere(&asset));
    }

    #[test]
    fn where_places_are_not_known_the_other_one_speaks() {
        let asset = at(&["a.crt"]);
        // One without a place, and one of whose places not all were kept.
        let mut without = at(&["b.crt"]);
        without.occurrences.clear();
        let mut more = at(&["b.crt"]);
        more.occurrence_total = 5000;
        for other in [&without, &more] {
            let mut beside = JudgedWith::new();
            beside.note(&asset.bom_ref, other);
            assert!(!beside.is_alone_somewhere(&asset));
        }
        let other = at(&["b.crt"]);
        let mut beside = JudgedWith::new();
        beside.left = 0;
        beside.note(&asset.bom_ref, &other);
        assert!(!beside.is_alone_somewhere(&asset));
    }
}
