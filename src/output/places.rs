//! The places of a finding, for the reports.
//!
//! A finding is about an asset, and one asset can stand in many files: the
//! copies of a key, a setting that every host has. Whoever repairs the first
//! place alone is not done. So each report names the others as well, or says
//! how many it leaves out.

use crate::model::{Finding, Inventory, Occurrence};

/// The most places that a report for people names with one finding.
const MOST_NAMED: usize = 5;

/// The places of one finding.
pub(super) struct Places<'a> {
    /// Those that the inventory holds: that of the finding first, then the
    /// others in their order
    pub held: Vec<&'a Occurrence>,
    /// The number of all, also of those that the inventory does not hold
    pub all: u64,
    /// Whether there can be more than that: the inventory did not keep every
    /// place, and the finding is about some of them only
    pub at_least: bool,
}

/// The places of a finding.
pub(super) fn of<'a>(inv: &'a Inventory, finding: &'a Finding) -> Places<'a> {
    let mut held: Vec<&Occurrence> = finding.location.iter().collect();
    let Some(asset) = inv.get(&finding.asset).filter(|_| !held.is_empty()) else {
        let all = held.len() as u64;
        return Places {
            held,
            all,
            at_least: false,
        };
    };
    let first = finding.location.as_ref();
    let places = finding.only_at.as_deref().unwrap_or(&asset.occurrences);
    held.extend(places.iter().filter(|place| Some(*place) != first));
    let counted = held.len() as u64;
    match &finding.only_at {
        None => Places {
            held,
            all: asset.occurrence_total.max(counted),
            at_least: false,
        },
        Some(_) => Places {
            held,
            all: counted,
            at_least: asset.occurrence_total > asset.occurrences.len() as u64,
        },
    }
}

impl Places<'_> {
    /// The places as a report for people names them: the first few, each once,
    /// and words on those that are left out.
    pub(super) fn named(&self) -> (Vec<String>, Option<String>) {
        let mut names: Vec<String> = Vec::new();
        let mut said = 0u64;
        for place in &self.held {
            let name = place.place();
            if names.contains(&name) {
                said = said.saturating_add(1);
            } else if names.len() < MOST_NAMED {
                names.push(name);
                said = said.saturating_add(1);
            }
        }
        let more = self.all.saturating_sub(said);
        let listed = if self.all > self.held.len() as u64 || self.at_least {
            format!("the CBOM lists {} in all", self.held.len())
        } else {
            "the CBOM lists every one".to_string()
        };
        let rest = match (more, self.at_least) {
            (0, false) => None,
            (0, true) => Some("and maybe more places".to_string()),
            (1, false) => Some(format!("and 1 more place; {listed}")),
            (more, false) => Some(format!("and {more} more places; {listed}")),
            (more, true) => Some(format!("and at least {more} more places; {listed}")),
        };
        (names, rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AlgorithmSpec, Asset, Basis, Family, Found};

    fn inventory(places: Vec<Occurrence>, cap: usize) -> Inventory {
        let mut found = Found::new();
        for place in places {
            found.add(Asset::algorithm(
                AlgorithmSpec::new(Family::Md5),
                Basis::Read,
                place,
            ));
        }
        let mut inv = Inventory::new(cap);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv
    }

    #[test]
    fn the_first_places_are_named_and_the_others_counted() {
        let copies = |n: u32| -> Vec<Occurrence> {
            (0..n)
                .map(|i| Occurrence::at(&format!("copy{i}/a.conf")).line(3))
                .collect()
        };
        let named = |places: Vec<Occurrence>, cap: usize| {
            let inv = inventory(places, cap);
            of(&inv, &inv.findings[0]).named()
        };
        let (names, rest) = named(copies(3), 100);
        assert_eq!(
            names,
            ["copy0/a.conf:3", "copy1/a.conf:3", "copy2/a.conf:3"]
        );
        assert_eq!(rest, None);
        let (names, rest) = named(copies(6), 100);
        assert_eq!(names.len(), 5);
        assert_eq!(
            rest.as_deref(),
            Some("and 1 more place; the CBOM lists every one")
        );
        // The inventory keeps no more than so many places: the number of all
        // is given all the same.
        let (names, rest) = named(copies(9), 7);
        assert_eq!(names.len(), 5);
        assert_eq!(
            rest.as_deref(),
            Some("and 4 more places; the CBOM lists 7 in all")
        );
    }

    #[test]
    fn two_places_that_read_alike_are_named_once() {
        let inv = inventory(
            vec![
                Occurrence::at("lib/a.so").offset(10),
                Occurrence::at("lib/a.so").offset(90),
                Occurrence::at("lib/b.so").offset(10),
            ],
            100,
        );
        let (names, rest) = of(&inv, &inv.findings[0]).named();
        assert_eq!(names, ["lib/a.so", "lib/b.so"]);
        assert_eq!(rest, None);
    }

    #[test]
    fn a_finding_about_some_places_names_only_those() {
        let mut inv = inventory(
            vec![
                Occurrence::at("a.py").line(1).context("said"),
                Occurrence::at("b.py").line(2).context("not known, said"),
                Occurrence::at("c.py").line(3).context("not known"),
            ],
            100,
        );
        let mut finding = inv.findings.remove(0);
        let asset = inv.assets().next().unwrap().clone();
        let noted = |place: &Occurrence, words: &str| {
            let note = place.context.as_deref();
            note.is_some_and(|note| note.contains(words))
        };
        // About all of them, or about none that is known: every place.
        for words in ["no", "nobody"] {
            finding.only_where(&asset, |place| words == "no" || noted(place, words));
            assert_eq!(finding.only_at, None);
        }
        finding.only_where(&asset, |place| noted(place, "not known"));
        let places = of(&inv, &finding);
        assert_eq!(
            places.named(),
            (vec!["b.py:2".into(), "c.py:3".into()], None)
        );
        assert_eq!(places.all, 2);
        // Of those the ones for which a second thing holds too.
        finding.only_where(&asset, |place| noted(place, "said"));
        let places = of(&inv, &finding);
        assert_eq!(places.named(), (vec!["b.py:2".into()], None));
        assert_eq!(places.all, 1);
        // A finding without a place has none, whatever its asset has.
        finding.location = None;
        assert_eq!(of(&inv, &finding).named(), (Vec::new(), None));
    }
}
