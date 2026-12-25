//! The places of a playbook that were read and leave nothing in use.
//!
//! The check for settings that nobody reads runs over every file from which
//! nothing was taken ([`crate::readers::unread`]). A task that is switched off
//! is no such setting: it was read, and left out on purpose. So the pairs of
//! names and values that this reader knows and leaves out are kept here, and
//! the check passes over them. Everything else in the file it still looks at.
use super::super::yaml::{Id, Text, Tree};
use std::collections::{BTreeMap, HashSet};
use std::ops::Range;

/// Words of the filters and lookups that work with cryptography when a
/// variable is filled in: `hash('md5')`, `password_hash`, `encrypt=`, `vault`.
const WORKS: [&str; 3] = ["hash", "crypt", "vault"];

/// Whether something is worked out in a text that has to do with cryptography.
/// That happens also for a task that then changes nothing.
fn works(text: &str) -> bool {
    (text.contains("{{") || text.contains("{%")) && WORKS.iter().any(|word| text.contains(word))
}

/// Pairs in the maps of a tree: the map, and the number of the pair in it.
#[derive(Debug, Default)]
pub(super) struct Aside {
    /// With each pair, whether its variables are filled in all the same
    pairs: BTreeMap<(Id, usize), bool>,
}

/// The nodes that are come to without a pair that is left out.
#[derive(Debug, Default)]
pub(super) struct Uses {
    used: HashSet<Id>,
    /// Those of them that an alias names a second time
    twice: HashSet<Id>,
}

impl Uses {
    /// Whether a node is in use in one place and no other.
    pub(super) fn once(&self, id: Id) -> bool {
        self.used.contains(&id) && !self.twice.contains(&id)
    }
}

impl Aside {
    /// Leave a pair out: its name, and all that stands in its value.
    pub(super) fn pair(&mut self, map: Id, number: usize, filled_in: bool) {
        *self.pairs.entry((map, number)).or_default() |= filled_in;
    }

    /// Where the text stands that is left out, as places in `data`, from which
    /// the tree was read.
    ///
    /// An alias can name a node a second time. What is in use in one of the
    /// two places is not left out.
    pub(super) fn places(&self, tree: &Tree<'_>, uses: &Uses, data: &str) -> Vec<Range<usize>> {
        let mut next = Vec::new();
        let mut places = Vec::new();
        // What is filled in somewhere is looked at first, and stays in.
        let mut seen = HashSet::new();
        for filled_in in [true, false] {
            for (id, number) in self
                .pairs
                .iter()
                .filter_map(|(pair, filled)| (*filled == filled_in).then_some(*pair))
            {
                let Some((name, value)) = tree.written(id).get(number) else {
                    continue;
                };
                if !uses.once(id) {
                    continue;
                }
                places.extend(place(name, data));
                next.push(*value);
                while let Some(id) = next.pop() {
                    if uses.used.contains(&id) || !seen.insert(id) {
                        continue;
                    }
                    let text = tree.text(id);
                    let text = text.filter(|text| !(filled_in && works(text.raw)));
                    places.extend(text.and_then(|text| place(&text, data)));
                    next.extend(tree.items(id));
                    for (name, value) in tree.written(id) {
                        places.extend(place(name, data));
                        next.push(*value);
                    }
                }
            }
        }
        places
    }

    /// The nodes that are in use.
    pub(super) fn uses(&self, tree: &Tree<'_>) -> Uses {
        let is_out = |id: Id, number: usize| self.pairs.contains_key(&(id, number));
        let mut used = HashSet::new();
        let mut twice = HashSet::new();
        let mut next = tree.documents().to_vec();
        while let Some(id) = next.pop() {
            let first = used.insert(id);
            if !first && !twice.insert(id) {
                continue;
            }
            next.extend(tree.items(id));
            let pairs = tree.written(id).iter().enumerate();
            let pairs = pairs.filter(|(number, _)| !first || !is_out(id, *number));
            next.extend(pairs.map(|(_, (_, value))| *value));
        }
        Uses { used, twice }
    }
}

/// Where a text stands in the data that it was cut from.
pub(super) fn place(text: &Text<'_>, data: &str) -> Option<Range<usize>> {
    let from = (text.raw.as_ptr() as usize).checked_sub(data.as_ptr() as usize)?;
    let to = from.checked_add(text.raw.len())?;
    (from < to && to <= data.len()).then_some(from..to)
}
