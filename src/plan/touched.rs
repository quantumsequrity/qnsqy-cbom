//! What else a step touches, beyond the links between the entries: the
//! programs of a library, and what the links cannot show.

use super::{Change, Dependents, MOST_KEPT, RUNNING_PROGRAMS};
use crate::model::{Asset, AssetKind, Inventory};
use crate::seen::{files_of, is_built_in, is_linked, is_the_library, Running};
use std::collections::{BTreeMap, BTreeSet};

/// What an inventory tells about the use of its libraries and files.
pub(super) struct Use<'a> {
    running: Running<'a>,
    /// By the place of the file of a library: its entry
    files: BTreeMap<&'a str, &'a Asset>,
    /// How many settings name a file for a certificate or a key that the scan
    /// did not find there
    not_linked: usize,
}

impl<'a> Use<'a> {
    pub(super) fn of(inv: &'a Inventory) -> Self {
        let mut files = BTreeMap::new();
        let mut not_linked = 0;
        for asset in inv.assets() {
            match &asset.kind {
                AssetKind::Library(_) => {
                    for place in asset.occurrences.iter().filter(|p| is_the_library(p)) {
                        files.insert(place.location.as_str(), asset);
                    }
                }
                AssetKind::Protocol(_)
                    if asset
                        .properties
                        .contains_key(crate::link::files::NOT_LINKED) =>
                {
                    not_linked += 1;
                }
                _ => {}
            }
        }
        Self {
            running: Running::of(inv),
            files,
            not_linked,
        }
    }

    /// Add the programs that use a library: those that are linked with its
    /// file, those that it is built into, and the running ones that have
    /// loaded it.
    pub(super) fn add_users(&self, library: &Asset, to: &mut Dependents) {
        let mut users: BTreeSet<&str> = BTreeSet::new();
        let mut loaded: BTreeSet<String> = BTreeSet::new();
        let mut own: BTreeSet<&str> = BTreeSet::new();
        // Files that hold the text of its version, and may only have been
        // compiled with it.
        let mut only_text: BTreeSet<&str> = BTreeSet::new();
        // An entry for a version stands at the file that tells it: the file
        // has an entry of its own, with the programs.
        let mut entries: Vec<&Asset> = vec![library];
        for place in &library.occurrences {
            entries.extend(self.files.get(place.location.as_str()));
        }
        for entry in entries {
            to.cut |= entry.occurrence_total > entry.occurrences.len() as u64;
            for place in &entry.occurrences {
                let at = place.location.as_str();
                if is_linked(place) || (is_built_in(place) && !self.files.contains_key(at)) {
                    users.insert(at);
                } else if self.files.contains_key(at) {
                    own.insert(at);
                } else {
                    only_text.insert(at);
                }
            }
            loaded.extend(Running::names(&self.running.with(&files_of(entry))));
        }
        if let Some(program) = library.properties.get("running.program") {
            // The place of such an entry is the list of the kernel.
            only_text.clear();
            loaded.insert(program.clone());
        }
        only_text.retain(|file| !users.contains(file));
        if !only_text.is_empty() {
            to.not_counted.push(format!(
                "files that hold the text of this version, which may only be the one they were \
                 compiled with: {}",
                only_text.len()
            ));
        }
        let (libraries, programs): (Vec<&str>, Vec<&str>) = users
            .iter()
            .filter(|user| !own.contains(*user))
            .partition(|user| self.files.contains_key(*user));
        for (kind, names) in [("libraries", libraries), ("programs", programs)] {
            to.add(kind, names.into_iter().map(str::to_string));
        }
        to.add(RUNNING_PROGRAMS, loaded.into_iter());
        to.files = to.files.max(users.len() + own.len());
    }

    /// What the links of a CBOM do not show for such a step. Not a word where
    /// they show all.
    pub(super) fn not_counted(&self, change: Change) -> Vec<String> {
        let mut out: Vec<String> = Vec::new();
        let mut say = |text: &str| out.push(text.to_string());
        match change {
            Change::Anchor => {
                say("certificates that it issued and that are not in this CBOM");
                say("who trusts it");
                say(
                    "an issuer is told by its name and key identifier, the signature was not \
                     checked",
                );
            }
            Change::Certificate => say("who checks it, and copies of it that were not scanned"),
            Change::Key => say(
                "copies of the key that were not scanned, and programs that use it without \
                 settings that name its file",
            ),
            Change::ServiceKey => {
                say("which programs use it: the list of the service does not say")
            }
            Change::Library => {
                say("programs that reach it through another library");
                if self.running.looked {
                    if self.running.unreadable > 0 {
                        say(&format!(
                            "running programs that could not be read: {}",
                            self.running.unreadable
                        ));
                    }
                } else {
                    say(
                        "programs that load it while they run: the scan did not look at running \
                         programs (--running)",
                    );
                }
            }
            Change::Program => say("which programs reach it through a library"),
            Change::SourceCode => say("programs that were built from this code"),
            Change::Connection => say("which settings made this connection"),
            Change::Setting => say("who connects under these settings"),
            Change::Named => say("which programs read this file"),
            Change::StoredData => say("copies of the data that were not scanned"),
            Change::SignedData => say("who checks the signature"),
            Change::Told | Change::PasswordHashes | Change::NotKnown => {}
        }
        if matches!(change, Change::Certificate | Change::Anchor | Change::Key)
            && self.not_linked > 0
        {
            say(&format!(
                "settings that name a certificate or key file that the scan did not find: {}",
                self.not_linked
            ));
        }
        out
    }
}

impl Dependents {
    /// Add things of one kind.
    fn add(&mut self, kind: &'static str, names: impl Iterator<Item = String>) {
        for name in names {
            *self.kinds.entry(kind).or_insert(0) += 1;
            let first = self.first.entry(kind).or_default();
            if first.len() < MOST_KEPT {
                first.push(name.clone());
            }
            if self.names.len() < MOST_KEPT {
                self.names.push(name);
            }
        }
    }
}
