//! The inventory: every asset of a scan, the relations between them, the
//! findings, and the facts of the scan itself.

use super::asset::{
    Asset, AssetKind, Basis, KeyState, MaterialType, Occurrence, Related, Relation, RelationKind,
    SecretMark,
};
use super::finding::Finding;
use crate::about::repository::Repository;
use crate::about::system::OperatingSystem;
use crate::about::About;
use crate::assess::fips;
use crate::readers::program::{self, FILE_HASH, SEVERAL};
use crate::readers::{code, keys, packages};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

/// A path the scan could not read, with the reason.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unreadable {
    /// Path relative to the scan root
    pub path: String,
    /// Whether it is a folder (could not be listed) or a file
    pub folder: bool,
    /// The operating system's reason
    pub reason: String,
}

/// Settings that no reader knows, and why they are reported. The words are
/// those of this tool, never those of the file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unread {
    /// They name cryptography
    Names {
        /// The first line that does, starting at 1
        line: u64,
        /// What that line names
        what: &'static str,
    },
    /// They name none that was seen, and the program they belong to, known by
    /// the name of the file, uses it
    Of(&'static str),
    /// No settings but program code: it imports a cryptographic library, and
    /// no call of it was read
    Imports {
        /// The line of the import, starting at 1
        line: u64,
        /// The library
        library: &'static str,
    },
    /// No settings but a compiled program: the fixed tables of algorithms are
    /// in it, and no function or class in it names one
    Nameless,
}

/// A settings file that no reader knows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotUnderstood {
    /// Path relative to the scan root
    pub path: String,
    /// Why it is reported
    pub why: Unread,
}

impl NotUnderstood {
    /// The line it is about, if it is about one.
    #[must_use]
    pub fn line(&self) -> Option<u64> {
        match self.why {
            Unread::Names { line, .. } | Unread::Imports { line, .. } => Some(line),
            Unread::Of(_) | Unread::Nameless => None,
        }
    }

    /// The file, and the line if there is one.
    #[must_use]
    pub fn place(&self) -> String {
        match self.line() {
            Some(line) => format!("{}:{line}", self.path),
            None => self.path.clone(),
        }
    }

    /// The place and what stands there, as one line below the words of
    /// [`ScanFacts::not_understood_words`].
    #[must_use]
    pub fn listed(&self) -> String {
        match self.why {
            Unread::Names { what, .. } => format!("{}: {what}", self.place()),
            Unread::Of(program) => format!("{}: settings of {program}", self.place()),
            Unread::Imports { library, .. } => format!("{}: imports {library}", self.place()),
            Unread::Nameless => format!("{}: a program without names", self.place()),
        }
    }

    /// What is wrong with the file, as a sentence without its subject and its
    /// full stop.
    #[must_use]
    pub fn says(&self) -> String {
        match self.why {
            Unread::Names { what, .. } => {
                format!("names cryptography in a form that this tool does not read: {what}")
            }
            Unread::Of(program) => format!(
                "holds the settings of a program that uses cryptography, and this tool found \
                 nothing there that it reads: {program}"
            ),
            Unread::Imports { library, .. } => format!(
                "imports a cryptographic library, and this tool read no call of it: {library}"
            ),
            Unread::Nameless => "holds cryptography that was built in without the names of its \
                 functions: only fixed tables tell that it is there"
                .to_string(),
        }
    }
}

/// A policy that an inventory was judged by, and what it says of itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JudgedBy {
    /// Its identifier (`cnsa-2.0`)
    pub id: String,
    /// Its name for reports
    pub title: String,
    /// Where its list comes from
    pub source: String,
    /// What its list does not say, and how it is read
    pub note: Option<String>,
}

/// The facts of a scan: what was looked at, what was skipped and why. These
/// go into every output, so a reader can judge how complete the result is.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ScanFacts {
    /// The roots, as the user gave them
    pub roots: Vec<String>,
    /// Start of the scan, RFC 3339 in UTC
    pub started: String,
    /// End of the scan, RFC 3339 in UTC
    pub finished: String,
    /// Files that were looked at, with those that could not be read
    pub files_examined: u64,
    /// Files in which at least one asset was found
    pub files_with_assets: u64,
    /// Bytes read from files
    pub bytes_read: u64,
    /// Symbolic links met and not followed, and hard links of a tar archive to a
    /// file that is not in it
    pub links_skipped: u64,
    /// Devices, sockets, pipes and other special files met and not opened
    pub special_skipped: u64,
    /// Binary files of a form that no reader knows, of which only the
    /// beginning was looked at: the deep search was not asked for
    pub binary_not_searched: u64,
    /// Files and folders left out by an ignore pattern
    pub ignored: u64,
    /// Folders on another file system left out (`--one-file-system`)
    pub other_filesystems_skipped: u64,
    /// Files read only in part: over a limit, damaged, or with content this
    /// tool does not read
    pub partly_read: u64,
    /// Which files those are (the list is capped)
    pub partly_read_files: Vec<String>,
    /// Settings files that no reader took anything from, and that name
    /// cryptography or belong to a program that uses it
    pub not_understood: u64,
    /// How many of them name no cryptography that was seen
    /// ([`Unread::Of`])
    pub not_understood_by_program: u64,
    /// The compiled programs among them ([`Unread::Nameless`])
    pub programs_without_names: u64,
    /// The files of program code among them ([`Unread::Imports`])
    pub imports_without_calls: u64,
    /// Which files those are (the list is capped)
    pub not_understood_files: Vec<NotUnderstood>,
    /// Files whose analysis ended with an internal error
    pub internal_errors: u64,
    /// Paths that could not be read (the list is capped)
    pub unreadable: Vec<Unreadable>,
    /// The number of paths that could not be read, also when the list is
    /// capped
    pub unreadable_total: u64,
    /// How many of them are folders: the others are files
    pub unreadable_folders: u64,
    /// The limits that stopped part of the scan, by name
    pub limits_hit: BTreeSet<String>,
    /// Archives, compressed files and packages of kinds this tool does not
    /// open (7z, RAR, xz and more: `archive::not_opened`), counted by kind.
    /// What is inside them was not examined
    pub not_opened: BTreeMap<String, u64>,
    /// Compiled programs whose tables were read for the names in them
    pub program_files: u64,
    /// Programs of other kinds that this tool does not take apart, counted
    /// by kind
    pub programs_not_read: BTreeMap<String, u64>,
    /// Files with program code that was read for the calls in it
    pub code_files: u64,
    /// Files that name packages, read for the cryptographic libraries among
    /// them
    pub package_files: u64,
    /// Files of program code in languages this tool does not read, counted
    /// by language. Every report names them. By themselves they do not make
    /// the scan incomplete, since nearly every project has some: a file of
    /// them that names cryptography is in [`Self::not_understood_files`]
    pub code_not_read: BTreeMap<String, u64>,
    /// Files that are themselves lists of software, of cryptography or of
    /// findings, and the first of them by their paths
    pub lists: u64,
    /// See [`Self::lists`]
    pub list_files: Vec<String>,
    /// The ignore patterns in force
    pub ignore_patterns: Vec<String>,
    /// The options that shaped the scan
    pub options: BTreeMap<String, String>,
    /// The policies that the inventory was judged by
    pub judged_by: Vec<JudgedBy>,
    /// Container images whose layers were read
    pub images: u64,
    /// What the user says of the scanned thing and of the document
    pub about: About,
    /// The operating systems of the scanned roots and images, as their files
    /// name them
    pub systems: Vec<OperatingSystem>,
    /// The repositories and commits of the scanned folders
    pub repositories: Vec<Repository>,
}

impl ScanFacts {
    /// Whether anything was left out or could not be read, so that the
    /// inventory is known to be incomplete.
    #[must_use]
    pub fn is_incomplete(&self) -> bool {
        self.is_cut_short() || self.ignored > 0 || self.other_filesystems_skipped > 0
    }

    /// Whether something was left out that the user did not ask to leave out.
    #[must_use]
    pub fn is_cut_short(&self) -> bool {
        self.unreadable_total > 0
            || !self.limits_hit.is_empty()
            || self.partly_read > 0
            || self.not_understood > 0
            || !self.not_opened.is_empty()
            || self.internal_errors > 0
    }

    /// Record a file that was read only in part.
    pub fn add_partly_read(&mut self, path: &str, cap: usize) {
        self.partly_read = self.partly_read.saturating_add(1);
        if self.partly_read_files.len() < cap {
            self.partly_read_files.push(path.to_string());
        }
    }

    /// How many settings files this tool does not read, and why that matters,
    /// as a sentence without its full stop. `None` when there is none.
    #[must_use]
    pub fn not_understood_words(&self) -> Option<String> {
        let by_program = self.not_understood_by_program;
        let nameless = self.programs_without_names;
        let imports = self.imports_without_calls;
        let others = self
            .not_understood
            .saturating_sub(by_program)
            .saturating_sub(imports);
        let naming = match others.saturating_sub(nameless) {
            0 => None,
            1 => Some("1 file names".to_string()),
            n => Some(format!("{n} files name")),
        }
        .map(|files| format!("{files} cryptography in a form that this tool does not read"));
        let program = match by_program {
            0 => None,
            1 => Some("1 file holds the settings of a program that uses".to_string()),
            n => Some(format!("{n} files hold the settings of programs that use")),
        }
        .map(|files| {
            format!("{files} cryptography, and this tool found nothing there that it reads")
        });
        let nameless = match nameless {
            0 => None,
            1 => Some("1 program holds".to_string()),
            n => Some(format!("{n} programs hold")),
        }
        .map(|programs| {
            format!("{programs} cryptography that was built in without the names of its functions")
        });
        let imports = match imports {
            0 => None,
            1 => Some("1 file of program code imports".to_string()),
            n => Some(format!("{n} files of program code import")),
        }
        .map(|files| format!("{files} a cryptographic library, and no call of it was read"));
        let all: Vec<String> = [naming, program, nameless, imports]
            .into_iter()
            .flatten()
            .collect();
        (!all.is_empty()).then(|| all.join("; "))
    }

    /// Record a settings file that no reader knows.
    pub fn add_not_understood(&mut self, path: &str, why: Unread, cap: usize) {
        self.not_understood = self.not_understood.saturating_add(1);
        match why {
            Unread::Of(_) => {
                self.not_understood_by_program = self.not_understood_by_program.saturating_add(1);
            }
            Unread::Nameless => {
                self.programs_without_names = self.programs_without_names.saturating_add(1);
            }
            Unread::Imports { .. } => {
                self.imports_without_calls = self.imports_without_calls.saturating_add(1);
            }
            Unread::Names { .. } => {}
        }
        if self.not_understood_files.len() < cap {
            self.not_understood_files.push(NotUnderstood {
                path: path.to_string(),
                why,
            });
        }
    }

    /// Record a path that could not be read.
    pub fn add_unreadable(&mut self, path: &str, folder: bool, reason: String, cap: usize) {
        self.unreadable_total = self.unreadable_total.saturating_add(1);
        self.unreadable_folders = self.unreadable_folders.saturating_add(folder.into());
        if self.unreadable.len() < cap {
            self.unreadable.push(Unreadable {
                path: path.to_string(),
                folder,
                reason,
            });
        }
    }
}

/// The most entries that are taken from one file.
pub const MOST_IN_A_FILE: usize = 200_000;

/// What one reader found in one file.
#[derive(Debug, Default)]
pub struct Found {
    /// Assets, in the order found. The same identifier may appear twice; the
    /// inventory merges them.
    pub assets: Vec<Asset>,
    /// Dependencies between assets
    pub relations: Vec<Relation>,
    /// Set when a size or count limit cut the reading of this file short
    pub partly_read: bool,
    /// Set when there were more entries than are taken from one file, so that
    /// one that is here may point at one that is not
    pub cut: bool,
    /// Set for a compiled program whose tables were read
    pub program_read: bool,
    /// The kind of an older program that is not taken apart
    pub not_taken_apart: Option<&'static str>,
    /// What the reader of this file could not open, where the first bytes of
    /// the file do not say it
    pub not_opened: Option<&'static str>,
    /// Set when no reader took anything from this file and it has settings
    /// that name cryptography or belong to a program that uses it
    pub not_understood: Option<Unread>,
    /// The first and the last line of settings that a reader understood and
    /// that are switched off or taken back: nothing is reported of them, and
    /// they are not called unread either
    pub off_lines: Vec<(u32, u32)>,
    /// The places of the text, in bytes, that a reader understood and left out
    /// because nothing there is in use: a task that is switched off. The check
    /// for settings that are not understood passes over them.
    pub left_out: Vec<std::ops::Range<usize>>,
    /// Set for a file that is nothing but program code and was read for the
    /// calls in it: what else stands in it is no setting
    pub code_read: bool,
    /// Set for every file in which program code was read for its calls, also
    /// where it stands between settings or other text
    pub calls_read: bool,
    /// Set for a file that names packages, read for the libraries among them
    pub packages_read: bool,
    /// The language of a file of program code that is not read
    pub code_not_read: Option<&'static str>,
    /// Set for a file that is itself a list of software, of cryptography or
    /// of findings (an SBOM, a CBOM, SARIF)
    pub is_a_list: bool,
    /// Set for a result of a scanner in which all that names cryptography was
    /// read, and says that a server refused it
    pub answers_read: bool,
    /// Whether it was read by the calls of a few libraries only, so that a
    /// name of an algorithm may stand in it that no known call has
    pub code_by_libraries: bool,
    /// The secrets that lie at each place of this file, with their numbers
    secrets: HashMap<Vec<u8>, HashMap<SecretMark, u64>>,
    /// How often each thing was found that has only words for its identifier
    things: HashMap<String, u64>,
    /// The structures of this file that a reader has read, by their marks
    structures: HashSet<SecretMark>,
}

impl Found {
    /// Nothing found yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The number of a secret among those that lie at one place of this file:
    /// 0 for the first of them, and for the same secret the same number once
    /// more. `place` is what the identifier of the secret is made of.
    pub fn number_at_its_place(&mut self, place: &[u8], mark: SecretMark) -> u64 {
        let here = self.secrets.entry(place.to_vec()).or_default();
        let next = u64::try_from(here.len()).unwrap_or(u64::MAX);
        *here.entry(mark).or_insert(next)
    }

    /// How many things with these words were found in this file before this
    /// one. A message or a signature is known by what it is and where it lies,
    /// and two of them can lie in one file, or in one line of it.
    pub fn count_before(&mut self, words: &str) -> u64 {
        let count = self.things.entry(words.to_string()).or_default();
        let before = *count;
        *count = count.saturating_add(1);
        before
    }

    /// Exchange what is counted here with another one for the same file, so
    /// that the numbers go on there. It is called again to take them back.
    pub fn swap_counts(&mut self, other: &mut Found) {
        std::mem::swap(&mut self.secrets, &mut other.secrets);
        std::mem::swap(&mut self.things, &mut other.things);
    }

    /// Record that a structure of this file was read. A reader that comes to
    /// the same bytes in another way asks for it, and does not report them
    /// once more.
    pub fn mark_read(&mut self, structure: SecretMark) {
        self.structures.insert(structure);
    }

    /// Whether a structure of this file was read before.
    #[must_use]
    pub fn was_read(&self, structure: SecretMark) -> bool {
        self.structures.contains(&structure)
    }

    /// Whether nothing was found.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// Add an asset and return its identifier.
    ///
    /// A file can be made to say the same thing a million times. Above
    /// [`MOST_IN_A_FILE`] nothing more is kept, and the file counts as read in
    /// part.
    pub fn add(&mut self, asset: Asset) -> String {
        let id = asset.bom_ref.clone();
        if self.assets.len() < MOST_IN_A_FILE {
            self.assets.push(asset);
        } else {
            self.partly_read = true;
            self.cut = true;
        }
        id
    }

    /// Whether one more relation is kept: a few for each entry.
    fn has_room_for_a_relation(&mut self) -> bool {
        let room = self.relations.len() < 4 * MOST_IN_A_FILE;
        self.partly_read |= !room;
        room
    }

    /// Record that `from` uses `to`.
    pub fn uses(&mut self, from: &str, to: &str) {
        if from != to && self.has_room_for_a_relation() {
            self.relations.push(Relation {
                from: from.to_string(),
                kind: RelationKind::Uses,
                to: to.to_string(),
            });
        }
    }

    /// Record that `from` implements `to`.
    pub fn implements(&mut self, from: &str, to: &str) {
        if from != to && self.has_room_for_a_relation() {
            self.relations.push(Relation {
                from: from.to_string(),
                kind: RelationKind::Implements,
                to: to.to_string(),
            });
        }
    }

    /// Take everything another result holds.
    pub fn absorb(&mut self, mut other: Found) {
        self.assets.append(&mut other.assets);
        self.relations.append(&mut other.relations);
        self.partly_read |= other.partly_read;
        self.cut |= other.cut;
        if self.assets.len() > MOST_IN_A_FILE {
            self.assets.truncate(MOST_IN_A_FILE);
            self.partly_read = true;
            self.cut = true;
        }
        self.program_read |= other.program_read;
        self.not_taken_apart = self.not_taken_apart.or(other.not_taken_apart);
        self.not_understood = self.not_understood.or(other.not_understood);
        self.off_lines.append(&mut other.off_lines);
        self.code_not_read = self.code_not_read.or(other.code_not_read);
        self.code_by_libraries |= other.code_by_libraries;
        for (place, secrets) in other.secrets {
            self.secrets.entry(place).or_default().extend(secrets);
        }
        for (words, count) in other.things {
            let have = self.things.entry(words).or_default();
            *have = (*have).max(count);
        }
        self.structures.extend(other.structures);
    }
}

/// Every asset of a scan with its relations, findings and scan facts.
#[derive(Debug, Default)]
pub struct Inventory {
    assets: BTreeMap<String, Asset>,
    relations: BTreeSet<Relation>,
    /// The findings of the assessment
    pub findings: Vec<Finding>,
    /// The facts of the scan
    pub scan: ScanFacts,
    occurrence_cap: usize,
}

impl Inventory {
    /// An empty inventory. `occurrence_cap` bounds the number of places
    /// listed per asset; the true count is always kept.
    #[must_use]
    pub fn new(occurrence_cap: usize) -> Self {
        Self {
            assets: BTreeMap::new(),
            relations: BTreeSet::new(),
            findings: Vec::new(),
            scan: ScanFacts::default(),
            occurrence_cap: occurrence_cap.max(1),
        }
    }

    /// The assets, ordered by identifier.
    pub fn assets(&self) -> impl Iterator<Item = &Asset> {
        self.assets.values()
    }

    /// The number of assets.
    #[must_use]
    pub fn len(&self) -> usize {
        self.assets.len()
    }

    /// Whether the inventory holds no asset.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.assets.is_empty()
    }

    /// The asset with an identifier.
    #[must_use]
    pub fn get(&self, bom_ref: &str) -> Option<&Asset> {
        self.assets.get(bom_ref)
    }

    /// One asset, to add a fact or a link to it.
    pub fn asset_mut(&mut self, bom_ref: &str) -> Option<&mut Asset> {
        self.assets.get_mut(bom_ref)
    }

    /// The relations, ordered.
    pub fn relations(&self) -> impl Iterator<Item = &Relation> {
        self.relations.iter()
    }

    /// Add one asset. An asset with an identifier already present is merged
    /// into the one held: its places are added, the stronger basis is kept,
    /// and facts the held asset lacks are taken over.
    pub fn insert(&mut self, asset: Asset) {
        let cap = self.occurrence_cap;
        let rounds = self
            .assets
            .get(&asset.bom_ref)
            .and_then(|held| self.rounds_of_copies(held, &asset));
        match self.assets.get_mut(&asset.bom_ref) {
            None => {
                let mut asset = asset;
                asset.occurrence_total = asset.occurrence_total.max(asset.occurrences.len() as u64);
                asset.occurrences.sort();
                asset.occurrences.dedup();
                let kept = cap.min(asset.occurrences.len());
                for place in asset.occurrences.split_off(kept) {
                    keep_what_it_says(&mut asset.occurrences, place);
                }
                self.assets.insert(asset.bom_ref.clone(), asset);
            }
            Some(held) => {
                merge_asset(held, asset, cap);
                if let Some(rounds) = rounds {
                    held.properties
                        .insert(keys::ROUNDS_BY_FUNCTION.to_string(), rounds);
                }
            }
        }
    }

    /// The fewest rounds of each function that makes a key of a password, over
    /// two copies of one key, when there are several functions. A count
    /// belongs to its function: the fewest rounds may be those of bcrypt.
    fn rounds_of_copies(&self, held: &Asset, new: &Asset) -> Option<String> {
        let mut all: BTreeMap<String, Option<u64>> = BTreeMap::new();
        for (function, rounds) in [held, new]
            .into_iter()
            .flat_map(|copy| self.rounds_by_function(copy))
        {
            let have = all.entry(function).or_default();
            *have = have.iter().copied().chain(rounds).min();
        }
        if all.len() < 2 {
            return None;
        }
        let each: Vec<String> = all
            .into_iter()
            .filter_map(|(function, rounds)| Some(format!("{function}: {}", rounds?)))
            .collect();
        (!each.is_empty()).then(|| each.join("; "))
    }

    fn rounds_by_function(&self, asset: &Asset) -> Vec<(String, Option<u64>)> {
        let AssetKind::Material(material) = &asset.kind else {
            return Vec::new();
        };
        let functions: Vec<String> = material
            .related
            .iter()
            .filter(|related| related.role == "keyDerivation")
            .filter_map(|related| self.assets.get(&related.reference)?.spec())
            .map(keys::with_its_rounds)
            .collect();
        let stated = asset.properties.get(keys::ROUNDS_BY_FUNCTION);
        let only = functions.len() == 1;
        functions
            .into_iter()
            .map(|function| {
                let rounds = match stated {
                    Some(all) => all
                        .split("; ")
                        .filter_map(|one| one.rsplit_once(": "))
                        .find(|(of, _)| *of == function)
                        .map(|(_, rounds)| rounds),
                    None if only => asset.properties.get(code::ITERATIONS).map(String::as_str),
                    None => None,
                };
                let rounds = rounds.and_then(|rounds| rounds.parse().ok());
                (function, rounds)
            })
            .collect()
    }

    /// Add a dependency. Dependencies on assets that are not in the
    /// inventory are dropped when the inventory is finished.
    pub fn relate(&mut self, relation: Relation) {
        if relation.from != relation.to {
            self.relations.insert(relation);
        }
    }

    /// Take over what a reader found.
    pub fn absorb(&mut self, found: Found) {
        for asset in found.assets {
            self.insert(asset);
        }
        for relation in found.relations {
            self.relate(relation);
        }
    }

    /// Finish the inventory: drop dependencies whose ends are missing, so
    /// every reference in an output points at an asset that exists, and say
    /// which secrets were found in more than one place.
    pub fn finish(&mut self) {
        let assets = &self.assets;
        self.relations
            .retain(|r| assets.contains_key(&r.from) && assets.contains_key(&r.to));
        self.mark_copies_of_secrets();
        self.hand_on_states();
    }

    /// A key that is out of use is so with both of its halves. The private
    /// one may lie in a file that does not say it, as GnuPG keeps it.
    fn hand_on_states(&mut self) {
        let mut states: Vec<(String, KeyState, String)> = Vec::new();
        for asset in self.assets.values() {
            let AssetKind::Material(key) = &asset.kind else {
                continue;
            };
            if key.kind != MaterialType::PrivateKey || is_compromised(asset) {
                continue;
            }
            let mut related = key.related.iter();
            let Some(public) = related
                .find(|related| related.role == "publicKey")
                .and_then(|related| self.assets.get(&related.reference))
            else {
                continue;
            };
            if let (AssetKind::Material(half), Some(why)) =
                (&public.kind, public.properties.get(STATE_REASON))
            {
                // Its own state stays, unless others know its secret part.
                let state = half
                    .state
                    .filter(|state| key.state.is_none() || *state == KeyState::Compromised);
                states.extend(state.map(|state| (asset.bom_ref.clone(), state, why.clone())));
            }
        }
        for (reference, state, why) in states {
            if let Some(asset) = self.assets.get_mut(&reference) {
                asset.properties.insert(STATE_REASON.to_string(), why);
                if let AssetKind::Material(key) = &mut asset.kind {
                    key.state = Some(state);
                }
            }
        }
    }

    /// Secret material takes its identifier from its place, so one secret
    /// in three files is three assets. Each of them gets the number of
    /// copies and the identifier of the first, so a reader sees that they
    /// are one secret. Both are made of places; nothing of the secret is in
    /// them.
    fn mark_copies_of_secrets(&mut self) {
        let mut groups: BTreeMap<super::asset::SecretMark, Vec<String>> = BTreeMap::new();
        for asset in self.assets.values() {
            if let Some(mark) = asset.same_secret {
                groups.entry(mark).or_default().push(asset.bom_ref.clone());
            }
        }
        for members in groups.into_values().filter(|members| members.len() > 1) {
            // The assets are held in the order of their identifiers.
            let Some(first) = members.first().cloned() else {
                continue;
            };
            let copies = members.len().to_string();
            for reference in &members {
                if let Some(asset) = self.assets.get_mut(reference) {
                    asset
                        .properties
                        .insert(SECRET_COPIES.to_string(), copies.clone());
                    asset
                        .properties
                        .insert(SECRET_SAME_AS.to_string(), first.clone());
                }
            }
        }
    }

    /// Take out of every asset what it says of assets that are not in the
    /// inventory. A limit can cut a list between two that belong together.
    pub fn forget_missing(&mut self) {
        let missing: BTreeSet<String> = self
            .assets
            .values()
            .flat_map(Asset::references)
            .filter(|reference| !self.assets.contains_key(*reference))
            .map(str::to_string)
            .collect();
        if !missing.is_empty() {
            for asset in self.assets.values_mut() {
                asset.forget(&missing);
            }
        }
    }

    /// Identifiers that an asset points to but that are not in the inventory.
    /// An empty list is the invariant every writer relies on.
    #[must_use]
    pub fn dangling_references(&self) -> Vec<String> {
        let mut out = Vec::new();
        for asset in self.assets.values() {
            for reference in asset.references() {
                if !self.assets.contains_key(reference) {
                    out.push(format!("{} -> {}", asset.bom_ref, reference));
                }
            }
        }
        out
    }
}

/// The property of secret material found in more than one place: in how
/// many places of this scan the same secret lies.
pub const SECRET_COPIES: &str = "secret.copies";
/// The property that the copies of one secret share: the identifier of the
/// first of them.
pub const SECRET_SAME_AS: &str = "secret.sameAs";

/// Whether a key is used to keep data secret: the property that decides
/// between "a signature key" and "data recorded today can be read later".
const USED_FOR_CONFIDENTIALITY: &str = "key.usedForConfidentiality";
/// Why a key is in the state that the entry states.
pub(crate) const STATE_REASON: &str = "key.state.reason";
/// The reason for a key behind the mark `@revoked` of `known_hosts`.
pub(crate) const MARKED_REVOKED: &str = "marked @revoked";
/// The reason for a key whose `expiry-time` in `authorized_keys` is over.
pub(crate) const PAST_ITS_EXPIRY_TIME: &str = "past its expiry-time at the time of the scan";
/// The end of a reason that an OpenPGP key gives itself.
pub(crate) const IN_OPENPGP: &str = ", in OpenPGP";
/// When an OpenPGP key signed what it states of itself.
pub(crate) const SELF_SIGNED: &str = "openpgp.selfSignatureDate";
/// The fingerprint of the primary key to which a subkey belongs.
pub(crate) const OF_PRIMARY_KEY: &str = "openpgp.primaryFingerprint";
/// Whether the content of the asset was read.
const READ: &str = "read";
/// Properties whose value `none` leads to a finding.
const NONE_IS_THE_FINDING: &[&str] = &["protection", "integrity", "pkcs12.mac"];
/// Properties that name the use of a key, or the key, in the file's own
/// words, with the separator their reader writes between words. A `kid` may
/// be any text: it is cut only where this tool joined two. The kinds of places
/// of an entry are kept in the same way, and what is special about the
/// function that makes the key of a password: each copy can have its own.
const USE_IN_THE_FILES_WORDS: &[(&str, &str)] = &[
    (crate::seen::SEEN_IN, ", "),
    ("jwk.use", ", "),
    ("jwk.keyOps", ","),
    ("jwk.alg", ", "),
    ("jwk.kid", "; "),
    ("openpgp.keyFlags", ", "),
    ("key.pss.limits", "; "),
    ("key.oaep.limits", "; "),
    (OF_PRIMARY_KEY, ", "),
    ("protection.kdf.note", "; "),
];
/// Properties that state one cost together, and how many of them multiply to
/// it: the parameters of scrypt, and the memory and the passes of Argon2.
const COSTS: &[(&[&str], usize)] = &[
    (
        &["protection.kdf.n", "protection.kdf.r", "protection.kdf.p"],
        3,
    ),
    (
        &[
            "protection.kdf.scrypt.n",
            "protection.kdf.scrypt.r",
            "protection.kdf.scrypt.p",
        ],
        3,
    ),
    (
        &[
            "protection.kdf.memoryKiB",
            "protection.kdf.passes",
            "protection.kdf.parallelism",
        ],
        2,
    ),
];
/// Properties that are a cost by themselves.
const COUNTS: &[&str] = &[code::ITERATIONS, "protection.kdf.s2k.octetsHashed"];

/// Of two copies that a password opens, the one that costs a guesser less
/// states the cost: the password is tried where it is cheapest.
fn keep_the_lowest_cost(held: &mut BTreeMap<String, String>, new: &mut BTreeMap<String, String>) {
    let number = |of: &BTreeMap<String, String>, name: &str| -> Option<u64> {
        of.get(name)?.parse::<u64>().ok()
    };
    for (names, factors) in COSTS {
        let marked = |of: &BTreeMap<String, String>| {
            names.first().is_some_and(|name| of.contains_key(*name))
        };
        if !marked(held) || !marked(new) {
            continue;
        }
        let cost = |of: &BTreeMap<String, String>| {
            let all: Vec<Option<u64>> = names.iter().map(|name| number(of, name)).collect();
            let product = all
                .iter()
                .take(*factors)
                .flatten()
                .fold(1u64, |have, factor| have.saturating_mul(*factor));
            (product, all)
        };
        let dearer = if cost(new) < cost(held) {
            &mut *held
        } else {
            &mut *new
        };
        for name in *names {
            dearer.remove(*name);
        }
    }
    for name in COUNTS {
        if let (Some(have), Some(added)) = (number(held, name), number(new, name)) {
            held.insert((*name).to_string(), have.min(added).to_string());
        }
    }
}

/// The most words such a property keeps.
const MAX_USE_WORDS: usize = 32;

/// Merge what two places say about one asset.
///
/// A property keeps the value of the place seen first, with the exception
/// of the few whose value decides a finding. There the order of the files
/// must not decide, so the statement that leads to the finding stays:
///
/// - A key that one place uses to keep data secret is such a key. A place
///   that states no use leaves every use open, so "not used to keep data
///   secret" stays only when every place says so.
/// - What one place could read is read: "not read" stays only when no place
///   could read it.
/// - "Stored without protection" and "without integrity protection" in one
///   place stay, whatever another place says.
/// - Of several copies or calls the lowest cost of a password function stays.
/// - The words a file uses for the use of a key (`jwk.use`) keep every word
///   seen, sorted and each once: one key that signs in one file and
///   encrypts in another does not say only the first use beside a finding
///   that rests on the second.
pub(crate) fn merge_properties(
    held: &mut BTreeMap<String, String>,
    mut new: BTreeMap<String, String>,
) {
    for (name, separator) in USE_IN_THE_FILES_WORDS {
        // Where only one place names the use, the rule below keeps it.
        let Some(have) = held.get(*name) else {
            continue;
        };
        let Some(added) = new.remove(*name) else {
            continue;
        };
        if *have == added {
            continue;
        }
        let cut = if *separator == "; " { "; " } else { "," };
        let words = |text: &str| -> BTreeSet<String> {
            text.split(cut)
                .map(str::trim)
                .filter(|word| !word.is_empty())
                .map(str::to_string)
                .collect()
        };
        let mut all = words(have);
        let before = all.len();
        for word in words(&added) {
            if all.len() >= MAX_USE_WORDS {
                break;
            }
            all.insert(word);
        }
        if all.len() != before {
            let joined: Vec<String> = all.into_iter().collect();
            held.insert((*name).to_string(), joined.join(separator));
        }
    }

    let usage = match (
        held.get(USED_FOR_CONFIDENTIALITY).map(String::as_str),
        new.get(USED_FOR_CONFIDENTIALITY).map(String::as_str),
    ) {
        (Some("true"), _) | (_, Some("true")) => Some("true"),
        (Some("false"), Some("false")) => Some("false"),
        _ => None,
    };
    held.remove(USED_FOR_CONFIDENTIALITY);
    new.remove(USED_FOR_CONFIDENTIALITY);
    if let Some(value) = usage {
        held.insert(USED_FOR_CONFIDENTIALITY.to_string(), value.to_string());
    }

    let unread =
        |properties: &BTreeMap<String, String>| properties.get(READ).is_some_and(|v| v == "false");
    if unread(held) != unread(&new) {
        // One place read it. What the other place says about not having
        // read it (and why) no longer holds for the asset.
        let stale: Vec<String> = held
            .keys()
            .chain(new.keys())
            .filter(|name| *name == READ || name.starts_with("read."))
            .cloned()
            .collect();
        for name in stale {
            held.remove(&name);
            new.remove(&name);
        }
    }

    keep_the_lowest_cost(held, &mut new);
    // A library that is in a program is there, whatever file names it too.
    if held
        .get(packages::FOUND_BY)
        .is_some_and(|by| by == packages::PACKAGE_FILE)
        && new
            .get(packages::FOUND_BY)
            .is_some_and(|by| by == program::PROGRAM)
    {
        held.insert(packages::FOUND_BY.to_string(), program::PROGRAM.to_string());
    }
    // Two files with one name are one library here, and have no hash together.
    if let (Some(have), Some(added)) = (held.get(FILE_HASH), new.get(FILE_HASH)) {
        if have != added {
            held.insert(FILE_HASH.to_string(), SEVERAL.to_string());
        }
    }
    for name in NONE_IS_THE_FINDING {
        if new.get(*name).is_some_and(|value| value == "none") {
            held.insert((*name).to_string(), "none".to_string());
            new.remove(*name);
        }
    }
    for (name, value) in new {
        held.entry(name).or_insert(value);
    }
}

/// The role of a cipher that locks one copy of a key, where another copy
/// decides how the key is said to be protected.
pub(crate) const LOCKS_A_COPY: &str = "protectionOfACopy";

fn is_compromised(asset: &Asset) -> bool {
    matches!(&asset.kind, AssetKind::Material(key) if key.state == Some(KeyState::Compromised))
}

/// Whether the key belongs to a primary key of OpenPGP to which the other copy
/// does not say that it belongs.
fn has_another_primary_key(asset: &Asset, other: &Asset) -> bool {
    let of = |asset: &Asset| {
        let named = asset.properties.get(OF_PRIMARY_KEY)?;
        Some(named.split(", ").map(str::to_string).collect::<Vec<_>>())
    };
    match (of(asset), of(other)) {
        (Some(named), Some(others)) => named.iter().any(|name| !others.contains(name)),
        _ => false,
    }
}

fn take_the_state_away(asset: &mut Asset) {
    asset.properties.remove(STATE_REASON);
    if let AssetKind::Material(key) = &mut asset.kind {
        key.state = None;
    }
}

/// Settle the state of a key that two places name.
///
/// - A mark or a time in a line of SSH takes the key out of use there, and it
///   may be in use where another file names it. So such a state stays only
///   when both places state it.
/// - What an OpenPGP key states of itself holds for every copy of the key in
///   that format: a revocation for good, the end of its time as the latest
///   signature has it. SSH knows neither of them: a key that is in a file of
///   SSH too may be in use there. A subkey that belongs to two primary keys is
///   out of use when both say so: each binding stands for itself
///   (`merge_selfsigs` in `g10/getkey.c` of GnuPG).
/// - That a key is compromised holds everywhere, and before any other state.
/// - Any other state (of a key service, of DNSSEC) holds everywhere.
fn settle_state(held: &mut Asset, new: &mut Asset) {
    let reason = |asset: &Asset| {
        let reason = asset.properties.get(STATE_REASON);
        reason.cloned().unwrap_or_default()
    };
    let by_its_line = |asset: &Asset| {
        matches!(
            reason(asset).as_str(),
            MARKED_REVOKED | PAST_ITS_EXPIRY_TIME
        )
    };
    let in_use = |asset: &Asset, other: &Asset| {
        matches!(&asset.kind, AssetKind::Material(key) if key.state.is_none())
            && has_another_primary_key(asset, other)
    };
    let (held_in_use, new_in_use) = (in_use(held, new), in_use(new, held));
    let out_of_use = |asset: &Asset| reason(asset).ends_with(IN_OPENPGP);
    let order = match (
        held.properties.get(SELF_SIGNED),
        new.properties.get(SELF_SIGNED),
    ) {
        // The end of its time is that of the primary key under which it is in
        // use, however late the other one signed.
        _ if held_in_use && out_of_use(new) => Ordering::Greater,
        _ if new_in_use && out_of_use(held) => Ordering::Less,
        (Some(have), Some(added)) => have.cmp(added),
        _ => Ordering::Equal,
    };
    let older = match order {
        Ordering::Less => Some(&mut *held),
        Ordering::Greater => Some(&mut *new),
        Ordering::Equal => None,
    };
    if let Some(older) = older {
        for name in [SELF_SIGNED, "openpgp.expires", "openpgp.selfSignatureHash"] {
            older.properties.remove(name);
        }
        if let AssetKind::Material(key) = &mut older.kind {
            key.expires = None;
        }
        let why = reason(older);
        if why.ends_with(IN_OPENPGP) && why.contains("expired") {
            take_the_state_away(older);
        }
    }
    let ssh = [&*held, &*new]
        .iter()
        .any(|asset| asset.properties.contains_key("ssh.fingerprint"));
    match (is_compromised(held), is_compromised(new)) {
        (true, false) => take_the_state_away(new),
        (false, true) => take_the_state_away(held),
        _ => {}
    }
    let (first, second) = (by_its_line(held), by_its_line(new));
    for (asset, both, elsewhere) in [(held, second, new_in_use), (new, first, held_in_use)] {
        let of_openpgp = reason(asset).ends_with(IN_OPENPGP) && !is_compromised(asset);
        if (by_its_line(asset) && !both) || (of_openpgp && (ssh || elsewhere)) {
            take_the_state_away(asset);
        }
    }
}

/// Puts a place into a list that is full, when it says what no other place
/// there says. The approval of an entry follows from what its places say (see
/// [`fips::remark`]), so one place with each of these remarks stays.
fn keep_what_it_says(held: &mut Vec<Occurrence>, place: Occurrence) {
    let that_say = |words: &str| {
        let same = held.iter().map(fips::remark);
        same.filter(|remark| *remark == Some(words)).count()
    };
    if fips::remark(&place).is_none_or(|words| that_say(words) > 0) {
        return;
    }
    // One gives way that says nothing, or what another one says too.
    let spare = |other: &Occurrence| fips::remark(other).is_none_or(|words| that_say(words) > 1);
    if let Some(at) = held.iter().rposition(spare) {
        held.remove(at);
        let at = held.binary_search(&place).unwrap_or_else(|at| at);
        held.insert(at, place);
    }
}

fn merge_asset(held: &mut Asset, mut new: Asset, cap: usize) {
    // Where two places state a thing in two ways (the format of a certificate),
    // the first place in the order of the report counts, and not the one that
    // was read first: that depends on the order of the paths of a scan. The
    // places that are held are in order, see below: with a thousand of them a
    // search through all for each new file took more time than the reading.
    let added = new.occurrences.iter().min();
    let comes_first = added.is_some_and(|added| {
        let have = held.occurrences.first();
        have.is_some_and(|have| added < have)
    });
    if comes_first {
        std::mem::swap(&mut held.kind, &mut new.kind);
        std::mem::swap(&mut held.properties, &mut new.properties);
        std::mem::swap(&mut held.description, &mut new.description);
    }
    settle_state(held, &mut new);
    held.occurrence_total = held
        .occurrence_total
        .saturating_add(new.occurrence_total.max(new.occurrences.len() as u64));
    let mut seen_before = 0u64;
    for occurrence in new.occurrences {
        // The places are in order: `insert` sorts the first ones.
        match held.occurrences.binary_search(&occurrence) {
            Ok(_) => seen_before = seen_before.saturating_add(1),
            Err(at) if held.occurrences.len() < cap => held.occurrences.insert(at, occurrence),
            Err(_) => keep_what_it_says(&mut held.occurrences, occurrence),
        }
    }
    // A place seen twice is one place.
    held.occurrence_total = held.occurrence_total.saturating_sub(seen_before);
    if new.basis > held.basis {
        held.basis = new.basis;
    }
    held.used_directly |= new.used_directly;
    if held.platform != new.platform {
        held.platform = None;
    }
    for file in new.names_files {
        if !held.names_files.contains(&file) {
            held.names_files.push(file);
        }
    }
    merge_properties(&mut held.properties, new.properties);
    if held.description.is_none() {
        held.description = new.description;
    }
    match (&mut held.kind, new.kind) {
        (AssetKind::Algorithm(h), AssetKind::Algorithm(n)) => {
            h.functions.extend(n.functions);
            // The identifier holds every fact in which two algorithms can
            // differ: what is left is a fact that the other place did not
            // state (DES, and DES with its 56 bits).
            h.spec.complete_with(&n.spec);
            if h.oid.is_none() {
                h.oid = n.oid;
            }
        }
        (AssetKind::Material(h), AssetKind::Material(n)) => {
            for related in n.related {
                if !h.related.contains(&related) {
                    h.related.push(related);
                }
            }
            // A copy stored in the clear decides: the encryption of another
            // copy does not protect the key.
            let clear =
                |mechanism: Option<&str>| mechanism.is_some_and(|m| m.eq_ignore_ascii_case("none"));
            let new_clear = clear(n.secured_by.as_ref().map(|p| p.mechanism.as_str()));
            let held_clear = clear(h.secured_by.as_ref().map(|p| p.mechanism.as_str()));
            let mut other = n.secured_by;
            if h.secured_by.is_none() || (new_clear && !held_clear) {
                std::mem::swap(&mut h.secured_by, &mut other);
            }
            // What locks the other copy stays known: it may be weak.
            let decides = h.secured_by.as_ref().and_then(|p| p.algorithm.as_ref());
            if let Some(algorithm) = other
                .and_then(|p| p.algorithm)
                .filter(|algorithm| Some(algorithm) != decides)
            {
                let locks = Related::new(LOCKS_A_COPY, &algorithm);
                if !h.related.contains(&locks) {
                    h.related.push(locks);
                }
            }
            if h.id.is_none() {
                h.id = n.id;
            }
            // The times of a key that only one of its places states (a zone
            // file and the file of its key).
            h.created = h.created.take().or(n.created);
            h.activated = h.activated.take().or(n.activated);
            h.updated = h.updated.take().or(n.updated);
            h.expires = h.expires.take().or(n.expires);
            h.state = h.state.or(n.state);
        }
        (AssetKind::Certificate(h), AssetKind::Certificate(n)) => {
            for related in n.related {
                if !h.related.contains(&related) {
                    h.related.push(related);
                }
            }
        }
        (AssetKind::Protocol(h), AssetKind::Protocol(n)) => {
            for suite in n.cipher_suites {
                if !h.cipher_suites.contains(&suite) {
                    h.cipher_suites.push(suite);
                }
            }
            for related in n.related {
                if !h.related.contains(&related) {
                    h.related.push(related);
                }
            }
        }
        // Two assets of different kinds never share an identifier: the kind
        // is part of it. If it happens, the asset held first stays.
        _ => {}
    }
}

/// The strongest basis among assets, or None for none.
#[must_use]
pub fn strongest_basis<'a>(assets: impl Iterator<Item = &'a Asset>) -> Option<Basis> {
    assets.map(|a| a.basis).max()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::algorithm::{AlgorithmSpec, Family};
    use crate::model::asset::{Function, MaterialAsset, Occurrence, Related};

    fn rsa(location: &str, basis: Basis) -> Asset {
        Asset::algorithm(
            AlgorithmSpec::new(Family::Rsa).bits(2048),
            basis,
            Occurrence::at(location),
        )
    }

    /// What one place says about an asset: properties, as name and value.
    type Facts<'a> = &'a [(&'a str, &'a str)];

    /// One asset seen in several places, each with the properties given;
    /// what the inventory holds for it afterwards.
    fn seen_in(places: &[Facts<'_>]) -> BTreeMap<String, String> {
        let mut inv = Inventory::new(100);
        for (index, properties) in places.iter().enumerate() {
            let mut asset = rsa(&format!("file-{index}"), Basis::Read);
            for (name, value) in *properties {
                asset = asset.with(name, *value);
            }
            inv.insert(asset);
        }
        assert_eq!(inv.len(), 1);
        let held = inv.assets().next().unwrap().properties.clone();
        held
    }

    /// The first place of the report says the format, whichever was read first.
    #[test]
    fn the_first_place_states_the_format_in_every_order_of_the_files() {
        use crate::model::CertificateAsset;
        let certificate = |place: &str, format: &str| {
            let kind = AssetKind::Certificate(Box::new(CertificateAsset {
                format: Some(format.to_string()),
                ..CertificateAsset::default()
            }));
            let id = "crypto/certificate/1".to_string();
            let name = "CN=a.test".to_string();
            Asset::new(id, name, kind, Basis::Read, Occurrence::at(place))
                .with("file.encoding", format)
        };
        let places = [
            ("a.der", "X.509 (DER)"),
            ("b.p7b", "X.509 (in CMS)"),
            ("c.pem", "X.509"),
        ];
        for order in [[0, 1, 2], [2, 1, 0], [1, 0, 2], [1, 2, 0]] {
            let mut inv = Inventory::new(100);
            for index in order {
                let (place, format) = places[index];
                inv.insert(certificate(place, format));
            }
            assert_eq!(inv.len(), 1);
            let held = inv.assets().next().unwrap();
            let AssetKind::Certificate(read) = &held.kind else {
                panic!("a certificate");
            };
            assert_eq!(read.format.as_deref(), Some("X.509 (DER)"), "{order:?}");
            assert_eq!(held.properties["file.encoding"], "X.509 (DER)");
            let found: Vec<&str> = held
                .occurrences
                .iter()
                .map(|o| o.location.as_str())
                .collect();
            assert_eq!(found, ["a.der", "b.p7b", "c.pem"]);
        }
    }

    #[test]
    fn a_size_of_one_place_is_not_given_to_an_algorithm_of_another() {
        let des = AlgorithmSpec::new(Family::Des);
        let hmac = AlgorithmSpec::new(Family::Hmac);
        let orders = [[0, 1, 2, 3, 4], [4, 3, 2, 1, 0]];
        for order in orders {
            let specs = [
                des.clone(),
                des.clone().bits(40),
                des.clone().bits(56),
                hmac.clone(),
                hmac.clone().bits(64),
            ];
            let mut inv = Inventory::new(100);
            for (place, index) in order.iter().enumerate() {
                inv.insert(Asset::algorithm(
                    specs[*index].clone(),
                    Basis::Read,
                    Occurrence::at(&format!("file-{place}")),
                ));
            }
            let sizes: Vec<(String, Option<u32>)> = inv
                .assets()
                .map(|asset| (asset.bom_ref.clone(), asset.spec().unwrap().key_bits))
                .collect();
            // DES has one size; the version for export is another entry.
            assert_eq!(
                sizes,
                [
                    ("crypto/algorithm/des".to_string(), Some(56)),
                    ("crypto/algorithm/des-40".to_string(), Some(40)),
                    ("crypto/algorithm/hmac".to_string(), None),
                    ("crypto/algorithm/hmac-key-64".to_string(), Some(64)),
                ]
            );
        }
    }

    #[test]
    fn the_use_of_a_key_does_not_depend_on_which_file_was_seen_first() {
        const USE: &str = "key.usedForConfidentiality";
        let yes: Facts<'_> = &[(USE, "true")];
        let no: Facts<'_> = &[(USE, "false")];
        let unstated: Facts<'_> = &[];
        let cases: &[(&[Facts<'_>], Option<&str>)] = &[
            (&[no, yes], Some("true")),
            (&[yes, no], Some("true")),
            (&[no, no], Some("false")),
            // A place that states no use leaves every use open.
            (&[no, unstated], None),
            (&[unstated, no], None),
            (&[no, unstated, no], None),
            (&[unstated, no, yes], Some("true")),
            (&[yes, unstated], Some("true")),
        ];
        for (places, expected) in cases {
            let held = seen_in(places);
            assert_eq!(held.get(USE).map(String::as_str), *expected, "{places:?}");
        }
    }

    #[test]
    fn the_words_of_the_files_for_the_use_of_one_key_are_all_kept() {
        const USE: &str = "key.usedForConfidentiality";
        // One RSA key in two JWK files, signing in one and encrypting in
        // the other: one asset, which says both uses.
        let sig: Facts<'_> = &[("jwk.use", "sig"), (USE, "false")];
        let enc: Facts<'_> = &[("jwk.use", "enc"), (USE, "true")];
        for places in [&[sig, enc], &[enc, sig]] {
            let held = seen_in(places);
            assert_eq!(held["jwk.use"], "enc, sig", "{places:?}");
            assert_eq!(held[USE], "true", "{places:?}");
        }
        // Each word once, whatever repeats it.
        assert_eq!(seen_in(&[sig, sig])["jwk.use"], "sig");
        assert_eq!(seen_in(&[sig, enc, sig])["jwk.use"], "enc, sig");
        // The operations of a JWK, and the key flags of OpenPGP, in the
        // writing their readers use.
        let signing: Facts<'_> = &[("jwk.keyOps", "sign,verify")];
        let wrapping: Facts<'_> = &[("jwk.keyOps", "wrapKey,unwrapKey")];
        assert_eq!(
            seen_in(&[signing, wrapping])["jwk.keyOps"],
            "sign,unwrapKey,verify,wrapKey"
        );
        assert_eq!(seen_in(&[signing, signing])["jwk.keyOps"], "sign,verify");
        let certify: Facts<'_> = &[("openpgp.keyFlags", "certify, sign")];
        let encrypt: Facts<'_> = &[("openpgp.keyFlags", "encrypt-communications")];
        assert_eq!(
            seen_in(&[encrypt, certify])["openpgp.keyFlags"],
            "certify, encrypt-communications, sign"
        );
        // A place that names no use adds none, and the word of the other
        // place stays.
        assert_eq!(seen_in(&[&[], sig])["jwk.use"], "sig");
        // Many places with words of their own: the list stays bounded.
        let words: Vec<String> = (0..100).map(|n| format!("use{n:03}")).collect();
        let places: Vec<Vec<(&str, &str)>> = words
            .iter()
            .map(|word| vec![("jwk.use", word.as_str())])
            .collect();
        let facts: Vec<Facts<'_>> = places.iter().map(Vec::as_slice).collect();
        let held = seen_in(&facts);
        assert!(
            held["jwk.use"].split(", ").count() <= 32,
            "{}",
            held["jwk.use"]
        );
    }

    #[test]
    fn a_copy_without_protection_decides_and_what_was_read_once_is_read() {
        for name in ["protection", "integrity", "pkcs12.mac"] {
            let bare: &[(&str, &str)] = &[(name, "none")];
            let kept: &[(&str, &str)] = &[(name, "encrypted")];
            assert_eq!(seen_in(&[kept, bare])[name], "none", "{name}");
            assert_eq!(seen_in(&[bare, kept])[name], "none", "{name}");
            assert_eq!(seen_in(&[kept, kept])[name], "encrypted", "{name}");
        }
        let unread: &[(&str, &str)] = &[("read", "false"), ("read.reason", "too large")];
        let read: &[(&str, &str)] = &[("x509.version", "3")];
        for places in [&[unread, read], &[read, unread]] {
            let held = seen_in(places);
            assert!(!held.contains_key("read"), "{places:?}");
            assert!(!held.contains_key("read.reason"), "{places:?}");
            assert_eq!(held["x509.version"], "3");
        }
        assert_eq!(seen_in(&[unread, unread])["read"], "false");
        // Every other property keeps the value of the place seen first.
        let first: &[(&str, &str)] = &[("format", "PEM")];
        let second: &[(&str, &str)] = &[("format", "DER"), ("key.size", "2048")];
        let held = seen_in(&[first, second]);
        assert_eq!(held["format"], "PEM");
        assert_eq!(held["key.size"], "2048");
    }

    #[test]
    fn copies_of_one_secret_are_told_by_their_places() {
        use crate::model::asset::{MaterialAsset, MaterialType, SecretMark};
        let secret = |reference: &str, mark: u128| {
            Asset::new(
                reference.to_string(),
                "secret".to_string(),
                AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::SecretKey))),
                Basis::Read,
                Occurrence::at(reference),
            )
            .holding_secret(SecretMark::new(mark))
        };
        let mut inv = Inventory::new(100);
        inv.insert(secret("crypto/secret-key/b", 1));
        inv.insert(secret("crypto/secret-key/a", 1));
        inv.insert(secret("crypto/secret-key/c", 1));
        inv.insert(secret("crypto/secret-key/d", 2));
        inv.insert(rsa("f", Basis::Read));
        inv.finish();
        for reference in [
            "crypto/secret-key/a",
            "crypto/secret-key/b",
            "crypto/secret-key/c",
        ] {
            let asset = inv.get(reference).unwrap();
            assert_eq!(asset.properties[SECRET_COPIES], "3", "{reference}");
            assert_eq!(
                asset.properties[SECRET_SAME_AS], "crypto/secret-key/a",
                "{reference}"
            );
        }
        let alone = inv.get("crypto/secret-key/d").unwrap();
        assert!(!alone.properties.contains_key(SECRET_COPIES));
        assert!(!alone.properties.contains_key(SECRET_SAME_AS));
        // Finishing again changes nothing.
        let before: Vec<Asset> = inv.assets().cloned().collect();
        inv.finish();
        assert_eq!(before, inv.assets().cloned().collect::<Vec<Asset>>());
    }

    #[test]
    fn same_algorithm_in_two_files_is_one_asset_with_two_places() {
        let mut inv = Inventory::new(100);
        inv.insert(rsa("a.pem", Basis::FamilyOnly));
        inv.insert(rsa("b.pem", Basis::Read));
        assert_eq!(inv.len(), 1);
        let asset = inv.assets().next().unwrap();
        assert_eq!(asset.occurrences.len(), 2);
        assert_eq!(asset.occurrence_total, 2);
        assert_eq!(asset.basis, Basis::Read);
    }

    #[test]
    fn the_same_place_twice_is_counted_once() {
        let mut inv = Inventory::new(100);
        inv.insert(rsa("a.pem", Basis::Read));
        inv.insert(rsa("a.pem", Basis::Read));
        let asset = inv.assets().next().unwrap();
        assert_eq!(asset.occurrences.len(), 1);
        assert_eq!(asset.occurrence_total, 1);
    }

    #[test]
    fn the_places_that_are_held_are_always_in_order() {
        use crate::assess::fips::SALT_TOO_LONG;
        let mut inv = Inventory::new(4);
        // Several places at once and one by one, twice the same one, more than
        // are kept, and one with a remark that takes the place of another.
        for (round, names) in [
            vec!["m", "c", "x", "c"],
            vec!["b"],
            vec!["z", "a"],
            vec!["k", "b", "y"],
            vec!["w"],
        ]
        .into_iter()
        .enumerate()
        {
            let mut asset = rsa(names[0], Basis::Read);
            asset.occurrences = names.iter().map(|name| Occurrence::at(name)).collect();
            if round == 3 {
                let said = format!("the salt is {SALT_TOO_LONG}");
                asset.occurrences[0] = Occurrence::at("n").context(&said);
            }
            inv.insert(asset);
            let held = &inv.assets().next().unwrap().occurrences;
            assert!(held.is_sorted(), "{round}: {held:?}");
            assert_eq!(held.first(), held.iter().min());
        }
    }

    #[test]
    fn places_are_capped_and_the_true_count_is_kept() {
        let mut inv = Inventory::new(3);
        for i in 0..10 {
            inv.insert(rsa(&format!("f{i}.pem"), Basis::Read));
        }
        let asset = inv.assets().next().unwrap();
        assert_eq!(asset.occurrences.len(), 3);
        assert_eq!(asset.occurrence_total, 10);
    }

    #[test]
    fn functions_of_an_algorithm_are_merged() {
        let mut inv = Inventory::new(10);
        let mut a = rsa("a.pem", Basis::Read);
        if let AssetKind::Algorithm(x) = &mut a.kind {
            x.functions.insert(Function::Sign);
        }
        let mut b = rsa("b.pem", Basis::Read);
        if let AssetKind::Algorithm(x) = &mut b.kind {
            x.functions.insert(Function::Verify);
        }
        inv.insert(a);
        inv.insert(b);
        let asset = inv.assets().next().unwrap();
        let AssetKind::Algorithm(x) = &asset.kind else {
            panic!("not an algorithm")
        };
        assert_eq!(x.functions.len(), 2);
    }

    #[test]
    fn finish_drops_relations_with_a_missing_end() {
        let mut inv = Inventory::new(10);
        let a = rsa("a.pem", Basis::Read);
        let id = a.bom_ref.clone();
        inv.insert(a);
        inv.relate(Relation {
            from: id.clone(),
            kind: RelationKind::Uses,
            to: "crypto/algorithm/missing".to_string(),
        });
        inv.finish();
        assert_eq!(inv.relations().count(), 0);
        assert!(inv.dangling_references().is_empty());
    }

    #[test]
    fn incomplete_when_something_was_not_read() {
        let mut facts = ScanFacts::default();
        assert!(!facts.is_incomplete());
        facts.add_unreadable("x", false, "Permission denied".to_string(), 10);
        assert!(facts.is_incomplete());
        assert_eq!(facts.unreadable_total, 1);
    }

    #[test]
    fn unreadable_list_is_capped_and_counted() {
        let mut facts = ScanFacts::default();
        for i in 0..5 {
            facts.add_unreadable(&format!("p{i}"), i > 2, "denied".to_string(), 2);
        }
        assert_eq!(facts.unreadable.len(), 2);
        assert_eq!((facts.unreadable_total, facts.unreadable_folders), (5, 2));
    }

    #[test]
    fn a_key_in_several_files_keeps_every_algorithm_and_name_they_give_it() {
        let first: Facts<'_> = &[("jwk.alg", "RS256"), ("jwk.kid", "b, 1; c")];
        let second: Facts<'_> = &[("jwk.alg", "RSA-OAEP"), ("jwk.kid", "a")];
        for places in [
            &[first, second][..],
            &[second, first][..],
            &[first, second, first][..],
        ] {
            let held = seen_in(places);
            assert_eq!(held["jwk.alg"], "RS256, RSA-OAEP");
            // A name may hold a comma or a semicolon of its own.
            assert!(held["jwk.kid"].contains("b, 1") && held["jwk.kid"].contains('a'));
        }
        assert_eq!(seen_in(&[first, first])["jwk.kid"], "b, 1; c");
    }

    #[test]
    fn a_file_that_says_a_thing_without_end_is_read_in_part() {
        let mut found = Found::new();
        for _ in 0..MOST_IN_A_FILE {
            found.add(rsa("a.conf", Basis::Read));
        }
        assert!(!found.partly_read);
        let id = found.add(rsa("a.conf", Basis::Read));
        assert_eq!(id, found.assets[0].bom_ref);
        assert_eq!(found.assets.len(), MOST_IN_A_FILE);
        assert!(found.partly_read);
        // Two results that are put together have the same bound.
        let mut one = Found::new();
        one.add(rsa("b.conf", Basis::Read));
        found.partly_read = false;
        one.absorb(found);
        assert_eq!(one.assets.len(), MOST_IN_A_FILE);
        assert!(one.partly_read);
    }

    /// A limit can cut a list between two entries that belong together. What
    /// is left says nothing of the one that is not here.
    #[test]
    fn an_entry_forgets_what_a_limit_left_out() {
        let kept = rsa("a.pem", Basis::Read);
        let left_out = "crypto/key/missing";
        let mut key = Asset::new(
            "crypto/key/private".to_string(),
            "RSA private key".to_string(),
            AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::PrivateKey))),
            Basis::Read,
            Occurrence::at("a.pem"),
        );
        let AssetKind::Material(material) = &mut key.kind else {
            panic!("not a key")
        };
        material.algorithm = Some(left_out.to_string());
        material.related = [left_out, kept.bom_ref.as_str()]
            .map(|reference| Related::new("publicKey", reference))
            .to_vec();
        let mut inv = Inventory::new(10);
        inv.insert(kept);
        inv.insert(key);
        inv.finish();
        assert_eq!(inv.dangling_references().len(), 1);
        inv.forget_missing();
        assert!(inv.dangling_references().is_empty());
        assert_eq!(inv.len(), 2);
        let held = inv.assets().find_map(|asset| match &asset.kind {
            AssetKind::Material(material) => Some(material),
            _ => None,
        });
        assert_eq!(held.unwrap().related.len(), 1);
        assert!(held.unwrap().algorithm.is_none());
    }
}
