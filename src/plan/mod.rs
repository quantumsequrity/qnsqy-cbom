//! A plan of what to change, made from a CBOM.
//!
//! The findings of an assessment stand one beside the other. A migration
//! asks more: what comes first, how a thing can be changed at all, what has
//! to be changed with it, and what stands in the way. This module derives
//! that from the links between the assets, and says where it does not follow
//! from them.
//!
//! Nothing here is a prediction. The question whether data stays secret long
//! enough is answered for the numbers that the user gives, as a scenario.

mod first_versions;
mod now;
pub mod output;
pub mod pages;
pub mod support;
mod touched;

use crate::assess::classify::{quantum_of, Quantum};
use crate::assess::transitions::{deprecated_today, YEAR_OF_THE_GENERAL_END};
use crate::assess::HASH_FUNCTION_ENDS;
use crate::link::ISSUER_NAME_SHA256;
use crate::model::{
    Asset, AssetKind, Basis, Category, Class, Family, Finding, Inventory, MaterialType, Severity,
};
use crate::readers::ssh::SSH_CERTIFICATE;
use crate::readers::{capture, code, keylists, network, packages, program, tlsconf};
use crate::seen::Seen;
use now::{standing_of, Software};
use serde_json::Value;
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use support::Standing;

/// The most links followed for a whole plan. A document in which everything
/// rests on everything ends with numbers that say "at least".
const MOST_FOLLOWED_IN_ALL: usize = 20_000_000;
/// The most certificates of one name that count as the issuer of another.
const MOST_OF_ONE_NAME: usize = 16;
/// The most names and places kept for one step.
const MOST_KEPT: usize = 50;
/// The most algorithms listed with what rests on them.
const MOST_ALGORITHMS: usize = 200;

/// The rule of the step for a library that has no post-quantum algorithms. It
/// belongs to the plan alone: such a library is not wrong by itself.
pub const LIBRARY_TOO_OLD: &str = "plan/library-without-post-quantum";

/// The year after which NIST plans to disallow the classical public-key
/// algorithms in general. A date of policy.
pub const YEAR_OF_NIST: u16 = YEAR_OF_THE_GENERAL_END;

/// When a step comes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Stage {
    /// Broken, weak or not protected, without a quantum computer
    Today,
    /// Secrecy that rests on what a quantum computer breaks
    Secrecy,
    /// Certificates and keys that vouch for others
    Anchors,
    /// The other signatures and keys
    Signatures,
    /// Hash functions whose end NIST has set
    Hashes,
    /// Named by a policy only
    Policy,
    /// Weakened, not broken
    Reduced,
    /// Not identified
    LookInto,
}

impl Stage {
    /// Every stage, in the order of the plan.
    pub const ALL: &'static [Stage] = &[
        Self::Today,
        Self::Secrecy,
        Self::Anchors,
        Self::Signatures,
        Self::Hashes,
        Self::Policy,
        Self::Reduced,
        Self::LookInto,
    ];

    /// The word for programs.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Today => "today",
            Self::Secrecy => "secrecy",
            Self::Anchors => "anchors",
            Self::Signatures => "signatures",
            Self::Hashes => "hash-functions",
            Self::Policy => "policy",
            Self::Reduced => "reduced",
            Self::LookInto => "look-into",
        }
    }

    /// The heading.
    #[must_use]
    pub fn title(self) -> &'static str {
        match self {
            Self::Today => "Broken, weak or not protected today",
            Self::Secrecy => "Secrecy that a quantum computer breaks",
            Self::Anchors => "Certificates and keys that others rest on",
            Self::Signatures => "Other signatures and keys that a quantum computer breaks",
            Self::Hashes => "Hash functions that NIST no longer allows after 2030",
            Self::Policy => "Not allowed by the policy, and not named above",
            Self::Reduced => "Weakened by a quantum computer, not broken",
            Self::LookInto => "Not identified",
        }
    }

    /// Why it has this place in the order.
    #[must_use]
    pub fn why(self) -> &'static str {
        match self {
            Self::Today => "No quantum computer is needed to attack these.",
            Self::Secrecy => {
                "What is recorded today can be decrypted later, so these come before everything \
                 about signatures."
            }
            Self::Anchors => {
                "They have to be exchanged before what they vouch for, and everyone who trusts \
                 them needs the new ones first."
            }
            Self::Signatures => {
                "A signature is at risk from the day on which a quantum computer exists, not \
                 before."
            }
            Self::Hashes => {
                "The date is one of policy. Change them with whatever is changed at the same \
                 place before then."
            }
            Self::Policy => "They follow from the policy alone.",
            Self::Reduced => {
                "They may stay in use where no policy asks for 256 bits. Change them when \
                 something else is changed at the same place."
            }
            Self::LookInto => {
                "What they are has to be found out first. One of them can belong in an earlier \
                 stage."
            }
        }
    }
}

/// How a thing can be changed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Change {
    /// A setting in a file
    Setting,
    /// A connection that was seen on a network
    Connection,
    /// An algorithm that a file names
    Named,
    /// A setting that a document or program code tells of
    Told,
    /// A key
    Key,
    /// A key that a key service or a device keeps
    ServiceKey,
    /// A certificate
    Certificate,
    /// A certificate that vouches for others
    Anchor,
    /// Stored password hashes
    PasswordHashes,
    /// A call in source code
    SourceCode,
    /// A compiled program
    Program,
    /// A library
    Library,
    /// Encrypted data
    StoredData,
    /// Something that was signed
    SignedData,
    /// It does not follow from the CBOM
    NotKnown,
}

impl Change {
    /// The word for programs.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Setting => "setting",
            Self::Connection => "connection",
            Self::Named => "named-in-a-file",
            Self::Told => "setting-in-a-text",
            Self::Key => "key",
            Self::ServiceKey => "service-key",
            Self::Certificate => "certificate",
            Self::Anchor => "certificate-authority",
            Self::PasswordHashes => "password-hashes",
            Self::SourceCode => "source-code",
            Self::Program => "compiled-program",
            Self::Library => "library",
            Self::StoredData => "encrypted-data",
            Self::SignedData => "signed-data",
            Self::NotKnown => "not-known",
        }
    }

    /// What has to be done to change it.
    #[must_use]
    pub fn how(self) -> &'static str {
        match self {
            Self::Setting => {
                "a setting: change it in this file, then reload or restart the program that \
                 reads it"
            }
            Self::Connection => {
                "seen on the network: change the settings of the server that the place names, and \
                 look at what its clients can do"
            }
            Self::Named => "named in a file: change it there, then restart what reads the file",
            Self::Told => {
                "a setting in a document or in program code: find out whether anything uses it, \
                 and change the text, so that nobody copies it"
            }
            Self::Key => "a key: make a new one, and exchange it at every place that uses this one",
            Self::ServiceKey => {
                "a key that a key service or a device keeps: make a new one there, let the \
                 programs that name this one use it, and then retire this one"
            }
            Self::Certificate => {
                "a certificate: make a new key and have a new certificate issued for it"
            }
            Self::Anchor => {
                "a certificate that vouches for others: where it is your own, make a new one, \
                 give it to everyone who trusts this one, then issue again what this one has \
                 signed; where it only stands in a list of trusted ones, take it out there or \
                 wait for the next list"
            }
            Self::PasswordHashes => {
                "stored password hashes: change the setting for new ones; an old hash can only \
                 be replaced when its password is entered or set again"
            }
            Self::SourceCode => {
                "a call in source code: change the code, then build and deliver the program again"
            }
            Self::Program => {
                "a compiled program: first find out whether it uses this; if so, it needs a new \
                 version from whoever builds it"
            }
            Self::Library => "a library: update it, then test the programs that are linked with it",
            Self::StoredData => {
                "encrypted data: decrypt it with the old key and encrypt it again, in every copy"
            }
            Self::SignedData => "a signature: sign it again with the new key",
            Self::NotKnown => "the CBOM does not say what kind of place this is",
        }
    }
}

/// Whether a step can be done.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum State {
    /// Nothing in the CBOM stands in the way, and no new software is needed
    CanBeDone,
    /// It needs post-quantum algorithms, and the versions of the libraries in
    /// the CBOM have none
    Blocked,
    /// It needs post-quantum algorithms, and whether the software in use has
    /// them does not follow from the CBOM
    NotVerified,
}

impl State {
    /// The word for programs.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::CanBeDone => "can-be-done",
            Self::Blocked => "blocked",
            Self::NotVerified => "not-verified",
        }
    }
}

/// The kind of the running programs that have loaded a library.
const RUNNING_PROGRAMS: &str = "running programs";

/// What rests on an asset: directly, or by way of another one.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Dependents {
    /// How many there are of each kind
    pub kinds: BTreeMap<&'static str, usize>,
    /// The names of the first of them
    pub names: Vec<String>,
    /// The first names of each kind
    pub first: BTreeMap<&'static str, Vec<String>>,
    /// How many different files they and the asset itself were found in
    pub files: usize,
    /// Whether there are more than were followed
    pub cut: bool,
    /// What the links do not show, and what is not counted for that reason
    pub not_counted: Vec<String>,
}

impl Dependents {
    /// How many there are, without the running programs: the file of one can
    /// be among the programs.
    #[must_use]
    pub fn total(&self) -> usize {
        let all: usize = self.kinds.values().sum();
        all.saturating_sub(self.running())
    }

    /// How many running programs are among them.
    #[must_use]
    pub fn running(&self) -> usize {
        self.kinds.get(RUNNING_PROGRAMS).copied().unwrap_or(0)
    }
}

/// One thing to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Step {
    /// Its number in the plan, from 1
    pub number: usize,
    /// Its stage
    pub stage: Stage,
    /// The identifiers of its assets
    pub assets: Vec<String>,
    /// What it is about
    pub name: String,
    /// The highest severity of its findings
    pub severity: Severity,
    /// What is wrong: the rule and the sentence of each finding
    pub reasons: Vec<(&'static str, String)>,
    /// How it was seen: `present`, `configured`, `referenced` and so on
    pub evidence: &'static str,
    /// How it can be changed
    pub change: Change,
    /// What to move to
    pub advice: Vec<String>,
    /// The first places
    pub places: Vec<String>,
    /// How many places there are
    pub places_total: u64,
    /// What has to be changed or tested with it
    pub dependents: Dependents,
    /// Whether it can be done
    pub state: State,
    /// What that rests on
    pub condition: Option<String>,
    /// The libraries that it needs, each with its first version, where the
    /// ones that were found cannot do it
    pub needs: Vec<String>,
    /// What has to be known before it can be said whether it can be done
    pub missing: Vec<String>,
    /// Whether secrecy rests on what a quantum computer breaks, in whatever
    /// stage the step is
    pub secrecy: bool,
    /// The steps that come before it
    pub after: Vec<usize>,
}

/// An algorithm and what rests on it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Impact {
    /// The name of the algorithm
    pub algorithm: String,
    /// Its standing against a quantum computer
    pub quantum: &'static str,
    /// What rests on it
    pub dependents: Dependents,
}

/// What the scan behind the CBOM covered, in numbers.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Coverage {
    /// Files looked at
    pub examined: u64,
    /// Files in which something was found
    pub with_assets: u64,
    /// Files read only in part
    pub partly_read: u64,
    /// Settings files that name cryptography in a form that is not read
    pub not_understood: u64,
    /// Paths that could not be read
    pub unreadable: u64,
    /// Paths left out because the user asked for it
    pub ignored: u64,
    /// Archives of kinds that are not opened
    pub not_opened: u64,
    /// Files of program code in languages that are not read
    pub code_not_read: u64,
    /// Programs that were not taken apart
    pub programs_not_taken_apart: u64,
    /// Pipes, sockets and devices, which are not opened
    pub special: u64,
    /// Limits that were reached
    pub limits: Vec<String>,
    /// What the options of the scan left out, as a sentence
    pub left_out_by_options: Option<String>,
}

impl Coverage {
    /// The coverage that a CBOM of this tool states. `None` for a CBOM that
    /// does not say it.
    #[must_use]
    pub fn of_document(json: &Value) -> Option<Self> {
        let properties = json.get("metadata")?.get("properties")?.as_array()?;
        let mut coverage = Self::default();
        let mut stated = false;
        for property in properties {
            let (Some(name), Some(value)) = (
                property.get("name").and_then(Value::as_str),
                property.get("value").and_then(Value::as_str),
            ) else {
                continue;
            };
            let Some(name) = name.strip_prefix("qnsqy-cbom:scan.") else {
                continue;
            };
            if name == "limitReached" {
                if coverage.limits.len() < MOST_KEPT {
                    coverage.limits.push(value.to_string());
                }
                continue;
            }
            let Ok(count) = value.parse::<u64>() else {
                continue;
            };
            let field = match name {
                "filesExamined" => {
                    stated = true;
                    &mut coverage.examined
                }
                "filesWithAssets" => &mut coverage.with_assets,
                "partlyRead" => &mut coverage.partly_read,
                "notUnderstood" => &mut coverage.not_understood,
                "unreadable" => &mut coverage.unreadable,
                "ignored" => &mut coverage.ignored,
                "specialFilesSkipped" => &mut coverage.special,
                other if other.starts_with("notOpened.") => &mut coverage.not_opened,
                other if other.starts_with("codeNotRead.") => &mut coverage.code_not_read,
                other if other.starts_with("programsNotTakenApart.") => {
                    &mut coverage.programs_not_taken_apart
                }
                _ => continue,
            };
            *field = field.saturating_add(count);
        }
        coverage.left_out_by_options = crate::output::left_out_where(|option| {
            properties
                .iter()
                .find(|property| {
                    property
                        .get("name")
                        .and_then(Value::as_str)
                        .and_then(|name| name.strip_prefix("qnsqy-cbom:scan.option."))
                        == Some(option)
                })
                .and_then(|property| property.get("value")?.as_str())
        });
        stated.then_some(coverage)
    }

    /// Whether anything is known to be left out.
    #[must_use]
    pub fn has_gaps(&self) -> bool {
        self.partly_read > 0
            || self.not_understood > 0
            || self.unreadable > 0
            || self.ignored > 0
            || self.not_opened > 0
            || self.code_not_read > 0
            || self.programs_not_taken_apart > 0
            || self.special > 0
            || !self.limits.is_empty()
            || self.left_out_by_options.is_some()
    }
}

/// The question of how long data has to stay secret, with the numbers of the
/// user.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Scenario {
    /// The year in which the migration starts
    pub start: u16,
    /// How many years data has to stay secret
    pub data_years: u16,
    /// How many years the migration takes
    pub migration_years: u16,
    /// The year from which a quantum computer is reckoned with
    pub horizon: u16,
    /// Whether the user chose the horizon
    pub horizon_chosen: bool,
}

impl Scenario {
    /// The year until which the last data has to stay secret that is still
    /// written under the old algorithms.
    #[must_use]
    pub fn secret_until(&self) -> u32 {
        u32::from(self.start) + u32::from(self.migration_years) + u32::from(self.data_years)
    }

    /// For how many years that data is exposed. Zero when the numbers hold.
    #[must_use]
    pub fn years_exposed(&self) -> u32 {
        self.secret_until().saturating_sub(u32::from(self.horizon))
    }

    /// The year in which the migration has to be finished so that no data is
    /// exposed.
    #[must_use]
    pub fn finished_by(&self) -> i32 {
        i32::from(self.horizon) - i32::from(self.data_years)
    }
}

/// The plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The CBOM it was made from
    pub source: String,
    /// How many assets the CBOM lists
    pub assets: usize,
    /// What the scan covered, where the CBOM says it
    pub coverage: Option<Coverage>,
    /// The steps, in order
    pub steps: Vec<Step>,
    /// The things that were seen in more than one kind of place
    pub seen: Seen,
    /// The algorithms that a quantum computer breaks, with what rests on them
    pub impact: Vec<Impact>,
    /// How many of those are not listed
    pub impact_left_out: usize,
    /// How many assets are post-quantum already
    pub post_quantum: usize,
    /// The scenario, where the user asked for one
    pub scenario: Option<Scenario>,
    /// How many certificates are valid beyond the horizon of the scenario
    pub certificates_past_horizon: usize,
}

/// Which assets rest on which. The assets are numbered, so that following
/// them costs little.
struct Links<'a> {
    assets: Vec<&'a Asset>,
    number: BTreeMap<&'a str, usize>,
    /// For each asset the ones that rest on it
    on: Vec<Vec<usize>>,
    /// The round in which each asset was last seen
    seen: Vec<usize>,
    round: usize,
    /// How many links may still be followed
    left: usize,
}

impl<'a> Links<'a> {
    fn new(inv: &'a Inventory) -> Self {
        let assets: Vec<&Asset> = inv.assets().collect();
        let number: BTreeMap<&str, usize> = assets
            .iter()
            .enumerate()
            .map(|(index, asset)| (asset.bom_ref.as_str(), index))
            .collect();
        let mut on: Vec<Vec<usize>> = vec![Vec::new(); assets.len()];
        let mut link = |to: &str, from: usize| {
            if let Some(list) = number
                .get(to)
                .filter(|to| **to != from)
                .and_then(|to| on.get_mut(*to))
            {
                list.push(from);
            }
        };
        let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
        for (index, asset) in assets.iter().enumerate() {
            for reference in asset.references() {
                link(reference, index);
            }
            if is_authority(asset) {
                if let Some(name) = asset.properties.get("x509.subjectNameSha256") {
                    let list = by_name.entry(name).or_default();
                    // Many certificates of one name: which one signed is not
                    // known, and the first ones stand for them.
                    if list.len() < MOST_OF_ONE_NAME {
                        list.push(&asset.bom_ref);
                    }
                }
            }
        }
        for relation in inv.relations() {
            // A library that can call an algorithm is found in every program
            // that is linked with it. Which of them ever call it is not known,
            // so they are not counted as resting on it. A hybrid does not
            // fall with one of its parts.
            let not_followed = inv.get(&relation.from).is_some_and(|from| {
                matches!(from.kind, AssetKind::Library(_))
                    || from
                        .spec()
                        .is_some_and(|spec| spec.family == Family::Hybrid)
            });
            if relation.kind == crate::model::RelationKind::Uses && !not_followed {
                if let Some(from) = number.get(relation.from.as_str()) {
                    link(&relation.to, *from);
                }
            }
        }
        // A certificate rests on the certificate of its issuer. The name of
        // the issuer tells which one; the signature is not checked.
        for (index, asset) in assets.iter().enumerate() {
            if !matches!(asset.kind, AssetKind::Certificate(_)) {
                continue;
            }
            let issuers = asset
                .properties
                .get(ISSUER_NAME_SHA256)
                .and_then(|name| by_name.get(name.as_str()));
            // Not one with the right name and another key.
            let fitting = issuers.into_iter().flatten().filter(|issuer| {
                inv.get(issuer)
                    .is_some_and(|issuer| crate::link::issuers::may_be_issuer(asset, issuer))
            });
            for issuer in fitting {
                link(issuer, index);
            }
        }
        for list in &mut on {
            list.sort_unstable();
            list.dedup();
        }
        let seen = vec![0; assets.len()];
        Self {
            assets,
            number,
            on,
            seen,
            round: 0,
            left: MOST_FOLLOWED_IN_ALL,
        }
    }

    /// Mark an asset as seen in this round. `false` when it already was.
    fn mark(&mut self, index: usize) -> bool {
        match self.seen.get_mut(index) {
            Some(seen) if *seen != self.round => {
                *seen = self.round;
                true
            }
            _ => false,
        }
    }

    /// Everything that rests on these assets, without themselves.
    fn follow(&mut self, from: &[&str]) -> Dependents {
        let mut out = Dependents::default();
        self.round += 1;
        let mut next: VecDeque<usize> = VecDeque::new();
        let mut files: HashSet<&'a str> = HashSet::new();
        for reference in from {
            let Some(index) = self.number.get(reference).copied() else {
                continue;
            };
            if self.mark(index) {
                next.push_back(index);
            }
            // A key pair is one thing: what rests on the public half rests on
            // the private one.
            let half = self
                .assets
                .get(index)
                .and_then(|asset| public_half(asset))
                .and_then(|half| self.number.get(half).copied());
            if let Some(half) = half {
                if self.mark(half) {
                    next.push_back(half);
                }
            }
        }
        let mut own = next.len();
        while let Some(index) = next.pop_front() {
            if let Some(asset) = self.assets.get(index).copied() {
                for place in &asset.occurrences {
                    files.insert(&place.location);
                }
                if own > 0 {
                    own -= 1;
                } else {
                    *out.kinds.entry(kind_word(asset)).or_insert(0) += 1;
                    let first = out.first.entry(kind_word(asset)).or_default();
                    if first.len() < MOST_KEPT {
                        first.push(asset.name.clone());
                    }
                    if out.names.len() < MOST_KEPT {
                        out.names.push(asset.name.clone());
                    }
                }
            }
            let dependents = self.on.get_mut(index).map(std::mem::take);
            for dependent in dependents.iter().flatten() {
                if self.left == 0 {
                    out.cut = true;
                    break;
                }
                self.left -= 1;
                if self.mark(*dependent) {
                    next.push_back(*dependent);
                }
            }
            if let (Some(list), Some(place)) = (dependents, self.on.get_mut(index)) {
                *place = list;
            }
        }
        out.files = files.len();
        out
    }

    /// The assets that rest on this one directly.
    fn directly_on(&self, reference: &str) -> impl Iterator<Item = &'a str> + '_ {
        self.number
            .get(reference)
            .and_then(|index| self.on.get(*index))
            .into_iter()
            .flatten()
            .filter_map(|index| self.assets.get(*index))
            .map(|asset| asset.bom_ref.as_str())
    }
}

/// The public key of a private key, where the CBOM links the two.
pub(crate) fn public_half(asset: &Asset) -> Option<&str> {
    let AssetKind::Material(material) = &asset.kind else {
        return None;
    };
    if material.kind != MaterialType::PrivateKey {
        return None;
    }
    material
        .related
        .iter()
        .find(|related| related.role == "publicKey")
        .map(|related| related.reference.as_str())
}

/// Whether an asset is a certificate that vouches for others.
fn is_authority(asset: &Asset) -> bool {
    matches!(asset.kind, AssetKind::Certificate(_))
        && asset
            .properties
            .get("x509.ca")
            .is_some_and(|ca| ca == "true")
}

/// What kind of thing an asset is, in the plural.
fn kind_word(asset: &Asset) -> &'static str {
    match &asset.kind {
        AssetKind::Algorithm(_) => "algorithms",
        AssetKind::Certificate(_) => "certificates",
        AssetKind::Protocol(_) => "settings",
        AssetKind::Library(_) => "libraries",
        AssetKind::Material(material) => match material.kind {
            MaterialType::PrivateKey
            | MaterialType::PublicKey
            | MaterialType::SecretKey
            | MaterialType::Key => "keys",
            MaterialType::Ciphertext => "encrypted data",
            MaterialType::Signature => "signatures",
            _ => "other things",
        },
    }
}

/// Whether an asset was seen on a network: in a capture, in a log of Zeek or
/// Suricata, or by a scanner that asked the server.
pub fn is_observed(asset: &Asset) -> bool {
    asset
        .properties
        .get(capture::FOUND_BY)
        .is_some_and(|found| {
            [
                capture::CAPTURE,
                capture::ZEEK_LOG,
                capture::SURICATA_LOG,
                network::NETWORK_SCAN,
            ]
            .contains(&found.as_str())
        })
}

/// How an asset was seen. The words say what kind of proof there is, not how
/// good the tool is.
#[must_use]
pub fn evidence(asset: &Asset) -> &'static str {
    let not_identified = asset
        .spec()
        .is_some_and(|spec| spec.family == Family::Unknown);
    if not_identified {
        return "unresolved";
    }
    let is = |name: &str, value: &str| asset.properties.get(name).is_some_and(|v| v == value);
    if is("running.state", "loaded") {
        return "loaded";
    }
    if asset.is_offered() {
        return "offered";
    }
    if packages::is_from_package(asset) {
        return "declared";
    }
    if matches!(asset.kind, AssetKind::Library(_)) {
        return "linked";
    }
    if code::is_call(asset) || program::is_from_program(asset) {
        return "referenced";
    }
    if is_observed(asset) {
        return "observed";
    }
    match asset.basis {
        Basis::Reported => "reported",
        Basis::Assumed => "assumed",
        Basis::Mentioned => "mentioned",
        Basis::Read | Basis::FamilyOnly => match &asset.kind {
            AssetKind::Protocol(_) => "configured",
            _ if keylists::is_planned(asset) => "configured",
            _ => "present",
        },
    }
}

/// How an asset can be changed.
#[must_use]
pub fn change_of(asset: &Asset) -> Change {
    if matches!(asset.kind, AssetKind::Library(_)) {
        return Change::Library;
    }
    if program::is_from_program(asset) {
        return Change::Program;
    }
    if code::is_call(asset) {
        return Change::SourceCode;
    }
    let kind = asset.properties.get("kind").map(String::as_str);
    match &asset.kind {
        AssetKind::Library(_) => Change::Library,
        AssetKind::Certificate(_) if is_authority(asset) => Change::Anchor,
        AssetKind::Certificate(_) => Change::Certificate,
        AssetKind::Protocol(_) if is_observed(asset) => Change::Connection,
        AssetKind::Protocol(_) if asset.basis == Basis::Reported => Change::NotKnown,
        AssetKind::Protocol(_) if tlsconf::is_of_the_code(asset) => Change::SourceCode,
        AssetKind::Protocol(_) if asset.basis == Basis::Mentioned => Change::Told,
        AssetKind::Protocol(_) => Change::Setting,
        AssetKind::Material(_) if kind == Some(SSH_CERTIFICATE) => Change::Certificate,
        AssetKind::Material(_) if kind == Some("password-hashes") => Change::PasswordHashes,
        AssetKind::Material(material) => match material.kind {
            MaterialType::PrivateKey
            | MaterialType::PublicKey
            | MaterialType::SecretKey
            | MaterialType::Key => {
                if asset.properties.contains_key("key.provider") {
                    Change::ServiceKey
                } else {
                    Change::Key
                }
            }
            MaterialType::Ciphertext => Change::StoredData,
            MaterialType::Signature => Change::SignedData,
            MaterialType::Digest if asset.spec().is_none() => Change::PasswordHashes,
            _ => Change::NotKnown,
        },
        AssetKind::Algorithm(_) if asset.basis == Basis::Reported || asset.is_offered() => {
            Change::NotKnown
        }
        AssetKind::Algorithm(_) => Change::Named,
    }
}

/// The stage that a finding asks for. `None` where nothing is to be done.
fn stage_of(finding: &Finding, anchor: bool) -> Option<Stage> {
    let later = if anchor {
        Stage::Anchors
    } else {
        Stage::Signatures
    };
    match finding.category {
        Category::WeakToday | Category::Protection => Some(Stage::Today),
        Category::HarvestNow => Some(Stage::Secrecy),
        Category::QuantumDeadline => Some(later),
        Category::Lifecycle if finding.severity == Severity::Info => Some(Stage::LookInto),
        Category::Lifecycle if finding.rule.starts_with("lifecycle/valid-past-") => Some(later),
        Category::Lifecycle if finding.rule == HASH_FUNCTION_ENDS => Some(Stage::Hashes),
        Category::Lifecycle => Some(Stage::Today),
        Category::Policy => Some(Stage::Policy),
        Category::QuantumReduced => Some(Stage::Reduced),
        Category::NeedsReview => Some(Stage::LookInto),
        Category::PostQuantum => None,
    }
}

/// Whether a stage asks for post-quantum algorithms.
fn needs_post_quantum(stage: Stage) -> bool {
    matches!(stage, Stage::Secrecy | Stage::Anchors | Stage::Signatures)
}

/// The year after which NIST disallows what gives a step its place. What is
/// disallowed today comes before every year. Only the stages that ask for
/// post-quantum algorithms go by it: what is broken, weak or not protected
/// today does not wait for a year, and there the worst comes first.
fn year_of_the_end(findings: &[(&Finding, Stage)], stage: Stage) -> u16 {
    if !needs_post_quantum(stage) {
        return 0;
    }
    findings
        .iter()
        .filter(|(_, at)| *at == stage)
        .filter_map(|(finding, _)| {
            let year = finding.deadline.and_then(|dates| dates.disallowed_after);
            finding.reckoned_end.or(year)
        })
        .min()
        .unwrap_or(YEAR_OF_THE_GENERAL_END)
}

/// Whether the key exchange of a step has more than a classical algorithm
/// already: settings that offer a hybrid, or a pre-shared key that is mixed
/// into every session.
fn is_partly_done(findings: &[(&Finding, Stage)], stage: Stage) -> bool {
    stage == Stage::Secrecy
        && findings.iter().any(|(finding, _)| {
            matches!(
                finding.rule,
                "quantum/classical-fallback" | "quantum/pre-shared-key"
            )
        })
}

/// What belongs to one step: the settings of one block of one file are
/// changed together, everything else by itself.
fn group_of(asset: &Asset) -> String {
    let settings = matches!(asset.kind, AssetKind::Protocol(_))
        && matches!(
            change_of(asset),
            Change::Setting | Change::Told | Change::SourceCode
        )
        && asset.occurrences.len() == 1;
    match (settings, asset.occurrences.first()) {
        (true, Some(place)) => {
            let context = asset
                .properties
                .get("tls.context")
                .map_or("", String::as_str);
            // Two forms of block keep apart what lies in one file: the words
            // of the reader and, where it has none, the line.
            let line = place.line.unwrap_or(0);
            format!("\n{}\n{context}\n{line}", place.location)
        }
        _ => asset.bom_ref.clone(),
    }
}

/// The name of a step: of its asset, or of its assets when their names differ
/// in the version only (`TLS 1.0 settings: nginx` and `TLS 1.2 settings:
/// nginx`).
fn name_of(assets: &[&Asset]) -> String {
    let Some(first) = assets.first() else {
        return String::new();
    };
    if assets.len() == 1 {
        return first.name.clone();
    }
    let split: Vec<Option<(&str, &str)>> = assets
        .iter()
        .map(|asset| asset.name.split_once(" settings"))
        .collect();
    let tail = split.first().copied().flatten().map(|(_, tail)| tail);
    let same = tail.is_some()
        && split
            .iter()
            .all(|parts| parts.map(|(_, tail)| tail) == tail);
    match (same, tail) {
        (true, Some(tail)) => {
            let mut heads: Vec<&str> = split.iter().flatten().map(|(head, _)| *head).collect();
            heads.dedup();
            format!("{} settings{tail}", heads.join(", "))
        }
        _ => {
            let mut names: Vec<&str> = assets.iter().map(|asset| asset.name.as_str()).collect();
            names.dedup();
            let more = names.len().saturating_sub(3);
            let mut text = names.into_iter().take(3).collect::<Vec<_>>().join("; ");
            if more > 0 {
                text.push_str(&format!("; {more} more"));
            }
            text
        }
    }
}

/// A place as `file:line`.
/// The libraries of the CBOM whose standing is known, by whether their
/// version has post-quantum algorithms.
#[derive(Default)]
pub(crate) struct Libraries {
    /// Name and version of those that have them, with what they have
    pub(crate) have: BTreeMap<String, &'static str>,
    /// Name and version of those that lack them, with the first version that
    /// does not
    pub(crate) lack: BTreeMap<String, String>,
    /// The names of the others, of which nothing is known in any version
    pub(crate) others: BTreeSet<String>,
}

/// A removed program cannot run in the final image. Material in a lower
/// layer can still be recovered, so it retains its step.
pub(crate) fn inactive(asset: &Asset) -> bool {
    matches!(
        change_of(asset),
        Change::Setting | Change::Told | Change::SourceCode | Change::Library | Change::Program
    ) && !asset.occurrences.is_empty()
        && asset.occurrence_total <= asset.occurrences.len() as u64
        && asset.occurrences.iter().all(|o| o.taken_away().is_some())
}

pub(crate) fn libraries(inv: &Inventory) -> Libraries {
    let mut out = Libraries::default();
    // What a project asks for says nothing about the program with a setting.
    let there = |asset: &&Asset| !inactive(asset) && !packages::is_from_package(asset);
    let mut known: BTreeSet<&str> = BTreeSet::new();
    for asset in inv.assets().filter(there) {
        let AssetKind::Library(library) = &asset.kind else {
            continue;
        };
        let version = library.version.as_deref();
        let name = version.map_or_else(
            || library.library.clone(),
            |version| format!("{} {version}", library.library),
        );
        match standing_of(asset) {
            Standing::Has(support) => {
                out.have.insert(name, support.what);
            }
            Standing::Lacks(support) => {
                let (major, minor) = support.since;
                out.lack
                    .insert(name, format!("{} {major}.{minor}", support.library));
            }
            Standing::VersionNotKnown(_) | Standing::NotKnown => {
                out.others.insert(library.library.clone());
                continue;
            }
        }
        known.insert(&library.library);
    }
    out.others.retain(|name| !known.contains(name.as_str()));
    out
}

/// The step for a library whose version has no post-quantum algorithms, in the
/// words of a finding.
fn too_old(asset: &Asset) -> Option<(String, String)> {
    let AssetKind::Library(library) = &asset.kind else {
        return None;
    };
    let Standing::Lacks(support) = standing_of(asset) else {
        return first_versions::step(&library.library, library.version.as_deref());
    };
    let (major, minor) = support.since;
    Some((
        format!(
            "This version of {} has no post-quantum algorithms, as its project delivers it.",
            library.library
        ),
        format!(
            "Move to {} {major}.{minor} or later, which has {}, or find out whether the \
             distributor has added them to this one. Source: {}.",
            library.library, support.what, support.source
        ),
    ))
}

/// What decides on the place of a step within its stage before its severity:
/// a library that the others need, whether it offers a hybrid already, the
/// year in which NIST ends it, what NIST deprecates today and what others rest
/// on.
type Place = (Reverse<bool>, bool, u16, Reverse<[bool; 2]>);

/// Make the plan. The inventory has been assessed before.
#[must_use]
pub fn build(
    inv: &Inventory,
    source: &str,
    coverage: Option<Coverage>,
    scenario: Option<Scenario>,
) -> Plan {
    // The keys of the certificates that vouch for others.
    let anchor_keys: BTreeSet<&str> = inv
        .assets()
        .filter(|asset| is_authority(asset))
        .filter_map(|asset| match &asset.kind {
            AssetKind::Certificate(certificate) => certificate.subject_public_key.as_deref(),
            _ => None,
        })
        .collect();
    let is_anchor = |asset: &Asset| {
        is_authority(asset)
            || anchor_keys.contains(asset.bom_ref.as_str())
            || public_half(asset).is_some_and(|half| anchor_keys.contains(half))
    };

    // The findings of each step.
    let mut groups: BTreeMap<String, Vec<(&Asset, &Finding, Stage)>> = BTreeMap::new();
    let mut post_quantum: BTreeSet<&str> = BTreeSet::new();
    for finding in &inv.findings {
        let Some(asset) = inv.get(&finding.asset) else {
            continue;
        };
        // The weak hash of a signature that nobody relies on is said for the
        // record: there is nothing to do.
        let record = finding.category == Category::WeakToday && finding.severity == Severity::Info;
        if inactive(asset) || record {
            continue;
        }
        let Some(stage) = stage_of(finding, is_anchor(asset)) else {
            post_quantum.insert(&asset.bom_ref);
            continue;
        };
        groups
            .entry(group_of(asset))
            .or_default()
            .push((asset, finding, stage));
    }

    // Where post-quantum algorithms are needed, a library that has none comes
    // first.
    let quantum_work = groups
        .values()
        .flatten()
        .any(|(_, _, stage)| needs_post_quantum(*stage));
    let mut old_libraries: BTreeMap<&str, (String, String)> = BTreeMap::new();
    if quantum_work {
        for asset in inv.assets().filter(|asset| !inactive(asset)) {
            if let Some(words) = too_old(asset) {
                old_libraries.insert(&asset.bom_ref, words);
                groups.entry(asset.bom_ref.clone()).or_default();
            }
        }
    }

    let software = Software::of(inv, libraries(inv));
    let using = touched::Use::of(inv);
    let mut links = Links::new(inv);
    let mut steps: Vec<(Step, Place)> = Vec::with_capacity(groups.len());
    for (group, members) in &groups {
        let old_library = old_libraries.get(group.as_str());
        let stage = members
            .iter()
            .map(|(_, _, stage)| *stage)
            .chain(old_library.map(|_| Stage::Secrecy))
            .min();
        let Some(stage) = stage else {
            continue;
        };
        let mut assets: Vec<&Asset> = Vec::new();
        if old_library.is_some() {
            assets.extend(inv.get(group));
        }
        for (asset, _, _) in members {
            if !assets.iter().any(|known| known.bom_ref == asset.bom_ref) {
                assets.push(asset);
            }
        }
        assets.sort_by(|a, b| a.name.cmp(&b.name).then(a.bom_ref.cmp(&b.bom_ref)));
        let Some(first) = assets.first().copied() else {
            continue;
        };
        let change = change_of(first);
        let mut findings: Vec<(&Finding, Stage)> = members
            .iter()
            .map(|(_, finding, stage)| (*finding, *stage))
            .collect();
        findings.sort_by(|(a, at), (b, bt)| at.cmp(bt).then(b.severity.cmp(&a.severity)));
        let mut reasons: Vec<(&'static str, String)> = Vec::new();
        let mut advice: Vec<String> = Vec::new();
        for (finding, _) in &findings {
            let reason = (finding.rule, finding.message.clone());
            if !reasons.contains(&reason) && reasons.len() < MOST_KEPT {
                reasons.push(reason);
            }
            if !finding.advice.is_empty()
                && !advice.contains(&finding.advice)
                && advice.len() < MOST_KEPT
            {
                advice.push(finding.advice.clone());
            }
        }
        if let Some((why, to)) = old_library {
            reasons.push((LIBRARY_TOO_OLD, why.clone()));
            advice.push(to.clone());
        }
        // The severity of what gives the step its place.
        let severity = findings
            .iter()
            .filter(|(_, at)| *at == stage)
            .map(|(finding, _)| finding.severity)
            .max()
            .unwrap_or(Severity::Medium);
        let mut places: Vec<String> = Vec::new();
        let mut places_total: u64 = 0;
        for asset in &assets {
            for place in &asset.occurrences {
                let place = match (change, &place.context) {
                    // Which server it was.
                    (Change::Connection, Some(server)) => {
                        format!("{}: {server}", place.location)
                    }
                    _ => place.place(),
                };
                if !places.contains(&place) && places.len() < MOST_KEPT {
                    places.push(place);
                }
            }
            places_total = places_total.max(asset.occurrence_total);
        }
        let from: Vec<&str> = assets.iter().map(|asset| asset.bom_ref.as_str()).collect();
        let quantum_work = findings.iter().any(|(_, at)| needs_post_quantum(*at));
        let rules: Vec<&str> = reasons.iter().map(|(rule, _)| *rule).collect();
        let now = if quantum_work {
            let named_by: Vec<&Asset> = from
                .iter()
                .flat_map(|reference| links.directly_on(reference))
                .filter_map(|reference| inv.get(reference))
                .filter(|asset| change_of(asset) == Change::Setting)
                .take(MOST_KEPT)
                .collect();
            let now = now::with_new_algorithms(change, &assets, &named_by, &software);
            if stage == Stage::Today {
                now::today_and_new(now::without_new_algorithms(change, stage, &rules), &now)
            } else {
                now
            }
        } else if old_library.is_some() {
            now::for_library(first)
        } else {
            now::without_new_algorithms(change, stage, &rules)
        };
        let mut dependents = links.follow(&from);
        if change == Change::Library {
            for asset in &assets {
                using.add_users(asset, &mut dependents);
            }
        }
        dependents.not_counted.extend(using.not_counted(change));
        // What others wait for comes first in its stage.
        let first_of_all = old_library.is_some() || assets.iter().any(|asset| is_anchor(asset));
        let secrecy = findings
            .iter()
            .any(|(finding, _)| finding.category == Category::HarvestNow);
        steps.push((
            Step {
                number: 0,
                stage,
                assets: from
                    .iter()
                    .map(|reference| (*reference).to_string())
                    .collect(),
                name: name_of(&assets),
                severity,
                reasons,
                evidence: evidence(first),
                change,
                advice,
                places,
                places_total,
                dependents,
                state: now.state,
                condition: now.condition,
                needs: now.needs,
                missing: now.missing,
                secrecy,
                after: Vec::new(),
            },
            (
                // The others need its new algorithms.
                Reverse(old_library.is_some() && stage != Stage::Today),
                is_partly_done(&findings, stage),
                year_of_the_end(&findings, stage),
                Reverse([
                    // What gives the step its place is deprecated today.
                    needs_post_quantum(stage)
                        && findings.iter().any(|(finding, at)| {
                            *at == stage && finding.deadline.as_ref().is_some_and(deprecated_today)
                        }),
                    // What is weak today is not kept waiting for that.
                    first_of_all && stage != Stage::Today,
                ]),
            ),
        ));
    }
    // Within a stage: a library that the others need first, then settings
    // without any post-quantum algorithm before those that offer one, then
    // what NIST ends first, and of the same year what it deprecates today,
    // then what others rest on, then the worst, then what reaches farthest.
    steps.sort_by(|(a, a_place), (b, b_place)| {
        a.stage
            .cmp(&b.stage)
            .then(a_place.cmp(b_place))
            .then(b.severity.cmp(&a.severity))
            .then(b.dependents.total().cmp(&a.dependents.total()))
            .then(b.places_total.cmp(&a.places_total))
            .then(a.name.cmp(&b.name))
            .then(a.assets.cmp(&b.assets))
    });
    let mut steps: Vec<Step> = steps.into_iter().map(|(step, _)| step).collect();
    let mut number_of: BTreeMap<String, usize> = BTreeMap::new();
    for (index, step) in steps.iter_mut().enumerate() {
        step.number = index + 1;
        for asset in &step.assets {
            number_of.insert(asset.clone(), step.number);
        }
    }
    // A certificate comes after the one of its issuer and after its own key,
    // where those have an earlier step.
    let mut before: BTreeMap<usize, BTreeSet<usize>> = BTreeMap::new();
    for asset in inv.assets().filter(|asset| is_authority(asset)) {
        let Some(first) = number_of.get(&asset.bom_ref) else {
            continue;
        };
        for dependent in links.directly_on(&asset.bom_ref) {
            if let Some(then) = number_of.get(dependent).filter(|then| *then > first) {
                let list = before.entry(*then).or_default();
                if list.len() < MOST_KEPT {
                    list.insert(*first);
                }
            }
        }
    }
    // Index private halves once so certificates never have to search all keys.
    let mut keys: BTreeMap<&str, BTreeSet<usize>> = BTreeMap::new();
    for asset in inv.assets() {
        if let (Some(public), Some(number)) = (public_half(asset), number_of.get(&asset.bom_ref)) {
            keys.entry(public).or_default().insert(*number);
        }
    }
    for asset in inv.assets() {
        let AssetKind::Certificate(cert) = &asset.kind else {
            continue;
        };
        let (Some(public), Some(&then)) = (
            cert.subject_public_key.as_deref(),
            number_of.get(&asset.bom_ref),
        ) else {
            continue;
        };
        let previous = number_of
            .get(public)
            .into_iter()
            .chain(keys.get(public).into_iter().flatten());
        for &number in previous.take(MOST_KEPT) {
            let list = before.entry(then).or_default();
            if number < then && list.len() < MOST_KEPT {
                list.insert(number);
            }
        }
    }
    for step in &mut steps {
        if let Some(list) = before.remove(&step.number) {
            step.after = list.into_iter().collect();
        }
    }

    // One line for each name: the same algorithm can have an entry for
    // signatures and one for encryption.
    let mut by_name: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for asset in inv.assets() {
        let classical = asset
            .spec()
            .is_some_and(|spec| spec.class() == Class::ClassicalPublicKey);
        if classical
            && !crate::hybrids::is_part(asset)
            && quantum_of(asset) == Some(Quantum::Vulnerable)
        {
            by_name.entry(&asset.name).or_default().push(&asset.bom_ref);
        }
    }
    let mut impact: Vec<Impact> = by_name
        .into_iter()
        .map(|(name, references)| Impact {
            algorithm: name.to_string(),
            quantum: Quantum::Vulnerable.as_str(),
            dependents: links.follow(&references),
        })
        .collect();
    impact.sort_by(|a, b| {
        b.dependents
            .total()
            .cmp(&a.dependents.total())
            .then(b.dependents.files.cmp(&a.dependents.files))
            .then(a.algorithm.cmp(&b.algorithm))
    });
    let impact_left_out = impact.len().saturating_sub(MOST_ALGORITHMS);
    impact.truncate(MOST_ALGORITHMS);

    // A certificate that rests on post-quantum algorithms alone is no
    // certificate that a quantum computer could forge in that year.
    let rule = |asset: &str, rule: &str| {
        inv.findings
            .iter()
            .any(|finding| finding.asset == asset && finding.rule == rule)
    };
    let safe = |asset: &str| {
        rule(asset, "quantum/post-quantum")
            && !rule(asset, "quantum/signature")
            && !rule(asset, "review/not-identified")
    };
    let certificates_past_horizon = scenario.map_or(0, |scenario| {
        inv.assets()
            .filter(|asset| !safe(&asset.bom_ref))
            .filter(|asset| match &asset.kind {
                AssetKind::Certificate(certificate) => certificate
                    .not_after
                    .as_deref()
                    .and_then(|end| end.get(..4))
                    .and_then(|year| year.parse::<u16>().ok())
                    .is_some_and(|year| year >= scenario.horizon),
                _ => false,
            })
            .count()
    });
    Plan {
        source: source.to_string(),
        assets: inv.len(),
        coverage,
        steps,
        seen: crate::seen::seen(inv),
        impact,
        impact_left_out,
        post_quantum: post_quantum.len(),
        scenario,
        certificates_past_horizon,
    }
}

#[cfg(test)]
mod tests;
