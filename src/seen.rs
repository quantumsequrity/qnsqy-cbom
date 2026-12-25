//! In which kinds of places a thing was seen, and what follows from that.
//!
//! One thing can have several entries in an inventory. An algorithm has one
//! for the calls in program code, one for compiled programs, and one for
//! settings, keys and captures. A library has one for the programs that are
//! linked with it, and one for each running program that has loaded it. This
//! module puts them together again: "in program code, in settings and on the
//! wire" is an answer that no single entry gives.
//!
//! A sentence is added only where one follows from places that the scan
//! lists. What was not seen is never called unused: a capture shows the
//! connections of its time, and a scan the files that it was given.

use crate::model::{
    Asset, AssetKind, Basis, Class, Family, Inventory, MaterialType, ProtocolType, RelationKind,
    Severity,
};
use crate::readers::{capture, code, keylists, network, program, tlsconf};
use std::collections::{BTreeMap, BTreeSet};

/// The property of an entry with the kinds of its places, by their short
/// names.
pub const SEEN_IN: &str = "seenIn";
/// The option of a scan that says that running programs were looked at.
pub const RUNNING: &str = "running";
/// The option with the number of running programs that could not be read.
pub const RUNNING_UNREADABLE: &str = "running.unreadable";

/// The words of a reader of programs for the file of a library itself, for a
/// program that is linked with one, and for a file that has one built in. A
/// file that only "holds the text" of a version was perhaps compiled with it.
const IS_THIS_LIBRARY: &str = "is this library";
/// See [`IS_THIS_LIBRARY`].
const IS_LINKED: &str = "is linked with it";
/// See [`IS_THIS_LIBRARY`].
const IS_BUILT_IN: &str = "is built in";
/// The most names in one sentence.
const FEW: usize = 4;
/// Linux keeps this much of the name of a running program.
const LONGEST_NAME_OF_A_PROCESS: usize = 15;

/// A kind of place, in the order in which they are told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum SeenIn {
    /// Program code
    Code,
    /// A compiled program or a library
    Program,
    /// Settings
    Settings,
    /// A file that lists packages, or the packages that a system has
    Packages,
    /// A file that holds a key or a certificate
    Keys,
    /// Encrypted, signed or hashed data
    Data,
    /// A list of the keys of a key service or a device
    KeyService,
    /// A running program
    Running,
    /// A capture of a network, a log of one, or the result of a scanner
    Network,
    /// Something that a kernel, a processor or a device could do
    Offered,
    /// A document or another text that tells of it
    Text,
}

impl SeenIn {
    /// Every kind, in their order.
    pub const ALL: &'static [SeenIn] = &[
        Self::Code,
        Self::Program,
        Self::Settings,
        Self::Packages,
        Self::Keys,
        Self::Data,
        Self::KeyService,
        Self::Running,
        Self::Network,
        Self::Offered,
        Self::Text,
    ];

    /// The word for programs.
    #[must_use]
    pub fn id(self) -> &'static str {
        match self {
            Self::Code => "program-code",
            Self::Program => "compiled-program",
            Self::Settings => "settings",
            Self::Packages => "package-list",
            Self::Keys => "key-or-certificate-file",
            Self::Data => "protected-data",
            Self::KeyService => "key-service",
            Self::Running => "running-program",
            Self::Network => "network",
            Self::Offered => "offered",
            Self::Text => "text",
        }
    }

    /// The words for people.
    #[must_use]
    pub fn words(self) -> &'static str {
        match self {
            Self::Code => "program code",
            Self::Program => "compiled program",
            Self::Settings => "settings",
            Self::Packages => "list of packages",
            Self::Keys => "key or certificate file",
            Self::Data => "encrypted, signed or hashed data",
            Self::KeyService => "list of a key service",
            Self::Running => "running program",
            Self::Network => "capture or scanner result",
            Self::Offered => "offered by a kernel, a processor or a device",
            Self::Text => "document or other text",
        }
    }

    /// The kind for a word written by [`SeenIn::id`].
    #[must_use]
    pub fn from_id(word: &str) -> Option<Self> {
        Self::ALL.iter().copied().find(|kind| kind.id() == word)
    }
}

/// The kinds of places as words for people, in their order.
#[must_use]
pub fn words(kinds: &BTreeSet<SeenIn>) -> String {
    let words: Vec<&str> = kinds.iter().map(|kind| kind.words()).collect();
    words.join(", ")
}

/// The kinds of places as the value of the property [`SEEN_IN`].
#[must_use]
pub fn ids(kinds: &BTreeSet<SeenIn>) -> String {
    let ids: Vec<&str> = kinds.iter().map(|kind| kind.id()).collect();
    ids.join(", ")
}

/// The kinds of places that an entry was seen in. Empty where that is not
/// known: an entry of another tool, or an algorithm of a CBOM that does not
/// say it.
#[must_use]
pub fn kinds(asset: &Asset) -> BTreeSet<SeenIn> {
    let listed: BTreeSet<SeenIn> = asset
        .properties
        .get(SEEN_IN)
        .into_iter()
        .flat_map(|list| list.split(','))
        .filter_map(|word| SeenIn::from_id(word.trim()))
        .collect();
    if listed.is_empty() {
        by_marks(asset).into_iter().collect()
    } else {
        listed
    }
}

/// List the kinds of places on the entries that no reader of files made: what
/// runs, what a kernel offers, and what the links added.
pub fn complete(inv: &mut Inventory) {
    let missing: Vec<(String, SeenIn)> = inv
        .assets()
        .filter(|asset| !asset.properties.contains_key(SEEN_IN))
        .filter_map(|asset| Some((asset.bom_ref.clone(), by_marks(asset)?)))
        .collect();
    for (reference, kind) in missing {
        if let Some(asset) = inv.asset_mut(&reference) {
            asset
                .properties
                .insert(SEEN_IN.to_string(), kind.id().to_string());
        }
    }
}

/// What the entry itself tells, for one that does not list its kinds.
fn by_marks(asset: &Asset) -> Option<SeenIn> {
    if asset
        .properties
        .get("running.state")
        .is_some_and(|state| state == "loaded")
    {
        return Some(SeenIn::Running);
    }
    if asset.is_offered() {
        return Some(SeenIn::Offered);
    }
    if code::is_call(asset) || tlsconf::is_of_the_code(asset) {
        return Some(SeenIn::Code);
    }
    if program::is_from_program(asset) {
        return Some(SeenIn::Program);
    }
    if crate::plan::is_observed(asset) {
        return Some(SeenIn::Network);
    }
    if keylists::is_planned(asset) {
        return Some(SeenIn::Settings);
    }
    if asset.properties.contains_key("key.provider") {
        return Some(SeenIn::KeyService);
    }
    if asset.basis == Basis::Reported {
        return None;
    }
    match &asset.kind {
        AssetKind::Protocol(_) if asset.basis == Basis::Mentioned => Some(SeenIn::Text),
        AssetKind::Protocol(_) => Some(SeenIn::Settings),
        AssetKind::Certificate(_) | AssetKind::Material(_) => held_as(asset),
        // An algorithm does not say it, and a library has a mark.
        AssetKind::Algorithm(_) | AssetKind::Library(_) => None,
    }
}

/// What a file is that this entry lies in: one with keys and certificates, or
/// one with data that some algorithm protects. `None` for what is neither.
#[must_use]
pub fn held_as(asset: &Asset) -> Option<SeenIn> {
    match &asset.kind {
        AssetKind::Certificate(_) => Some(SeenIn::Keys),
        AssetKind::Material(material) => Some(match material.kind {
            MaterialType::Ciphertext
            | MaterialType::Signature
            | MaterialType::Digest
            | MaterialType::Tag
            | MaterialType::InitializationVector
            | MaterialType::Nonce
            | MaterialType::Salt
            | MaterialType::AdditionalData => SeenIn::Data,
            _ => SeenIn::Keys,
        }),
        AssetKind::Algorithm(_) | AssetKind::Protocol(_) | AssetKind::Library(_) => None,
    }
}

/// One thing with every kind of place that it was seen in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Thing {
    /// What it is
    pub kind: &'static str,
    /// Its name
    pub name: String,
    /// The kinds of places
    pub seen: BTreeSet<SeenIn>,
    /// What follows, as sentences. Empty where nothing does
    pub follows: Vec<String>,
    /// The identifiers of its entries
    pub entries: Vec<String>,
    /// The highest severity of the findings on them
    pub severity: Option<Severity>,
}

impl Thing {
    fn new(kind: &'static str, name: &str) -> Self {
        Self {
            kind,
            name: name.to_string(),
            seen: BTreeSet::new(),
            follows: Vec::new(),
            entries: Vec::new(),
            severity: None,
        }
    }

    fn add(&mut self, asset: &Asset) {
        self.seen.extend(kinds(asset));
        self.entries.push(asset.bom_ref.clone());
    }
}

/// The things of an inventory that are worth a line: seen in more than one
/// kind of place, or with something that follows from where they were seen.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Seen {
    /// The things, those with the worst findings first
    pub things: Vec<Thing>,
    /// Where the things of an entry stand in that list
    of: BTreeMap<String, Vec<usize>>,
}

impl Seen {
    /// What is known of the things that an entry belongs to.
    pub fn of<'a>(&'a self, reference: &str) -> impl Iterator<Item = &'a Thing> + 'a {
        self.of
            .get(reference)
            .into_iter()
            .flatten()
            .filter_map(|at| self.things.get(*at))
    }
}

/// What stands below a list of these things.
pub const NOTE: &str = "What was not seen can still be in use: a capture shows the connections of \
     its time, a scan shows the files that it was given, and a list of running programs shows one \
     moment.";

/// What was seen of one protocol on a network.
#[derive(Default)]
struct Wire<'a> {
    versions: BTreeSet<&'a str>,
    exchanges: BTreeSet<&'a str>,
    ciphers: BTreeSet<&'a str>,
    /// What it was seen in: a capture, a log, a scan
    sources: BTreeSet<&'a str>,
}

/// What settings allow for one protocol.
#[derive(Default)]
struct Allowed<'a> {
    versions: BTreeSet<&'a str>,
    /// Whether some settings do not name the versions: a default applies then
    default_applies: bool,
    exchanges: BTreeSet<&'a str>,
    ciphers: BTreeSet<&'a str>,
}

/// The name of a protocol for the comparison of settings with a network.
fn protocol_name(kind: ProtocolType) -> Option<&'static str> {
    match kind {
        ProtocolType::Tls => Some("TLS"),
        ProtocolType::Dtls => Some("DTLS"),
        ProtocolType::Ssh => Some("SSH"),
        _ => None,
    }
}

/// The name of a version of TLS or DTLS.
fn version_name(protocol: &str, version: &str) -> String {
    match (protocol, version) {
        ("TLS", "2.0" | "3.0") => format!("SSL {version}"),
        _ => format!("{protocol} {version}"),
    }
}

/// The key exchanges and the ciphers that a protocol entry names. Both stand
/// in clear text at the start of a connection, whatever its version. A
/// signature does not, so nothing is said of one.
fn named<'a>(
    inv: &'a Inventory,
    asset: &'a Asset,
    exchanges: &mut BTreeSet<&'a str>,
    ciphers: &mut BTreeSet<&'a str>,
) {
    let AssetKind::Protocol(protocol) = &asset.kind else {
        return;
    };
    let is_cipher = |reference: &str| {
        inv.get(reference)
            .and_then(Asset::spec)
            .is_some_and(|spec| spec.class() == Class::Symmetric)
    };
    for related in &protocol.related {
        if related.role == "keyExchange" {
            exchanges.insert(&related.reference);
        } else if is_cipher(&related.reference) {
            ciphers.insert(&related.reference);
        }
    }
    for reference in protocol.cipher_suites.iter().flat_map(|s| &s.algorithms) {
        if is_cipher(reference) {
            ciphers.insert(reference);
        }
    }
}

/// The first few names, and how many more there are.
fn few(names: &BTreeSet<String>) -> String {
    let mut text = names.iter().take(FEW).cloned().collect::<Vec<_>>();
    if names.len() > FEW {
        text.push(format!("{} more", names.len() - FEW));
    }
    text.join(", ")
}

/// The last part of a path, also of one inside an archive.
fn file_name(location: &str) -> &str {
    location.rsplit(['/', '\\']).next().unwrap_or(location)
}

/// The running programs of an inventory and the libraries that they have
/// loaded.
#[derive(Default)]
pub(crate) struct Running<'a> {
    /// By the name of the file of a library in small letters: the entries
    by_file: BTreeMap<String, Vec<&'a Asset>>,
    /// The names of the programs
    programs: BTreeSet<&'a str>,
    /// Whether the scan looked at running programs
    pub(crate) looked: bool,
    /// How many of them could not be read
    pub(crate) unreadable: u64,
}

impl<'a> Running<'a> {
    pub(crate) fn of(inv: &'a Inventory) -> Self {
        let mut out = Self {
            looked: inv.scan.options.contains_key(RUNNING),
            unreadable: inv
                .scan
                .options
                .get(RUNNING_UNREADABLE)
                .and_then(|count| count.parse().ok())
                .unwrap_or(0),
            ..Self::default()
        };
        for asset in inv.assets() {
            if let Some(file) = asset.properties.get("running.library") {
                out.by_file
                    .entry(file.to_ascii_lowercase())
                    .or_default()
                    .push(asset);
                if let Some(program) = asset.properties.get("running.program") {
                    out.programs.insert(program);
                }
            }
        }
        out
    }

    /// The entries for running programs that have loaded one of these files.
    pub(crate) fn with(&self, files: &BTreeSet<String>) -> Vec<&'a Asset> {
        files
            .iter()
            .filter_map(|file| self.by_file.get(file))
            .flatten()
            .copied()
            .collect()
    }

    /// The names of these running programs, with the number of processes.
    pub(crate) fn names(loaded: &[&Asset]) -> BTreeSet<String> {
        let fact = |asset: &Asset, name: &str| asset.properties.get(name).cloned();
        loaded
            .iter()
            .filter_map(|asset| {
                let program = fact(asset, "running.program")?;
                Some(match fact(asset, "running.processes").as_deref() {
                    None | Some("1") => program,
                    Some(count) => format!("{program} ({count} processes)"),
                })
            })
            .collect()
    }

    /// Whether a program with the name of this file was running.
    fn has_program(&self, location: &str) -> bool {
        let name = file_name(location);
        let kept = name
            .char_indices()
            .nth(LONGEST_NAME_OF_A_PROCESS)
            .map_or(name, |(end, _)| name.get(..end).unwrap_or(name));
        !kept.is_empty() && self.programs.contains(kept)
    }
}

/// The names of the file of a library, in small letters: the one that the
/// programs name, and the one that the file has. A running program shows the
/// second, which can be longer (`libcrypto.so.3` and `libcrypto.so.3.0.7`).
pub(crate) fn files_of(library: &Asset) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    if let Some(name) = library.bom_ref.strip_prefix("crypto/library/") {
        out.insert(name.to_ascii_lowercase());
    }
    for place in &library.occurrences {
        if is_the_library(place) {
            out.insert(file_name(&place.location).to_ascii_lowercase());
        }
    }
    out
}

fn says(place: &crate::model::Occurrence, words: &str) -> bool {
    place
        .context
        .as_deref()
        .is_some_and(|context| context.starts_with(words))
}

/// Whether a place of a library is a program that is linked with it.
pub(crate) fn is_linked(place: &crate::model::Occurrence) -> bool {
    says(place, IS_LINKED)
}

/// Whether a place of a library is the library itself.
pub(crate) fn is_the_library(place: &crate::model::Occurrence) -> bool {
    says(place, IS_THIS_LIBRARY)
}

/// Whether a place of a library is a file that it is built into.
pub(crate) fn is_built_in(place: &crate::model::Occurrence) -> bool {
    says(place, IS_BUILT_IN)
}

/// The algorithms of an inventory, one thing for each, whatever entries it
/// has.
fn algorithms<'a>(
    inv: &'a Inventory,
    running: &Running<'_>,
    allowed: &BTreeMap<&'static str, Allowed<'a>>,
    wires: &BTreeMap<&'static str, Wire<'a>>,
) -> Vec<Thing> {
    // Which entries only a library holds: one implements them, and nothing
    // uses them.
    let mut implemented: BTreeSet<&str> = BTreeSet::new();
    let mut used: BTreeSet<&str> = BTreeSet::new();
    for relation in inv.relations() {
        let library = inv
            .get(&relation.from)
            .is_some_and(|from| matches!(from.kind, AssetKind::Library(_)));
        if relation.kind == RelationKind::Implements && library {
            implemented.insert(&relation.to);
        } else {
            used.insert(&relation.to);
        }
    }
    let mut out: BTreeMap<String, Thing> = BTreeMap::new();
    let mut running_programs: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut only_held: BTreeMap<String, bool> = BTreeMap::new();
    for asset in inv.assets() {
        let Some(spec) = asset.spec() else {
            continue;
        };
        if spec.family == Family::Unknown || crate::hybrids::is_part(asset) || asset.is_offered() {
            continue;
        }
        let key = Asset::algorithm_ref(spec);
        let thing = out
            .entry(key.clone())
            .or_insert_with(|| Thing::new("algorithm", &asset.name));
        thing.add(asset);
        let here = asset.bom_ref.as_str();
        let held = implemented.contains(here) && !used.contains(here) && !asset.used_directly;
        only_held
            .entry(key.clone())
            .and_modify(|all| *all &= held)
            .or_insert(held);
        if program::is_from_program(asset) && !running.programs.is_empty() {
            let names = asset
                .occurrences
                .iter()
                .filter(|place| place.taken_away().is_none())
                .filter(|place| running.has_program(&place.location))
                .map(|place| file_name(&place.location).to_string());
            running_programs
                .entry(key.clone())
                .or_default()
                .extend(names);
        }
        // What settings allow, and what of it a network showed.
        for (protocol, allows) in allowed {
            let Some(wire) = wires.get(protocol) else {
                continue;
            };
            let (allows, wire_has, looked) = if allows.exchanges.contains(here) {
                (true, wire.exchanges.contains(here), &wire.exchanges)
            } else {
                (
                    allows.ciphers.contains(here),
                    wire.ciphers.contains(here),
                    &wire.ciphers,
                )
            };
            if allows && (wire_has || !looked.is_empty()) {
                thing.follows.push(compared(protocol, wire, wire_has));
            }
        }
    }
    for (key, names) in running_programs {
        if let Some(thing) = out.get_mut(&key).filter(|_| !names.is_empty()) {
            thing.follows.push(format!(
                "Programs of these names were running, and their files in this scan have its \
                 functions: {}.",
                few(&names)
            ));
        }
    }
    for (key, thing) in &mut out {
        let program_alone = thing.seen.iter().eq([SeenIn::Program].iter());
        if program_alone && only_held.get(key) == Some(&true) {
            thing
                .follows
                .push("Only in a library: nothing in this scan was seen to use it.".to_string());
        }
    }
    out.into_values().collect()
}

/// What a protocol was seen in on the network.
fn sources(wire: &Wire<'_>) -> String {
    let sources: Vec<&str> = wire.sources.iter().copied().collect();
    sources.join(" and the ")
}

/// What settings allow, held against a network.
fn compared(protocol: &str, wire: &Wire<'_>, seen: bool) -> String {
    let sources = sources(wire);
    if seen {
        format!("Allowed by the settings for {protocol}, and seen in the {sources}.")
    } else {
        format!("Allowed by the settings for {protocol}, not seen in the {sources}.")
    }
}

/// The versions of TLS and DTLS, one thing for each.
fn versions<'a>(
    inv: &'a Inventory,
    allowed: &BTreeMap<&'static str, Allowed<'a>>,
    wires: &BTreeMap<&'static str, Wire<'a>>,
) -> Vec<Thing> {
    let mut out: BTreeMap<(&'static str, &str), Thing> = BTreeMap::new();
    for asset in inv.assets() {
        let AssetKind::Protocol(protocol) = &asset.kind else {
            continue;
        };
        let (Some(name @ ("TLS" | "DTLS")), Some(version)) =
            (protocol_name(protocol.kind), protocol.version.as_deref())
        else {
            continue;
        };
        out.entry((name, version))
            .or_insert_with(|| Thing::new("protocol version", &version_name(name, version)))
            .add(asset);
    }
    for ((protocol, version), thing) in &mut out {
        let Some(wire) = wires.get(protocol).filter(|w| !w.versions.is_empty()) else {
            continue;
        };
        let on_wire = wire.versions.contains(version);
        match allowed.get(protocol).map(|allows| &allows.versions) {
            Some(versions) if versions.contains(version) => {
                thing.follows.push(compared(protocol, wire, on_wire));
            }
            // Settings that leave the version out may allow it by a default.
            Some(versions)
                if on_wire
                    && !versions.is_empty()
                    && !allowed.get(protocol).is_some_and(|a| a.default_applies)
                    && thing.seen.iter().eq([SeenIn::Network].iter()) =>
            {
                thing.follows.push(format!(
                    "Seen in the {}, and no settings for {protocol} in this scan allow it.",
                    sources(wire)
                ));
            }
            _ => {}
        }
    }
    out.into_values().collect()
}

/// The libraries, each with the running programs that have loaded it.
fn libraries(inv: &Inventory, running: &Running<'_>) -> Vec<Thing> {
    let mut out: Vec<Thing> = Vec::new();
    let mut told: BTreeSet<&str> = BTreeSet::new();
    let loaded = |asset: &Asset| asset.properties.contains_key("running.library");
    let libraries = || {
        inv.assets()
            .filter(|asset| matches!(asset.kind, AssetKind::Library(_)))
    };
    for asset in libraries().filter(|asset| !loaded(asset)) {
        let mut thing = Thing::new("library", &asset.name);
        thing.add(asset);
        let with = running.with(&files_of(asset));
        for entry in &with {
            told.insert(&entry.bom_ref);
            thing.add(entry);
        }
        // Only a file can be loaded: what is built into a program has none.
        let is_a_file = asset
            .occurrences
            .iter()
            .any(|place| is_linked(place) || is_the_library(place));
        if !with.is_empty() {
            thing.follows.push(format!(
                "Running programs have loaded a file of this name: {}.",
                few(&Running::names(&with))
            ));
        } else if running.looked && is_a_file {
            thing.follows.push(match running.unreadable {
                0 => "No running program had loaded it when the scan looked.".to_string(),
                1 => "No running program that could be read had loaded it when the scan looked; 1 \
                      could not be read."
                    .to_string(),
                n => format!(
                    "No running program that could be read had loaded it when the scan looked; {n} \
                     could not be read."
                ),
            });
        }
        out.push(thing);
    }
    // A file that a running program has loaded, and that no file of the scan
    // names.
    let mut others: BTreeMap<&str, Vec<&Asset>> = BTreeMap::new();
    for asset in libraries().filter(|asset| !told.contains(asset.bom_ref.as_str())) {
        if let Some(file) = asset.properties.get("running.library") {
            others.entry(file).or_default().push(asset);
        }
    }
    for (file, entries) in others {
        let mut thing = Thing::new("library", file);
        for entry in &entries {
            thing.add(entry);
        }
        thing.follows.push(format!(
            "Running programs have loaded a file of this name: {}.",
            few(&Running::names(&entries))
        ));
        out.push(thing);
    }
    out
}

/// The certificates and the private keys. A certificate in a capture is in
/// use; that one was not seen says nothing, because TLS 1.3 encrypts it.
fn certificates_and_keys(inv: &Inventory) -> Vec<Thing> {
    let mut out = Vec::new();
    let mut sent: BTreeSet<&str> = BTreeSet::new();
    for asset in inv.assets() {
        let AssetKind::Certificate(certificate) = &asset.kind else {
            continue;
        };
        let mut thing = Thing::new("certificate", &asset.name);
        thing.add(asset);
        if thing.seen.contains(&SeenIn::Network) {
            sent.extend(certificate.subject_public_key.as_deref());
            if thing.seen.len() > 1 {
                thing.follows.push(
                    "It lies in a file of this scan, and a server sent it when the capture was \
                     made."
                        .to_string(),
                );
            }
        }
        out.push(thing);
    }
    for asset in inv.assets() {
        let Some(public) = crate::plan::public_half(asset) else {
            continue;
        };
        let mut thing = Thing::new("private key", &asset.name);
        thing.add(asset);
        if sent.contains(public) {
            thing.follows.push(
                "A server sent the certificate of this key when the capture was made.".to_string(),
            );
        }
        out.push(thing);
    }
    out
}

/// Put the entries of an inventory together.
#[must_use]
pub fn seen(inv: &Inventory) -> Seen {
    let mut wires: BTreeMap<&'static str, Wire<'_>> = BTreeMap::new();
    let mut allowed: BTreeMap<&'static str, Allowed<'_>> = BTreeMap::new();
    for asset in inv.assets() {
        let AssetKind::Protocol(protocol) = &asset.kind else {
            continue;
        };
        let Some(name) = protocol_name(protocol.kind) else {
            continue;
        };
        let version = protocol.version.as_deref();
        let places = kinds(asset);
        if crate::plan::is_observed(asset) {
            let wire = wires.entry(name).or_default();
            wire.versions.extend(version);
            named(inv, asset, &mut wire.exchanges, &mut wire.ciphers);
            wire.sources.extend(
                asset
                    .properties
                    .get(capture::FOUND_BY)
                    .map(|found| source_of(found)),
            );
        } else if places.contains(&SeenIn::Settings) && !crate::plan::inactive(asset) {
            let allows = allowed.entry(name).or_default();
            allows.versions.extend(version);
            allows.default_applies |= version.is_none();
            named(inv, asset, &mut allows.exchanges, &mut allows.ciphers);
        }
    }
    let running = Running::of(inv);
    let mut things = algorithms(inv, &running, &allowed, &wires);
    things.extend(versions(inv, &allowed, &wires));
    things.extend(libraries(inv, &running));
    things.extend(certificates_and_keys(inv));
    things.retain(|thing| thing.seen.len() > 1 || !thing.follows.is_empty());

    let mut worst: BTreeMap<&str, Severity> = BTreeMap::new();
    for finding in &inv.findings {
        worst
            .entry(&finding.asset)
            .and_modify(|held| *held = (*held).max(finding.severity))
            .or_insert(finding.severity);
    }
    for thing in &mut things {
        thing.severity = thing
            .entries
            .iter()
            .filter_map(|entry| worst.get(entry.as_str()).copied())
            .max();
    }
    // What was seen in more than one kind of place comes first.
    let several = |thing: &Thing| thing.seen.len() > 1;
    things.sort_by(|a, b| {
        several(b)
            .cmp(&several(a))
            .then(b.severity.cmp(&a.severity))
            .then(a.follows.is_empty().cmp(&b.follows.is_empty()))
            .then(b.seen.len().cmp(&a.seen.len()))
            .then(a.kind.cmp(b.kind))
            .then(a.name.cmp(&b.name))
            .then(a.entries.cmp(&b.entries))
    });
    let mut of: BTreeMap<String, Vec<usize>> = BTreeMap::new();
    for (at, thing) in things.iter().enumerate() {
        for entry in &thing.entries {
            of.entry(entry.clone()).or_default().push(at);
        }
    }
    Seen { things, of }
}

/// The words for what a protocol was seen in.
fn source_of(found: &str) -> &str {
    match found {
        network::NETWORK_SCAN => "result of the scanner",
        other => other,
    }
}

#[cfg(test)]
mod tests;
