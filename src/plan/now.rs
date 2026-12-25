//! Can a step be done now, with the software that was found?
//!
//! There are three answers. Yes: the program that reads the settings is in
//! the CBOM, it is linked with a library in a known version, and that version
//! has post-quantum algorithms. No: that version has none, and the first one
//! that does is named. Not known: some link of that chain is missing, and the
//! answer says which. A library that merely stands in the same CBOM is not
//! taken for the one that a program uses.

use super::support::{self, Standing, Support};
use super::{Change, Libraries, Stage, State};
use crate::model::{Asset, AssetKind, Inventory, Occurrence, ProtocolType};
use crate::seen;
use std::collections::{BTreeMap, BTreeSet};

/// The answer for one step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Now {
    pub(super) state: State,
    /// What the answer rests on, in words
    pub(super) condition: Option<String>,
    /// The libraries that are needed, each with its first version
    pub(super) needs: Vec<String>,
    /// What has to be known before there is an answer
    pub(super) missing: Vec<String>,
}

impl Now {
    fn yes(condition: String) -> Self {
        Self {
            state: State::CanBeDone,
            condition: Some(condition),
            needs: Vec::new(),
            missing: Vec::new(),
        }
    }

    fn not_known(condition: Option<String>, missing: &[&str]) -> Self {
        Self {
            state: State::NotVerified,
            condition,
            needs: Vec::new(),
            missing: missing.iter().map(|text| (*text).to_string()).collect(),
        }
    }

    /// The answer in one sentence or two.
    pub(super) fn words(&self) -> String {
        words(
            self.state,
            self.condition.as_deref(),
            &self.needs,
            &self.missing,
        )
    }
}

/// An answer in words: whether it can be done, what that rests on, and what
/// is missing.
pub(super) fn words(
    state: State,
    condition: Option<&str>,
    needs: &[String],
    missing: &[String],
) -> String {
    let mut text = match state {
        State::CanBeDone => "can be done now".to_string(),
        State::Blocked if needs.is_empty() => "cannot be done now".to_string(),
        State::Blocked => format!(
            "cannot be done now, it needs at least {}",
            needs.join(" and ")
        ),
        State::NotVerified => "not known whether it can be done now".to_string(),
    };
    if let Some(condition) = condition {
        text.push_str(". ");
        text.push_str(condition);
    } else {
        text.push('.');
    }
    if !missing.is_empty() {
        text.push_str(" Missing: ");
        text.push_str(&missing.join("; "));
        text.push('.');
    }
    text
}

/// A program that reads settings for TLS, and the file in which its library
/// for TLS is loaded.
struct Reader {
    /// As the reader of settings names it
    product: &'static str,
    /// The names of the file
    files: &'static [&'static str],
}

/// The programs whose file is known by its name. The names are from the
/// documentation of each project, read on 2026-12-22:
/// nginx: "By default the file is named prefix/sbin/nginx"
/// (nginx.org/en/docs/configure.html). Apache httpd: the module of the source
/// file `mod_ssl.c` "relies on OpenSSL to provide the cryptography engine"
/// (httpd.apache.org/docs/2.4/mod/mod_ssl.html). HAProxy "is started by
/// invoking the haproxy program" (docs.haproxy.org/3.2/management.html, part
/// 3). OpenVPN: `openvpn` (its manual page, version 2.6.14). PostgreSQL:
/// "postgres is the PostgreSQL database server"
/// (postgresql.org/docs/18/app-postgres.html).
static READERS: &[Reader] = &[
    Reader {
        product: "nginx",
        files: &["nginx"],
    },
    Reader {
        product: "Apache httpd",
        files: &["mod_ssl.so"],
    },
    Reader {
        product: "HAProxy",
        files: &["haproxy"],
    },
    Reader {
        product: "OpenVPN",
        files: &["openvpn"],
    },
    Reader {
        product: "PostgreSQL",
        files: &["postgres"],
    },
];

/// Libraries for TLS whose standing is not known. A program that is linked
/// with one of them beside a known one may use either.
const OTHERS_FOR_TLS: &[&str] = &[
    "GnuTLS",
    "Mbed TLS",
    "PolarSSL",
    "wolfSSL",
    "CyaSSL",
    "Botan",
    "LibreSSL",
    "BoringSSL",
    "AWS-LC",
];

/// The folders at the top of a system of the Unix kind.
const TOP: &[&str] = &[
    "bin", "boot", "etc", "home", "lib", "lib64", "media", "mnt", "opt", "proc", "root", "run",
    "sbin", "srv", "tmp", "usr", "var",
];

/// The part of a path before the first folder at the top of a system, and what
/// stands behind it: two files with the same first part lie in one system.
fn in_system(location: &str) -> Option<(&str, &str)> {
    let mut at = 0;
    for part in location.split('/') {
        if TOP.contains(&part) {
            return Some((location.get(..at)?, location.get(at..)?));
        }
        at += part.len() + 1;
    }
    None
}

/// Whether settings at this place, seen from the top of the system, are the
/// ones of an installed program and not an example or a copy.
fn is_installed(inside: &str) -> bool {
    ["etc/", "opt/", "usr/local/"]
        .iter()
        .any(|folder| inside.starts_with(folder))
}

fn is_there(place: &Occurrence) -> bool {
    place.taken_away().is_none()
}

/// The standing of the library that an entry stands for.
pub(super) fn standing_of(asset: &Asset) -> Standing {
    let AssetKind::Library(library) = &asset.kind else {
        return Standing::NotKnown;
    };
    let version = library.version.as_deref();
    let from_a_file_name = asset.properties.contains_key("running.library")
        || asset
            .occurrences
            .iter()
            .any(|place| seen::is_linked(place) || seen::is_the_library(place));
    if from_a_file_name {
        support::standing_of_file(&library.library, version)
    } else {
        support::standing(&library.library, version)
    }
}

/// The programs of a CBOM, with the libraries that they are linked with.
pub(super) struct Software<'a> {
    /// By the file of a program: the libraries
    programs: BTreeMap<&'a str, Vec<&'a Asset>>,
    /// By a file: the entries for a library in a version that a text in the
    /// file tells
    told: BTreeMap<&'a str, Vec<&'a Asset>>,
    /// All libraries of the CBOM whose standing is known
    all: Libraries,
}

/// One version of a library that a program was found to use.
#[derive(PartialEq, Eq, PartialOrd, Ord)]
struct Used {
    program: String,
    library: String,
    version: Option<String>,
}

impl<'a> Software<'a> {
    pub(super) fn of(inv: &'a Inventory, all: Libraries) -> Self {
        let known: BTreeSet<&str> = READERS
            .iter()
            .flat_map(|reader| reader.files.iter().copied())
            .collect();
        let mut programs: BTreeMap<&str, Vec<&Asset>> = BTreeMap::new();
        let mut told: BTreeMap<&str, Vec<&Asset>> = BTreeMap::new();
        for asset in inv.assets() {
            if !matches!(asset.kind, AssetKind::Library(_)) {
                continue;
            }
            for place in asset.occurrences.iter().filter(|place| is_there(place)) {
                let file = place.location.rsplit('/').next().unwrap_or_default();
                // A text alone can be left from the time when the program was
                // compiled, with another version than the one it loads.
                let built_in = seen::is_built_in(place);
                if (seen::is_linked(place) || built_in) && known.contains(file) {
                    programs.entry(&place.location).or_default().push(asset);
                }
                if built_in {
                    told.entry(&place.location).or_default().push(asset);
                }
            }
        }
        Self {
            programs,
            told,
            all,
        }
    }

    /// What the programs of these names in one system are linked with.
    fn used(&self, root: &str, files: &[&str]) -> BTreeMap<Used, Standing> {
        let mut out = BTreeMap::new();
        for (program, libraries) in &self.programs {
            let Some((at, _)) = in_system(program) else {
                continue;
            };
            let file = program.rsplit('/').next().unwrap_or_default();
            if at != root || !files.contains(&file) {
                continue;
            }
            // By library: one of its files tells the version for all.
            let mut versions: BTreeMap<&str, BTreeMap<Option<String>, Standing>> = BTreeMap::new();
            for asset in libraries {
                let AssetKind::Library(library) = &asset.kind else {
                    continue;
                };
                let of_library = versions.entry(&library.library).or_default();
                let mut found = false;
                let own = asset.occurrences.iter().filter(|place| {
                    seen::is_the_library(place)
                        && is_there(place)
                        && in_system(&place.location).is_some_and(|(at, _)| at == root)
                });
                for text in own.flat_map(|place| self.told.get(place.location.as_str())) {
                    for entry in text {
                        if let AssetKind::Library(told) = &entry.kind {
                            if told.library == library.library {
                                of_library.insert(told.version.clone(), standing_of(entry));
                                found = true;
                            }
                        }
                    }
                }
                let cut = asset.occurrence_total > asset.occurrences.len() as u64;
                let by_itself = standing_of(asset);
                if !found && matches!(by_itself, Standing::Has(_) | Standing::Lacks(_)) {
                    of_library.insert(library.version.clone(), by_itself);
                } else if cut {
                    // Another file of this name may be one that is not listed.
                    of_library.insert(None, by_itself);
                }
            }
            for (library, versions) in versions {
                let relevant = support::SUPPORT.iter().any(|s| s.library == library)
                    || OTHERS_FOR_TLS.contains(&library);
                if !relevant {
                    continue;
                }
                let used = |version: Option<String>| Used {
                    program: (*program).to_string(),
                    library: library.to_string(),
                    version,
                };
                if versions.is_empty() {
                    out.insert(used(None), support::standing(library, None));
                }
                for (version, standing) in versions {
                    out.insert(used(version), standing);
                }
            }
        }
        out
    }

    /// Whether the program that reads these settings for TLS can do what they
    /// need.
    pub(super) fn of_settings(&self, asset: &Asset) -> Now {
        let product = asset.properties.get("tls.product").map(String::as_str);
        let reader = product.and_then(|name| READERS.iter().find(|r| r.product == name));
        let place = asset.occurrences.first();
        let system = place
            .and_then(|place| in_system(&place.location))
            .filter(|(_, inside)| is_installed(inside))
            .map(|(root, _)| root);
        let used = match (reader, system) {
            (Some(reader), Some(root)) => self.used(root, reader.files),
            _ => BTreeMap::new(),
        };
        if used.is_empty() {
            let missing = match (reader, product) {
                (Some(reader), _) => format!(
                    "which library {} uses, in which version (a scan of the whole system, with \
                     the file {}, shows it)",
                    reader.product,
                    reader.files.join(" or ")
                ),
                (None, Some(product)) => {
                    format!("which library {product} uses, in which version")
                }
                (None, None) => {
                    "which program reads this, and which library it uses, in which version"
                        .to_string()
                }
            };
            return Now::not_known(Some(self.in_the_cbom()), &[&missing]);
        }
        let name = |used: &Used| match &used.version {
            Some(version) => format!("{} {version}", used.library),
            None => used.library.clone(),
        };
        let linked: Vec<String> = used
            .keys()
            .map(|used| format!("{} is linked with {}", used.program, name(used)))
            .collect();
        let linked = linked.join(", ");
        let mut has: Vec<&Support> = Vec::new();
        let mut lacks: Vec<&Support> = Vec::new();
        let mut missing: Vec<String> = Vec::new();
        for (used, standing) in &used {
            match standing {
                Standing::Has(support) => has.push(support),
                Standing::Lacks(support) => lacks.push(support),
                Standing::VersionNotKnown(support) => missing.push(format!(
                    "the version of {} that {} uses (it has post-quantum algorithms from {}.{})",
                    used.library, used.program, support.since.0, support.since.1
                )),
                Standing::NotKnown => missing.push(format!(
                    "from which version {} has post-quantum algorithms",
                    used.library
                )),
            }
        }
        if missing.is_empty() && lacks.is_empty() {
            let what: BTreeSet<&str> = has.iter().map(|support| support.what).collect();
            let what: Vec<&str> = what.into_iter().collect();
            return Now::yes(format!("{linked}, which has {}.", what.join(" and ")));
        }
        if missing.is_empty() && has.is_empty() {
            let needs: BTreeSet<String> = lacks
                .iter()
                .map(|s| format!("{} {}.{}", s.library, s.since.0, s.since.1))
                .collect();
            return Now {
                state: State::Blocked,
                condition: Some(format!(
                    "{linked}, which has no post-quantum algorithms as its project delivers it. A \
                     distributor may have added them to an older version."
                )),
                needs: needs.into_iter().collect(),
                missing: Vec::new(),
            };
        }
        if missing.is_empty() {
            missing.push("which of these it uses for this".to_string());
        }
        let missing: Vec<&str> = missing.iter().map(String::as_str).collect();
        Now::not_known(Some(format!("{linked}.")), &missing)
    }

    /// What is known of the libraries of the CBOM, where no link says which of
    /// them a program uses.
    fn in_the_cbom(&self) -> String {
        let first = "The CBOM does not say which library this program uses.";
        let list = |names: Vec<&str>| names.into_iter().take(5).collect::<Vec<_>>().join(", ");
        let have = list(self.all.have.iter().map(String::as_str).collect());
        let lack = list(self.all.lack.keys().map(String::as_str).collect());
        match (have.is_empty(), lack.is_empty()) {
            (true, true) => {
                format!("{first} OpenSSL has post-quantum algorithms from version 3.5.")
            }
            (false, true) => format!("{first} It lists {have}, which has post-quantum algorithms."),
            (true, false) => format!("{first} It lists {lack}, which has none."),
            (false, false) => {
                format!("{first} It lists {have}, which has post-quantum algorithms, and {lack}, which has none.")
            }
        }
    }
}

/// Whether an asset is about SSH.
fn is_ssh(asset: &Asset) -> bool {
    matches!(&asset.kind, AssetKind::Protocol(p) if p.kind == ProtocolType::Ssh)
}

/// The answer for a step that needs post-quantum algorithms. `named_by` are
/// the settings that name the certificate or the key of the step.
pub(super) fn with_new_algorithms(
    change: Change,
    assets: &[&Asset],
    named_by: &[&Asset],
    software: &Software<'_>,
) -> Now {
    let only = |missing: &str| Now::not_known(None, &[missing]);
    match change {
        Change::Setting | Change::Connection | Change::Named
            if assets.iter().any(|asset| is_ssh(asset)) =>
        {
            Now::not_known(
                Some(
                    "OpenSSH made sntrup761x25519-sha512 the default in 9.0. It added \
                     mlkem768x25519-sha256 in 9.9 and uses it by default from 10.0 \
                     (openssh.org/pq.html)."
                        .to_string(),
                ),
                &["which version of OpenSSH, or of another program for SSH, is installed"],
            )
        }
        Change::Setting => match assets.first() {
            Some(first) => software.of_settings(first),
            None => only("what it is"),
        },
        Change::Connection => only(
            "which program answers there, and which library it uses, in which version; what its \
             clients can do",
        ),
        Change::Named => only("which program reads this file, and what it can do"),
        Change::Told => only("whether anything uses this text"),
        Change::Certificate | Change::Anchor | Change::Key => {
            // The program that reads the file has to know the new algorithm
            // too: where it does not, nothing else has to be found out.
            let held_up = named_by
                .iter()
                .map(|settings| software.of_settings(settings))
                .find(|now| now.state == State::Blocked);
            if let Some(mut now) = held_up {
                now.condition = now.condition.map(|words| {
                    format!("The settings that name it are read by a program: {words}")
                });
                return now;
            }
            if change == Change::Key {
                only("whether every program that uses this key can use a post-quantum one")
            } else {
                only(
                    "whether the issuer gives out certificates with ML-DSA or SLH-DSA; whether \
                     everyone who checks this one can read them",
                )
            }
        }
        Change::StoredData | Change::SignedData => {
            only("whether every program that uses this key can use a post-quantum one")
        }
        Change::ServiceKey => {
            only("which algorithms the key service or the device offers (its maker says it)")
        }
        Change::SourceCode => Now::not_known(
            Some("OpenSSL has post-quantum algorithms from version 3.5.".to_string()),
            &["which library the code calls, in which version"],
        ),
        Change::Program => only(
            "whether the program uses this; whether its maker has a version with post-quantum \
             algorithms",
        ),
        Change::Library => only("which version of this library has post-quantum algorithms"),
        Change::PasswordHashes | Change::NotKnown => only("what kind of place this is"),
    }
}

/// The answer for a step that needs none.
pub(super) fn without_new_algorithms(change: Change, stage: Stage, rules: &[&str]) -> Now {
    let only = |missing: &str| Now::not_known(None, &[missing]);
    if stage == Stage::LookInto {
        return if rules.contains(&"lifecycle/not-yet-valid") {
            only("whether the date from which it is valid is right")
        } else {
            only("what it is")
        };
    }
    match change {
        Change::Program => only("whether the program uses this; its maker or its source says it"),
        Change::Connection => only(
            "what the server and its clients can do instead: the connection shows only what they \
             agreed on",
        ),
        Change::NotKnown => only("what kind of place this is"),
        _ => Now::yes(
            "It needs no post-quantum algorithms, and nothing in this CBOM stands in the way."
                .to_string(),
        ),
    }
}

/// The answer for a step that is weak today and asks for post-quantum
/// algorithms as well. What is weak today does not wait for them.
pub(super) fn today_and_new(today: Now, new: &Now) -> Now {
    if today.state == State::NotVerified && new.state == State::NotVerified {
        // One answer for both, with everything that is missing.
        let mut both = today;
        for text in &new.missing {
            if !both.missing.contains(text) {
                both.missing.push(text.clone());
            }
        }
        both.condition = both.condition.or_else(|| new.condition.clone());
        return both;
    }
    Now {
        condition: Some(format!("For the post-quantum part: {}", new.words())),
        ..today
    }
}

/// The answer for the step that brings a library up to date.
pub(super) fn for_library(asset: &Asset) -> Now {
    let below_3 = match &asset.kind {
        AssetKind::Library(library) => {
            library.library == "OpenSSL"
                && library
                    .version
                    .as_deref()
                    .map(crate::knowledge::packages::without_epoch)
                    .is_some_and(|version| version.starts_with(['0', '1', '2']))
        }
        _ => false,
    };
    Now::yes(if below_3 {
        // docs.openssl.org/3.0/man7/migration_guide/, read on 2026-12-22.
        "The newer version is out. A program that uses an OpenSSL older than 3.0 has to be \
         compiled again for it, at the very least (migration guide of OpenSSL 3.0)."
            .to_string()
    } else {
        "The newer version is out, and nothing in this CBOM stands in the way.".to_string()
    })
}

#[cfg(test)]
mod tests;
