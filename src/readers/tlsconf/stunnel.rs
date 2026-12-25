//! The versions that stunnel allows: `sslVersion`, `sslVersionMin`,
//! `sslVersionMax`, `options` and `config`, for each service, with what stands
//! above the first one.
//!
//! The facts are from stunnel(8), and from `options.c` and `ctx.c` of the
//! versions 5.30 to 5.72 and of the development branch:
//!
//! - `sslVersion` sets the lowest and the highest version, the other two set
//!   one each, and the last line for a value counts. `all` takes the limit
//!   away. A lowest version above the highest one is refused.
//! - Every `options` line adds to one set, and with a dash in front to a
//!   second one. stunnel turns off SSL 2.0 and SSL 3.0, then what the first set
//!   names, and then turns on what the second set names, so a dash counts
//!   wherever it stands.
//! - A service begins with a copy of what stands above the first service.
//! - `config = command:parameter` hands a command to OpenSSL (`conf_init`),
//!   after all of the lines above: `MinProtocol` and `MaxProtocol` set the
//!   limits again, and `Protocol` turns versions on and off (`ssl_conf.c` of
//!   OpenSSL). The first such line of a service replaces those above the first
//!   service.
//! - With `fips = yes` stunnel refuses SSL 2.0 and SSL 3.0 alone.
//! - Quotes are a part of the value. Capital letters make no difference, but
//!   for the versions behind `MinProtocol` and `MaxProtocol`. An option that is
//!   not known, and a version that is not known, keep stunnel from starting.

use std::collections::{BTreeMap, BTreeSet, HashMap};

use super::super::conftext::{self, Line, Sep};
use super::{clip, Kind, Set, Settings, Version, ALL_VERSIONS, MAX_BLOCKS, STUNNEL};

/// The options of the versions of stunnel named above that turn off no version
/// of SSL or TLS. Which of them a program has depends on its TLS library.
const OTHER_OPTIONS: &[&str] = &[
    "ALL",
    "ALLOW_CLIENT_RENEGOTIATION",
    "ALLOW_NO_DHE_KEX",
    "ALLOW_UNSAFE_LEGACY_RENEGOTIATION",
    "CIPHER_SERVER_PREFERENCE",
    "CISCO_ANYCONNECT",
    "CLEANSE_PLAINTEXT",
    "COOKIE_EXCHANGE",
    "CRYPTOPRO_TLSEXT_BUG",
    "DISABLE_TLSEXT_CA_NAMES",
    "DONT_INSERT_EMPTY_FRAGMENTS",
    "ECH_GREASE",
    "ECH_GREASE_RETRY_CONFIG",
    "ECH_IGNORE_CID",
    "ECH_TRIALDECRYPT",
    "ENABLE_KTLS",
    "ENABLE_KTLS_TX_ZEROCOPY_SENDFILE",
    "ENABLE_MIDDLEBOX_COMPAT",
    "EPHEMERAL_RSA",
    "IGNORE_UNEXPECTED_EOF",
    "LEGACY_EC_POINT_FORMATS",
    "LEGACY_SERVER_CONNECT",
    "MICROSOFT_BIG_SSLV3_BUFFER",
    "MICROSOFT_SESS_ID_BUG",
    "MSIE_SSLV2_RSA_PADDING",
    "NETSCAPE_CA_DN_BUG",
    "NETSCAPE_CHALLENGE_BUG",
    "NETSCAPE_DEMO_CIPHER_CHANGE_BUG",
    "NETSCAPE_REUSE_CIPHER_CHANGE_BUG",
    "NON_EXPORT_FIRST",
    "NO_ANTI_REPLAY",
    "NO_COMPRESSION",
    "NO_ENCRYPT_THEN_MAC",
    "NO_EXTENDED_MASTER_SECRET",
    "NO_QUERY_MTU",
    "NO_RENEGOTIATION",
    "NO_RX_CERTIFICATE_COMPRESSION",
    "NO_SESSION_RESUMPTION_ON_RENEGOTIATION",
    "NO_TICKET",
    "NO_TX_CERTIFICATE_COMPRESSION",
    "PKCS1_CHECK_1",
    "PKCS1_CHECK_2",
    "PREFER_NO_DHE_KEX",
    "PRIORITIZE_CHACHA",
    "SAFARI_ECDHE_ECDSA_BUG",
    "SERVER_PREFERENCE",
    "SINGLE_DH_USE",
    "SINGLE_ECDH_USE",
    "SSLEAY_080_CLIENT_DH_BUG",
    "SSLREF2_REUSE_CERT_TYPE_BUG",
    "TLSEXT_PADDING",
    "TLS_BLOCK_PADDING_BUG",
    "TLS_D5_BUG",
    "TLS_ROLLBACK_BUG",
];

/// The versions that an option turns off. `None` for a name that stunnel does
/// not have. In OpenSSL the options for DTLS 1.0 and 1.2 are the same bits as
/// those for TLS 1.0 and 1.2 (`ssl.h`).
fn turned_off_by(option: &str) -> Option<&'static [Version]> {
    Some(match option.to_ascii_uppercase().as_str() {
        "NO_SSLV2" => &[Version::Ssl2],
        "NO_SSLV3" => &[Version::Ssl3],
        "NO_TLSV1" | "NO_DTLSV1" => &[Version::Tls10],
        "NO_TLSV1_1" => &[Version::Tls11],
        "NO_TLSV1_2" | "NO_DTLSV1_2" => &[Version::Tls12],
        "NO_TLSV1_3" => &[Version::Tls13],
        "NO_DTLS_MASK" => &[Version::Tls10, Version::Tls12],
        "NO_SSL_MASK" => &[
            Version::Ssl3,
            Version::Tls10,
            Version::Tls11,
            Version::Tls12,
            Version::Tls13,
        ],
        other if OTHER_OPTIONS.contains(&other) => &[],
        _ => return None,
    })
}

/// The commands for OpenSSL that say something of the ciphers, the groups or
/// the signatures. They are not read.
const NOT_READ: &[&str] = &[
    "CipherString",
    "Ciphersuites",
    "Groups",
    "Curves",
    "SignatureAlgorithms",
    "ClientSignatureAlgorithms",
    "Options",
];

/// The versions that a name in the command `Protocol` of OpenSSL stands for.
fn versions_of_openssl(name: &str) -> Option<&'static [Version]> {
    match name.to_ascii_uppercase().as_str() {
        "ALL" => turned_off_by("NO_SSL_MASK"),
        "SSLV2" => turned_off_by("NO_SSLv2"),
        "SSLV3" => turned_off_by("NO_SSLv3"),
        "TLSV1" | "DTLSV1" => turned_off_by("NO_TLSv1"),
        "TLSV1.1" => turned_off_by("NO_TLSv1_1"),
        "TLSV1.2" | "DTLSV1.2" => turned_off_by("NO_TLSv1_2"),
        "TLSV1.3" => turned_off_by("NO_TLSv1_3"),
        _ => None,
    }
}

/// The version behind `MinProtocol` or `MaxProtocol`, `Some(None)` for no
/// limit. OpenSSL compares the names letter by letter.
fn limit_of_openssl(name: &str) -> Option<Option<Version>> {
    Some(match name {
        "None" => None,
        "SSLv3" => Some(Version::Ssl3),
        "TLSv1" => Some(Version::Tls10),
        "TLSv1.1" => Some(Version::Tls11),
        "TLSv1.2" => Some(Version::Tls12),
        "TLSv1.3" => Some(Version::Tls13),
        _ => return None,
    })
}

/// Whether a line sets a version of SSL or TLS in a way that only stunnel
/// has: with its names for the options, or with a limit for OpenSSL.
pub(super) fn is_a_version_option(line: &Line) -> bool {
    if line.sep == Sep::Assign && line.key_lower() == "config" {
        let value = conftext::unquote(&line.value).to_ascii_lowercase();
        return value.starts_with("minprotocol:") || value.starts_with("maxprotocol:");
    }
    let value = conftext::unquote(&line.value).to_ascii_uppercase();
    let name = value.strip_prefix('-').unwrap_or(&value);
    line.sep == Sep::Assign
        && line.key_lower() == "options"
        && ["NO_SSL", "NO_TLS", "NO_DTLS"]
            .iter()
            .any(|start| name.starts_with(start))
}

/// Whether a line begins a service. Any text can stand between the brackets.
pub(super) fn is_a_section(line: &Line) -> bool {
    line.raw.starts_with('[') && line.raw.ends_with(']')
}

const LEFT_OPEN: &str = "left to stunnel and the TLS library: the file does not say which version \
                         of TLS is the lowest";

/// The lowest or the highest version, and the line that sets it.
#[derive(Debug, Clone, Copy)]
struct Limit {
    line: u32,
    kind: Kind,
    /// `None` for `all`
    version: Option<Version>,
}

/// What holds for a service, or for all of them.
#[derive(Debug, Clone, Default)]
struct State {
    min: Option<Limit>,
    max: Option<Limit>,
    /// What `options` lines turn off, and what those with a dash turn on
    off: BTreeMap<Version, u32>,
    on: BTreeMap<Version, u32>,
    /// What `config` lines hand to OpenSSL
    handed: Handed,
}

/// The commands that `config` lines hand to OpenSSL.
#[derive(Debug, Clone, Default)]
struct Handed {
    /// They stand above the first service, and the first one of a service
    /// replaces them.
    from_the_top: bool,
    min: Option<Limit>,
    max: Option<Limit>,
    /// What `Protocol` says last of a version, and its line
    protocol: BTreeMap<Version, (bool, u32)>,
    /// The commands that are not read
    not_read: BTreeMap<&'static str, u32>,
}

impl Handed {
    fn lines(&self) -> impl Iterator<Item = u32> + '_ {
        let limits = [self.min, self.max].into_iter().flatten();
        limits
            .map(|limit| limit.line)
            .chain(self.protocol.values().map(|(_, line)| *line))
    }
}

impl State {
    /// Whether the lowest version is above the highest one.
    fn has_no_range(&self) -> bool {
        let of = |limit: Option<Limit>| limit.and_then(|limit| limit.version);
        of(self.min)
            .zip(of(self.max))
            .is_some_and(|(min, max)| min > max)
    }

    fn lines(&self) -> BTreeSet<u32> {
        let limits = [self.min, self.max].into_iter().flatten();
        limits
            .map(|limit| limit.line)
            .chain(self.off.values().copied())
            .chain(self.on.values().copied())
            .chain(self.handed.lines())
            .collect()
    }
}

/// A service, or what stands above the first one.
#[derive(Debug, Default)]
struct Section {
    /// The place of its line, counted from 1. 0 for the top of the file.
    block: usize,
    /// The number of its line. 0 for the top of the file.
    number: u32,
    name: String,
    state: State,
    /// Its first line on versions
    first: Option<u32>,
    void: Vec<String>,
}

/// A version as stunnel writes it. The second value says whether stunnel takes
/// it; the first is what was meant.
fn version_of(value: &str, only_one: bool) -> (Option<Option<Version>>, bool) {
    let exact = [
        "all", "SSLv2", "SSLv3", "TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3",
    ]
    .iter()
    .any(|name| name.eq_ignore_ascii_case(value));
    // SSLv2 is a value of `sslVersion` only.
    let exact = exact && (only_one || !value.eq_ignore_ascii_case("sslv2"));
    let word = conftext::words(value).into_iter().next().unwrap_or("");
    if word.eq_ignore_ascii_case("all") {
        return (Some(None), exact);
    }
    (Version::parse(word).map(Some), exact)
}

fn name_of(kind: Kind) -> &'static str {
    match kind {
        Kind::MinVersion => "lowest version",
        Kind::MaxVersion => "highest version",
        _ => "versions",
    }
}

impl Section {
    fn limit(&mut self, line: &Line, kind: Kind) {
        let number = line.number;
        let what = name_of(kind);
        let value = conftext::unquote(&line.value);
        let (version, exact) = version_of(value, kind == Kind::Protocols);
        let exact = exact && value == line.value;
        if line.sep != Sep::Assign {
            self.no_equal_sign(number, what);
            return;
        }
        if !exact {
            self.void.push(format!(
                "line {number} ({what}): \"{}\" is no version for stunnel here, and it does not \
                 start with it",
                clip(&line.value)
            ));
        }
        let Some(version) = version else { return };
        let new = Limit {
            line: number,
            kind,
            version,
        };
        let before = [self.state.min, self.state.max];
        if kind != Kind::MaxVersion {
            self.state.min = Some(new);
        }
        if kind != Kind::MinVersion {
            self.state.max = Some(new);
        }
        // A line of the top of the file still holds for other services.
        let kept = self.state.lines();
        let mut told = 0;
        for old in before.into_iter().flatten() {
            if old.line > self.number && old.line != told && !kept.contains(&old.line) {
                told = old.line;
                self.void.push(format!(
                    "line {} ({}): line {number} sets it again, and the last one counts",
                    old.line,
                    name_of(old.kind)
                ));
            }
        }
    }

    fn option(&mut self, line: &Line) {
        let number = line.number;
        if line.sep != Sep::Assign {
            self.no_equal_sign(number, "options");
            return;
        }
        let value = line.value.as_str();
        let (dash, name) = match value.strip_prefix('-') {
            Some(name) => (true, name),
            None => (false, value),
        };
        let Some(versions) = turned_off_by(name) else {
            self.void.push(format!(
                "line {number} (options): stunnel has no option \"{}\", and does not start with it",
                clip(name)
            ));
            return;
        };
        let list = if dash {
            &mut self.state.on
        } else {
            &mut self.state.off
        };
        for version in versions {
            list.entry(*version).or_insert(number);
        }
    }

    /// A command for OpenSSL.
    fn command(&mut self, line: &Line) {
        let number = line.number;
        if line.sep != Sep::Assign {
            return;
        }
        if self.state.handed.from_the_top {
            self.state.handed = Handed::default();
        }
        let handed = &mut self.state.handed;
        let (name, parameter) = line.value.split_once(':').unwrap_or((&line.value, ""));
        if let Some(name) = NOT_READ.iter().find(|own| own.eq_ignore_ascii_case(name)) {
            handed.not_read.entry(*name).or_insert(number);
            self.first.get_or_insert(number);
            return;
        }
        let limit = |kind| {
            limit_of_openssl(parameter).map(|version| Limit {
                line: number,
                kind,
                version,
            })
        };
        let known = match name.to_ascii_lowercase().as_str() {
            "minprotocol" => limit(Kind::MinVersion).map(|limit| handed.min.replace(limit)),
            "maxprotocol" => limit(Kind::MaxVersion).map(|limit| handed.max.replace(limit)),
            "protocol" => parameter.split(',').try_fold(None, |_, word| {
                let word = word.trim();
                let (on, name) = match word.strip_prefix('-') {
                    Some(name) => (false, name),
                    None => (true, word.strip_prefix('+').unwrap_or(word)),
                };
                for version in versions_of_openssl(name)? {
                    handed.protocol.insert(*version, (on, number));
                }
                Some(None)
            }),
            _ => return,
        };
        self.first.get_or_insert(number);
        match known {
            None => self.void.push(format!(
                "line {number} (config): OpenSSL does not take \"{}\", and stunnel does not start",
                clip(&line.value)
            )),
            Some(Some(old)) => self.void.push(format!(
                "line {} ({}): line {number} sets it again, and the last one counts",
                old.line,
                name_of(old.kind)
            )),
            Some(None) => {}
        }
    }

    /// Let the commands for OpenSSL count after the settings of stunnel. Gives
    /// what is to be said of them.
    fn hand_over(&mut self) -> Vec<String> {
        let handed = std::mem::take(&mut self.state.handed);
        let mut notes: Vec<String> = Vec::new();
        let state = &mut self.state;
        let lines: BTreeSet<u32> = handed.lines().collect();
        let list = |lines: &mut dyn Iterator<Item = u32>| {
            lines.map(|n| n.to_string()).collect::<Vec<_>>().join(", ")
        };
        if !lines.is_empty() {
            notes.push(format!(
                "line {} (config) is for OpenSSL, and counts after the settings of stunnel",
                list(&mut lines.iter().copied())
            ));
        }
        for (own, new) in [(&mut state.min, handed.min), (&mut state.max, handed.max)] {
            *own = new.or(*own);
        }
        for (version, (on, line)) in handed.protocol {
            if on {
                state.on.insert(version, line);
                continue;
            }
            state.off.insert(version, line);
            if let Some(before) = state.on.remove(&version) {
                self.void.push(format!(
                    "line {before} (options): line {line} (config) turns {} off, and counts after \
                     it",
                    version.label()
                ));
            }
        }
        for (name, line) in handed.not_read {
            notes.push(format!(
                "line {line} hands {name} to OpenSSL, and that is not read"
            ));
        }
        notes
    }

    fn no_equal_sign(&mut self, number: u32, what: &str) {
        self.void.push(format!(
            "line {number} ({what}): there is no equal sign, and stunnel does not start"
        ));
    }

    /// Put the versions into the settings of its block.
    fn put_into(mut self, s: &mut Settings, fips: Option<u32>) {
        s.anchored = true;
        s.cut |= !self.state.handed.not_read.is_empty();
        let refused = self.state.has_no_range();
        let before = [self.state.min, self.state.max];
        let mut notes = self.hand_over();
        let kept = self.state.lines();
        let mut told = 0;
        for old in before.into_iter().flatten() {
            if old.line != told && !kept.contains(&old.line) {
                told = old.line;
                self.void.push(format!(
                    "line {} ({}): a line \"config\" sets it again, and counts after it",
                    old.line,
                    name_of(old.kind)
                ));
            }
        }
        if let Some(first) = self.first {
            s.line = s.line.min(first);
        }
        for (version, line) in &self.state.off {
            let Some(back) = self.state.on.get(version) else {
                continue;
            };
            if (*line).max(*back) > self.number {
                self.void.push(format!(
                    "line {line} (options): line {back} turns {} on, and that counts wherever it \
                     stands",
                    version.label()
                ));
            }
        }
        s.void.append(&mut self.void);
        let state = &self.state;
        let lines = state.lines();
        if lines.is_empty() {
            if !notes.is_empty() {
                s.notes.insert("tls.versions".into(), LEFT_OPEN.into());
                s.notes
                    .insert("tls.versions.note".into(), clip(&notes.join("; ")));
            }
            return;
        }
        for (limit, name) in [
            (state.min, "lowest version"),
            (state.max, "highest version"),
        ] {
            if let Some(Limit { line, kind, .. }) = limit {
                let name = if kind == Kind::Protocols {
                    "versions"
                } else {
                    name
                };
                s.set.insert(name, Set { line, kind });
            }
        }
        let said_before = notes.len();
        if refused {
            notes.push(
                "the lowest version is above the highest one, and stunnel does not start".into(),
            );
        }
        let on = |version: Version| state.on.get(&version).copied();
        let mut off: BTreeSet<Version> = BTreeSet::from([Version::Ssl2, Version::Ssl3]);
        off.extend(state.off.keys());
        off.retain(|version| on(*version).is_none());
        let (min, max) = (state.min, state.max);
        let highest = max.and_then(|limit| limit.version);
        let exact = min.filter(|min| {
            min.kind == Kind::Protocols && max.is_some_and(|max| max.line == min.line)
        });
        // SSL 2.0 is in no program that has a lowest and a highest version.
        let ssl2 = on(Version::Ssl2).filter(|_| {
            [min, max]
                .into_iter()
                .flatten()
                .all(|limit| limit.kind == Kind::Protocols && limit.version.is_none())
        });
        match (min.map(|limit| limit.version), exact) {
            (Some(Some(version)), Some(limit)) => {
                s.explicit = Some(BTreeSet::from([version]));
                // `sslVersion = SSLv3` with OpenSSL before 1.1.0 is a method
                // that has this version only and asks no option (`s3_srvr.c`
                // of 1.0.2).
                let refuses = fips.filter(|_| version <= Version::Ssl3 && on(version).is_none());
                if let Some(line) = refuses {
                    off.insert(version);
                    notes.push(format!(
                        "line {} asks for {} alone, and with \"fips = yes\" in line {line} stunnel \
                         does not start with it, or has it off",
                        limit.line,
                        version.label()
                    ));
                } else if version <= Version::Ssl3 && !state.off.contains_key(&version) {
                    off.remove(&version);
                    if version == Version::Ssl3 && on(version).is_none() {
                        notes.push(format!(
                            "line {} asks for SSL 3.0 alone: stunnel speaks it when it was built \
                             with OpenSSL before 1.1.0. With a later one it is off, because no \
                             line \"options = -NO_SSLv3\" turns it on",
                            limit.line
                        ));
                    }
                }
            }
            (Some(Some(version)), None) => {
                s.min = Some(version);
                s.max = highest;
                if !refused && highest.is_some_and(|highest| highest < version) {
                    notes.push("the lowest version is above the highest one".into());
                }
            }
            (Some(None), _) => {
                s.explicit = Some(
                    Version::SUPPORTED
                        .into_iter()
                        .filter(|v| *v > Version::Ssl3 || on(*v).is_some())
                        .collect(),
                );
                s.all_word = true;
                s.max = highest;
            }
            (None, _) => s.max = highest,
        }
        let limits_tls = off.iter().any(|version| *version > Version::Ssl3);
        if s.explicit.is_some() || s.min.is_some() || limits_tls {
            s.disabled = off;
        } else if on(Version::Ssl3).is_some() || ssl2.is_some() {
            s.also.extend(on(Version::Ssl3).map(|_| Version::Ssl3));
            s.also.extend(highest.filter(|max| *max < Version::Tls13));
        } else if highest.is_none_or(|max| max == Version::Tls13) {
            s.notes.insert("tls.versions".into(), LEFT_OPEN.into());
        }
        s.also.extend(ssl2.map(|_| Version::Ssl2));
        let no_reason_yet = notes.len() == said_before;
        let list = super::enabled_versions(s).map(|(list, _)| list);
        if no_reason_yet && list.as_ref().is_some_and(Vec::is_empty) {
            notes.push(
                "the options turn off every version that the other lines allow, or that stunnel \
                 has"
                .into(),
            );
        }
        let old: Vec<String> = [Version::Ssl2, Version::Ssl3]
            .into_iter()
            .filter(|version| list.as_ref().is_some_and(|list| list.contains(version)))
            .filter_map(|version| Some((version, on(version)?)))
            .map(|(version, line)| {
                format!(
                    "line {line} turns on {}, which stunnel turns off by itself",
                    version.label()
                )
            })
            .collect();
        if !old.is_empty() {
            notes.push(format!(
                "{}: it is on where the TLS library still has it{}",
                old.join(" and "),
                if min.is_none() {
                    ", and where stunnel has no lowest version of its own (some have TLS 1.0)"
                } else {
                    ""
                }
            ));
        }
        let above: Vec<String> = lines
            .iter()
            .filter(|line| **line < self.number)
            .map(u32::to_string)
            .collect();
        if !above.is_empty() {
            notes.push(format!(
                "this service takes over line {}, above the first service",
                above.join(", ")
            ));
        }
        if !notes.is_empty() {
            if s.all_word {
                notes.insert(0, ALL_VERSIONS.into());
                s.all_word = false;
            }
            s.notes
                .insert("tls.versions.note".into(), clip(&notes.join("; ")));
        }
    }
}

/// The sections of a configuration of stunnel, the top of the file first.
fn sections(lines: &[Line]) -> Vec<Section> {
    let mut all: Vec<Section> = Vec::new();
    let mut now = Section::default();
    for (index, line) in lines.iter().enumerate() {
        if is_a_section(line) {
            let mut state = all.first().map_or(&now, |top| top).state.clone();
            state.handed.from_the_top = true;
            let next = Section {
                block: index + 1,
                number: line.number,
                name: clip(&line.raw),
                state,
                ..Section::default()
            };
            all.push(std::mem::replace(&mut now, next));
            continue;
        }
        match line.key_lower().as_str() {
            "sslversion" => now.limit(line, Kind::Protocols),
            "sslversionmin" => now.limit(line, Kind::MinVersion),
            "sslversionmax" => now.limit(line, Kind::MaxVersion),
            "options" => now.option(line),
            "config" => {
                now.command(line);
                continue;
            }
            _ => continue,
        }
        now.first.get_or_insert(line.number);
    }
    all.push(now);
    all
}

/// The line that switches FIPS mode on. It stands above the first service, and
/// the last one counts.
fn fips_mode(lines: &[Line]) -> Option<u32> {
    lines
        .iter()
        .take_while(|line| !is_a_section(line))
        .filter(|line| line.sep == Sep::Assign && line.key_lower() == "fips")
        .last()
        .filter(|line| line.value.eq_ignore_ascii_case("yes"))
        .map(|line| line.number)
}

/// Put the versions of every service into the settings. `places` says where the
/// settings of a block stand. Returns whether the file has more services than
/// are read.
pub(super) fn put_into(
    lines: &[Line],
    all: &mut Vec<Settings>,
    around: &mut Vec<Vec<usize>>,
    places: &HashMap<(usize, &'static str), usize>,
) -> bool {
    let mut cut = false;
    let fips = fips_mode(lines);
    let mut found = sections(lines);
    let services = found.split_off(found.len().min(1));
    let place_of = |section: &Section| places.get(&(section.block, STUNNEL)).copied();
    let has_its_own = |section: &Section| section.first.is_some() || place_of(section).is_some();
    let mut in_use: BTreeSet<u32> = BTreeSet::new();
    for service in &services {
        in_use.extend(service.state.lines());
    }
    let each_has_its_own = !services.is_empty() && services.iter().all(has_its_own);
    for (at_top, section) in found
        .into_iter()
        .map(|top| (true, top))
        .chain(services.into_iter().map(|service| (false, service)))
    {
        if !has_its_own(&section) {
            continue;
        }
        let at = place_of(&section).unwrap_or(all.len());
        if at == all.len() {
            if at >= MAX_BLOCKS {
                cut = true;
                break;
            }
            all.push(Settings {
                product: STUNNEL,
                context: if at_top {
                    String::new()
                } else {
                    format!("{}, line {}", section.name, section.number)
                },
                line: section.first.unwrap_or(section.number),
                ..Settings::default()
            });
            around.push(if at_top {
                Vec::new()
            } else {
                vec![section.block]
            });
        }
        let Some(s) = all.get_mut(at) else { continue };
        if !(at_top && each_has_its_own) {
            section.put_into(s, fips);
            continue;
        }
        // The entries of the services hold what counts of these lines.
        s.anchored = true;
        s.void.extend(section.void);
        for line in section.state.lines().difference(&in_use) {
            s.void.push(format!(
                "line {line} (versions): every service of the file sets them itself"
            ));
        }
        // Without anything else there is no entry for the top of the file.
        if section.first.is_some() && s.has_content() {
            s.notes.insert(
                "tls.versions".into(),
                "stated with each service of the file".into(),
            );
        }
    }
    cut
}
