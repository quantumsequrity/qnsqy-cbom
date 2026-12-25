//! Palo Alto Networks: the settings as XML (`running-config.xml`), as `set`
//! commands, and in braces. All three are the same tree, so each setting is
//! taken as the words of its path with its values. The names are those of the
//! "PAN-OS CLI" and "Network Security" documentation.
use super::{
    braces, cipher_word, community, group_word, lines, ssh_words, version, xml, AlgorithmSpec,
    Ends, Family, Found, Hashes, Policy, ProtocolType, Setting, SnmpUser, Statement, Tunnel,
    DEFAULT, UNKNOWN,
};
use crate::model::{HashAlg, Mode};
use crate::readers::ipsec::Alone;
use std::collections::{HashMap, HashSet};

const PRODUCT: &str = "Palo Alto Networks";

/// The most settings with cryptography that are taken from one file.
const MAX_SETTINGS: usize = 200_000;
/// The most commands `delete` that are followed.
const MAX_DELETE: usize = 1_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Section {
    Ike,
    Ipsec,
    App,
    Gateway,
    Tls,
    Decryption,
    SnmpUser,
    SnmpCommunity,
    Ssh,
    Password,
}

/// One entry of a section: the path that leads to it, and its settings, each
/// with the words behind the path.
struct Group<'a> {
    section: Section,
    path: Vec<&'a str>,
    line: u32,
    set: Vec<(u32, Vec<&'a str>)>,
}

impl<'a> Group<'a> {
    /// The values of the setting with this name.
    fn all(&self, name: &str) -> Vec<(u32, &'a str)> {
        self.set
            .iter()
            .filter(|(_, words)| words.first() == Some(&name))
            .flat_map(|(line, words)| words.iter().skip(1).map(|word| (*line, *word)))
            .collect()
    }

    fn get(&self, name: &str) -> Option<(u32, &'a str)> {
        self.all(name).last().copied()
    }
}

/// The numbers of the entries of each section, by their path.
type Index<'a> = HashMap<Section, HashMap<Vec<&'a str>, usize>>;

#[derive(Default)]
struct Groups<'a> {
    all: Vec<Group<'a>>,
    count: usize,
    deleted: usize,
    cut: bool,
    /// The number of each entry by its path, for commands: they may come back
    /// to an entry further down
    index: Option<Index<'a>>,
}

impl<'a> Groups<'a> {
    fn add(&mut self, line: u32, words: &[&'a str]) {
        let Some((section, length)) = section(words) else {
            return;
        };
        if self.count >= MAX_SETTINGS {
            self.cut = true;
            return;
        }
        self.count += 1;
        let (path, rest) = words.split_at_checked(length).unwrap_or((words, &[]));
        if let Some(index) = &mut self.index {
            let index = index.entry(section).or_default();
            if let Some(group) = index.get(path).and_then(|at| self.all.get_mut(*at)) {
                if group.set.is_empty() {
                    group.line = line;
                }
                group.set.push((line, rest.to_vec()));
                return;
            }
            index.insert(path.to_vec(), self.all.len());
        }
        let same = |group: &&mut Group<'a>| group.section == section && group.path == path;
        match self.all.last_mut().filter(same) {
            Some(group) => group.set.push((line, rest.to_vec())),
            None => self.all.push(Group {
                section,
                path: path.to_vec(),
                line,
                set: vec![(line, rest.to_vec())],
            }),
        }
    }

    /// `delete` with the path of an entry, of a setting, or of one value in a
    /// list.
    fn delete(&mut self, words: &[&str]) {
        self.deleted += 1;
        if self.deleted > MAX_DELETE || words.is_empty() {
            self.cut = true;
            return;
        }
        for group in &mut self.all {
            if group.path.starts_with(words) {
                group.set.clear();
            }
            let Some(rest) = words.strip_prefix(group.path.as_slice()) else {
                continue;
            };
            match rest {
                [list @ .., value] if list.last().is_some_and(|name| LISTS.contains(name)) => {
                    group.set.retain_mut(|(_, own)| {
                        if own.starts_with(list) {
                            let mut at = 0;
                            own.retain(|word| {
                                at += 1;
                                at <= list.len() || word != value
                            });
                        }
                        own.len() > list.len() || !own.starts_with(list)
                    });
                }
                rest => group.set.retain(|(_, own)| !own.starts_with(rest)),
            }
        }
    }
}

/// Settings that hold a list: a further `set` adds to it.
const LISTS: [&str; 6] = [
    "encryption",
    "hash",
    "authentication",
    "dh-group",
    "mgmt",
    "ha",
];

/// The section that a path leads into, and how many of its words name the
/// entry.
fn section(words: &[&str]) -> Option<(Section, usize)> {
    let at = |name: &str| words.iter().position(|word| *word == name);
    let behind = |name: &str, next: &str| {
        words
            .windows(2)
            .position(|pair| pair == [name, next])
            .map(|at| at + 2)
    };
    let (section, length) = if let Some(at) = at("ike-crypto-profiles") {
        (Section::Ike, at + 2)
    } else if let Some(at) = at("ipsec-crypto-profiles") {
        (Section::Ipsec, at + 2)
    } else if let Some(at) = at("global-protect-app-crypto-profiles") {
        (Section::App, at + 2)
    } else if let Some(at) = at("ssl-tls-service-profile") {
        (Section::Tls, at + 2)
    } else if let Some(at) = at("ssl-protocol-settings") {
        (Section::Decryption, at + 1)
    } else if let Some(at) = behind("ike", "gateway") {
        // `set security ike gateway` is a command of Junos.
        let before = at.checked_sub(3).and_then(|at| words.get(at));
        if before == Some(&"security") {
            return None;
        }
        (Section::Gateway, at + 1)
    } else if let Some(at) = at("snmp-setting") {
        match words.iter().position(|word| *word == "users") {
            Some(users) if users > at => (Section::SnmpUser, users + 2),
            _ if words.contains(&"snmp-community-string") => (Section::SnmpCommunity, at + 1),
            _ => return None,
        }
    } else if words.contains(&"phash") {
        (Section::Password, at("phash")?)
    } else {
        (Section::Ssh, behind("system", "ssh")?)
    };
    (length <= words.len()).then_some((section, length))
}

pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let mut groups = Groups::default();
    if text
        .trim_start_matches(['\u{feff}', ' ', '\r', '\n', '\t'])
        .starts_with('<')
    {
        for root in xml::roots(text, out) {
            from_xml(&root, &mut Vec::new(), &mut groups);
        }
    } else if lines(text).any(|(_, line)| line.starts_with("set ")) {
        // Each command stands in a line of its own.
        match braces::read(text, 1, Ends::Line) {
            None => out.partly_read = true,
            Some(statements) => {
                groups.index = Some(HashMap::new());
                for statement in &statements {
                    match statement.word(0) {
                        "set" => from_braces(statement, 1, &mut Vec::new(), &mut groups),
                        "delete" => {
                            let words = statement.words.iter().skip(1).map(|word| word.1);
                            let words: Vec<&str> =
                                words.filter(|word| !matches!(*word, "[" | "]")).collect();
                            groups.delete(&words);
                        }
                        // The commands behind it leave out the path that it
                        // names.
                        "edit" => out.partly_read = true,
                        _ => {}
                    }
                }
            }
        }
    } else {
        match braces::read(text, 1, Ends::Semicolon) {
            None => out.partly_read = true,
            Some(statements) => {
                for statement in &statements {
                    from_braces(statement, 0, &mut Vec::new(), &mut groups);
                }
            }
        }
    }
    out.partly_read |= groups.cut;
    let mut hashes = Hashes::default();
    for group in groups.all.iter().filter(|group| !group.set.is_empty()) {
        match group.section {
            Section::Ike | Section::Ipsec | Section::App => profile(group, rel, out),
            Section::Gateway => gateway(group, rel, out),
            Section::Tls => {
                let place = format!("TLS profile, line {}", group.line);
                tls(group, &place, rel, out);
            }
            Section::Decryption => {
                let place = format!("decryption profile, line {}", group.line);
                tls(group, &place, rel, out);
            }
            Section::SnmpUser => SnmpUser {
                line: group.line,
                auth: group.get("authproto"),
                privacy: group.get("privproto"),
                level: None,
            }
            .emit("Palo Alto SNMPv3 user", rel, out),
            Section::SnmpCommunity => {
                community("Palo Alto SNMP community", group.line, "2c", rel, out);
            }
            Section::Ssh => ssh(group, rel, out),
            Section::Password => {
                if let Some((line, value)) = group.get("phash") {
                    out.partly_read |= !hashes.stored(line, value);
                }
            }
        }
    }
    hashes.emit(rel, out);
}

fn from_xml<'a>(element: &xml::Element<'a>, path: &mut Vec<&'a str>, groups: &mut Groups<'a>) {
    // `<entry name="x">` stands for x, and `<member>x</member>` for a value.
    let name = match element.name {
        "entry" => element.attr("name"),
        "member" => None,
        name => Some(name),
    };
    path.extend(name);
    if element.children.is_empty() {
        let value = (!element.text.is_empty()).then_some(element.text);
        path.extend(value);
        groups.add(element.line, path);
        if value.is_some() {
            path.pop();
        }
    }
    for child in &element.children {
        from_xml(child, path, groups);
    }
    if name.is_some() {
        path.pop();
    }
}

fn from_braces<'a>(
    statement: &Statement<'a>,
    skip: usize,
    path: &mut Vec<&'a str>,
    groups: &mut Groups<'a>,
) {
    let before = path.len();
    let words = statement.words.iter().skip(skip).map(|word| word.1);
    path.extend(words.filter(|word| !matches!(*word, "[" | "]")));
    if !statement.block {
        groups.add(statement.line, path);
    }
    for inside in &statement.inside {
        from_braces(inside, 0, path, groups);
    }
    path.truncate(before);
}

/// The profiles for IKE, for IPsec, and for the program on a user's device.
fn profile(group: &Group<'_>, rel: &str, out: &mut Found) {
    let for_ike = group.section == Section::Ike;
    let kind = match group.section {
        Section::Ike => "IKE profile",
        Section::App => "GlobalProtect app profile",
        _ => "IPsec profile",
    };
    let mut tunnel = Tunnel {
        for_ike,
        lists: true,
        line: group.line,
        context: format!("Palo Alto {kind}, line {}", group.line),
        ..Tunnel::default()
    };
    // `esp encryption 3des` and `ah authentication md5` have a word more.
    let value = |words: &[&str]| match words {
        ["esp" | "ah", rest @ ..] => rest.iter().map(|w| (*w).to_string()).collect(),
        words => words.iter().map(|w| (*w).to_string()).collect::<Vec<_>>(),
    };
    let has = |kind: &str| {
        let mut words = group.set.iter().filter_map(|(_, words)| words.first());
        words.any(|word| *word == kind)
    };
    if !for_ike && has("ah") && !has("esp") {
        tunnel.only_ah();
    }
    // IKE has a list of groups, and IPsec one group.
    let last_group = group
        .set
        .iter()
        .rposition(|(_, words)| !for_ike && words.first() == Some(&"dh-group"));
    for (at, (line, words)) in group.set.iter().enumerate() {
        if last_group.is_some_and(|last| at < last) && words.first() == Some(&"dh-group") {
            continue;
        }
        let words = value(words);
        let Some((name, values)) = words.split_first() else {
            continue;
        };
        for word in values {
            match name.as_str() {
                "encryption" => tunnel.values.push((*line, cipher_word(word))),
                "hash" | "authentication" => match word.as_str() {
                    // A cipher that protects against changes by itself.
                    "non-auth" => {}
                    "none" => {
                        tunnel.alone = Alone::Used("a profile has none for the authentication");
                    }
                    word => tunnel.values.push((*line, word.to_ascii_lowercase())),
                },
                "dh-group" if word == "no-pfs" => tunnel.note("ipsec.pfs", "off"),
                "dh-group" => {
                    let number = word.strip_prefix("group").unwrap_or(word);
                    tunnel.groups.push((*line, group_word(number)));
                }
                _ => {}
            }
        }
    }
    if tunnel.groups.is_empty() && !tunnel.notes.contains_key("ipsec.pfs") {
        tunnel.note("ipsec.keyExchange", DEFAULT);
    }
    tunnel.emit(rel, out);
}

/// `network ike gateway`: which version of IKE it speaks.
fn gateway(group: &Group<'_>, rel: &str, out: &mut Found) {
    if group
        .get("disabled")
        .is_some_and(|(_, value)| value == "yes")
    {
        return;
    }
    let set = group
        .set
        .iter()
        .rev()
        .find_map(|(line, words)| match words.as_slice() {
            ["protocol", "version", value] => Some((*line, *value)),
            _ => None,
        });
    let line = set.map_or(group.line, |(line, _)| line);
    let mut s = Setting::new("Palo Alto IKE gateway", ProtocolType::Ike, line);
    match set.map(|(_, value)| value) {
        None => s.note("ike.version", DEFAULT),
        Some("ikev1") => {
            s.version("1");
            s.note("protocol.weakVersion", "IKEv1 is configured");
        }
        Some("ikev2") => s.version("2"),
        Some("ikev2-preferred") => {
            s.note("ike.version", "2, and 1 with a peer that has no IKEv2");
            s.note("protocol.weakVersion", "IKEv1 is allowed beside IKEv2");
        }
        Some(_) => s.unknown("ike.version.notRecognised"),
    }
    s.emit(rel, out);
}

/// The versions and algorithms of a TLS profile, and of a profile that says
/// what the firewall accepts where it decrypts traffic.
fn tls(group: &Group<'_>, place: &str, rel: &str, out: &mut Found) {
    let mut policy = Policy::new(PRODUCT, place, group.line);
    let mut used = false;
    let mut disabled = Vec::new();
    // Each of these has one value: the last one counts.
    let mut seen = HashSet::new();
    let mut set: Vec<(u32, &str, &str)> = Vec::new();
    for (line, words) in group.set.iter().rev() {
        let words = match words.as_slice() {
            ["protocol-settings", rest @ ..] => rest,
            words => words,
        };
        if let [name, value] = words {
            if seen.insert(*name) {
                set.push((*line, name, value));
            }
        }
    }
    for (line, name, value) in set.iter().rev() {
        match (*name, version(value)) {
            ("min-version", Some(version)) => policy.at_least(version),
            ("max-version", Some(version)) => policy.at_most(version),
            // The newest that the software has.
            ("max-version", None) if *value == "max" => {}
            ("min-version", None) => policy.note("tls.minVersion.notRecognised", UNKNOWN),
            ("max-version", None) => policy.note("tls.maxVersion.notRecognised", UNKNOWN),
            (name, _) => {
                let Some((role, spec)) = algorithm(name) else {
                    continue;
                };
                match *value {
                    "yes" => policy.uses(*line, role, spec),
                    "no" => disabled.push(name),
                    _ => continue,
                }
            }
        }
        used = true;
    }
    if !disabled.is_empty() {
        policy.note("tls.algorithms.off", disabled.join(" "));
    }
    if used {
        policy.emit(rel, out);
    } else if group.section == Section::Tls {
        // A profile that sets nothing still serves TLS.
        policy.note("tls.versions", DEFAULT);
        policy.emit(rel, out);
    }
}

/// The algorithm that an option with yes or no stands for.
fn algorithm(name: &str) -> Option<(&'static str, AlgorithmSpec)> {
    let aes = |bits, mode| AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode);
    let hmac = |hash| AlgorithmSpec::new(Family::Hmac).with_digest(hash);
    Some(match name {
        "keyxchg-algo-rsa" => ("keyExchange", AlgorithmSpec::new(Family::Rsa)),
        "keyxchg-algo-dhe" => ("keyExchange", AlgorithmSpec::new(Family::Dh).ephemeral()),
        "keyxchg-algo-ecdhe" => ("keyExchange", AlgorithmSpec::new(Family::Ecdh).ephemeral()),
        "enc-algo-3des" => ("encryption", AlgorithmSpec::new(Family::TripleDes)),
        "enc-algo-rc4" => ("encryption", AlgorithmSpec::new(Family::Rc4)),
        "enc-algo-aes-128-cbc" => ("encryption", aes(128, Mode::Cbc)),
        "enc-algo-aes-256-cbc" => ("encryption", aes(256, Mode::Cbc)),
        "enc-algo-aes-128-gcm" => ("encryption", aes(128, Mode::Gcm)),
        "enc-algo-aes-256-gcm" => ("encryption", aes(256, Mode::Gcm)),
        "enc-algo-chacha20-poly1305" => (
            "encryption",
            AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
        ),
        "auth-algo-md5" => ("mac", hmac(HashAlg::Md5)),
        "auth-algo-sha1" => ("mac", hmac(HashAlg::Sha1)),
        "auth-algo-sha256" => ("mac", hmac(HashAlg::Sha256)),
        "auth-algo-sha384" => ("mac", hmac(HashAlg::Sha384)),
        _ => return None,
    })
}

/// `deviceconfig system ssh`: `ciphers mgmt aes256-gcm`, and in later
/// versions the same words inside a named profile.
fn ssh(group: &Group<'_>, rel: &str, out: &mut Found) {
    let mut s = Setting::new("Palo Alto SSH", ProtocolType::Ssh, group.line);
    let mut used = false;
    for (line, words) in &group.set {
        let Some(at) = words
            .iter()
            .position(|word| matches!(*word, "ciphers" | "kex" | "mac"))
        else {
            continue;
        };
        let kind = match words.get(at) {
            Some(&"ciphers") => "cipher",
            Some(&"kex") => "kex",
            _ => "mac",
        };
        let values = words.iter().skip(at + 1).copied();
        let values = values.filter(|word| !matches!(*word, "mgmt" | "ha"));
        let before = used;
        used = true;
        ssh_words(&mut s, *line, kind, values.clone());
        if values.count() == 0 {
            used = before;
        }
    }
    if used {
        s.emit(rel, out);
    }
}
