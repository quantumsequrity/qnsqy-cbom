//! FortiGate: `config ... / edit ... / set ... / next / end`. The names are
//! those of the "FortiOS CLI Reference" and of "Encryption algorithms" in the
//! FortiOS Administration Guide.
use super::{
    braces, cipher_word, community, group_word, routing_md5, ssh_words, version, AlgorithmSpec,
    Ends, Family, Found, Hashes, Policy, ProtocolType, Setting, SnmpUser, Tunnel, DEFAULT, UNKNOWN,
};
use crate::model::{HashAlg, Mode};
use crate::readers::ipsec::Alone;
use std::collections::{BTreeMap, HashMap};
use std::rc::Rc;

const PRODUCT: &str = "FortiGate";
/// The deepest nesting of `config` and `edit` that is followed.
const MAX_DEPTH: usize = 32;

/// Settings that hold a list: a command may add to it and take from it.
const LISTS: [&str; 11] = [
    "admin-https-ssl-versions",
    "admin-https-ssl-ciphersuites",
    "admin-https-ssl-banned-ciphers",
    "banned-cipher",
    "ciphersuite",
    "dhgrp",
    "proposal",
    "ssh-enc-algo",
    "ssh-hostkey-algo",
    "ssh-kex-algo",
    "ssh-mac-algo",
];
/// The most commands `unselect` that are followed.
const MAX_UNSELECT: usize = 10_000;
/// The words that `banned-cipher` has.
const BANNED: [&str; 16] = [
    "RSA", "DHE", "ECDHE", "DSS", "ECDSA", "AES", "AESGCM", "CAMELLIA", "3DES", "SHA1", "SHA256",
    "SHA384", "STATIC", "CHACHA20", "ARIA", "AESCCM",
];
/// Around the outermost `config`.
const NONE: usize = usize::MAX;

/// What one `edit` holds, or one `config` without any. A table or an entry
/// that is opened again further down is the same one.
struct Entry<'a> {
    /// The first word behind the outermost `config` that is not one of the
    /// virtual domains, and the words of the innermost
    root: &'a str,
    place: Rc<[&'a str]>,
    /// The entry around it
    around: usize,
    line: u32,
    edit: bool,
    /// The values of each setting, each with its line. A later `set` takes
    /// the place of an earlier one.
    set: BTreeMap<&'a str, Vec<(u32, &'a str)>>,
    /// The suites of a virtual server, which stand in a table of their own
    suites: Vec<(u32, &'a str)>,
    /// `delete` has taken it out
    gone: bool,
    /// The entries of this table with a lower number were taken out by `purge`
    purged: usize,
}

impl<'a> Entry<'a> {
    fn get(&self, name: &str) -> Option<(u32, &'a str)> {
        self.set.get(name)?.first().copied()
    }

    fn is(&self, name: &str, value: &str) -> bool {
        self.get(name).is_some_and(|(_, own)| own == value)
    }

    fn all(&self, name: &str) -> impl Iterator<Item = (u32, &'a str)> + '_ {
        self.set.get(name).into_iter().flatten().copied()
    }

    /// The settings in the order of their lines.
    fn in_order(&self) -> Vec<InOrder<'a, '_>> {
        let mut all: Vec<_> = self
            .set
            .iter()
            .filter_map(|(name, values)| Some((values.first()?.0, *name, values.as_slice())))
            .collect();
        all.sort_by_key(|(line, _, _)| *line);
        all
    }
}

/// A setting: the line of its first value, its name, and its values with their
/// lines.
type InOrder<'a, 'b> = (u32, &'a str, &'b [(u32, &'a str)]);

/// The key of an entry: the one around it, whether it is an `edit`, and its
/// name.
type Key<'a> = (usize, bool, Vec<&'a str>);

#[derive(Default)]
struct Tables<'a> {
    all: Vec<Entry<'a>>,
    index: HashMap<Key<'a>, usize>,
}

impl<'a> Tables<'a> {
    /// The number of the entry that a command opens, which may be there
    /// already.
    fn open(&mut self, around: Option<usize>, edit: bool, name: &[&'a str], line: u32) -> usize {
        let outer = around.and_then(|at| self.all.get(at));
        let (purged, root, place) = outer.map_or((0, "", None), |outer| {
            (outer.purged, outer.root, Some(Rc::clone(&outer.place)))
        });
        let around = around.unwrap_or(NONE);
        let key = (around, edit, name.to_vec());
        // `edit 0` makes an entry with the next free number.
        let own = edit && matches!(name, [] | ["0"]);
        if let Some(at) = self.index.get(&key).filter(|at| !own && **at >= purged) {
            return *at;
        }
        // The tables of a virtual domain stand inside `config vdom`.
        let root = match root {
            "" | "vdom" | "global" if !edit => name.first().copied().unwrap_or(""),
            root => root,
        };
        let at = self.all.len();
        self.all.push(Entry {
            root,
            place: place.filter(|_| edit).unwrap_or_else(|| name.into()),
            around,
            line,
            edit,
            set: BTreeMap::new(),
            suites: Vec::new(),
            gone: false,
            purged: 0,
        });
        if !own {
            self.index.insert(key, at);
        }
        at
    }

    fn delete(&mut self, around: usize, name: &[&'a str]) {
        let taken = self.index.remove(&(around, true, name.to_vec()));
        if let Some(entry) = taken.and_then(|at| self.all.get_mut(at)) {
            entry.gone = true;
        }
    }

    /// Whether neither the entry nor one around it was taken out.
    fn is_there(&self, mut at: usize) -> bool {
        while let Some(entry) = self.all.get(at) {
            let outer = self.all.get(entry.around);
            if entry.gone || outer.is_some_and(|outer| at < outer.purged) {
                return false;
            }
            at = entry.around;
        }
        true
    }

    /// Give the suites in the table of a virtual server to the server.
    fn hand_on_suites(&mut self) {
        let is_table = |entry: &Entry<'_>| entry.place.first() == Some(&"ssl-cipher-suites");
        let mut found = Vec::new();
        for (at, entry) in self.all.iter().enumerate() {
            let suite = entry.get("cipher").filter(|_| is_table(entry));
            if let Some(suite) = suite.filter(|_| self.is_there(at)) {
                let mut around = entry.around;
                while let Some(table) = self.all.get(around).filter(|entry| is_table(entry)) {
                    around = table.around;
                }
                found.push((around, suite));
            }
        }
        for (at, suite) in found {
            if let Some(server) = self.all.get_mut(at) {
                server.suites.push(suite);
            }
        }
    }
}

pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let Some(statements) = braces::read(text, 1, Ends::Line) else {
        out.partly_read = true;
        return;
    };
    // Each export starts with this line. Two of them in one file are two
    // devices, and none of them changes the other.
    let mut exports = (1_u32..)
        .zip(text.lines())
        .filter(|(_, line)| line.starts_with("#config-version="))
        .map(|(line, _)| line)
        .peekable();
    let mut tables = Tables::default();
    let mut open: Vec<usize> = Vec::new();
    let mut unselected = 0_usize;
    for statement in &statements {
        while exports.next_if(|line| *line < statement.line).is_some() {
            tables.index.clear();
        }
        let line = statement.line;
        let words: Vec<&str> = statement.words.iter().map(|word| word.1).collect();
        let around = open.last().copied();
        let in_edit = around
            .and_then(|at| tables.all.get(at))
            .is_some_and(|entry| entry.edit);
        match words.as_slice() {
            [verb @ ("config" | "edit"), name @ ..] => {
                if open.len() >= MAX_DEPTH {
                    out.partly_read = true;
                    break;
                }
                open.push(tables.open(around, *verb == "edit", name, line));
            }
            ["next"] => {
                if in_edit {
                    open.pop();
                }
            }
            ["end"] => {
                if in_edit {
                    open.pop();
                }
                open.pop();
            }
            // Leaves the table without saving it, and a copy of an entry:
            // neither is followed.
            ["abort"] | ["clone", ..] => out.partly_read = true,
            ["delete", name @ ..] => {
                if let Some(at) = around {
                    tables.delete(at, name);
                }
            }
            ["purge"] => {
                let count = tables.all.len();
                if let Some(entry) = around.and_then(|at| tables.all.get_mut(at)) {
                    entry.purged = count;
                }
            }
            [verb, name, values @ ..] => {
                let Some(entry) = around.and_then(|at| tables.all.get_mut(at)) else {
                    continue;
                };
                let given = values.iter().map(|value| (line, *value));
                // What the list holds before it is changed is in the file
                // only behind a `set`.
                let from_default = LISTS.contains(name) && !entry.set.contains_key(name);
                match *verb {
                    // `select` leaves in the list what it names, and nothing
                    // else.
                    "set" | "select" => {
                        entry.set.insert(name, given.collect());
                    }
                    "append" => {
                        out.partly_read |= from_default;
                        entry.set.entry(name).or_default().extend(given);
                    }
                    "unselect" => {
                        unselected += 1;
                        out.partly_read |= from_default || unselected > MAX_UNSELECT;
                        if unselected <= MAX_UNSELECT {
                            if let Some(list) = entry.set.get_mut(name) {
                                list.retain(|(_, value)| !values.contains(value));
                            }
                        }
                    }
                    "unset" | "clear" => {
                        entry.set.remove(name);
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
    // A file that breaks off in the middle.
    out.partly_read |= !open.is_empty();
    tables.hand_on_suites();
    let mut hashes = Hashes::default();
    for (at, entry) in tables.all.iter().enumerate() {
        let suites = entry.place.first() == Some(&"ssl-cipher-suites");
        if !suites && tables.is_there(at) {
            settings(entry, rel, &mut hashes, out);
        }
    }
    hashes.emit(rel, out);
}

fn settings(entry: &Entry<'_>, rel: &str, hashes: &mut Hashes, out: &mut Found) {
    match &*entry.place {
        ["vpn", "ipsec", "phase1" | "phase1-interface"] if entry.edit => {
            phase(entry, true, rel, out);
        }
        ["vpn", "ipsec", "phase2" | "phase2-interface"] if entry.edit => {
            phase(entry, false, rel, out);
        }
        ["vpn", "ipsec", "manualkey" | "manualkey-interface"] if entry.edit => {
            manual_keys(entry, rel, out);
        }
        ["vpn", "ssl", "settings"] => {
            // The web VPN can be switched off as a whole.
            if !entry.is("status", "disable") {
                tls(entry, "web VPN", rel, out);
            }
        }
        ["system", "global"] => {
            global(entry, rel, out);
            ssh(entry, rel, out);
        }
        ["system", "snmp", "user"] if entry.edit && !entry.is("status", "disable") => {
            let level = entry.get("security-level").map(|(_, level)| match level {
                "auth-priv" => "authPriv",
                "auth-no-priv" => "authNoPriv",
                "no-auth-no-priv" => "noAuthNoPriv",
                _ => DEFAULT,
            });
            SnmpUser {
                line: entry.line,
                auth: entry.get("auth-proto"),
                privacy: entry.get("priv-proto"),
                level: level.filter(|level| *level != DEFAULT),
            }
            .emit("FortiGate SNMPv3 user", rel, out);
        }
        ["system", "snmp", "community"] if entry.edit && !entry.is("status", "disable") => {
            // Each of the four ways is on without a setting.
            let on = |name: &str| !entry.is(name, "disable");
            let one = on("query-v1-status") || on("trap-v1-status");
            let two = on("query-v2c-status") || on("trap-v2c-status");
            let versions = match (one, two) {
                (true, true) => "1, 2c",
                (true, false) => "1",
                (false, true) => "2c",
                (false, false) => return,
            };
            community("FortiGate SNMP community", entry.line, versions, rel, out);
        }
        ["system", "admin"] if entry.edit => password(entry, hashes, out),
        ["wireless-controller", "vap"] if entry.edit => wifi(entry, rel, out),
        _ if entry.root == "router" => routing(entry, rel, out),
        ["firewall", "vip" | "vip6"] => tls(entry, "virtual server", rel, out),
        ["firewall", "ssl-server"] => tls(entry, "TLS offloading", rel, out),
        _ => tls(entry, "a connection of its own", rel, out),
    }
}

/// `aes128-sha256`, `aes256gcm-prfsha384`, `des-null` in the words that the
/// reader of IPsec settings has. A proposal without integrity is said apart.
fn proposal(word: &str, tunnel: &mut Tunnel) -> String {
    match word {
        "suite-b-gcm-128" => return "aes128gcm".to_string(),
        "suite-b-gcm-256" => return "aes256gcm".to_string(),
        _ => {}
    }
    let (cipher, hash) = word.split_once('-').unwrap_or((word, ""));
    let cipher = cipher_word(cipher);
    match hash {
        "" => cipher,
        "null" => {
            tunnel.alone = Alone::Used("a proposal has null for the authentication");
            cipher
        }
        hash => format!("{cipher}-{hash}"),
    }
}

/// `config vpn ipsec phase1-interface` and `phase2-interface`, and the same
/// for tunnels by policy.
fn phase(entry: &Entry<'_>, for_ike: bool, rel: &str, out: &mut Found) {
    let mut tunnel = Tunnel {
        for_ike,
        line: entry.line,
        context: format!(
            "FortiGate phase {}, line {}",
            if for_ike { 1 } else { 2 },
            entry.line
        ),
        ..Tunnel::default()
    };
    if for_ike {
        match entry.get("ike-version") {
            Some((_, "1")) => tunnel.version = Some("1"),
            Some((_, "2")) => tunnel.version = Some("2"),
            Some(_) => tunnel.note("ike.version.notRecognised", UNKNOWN),
            None => tunnel.note("ike.version", DEFAULT),
        }
        match entry.get("authmethod") {
            Some((_, "psk")) => tunnel.authentication.push("psk".to_string()),
            Some((_, "signature")) => tunnel.authentication.push("signature".to_string()),
            _ => {}
        }
        if entry.is("mode", "aggressive") {
            tunnel.note("ike.mode", "aggressive");
        }
    }
    for (line, word) in entry.all("proposal") {
        let word = proposal(word, &mut tunnel);
        tunnel.values.push((line, word));
    }
    // Phase 2 without a key exchange of its own names no group.
    if !for_ike && entry.is("pfs", "disable") {
        tunnel.note("ipsec.pfs", "off");
    } else if entry.get("dhgrp").is_none() {
        tunnel.note("ipsec.keyExchange", DEFAULT);
    } else {
        // Key exchanges that are added to the first one (RFC 9370), each by
        // its number in the registry.
        let mut added = String::new();
        for n in 1..=7 {
            let name = format!("addke{n}");
            for (_, number) in entry.all(&name).filter(|(_, number)| *number != "0") {
                let word = match number {
                    "35" => "mlkem512",
                    "36" => "mlkem768",
                    "37" => "mlkem1024",
                    _ => "unknown",
                };
                added = format!("{added}-ke{n}_{word}");
            }
        }
        for (line, number) in entry.all("dhgrp") {
            let word = format!("{}{added}", group_word(number));
            tunnel.groups.push((line, word));
        }
    }
    tunnel.emit(rel, out);
}

/// Keys that the administrator typed in, for a tunnel without IKE.
fn manual_keys(entry: &Entry<'_>, rel: &str, out: &mut Found) {
    let mut tunnel = Tunnel {
        line: entry.line,
        context: format!("FortiGate manual keys, line {}", entry.line),
        ..Tunnel::default()
    };
    tunnel.note("ipsec.keys", "typed in, and not from IKE");
    for name in ["encryption", "enc-alg", "authentication", "auth-alg"] {
        if let Some((line, word)) = entry.get(name) {
            if word != "null" || name.starts_with("enc") {
                tunnel.values.push((line, cipher_word(word)));
            } else {
                tunnel.alone = Alone::Used("null is set for the authentication");
            }
        }
    }
    tunnel.emit(rel, out);
}

/// The settings of TLS in one place, under the names that FortiOS has had
/// for them.
fn tls(entry: &Entry<'_>, place: &str, rel: &str, out: &mut Found) {
    let context = format!("{place}, line {}", entry.line);
    let mut policy = Policy::new(PRODUCT, &context, entry.line);
    let mut used = false;
    let mut excluded: Vec<&str> = Vec::new();
    for (line, name, values) in entry.in_order() {
        let value = values.first().map_or("", |(_, value)| *value);
        match name {
            "ssl-min-proto-ver"
            | "ssl-min-proto-version"
            | "ssl-min-version"
            | "min-allowed-ssl-version" => match version(value) {
                Some(version) => policy.at_least(version),
                None if value == "default" => continue,
                None => policy.note("tls.minVersion.notRecognised", UNKNOWN),
            },
            "ssl-max-proto-ver" | "ssl-max-version" => match version(value) {
                Some(version) => policy.at_most(version),
                None if value == "default" => continue,
                None => policy.note("tls.maxVersion.notRecognised", UNKNOWN),
            },
            "sslv2" | "sslv3" | "tlsv1-0" | "tlsv1-1" | "tlsv1-2" | "tlsv1-3" => {
                match version(name) {
                    Some(version) if value == "enable" => policy.also(version),
                    Some(version) => policy.without(version),
                    None => continue,
                }
            }
            "admin-https-ssl-versions" => {
                for (_, value) in values {
                    match version(value) {
                        Some(version) => policy.version(version),
                        None => policy.note("tls.versions.notRecognised", UNKNOWN),
                    }
                }
            }
            "ciphersuite" | "admin-https-ssl-ciphersuites" => {
                let names: Vec<&str> = values.iter().map(|(_, name)| *name).collect();
                policy.suites13(line, &names.join(":").replace('-', "_"));
            }
            // What may not be used with TLS 1.2 and earlier.
            "banned-cipher" | "admin-https-ssl-banned-ciphers" => {
                for (_, word) in values {
                    let word = word.to_ascii_uppercase();
                    match BANNED.iter().find(|known| **known == word) {
                        Some(known) => excluded.push(known),
                        None => policy.note("tls.cipherSuites.notRecognised", UNKNOWN),
                    }
                }
            }
            // Without them, each session has a key exchange of its own.
            "ssl-static-key-ciphers" if value == "disable" => {
                excluded.push("static key exchange");
            }
            "ssl-pfs" => match value {
                "require" => policy.note("tls.forwardSecrecy", "required"),
                "deny" => policy.note("tls.forwardSecrecy", "off"),
                "allow" => {
                    // What it is without a setting, and no entry of its own.
                    policy.note("tls.forwardSecrecy", "not required");
                    continue;
                }
                _ => continue,
            },
            "cipher" if value.to_ascii_uppercase().starts_with("TLS-") => {
                policy.suite(line, &value.replace('-', "_"));
            }
            "algorithm" | "ssl-algorithm" | "enc-algorithm" => match value {
                "low" => {
                    policy.note("tls.strength", "low: every algorithm");
                    policy.note("tls.permits.weak", "algorithm low");
                }
                "medium" => policy.note("tls.strength", "medium and high"),
                "high" => policy.note("tls.strength", "high"),
                _ => continue,
            },
            "dh-params" | "ssl-dh-bits" => match value.parse::<u32>() {
                Ok(bits) if (512..=16_384).contains(&bits) => {
                    let spec = AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
                    policy.uses(line, "keyExchange", spec);
                }
                _ => policy.note("tls.dhParameters.notRecognised", UNKNOWN),
            },
            "strong-crypto" if value == "disable" => {
                policy.note("tls.permits.weak", "strong-crypto disable");
            }
            _ => continue,
        }
        used = true;
    }
    for (line, name) in &entry.suites {
        if name.to_ascii_uppercase().starts_with("TLS-") {
            policy.suite(*line, &name.replace('-', "_"));
            used = true;
        }
    }
    if !excluded.is_empty() {
        excluded.dedup();
        policy.note("tls.cipherList.excluded", excluded.join(" | "));
        let named = ["ciphersuite", "admin-https-ssl-ciphersuites", "cipher"];
        if entry.suites.is_empty() && !named.iter().any(|name| entry.set.contains_key(name)) {
            policy.note(
                "tls.cipherSuites.source",
                "chosen by the firewall, without what this file excludes",
            );
        }
    }
    if used {
        policy.emit(rel, out);
    }
}

/// `config system global`: the pages for the administrator, and what the
/// firewall connects to by itself.
fn global(entry: &Entry<'_>, rel: &str, out: &mut Found) {
    let own = |name: &str| name == "ssl-min-proto-version";
    for (mine, place) in [(false, "administration"), (true, "a connection of its own")] {
        let part = Entry {
            root: entry.root,
            place: Rc::clone(&entry.place),
            around: entry.around,
            line: entry.line,
            edit: entry.edit,
            set: entry
                .set
                .iter()
                .filter(|(name, _)| own(name) == mine)
                .map(|(name, values)| (*name, values.clone()))
                .collect(),
            suites: Vec::new(),
            gone: false,
            purged: 0,
        };
        tls(&part, place, rel, out);
    }
}

/// The settings of SSH in `config system global`.
fn ssh(entry: &Entry<'_>, rel: &str, out: &mut Found) {
    let mut s = Setting::new("FortiGate SSH", ProtocolType::Ssh, entry.line);
    let mut used = false;
    for (name, kind) in [
        ("ssh-enc-algo", "cipher"),
        ("ssh-mac-algo", "mac"),
        ("ssh-kex-algo", "kex"),
        ("ssh-hostkey-algo", "key"),
    ] {
        for (line, word) in entry.all(name) {
            used = true;
            ssh_words(&mut s, line, kind, [word]);
        }
    }
    if entry.is("admin-ssh-v1", "enable") {
        used = true;
        s.note("protocol.weakVersion", "SSH protocol 1 is configured");
    }
    if let Some((line, "enable")) = entry.get("ssh-hmac-md5") {
        used = true;
        ssh_words(&mut s, line, "mac", ["hmac-md5"]);
    }
    if entry.is("ssh-cbc-cipher", "enable") {
        used = true;
        s.note("ssh.cbcCiphers", "on");
    }
    if used {
        s.emit(rel, out);
    }
}

/// The stored password of an administrator: `ENC AK1...` holds SHA-1 over a
/// salt and the password, `ENC SH2...` SHA-256. A later form is said to be
/// not read.
fn password(entry: &Entry<'_>, hashes: &mut Hashes, out: &mut Found) {
    let line = entry.get("password").map_or(entry.line, |(line, _)| line);
    let values: Vec<&str> = entry.all("password").map(|(_, word)| word).collect();
    match values.as_slice() {
        ["ENC", hash] if hash.starts_with("AK1") => hashes.one_pass(
            line,
            "fortios-sha1",
            "FortiOS, SHA-1",
            HashAlg::Sha1.spec(),
            hash,
        ),
        ["ENC", hash] if hash.starts_with("SH2") => hashes.one_pass(
            line,
            "fortios-sha256",
            "FortiOS, SHA-256",
            HashAlg::Sha256.spec(),
            hash,
        ),
        ["ENC", _] => out.partly_read = true,
        _ => {}
    }
}

/// Authentication of routing messages with MD5.
fn routing(entry: &Entry<'_>, rel: &str, out: &mut Found) {
    for (line, name, values) in entry.in_order() {
        let md5 = match name {
            "authentication" | "auth-mode" | "auth-mode-l1" | "auth-mode-l2" => {
                matches!(values.first(), Some((_, "md5" | "message-digest")))
            }
            // The option of TCP for BGP is MD5 and nothing else.
            "password" => matches!(entry.place.first(), Some(&("neighbor" | "neighbor-group"))),
            _ => false,
        };
        if md5 {
            routing_md5("FortiGate routing", line, rel, out);
        }
    }
}

/// `config wireless-controller vap`.
fn wifi(entry: &Entry<'_>, rel: &str, out: &mut Found) {
    let mut s = Setting::new("FortiGate Wi-Fi", ProtocolType::Wpa, entry.line);
    let Some((line, security)) = entry.get("security") else {
        return;
    };
    let rc4 = || AlgorithmSpec::new(Family::Rc4);
    let versions = match security {
        "open" | "captive-portal" => {
            s.note("wifi.versions", "none: an open network");
            s.emit(rel, out);
            return;
        }
        "wep64" | "wep128" => {
            s.note("wifi.wep", "configured");
            s.note("protocol.weakVersion", "WEP is configured");
            s.algorithm(line, "encryption", rc4());
            s.emit(rel, out);
            return;
        }
        word if word.starts_with("wpa-only") => "WPA",
        word if word.starts_with("wpa-") => "WPA WPA2",
        word if word.starts_with("wpa2-") => "WPA2",
        "wpa3-sae-transition" => "WPA2 WPA3",
        word if word.starts_with("wpa3-") || word == "owe" => "WPA3",
        _ => {
            s.unknown("wifi.versions.notRecognised");
            s.emit(rel, out);
            return;
        }
    };
    s.note("wifi.versions", versions);
    if versions.starts_with("WPA ") || versions == "WPA" {
        s.note(
            "protocol.weakVersion",
            "the original WPA protocol is configured",
        );
    }
    let aes = AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Ccm);
    match entry.get("encrypt") {
        None => s.note("wifi.pairwise", DEFAULT),
        Some((line, "TKIP")) => s.algorithm(line, "encryption", rc4()),
        Some((line, "AES")) => s.algorithm(line, "encryption", aes),
        Some((line, "TKIP-AES")) => {
            s.algorithm(line, "encryption", rc4());
            s.algorithm(line, "encryption", aes);
        }
        Some(_) => s.unknown("wifi.cipher.notRecognised"),
    }
    s.emit(rel, out);
}
