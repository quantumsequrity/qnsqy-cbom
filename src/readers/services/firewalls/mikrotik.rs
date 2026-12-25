//! MikroTik RouterOS: the commands of an export (`.rsc`). The names are those
//! of the "RouterOS Manual", command reference.
use super::{
    cipher_word, community, network, routing_md5, ssh_words, AlgorithmSpec, Family, Found, Policy,
    ProtocolType, Setting, SnmpUser, Tunnel, Version, DEFAULT, UNKNOWN,
};
use crate::model::Mode;
use crate::readers::ipsec::Alone;
use crate::readers::tlsconf::openvpn::protects_itself;
use std::borrow::Cow;
use std::collections::HashMap;

const PRODUCT: &str = "MikroTik RouterOS";

/// The most items that commands for a whole menu may change.
const MAX_CHANGES: usize = 1_000_000;

/// One item of a menu, or a menu that has none: what all commands for it set.
struct Item<'a> {
    line: u32,
    /// The number of its menu
    menu: usize,
    /// How the commands name it, such as the name of a service
    name: &'a str,
    /// The settings, each with its line. The last one counts.
    set: Vec<(u32, &'a str, &'a str)>,
    gone: bool,
}

impl<'a> Item<'a> {
    fn find(&self, name: &str) -> Option<(u32, &'a str)> {
        let (line, _, value) = self.set.iter().rev().find(|(_, own, _)| *own == name)?;
        Some((*line, *value))
    }

    fn get(&self, name: &str) -> Option<&'a str> {
        self.find(name).map(|(_, value)| value)
    }

    /// The line of a setting.
    fn at(&self, name: &str) -> u32 {
        self.find(name).map_or(self.line, |(line, _)| line)
    }

    fn is(&self, name: &str, value: &str) -> bool {
        self.get(name) == Some(value)
    }

    /// The parts of a list with commas.
    fn list(&self, name: &str) -> impl Iterator<Item = &'a str> {
        self.get(name)
            .unwrap_or("")
            .split(',')
            .filter(|part| !part.is_empty())
    }

    /// The version of TLS that a service accepts.
    fn versions(&self, policy: &mut Policy) {
        match self.get("tls-version") {
            None => {}
            Some("any") => {
                for version in [Version::Tls10, Version::Tls11, Version::Tls12] {
                    policy.version(version);
                }
            }
            Some("only-1.2") => policy.version(Version::Tls12),
            Some("only-1.3") => policy.version(Version::Tls13),
            Some("min-1.2") => policy.at_least(Version::Tls12),
            Some("min-1.3") => policy.at_least(Version::Tls13),
            Some(_) => policy.note("tls.versions.notRecognised", UNKNOWN),
        }
    }
}

/// The commands of an export, with a line that ends in a backslash joined to
/// the next one.
fn joined<'a>(text: &'a str, out: &mut Found) -> Vec<(u32, Cow<'a, str>)> {
    let mut all: Vec<(u32, Cow<'a, str>)> = Vec::new();
    let mut open = false;
    for (n, line) in (1_u32..).zip(text.lines()) {
        let line = line.trim();
        let (part, goes_on) = line
            .strip_suffix('\\')
            .map_or((line, false), |part| (part, true));
        match all.last_mut().filter(|_| open) {
            Some((_, whole)) => {
                // A line may break behind the menu, in front of the command.
                // Everywhere else it breaks inside a word too, and nothing
                // comes in between.
                let first = part.split_ascii_whitespace().next();
                if first.is_some_and(is_verb) && whole.starts_with('/') && !whole.ends_with(' ') {
                    whole.to_mut().push(' ');
                }
                whole.to_mut().push_str(part);
            }
            None => all.push((n, Cow::Borrowed(part))),
        }
        open = goes_on && !line.starts_with('#');
    }
    // The file ends inside a command: what it says is not known.
    if open {
        out.partly_read = true;
        all.pop();
    }
    all
}

/// The words with which a command begins, behind its menu.
fn is_verb(word: &str) -> bool {
    matches!(
        word,
        "add" | "set" | "remove" | "print" | "enable" | "disable"
    )
}

/// The words of a command. What stands in square brackets picks the item that
/// is meant (`[ find default=yes ]`), and is no setting: it comes apart. `None`
/// for a text in quotes that does not end.
fn words(line: &str) -> Option<(Vec<&str>, Option<&str>)> {
    let mut picked = None;
    let mut bracket = None;
    let mut found = Vec::new();
    let mut at = 0;
    let mut start = None;
    let (mut quoted, mut escaped, mut depth) = (false, false, 0_u32);
    for (index, c) in line.char_indices() {
        at = index + c.len_utf8();
        if quoted {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => quoted = false,
                _ => {}
            }
            continue;
        }
        match c {
            '[' => {
                if depth == 0 && start.is_none() {
                    bracket = Some(at);
                }
                depth += 1;
            }
            ']' => {
                depth = depth.saturating_sub(1);
                if depth == 0 {
                    let inside = bracket.take().and_then(|from| line.get(from..index));
                    picked = picked.or(inside);
                }
                start = None;
                continue;
            }
            '"' => quoted = true,
            _ => {}
        }
        if c.is_whitespace() {
            if let Some(start) = start.take() {
                found.push(line.get(start..index)?);
            }
        } else if depth == 0 && start.is_none() {
            start = Some(index);
        }
    }
    if quoted {
        return None;
    }
    if let Some(start) = start {
        found.push(line.get(start..at)?);
    }
    Some((found, picked))
}

/// Which items a command is for.
enum Pick<'a> {
    /// Those with these names
    Names(Vec<&'a str>),
    /// All of the menu
    All,
    /// Those with some property, which is not worked out
    Some,
}

/// The name under which the item that is there from the start is kept.
const FIRST: &str = "[ find default=yes ]";

/// What `[ find ... ]` picks.
fn picked(text: &str) -> Pick<'_> {
    let Some((_, rest)) = text.split_once("find") else {
        return Pick::Some;
    };
    let rest = rest.trim();
    let rest = rest.strip_prefix("where ").unwrap_or(rest).trim();
    let name = rest.strip_prefix("name=").filter(|name| {
        let inside = name.strip_prefix('"').and_then(|n| n.strip_suffix('"'));
        inside.map_or(!name.contains([' ', '"', '$', '(']), |n| !n.contains('"'))
    });
    match (rest, name) {
        ("", _) => Pick::All,
        ("default=yes" | "default", _) => Pick::Names(vec![FIRST]),
        (_, Some(name)) => Pick::Names(vec![name.trim_matches('"')]),
        _ => Pick::Some,
    }
}

/// The menus that are read. The others are passed over.
fn is_read(menu: &str) -> bool {
    matches!(
        menu,
        "ip ipsec profile"
            | "ip ipsec peer profile"
            | "ip ipsec peer"
            | "ip ipsec proposal"
            | "interface ovpn-server server"
            | "interface ovpn-client"
            | "interface sstp-server server"
            | "interface sstp-client"
            | "interface pptp-server server"
            | "interface pptp-client"
            | "interface l2tp-server server"
            | "interface l2tp-client"
            | "interface wireless security-profiles"
            | "ip service"
            | "ip ssh"
            | "snmp community"
    ) || menu.starts_with("routing ")
}

#[derive(Default)]
struct Items<'a> {
    all: Vec<Item<'a>>,
    menus: Vec<String>,
    numbers: HashMap<String, usize>,
    /// The number of an item by its menu and its name
    index: HashMap<(usize, &'a str), usize>,
    changes: usize,
    /// A command was not followed
    cut: bool,
}

impl<'a> Items<'a> {
    fn menu(&mut self, name: String) -> usize {
        if let Some(number) = self.numbers.get(&name) {
            return *number;
        }
        let number = self.menus.len();
        self.menus.push(name.clone());
        self.numbers.insert(name, number);
        number
    }

    fn add(&mut self, line: u32, menu: usize, name: &'a str, set: Vec<(u32, &'a str, &'a str)>) {
        self.all.push(Item {
            line,
            menu,
            name,
            set,
            gone: false,
        });
    }

    /// One command, with the words behind it.
    fn command(
        &mut self,
        line: u32,
        menu: usize,
        verb: &str,
        words: &[&'a str],
        picked: Option<Pick<'a>>,
    ) {
        let mut set: Vec<(u32, &'a str, &'a str)> = Vec::new();
        let mut named: Option<&'a str> = None;
        for word in words {
            match word.split_once('=') {
                Some(("numbers", value)) if verb != "add" => named = Some(value),
                Some((name, value)) => set.push((line, name, value.trim_matches('"'))),
                // `!pfs-group` takes a setting back.
                None if word.starts_with('!') => {}
                None => named = named.or(Some(*word)),
            }
        }
        if verb == "add" {
            let name = set.iter().rev().find(|(_, own, _)| *own == "name");
            let name = name.map_or("", |(_, _, name)| *name);
            if !name.is_empty() {
                self.index.insert((menu, name), self.all.len());
            }
            self.add(line, menu, name, set);
            return;
        }
        match verb {
            "enable" => set.push((line, "disabled", "no")),
            "disable" => set.push((line, "disabled", "yes")),
            _ => {}
        }
        let service = self
            .menus
            .get(menu)
            .is_some_and(|menu| menu == "ip service");
        let pick = picked.unwrap_or_else(|| {
            Pick::Names(named.map_or(vec![""], |names| {
                let names = names.split(',');
                names.map(|name| name.trim_matches('"')).collect()
            }))
        });
        let names = match pick {
            Pick::Names(names) => names,
            Pick::All => {
                self.changes = self.changes.saturating_add(self.all.len());
                if self.changes > MAX_CHANGES {
                    self.cut = true;
                    return;
                }
                for item in self.all.iter_mut().filter(|item| item.menu == menu) {
                    item.gone |= verb == "remove";
                    item.set.extend(set.iter().copied());
                }
                return;
            }
            Pick::Some => {
                if verb == "set" {
                    self.add(line, menu, "", set);
                } else {
                    self.not_followed(menu);
                }
                return;
            }
        };
        for name in names {
            let known = self.index.get(&(menu, name)).copied();
            match known
                .and_then(|at| self.all.get_mut(at))
                .filter(|item| !item.gone)
            {
                Some(item) if verb == "remove" => item.gone = true,
                Some(item) => {
                    for word in words {
                        if let Some(name) = word.strip_prefix('!') {
                            item.set.retain(|(_, own, _)| *own != name);
                        }
                    }
                    item.set.extend(set.iter().copied());
                }
                None if verb == "set" || (service && verb != "remove") => {
                    self.index.insert((menu, name), self.all.len());
                    self.add(line, menu, name, set.clone());
                }
                // A number stands for the place in a list that the file does
                // not hold.
                None if name.bytes().all(|b| b.is_ascii_digit()) => self.not_followed(menu),
                None => {}
            }
            // From here on it has another name.
            let new = set.iter().rev().find(|(_, own, _)| *own == "name");
            if let (Some((_, _, new)), Some(at)) = (new, self.index.get(&(menu, name)).copied()) {
                self.index.insert((menu, new), at);
            }
        }
    }

    /// A command that takes back or switches some items of a menu.
    fn not_followed(&mut self, menu: usize) {
        self.cut = self.cut || self.all.iter().any(|item| item.menu == menu && !item.gone);
    }
}

pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let commands = joined(text, out);
    let mut items = Items::default();
    let mut menu = None;
    for (n, line) in &commands {
        let line = line.as_ref();
        if line.starts_with('#') && line.contains(" by RouterOS ") {
            // The export of another device: nothing in it changes this one.
            items.index.clear();
        }
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((found, bracket)) = words(line) else {
            out.partly_read = true;
            continue;
        };
        // The menu stands in a line of its own, or in front of the command.
        let verb = found.iter().position(|word| is_verb(word));
        let (path, rest) = found
            .split_at_checked(verb.unwrap_or(found.len()))
            .unwrap_or((&found, &[]));
        if path.first().is_some_and(|word| word.starts_with('/')) {
            let path = path.join(" ").replacen('/', "", 1).replace('/', " ");
            menu = is_read(&path).then(|| items.menu(path));
        }
        let (Some(menu), [verb, rest @ ..]) = (menu, rest) else {
            continue;
        };
        if *verb != "print" {
            items.command(*n, menu, verb, rest, bracket.map(picked));
        }
    }
    out.partly_read |= items.cut;
    for item in &items.all {
        if !item.gone && !item.is("disabled", "yes") {
            let menu = items.menus.get(item.menu).map_or("", String::as_str);
            let before = out.assets.len();
            settings(item, menu, rel, out);
            let off = menu.ends_with("-server server") && !item.is("enabled", "yes");
            if !off || out.assets.len() > before {
                continue;
            }
        }
        // A command may go on over several lines.
        for line in item.set.iter().map(|(line, ..)| *line).chain([item.line]) {
            let next = commands.partition_point(|(n, _)| *n <= line);
            let last = commands
                .get(next)
                .map_or(u32::MAX, |(n, _)| n.saturating_sub(1));
            out.off_lines.push((line, last.max(line)));
        }
    }
}

fn settings(command: &Item<'_>, menu: &str, rel: &str, out: &mut Found) {
    // A server is off until it is switched on.
    let on = command.is("enabled", "yes");
    match menu {
        "ip ipsec profile" | "ip ipsec peer profile" => first_phase(command, true, rel, out),
        "ip ipsec peer" => first_phase(command, false, rel, out),
        "ip ipsec proposal" => second_phase(command, rel, out),
        "interface ovpn-server server" if on => openvpn(command, "OpenVPN server", rel, out),
        "interface ovpn-client" => openvpn(command, "OpenVPN client", rel, out),
        "interface sstp-server server" if on => sstp(command, "SSTP server", rel, out),
        "interface sstp-client" => sstp(command, "SSTP client", rel, out),
        "interface pptp-server server" if on => pptp(command, rel, out),
        "interface pptp-client" => pptp(command, rel, out),
        "interface l2tp-server server" if on => l2tp(command, rel, out),
        "interface l2tp-client" => l2tp(command, rel, out),
        "interface wireless security-profiles" => wifi(command, rel, out),
        "ip service" => service(command, rel, out),
        "ip ssh" => ssh(command, rel, out),
        "snmp community" => snmp(command, rel, out),
        menu if menu.starts_with("routing ") => {
            let md5 = ["authentication", "auth"]
                .into_iter()
                .find(|name| command.is(name, "md5"));
            let key = Some("tcp-md5-key")
                .filter(|name| menu.contains("bgp") && command.get(name).is_some());
            if let Some(name) = md5.or(key) {
                routing_md5("MikroTik routing", command.at(name), rel, out);
            }
        }
        _ => {}
    }
}

/// The settings for IKE itself: in a profile, and before version 6.43 with
/// the peer. A peer of a later version says only which version of IKE it is.
fn first_phase(command: &Item<'_>, profile: bool, rel: &str, out: &mut Found) {
    let line = command.line;
    let mode = command.get("exchange-mode");
    let names = [
        "enc-algorithm",
        "hash-algorithm",
        "prf-algorithm",
        "dh-group",
    ];
    let sets = names.iter().any(|name| command.get(name).is_some());
    if !profile && !sets {
        let mut s = Setting::new("MikroTik IKE peer", ProtocolType::Ike, line);
        match mode {
            None => s.note("ike.version", DEFAULT),
            Some("ike2") => s.version("2"),
            Some(_) => {
                s.version("1");
                s.note("protocol.weakVersion", "IKEv1 is configured");
            }
        }
        s.emit(rel, out);
        return;
    }
    let mut tunnel = Tunnel {
        for_ike: true,
        lists: true,
        line,
        context: format!("MikroTik IKE, line {line}"),
        ..Tunnel::default()
    };
    if !profile {
        match mode {
            Some("ike2") => tunnel.version = Some("2"),
            Some(_) => tunnel.version = Some("1"),
            None => tunnel.note("ike.version", DEFAULT),
        }
    }
    for name in ["enc-algorithm", "hash-algorithm"] {
        let at = command.at(name);
        let words = command.list(name).map(|word| (at, cipher_word(word)));
        tunnel.values.extend(words);
    }
    for word in command.list("prf-algorithm").filter(|word| *word != "auto") {
        let at = command.at("prf-algorithm");
        tunnel.values.push((at, format!("prf{word}")));
    }
    for word in command.list("dh-group") {
        tunnel
            .groups
            .push((command.at("dh-group"), word.to_string()));
    }
    if tunnel.groups.is_empty() {
        tunnel.note("ipsec.keyExchange", DEFAULT);
    }
    tunnel.emit(rel, out);
}

fn second_phase(command: &Item<'_>, rel: &str, out: &mut Found) {
    let line = command.line;
    let mut tunnel = Tunnel {
        lists: true,
        line,
        context: format!("MikroTik IPsec proposal, line {line}"),
        ..Tunnel::default()
    };
    for word in command.list("auth-algorithms") {
        // Beside a cipher that protects against changes, `null` is right. The
        // ciphers of the default are AES-CBC (manual, "Proposals").
        if word == "null" {
            tunnel.alone = Alone::Used("auth-algorithms allows null");
            if command.get("enc-algorithms").is_none() {
                tunnel.note(
                    network::NO_INTEGRITY,
                    "auth-algorithms allows null, and AES-CBC, the default of enc-algorithms, \
                     does not protect the data itself",
                );
            }
        } else {
            let at = command.at("auth-algorithms");
            tunnel.values.push((at, cipher_word(word)));
        }
    }
    for word in command.list("enc-algorithms") {
        tunnel
            .values
            .push((command.at("enc-algorithms"), cipher_word(word)));
    }
    match command.get("pfs-group") {
        Some("none") => tunnel.note("ipsec.pfs", "off"),
        Some(word) => {
            let at = command.at("pfs-group");
            tunnel.groups.push((at, word.to_string()));
        }
        None => tunnel.note("ipsec.keyExchange", DEFAULT),
    }
    tunnel.emit(rel, out);
}

fn openvpn(command: &Item<'_>, place: &str, rel: &str, out: &mut Found) {
    let line = command.line;
    let mut policy = Policy::new(PRODUCT, &format!("{place}, line {line}"), line);
    command.versions(&mut policy);
    // The first cipher that does not protect the data against changes itself.
    let mut needs_a_mac = None;
    for word in command.list("cipher") {
        match word {
            "null" => {
                policy.note("protocol.noEncryption", "a tunnel may have no cipher");
                needs_a_mac = needs_a_mac.or(Some("a tunnel without a cipher"));
            }
            word => match tunnel_cipher(word) {
                Some(spec) => {
                    if !protects_itself(word) {
                        needs_a_mac = needs_a_mac.or(Some(word));
                    }
                    policy.uses(command.at("cipher"), "encryption", spec);
                }
                None => policy.note("openvpn.cipher.notRecognised", UNKNOWN),
            },
        }
    }
    for word in command.list("auth") {
        if word == "null" {
            policy.note("openvpn.digest", "null is allowed");
            if let Some(cipher) = needs_a_mac {
                policy.note(
                    "protocol.noIntegrity",
                    format!("auth allows null, and {cipher} does not protect the data itself"),
                );
            }
            continue;
        }
        match network::digest(word) {
            Some(hash) => {
                let spec = AlgorithmSpec::new(Family::Hmac).with_digest(hash);
                policy.uses(command.at("auth"), "mac", spec);
            }
            None => policy.note("openvpn.digest.notRecognised", UNKNOWN),
        }
    }
    for (name, property) in [("cipher", "openvpn.ciphers"), ("auth", "openvpn.digest")] {
        if command.get(name).is_none() {
            policy.note(property, DEFAULT);
        }
    }
    policy.emit(rel, out);
}

/// `blowfish128`, `aes256`, `aes256-cbc`, `aes256-gcm`.
fn tunnel_cipher(word: &str) -> Option<AlgorithmSpec> {
    if word == "blowfish128" {
        let spec = AlgorithmSpec::new(Family::Blowfish).bits(128);
        return Some(spec.mode(Mode::Cbc));
    }
    let (size, mode) = word.split_once('-').unwrap_or((word, "cbc"));
    let bits = match size {
        "aes128" => 128,
        "aes192" => 192,
        "aes256" => 256,
        _ => return None,
    };
    let mode = match mode {
        "cbc" => Mode::Cbc,
        "gcm" => Mode::Gcm,
        _ => return None,
    };
    Some(AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode))
}

fn sstp(command: &Item<'_>, place: &str, rel: &str, out: &mut Found) {
    let line = command.line;
    let mut policy = Policy::new(PRODUCT, &format!("{place}, line {line}"), line);
    command.versions(&mut policy);
    for word in command.list("ciphers") {
        let line = command.at("ciphers");
        match word {
            "aes256-sha" => policy.suite(line, "AES256-SHA"),
            "aes256-gcm-sha384" => policy.suite(line, "AES256-GCM-SHA384"),
            _ => policy.note("tls.cipherSuites.notRecognised", UNKNOWN),
        }
    }
    if command.is("pfs", "no") {
        policy.note("tls.forwardSecrecy", "off");
    }
    if command.get("tls-version").is_none() {
        policy.note("tls.versions", DEFAULT);
    }
    policy.emit(rel, out);
}

/// The only encryption that PPTP has is MPPE, which is RC4 (RFC 3078). It
/// takes its key from MS-CHAP.
fn pptp(command: &Item<'_>, rel: &str, out: &mut Found) {
    let mut s = Setting::new("MikroTik PPTP", ProtocolType::Other, command.line);
    s.note("pptp.encryption", "MPPE (RC4), or none");
    s.algorithm(command.line, "encryption", AlgorithmSpec::new(Family::Rc4));
    s.emit(rel, out);
}

/// L2TP has no encryption of its own: `use-ipsec` puts IPsec under it.
fn l2tp(command: &Item<'_>, rel: &str, out: &mut Found) {
    let mut s = Setting::new("MikroTik L2TP", ProtocolType::Other, command.line);
    match command.get("use-ipsec") {
        None => s.note("l2tp.ipsec", DEFAULT),
        Some("required") => s.note("l2tp.ipsec", "required"),
        Some("yes") => s.note("l2tp.ipsec", "on, and not required"),
        Some("no") => {
            s.note("l2tp.ipsec", "off");
            s.note(
                "protocol.noEncryption",
                "L2TP does not request IPsec here. Separate IPsec policies may still protect it",
            );
        }
        Some(_) => s.unknown("l2tp.ipsec.notRecognised"),
    }
    s.emit(rel, out);
}

fn wifi(command: &Item<'_>, rel: &str, out: &mut Found) {
    let line = command.line;
    let mut s = Setting::new("MikroTik Wi-Fi", ProtocolType::Wpa, line);
    let rc4 = || AlgorithmSpec::new(Family::Rc4);
    match command.get("mode") {
        Some("static-keys-required" | "static-keys-optional") => {
            s.note("wifi.wep", "configured");
            s.note("protocol.weakVersion", "WEP is configured");
            s.algorithm(command.at("mode"), "encryption", rc4());
            s.emit(rel, out);
            return;
        }
        Some("dynamic-keys") => {}
        // Without a mode, a profile has no encryption, and its other
        // settings count for nothing.
        _ => return,
    }
    let types: Vec<&str> = command.list("authentication-types").collect();
    let old = types.iter().any(|word| word.starts_with("wpa-"));
    let new = types.iter().any(|word| word.starts_with("wpa2-"));
    let versions = [(old, "WPA"), (new, "WPA2")];
    let versions: Vec<&str> = versions.iter().filter(|v| v.0).map(|v| v.1).collect();
    if versions.is_empty() {
        s.note("wifi.versions", DEFAULT);
    } else {
        s.note("wifi.versions", versions.join(" "));
    }
    if old {
        s.note(
            "protocol.weakVersion",
            "the original WPA protocol is configured",
        );
    }
    for (name, property) in [
        ("unicast-ciphers", "wifi.pairwise"),
        ("group-ciphers", "wifi.group"),
    ] {
        if command.get(name).is_none() {
            s.note(property, DEFAULT);
        }
        for word in command.list(name) {
            let line = command.at(name);
            match word {
                "tkip" => s.algorithm(line, "encryption", rc4()),
                "aes-ccm" => {
                    let spec = AlgorithmSpec::new(Family::Aes).bits(128);
                    s.algorithm(line, "encryption", spec.mode(Mode::Ccm));
                }
                _ => s.unknown("wifi.cipher.notRecognised"),
            }
        }
    }
    s.emit(rel, out);
}

/// `/ip service`: the pages and the interface for programs over TLS.
fn service(command: &Item<'_>, rel: &str, out: &mut Found) {
    let place = match command.name {
        // This one is off until `disabled=no`.
        "www-ssl" if command.is("disabled", "no") => "www-ssl service",
        "api-ssl" => "api-ssl service",
        _ => return,
    };
    let line = command.line;
    let mut policy = Policy::new(PRODUCT, &format!("{place}, line {line}"), line);
    command.versions(&mut policy);
    if command.get("tls-version").is_none() {
        policy.note("tls.versions", DEFAULT);
    }
    policy.emit(rel, out);
}

fn ssh(command: &Item<'_>, rel: &str, out: &mut Found) {
    let line = command.line;
    let mut s = Setting::new("MikroTik SSH", ProtocolType::Ssh, line);
    match command.get("strong-crypto") {
        Some("yes") => s.note("ssh.strongCrypto", "on"),
        Some("no") => s.note("ssh.strongCrypto", "off"),
        _ => s.note("ssh.strongCrypto", DEFAULT),
    }
    if command.is("allow-none-crypto", "yes") {
        s.note("protocol.noEncryption", "SSH may run without a cipher");
    }
    for word in command.list("ciphers") {
        let line = command.at("ciphers");
        let aes = |mode| AlgorithmSpec::new(Family::Aes).mode(mode);
        match word {
            "auto" => s.note("ssh.ciphers", DEFAULT),
            "null" => s.note("protocol.noEncryption", "SSH may run without a cipher"),
            "aes-gcm" => s.algorithm(line, "encryption", aes(Mode::Gcm)),
            "aes-ctr" => s.algorithm(line, "encryption", aes(Mode::Ctr)),
            "aes-cbc" => s.algorithm(line, "encryption", aes(Mode::Cbc)),
            word => ssh_words(&mut s, line, "cipher", [word]),
        }
    }
    let bits = command
        .get("host-key-size")
        .and_then(|bits| bits.parse::<u32>().ok())
        .filter(|bits| (512..=16_384).contains(bits));
    match (command.get("host-key-type"), bits) {
        (None | Some("rsa"), Some(bits)) => {
            let at = command.at("host-key-size");
            s.algorithm(at, "hostKey", AlgorithmSpec::new(Family::Rsa).bits(bits));
        }
        (Some("ed25519"), _) => {
            ssh_words(&mut s, command.at("host-key-type"), "key", ["ssh-ed25519"]);
        }
        _ => {}
    }
    s.emit(rel, out);
}

fn snmp(command: &Item<'_>, rel: &str, out: &mut Found) {
    let line = command.line;
    let level = match command.get("security") {
        Some("private") => "authPriv",
        Some("authorized") => "authNoPriv",
        // Without a level the name alone gives access, by the older versions.
        _ => {
            community("MikroTik SNMP community", line, "1, 2c", rel, out);
            return;
        }
    };
    SnmpUser {
        line,
        auth: command.find("authentication-protocol"),
        privacy: command.find("encryption-protocol"),
        level: Some(level),
    }
    .emit("MikroTik SNMPv3 community", rel, out);
}

#[cfg(test)]
#[test]
fn audit_device_23() {
    use crate::readers::{
        device_checks::{has, version},
        network::scan,
    };
    let p = "/ip ipsec profile\\\nadd name=FILLER enc-algorithm=3des hash-algorithm=md5\n";
    assert!(has(&scan("export.rsc", p), "3DES-168-CBC", 1));
    let f = scan("export.rsc", &format!("{p}disable [ find name=FILLER ]\n"));
    assert!(f.assets.iter().all(|a| a.spec().is_none()));
    let f = scan(
        "export.rsc",
        &format!("{p}disable [ find name=FILLER ]\nenable [ find name=FILLER ]\n"),
    );
    assert!(has(&f, "3DES-168-CBC", 1));
    assert!(crate::readers::device_checks::rule(
        scan(
            "export.rsc",
            "/interface l2tp-server server\nset enabled=yes use-ipsec=no\n"
        ),
        "weak/no-encryption"
    ));
    // Of two commands for the one server the last counts.
    for (first, last, open) in [("no", "required", false), ("required", "no", true)] {
        let text = format!("/interface l2tp-server server\nset enabled=yes use-ipsec={first}\nset enabled=yes use-ipsec={last}\n");
        let found = scan("export.rsc", &text);
        assert_eq!(found.assets.len(), 1, "{text}");
        let rule = crate::readers::device_checks::rule(found, "weak/no-encryption");
        assert_eq!(rule, open, "{text}");
    }
    assert!(scan("export.rsc", "/ip ipsec profile\nadd enc-algorithm=3des \\").partly_read);
    // The manual shows `www-ssl` as switched off from the start, and `api-ssl`
    // as switched on: "Services", `/ip service print`.
    for (command, on) in [
        ("api-ssl tls-version=only-1.2", true),
        ("api-ssl disabled=no tls-version=only-1.2", true),
        ("api-ssl disabled=yes tls-version=only-1.2", false),
        ("www-ssl tls-version=only-1.2", false),
        ("www-ssl disabled=no tls-version=only-1.2", true),
    ] {
        let found = scan("export.rsc", &format!("/ip service\nset {command}\n"));
        assert_eq!(version(&found, "1.2"), on, "{command}");
        assert!(!found.partly_read, "{command}");
    }
}
