//! F5 BIG-IP: `bigip.conf`, `bigip_base.conf` and the like. The names are
//! those of the "BIG-IP TMSH Reference".
use super::{
    braces, cipher_word, community, network, ssh_words, version, Ends, Found, Hashes, Policy,
    ProtocolType, Setting, SnmpUser, Statement, Tunnel, Version, DEFAULT, UNKNOWN,
};

const PRODUCT: &str = "F5 BIG-IP";

type Reader = fn(&Statement<'_>, &str, &mut Hashes, &mut Found);

/// The objects that are read, by the first words of their first line. The
/// others, with the programs of `ltm rule` among them, are passed over: they
/// hold braces that belong to no setting.
const OBJECTS: &[(&str, Reader)] = &[
    ("ltm profile client-ssl ", tls),
    ("ltm profile server-ssl ", tls),
    ("ltm monitor https ", tls),
    ("ltm cipher rule ", cipher_rule),
    ("net ipsec ike-peer ", ike_peer),
    ("net ipsec ipsec-policy ", ipsec_policy),
    ("net ipsec manual-security-association ", manual_keys),
    ("sys httpd ", httpd),
    ("sys sshd ", sshd),
    ("sys snmp ", snmp),
    ("auth user ", user),
];

pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let mut hashes = Hashes::default();
    // The object that is open: its reader, its first line and where it begins.
    let mut open: Option<(Reader, u32, usize)> = None;
    let mut at = 0;
    for (n, line) in (1_u32..).zip(text.split_inclusive('\n')) {
        let start = at;
        at += line.len();
        let line = line.trim_end();
        if open.is_none() {
            open = OBJECTS
                .iter()
                .find(|(words, _)| line.starts_with(words) && line.contains('{'))
                .map(|(_, reader)| (*reader, n, start));
        }
        // An object ends with a brace at the start of a line, or on its first.
        let Some((reader, first, start)) = open else {
            continue;
        };
        let ends =
            line == "}" || (first == n && line.matches('{').count() == line.matches('}').count());
        if !ends {
            continue;
        }
        open = None;
        let object = text.get(start..at).unwrap_or("");
        match braces::read(object, first, Ends::Line) {
            Some(statements) => {
                for statement in &statements {
                    reader(statement, rel, &mut hashes, out);
                }
            }
            None => out.partly_read = true,
        }
    }
    out.partly_read |= open.is_some();
    hashes.emit(rel, out);
}

/// The value of a setting, and its line.
fn get<'a>(object: &Statement<'a>, name: &str) -> Option<(u32, &'a str)> {
    object.child(name)?.values().first().copied()
}

/// The ciphers of a profile. BIG-IP has words of its own among them, such as
/// NATIVE and COMPAT.
fn ciphers(policy: &mut Policy, line: u32, value: &str) {
    if matches!(value, "none" | "") {
        policy.note("tls.cipherList.own", "none");
    } else {
        // '+' between selectors means intersection. It is neither a
        // suite name nor a promise that the appliance enables a suite.
        let mut rest = Vec::new();
        for word in value.split([':', ',', ' ']).filter(|s| !s.is_empty()) {
            if word.trim_start_matches(['!', '-', '+']).contains('+') {
                policy.note("tls.cipherList.own", "selector intersection, not expanded");
            } else {
                rest.push(word);
            }
        }
        if !rest.is_empty() {
            policy.cipher_list(line, &rest.join(":"));
        }
    }
}

/// `ltm profile client-ssl` for the side of the clients, `server-ssl` for
/// that of the servers, and `ltm monitor https`.
fn tls(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    if get(object, "mode").is_some_and(|(_, value)| value == "disabled") {
        return;
    }
    let place = match object.word(2) {
        "client-ssl" => "client-ssl profile",
        "server-ssl" => "server-ssl profile",
        _ => "https monitor",
    };
    let line = object.line;
    let mut policy = Policy::new(PRODUCT, &format!("{place}, line {line}"), line);
    if let Some((line, value)) = get(object, "ciphers").or_else(|| get(object, "cipherlist")) {
        ciphers(&mut policy, line, value);
    }
    if get(object, "cipher-group").is_some_and(|(_, value)| value != "none") {
        policy.note("tls.cipherGroup", "set: its rules are read apart");
    }
    versions(object, &mut policy);
    if let Some((line, name)) = get(object, "ssl-sign-hash").filter(|(_, v)| *v != "any") {
        match network::digest(name) {
            Some(hash) => policy.uses(line, "digest", hash.spec()),
            None => policy.note("tls.signHash.notRecognised", UNKNOWN),
        }
    }
    if get(object, "defaults-from").is_some_and(|(_, value)| value != "none") {
        policy.note(
            "tls.inherits",
            "what is not set here comes from the parent profile",
        );
    } else if !policy.has_something() {
        policy.note("tls.versions", DEFAULT);
    }
    policy.emit(rel, out);
}

/// Said where the list of ciphers picks them by their version.
pub(super) const BY_CIPHERS: &str = "chosen by the list of ciphers: not worked out";

/// The versions that a profile leaves on. Its options turn versions off, and
/// so may its list of ciphers (`!TLSv1`). Whether SSL 3.0 is offered where
/// nothing turns it off depends on what DEFAULT stands for in that version of
/// BIG-IP: this is said, and SSL 3.0 is not reported as in use.
fn versions(object: &Statement<'_>, policy: &mut Policy) {
    const TLS: [Version; 4] = [
        Version::Tls10,
        Version::Tls11,
        Version::Tls12,
        Version::Tls13,
    ];
    let mut off: Vec<Version> = Vec::new();
    let options = object.child("options").map(Statement::values);
    for (_, option) in options.iter().flatten() {
        match *option {
            "no-ssl" | "no-sslv3" => off.push(Version::Ssl3),
            "no-tls" => off.extend(TLS),
            "no-tlsv1" => off.push(Version::Tls10),
            "no-tlsv1.1" => off.push(Version::Tls11),
            "no-tlsv1.2" => off.push(Version::Tls12),
            "no-tlsv1.3" => off.push(Version::Tls13),
            _ => {}
        }
    }
    // A word without a sign picks the ciphers of one version, and the options
    // alone no longer say which versions are on.
    let mut picked = false;
    let list = get(object, "ciphers").map_or("", |(_, list)| list);
    for word in list.split([':', ',', ' ']) {
        let taken_away = word.starts_with(['!', '-']);
        let body = word.trim_start_matches(['!', '-', '+']);
        // `TLSv1_2+ECDHE` stands for the ciphers that are both.
        let versions = body.split('+').filter_map(|part| match part {
            "SSLv3" => Some(Version::Ssl3),
            "TLSv1" => Some(Version::Tls10),
            "TLSv1_1" => Some(Version::Tls11),
            "TLSv1_2" => Some(Version::Tls12),
            "TLSv1_3" => Some(Version::Tls13),
            _ => None,
        });
        for version in versions {
            if !taken_away {
                picked = true;
            } else if !body.contains('+') {
                off.push(version);
            }
        }
    }
    let inherited = get(object, "defaults-from").is_some_and(|(_, v)| v != "none");
    if options.is_some() && !off.is_empty() && !picked && !inherited {
        for version in TLS.into_iter().filter(|version| !off.contains(version)) {
            policy.version(version);
        }
    }
    if picked {
        policy.note("tls.versions", BY_CIPHERS);
    }
    if !off.is_empty() {
        off.sort_unstable();
        off.dedup();
        let names: Vec<&str> = off.iter().map(|version| version.label()).collect();
        policy.note("tls.versions.off", names.join(", "));
    }
    if options.is_some() && !off.is_empty() && !inherited && !off.contains(&Version::Ssl3) {
        policy.note(
            "tls.sslv3",
            "not turned off: whether it is offered depends on the ciphers and on the version of \
             BIG-IP",
        );
    }
}

/// `ltm cipher rule`: a list of ciphers with the groups for the key exchange.
fn cipher_rule(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    let line = object.line;
    let mut policy = Policy::new(PRODUCT, &format!("cipher rule, line {line}"), line);
    if let Some((line, value)) = get(object, "cipher") {
        ciphers(&mut policy, line, value);
    }
    if let Some((line, value)) = get(object, "dh-groups").filter(|(_, v)| *v != "DEFAULT") {
        policy.groups(line, value);
    }
    policy.emit(rel, out);
}

/// The words of BIG-IP for a perfect forward secrecy group are strongSwan's.
fn group(tunnel: &mut Tunnel, object: &Statement<'_>, name: &str) {
    match get(object, name) {
        Some((_, "none")) => tunnel.note("ipsec.pfs", "off"),
        Some((line, word)) => tunnel.groups.push((line, word.to_string())),
        None => tunnel.note("ipsec.keyExchange", DEFAULT),
    }
}

fn ike_peer(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    if get(object, "state").is_some_and(|(_, value)| value == "disabled") {
        return;
    }
    let mut tunnel = Tunnel {
        for_ike: true,
        lists: true,
        line: object.line,
        context: format!("F5 IKE peer, line {}", object.line),
        ..Tunnel::default()
    };
    let versions = object.child("version").map(Statement::values);
    let has = |name: &str| versions.iter().flatten().any(|(_, value)| *value == name);
    match (has("v1"), has("v2")) {
        (true, two) => {
            tunnel.version = Some("1");
            if two {
                tunnel.note("ike.version", "1 and 2");
            }
        }
        (false, true) => tunnel.version = Some("2"),
        (false, false) => tunnel.note("ike.version", DEFAULT),
    }
    for name in ["phase1-encrypt-algorithm", "phase1-hash-algorithm"] {
        if let Some((line, word)) = get(object, name) {
            tunnel.values.push((line, cipher_word(word)));
        }
    }
    if let Some((line, word)) = get(object, "prf") {
        tunnel.values.push((line, format!("prf{word}")));
    }
    group(&mut tunnel, object, "phase1-perfect-forward-secrecy");
    if let Some((_, method)) = get(object, "phase1-auth-method") {
        let known = [
            "pre-shared-key",
            "rsa-signature",
            "dss",
            "ecdsa-256",
            "ecdsa-384",
            "ecdsa-521",
        ];
        if known.contains(&method) {
            tunnel.authentication.push(method.to_string());
        }
    }
    if get(object, "mode").is_some_and(|(_, value)| value == "aggressive") {
        tunnel.note("ike.mode", "aggressive");
    }
    tunnel.emit(rel, out);
}

fn ipsec_policy(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    let mut tunnel = Tunnel {
        lists: true,
        line: object.line,
        context: format!("F5 IPsec policy, line {}", object.line),
        ..Tunnel::default()
    };
    let cipher = get(object, "ike-phase2-encrypt-algorithm");
    if let Some((line, word)) = cipher {
        tunnel.values.push((line, cipher_word(word)));
    }
    // A cipher that protects against changes by itself stands in both.
    if let Some((line, word)) = get(object, "ike-phase2-auth-algorithm") {
        if cipher.is_none_or(|(_, cipher)| cipher != word) {
            tunnel.values.push((line, cipher_word(word)));
        }
    }
    group(&mut tunnel, object, "ike-phase2-perfect-forward-secrecy");
    tunnel.emit(rel, out);
}

fn manual_keys(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    let mut tunnel = Tunnel {
        lists: true,
        line: object.line,
        context: format!("F5 manual keys, line {}", object.line),
        ..Tunnel::default()
    };
    tunnel.note("ipsec.keys", "typed in, and not from IKE");
    for name in ["encrypt-algorithm", "auth-algorithm"] {
        if let Some((line, word)) = get(object, name) {
            tunnel.values.push((line, cipher_word(word)));
        }
    }
    tunnel.emit(rel, out);
}

/// `sys httpd`: the pages for the administrator, with the words of Apache.
fn httpd(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    let line = object.line;
    let mut policy = Policy::new(PRODUCT, &format!("administration, line {line}"), line);
    if let Some((line, value)) = get(object, "ssl-ciphersuite") {
        ciphers(&mut policy, line, value);
    }
    let protocols = object.child("ssl-protocol").map(Statement::values);
    for (_, value) in protocols.unwrap_or_default() {
        for word in value.split_ascii_whitespace() {
            let name = word.trim_start_matches(['+', '-']);
            match version(name) {
                // `all` stands for what the software has.
                None if name.eq_ignore_ascii_case("all") => {}
                None => policy.note("tls.versions.notRecognised", UNKNOWN),
                Some(version) if word.starts_with('-') => policy.without(version),
                Some(version) => policy.version(version),
            }
        }
    }
    policy.emit(rel, out);
}

/// `sys sshd` holds lines of `sshd_config` in one text.
fn sshd(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    let Some((line, text)) = get(object, "include").filter(|(_, value)| *value != "none") else {
        return;
    };
    let mut s = Setting::new("F5 SSH", ProtocolType::Ssh, line);
    let mut used = false;
    for (n, setting) in (line..).zip(text.split('\n')) {
        for setting in setting.split("\\n") {
            let Some((name, value)) = setting.trim().split_once(|c: char| c.is_ascii_whitespace())
            else {
                continue;
            };
            let kind = match name.to_ascii_lowercase().as_str() {
                "ciphers" => "cipher",
                "macs" => "mac",
                "kexalgorithms" => "kex",
                "hostkeyalgorithms" => "key",
                "protocol" if value.contains('1') => {
                    used = true;
                    s.note("protocol.weakVersion", "SSH protocol 1 is configured");
                    continue;
                }
                _ => continue,
            };
            // A list that starts with a minus sign is what is taken away.
            let value = value.trim();
            if value.starts_with('-') {
                continue;
            }
            used = true;
            let words = value.trim_start_matches(['+', '^']).split(',');
            ssh_words(
                &mut s,
                n,
                kind,
                words.map(str::trim).filter(|w| !w.is_empty()),
            );
        }
    }
    if used {
        s.emit(rel, out);
    }
}

fn snmp(object: &Statement<'_>, rel: &str, _: &mut Hashes, out: &mut Found) {
    for user in object.child("users").map_or(&[][..], |users| &users.inside) {
        let level = get(user, "security-level").and_then(|(_, level)| match level {
            "auth-privacy" => Some("authPriv"),
            "auth-no-privacy" => Some("authNoPriv"),
            "no-auth-no-privacy" => Some("noAuthNoPriv"),
            _ => None,
        });
        let none = |(_, value): &(u32, &str)| *value != "none";
        SnmpUser {
            line: user.line,
            auth: get(user, "auth-protocol").filter(none),
            privacy: get(user, "privacy-protocol").filter(none),
            level,
        }
        .emit("F5 SNMPv3 user", rel, out);
    }
    for access in object
        .child("communities")
        .map_or(&[][..], |all| &all.inside)
    {
        community("F5 SNMP community", access.line, "1, 2c", rel, out);
    }
}

fn user(object: &Statement<'_>, _: &str, hashes: &mut Hashes, out: &mut Found) {
    if let Some((line, hash)) = get(object, "encrypted-password") {
        // A mark such as `!!` stands for no password.
        if hash.len() > 4 {
            out.partly_read |= !hashes.stored(line, hash);
        }
    }
}

#[cfg(test)]
#[test]
fn audit_device_22() {
    use crate::readers::{
        device_checks::{has, note, version},
        network::scan,
    };
    let f=scan("bigip.conf","ltm profile client-ssl /Common/FILLER {\n defaults-from /Common/clientssl\n options { dont-insert-empty-fragments }\n}\n");
    assert!(!note(&f, "tls.versions.basis", "listed in this file") && !version(&f, "1.0"));
    let f = scan(
        "bigip.conf",
        "ltm profile client-ssl /Common/FILLER {\n ciphers TLSv1_2+ECDHE:!3DES\n}\n",
    );
    assert!(!has(&f, "Unknown (TLSv1_2+ECDHE)", 2));
    assert!(note(
        &f,
        "tls.cipherList.own",
        "selector intersection, not expanded"
    ));
    assert!(note(&f, "tls.versions", BY_CIPHERS));
    let f=scan("bigip.conf","ltm profile client-ssl /Common/FILLER {\n defaults-from /Common/clientssl\n options { no-tlsv1.3 }\n}\n");
    assert!(note(&f, "tls.versions.off", "TLS 1.3") && !version(&f, "1.0"));
}
