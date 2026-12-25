//! Cisco IOS, IOS XE and ASA configuration statements.

use super::network::{self, Setting, DEFAULT};
use super::{ipsec, tlsconf::Version, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::ssh_names;
use crate::model::{AlgorithmSpec, Family, Found, HashAlg, Mode, ProtocolType};
use crate::parse::pem::find_ignoring_case;
use zeroize::Zeroizing;

mod passwords;

pub(super) const ABOUT: &str = "Cisco IOS, IOS XE and ASA running-config, startup-config and configuration exports: IKE, IPsec, SSH, SSL, RSA, SNMP, password types and routing authentication";

fn section(words: &[&str], line: u32) -> Option<Setting> {
    let (label, kind, version) = match words {
        ["crypto", "isakmp", "policy", n] if n.parse::<u32>().is_ok() => {
            ("ISAKMP policy", ProtocolType::Ike, Some("1"))
        }
        ["crypto", "ikev1", "policy", n] if n.parse::<u32>().is_ok() => {
            ("Cisco IKEv1 policy", ProtocolType::Ike, Some("1"))
        }
        ["crypto", "ikev2", "proposal", _] => {
            ("Cisco IKEv2 proposal", ProtocolType::Ike, Some("2"))
        }
        ["crypto", "ipsec", "ikev2", "ipsec-proposal", _]
        | ["crypto", "ipsec", "ipsec-proposal", _] => {
            ("Cisco IPsec proposal", ProtocolType::Ipsec, None)
        }
        _ => return None,
    };
    let mut s = Setting::new(label, kind, line);
    s.note("cisco.section", label);
    s.note("cisco.encryption", DEFAULT);
    if let Some(v) = version {
        s.version(v);
        s.note("cisco.group", DEFAULT);
        if v == "1" {
            s.note("protocol.weakVersion", "IKEv1 is configured");
            s.note("cisco.hash", DEFAULT);
            s.note("cisco.authentication", DEFAULT);
        } else {
            s.note("cisco.prf", DEFAULT);
            s.note("cisco.integrity", DEFAULT);
        }
    } else {
        s.note("cisco.integrity", DEFAULT);
    }
    Some(s)
}

fn cipher(word: &str, next: Option<&str>) -> Option<(AlgorithmSpec, bool)> {
    let (word, mode) = if let Some(bits) = word.strip_prefix("aes-cbc-") {
        (bits, Some(Mode::Cbc))
    } else if let Some(bits) = word.strip_prefix("aes-gcm-") {
        (bits, Some(Mode::Gcm))
    } else {
        (word, None)
    };
    let mut used = false;
    let spec = if let Some(mode) = mode {
        let bits = word.parse().ok().filter(|b| matches!(b, 128 | 192 | 256))?;
        AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode)
    } else if matches!(word, "aes" | "gcm" | "aes-gcm") {
        let bits = next
            .and_then(|n| n.parse().ok())
            .filter(|b| matches!(b, 128 | 192 | 256));
        used = bits.is_some();
        AlgorithmSpec::new(Family::Aes)
            .maybe_bits(bits)
            .maybe_mode((word != "aes").then_some(Mode::Gcm))
    } else {
        network::privacy(word)?
    };
    Some((spec, used))
}

fn transforms(s: &mut Setting, line: u32, words: &[&str]) {
    s.note("cisco.encryption", "configured");
    let mut iter = words.iter().copied().peekable();
    if words.is_empty() {
        s.unknown("cisco.encryption.notRecognised");
    }
    while let Some(word) = iter.next() {
        let token = word
            .strip_prefix("esp-")
            .or_else(|| word.strip_prefix("ah-"))
            .unwrap_or(word);
        // RFC 4543 uses ESP with GMAC for authentication only.
        if word == "esp-gmac" {
            let bits = match iter.peek().copied() {
                Some("128") => Some(128),
                Some("256") => Some(256),
                Some(n) if n.starts_with(|c: char| c.is_ascii_digit()) => {
                    s.unknown("cisco.encryption.notRecognised");
                    iter.next();
                    continue;
                }
                _ => None,
            };
            if bits.is_some() {
                iter.next();
            }
            s.algorithm(
                line,
                "mac",
                AlgorithmSpec::new(Family::Gmac).set("AES").maybe_bits(bits),
            );
            s.note(
                "protocol.noEncryption",
                "ESP with GMAC provides authentication only",
            );
        } else if token == "null" {
            s.note("protocol.noEncryption", "a null transform is configured");
        } else if word == "esp-none" {
            // The word of an ASA for ESP without authentication.
            s.note("cisco.integrity", "none");
        } else if word == "comp-lzs" {
            // It compresses the data and is no algorithm of cryptography.
        } else if let Some(hash) = token.strip_suffix("-hmac").and_then(network::digest) {
            s.algorithm(
                line,
                "mac",
                AlgorithmSpec::new(Family::Hmac).with_digest(hash),
            );
        } else if let Some((spec, consumed)) = cipher(token, iter.peek().copied()) {
            s.algorithm(line, "encryption", network::in_cbc(spec));
            if consumed {
                iter.next();
            }
        } else {
            s.unknown("cisco.encryption.notRecognised");
        }
    }
    let has = |kind: &str| words.iter().any(|word| word.starts_with(kind));
    if has("ah-") && !has("esp-") {
        s.integrity_only(ipsec::AH_ONLY, network::AH_ALONE);
    }
}

/// A transform set. IOS takes a cipher without an algorithm for
/// authentication beside it ("esp-des" is one of the "acceptable transform
/// combinations" of its command reference), and then ESP only encrypts,
/// unless AH guards the same data. An ASA writes `esp-none` for that. What it
/// does without this word was not found in its manual.
fn transform_set(line: u32, asa: bool, words: &[&str]) -> Setting {
    let mut s = Setting::new("Cisco IPsec transform set", ProtocolType::Ipsec, line);
    s.note("cisco.section", "transform-set");
    transforms(&mut s, line, words);
    let mut words = words.iter();
    if words.any(|word| word.starts_with("ah-") || word.ends_with("-hmac")) {
        return s;
    }
    let none = s.says("cisco.integrity", "none");
    if asa && !none {
        s.note("cisco.integrity", DEFAULT);
    } else if none || !s.has_unknown("cisco.encryption.notRecognised") {
        s.without_integrity("the transform set has no algorithm for authentication");
    }
    s
}

/// The end of a section.
fn finish(mut s: Setting, rel: &str, out: &mut Found) {
    if s.is_ipsec() && s.says("cisco.integrity", "null") {
        s.without_integrity("null is allowed for the integrity");
    }
    s.emit(rel, out);
}

fn member(s: &mut Setting, line: u32, words: &[&str]) -> bool {
    let words = words.strip_prefix(&["protocol", "esp"]).unwrap_or(words);
    match words {
        ["encr" | "encryption", rest @ ..] => transforms(s, line, rest),
        ["group", values @ ..] => {
            s.note("cisco.group", "configured");
            if values.is_empty() {
                s.unknown("cisco.group.notRecognised");
            }
            for n in values {
                if let Some(spec) = n
                    .parse::<u32>()
                    .ok()
                    .and_then(|id| ipsec::key_exchange(&format!("dh{id}")))
                {
                    s.algorithm(line, "keyExchange", spec);
                } else {
                    s.unknown("cisco.group.notRecognised");
                }
            }
        }
        [kind @ ("hash" | "integrity" | "prf"), values @ ..] => {
            let (prop, role) = match *kind {
                "hash" => ("cisco.hash", "digest"),
                "prf" => ("cisco.prf", "prf"),
                _ => ("cisco.integrity", "mac"),
            };
            s.note(prop, "configured");
            if values.is_empty() {
                s.unknown("cisco.digest.notRecognised");
            }
            for word in values {
                if let Some(hash) = network::digest(word) {
                    let spec = if *kind == "hash" {
                        hash.spec()
                    } else {
                        AlgorithmSpec::new(Family::Hmac).with_digest(hash)
                    };
                    s.algorithm(line, role, spec);
                } else if *word == "null" && *kind == "integrity" {
                    s.note("cisco.integrity", "null");
                } else {
                    s.unknown("cisco.digest.notRecognised");
                }
            }
        }
        ["authentication", method, ..] => match *method {
            "pre-share" | "pre-shared-key" => s.note("cisco.authentication", "pre-share"),
            "rsa-sig" | "rsa-encr" => {
                s.note("cisco.authentication", *method);
                s.algorithm(line, "authentication", AlgorithmSpec::new(Family::Rsa));
            }
            _ => s.unknown("cisco.authentication.notRecognised"),
        },
        ["lifetime" | "no", ..] => (),
        _ => return false,
    }
    true
}

fn ssh(line: u32, words: &[&str]) -> Option<Setting> {
    let mut s = Setting::new("Cisco SSH", ProtocolType::Ssh, line);
    match words {
        ["version", v] => match *v {
            "1" => {
                s.version("1");
                s.note("protocol.weakVersion", "SSH protocol 1 is configured");
            }
            "2" => s.version("2"),
            _ => s.unknown("ssh.version.notRecognised"),
        },
        ["server", "algorithm", kind, values @ ..] => {
            if values.is_empty() {
                s.unknown("ssh.algorithm.notRecognised");
            }
            for word in values.iter().flat_map(|v| v.split(',')) {
                let (role, spec) = match *kind {
                    "encryption" => ("encryption", ssh_names::cipher(word)),
                    "mac" => ("mac", ssh_names::mac(word)),
                    "kex" => ("keyExchange", ssh_names::kex(word)),
                    "hostkey" | "publickey" => ("signature", ssh_names::key_algorithm(word)),
                    _ => ("algorithm", None),
                };
                if let Some(spec) = spec {
                    s.algorithm(line, role, spec);
                } else {
                    s.unknown("ssh.algorithm.notRecognised");
                }
                let old = ssh_names::kex_with_sha1(word).filter(|_| *kind == "kex");
                if let Some(hash) = old {
                    s.algorithm(line, role, hash);
                }
            }
        }
        _ => return None,
    }
    Some(s)
}

fn ssl(line: u32, words: &[&str]) -> Option<Setting> {
    let dtls = matches!(words, ["cipher", "dtlsv1" | "dtlsv1.0" | "dtlsv1.2", ..]);
    let mut s = if dtls {
        Setting::new("Cisco DTLS", ProtocolType::Dtls, line)
    } else {
        Setting::new("Cisco SSL", ProtocolType::Tls, line)
    };
    match words {
        ["server-version", v, ..] => {
            if let Some(version) = Version::parse(v) {
                s.version(version.number());
                if let Some(why) = version.weak() {
                    s.note("protocol.weakVersion", why);
                }
            } else {
                s.unknown("tls.version.notRecognised");
            }
        }
        ["cipher", _, "none" | "disabled"] => return None,
        ["encryption", values @ ..] | ["cipher", values @ ..] => {
            if values.is_empty() {
                s.unknown("tls.cipherSuites.notRecognised");
            }
            for word in values.iter().flat_map(|s| s.split([':', ','])) {
                if dtls && matches!(word, "dtlsv1" | "dtlsv1.0" | "dtlsv1.2") {
                    if word == "dtlsv1.2" {
                        s.version("1.2");
                    } else {
                        s.version("1.0");
                        s.note("protocol.weakVersion", "DTLS 1.0 is configured");
                    }
                    continue;
                }
                if let Some(v) = Version::parse(word) {
                    s.version(v.number());
                    if v.weak().is_some() {
                        s.note(
                            "protocol.weakVersion",
                            format!("a cipher list names {}", v.label()),
                        );
                    }
                    continue;
                }
                if word == "custom" {
                    continue;
                }
                if word == "default" {
                    s.note("tls.cipherList", DEFAULT);
                    continue;
                }
                if let Some((c, h)) = word.split_once('-') {
                    if let (Some(spec), Some(digest)) = (network::privacy(c), network::digest(h)) {
                        s.algorithm(line, "encryption", network::in_cbc(spec));
                        s.algorithm(
                            line,
                            "mac",
                            AlgorithmSpec::new(Family::Hmac).with_digest(digest),
                        );
                        continue;
                    }
                }
                s.suite(line, &word.to_ascii_uppercase());
            }
        }
        _ => return None,
    }
    Some(s)
}

fn snmp(line: u32, words: &[&str]) -> Setting {
    snmp_user(line, words, true)
}

/// The settings of a user. `whole` says that these are all words of the line,
/// so that one without `priv` has no encryption.
fn snmp_user(line: u32, words: &[&str], whole: bool) -> Setting {
    let mut s = Setting::new("Cisco SNMP", ProtocolType::Other, line);
    s.version("3");
    s.note("snmp.version", "3");
    // Only inspect positional algorithm fields. An opaque value can itself
    // be a word such as "priv" or "aes".
    let mut rest = words;
    // The ASA writes the engine that a key was made for in front of it. A line
    // that breaks off there does not say which keys the user has.
    if matches!(rest, [engine] if engine.eq_ignore_ascii_case("engineid")) {
        s.unknown("snmp.auth.notRecognised");
        return s;
    }
    if let [engine, _, behind @ ..] = rest {
        if engine.eq_ignore_ascii_case("engineid") {
            rest = behind;
        }
    }
    let rest = rest.strip_prefix(&["encrypted"]).unwrap_or(rest);
    let signs = rest.first() == Some(&"auth");
    let rest = match rest {
        ["auth", "sha-2", size @ ("256" | "384" | "512"), key, rest @ ..] => {
            if let Some(h) = network::digest(&format!("sha{size}")) {
                s.algorithm(
                    line,
                    "authentication",
                    AlgorithmSpec::new(Family::Hmac).with_digest(h),
                );
            }
            behind_key(key, rest)
        }
        ["auth", "sha-2", ..] => {
            s.unknown("snmp.auth.notRecognised");
            return s;
        }
        ["auth", hash, key, rest @ ..] => {
            if let Some(h) = network::digest(hash) {
                s.algorithm(
                    line,
                    "authentication",
                    AlgorithmSpec::new(Family::Hmac).with_digest(h),
                );
            } else {
                s.unknown("snmp.auth.notRecognised");
            }
            behind_key(key, rest)
        }
        ["auth", ..] => {
            s.unknown("snmp.auth.notRecognised");
            return s;
        }
        _ => rest,
    };
    match rest {
        ["priv", name, tail @ ..] if !tail.is_empty() => {
            // The name of DES in IOS XR and in old releases of IOS.
            let name = if *name == "des56" { "des" } else { name };
            if let Some((spec, _)) = cipher(name, tail.first().copied().filter(|_| tail.len() > 1))
            {
                s.algorithm(line, "encryption", network::in_snmp(spec));
            } else {
                s.unknown("snmp.privacy.notRecognised");
            }
        }
        ["priv", ..] => s.unknown("snmp.privacy.notRecognised"),
        // A user has the keys that the line gives, and no other: without
        // `priv` nothing encrypts.
        _ if !whole => {}
        // A key in a form that is not known here: the line has a cipher.
        _ if rest.contains(&"priv") => s.unknown("snmp.privacy.notRecognised"),
        _ if signs => {
            s.note("snmp.securityLevel", "auth");
            super::snmp::signed_only(&mut s);
        }
        _ => super::snmp::no_auth(&mut s, "noauth"),
    }
    s
}

/// The words behind the key of a user. IOS XR says first how the key is
/// written: `auth sha encrypted KEY priv aes 128 encrypted KEY`. The key can
/// itself be such a word: `auth sha encrypted priv aes 128 KEY`.
fn behind_key<'a>(key: &str, rest: &'a [&'a str]) -> &'a [&'a str] {
    match rest {
        ["priv" | "access", next, ..] if *next != "priv" => rest,
        [_, behind @ ..] if matches!(key, "clear" | "encrypted") => behind,
        _ => rest,
    }
}

/// A user of another machine: `snmp-server user NAME GROUP remote HOST
/// udp-port PORT v3 ...`. The words from the version on.
fn of_remote<'a>(mut words: &'a [&'a str]) -> &'a [&'a str] {
    while let ["remote" | "udp-port" | "vrf", _, rest @ ..] = words {
        words = rest;
    }
    words
}

/// Whom NX-OS answers only with encryption: with `snmp-server
/// globalEnforcePriv` everybody, with `snmp-server user NAME enforcePriv` this
/// user. A request without it is refused (Cisco Nexus 9000 Series NX-OS System
/// Management Configuration Guide, "Configuring SNMP").
#[derive(Default)]
struct Enforced {
    all: bool,
    users: Vec<String>,
}

impl Enforced {
    fn of(data: &str) -> Self {
        let mut found = Self::default();
        let word = b"enforcepriv";
        if find_ignoring_case(data.as_bytes(), word).is_none() {
            return found;
        }
        for raw in data.lines() {
            if find_ignoring_case(raw.as_bytes(), word).is_none() {
                continue;
            }
            let lower = Zeroizing::new(raw.to_ascii_lowercase());
            let words: Vec<_> = lower.split_ascii_whitespace().collect();
            match words.as_slice() {
                ["snmp-server", "globalenforcepriv"] => found.all = true,
                ["snmp-server", "user", name, "enforcepriv"] => {
                    found.users.push((*name).to_string());
                }
                _ => {}
            }
        }
        found
    }

    fn is_for(&self, name: &str) -> bool {
        self.all || self.users.iter().any(|user| user == name)
    }
}

/// `snmp-server user NAME GROUP auth sha KEY priv aes-128 KEY` of NX-OS, which
/// does not say the version: it is always 3.
fn snmp_of_nexus(line: u32, words: &[&str], enforced: bool) -> Setting {
    let (rest, privacy) = match words.iter().position(|word| *word == "priv") {
        Some(at) => (words.get(..at), words.get(at + 1..)),
        None => (Some(words), None),
    };
    let whole = privacy.is_none() && !enforced;
    let mut s = snmp_user(line, rest.unwrap_or_default(), whole);
    match privacy {
        None if enforced => s.note(
            "snmp.privacy",
            "asked for by enforcePriv, so that this user without a key for it is refused",
        ),
        Some(["aes-128", _, ..]) => {
            s.note("snmp.privacy", "aes-128");
            let spec = AlgorithmSpec::new(Family::Aes).bits(128);
            s.algorithm(line, "encryption", network::in_snmp(spec));
        }
        Some(["des", _, ..]) => {
            s.note("snmp.privacy", "des");
            let spec = AlgorithmSpec::new(Family::Des);
            s.algorithm(line, "encryption", network::in_snmp(spec));
        }
        // From release 10.1(1) on it is AES-128.
        Some(_) => s.note("snmp.privacy", "DES or AES-128: the release decides"),
        None => {}
    }
    s
}

/// The words behind the address in `snmp-server host`: options, then the
/// community or the user, then on the ASA more options. Without a version it
/// is 1, which knows no `informs` (Cisco IOS SNMP Support Command Reference).
fn notified(line: u32, mut words: &[&str]) -> Option<Setting> {
    // Lines of NX-OS that say by which way the host is reached, and no more.
    if matches!(
        words,
        [] | ["use-vrf" | "filter-vrf" | "source-interface", ..]
    ) {
        return None;
    }
    let (mut version, mut level, mut informs, mut name) = (None, None, false, false);
    loop {
        words = match words {
            ["vrf" | "udp-port", _, rest @ ..] => rest,
            // On the ASA the first name is the address.
            ["community", _, rest @ ..] => {
                name = true;
                rest
            }
            ["traps" | "trap" | "poll", rest @ ..] => rest,
            ["informs", rest @ ..] => {
                informs = true;
                rest
            }
            ["version", "3", at @ ("auth" | "noauth" | "priv"), rest @ ..] => {
                (version, level) = (Some("3"), Some(*at));
                rest
            }
            ["version", at, rest @ ..] => {
                version = Some(*at);
                rest
            }
            ["vrf" | "udp-port" | "community" | "version"] => {
                name = false;
                break;
            }
            [_, rest @ ..] if !name => {
                name = true;
                rest
            }
            // The kinds of notifications.
            _ => break,
        };
    }
    let unread = |note| {
        let mut s = Setting::new("SNMP access or notification", ProtocolType::Other, line);
        s.unknown(note);
        Some(s)
    };
    match (version, level) {
        _ if !name => unread("snmp.options.notRecognised"),
        (None, _) if informs => Some(super::snmp::access(line, "1, 2c")),
        (None | Some("1"), _) => Some(super::snmp::access(line, "1")),
        (Some("2c"), _) => Some(super::snmp::access(line, "2c")),
        (Some("3"), Some("noauth")) => Some(super::snmp::without_protection(line, "noauth")),
        (Some("3"), Some("auth")) => Some(super::snmp::without_privacy(line, "auth")),
        (Some("3"), Some(_)) => None,
        (Some("3"), None) => {
            let mut s = Setting::new("SNMP access or notification", ProtocolType::Other, line);
            s.version("3");
            s.note("snmp.versions", "3");
            s.note("snmp.securityLevel", DEFAULT);
            Some(s)
        }
        _ => unread("snmp.version.notRecognised"),
    }
}

fn standalone(
    line: u32,
    w: &[&str],
    named: bool,
    place: &passwords::Place,
    enforced: &Enforced,
) -> Option<Setting> {
    match w {
        ["ip", "ssh", rest @ ..] => ssh(line, rest),
        ["ssl", rest @ ..] if named => ssl(line, rest),
        ["crypto", "key", "generate", "rsa", rest @ ..] => {
            let mut s = Setting::new(
                "Cisco RSA key generation setting",
                ProtocolType::Other,
                line,
            );
            let bits = rest.windows(2).find_map(|p| match p {
                ["modulus", n] => n.parse::<u32>().ok().filter(|v| *v > 0),
                _ => None,
            });
            if bits.is_none() {
                if rest.contains(&"modulus") {
                    s.unknown("cisco.modulus.notRecognised");
                } else {
                    s.note("cisco.modulus", DEFAULT);
                }
            }
            s.algorithm(
                line,
                "algorithm",
                AlgorithmSpec::new(Family::Rsa).maybe_bits(bits),
            );
            Some(s)
        }
        ["crypto", "ipsec", "transform-set", _, rest @ ..] => {
            Some(transform_set(line, false, rest))
        }
        ["crypto", "ipsec", "ikev1", "transform-set", _, rest @ ..] => {
            Some(transform_set(line, true, rest))
        }
        ["snmp-server", "user", _, _, "v3", rest @ ..] => Some(snmp(line, rest)),
        ["snmp-server", "user", _, _, "remote", _, rest @ ..] => match of_remote(rest) {
            ["v3", rest @ ..] => Some(snmp(line, rest)),
            ["v1", ..] => Some(super::snmp::access(line, "1")),
            ["v2c", ..] => Some(super::snmp::access(line, "2c")),
            _ => None,
        },
        ["snmp-server", "user", _, _, "v1", ..] => Some(super::snmp::access(line, "1")),
        ["snmp-server", "user", _, _, "v2c", ..] => Some(super::snmp::access(line, "2c")),
        ["snmp-server", "user", name, rest @ ..] | ["snmp-server", "user", name, _, rest @ ..]
            if rest.len() > 2 && rest.first() == Some(&"auth") =>
        {
            Some(snmp_of_nexus(line, rest, enforced.is_for(name)))
        }
        ["snmp-server", "community", _, ..] => Some(super::snmp::access(line, "1, 2c")),
        ["snmp-server", "group", _, "v1", ..] => Some(super::snmp::access(line, "1")),
        ["snmp-server", "group", _, "v2c", ..] => Some(super::snmp::access(line, "2c")),
        // The level of a group: `noauth` asks for no key, and `auth` for none
        // that encrypts.
        ["snmp-server", "group", _, "v3", "noauth", ..] => {
            Some(super::snmp::without_protection(line, "noauth"))
        }
        ["snmp-server", "group", _, "v3", "auth", ..] => {
            Some(super::snmp::without_privacy(line, "auth"))
        }
        ["snmp-server", "host", _, rest @ ..] => notified(line, rest),
        // The key of the device, as NX-OS writes it.
        ["ssh", "key", kind @ ("rsa" | "dsa" | "ecdsa"), rest @ ..] if named => {
            let mut s = Setting::new("Cisco SSH", ProtocolType::Ssh, line);
            let family = match *kind {
                "rsa" => Family::Rsa,
                "dsa" => Family::Dsa,
                _ => Family::Ecdsa,
            };
            let bits = rest
                .first()
                .and_then(|bits| bits.parse::<u32>().ok())
                .filter(|bits| (160..=16_384).contains(bits));
            if bits.is_none() {
                s.note("cisco.modulus", DEFAULT);
            }
            s.algorithm(line, "hostKey", AlgorithmSpec::new(family).maybe_bits(bits));
            Some(s)
        }
        ["ip", "ospf", "message-digest-key", _, "md5", _, ..]
        | ["ospf", "message-digest-key", _, "md5", _, ..]
        | ["ip", "rip", "authentication", "mode", "md5"]
        | ["ip", "authentication", "mode", "eigrp", _, "md5"]
        | ["isis", "authentication", "mode", "md5", ..]
        | ["authentication", "mode", "md5", ..]
            if named =>
        {
            let mut s = Setting::new("Cisco routing authentication", ProtocolType::Other, line);
            s.algorithm(line, "authentication", HashAlg::Md5.spec());
            Some(s)
        }
        _ if named => passwords::read(line, w, place),
        _ => None,
    }
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let name = view.name().to_ascii_lowercase();
    let named = matches!(
        name.as_str(),
        "running-config" | "startup-config" | "show-running-config"
    ) || matches!(
        view.ext(),
        "cfg" | "ios" | "asa" | "nxos" | "config" | "conf" | "txt"
    );
    if !named && !view.ext().is_empty() {
        return Ok(());
    }
    if !crate::parse::looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    // Of a file with a common name only these words say that it is one.
    let words: &[&str] = match name.as_str() {
        "running-config" | "startup-config" | "show-running-config" => &[],
        _ if matches!(view.ext(), "asa" | "nxos") => &[],
        _ => &["crypto ", "snmp-server ", "ip ssh "],
    };
    let in_head = |word: &str| find_ignoring_case(view.head(), word.as_bytes()).is_some();
    if view.size() > 4 * 1024 * 1024
        && !matches!(name.as_str(), "running-config" | "startup-config")
        && !(in_head("crypto ") || in_head("hostname "))
    {
        return Ok(());
    }
    let mut words = words.to_vec();
    let by_name = words.is_empty() || matches!(view.ext(), "ios" | "asa" | "nxos");
    if !words.is_empty() {
        words.extend(["enable secret ", "enable password ", "line vty "]);
    }
    let Some(data) = network::text(view, cx, &words, out)? else {
        return Ok(());
    };
    let device = passwords::is_device(data, by_name);
    let mut place = passwords::Place::new(device);
    let banners = passwords::banners(data);
    let in_a_banner = |line: u32| {
        let next = banners.partition_point(|(_, last)| *last < line);
        banners.get(next).is_some_and(|(first, _)| *first <= line)
    };
    let enforced = Enforced::of(data);
    let mut pending: Option<Setting> = None;
    for (i, raw) in data.lines().enumerate() {
        let line = u32::try_from(i + 1).unwrap_or(u32::MAX);
        if in_a_banner(line) {
            continue;
        }
        place.enter(raw);
        let raw = raw.trim();
        // Common settings files can contain many unrelated assignments.
        if pending.is_none()
            && !matches!(
                raw.as_bytes().first().map(u8::to_ascii_lowercase),
                Some(b'a' | b'c' | b'e' | b'i' | b'n' | b'o' | b'p' | b's' | b'u')
            )
        {
            continue;
        }
        let lower = Zeroizing::new(raw.to_ascii_lowercase());
        if lower.is_empty() {
            continue;
        }
        let words: Vec<_> = lower.split_ascii_whitespace().collect();
        if let Some(s) = pending.as_mut() {
            if member(s, line, &words) {
                continue;
            }
        }
        if let Some(s) = pending.take() {
            finish(s, &rel, out);
        }
        if let Some(s) = section(&words, line) {
            pending = Some(s);
        } else if let Some(s) = standalone(line, &words, named || device, &place, &enforced) {
            s.emit(&rel, out);
        }
    }
    if let Some(s) = pending {
        finish(s, &rel, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::model::Family;
    use crate::readers::network::{at, scan};

    #[test]
    fn a_negated_or_unknown_member_does_not_hide_the_next_configured_transform() {
        let found = scan("startup-config","crypto ikev2 proposal FILLER\n no encryption 3des\n group 14\n integrity FILLER\n prf sha256\n!\ncrypto isakmp policy 7\n no hash md5\n encryption aes 256\n");
        assert!(!at(&found, 2, Family::TripleDes));
        assert!(at(&found, 3, Family::Dh));
        assert!(at(&found, 5, Family::Hmac));
        assert!(!at(&found, 8, Family::Md5));
        assert!(at(&found, 9, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("cisco.digest.notRecognised")));
    }

    #[test]
    fn a_named_tls_version_and_routing_authentication_have_local_evidence() {
        let found = scan(
            "branch.asa",
            "ssl cipher tlsv1.0 custom AES128-SHA\nospf message-digest-key 1 md5 FILLER\n",
        );
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("protocol.weakVersion")
                && a.occurrences[0].line == Some(1)));
        assert!(at(&found, 2, Family::Md5));
    }

    #[test]
    fn policies_keep_their_own_transforms_and_lines() {
        let cfg = "crypto isakmp policy 20\n encr 3des\n hash md5\n authentication pre-share\n group 2\n!\ncrypto ikev1 policy 10\n encryption aes 256\n hash sha\n group 14\n!\ncrypto ikev2 proposal FILLER\n encryption aes-cbc-256 aes-gcm-128\n integrity sha256\n prf sha384\n group 19 20\n!\ncrypto ipsec transform-set FILLER esp-aes 256 esp-sha-hmac\ncrypto ipsec ikev2 ipsec-proposal FILLER\n protocol esp encryption 3des\n protocol esp integrity sha-256\n";
        let found = scan("router.cfg", cfg);
        for (line, family) in [
            (2, Family::TripleDes),
            (5, Family::Dh),
            (8, Family::Aes),
            (10, Family::Dh),
            (13, Family::Aes),
            (16, Family::Ecdh),
            (18, Family::Aes),
            (20, Family::TripleDes),
        ] {
            assert!(at(&found, line, family), "line {line}");
        }
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.properties.contains_key("cisco.section"))
                .count(),
            5
        );
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("cisco.authentication")
            .is_some_and(|s| s == "pre-share")));
        assert!(found.assets.iter().any(|a| a.name.contains("SHA-384")));
    }

    #[test]
    fn management_routing_and_credentials_use_only_the_method() {
        let cfg = "ip ssh version 1\nip ssh server algorithm encryption aes128-ctr\nip ssh server algorithm mac hmac-sha1\nssl server-version tlsv1.2\nssl encryption aes256-sha1 3des-sha1\nssl cipher tlsv1.2 ECDHE-RSA-AES128-GCM-SHA256\ncrypto key generate rsa modulus 1024\nsnmp-server user FILLER FILLER v3 auth md5 FILLER priv aes 128 FILLER\nip ospf message-digest-key 1 md5 FILLER\nneighbor FILLER password 7 FILLER\n";
        let found = scan("running-config", cfg);
        assert!(at(&found, 2, Family::Aes));
        assert!(at(&found, 5, Family::TripleDes));
        assert!(at(&found, 6, Family::Aes));
        assert!(at(&found, 7, Family::Rsa));
        assert!(at(&found, 8, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("protocol.weakVersion")));
        assert!(found
            .assets
            .iter()
            .any(|a| a.name.contains("MD5") && a.occurrences[0].line == Some(9)));
        for n in [0, 4, 5, 7, 8, 9] {
            let found = scan(
                "router.cfg",
                &format!("username FILLER privilege 15 secret {n} FILLER\n"),
            );
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.get("cisco.passwordType") == Some(&n.to_string())),
                "{n}"
            );
        }
    }

    /// Cisco, "Configuring SNMP" for NX-OS: with encryption enforced a request
    /// at the level authNoPriv gets an error.
    #[test]
    fn a_user_that_nx_os_answers_only_with_encryption_is_not_open() {
        let ann = "snmp-server user ann network-admin auth sha FILLERTEXT localizedkey\n";
        let ben = "snmp-server user ben auth sha FILLERTEXT priv aes-128 FILLERTEXT\n";
        for (text, open) in [
            (ann.to_string(), true),
            (format!("{ann}{ben}snmp-server globalEnforcePriv\n"), false),
            (
                format!("snmp-server user ann enforcePriv\n{ann}{ben}"),
                false,
            ),
            // For somebody else, taken back, or only talked about
            (
                format!("snmp-server user ben enforcePriv\n{ann}{ben}"),
                true,
            ),
            (format!("no snmp-server globalEnforcePriv\n{ann}"), true),
            (
                format!("snmp-server contact globalEnforcePriv\n{ann}"),
                true,
            ),
        ] {
            let found = scan("running-config", &text);
            let says = |name: &str| found.assets.iter().any(|a| a.properties.contains_key(name));
            assert_eq!(says("protocol.noEncryption"), open, "{text}");
            assert!(!format!("{:?}", found.assets).contains("FILL"), "{text}");
            let refused = found.assets.iter().any(|a| {
                let privacy = a.properties.get("snmp.privacy");
                privacy.is_some_and(|privacy| privacy.contains("enforcePriv"))
            });
            assert_eq!(refused, !open, "{text}");
        }
    }

    #[test]
    fn stored_passwords_communities_and_the_commands_of_a_nexus() {
        for (line, family, says) in [
            ("enable secret 5 $1$FILL$FILLERTEXT", Some(Family::Md5Crypt), "MD5 crypt"),
            ("username a password 5 $5$FILL$FILLERTEXT role x", Some(Family::Sha256Crypt), "SHA-256 crypt"),
            ("enable secret 8 $8$FILL$FILLERTEXT", Some(Family::Pbkdf2), "PBKDF2"),
            ("enable secret level 7 9 $9$FILL$FILLERTEXT", Some(Family::Scrypt), "scrypt"),
            ("enable secret 9 $14$FILL$FILLERTEXT", Some(Family::Scrypt), "scrypt over"),
            ("username a secret 4 FILLERTEXT", Some(Family::Sha2), "SHA-256 without a salt"),
            ("enable password 7 FILLERTEXT", None, "anyone can undo it"),
            ("enable password 0 FILLERTEXT", None, "in the clear"),
            ("enable password FILLERTEXT pbkdf2", Some(Family::Pbkdf2), ""),
            ("passwd FILLERTEXT encrypted", Some(Family::Md5), ""),
            ("neighbor 192.0.2.1 password 7 FILLERTEXT", Some(Family::Md5), "anyone can undo it"),
            ("neighbor 192.0.2.1 password FILLERTEXT", Some(Family::Md5), "in the clear"),
            ("ssh key rsa 1024", Some(Family::Rsa), ""),
            ("snmp-server user a network-admin auth sha FILLERTEXT priv aes-128 FILLERTEXT localizedkey", Some(Family::Aes), ""),
            ("snmp-server user a auth md5 FILLERTEXT", Some(Family::Hmac), ""),
        ] {
            let found = scan("running-config", &format!("{line}\n"));
            if let Some(family) = family {
                assert!(at(&found, 1, family), "{line}: {:?}", found.assets);
            }
            let storage = found
                .assets
                .iter()
                .find_map(|asset| asset.properties.get("cisco.passwordStorage"))
                .map_or("", String::as_str);
            assert!(storage.contains(says) && storage.is_empty() == says.is_empty(), "{line}: {storage}");
            assert!(!format!("{:?}", found.assets).contains("FILL"), "{line}");
        }
        // An ASA writes the hash function and the rounds in front of the hash.
        let asa = scan(
            "running-config",
            "enable password $sha512$5000$FILLER==$FILLER== pbkdf2\n",
        );
        let spec = asa.assets.iter().find_map(|asset| asset.spec()).unwrap();
        assert_eq!(spec.digest, Some(crate::model::HashAlg::Sha512));
        let cost = |found: &crate::model::Found| {
            found
                .assets
                .iter()
                .find_map(|asset| asset.properties.get("passwordHash.lowestCost").cloned())
        };
        assert_eq!(cost(&asa).as_deref(), Some("5000"));
        let bare = scan("running-config", "enable password FILLER pbkdf2\n");
        let spec = bare.assets.iter().find_map(|asset| asset.spec()).unwrap();
        assert_eq!((spec.digest, cost(&bare)), (None, None));
        // Which cipher it is without a word, the release decides.
        let open = scan(
            "running-config",
            "snmp-server user a g auth sha FILLER priv FILLER\n",
        );
        assert!(!at(&open, 1, Family::Des) && !at(&open, 1, Family::Aes));
        for (line, versions) in [
            ("snmp-server community FILLER ro", "1, 2c"),
            ("snmp-server host 192.0.2.1 traps version 2c FILLER", "2c"),
            ("snmp-server group FILLER v1", "1"),
        ] {
            let found = scan("router.cfg", &format!("{line}\n"));
            let [asset] = found.assets.as_slice() else {
                panic!("{line}: {:?}", found.assets);
            };
            assert_eq!(asset.properties["snmp.versions"], versions);
            assert!(asset.properties.contains_key("protocol.weakVersion"));
        }
        for line in [
            "no snmp-server community FILLER",
            "snmp-server location FILLER",
            "snmp-server group FILLER v3 priv",
        ] {
            assert!(
                scan("router.cfg", &format!("{line}\n")).assets.is_empty(),
                "{line}"
            );
        }
    }

    #[test]
    fn disabled_tls_lists_and_negated_ospf_commands_give_nothing() {
        let found = scan(
            "branch.asa",
            "ssl cipher tlsv1.0 none\nno ospf message-digest-key 1 md5 FILLER\n",
        );
        assert!(found.assets.is_empty());
    }

    /// The hash in the name of a key exchange is a part of what is used.
    #[test]
    fn the_hash_of_an_old_key_exchange_is_listed_too() {
        let found = scan(
            "startup-config",
            "ip ssh server algorithm kex diffie-hellman-group14-sha1\n\
             ip ssh server algorithm mac hmac-sha2-256\n\
             ip ssh client algorithm kex curve25519-sha256\n",
        );
        assert!(at(&found, 1, Family::Dh) && at(&found, 1, Family::Sha1));
        assert!(!at(&found, 2, Family::Sha1) && !at(&found, 3, Family::Sha1));
    }

    #[test]
    fn examples_disabled_lines_and_unrelated_files_give_nothing() {
        for (name, text) in [
            ("README.md","crypto isakmp policy 10\n hash md5\n"),
            ("router.cfg","! ip ssh version 1\nno crypto ikev1 policy 2\n hash md5\nno snmp-server user FILLER FILLER v3 auth sha FILLER\n"),
            ("test.conf", "username = FILLER\npassword = FILLER\nssl = off\n"),
            ("notes.txt","the ip ssh version 1 command\ncrypto ikev2 proposal has several options\n"),
        ] {assert!(scan(name,text).is_empty(),"{name}");}
    }

    #[test]
    fn missing_unknown_and_negated_commands_are_distinct() {
        let found=scan("router.cfg","crypto ikev2 proposal FILLER\n encryption FILLER\n no group 2\n!\nno ip ssh version 1\n");
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("cisco.encryption.notRecognised")));
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("cisco.group")
            .is_some_and(|s| s == "left to the default")));
        assert!(!at(&found, 3, Family::Dh));
    }
}

#[cfg(test)]
#[test]
fn audit_device_14() {
    use crate::readers::{
        device_checks::{has, version},
        network::scan,
    };
    let f=scan("running-config","snmp-server user FILLER FILLER v3 auth sha-2 256 FILLER priv aes 128 FILLER\ncrypto ipsec transform-set FILLER esp-gmac 256\n");
    assert!(has(&f, "HMAC-SHA-256", 1) && has(&f, "AES-128-CFB", 1));
    assert!(f.assets.iter().any(|a| a
        .spec()
        .is_some_and(|s| s.family == crate::model::Family::Gmac && s.key_bits == Some(256))));
    assert!(version(
        &scan("running-config", "snmp-server host 192.0.2.1 FILLER\n"),
        "1"
    ));
    assert!(has(
        &scan(
            "x.nxos",
            "snmp-server user FILLER FILLER auth sha FILLER priv aes-128 FILLER\n"
        ),
        "AES-128-CFB",
        1
    ));
    assert!(version(
        &scan("fw.asa", "ssl cipher dtlsv1 custom AES128-SHA\n"),
        "1.0"
    ));
    assert!(scan("x.nxos", "no snmp-server host 192.0.2.1 FILLER\n")
        .assets
        .is_empty());
}

#[cfg(test)]
#[test]
fn a_transform_set_with_ah_alone_does_not_encrypt() {
    use crate::readers::network::scan;
    let of = |words: &str| {
        let set = format!("crypto ipsec transform-set FILLER {words}\n");
        let found = scan("running-config", &set);
        let mut entries = found.assets.iter().map(|a| &a.properties);
        let set = entries.find(|of| of.contains_key("cisco.section")).unwrap();
        ["protocol.noEncryption", "protocol.integrityOnly"].map(|name| set.get(name).cloned())
    };
    let ah = [ipsec::AH_ONLY, "RFC 4302, section 1"].map(|text| Some(text.to_string()));
    assert_eq!(of("ah-sha256-hmac"), ah);
    assert_eq!(of("ah-sha256-hmac comp-lzs"), ah);
    let [why, standard] = of("ah-sha256-hmac esp-null");
    assert_eq!(why.as_deref(), Some("a null transform is configured"));
    assert_eq!(standard.as_deref(), Some(network::ESP_WITH_NULL));
    assert_eq!(of("ah-sha256-hmac esp-aes 256"), [None, None]);
    assert_eq!(of("esp-aes 256 esp-sha256-hmac"), [None, None]);
}

#[cfg(test)]
#[test]
fn a_host_for_notifications_has_version_1_when_none_is_said() {
    use crate::readers::network::scan;
    const COMMUNITY: &[&str] = &["protocol.noEncryption", "protocol.weakVersion"];
    const OPTIONS: &[&str] = &["snmp.options.notRecognised"];
    const SIGNED: &[&str] = &["protocol.integrityOnly", "protocol.noEncryption"];
    let marks = |a: &crate::model::Asset| -> Vec<String> {
        a.properties
            .keys()
            .filter(|k| k.starts_with("protocol.") || k.ends_with("notRecognised"))
            .cloned()
            .collect()
    };
    for (words, versions, says) in [
        ("192.0.2.1 FILLER", "1", COMMUNITY),
        ("192.0.2.1 traps FILLER", "1", COMMUNITY),
        ("192.0.2.1 vrf FILLER FILLER", "1", COMMUNITY),
        ("192.0.2.1 vrf FILLER traps FILLER bgp", "1", COMMUNITY),
        ("192.0.2.1 udp-port 1162 FILLER", "1", COMMUNITY),
        ("192.0.2.1 FILLER udp-port 1162 snmp", "1", COMMUNITY),
        ("2001:db8::1 traps FILLER", "1", COMMUNITY),
        ("192.0.2.1 informs FILLER", "1, 2c", COMMUNITY),
        ("192.0.2.1 informs version 2c FILLER", "2c", COMMUNITY),
        ("192.0.2.1 traps version 2c FILLER", "2c", COMMUNITY),
        ("192.0.2.1 vrf version version 1 FILLER", "1", COMMUNITY),
        ("inside 192.0.2.1 community FILLER", "1", COMMUNITY),
        (
            "inside 192.0.2.1 trap community FILLER version 2c udp-port 162",
            "2c",
            COMMUNITY,
        ),
        (
            "192.0.2.1 version 3 noauth FILLER",
            "3",
            &["protocol.noEncryption"],
        ),
        (
            "192.0.2.1 traps version 3 noauth FILLER",
            "3",
            &["protocol.noEncryption"],
        ),
        ("192.0.2.1 version 3 auth FILLER", "3", SIGNED),
        ("192.0.2.1 informs version 3 auth FILLER", "3", SIGNED),
        ("inside 192.0.2.1 version 3 FILLER", "3", &[]),
        (
            "192.0.2.1 version 9 FILLER",
            "-",
            &["snmp.version.notRecognised"],
        ),
        ("192.0.2.1 traps", "-", OPTIONS),
        ("192.0.2.1 version", "-", OPTIONS),
        ("192.0.2.1 vrf", "-", OPTIONS),
    ] {
        let found = scan("running-config", &format!("!\nsnmp-server host {words}\n"));
        let [entry] = found.assets.as_slice() else {
            panic!("{words}");
        };
        assert_eq!(entry.name, "SNMP access or notification", "{words}");
        assert_eq!(entry.occurrences[0].line, Some(2), "{words}");
        let version = entry.properties.get("snmp.versions");
        assert_eq!(version.map_or("-", String::as_str), versions, "{words}");
        assert_eq!(marks(entry), says, "{words}");
    }
    let found = scan("running-config", "snmp-server group FILLER v3 noauth\n");
    assert_eq!(marks(&found.assets[0]), ["protocol.noEncryption"]);
    let found = scan("running-config", "snmp-server group FILLER v3 auth\n");
    assert_eq!(marks(&found.assets[0]), SIGNED);
    for text in [
        "snmp-server host 192.0.2.1",
        "snmp-server group FILLER v3 priv",
        "snmp-server host 192.0.2.1 version 3 priv FILLER",
        "snmp-server host 192.0.2.1 use-vrf FILLER",
        "! snmp-server host 192.0.2.1 traps FILLER",
        "no snmp-server host 192.0.2.1 traps FILLER",
    ] {
        assert!(scan("running-config", text).assets.is_empty(), "{text}");
    }
}

/// The other forms of a user: the ASA with `engineID` (Cisco ASA 9.16, "SNMP"),
/// IOS XR with `clear` or `encrypted` in front of each key (the guide of the
/// Cisco NCS 1002), and a user of another machine.
#[cfg(test)]
#[test]
fn a_user_of_snmp_has_its_cipher_in_every_form_of_the_line() {
    use crate::readers::{device_checks::rule, network::scan};
    let aes = |bits| Some((Family::Aes, Some(bits)));
    for (words, cipher) in [
        (
            "v3 engineID 80FF encrypted auth sha aa:bb priv aes 256 cc:dd",
            aes(256),
        ),
        ("v3 engineID 80FF encrypted auth sha aa:bb", None),
        (
            "v3 auth sha encrypted 0AFF priv aes 128 encrypted 0BFF",
            aes(128),
        ),
        (
            "v3 auth sha clear FILLER priv des56 clear FILLER",
            Some((Family::Des, None)),
        ),
        ("v3 auth sha encrypted 0AFF SystemOwner", None),
        (
            "v3 auth sha encrypted priv priv aes 128 encrypted 0BFF",
            aes(128),
        ),
        // The key is the word itself.
        ("v3 auth sha encrypted priv aes 128 FILLER", aes(128)),
        ("v3 auth sha encrypted access 10", None),
        ("v3 auth sha encrypted", None),
        ("remote 192.0.2.1 v3 auth sha FILLER", None),
        (
            "remote 192.0.2.1 udp-port 162 v3 auth sha FILLER priv aes 192 FILLER",
            aes(192),
        ),
        (
            "remote 192.0.2.1 udp-port 162 vrf FILLER v3 encrypted auth md5 FILLER",
            None,
        ),
    ] {
        let line = format!("snmp-server user FILLER FILLER {words}");
        let found = scan("running-config", &format!("hostname FILLER\n{line}\n"));
        let mut specs = found.assets.iter().filter_map(|asset| asset.spec());
        let of = specs.find(|spec| spec.family != Family::Hmac);
        let of = of.map(|spec| {
            (
                spec.family,
                spec.key_bits.filter(|_| spec.family == Family::Aes),
            )
        });
        assert_eq!(of, cipher, "{line}");
        assert_eq!(
            rule(found, "weak/no-encryption"),
            cipher.is_none(),
            "{line}"
        );
        let off = scan("running-config", &format!("hostname FILLER\n! {line}\n"));
        assert!(off.assets.is_empty(), "{line}");
    }
    // A form that is not known: nothing is claimed.
    let line = "snmp-server user FILLER FILLER v3 auth sha 9 FILLER priv aes 128 FILLER\n";
    assert!(!rule(scan("running-config", line), "weak/no-encryption"));
    // Cut off in front of the engine, and a user without keys as before.
    let line = "snmp-server user FILLER FILLER v3 engineID";
    let cut = scan("running-config", line);
    assert!(rule(cut, "review/not-identified"));
    assert!(!rule(scan("running-config", line), "weak/no-encryption"));
    let line = "snmp-server user FILLER FILLER v3\n";
    assert!(rule(scan("running-config", line), "weak/no-encryption"));
    let line = "snmp-server user FILLER FILLER remote 192.0.2.1 v2c\n";
    assert!(rule(scan("running-config", line), "weak/protocol-version"));
}

/// RFC 3411, section 3.4.3: a user with a key to sign and none to encrypt.
#[cfg(test)]
#[test]
fn a_user_of_snmp_without_privacy_has_no_encryption() {
    use crate::readers::{device_checks::rule, network::scan};
    for (line, open) in [
        ("snmp-server user FILLER FILLER v3 auth sha FILLER", true),
        (
            "snmp-server user FILLER FILLER v3 auth sha-2 256 FILLER",
            true,
        ),
        (
            "snmp-server user FILLER FILLER v3 encrypted auth md5 FILLER access 10",
            true,
        ),
        ("snmp-server user FILLER FILLER v3", true),
        ("snmp-server user FILLER FILLER auth sha FILLER", true),
        ("snmp-server group FILLER v3 auth", true),
        (
            "snmp-server user FILLER FILLER v3 auth sha FILLER priv aes 128 FILLER",
            false,
        ),
        (
            "snmp-server user FILLER FILLER v3 auth sha priv priv aes 256 FILLER",
            false,
        ),
        (
            "snmp-server user FILLER FILLER auth sha FILLER priv aes-128 FILLER",
            false,
        ),
        (
            "snmp-server user FILLER FILLER auth sha FILLER priv FILLER",
            false,
        ),
        ("snmp-server group FILLER v3 priv", false),
        ("! snmp-server user FILLER FILLER v3 auth sha FILLER", false),
        (
            "no snmp-server user FILLER FILLER v3 auth sha FILLER",
            false,
        ),
        // Cut off: what is missing is not known.
        (
            "snmp-server user FILLER FILLER v3 auth sha FILLER priv",
            false,
        ),
        ("snmp-server user FILLER FILLER v3 auth", false),
    ] {
        let found = scan("running-config", &format!("hostname FILLER\n{line}\n"));
        assert_eq!(rule(found, "weak/no-encryption"), open, "{line}");
    }
}
