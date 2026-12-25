//! TLS in `turnserver.conf` of coturn.
//!
//! What its words say, by `mainrelay.c` of the releases 4.5.2, 4.6.0, 4.6.2,
//! 4.6.3 and 4.7.0 and of the source after them:
//!
//! - `tlsv1` and `tlsv1_1` are words of 4.7.0 and later. Each of them sets the
//!   lowest version, `tlsv1_1` always after `tlsv1`: the program goes by its own
//!   order and not by that of the lines, so with both it is TLS 1.1. Up to
//!   4.6.3 there are `no-tlsv1` and `no-tlsv1_1` in their place. A release that
//!   does not know a word warns of it and goes on.
//! - `no-tlsv1_2` makes TLS 1.3 the lowest version. Up to 4.6.0 it takes
//!   TLS 1.2 away and nothing else.
//! - A word can have a value (`get_bool_value`), and without one it says yes.
//! - `no-tls` takes away the listeners with TLS, and `no-dtls` those with DTLS.
//!   After 4.7.0 the source starts DTLS with the word `dtls` only.
//! - Of two lines for one setting the last one counts (`set_option`), but the
//!   addresses to listen on add up.

use super::{directory, lines, programs, Found};
use crate::model::{AlgorithmSpec, Basis, Family};
use crate::readers::network::DEFAULT;
use crate::readers::tlsconf::{Policy, Version};
use crate::readers::tlsoff::{only_here, Off, Reach};
use std::collections::BTreeMap;

pub(super) const PRODUCT: &str = "coturn";

/// The settings that are read.
const NAMES: &[&str] = &[
    "no-tls",
    "no-dtls",
    "dtls",
    "tlsv1",
    "tlsv1_1",
    "no-tlsv1",
    "no-tlsv1_1",
    "no-tlsv1_2",
    "cipher-list",
    "ec-curve-name",
    "dh566",
    "dh1066",
    "dh-file",
];

/// The words that say something of the versions, and which one it is.
const VERSIONS: &[(&str, Version)] = &[
    ("tlsv1", Version::Tls10),
    ("tlsv1_1", Version::Tls11),
    ("no-tlsv1", Version::Tls10),
    ("no-tlsv1_1", Version::Tls11),
    ("no-tlsv1_2", Version::Tls12),
];

/// How many lines that do not count are named.
const MOST_NAMED: usize = 12;

/// What the value of a word says. Nothing, where the server does not start
/// with it.
fn says_yes(value: &str) -> Option<bool> {
    match value.chars().next() {
        None | Some('1'..='9' | 'y' | 'Y' | 't' | 'T') => Some(true),
        Some('0' | 'n' | 'N' | 'f' | 'F') => Some(false),
        _ => match value {
            "on" | "ON" | "On" => Some(true),
            "off" | "OFF" | "Off" => Some(false),
            _ => None,
        },
    }
}

/// The lines that count for each setting.
#[derive(Default)]
struct Lines<'a> {
    set: BTreeMap<&'static str, (u32, &'a str)>,
    /// What is said of the lines that a later one sets again
    again: Vec<String>,
    /// The addresses to listen on
    addresses: Vec<&'a str>,
}

impl<'a> Lines<'a> {
    fn of(data: &'a str) -> Self {
        let mut all = Self::default();
        for (n, line) in lines(data) {
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let (name, value) = programs::setting(line);
            if name == "listening-ip" {
                all.addresses.push(value);
            }
            let Some(name) = NAMES.iter().find(|known| **known == name) else {
                continue;
            };
            let before = all.set.insert(name, (n, value));
            if let Some((before, _)) = before.filter(|_| all.again.len() < MOST_NAMED) {
                all.again.push(format!(
                    "line {before} ({name}): line {n} sets it again, and the last one counts"
                ));
            }
        }
        all
    }

    /// The line of a word that says yes.
    fn yes(&self, name: &str) -> Option<u32> {
        let (line, value) = self.set.get(name)?;
        (says_yes(value) == Some(true)).then_some(*line)
    }

    /// The line and the value of a setting that has one.
    fn value(&self, name: &str) -> Option<(u32, &'a str)> {
        let set = self.set.get(name).copied();
        set.filter(|(_, value)| !value.is_empty())
    }

    /// Whether only the own computer reaches the server. Without an address it
    /// listens on every one.
    fn is_here(&self) -> bool {
        let mut all = self.addresses.iter();
        !self.addresses.is_empty() && all.all(|address| !address.is_empty() && only_here(address))
    }
}

pub(super) fn read(data: &str, rel: &str, out: &mut Found) {
    let all = Lines::of(data);
    let (no_tls, no_dtls, dtls) = (all.yes("no-tls"), all.yes("no-dtls"), all.yes("dtls"));
    let switches = |name: &str| matches!(name, "no-tls" | "no-dtls" | "dtls");
    let rest = all.set.iter().filter(|(name, _)| !switches(name));
    if let (Some(tls), Some(datagrams), None) = (no_tls, no_dtls, dtls) {
        let (setting, line) = if tls < datagrams {
            (format!("no-tls, line {tls}, and no-dtls"), datagrams)
        } else {
            (format!("no-dtls, line {datagrams}, and no-tls"), tls)
        };
        let reach = if all.is_here() {
            Reach::Here
        } else {
            Reach::Server(None)
        };
        let mut off = Off::new(PRODUCT, line, &setting, reach);
        off.lines = rest.map(|(_, (line, _))| *line).collect();
        off.emit(rel, Basis::Read, out);
        return;
    }
    // Without another word about TLS there is nothing to say.
    let Some(first) = rest.map(|(_, (line, _))| *line).min().or(no_tls) else {
        return;
    };
    let mut policy = Policy::new(PRODUCT, "", first);
    for why in &all.again {
        policy.not_counted(why.clone());
    }
    if let Some(line) = no_tls {
        dtls_alone(&all, line, &mut policy);
        if dtls.is_none() {
            policy.note(
                programs::NOT_SET,
                format!(
                    "no-tls in line {line} takes TLS away and leaves DTLS. After 4.7.0 coturn \
                     starts DTLS only with dtls, which nothing here switches on"
                ),
            );
        }
    } else {
        versions(&all, &mut policy);
    }
    if let Some((line, list)) = all.value("cipher-list") {
        directory::ciphers(&mut policy, line, list);
    }
    if let Some((line, name)) = all.value("ec-curve-name") {
        policy.groups(line, name);
    }
    // "Flags --dh566 and --dh1066 are ignored when the DH key is taken from a
    // file." The last one of the two counts.
    let sizes = [("dh566", 566), ("dh1066", 1_066)];
    let sizes = sizes.map(|(name, bits)| all.yes(name).map(|line| (line, bits)));
    if let Some((line, bits)) = sizes.into_iter().flatten().max() {
        if all.value("dh-file").is_none() {
            let spec = AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
            policy.uses(line, "keyExchange", spec);
        }
    }
    policy.emit(rel, out);
}

/// The versions of the listeners with TLS.
fn versions(all: &Lines<'_>, policy: &mut Policy) {
    let value = |name: &str| all.set.get(name).map(|(_, value)| says_yes(value));
    if VERSIONS.iter().any(|(name, _)| value(name) == Some(None)) {
        policy.note("tls.versions.notRecognised", programs::UNKNOWN);
    }
    // The words of one kind that say yes, with their versions.
    let words = |old: bool| {
        let own = VERSIONS.iter().filter(move |(name, version)| {
            *version != Version::Tls12 && name.starts_with("no-") == old
        });
        let own = own.filter(|(name, _)| all.yes(name).is_some());
        own.copied().collect::<Vec<_>>()
    };
    let (lowest, old) = (words(false), words(true));
    let off: Vec<&str> = old.iter().map(|(_, version)| version.label()).collect();
    let off = off.join(", ");
    if all.yes("no-tlsv1_2").is_some() {
        policy.at_least(Version::Tls13);
        policy.note(
            "tls.versions.note",
            "up to coturn 4.6.0 no-tlsv1_2 takes TLS 1.2 away and leaves the versions before it. \
             DTLS, where it is on, is left with DTLS 1.0",
        );
    } else if let Some((_, version)) = lowest.last() {
        policy.at_least(*version);
        if !old.is_empty() {
            let named = |words: &[(&str, Version)]| {
                let names: Vec<&str> = words.iter().map(|(name, _)| *name).collect();
                names.join(" and ")
            };
            policy.note(
                "tls.versions.note",
                format!(
                    "{} count from coturn 4.7.0 on. Up to 4.6.3 {} count in their place, with \
                     {off} off",
                    named(&lowest),
                    named(&old)
                ),
            );
        }
    } else if !old.is_empty() {
        policy.note("tls.versions.off", off);
    } else if VERSIONS
        .iter()
        .any(|(name, _)| value(name) == Some(Some(false)))
    {
        policy.note("tls.versions", DEFAULT);
    }
}

/// The versions of the listeners with DTLS, where `no-tls` in a line takes away
/// those with TLS. `tlsv1` and `tlsv1_1` say nothing of them.
fn dtls_alone(all: &Lines<'_>, line: u32, policy: &mut Policy) {
    if VERSIONS.iter().any(|(name, _)| all.set.contains_key(name)) {
        policy.note("tls.versions", DEFAULT);
    }
    for name in ["tlsv1", "tlsv1_1"] {
        if let Some(own) = all.yes(name) {
            policy.not_counted(format!(
                "line {own} ({name}): line {line} takes away the listeners that it is for"
            ));
        }
    }
    if all.yes("no-tlsv1").is_some() {
        policy.note("tls.versions.off", "DTLS 1.0");
    } else if all.yes("no-tlsv1_2").is_some() {
        policy.note("tls.versions", "DTLS 1.0");
        policy.note(
            "protocol.weakVersion",
            "DTLS 1.0 is the highest version allowed",
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::network::{at, scan};

    const NAME: &str = "turnserver.conf";

    /// What the entries for one text say under a name. A server has an entry
    /// for each of its versions, and they say the same.
    fn told(text: &str, name: &str) -> Vec<String> {
        let found = scan(NAME, text);
        let all = found.assets.iter();
        let all = all.filter_map(|asset| asset.properties.get(name));
        let mut all: Vec<String> = all.cloned().collect();
        all.dedup();
        all
    }

    fn versions_of(text: &str) -> Vec<String> {
        told(text, "tls.versions")
    }

    /// `openssl_load_certificates` of 4.7.0.
    #[test]
    fn each_word_sets_the_lowest_version() {
        for (text, wanted) in [
            ("tlsv1\n", "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1_1\n", "TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1\ntlsv1_1\n", "TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1_1\ntlsv1\n", "TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1\nno-tlsv1_2\n", "TLS 1.3"),
            ("\t tlsv1 = yes \n", "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1=On\n", "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1=\"1\"\r\n", "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"),
            ("tlsv1=0\ntlsv1=1\n", "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"),
        ] {
            assert_eq!(versions_of(text), [wanted], "{text}");
            let weak = !told(text, "protocol.weakVersion").is_empty();
            assert_eq!(weak, wanted != "TLS 1.3", "{text}");
        }
    }

    /// `get_bool_value`.
    #[test]
    fn a_word_that_says_no_switches_nothing_on() {
        for value in ["0", "no", "false", "False", "off", "OFF", "n", "none"] {
            let text = format!("tlsv1={value}\ntlsv1_1 {value}\nno-tlsv1_2={value}\ncipher-list=AES128-GCM-SHA256\n");
            assert_eq!(versions_of(&text), ["left to the default"], "{value}");
            assert!(told(&text, "protocol.weakVersion").is_empty(), "{value}");
            assert!(told(&text, "tls.versions.off").is_empty(), "{value}");
            assert!(at(&scan(NAME, &text), 4, Family::Aes), "{value}");
        }
        // Set twice, and the last line says no.
        let text = "tlsv1\ntlsv1=0\n";
        assert_eq!(versions_of(text), ["left to the default"]);
        assert_eq!(
            told(text, "tls.setting.notInEffect"),
            ["line 1 (tlsv1): line 2 sets it again, and the last one counts"]
        );
        // The server does not start with this one.
        let text = "tlsv1=maybe\n";
        assert_eq!(
            told(text, "tls.versions.notRecognised"),
            [programs::UNKNOWN]
        );
        assert!(told(text, "protocol.weakVersion").is_empty());
        assert!(scan(NAME, "#tlsv1\n # tlsv1_1\n").assets.is_empty());
    }

    #[test]
    fn the_words_of_two_releases_are_told_apart() {
        let text = "tlsv1\ntlsv1_1\nno-tlsv1\nno-tlsv1_1\n";
        assert_eq!(versions_of(text), ["TLS 1.1, TLS 1.2, TLS 1.3"]);
        assert!(told(text, "tls.versions.off").is_empty());
        assert_eq!(
            told(text, "tls.versions.note"),
            ["tlsv1 and tlsv1_1 count from coturn 4.7.0 on. Up to 4.6.3 no-tlsv1 and no-tlsv1_1 count in their place, with TLS 1.0, TLS 1.1 off"]
        );
        let old = "no-tlsv1\nno-tlsv1_1\ncipher-list=\"AES128-SHA\"\nec-curve-name=prime256v1\n";
        assert_eq!(told(old, "tls.versions.off"), ["TLS 1.0, TLS 1.1"]);
        assert!(told(old, "tls.versions.note").is_empty());
        assert!(told(old, "protocol.weakVersion").is_empty());
        let found = scan(NAME, old);
        assert!(at(&found, 3, Family::Aes) && at(&found, 4, Family::Ecdh));
        assert_eq!(
            told("no-tlsv1=0\nno-tlsv1_1\n", "tls.versions.off"),
            ["TLS 1.1"]
        );
        let last = "no-tlsv1\nno-tlsv1_1\nno-tlsv1_2\n";
        assert_eq!(versions_of(last), ["TLS 1.3"]);
        assert!(told(last, "tls.versions.note")[0].starts_with("up to coturn 4.6.0"));
    }

    #[test]
    fn without_its_listeners_nothing_of_tls_is_in_use() {
        let rest = "tlsv1\ncipher-list=\"DES-CBC3-SHA\"\n";
        let text = format!("{rest}no-tls\nno-dtls\n");
        let found = scan(NAME, &text);
        assert_eq!(found.assets.len(), 1);
        assert!(!at(&found, 2, Family::TripleDes));
        assert_eq!(
            told(&text, "tls.switchedOff"),
            ["no-tls, line 3, and no-dtls, line 4"]
        );
        assert_eq!(
            told(&text, "tls.setting.notInEffect"),
            ["line 1, line 2: line 4 switches TLS off"]
        );
        assert_eq!(told(&text, "protocol.noEncryption").len(), 1);
        // Only this computer reaches it, and one more address.
        let here = format!("{text}listening-ip=127.0.0.1\nlistening-ip=::1\n");
        assert!(told(&here, "protocol.noEncryption").is_empty());
        let there = format!("{here}listening-ip=192.0.2.1\n");
        assert_eq!(told(&there, "protocol.noEncryption").len(), 1);
        // One of them is left, by a value or by the word of the later source.
        for on in [
            "no-tls=0\nno-dtls\n",
            "no-tls\nno-tls=no\nno-dtls\n",
            "no-dtls\n",
        ] {
            let text = format!("{rest}{on}");
            assert_eq!(
                versions_of(&text),
                ["TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3"],
                "{on}"
            );
            assert!(at(&scan(NAME, &text), 2, Family::TripleDes), "{on}");
        }
        for on in ["no-tls\n", "no-tls\nno-dtls\ndtls\n"] {
            let text = format!("{rest}{on}");
            assert_eq!(versions_of(&text), ["left to the default"], "{on}");
            assert!(at(&scan(NAME, &text), 2, Family::TripleDes), "{on}");
            assert_eq!(
                told(&text, "tls.setting.notInEffect"),
                ["line 1 (tlsv1): line 3 takes away the listeners that it is for"],
                "{on}"
            );
            let open = told(&text, programs::NOT_SET);
            assert_eq!(open.len(), usize::from(on == "no-tls\n"), "{on}");
        }
        // The words that hold for DTLS too.
        let text = "no-tls\nno-tlsv1_2\n";
        assert_eq!(versions_of(text), ["DTLS 1.0"]);
        assert_eq!(
            told(text, "protocol.weakVersion"),
            ["DTLS 1.0 is the highest version allowed"]
        );
        let text = "no-tls\nno-tlsv1\n";
        assert_eq!(told(text, "tls.versions.off"), ["DTLS 1.0"]);
        assert!(told(text, "protocol.weakVersion").is_empty());
    }

    #[test]
    fn the_small_keys_for_diffie_hellman_are_read() {
        let bits = |text: &str| {
            let found = scan(NAME, text);
            let specs = found.assets.iter().filter_map(|asset| asset.spec());
            let own = specs.filter(|spec| spec.family == Family::Dh);
            own.map(|spec| spec.key_bits.unwrap_or(0))
                .collect::<Vec<_>>()
        };
        assert_eq!(bits("dh566\n"), [566]);
        assert_eq!(bits("dh566\ndh1066\n"), [1_066]);
        assert!(bits("dh566=0\n").is_empty());
        assert!(bits("dh566\ndh-file=/etc/coturn/dh.pem\n").is_empty());
    }
}
