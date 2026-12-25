//! What is set for a whole system: the cryptographic policy of Fedora and Red
//! Hat Enterprise Linux, keys for IPsec that `setkey` puts in by hand, and the
//! keys and certificates that Ansible makes.
//!
//! - crypto-policies(7), "Crypto policy definition format", and
//!   update-crypto-policies(8): `state/CURRENT.pol` is the policy in force.
//!   In what order the lines count, the older names and the form of `config`
//!   are from `cryptopolicies.py` and `update-crypto-policies.py`.
//! - setkey(8) of ipsec-tools, NetBSD and FreeBSD.
//! - Ansible: see [`super::ansible`].
use super::{ansible, lines, Setting};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{names, tls_names};
use crate::model::{AlgorithmSpec, Family, Found, HashAlg, Mode, ProtocolType, RsaScheme};
use crate::readers::network::{self, NO_INTEGRITY};
use crate::readers::tlsconf::Version;
use crate::readers::Ctx;
use std::collections::{BTreeMap, BTreeSet};

/// What this reader looks for.
pub(in crate::readers) const ABOUT: &str =
    "What is set for a whole system: the cryptographic policy of Fedora and Red Hat \
     (crypto-policies), keys for IPsec set by hand (setkey), and the keys, parameters and \
     certificates that Ansible makes (community.crypto)";

/// The definitions that come with the system. What counts is the policy that
/// is put together from them, in `state/CURRENT.pol`.
pub(in crate::readers) const SHIPPED: &str = "usr/share/crypto-policies/policies/";

const POLICY: &str = "System-wide cryptographic policy";
/// The state of the policy in `state/CURRENT.pol`.
const IN_FORCE: &str = "in force";
const SETKEY: &str = "IPsec keys set by hand (setkey)";

/// The options in front of an algorithm, with any white space around them.
const SETKEY_WORDS: &[&str] = &["-e", "-a"];

/// The options of a policy that this reader looks at. The last seven are
/// older names: they still count, and stand for one of the others.
const OPTIONS: [&str; 19] = [
    "cipher",
    "mac",
    "hash",
    "sign",
    "group",
    "key_exchange",
    "protocol",
    "min_rsa_size",
    "min_dh_size",
    "min_dsa_size",
    "min_ec_size",
    "sha1_in_certs",
    "sha1_in_dnssec",
    "tls_cipher",
    "ssh_cipher",
    "ssh_group",
    "ike_protocol",
    "min_tls_version",
    "min_dtls_version",
];

/// The versions of TLS and of DTLS that a policy knows, the latest first.
const TLS_VERSIONS: [&str; 6] = ["TLS1.3", "TLS1.2", "TLS1.1", "TLS1.0", "SSL3.0", "SSL2.0"];
const DTLS_VERSIONS: [&str; 3] = ["DTLS1.2", "DTLS1.0", "DTLS0.9"];
const IKE_VERSIONS: [&str; 2] = ["IKEV2", "IKEV1"];

/// The programs that a policy is written for, each with the names under which
/// a scope (the part behind `@`) reaches it.
const PROGRAMS: [&[&str]; 18] = [
    &["bind", "dnssec"],
    &["gnutls", "tls", "ssl"],
    &["java-tls", "tls", "ssl"],
    &["krb5", "kerberos"],
    &["libreswan", "ipsec", "ike"],
    &["libssh", "ssh"],
    &["nss"],
    &["nss", "nss-tls", "tls", "ssl"],
    &["nss", "pkcs12", "nss-pkcs12"],
    &[
        "nss",
        "pkcs12",
        "pkcs12-import",
        "nss-pkcs12",
        "nss-pkcs12-import",
    ],
    &["nss", "smime", "nss-smime"],
    &[
        "nss",
        "smime",
        "smime-import",
        "nss-smime",
        "nss-smime-import",
    ],
    &["openssh", "ssh"],
    &["openssh-client", "openssh", "ssh"],
    &["openssh-server", "openssh", "ssh"],
    &["openssl", "tls", "ssl"],
    &["sequoia"],
    &["rpm", "rpm-sequoia"],
];

/// The bit for all other programs, and the bits for every program.
const OTHERS: u32 = 1 << 18;
const EVERYWHERE: u32 = (1 << 19) - 1;

/// The most words and lines that are read of one policy. A real one has some
/// hundreds.
const MAX_WORDS: usize = 20_000;

/// The longest word that is compared. The longest name that crypto-policies
/// knows has 29 characters.
const MAX_WORD: usize = 100;

/// The most work for comparing names with patterns in one policy, in
/// characters of the pattern times characters of the name. A real one needs
/// less than a hundredth of it.
const MAX_COMPARED: usize = 100_000_000;

/// What makes a word a pattern.
const WILD: [char; 3] = ['*', '?', '['];

/// One piece of a pattern.
enum Piece {
    /// `*`, any text
    Any,
    /// `?`, any character
    One,
    Is(char),
    /// `[A-Z]`, one of these characters, or with `!` one of all others
    Of(bool, Vec<(char, char)>),
}

/// A pattern as Python's `fnmatch` reads it.
struct Pattern(Vec<Piece>);

impl Pattern {
    fn new(text: &str) -> Self {
        let mut pieces = Vec::new();
        let mut rest = text;
        while let Some(c) = rest.chars().next() {
            rest = rest.get(c.len_utf8()..).unwrap_or_default();
            pieces.push(match c {
                '*' => Piece::Any,
                '?' => Piece::One,
                '[' => match Self::set(rest) {
                    Some((piece, after)) => {
                        rest = after;
                        piece
                    }
                    None => Piece::Is(c),
                },
                _ => Piece::Is(c),
            });
        }
        Self(pieces)
    }

    /// What stands behind `[`, up to its `]`. One that directly follows the
    /// beginning is a character of the set. Without an end there is no set.
    fn set(text: &str) -> Option<(Piece, &str)> {
        let (not, body) = match text.strip_prefix('!') {
            Some(body) => (true, body),
            None => (false, text),
        };
        let first = body.chars().next()?.len_utf8();
        let end = first + body.get(first..)?.find(']')?;
        let mut chars = body.get(..end)?.chars().peekable();
        let mut ranges = Vec::new();
        while let Some(from) = chars.next() {
            let mut ahead = chars.clone();
            let to = match (ahead.next(), ahead.next()) {
                (Some('-'), Some(to)) => {
                    chars.nth(1);
                    to
                }
                _ => from,
            };
            ranges.push((from, to));
        }
        Some((Piece::Of(not, ranges), body.get(end + 1..)?))
    }

    /// Whether a name fits the whole pattern.
    fn fits(&self, name: &str) -> bool {
        let name: Vec<char> = name.chars().collect();
        let (mut p, mut n) = (0, 0);
        let mut star: Option<(usize, usize)> = None;
        loop {
            let hit = match (self.0.get(p), name.get(n)) {
                (None, None) => return true,
                (Some(Piece::Any), _) => {
                    p += 1;
                    star = Some((p, n));
                    continue;
                }
                (Some(Piece::One), Some(_)) => true,
                (Some(Piece::Is(a)), Some(b)) => a == b,
                (Some(Piece::Of(not, ranges)), Some(c)) => {
                    ranges.iter().any(|(from, to)| from <= c && c <= to) != *not
                }
                _ => false,
            };
            if hit {
                p += 1;
                n += 1;
                continue;
            }
            // Let the last star take one character more.
            match star {
                Some((after, taken)) if taken < name.len() => {
                    p = after;
                    n = taken + 1;
                    star = Some((after, n));
                }
                _ => return false,
            }
        }
    }
}

/// The programs that a scope reaches, such as `tls`, `!{ssh,ipsec}` or `nss-*`.
fn reached(scope: &str) -> u32 {
    if scope.is_empty() {
        return EVERYWHERE;
    }
    let (not, names) = match scope.strip_prefix('!') {
        Some(rest) => (true, rest),
        None => (false, scope),
    };
    let names = names
        .strip_prefix('{')
        .and_then(|rest| rest.strip_suffix('}'))
        .unwrap_or(names);
    let patterns: Vec<Pattern> = names.split(',').map(Pattern::new).collect();
    let mut bits = 0;
    for (i, program) in PROGRAMS.iter().enumerate() {
        let hit = |pattern: &Pattern| program.iter().any(|name| pattern.fits(name));
        if patterns.iter().any(hit) {
            bits |= 1 << i;
        }
    }
    if not {
        EVERYWHERE & !bits
    } else {
        bits & !OTHERS
    }
}

/// An option with the part behind `@`, which says for which programs it is.
fn option(line: &str) -> Option<(&'static str, &str, &str)> {
    let (key, value) = line.split_once('=')?;
    let (name, scope) = key.trim().split_once('@').unwrap_or((key.trim(), ""));
    let name = OPTIONS.into_iter().find(|known| *known == name)?;
    Some((name, scope.trim(), value.trim()))
}

/// What a word of a policy allows.
enum Allowed {
    Algorithm(&'static str, AlgorithmSpec),
    /// Nothing of its own: a cipher that comes with its own integrity, a key
    /// that both sides have already
    Nothing,
    Unknown,
}

/// The way in which two sides agree on a key, by the words of TLS.
fn key_exchange(word: &str) -> Allowed {
    let spec = match word {
        "PSK" | "ANON" => return Allowed::Nothing,
        "RSA" | "RSA-PSK" => AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption),
        "KEM-ECDH" | "ECDH" => AlgorithmSpec::new(Family::Ecdh),
        "DH" => AlgorithmSpec::new(Family::Dh),
        _ if word.starts_with("ECDHE") => AlgorithmSpec::new(Family::Ecdh).ephemeral(),
        _ if word.starts_with("DHE") => AlgorithmSpec::new(Family::Dh).ephemeral(),
        _ => return Allowed::Unknown,
    };
    Allowed::Algorithm("keyExchange", spec)
}

fn allowed(option: &str, word: &str) -> Allowed {
    let word = word.to_ascii_uppercase();
    let (role, spec) = match option {
        "cipher" => ("encryption", names::parse(&word)),
        "mac" if word == "AEAD" => return Allowed::Nothing,
        "mac" => ("mac", names::parse(&word)),
        "hash" => ("digest", names::parse(&word)),
        "sign" => {
            // With a key in a FIDO token, and with a key that has no mark for
            // PSS: the algorithm is the same.
            let name = word.replace("-FIDO", "").replace("-RSAE-", "-");
            ("signature", names::parse(&name))
        }
        // No group of RFC 7919 has these sizes: only the size is known.
        "group" if matches!(word.as_str(), "FFDHE-1024" | "FFDHE-1536") => {
            let bits = if word == "FFDHE-1024" { 1024 } else { 1536 };
            let spec = AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
            ("keyExchange", Some(spec))
        }
        "group" => (
            "keyExchange",
            tls_names::group(&word).or_else(|| names::parse(&word)),
        ),
        _ => return key_exchange(&word),
    };
    spec.map_or(Allowed::Unknown, |spec| Allowed::Algorithm(role, spec))
}

/// A version of a protocol, as a policy writes it, and what is wrong with it.
fn protocol(word: &str) -> Option<(String, Option<String>)> {
    let plain = word.to_ascii_uppercase();
    if let Some(version) = plain.strip_prefix("DTLS") {
        let old = version == "1.0" || version == "0.9";
        return matches!(version, "0.9" | "1.0" | "1.2" | "1.3").then(|| {
            let label = format!("DTLS {version}");
            let why = old.then(|| format!("{label} is enabled"));
            (label, why)
        });
    }
    match plain.as_str() {
        "IKEV1" => Some(("IKEv1".into(), Some("IKEv1 is enabled".into()))),
        "IKEV2" => Some(("IKEv2".into(), None)),
        _ => {
            let version = Version::parse(&plain)?;
            Some((version.label().into(), version.weak().map(Into::into)))
        }
    }
}

/// One line of a policy, with the older names turned into the others.
struct Directive {
    line: u32,
    option: &'static str,
    scope: String,
    value: String,
}

/// What an older name stands for. The number says when it counts: the four
/// lists are put behind all other lines of the file, one name after the other.
fn older(
    name: &'static str,
    scope: &str,
    value: &str,
) -> Vec<(usize, &'static str, String, String)> {
    let one = |at, option, scope: &str, value: &str| vec![(at, option, scope.into(), value.into())];
    let least = |versions: &[&str]| {
        let known = versions.iter().position(|v| *v == value);
        let out: Vec<String> = match known {
            Some(at) => versions
                .iter()
                .skip(at + 1)
                .map(|v| format!("-{v}"))
                .collect(),
            // `0` sets no limit. Anything else is no version.
            None if value == "0" => Vec::new(),
            None => vec![format!("{value}+")],
        };
        if out.is_empty() {
            Vec::new()
        } else {
            one(0, "protocol", "TLS", &out.join(" "))
        }
    };
    match name {
        "tls_cipher" => one(1, "cipher", "TLS", value),
        "ssh_cipher" => one(2, "cipher", "SSH", value),
        "ssh_group" => one(3, "group", "SSH", value),
        "ike_protocol" => one(4, "protocol", "IKE", value),
        "min_tls_version" => least(&TLS_VERSIONS),
        "min_dtls_version" => least(&DTLS_VERSIONS),
        "sha1_in_dnssec" => {
            let (hash, sign) = match value {
                "1" => ("SHA1+", "RSA-SHA1+ ECDSA-SHA1+"),
                "0" => ("-SHA1", "-RSA-SHA1 -ECDSA-SHA1"),
                _ => return one(0, "hash", "DNSSec", "?+"),
            };
            let mut both = one(0, "hash", "DNSSec", hash);
            both.extend(one(0, "sign", "DNSSec", sign));
            both
        }
        _ => one(0, name, scope, value),
    }
}

/// A word of a list, or a number, that counts for some programs.
struct Counted<T> {
    line: u32,
    is: T,
    /// The programs for which no later line replaces it or takes it out
    programs: u32,
}

/// What a policy says for some of the programs, or for all, once every line
/// has been taken in its order.
#[derive(Default)]
struct Scope {
    /// As it is written
    name: String,
    lists: BTreeMap<&'static str, Vec<Counted<String>>>,
    numbers: BTreeMap<&'static str, Counted<u32>>,
    /// Lines of which something does not count: a later one replaces it or
    /// takes it out
    replaced: BTreeSet<(u32, &'static str)>,
    /// A size that is no number
    no_number: Option<u32>,
    /// A line with a list and changes to it at once
    mixed: bool,
    /// A word that is too long for a name
    too_long: Option<u32>,
}

impl Scope {
    /// The programs for which something here still counts after a later line
    /// for `gone` has replaced it or taken it out.
    fn left(counted: u32, gone: u32) -> u32 {
        if gone == EVERYWHERE {
            0
        } else {
            counted & !gone
        }
    }

    /// Takes the words out for which `fits` is true, for these programs.
    fn take_out(&mut self, option: &'static str, programs: u32, fits: impl Fn(&str) -> bool) {
        let replaced = &mut self.replaced;
        if let Some(list) = self.lists.get_mut(option) {
            list.retain_mut(|word| {
                if (word.programs & programs == 0 && programs != EVERYWHERE) || !fits(&word.is) {
                    return true;
                }
                word.programs = Self::left(word.programs, programs);
                if word.programs == 0 {
                    replaced.insert((word.line, option));
                }
                word.programs != 0
            });
        }
    }

    fn emit(self, state: &'static str, unused: &BTreeSet<&str>, rel: &str, out: &mut Found) {
        let words = self.lists.values().flatten().map(|word| word.line);
        let numbers = self.numbers.iter();
        let numbers = numbers.filter(|(name, n)| **name != "sha1_in_certs" || n.is > 0);
        let lines = words.chain(numbers.map(|(_, n)| n.line));
        let lines = lines.chain(self.no_number).chain(self.too_long);
        let Some(line) = lines.min() else {
            return;
        };
        let mut setting = Setting::new(POLICY, ProtocolType::Other, line);
        setting.note("policy.state", state);
        let plain = |c: char| c.is_ascii_alphanumeric() || "-_,!{}* ".contains(c);
        if !self.name.is_empty() && self.name.chars().all(plain) && self.name.len() <= 100 {
            setting.note("policy.scope", self.name.as_str());
        }
        if self.mixed {
            setting.note(
                "policy.note",
                "a line gives a list and changes to it at once, which crypto-policies refuses",
            );
        }
        if self.no_number.is_some() {
            setting.unknown("policy.smallestKeys.notRecognised");
        }
        if self.too_long.is_some() {
            setting.unknown("policy.algorithms.notRecognised");
        }
        let mut versions = Vec::new();
        let mut weak = Vec::new();
        for (option, list) in &self.lists {
            for Counted { line, is: word, .. } in list {
                if *option == "protocol" {
                    match protocol(word) {
                        Some((label, why)) => {
                            versions.push(label);
                            weak.extend(why);
                        }
                        None => setting.unknown("policy.protocols.notRecognised"),
                    }
                } else {
                    algorithm(&mut setting, *line, option, word);
                }
            }
        }
        let mut sizes: Vec<(u32, String)> = Vec::new();
        for (option, counted) in &self.numbers {
            let Counted {
                line, is: number, ..
            } = counted;
            let (kind, family) = match *option {
                "min_rsa_size" => ("RSA", Family::Rsa),
                "min_dh_size" => ("DH", Family::Dh),
                "min_dsa_size" => ("DSA", Family::Dsa),
                "min_ec_size" => ("EC", Family::Ec),
                _ => {
                    if *number > 0 {
                        setting.note("policy.sha1InCertificates", "allowed");
                    }
                    continue;
                }
            };
            sizes.push((*line, format!("{kind} {number}")));
            // Below what NIST SP 800-131A takes: the policy lets such keys in.
            let least = if family == Family::Ec { 224 } else { 2048 };
            if (1..least).contains(number) && !unused.contains(option) {
                setting.algorithm(*line, "algorithm", AlgorithmSpec::new(family).bits(*number));
            }
        }
        sizes.sort();
        let sizes: Vec<String> = sizes.into_iter().map(|(_, size)| size).collect();
        let replaced = self.replaced.iter().take(20);
        let replaced: Vec<String> = replaced
            .map(|(line, option)| format!("{option} in line {line}"))
            .collect();
        for (name, words) in [
            ("policy.protocols", versions),
            ("protocol.weakVersion", weak),
            ("policy.smallestKeys", sizes),
            ("policy.notInEffect", replaced),
        ] {
            if !words.is_empty() {
                setting.note(name, words.join(", "));
            }
        }
        setting.emit(rel, out);
    }
}

/// What one word of a list allows.
fn algorithm(setting: &mut Setting, line: u32, option: &str, word: &str) {
    match (option, word) {
        (_, "NULL") => setting.note(
            "protocol.noEncryption",
            "the policy allows a cipher that does not encrypt",
        ),
        ("key_exchange", "ANON") => setting.note(
            "tls.permits.anonymous",
            "the policy allows a key exchange in which nobody proves who they are",
        ),
        ("key_exchange", "EXPORT") => setting.note(
            "tls.permits.export",
            "the policy allows the key exchange of the export cipher suites",
        ),
        // Which names a pattern stands for, the release decides.
        _ if word.contains(WILD) => {
            setting.unknown("policy.algorithms.notRecognised");
        }
        _ => match allowed(option, word) {
            Allowed::Algorithm(role, spec) => setting.algorithm(line, role, spec),
            Allowed::Nothing => {}
            Allowed::Unknown => setting.unknown("policy.algorithms.notRecognised"),
        },
    }
}

/// Takes one line into the scopes, as `ScopedPolicy` of crypto-policies does:
/// a list replaces what stood before, `NAME+` and `+NAME` add to it, `-NAME`
/// takes out, and of a number the last one counts. A line for all programs
/// also changes what an earlier line says for some of them, and one for some
/// what an earlier line says for more, but not in the policy in force: there
/// every scope is worked out already.
fn take(scopes: &mut BTreeMap<String, Scope>, directive: &Directive, in_force: bool) {
    let Directive { line, option, .. } = *directive;
    let written = directive.scope.as_str();
    let written = if written == "*" { "" } else { written };
    let key = written.to_ascii_lowercase();
    let programs = reached(&key);
    scopes.entry(key.clone()).or_insert_with(|| Scope {
        name: written.into(),
        ..Scope::default()
    });
    // For which programs a scope loses what this line replaces or takes out.
    let lost = |name: &str| match (name == key, in_force) {
        (true, _) => EVERYWHERE,
        (false, true) => 0,
        (false, false) => programs,
    };

    if option.starts_with("min_") || option == "sha1_in_certs" {
        let number = directive.value.parse::<u32>().ok().filter(|n| *n <= 65_536);
        for (name, scope) in scopes.iter_mut() {
            let own = *name == key;
            let Some(number) = number else {
                if own {
                    scope.no_number.get_or_insert(line);
                }
                continue;
            };
            if let Some(earlier) = scope.numbers.get_mut(option) {
                let gone = lost(name);
                if gone != 0 {
                    earlier.programs = Scope::left(earlier.programs, gone);
                }
                if earlier.programs == 0 && gone != 0 {
                    let earlier = earlier.line;
                    scope.numbers.remove(option);
                    scope.replaced.insert((earlier, option));
                }
            }
            if own {
                let is = number;
                scope.numbers.insert(option, Counted { line, is, programs });
            }
        }
        return;
    }

    let counted = |name: &str| Counted {
        line,
        is: name.to_string(),
        programs,
    };
    let value = directive.value.to_ascii_uppercase();
    let changes = |word: &str| word.starts_with(['+', '-']) || word.ends_with('+');
    let whole = value.is_empty() || value.split_ascii_whitespace().any(|w| !changes(w));
    if whole {
        for (name, scope) in scopes.iter_mut() {
            scope.take_out(option, lost(name), |_| true);
        }
    }
    for word in value.split_ascii_whitespace() {
        if let Some(pattern) = word.strip_prefix('-') {
            let pattern = one_name(pattern);
            if pattern.len() > MAX_WORD {
                if let Some(scope) = scopes.get_mut(&key) {
                    scope.too_long.get_or_insert(line);
                }
                continue;
            }
            let wild = pattern.contains(WILD).then(|| Pattern::new(pattern));
            for (name, scope) in scopes.iter_mut() {
                scope.take_out(option, lost(name), |word| match &wild {
                    Some(wild) => wild.fits(word),
                    None => pattern == word,
                });
            }
        }
        let Some(scope) = scopes.get_mut(&key) else {
            continue;
        };
        scope.mixed |= whole && changes(word);
        if word.starts_with('-') {
            continue;
        }
        let first = word.strip_prefix('+');
        let name = one_name(first.unwrap_or_else(|| word.strip_suffix('+').unwrap_or(word)));
        if name.len() > MAX_WORD {
            scope.too_long.get_or_insert(line);
            continue;
        }
        let list = scope.lists.entry(option).or_default();
        let mut names: Vec<&str> = Vec::new();
        if option == "protocol" && name.contains(WILD) {
            let pattern = Pattern::new(name);
            let versions = TLS_VERSIONS.iter().chain(&DTLS_VERSIONS);
            let versions = versions.chain(&IKE_VERSIONS).copied();
            names.extend(versions.filter(|version| pattern.fits(version)));
        }
        if names.is_empty() {
            names.push(name);
        }
        if first.is_some() {
            list.retain(|there| !names.contains(&there.is.as_str()));
            list.splice(0..0, names.into_iter().map(counted));
        } else {
            for name in names {
                match list.iter_mut().find(|there| there.is == name) {
                    Some(there) => there.programs = programs,
                    None => list.push(counted(name)),
                }
            }
        }
    }
}

/// The one algorithm that crypto-policies knows by two names.
fn one_name(word: &str) -> &str {
    if word == "X25519-MLKEM768" {
        "MLKEM768-X25519"
    } else {
        word
    }
}

/// The smallest sizes of keys that no signature and no key exchange of the
/// policy uses, where it has the lists that would say so.
fn sizes_without_a_use(scopes: &BTreeMap<String, Scope>) -> BTreeSet<&'static str> {
    let has = |options: &[&str], fits: &dyn Fn(&str) -> bool| {
        let words = |option: &&str| {
            let lists = scopes.values().filter_map(|scope| scope.lists.get(*option));
            let words: Vec<&str> = lists.flatten().map(|word| word.is.as_str()).collect();
            words
        };
        let lists: Vec<Vec<&str>> = options.iter().map(words).collect();
        // A list that is not there says nothing.
        lists.iter().any(Vec::is_empty)
            || lists
                .iter()
                .flatten()
                .any(|word| word.contains(WILD) || fits(word))
    };
    let mut unused = BTreeSet::new();
    if !has(&["sign", "key_exchange"], &|word| word.contains("RSA")) {
        unused.insert("min_rsa_size");
    }
    if !has(&["sign"], &|word| word.starts_with("DSA")) {
        unused.insert("min_dsa_size");
    }
    let of_dh = |word: &str| word.starts_with("DH") || word.starts_with("FFDHE");
    if !has(&["key_exchange", "group"], &of_dh) {
        unused.insert("min_dh_size");
    }
    unused
}

/// A policy or a part of one: every scope has an entry of its own.
fn policy(data: &str, state: &'static str, rel: &str, out: &mut Found) {
    let mut directives: [Vec<Directive>; 5] = Default::default();
    let mut left = MAX_WORDS;
    let mut open: Option<(u32, String)> = None;
    let count = data.lines().count();
    for (i, raw) in data.lines().enumerate() {
        let line = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let body = raw.split('#').next().unwrap_or_default().trim();
        let (first, mut whole) = open.take().unwrap_or((line, String::new()));
        if whole.len() + body.len() > 64 * 1024 {
            out.partly_read = true;
            continue;
        }
        let part = body.strip_suffix('\\');
        whole.push_str(part.unwrap_or(body));
        if part.is_some() && i + 1 < count {
            open = Some((first, whole));
            continue;
        }
        let Some((name, scope, value)) = option(whole.trim()) else {
            continue;
        };
        let words = 1 + value.split_ascii_whitespace().count();
        let Some(rest) = left.checked_sub(words) else {
            out.partly_read = true;
            break;
        };
        left = rest;
        for (at, option, scope, value) in older(name, scope, value) {
            if let Some(place) = directives.get_mut(at) {
                place.push(Directive {
                    line: first,
                    option,
                    scope,
                    value,
                });
            }
        }
    }
    let mut compare = MAX_COMPARED;
    let mut scopes: BTreeMap<String, Scope> = BTreeMap::new();
    for directive in directives.iter().flatten() {
        if scopes.len() >= 256 && !scopes.contains_key(&directive.scope.to_ascii_lowercase()) {
            out.partly_read = true;
            continue;
        }
        let pattern: usize = directive
            .value
            .split_ascii_whitespace()
            .filter(|word| word.starts_with('-') && word.contains(WILD))
            .map(|word| word.len().min(MAX_WORD))
            .sum();
        if pattern > 0 {
            let lists = scopes
                .values()
                .filter_map(|s| s.lists.get(directive.option));
            let names: usize = lists.flatten().map(|word| word.is.len()).sum();
            let Some(rest) = compare.checked_sub(names.saturating_mul(pattern)) else {
                out.partly_read = true;
                break;
            };
            compare = rest;
        }
        take(&mut scopes, directive, state == IN_FORCE);
    }
    // A size for keys that nothing in the policy uses lets no such key in. A
    // module changes a policy that is not in this file.
    let unused = if rel.to_ascii_lowercase().ends_with(".pmod") {
        BTreeSet::new()
    } else {
        sizes_without_a_use(&scopes)
    };
    for (_, scope) in scopes {
        scope.emit(state, &unused, rel, out);
    }
}

/// Policies and modules that come with a release of Fedora or of Red Hat
/// Enterprise Linux.
const RELEASED: [&str; 29] = [
    "DEFAULT",
    "LEGACY",
    "FUTURE",
    "FIPS",
    "NEXT",
    "BSI",
    "EMPTY",
    "GOST-ONLY",
    "CNSA-1.0",
    "FEDORA32",
    "FEDORA38",
    "FEDORA40",
    "FEDORA42",
    "FEDORA43",
    "TEST-FEDORA39",
    "TEST-FEDORA41",
    "AD-SUPPORT",
    "AD-SUPPORT-LEGACY",
    "ECDHE-ONLY",
    "GOST",
    "NO-CAMELLIA",
    "NO-ENFORCE-EMS",
    "NO-HMAC-SHA1",
    "NO-PQ",
    "NO-SHA1",
    "OSPP",
    "PQ",
    "SHA1",
    "TEST-PQ",
];

/// What makes a policy weaker than the default, by its name.
const WEAKER: [(&str, &str); 4] = [
    (
        "LEGACY",
        "LEGACY allows older algorithms and versions than the default: which ones, the \
         release of the system decides",
    ),
    ("SHA1", "SHA1 allows hashes and signatures with SHA-1"),
    (
        "AD-SUPPORT",
        "AD-SUPPORT allows older encryption for Kerberos: RC4 and MD5 in some releases of the \
         system, HMAC-SHA1 in others",
    ),
    (
        "AD-SUPPORT-LEGACY",
        "AD-SUPPORT-LEGACY allows RC4 and MD5 for Kerberos",
    ),
];

/// The names in `config`, with the line of the first: the policy, then its
/// modules, which can stand behind it or on lines of their own. A comment is
/// cut off, and small letters are capital ones.
fn names_in_config(data: &str) -> (u32, Vec<String>) {
    let mut line = 0;
    let mut names = Vec::new();
    for (at, raw) in lines(data) {
        let body = raw.split('#').next().unwrap_or_default().trim();
        if body.is_empty() {
            continue;
        }
        if line == 0 {
            line = at;
        }
        let parts = body.split(':').filter(|part| !part.is_empty());
        names.extend(parts.map(str::to_ascii_uppercase).take(100 - names.len()));
    }
    (line, names)
}

fn is_a_name(name: &str) -> bool {
    let plain = |c: char| c.is_ascii_alphanumeric() || "-_.".contains(c);
    name.len() <= 64 && name.chars().all(plain)
}

/// Whether a file `config` without the folder it lies in is the one of
/// crypto-policies: it holds names, and one of them comes with the system.
fn is_a_choice(view: &FileView) -> bool {
    let Ok(data) = std::str::from_utf8(view.head()) else {
        return false;
    };
    let (_, names) = names_in_config(data);
    data.len() <= 4096
        && names.iter().all(|name| is_a_name(name))
        && names.iter().any(|name| RELEASED.contains(&name.as_str()))
}

/// `/etc/crypto-policies/config`: the name of the policy, with its modules.
fn chosen(data: &str, rel: &str, out: &mut Found) {
    let (line, names) = names_in_config(data);
    if line == 0 {
        return;
    }
    let mut s = Setting::new(POLICY, ProtocolType::Other, line);
    let known: Vec<&str> = names
        .iter()
        .map(String::as_str)
        .filter(|name| is_a_name(name))
        .collect();
    if known.is_empty() || known.len() < names.len() {
        s.unknown("policy.name.notRecognised");
    }
    if !known.is_empty() {
        s.note("policy.name", known.join(":"));
    }
    // Modules are applied one after the other: `NO-SHA1` behind `SHA1` takes
    // back what that one allows.
    let last = |name: &str| known.iter().rposition(|known| *known == name);
    let sha1_is_back = last("NO-SHA1") > last("SHA1");
    let notes: Vec<&str> = WEAKER
        .iter()
        .filter(|(name, _)| known.contains(name) && !(*name == "SHA1" && sha1_is_back))
        .map(|(_, note)| *note)
        .collect();
    if !notes.is_empty() {
        s.note("policy.note", notes.join("; "));
    }
    s.emit(rel, out);
}

/// An algorithm by its name in setkey(8), with what it is used for.
fn by_hand(option: &str, name: &str) -> Option<Allowed> {
    if matches!(name, "null" | "simple") {
        return Some(Allowed::Nothing);
    }
    let hmac = |digest| AlgorithmSpec::new(Family::Hmac).with_digest(digest);
    let spec = match (option, name) {
        ("-E", "des-deriv" | "des-32iv") => AlgorithmSpec::new(Family::Des).mode(Mode::Cbc),
        ("-E", "3des-deriv") => AlgorithmSpec::new(Family::TripleDes).mode(Mode::Cbc),
        ("-E", "rijndael-cbc" | "aes-cbc") => AlgorithmSpec::new(Family::Aes).mode(Mode::Cbc),
        ("-E", "aes-gcm-16") => AlgorithmSpec::new(Family::Aes).mode(Mode::Gcm),
        (
            "-E",
            "des-cbc" | "3des-cbc" | "blowfish-cbc" | "cast128-cbc" | "twofish-cbc" | "aes-ctr"
            | "camellia-cbc" | "aes-gmac" | "chacha20-poly1305",
        )
        | ("-A", "aes-xcbc-mac" | "chacha20-poly1305" | "hmac-ripemd160") => names::parse(name)?,
        // A hash over the key and the text, older than HMAC (RFC 1828).
        ("-A", "keyed-md5") => HashAlg::Md5.spec(),
        ("-A", "keyed-sha1") => HashAlg::Sha1.spec(),
        ("-A", "tcp-md5") => HashAlg::Md5.spec(),
        ("-A", _) => hmac(name.strip_prefix("hmac-").and_then(network::digest)?),
        // Every other name is an error for the program, which stops there.
        _ => return None,
    };
    let role = if option == "-E" && name != "aes-gmac" {
        "encryption"
    } else {
        "authentication"
    };
    Some(Allowed::Algorithm(role, spec))
}

/// A word in a file for setkey. Of a text in quotation marks, which is a key
/// or a label, nothing is kept.
#[derive(Clone, Copy)]
struct Word<'a> {
    line: u32,
    text: &'a str,
}

enum Token<'a> {
    Word(Word<'a>),
    /// The `;` behind a command
    End,
    /// A quotation mark without its other half: the rest cannot be told apart
    Open,
}

/// The next word as `token.l` of setkey cuts them: blanks, tabs and new lines
/// mean the same, a comment goes to the end of its line, and a text in
/// quotation marks can hold every sign and go over several lines.
fn token<'a>(rest: &mut &'a str, line: &mut u32) -> Option<Token<'a>> {
    let mut take = |length: usize| {
        let (taken, behind) = rest.split_at_checked(length).unwrap_or((*rest, ""));
        *rest = behind;
        let at = *line;
        let passed = taken.bytes().filter(|b| *b == b'\n').count();
        *line = line.saturating_add(u32::try_from(passed).unwrap_or(u32::MAX));
        (at, taken, behind)
    };
    let (_, _, mut text) = take(0);
    loop {
        let words = text.trim_start();
        (_, _, text) = take(text.len() - words.len());
        if !text.starts_with('#') {
            break;
        }
        (_, _, text) = take(text.find('\n').unwrap_or(text.len()));
    }
    let word = |line, text| Some(Token::Word(Word { line, text }));
    match text.chars().next()? {
        ';' => {
            take(1);
            Some(Token::End)
        }
        '"' => {
            let inside = text.get(1..).unwrap_or_default();
            let Some(length) = inside.find('"') else {
                take(text.len());
                return Some(Token::Open);
            };
            word(take(length + 2).0, "")
        }
        '[' | ']' => {
            let (at, sign, _) = take(1);
            word(at, sign)
        }
        // The name of the algorithm may follow without a blank.
        '-' if text.starts_with("-E") || text.starts_with("-A") => {
            let (at, option, _) = take(2);
            word(at, option)
        }
        _ => {
            let ends = |c: char| c.is_whitespace() || "\";#[]".contains(c);
            let (at, whole, _) = take(text.find(ends).unwrap_or(text.len()));
            word(at, whole)
        }
    }
}

/// The two ports of an entry, or none.
type Ports<'a> = [Option<&'a str>; 2];

/// Two addresses, from and to.
type Between = (String, String);

/// Which entry a command is about: `ADDRESS[PORT] ADDRESS[PORT] PROTOCOL SPI`.
struct Place<'a> {
    between: Between,
    ports: Ports<'a>,
    protocol: &'static str,
    spi: Option<u32>,
}

/// The protocols that setkey keeps apart: `esp-old` and `esp-udp` are ESP too.
fn by_hand_protocol(word: &str) -> Option<&'static str> {
    Some(match word {
        "ah" | "ah-old" => "ah",
        "esp" | "esp-old" | "esp-udp" => "esp",
        "ipcomp" => "ipcomp",
        "tcp" => "tcp",
        _ => return None,
    })
}

fn place<'a>(words: &[Word<'a>]) -> Option<Place<'a>> {
    let is_flag = |word: &&str| {
        word.strip_prefix('-')
            .is_some_and(|flags| flags.bytes().all(|b| b"n46".contains(&b)))
    };
    let mut words = words.iter().skip(1).map(|w| w.text).peekable();
    while words.next_if(is_flag).is_some() {}
    let mut address = || {
        let word = words.next().filter(|word| !word.is_empty())?;
        let mut port = None;
        if words.next_if_eq(&"[").is_some() {
            port = words.next();
            words.next_if_eq(&"]")?;
        }
        // One address can be written in several ways.
        let same = word.parse::<std::net::IpAddr>();
        Some((
            same.map_or_else(|_| word.to_ascii_lowercase(), |ip| ip.to_string()),
            port,
        ))
    };
    let (from, from_port) = address()?;
    let (to, to_port) = address()?;
    let name = words.next()?;
    let protocol = by_hand_protocol(name)?;
    if name == "esp-udp" {
        // The address in front of the translation may stand here.
        words.next_if(|word| word.contains(['.', ':']));
    }
    let spi = words.next().and_then(|word| {
        match word.strip_prefix("0x").or_else(|| word.strip_prefix("0X")) {
            Some(digits) => u32::from_str_radix(digits, 16).ok(),
            None => word.parse().ok(),
        }
    });
    Some(Place {
        between: (from, to),
        ports: [from_port, to_port],
        protocol,
        spi,
    })
}

/// What `add` or `update` puts in: `add 1.1.1.1 2.2.2.2 esp 0x201 -E 3des-cbc
/// KEY;`. The keys behind the names are passed over. Nothing comes back for an
/// entry that only compresses.
fn by_hand_entry(words: &[Word<'_>]) -> Option<Setting> {
    let line = words.first()?.line;
    let mut s = Setting::new(SETKEY, ProtocolType::Ipsec, line);
    s.note(
        "ipsec.keys",
        "set by hand, and not changed by a key exchange",
    );
    let mut some = false;
    // A cipher that does not protect the data itself, and whether a MAC does.
    let (mut needs_a_mac, mut has_a_mac) = (None, false);
    let mut words = words.iter().peekable();
    while let Some(word) = words.next() {
        let option = word.text;
        if !matches!(option, "-E" | "-A") {
            continue;
        }
        let Some(name) = words.next() else {
            break;
        };
        // The key. The null cipher has none.
        words.next_if(|word| !word.text.starts_with('-'));
        some = true;
        let known = name.text.to_ascii_lowercase();
        let what = by_hand(option, &known);
        has_a_mac |= option == "-A" && !matches!(what, Some(Allowed::Nothing));
        match what {
            Some(Allowed::Algorithm(role, spec)) => {
                if option == "-E" && network::needs_a_mac(&spec) {
                    needs_a_mac = Some(spec.name());
                }
                s.algorithm(name.line, role, spec);
            }
            Some(_) if option == "-E" => {
                s.note("protocol.noEncryption", "the null cipher is configured");
            }
            Some(_) => {}
            None => s.unknown("algorithm.notRecognised"),
        }
        if option == "-E" && known == "aes-gmac" {
            s.note(
                "protocol.noEncryption",
                "AES-GMAC is configured, which guards the data and does not encrypt it",
            );
        }
    }
    if let Some(cipher) = needs_a_mac.filter(|_| !has_a_mac) {
        s.note(
            NO_INTEGRITY,
            format!("{cipher} is set without an algorithm for authentication"),
        );
    }
    some.then_some(s)
}

struct Held {
    line: u32,
    /// Nothing for an entry without an algorithm, which can be in the way too
    setting: Option<Setting>,
}

/// The entries between two addresses, by their SPI and their ports. One place
/// has more than one where an entry was updated.
type Numbered<'a> = BTreeMap<u32, BTreeMap<Ports<'a>, Vec<Held>>>;

/// The entries that are there when the commands have run one after the other.
#[derive(Default)]
struct ByHand<'a> {
    count: usize,
    /// By the protocol, the two addresses and the SPI
    held: BTreeMap<&'static str, BTreeMap<Between, Numbered<'a>>>,
    /// Those whose addresses or number could not be read
    unplaced: Vec<Held>,
}

impl<'a> ByHand<'a> {
    fn add(&mut self, words: &[Word<'a>], update: bool) {
        let Some(line) = words.first().map(|word| word.line) else {
            return;
        };
        self.count += 1;
        let mut new = Held {
            line,
            setting: by_hand_entry(words),
        };
        let place = place(words).and_then(|place| Some((place.spi?, place)));
        let Some((spi, place)) = place else {
            self.unplaced.push(new);
            return;
        };
        let between = self.held.entry(place.protocol).or_default();
        let same = between.entry(place.between).or_default();
        let same = same.entry(spi).or_default();
        let same = same.entry(place.ports).or_default();
        if let Some(first) = same.first_mut() {
            if !update {
                // The system refuses a second entry in the same place.
                if let Some(setting) = &mut first.setting {
                    setting.note(
                        "ipsec.setting.notInEffect",
                        format!("line {line} adds the same entry again, which is refused"),
                    );
                }
                return;
            }
            if let Some(setting) = &mut new.setting {
                setting.note(
                    "ipsec.setting.twice",
                    format!(
                        "it updates the entry of line {}: NetBSD takes the algorithms of the \
                         update, Linux keeps the first ones",
                        first.line
                    ),
                );
            }
        }
        same.push(new);
    }

    /// `delete` takes one entry away, `deleteall` those of all numbers.
    fn delete(&mut self, words: &[Word<'a>], all: bool) {
        let Some(place) = place(words) else {
            return;
        };
        let Some(between) = self.held.get_mut(place.protocol) else {
            return;
        };
        if all {
            between.remove(&place.between);
        } else if let (Some(spi), Some(same)) = (place.spi, between.get_mut(&place.between)) {
            if place.ports == [None; 2] {
                same.remove(&spi);
            } else if let Some(held) = same.get_mut(&spi) {
                held.remove(&place.ports);
            }
        }
    }

    fn flush(&mut self, words: &[Word<'a>]) {
        match words.get(1) {
            None => {
                self.held.clear();
                self.unplaced.clear();
            }
            Some(word) => {
                if let Some(protocol) = by_hand_protocol(word.text) {
                    self.held.remove(protocol);
                }
            }
        }
    }

    /// AH between the same addresses can protect what ESP only encrypts.
    fn look_for_ah(&mut self) {
        let Some(ah) = self.held.remove("ah") else {
            return;
        };
        if let Some(esp) = self.held.get_mut("esp") {
            for (between, entries) in esp {
                if ah.get(between).is_some_and(|ah| !ah.is_empty()) {
                    let entries = entries.values_mut().flat_map(BTreeMap::values_mut);
                    for setting in entries.flatten().filter_map(|held| held.setting.as_mut()) {
                        setting.leave_out(NO_INTEGRITY);
                    }
                }
            }
        }
        self.held.insert("ah", ah);
    }

    fn emit(mut self, rel: &str, out: &mut Found) {
        self.look_for_ah();
        let placed = self.held.into_values().flat_map(BTreeMap::into_values);
        let placed = placed.flat_map(BTreeMap::into_values);
        let placed = placed.flat_map(BTreeMap::into_values).flatten();
        let mut left: Vec<Held> = placed.chain(self.unplaced).collect();
        left.sort_by_key(|held| held.line);
        for setting in left.into_iter().filter_map(|held| held.setting) {
            setting.emit(rel, out);
        }
    }
}

/// The commands of a file for setkey, which run one after the other. Those
/// that set a policy (`spdadd`) or only show something change no key.
fn setkey(data: &str, rel: &str, out: &mut Found) {
    const MOST_WORDS: usize = 64;
    const MOST_ENTRIES: usize = 20_000;
    let mut by_hand = ByHand::default();
    let mut words: Vec<Word<'_>> = Vec::new();
    let (mut rest, mut line) = (data, 1);
    // Another program has a file of the same name: only behind a command of
    // setkey something can be missing.
    let (mut known, mut missing) = (false, false);
    // The program stops at a command that it does not know. What it put in
    // before stays, so nothing behind takes it away.
    let mut stopped = false;
    loop {
        let next = token(&mut rest, &mut line);
        if let Some(Token::Word(word)) = next {
            if words.len() < MOST_WORDS {
                words.push(word);
            } else {
                missing = true;
            }
            continue;
        }
        let Some(first) = words.first() else {
            match next {
                Some(Token::End) => continue,
                Some(_) => missing = true,
                None => {}
            }
            break;
        };
        let command = match first.text {
            name @ ("add" | "update" | "delete" | "deleteall" | "flush" | "exit" | "quit"
            | "bye" | "get" | "getspi" | "dump" | "spdadd" | "spdupdate" | "spddelete"
            | "spddump" | "spdflush") => Some(name),
            _ => None,
        };
        known |= command.is_some();
        missing |= command.is_none();
        stopped |= command.is_none();
        if !matches!(next, Some(Token::End)) {
            // The file ends in the middle of a command, which does not run.
            missing = true;
            break;
        }
        match command {
            Some("add" | "update") if by_hand.count >= MOST_ENTRIES => {
                missing = true;
                break;
            }
            Some("add") => by_hand.add(&words, false),
            Some("update") => by_hand.add(&words, true),
            Some("delete" | "deleteall" | "flush") if stopped => {}
            Some("delete") => by_hand.delete(&words, false),
            Some("deleteall") => by_hand.delete(&words, true),
            Some("flush") => by_hand.flush(&words),
            // What stands behind it is never run.
            Some("exit" | "quit" | "bye") => break,
            _ => {}
        }
        words.clear();
    }
    out.partly_read |= known && missing;
    by_hand.emit(rel, out);
}

/// Whether a text is a policy: one of its first lines sets one of the options.
fn is_a_policy(data: &str) -> bool {
    data.lines()
        .map(|line| line.split('#').next().unwrap_or_default().trim())
        .filter(|line| !line.is_empty())
        .take(400)
        .any(|line| option(line).is_some())
}

pub(in crate::readers) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    if !crate::parse::looks_like_text(view.head()) {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let path = rel.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default().to_string();
    let by_its_first_line = {
        let first = view.head().split(|b| *b == b'\n').next().unwrap_or(&[]);
        first.starts_with(b"#!") && first.windows(6).any(|w| w == b"setkey")
    };
    // A scan can begin at a copy of the file, whose folder says nothing.
    let choice = view
        .place()
        .to_ascii_lowercase()
        .ends_with("crypto-policies/config")
        || (path == "config" && is_a_choice(view));
    let words: &[&str] = if choice {
        &[]
    } else if matches!(view.ext(), "pol" | "pmod") && !path.contains(SHIPPED) {
        &["="]
    } else if by_its_first_line
        || matches!(
            name.as_str(),
            "ipsec-tools.conf" | "setkey.conf" | "ipsec.conf"
        )
    {
        SETKEY_WORDS
    } else if matches!(view.ext(), "yml" | "yaml") {
        ansible::WORDS
    } else {
        return Ok(());
    };
    let Some(data) = super::text(view, cx, words, out)? else {
        // A playbook without these modules can have tasks that never run.
        if words == ansible::WORDS {
            let data = view.full(cx.limits.max_file_bytes)?;
            if let Some(Ok(data)) = data.map(std::str::from_utf8) {
                out.left_out.extend(ansible::unused(data, &rel));
            }
        }
        return Ok(());
    };
    if choice {
        chosen(data, &rel, out);
    } else if words == ["="] {
        if is_a_policy(data) {
            let state = if name == "current.pol" {
                IN_FORCE
            } else {
                "a definition: it counts only where the policy in force names it"
            };
            policy(data, state, &rel, out);
        }
    } else if words == SETKEY_WORDS {
        setkey(data, &rel, out);
    } else {
        ansible::read(data, &rel, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::network::{at, scan};

    fn property(found: &Found, name: &str) -> Vec<String> {
        let values = found.assets.iter().filter_map(|a| a.properties.get(name));
        values.cloned().collect()
    }

    fn named(found: &Found, name: &str) -> bool {
        found.assets.iter().any(|a| a.name == name)
    }

    /// Every word that the definitions of Fedora 44 have for what they allow.
    #[test]
    fn every_word_of_the_policies_that_come_with_the_system_is_known() {
        let words = [
            ("cipher", "AES-256-GCM AES-256-CCM CHACHA20-POLY1305 CAMELLIA-256-GCM AES-256-CTR AES-256-CBC CAMELLIA-256-CBC AES-128-GCM AES-128-CCM AES-192-CBC CAMELLIA-192-CBC AES-256-CFB AES-256-OCB AES-256-EAX CAMELLIA-128-CFB 3DES-CBC RC4-128 RC2-CBC SEED-CBC DES-CBC DES40-CBC"),
            ("mac", "AEAD HMAC-SHA2-256 HMAC-SHA1 UMAC-128 HMAC-SHA2-384 HMAC-SHA2-512"),
            ("hash", "SHA2-256 SHA2-384 SHA2-512 SHA3-256 SHA3-384 SHA3-512 SHA2-224 SHA3-224 SHAKE-256 SHAKE-128 SHA1 MD5"),
            ("sign", "MLDSA44 MLDSA65 MLDSA87 ECDSA-SHA3-256 ECDSA-SHA2-256 ECDSA-SHA2-256-FIDO ECDSA-SHA1 EDDSA-ED25519 EDDSA-ED25519-FIDO EDDSA-ED448 RSA-PSS-SHA3-256 RSA-PSS-SHA2-256 RSA-PSS-SHA1 RSA-PSS-RSAE-SHA3-256 RSA-PSS-RSAE-SHA2-512 RSA-SHA3-256 RSA-SHA2-256 RSA-SHA1 DSA-SHA1 DSA-SHA2-256"),
            ("group", "MLKEM768-X25519 P256-MLKEM768 P384-MLKEM1024 X25519 SECP256R1 X448 SECP521R1 SECP384R1 FFDHE-1024 FFDHE-1536 FFDHE-2048 FFDHE-8192 BRAINPOOL-P256R1 BRAINPOOL-P384R1 BRAINPOOL-P512R1 MLKEM512 MLKEM768 MLKEM1024"),
            ("key_exchange", "KEM-ECDH ECDHE RSA DHE DHE-RSA DHE-DSS PSK DHE-PSK ECDHE-PSK RSA-PSK ECDHE-GSS DHE-GSS DH ECDH"),
        ];
        let mut unknown = Vec::new();
        for (option, list) in words {
            for word in list.split(' ') {
                if matches!(allowed(option, word), Allowed::Unknown) {
                    unknown.push(format!("{option} {word}"));
                }
            }
        }
        assert!(unknown.is_empty(), "{unknown:?}");
    }

    #[test]
    fn the_policy_in_force_has_an_entry_for_each_group_of_programs() {
        let text = "# FILLER\ncipher = AES-256-GCM \\\n  AES-128-CBC\nmac = AEAD HMAC-SHA1\nmin_rsa_size = 2048\nmin_dsa_size@rpm = 1024\nprotocol@openssl = TLS1.3 TLS1.0 DTLS1.0\ncipher@nss-smime = 3DES-CBC\nprotocol =\nsha1_in_certs = 1\netm = ANY\n";
        let found = scan("etc/crypto-policies/state/CURRENT.pol", text);
        assert_eq!(property(&found, "policy.state").len(), 4);
        assert!(at(&found, 2, Family::Aes) && at(&found, 4, Family::Hmac));
        assert!(at(&found, 8, Family::TripleDes) && at(&found, 6, Family::Dsa));
        assert!(!at(&found, 5, Family::Rsa));
        assert_eq!(
            property(&found, "policy.protocols"),
            ["TLS 1.3, TLS 1.0, DTLS 1.0"]
        );
        assert_eq!(
            property(&found, "protocol.weakVersion"),
            ["TLS 1.0 is enabled, DTLS 1.0 is enabled"]
        );
        assert!(property(&found, "policy.smallestKeys").contains(&"RSA 2048".to_string()));
        assert_eq!(property(&found, "policy.sha1InCertificates"), ["allowed"]);
        assert!(property(&found, "policy.scope").contains(&"nss-smime".to_string()));
        assert!(property(&found, "policy.algorithms.notRecognised").is_empty());
    }

    #[test]
    fn a_module_says_what_it_adds_and_not_what_it_takes_out() {
        let text = "min_dh_size = 1023\ncipher = 3DES-CBC+ -AES-128-CBC\nhash = SHA1+\nprotocol@TLS = TLS1.0+\nsign = FILLER+\n";
        let found = scan("OLD.pmod", text);
        assert!(at(&found, 2, Family::TripleDes) && at(&found, 3, Family::Sha1));
        assert!(at(&found, 1, Family::Dh) && !at(&found, 2, Family::Aes));
        assert!(property(&found, "policy.state")[0].starts_with("a definition"));
        assert_eq!(property(&found, "policy.algorithms.notRecognised").len(), 1);
        // The definitions that come with the system count only by their name.
        let shipped = "usr/share/crypto-policies/policies/modules/OLD.pmod";
        let found = scan(shipped, text);
        assert!(found.assets.is_empty() && found.not_understood.is_none());
        // Another file with this ending is none.
        assert!(scan("x.pol", "a = b\n").assets.is_empty());
        let found = scan(
            "etc/crypto-policies/config",
            "# FILLER\nLEGACY:AD-SUPPORT\n",
        );
        assert_eq!(property(&found, "policy.name"), ["LEGACY:AD-SUPPORT"]);
        assert_eq!(property(&found, "policy.note").len(), 1);
    }

    /// The lines at which the policy allows a family.
    fn lines_of(found: &Found, family: Family) -> Vec<u32> {
        (1..=12).filter(|l| at(found, *l, family)).collect()
    }

    #[test]
    fn what_a_later_line_takes_out_is_not_allowed() {
        let text = "cipher = AES-256-GCM 3DES-CBC RC4-128\nprotocol@TLS = TLS1.3 TLS1.0\ncipher = -3DES-CBC \\\n  -RC4-*\nprotocol@tls = -TLS1.0\n";
        let found = scan("policies/SITE.pol", text);
        assert!(lines_of(&found, Family::TripleDes).is_empty());
        assert!(lines_of(&found, Family::Rc4).is_empty());
        assert_eq!(lines_of(&found, Family::Aes), [1]);
        assert_eq!(property(&found, "policy.protocols"), ["TLS 1.3"]);
        assert!(property(&found, "protocol.weakVersion").is_empty());
        assert_eq!(
            property(&found, "policy.notInEffect"),
            ["cipher in line 1", "protocol in line 2"]
        );
        // Commented out, the line takes nothing out.
        let found = scan("SITE.pol", "cipher = 3DES-CBC\n#cipher = -3DES-CBC\n");
        assert_eq!(lines_of(&found, Family::TripleDes), [1]);
        // What is taken out and put back counts, before the others or behind.
        for back in ["3DES-CBC+", "+3DES-CBC", "+3des-cbc"] {
            let text = format!("cipher = 3DES-CBC\ncipher = -*-CBC\ncipher\t=\t{back}\n");
            let found = scan("SITE.pol", &text);
            assert_eq!(lines_of(&found, Family::TripleDes), [3], "{back}");
        }
        // A list and changes on one line: said to be refused.
        let found = scan("SITE.pol", "cipher = AES-256-GCM 3DES-CBC -3DES-CBC\n");
        assert!(lines_of(&found, Family::TripleDes).is_empty());
        assert!(property(&found, "policy.note")[0].contains("refuses"));
    }

    #[test]
    fn of_two_lines_the_last_one_counts() {
        let text = "min_rsa_size = 1024\nmin_rsa_size = 3072\nsha1_in_certs = 1\nsha1_in_certs = 0\ncipher = 3DES-CBC\ncipher = AES-256-GCM\n";
        let found = scan("SITE.pol", text);
        assert!(lines_of(&found, Family::Rsa).is_empty());
        assert!(lines_of(&found, Family::TripleDes).is_empty());
        assert_eq!(lines_of(&found, Family::Aes), [6]);
        assert_eq!(property(&found, "policy.smallestKeys"), ["RSA 3072"]);
        assert!(property(&found, "policy.sha1InCertificates").is_empty());
        let found = scan("SITE.pol", "min_rsa_size = 3072\nmin_rsa_size = 1024\n");
        assert_eq!(lines_of(&found, Family::Rsa), [2]);
        // An empty list takes everything out, and nothing is left to say.
        let found = scan("SITE.pol", "cipher = 3DES-CBC\ncipher =\n");
        assert!(!named(&found, POLICY));
        // A size that is no number.
        let found = scan("SITE.pol", "min_rsa_size = many\n");
        assert_eq!(
            property(&found, "policy.smallestKeys.notRecognised").len(),
            1
        );
    }

    #[test]
    fn a_line_for_all_programs_changes_what_is_said_for_some() {
        let three =
            "cipher@TLS = 3DES-CBC\ncipher@!ssh = 3DES-CBC+\ncipher@{SSH,ipsec} = 3DES-CBC\n";
        for (last, left) in [
            ("cipher = -3DES-CBC", vec![]),
            ("cipher@* = AES-256-GCM", vec![]),
            ("cipher@ssl = -3DES-CBC", vec![2, 3]),
            ("cipher@!ssh = -3DES-CBC", vec![3]),
            ("cipher@openssl = -3DES-CBC", vec![1, 2, 3]),
            ("cipher@{*ssh*,ike} = -3DES-CBC", vec![1, 2]),
        ] {
            let found = scan("SITE.pol", &format!("{three}{last}\n"));
            assert_eq!(lines_of(&found, Family::TripleDes), left, "{last}");
        }
        // For some programs only: the others keep it.
        let text = "cipher = 3DES-CBC\nmin_rsa_size = 1024\ncipher@SSH = -3DES-CBC\nmin_rsa_size@SSH = 2048\n";
        let found = scan("SITE.pol", text);
        assert_eq!(lines_of(&found, Family::TripleDes), [1]);
        assert_eq!(property(&found, "policy.smallestKeys").len(), 2);
    }

    #[test]
    fn a_small_curve_is_a_weak_key_size() {
        for (bits, weak) in [(128, true), (223, true), (224, false), (256, false)] {
            let found = scan("CURRENT.pol", &format!("min_ec_size = {bits}\n"));
            assert_eq!(at(&found, 1, Family::Ec), weak, "{bits}");
            assert_eq!(
                property(&found, "policy.smallestKeys"),
                [format!("EC {bits}")]
            );
        }
        let found = scan("CURRENT.pol", "min_ec_size = 128\n");
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let rules: Vec<String> = inv.findings.iter().map(|f| f.rule.to_string()).collect();
        assert!(rules.contains(&"weak/curve".to_string()), "{rules:?}");
    }

    #[test]
    fn the_older_names_count() {
        let text = "tls_cipher = 3DES-CBC RC4-128\nssh_cipher = 3DES-CBC\nssh_group = FFDHE-1024\nike_protocol = IKEv1\nsha1_in_dnssec = 1\n";
        let found = scan("SITE.pol", text);
        assert_eq!(lines_of(&found, Family::TripleDes), [1, 2]);
        assert_eq!(lines_of(&found, Family::Rc4), [1]);
        assert_eq!(lines_of(&found, Family::Sha1), [5]);
        assert!(at(&found, 5, Family::Rsa) && at(&found, 5, Family::Ecdsa));
        assert_eq!(
            property(&found, "protocol.weakVersion"),
            ["IKEv1 is enabled"]
        );
        let mut scopes = property(&found, "policy.scope");
        scopes.sort();
        assert_eq!(scopes, ["DNSSec", "IKE", "SSH", "TLS"]);
        // Commented out, and switched off.
        assert!(!named(&scan("SITE.pol", "#sha1_in_dnssec = 1\n"), POLICY));
        let text = "hash = SHA1 SHA2-256\nhash@DNSSec = SHA1\nsha1_in_dnssec = 0\n";
        assert_eq!(lines_of(&scan("SITE.pol", text), Family::Sha1), [1]);
        // They count behind all other lines of the file.
        let text = "tls_cipher = 3DES-CBC\ncipher = AES-256-GCM\n";
        assert_eq!(lines_of(&scan("SITE.pol", text), Family::TripleDes), [1]);
        // The lowest version takes the older ones out, and `*` stands for all.
        let text =
            "protocol@TLS = TLS* DTLS1.0\nmin_tls_version = TLS1.2\nmin_dtls_version = DTLS1.2\n";
        let found = scan("SITE.pol", text);
        assert_eq!(property(&found, "policy.protocols"), ["TLS 1.3, TLS 1.2"]);
        let found = scan("SITE.pol", "key_exchange = ANON EXPORT\ncipher = RC4-*\n");
        assert_eq!(property(&found, "tls.permits.anonymous").len(), 1);
        assert_eq!(property(&found, "tls.permits.export").len(), 1);
        assert_eq!(property(&found, "policy.algorithms.notRecognised").len(), 1);
    }

    #[test]
    fn the_chosen_policy_is_read_from_every_start_of_the_scan() {
        for (text, name, notes) in [
            ("LEGACY\n", "LEGACY", vec!["LEGACY allows"]),
            ("legacy # FILLER\n", "LEGACY", vec!["LEGACY allows"]),
            ("DEFAULT:SHA1", "DEFAULT:SHA1", vec!["SHA1 allows"]),
            (
                "# x\r\nDEFAULT\r\n\r\nsha1\r\n",
                "DEFAULT:SHA1",
                vec!["SHA1 allows"],
            ),
            (
                "SITE:AD-SUPPORT-LEGACY:SHA1\n",
                "SITE:AD-SUPPORT-LEGACY:SHA1",
                vec!["SHA1 allows", "AD-SUPPORT-LEGACY allows RC4"],
            ),
            ("DEFAULT\n#SHA1\n", "DEFAULT", vec![]),
            // The later one of the two counts.
            ("DEFAULT:SHA1:NO-SHA1\n", "DEFAULT:SHA1:NO-SHA1", vec![]),
            (
                "DEFAULT:NO-SHA1:SHA1\n",
                "DEFAULT:NO-SHA1:SHA1",
                vec!["SHA1 allows"],
            ),
            ("FEDORA40\n", "FEDORA40", vec![]),
            ("SITE:PQ\n", "SITE:PQ", vec![]),
        ] {
            for path in [
                "config",
                "crypto-policies/config",
                "etc/crypto-policies/config",
            ] {
                let found = scan(path, text);
                assert_eq!(property(&found, "policy.name"), [name], "{path}");
                assert!(property(&found, "policy.name.notRecognised").is_empty());
                let note = property(&found, "policy.note").join("");
                assert_eq!(note.is_empty(), notes.is_empty(), "{text}");
                assert!(notes.iter().all(|n| note.contains(n)), "{note}");
            }
        }
        let found = scan("etc/crypto-policies/config", "DEFAULT:not a name\n");
        assert_eq!(property(&found, "policy.name"), ["DEFAULT"]);
        assert_eq!(property(&found, "policy.name.notRecognised").len(), 1);
        // Other files with this name.
        for text in ["", "# FILLER\n", "a = 1\n", "FILLER\n", "DEFAULT = SHA1\n"] {
            assert!(!named(&scan("config", text), POLICY), "{text}");
        }
    }

    #[test]
    fn a_pattern_fits_as_in_the_shell() {
        for (pattern, name, fit) in [
            ("*", "", true),
            ("*-CBC", "3DES-CBC", true),
            ("*-CBC", "AES-CBC-X", false),
            ("AES-*-GCM", "AES-256-GCM", true),
            ("*A*B", "XAABAB", true),
            ("RC4-?", "RC4-40", false),
            ("RC4", "RC4-40", false),
            ("RC4-40", "RC4", false),
        ] {
            assert_eq!(Pattern::new(pattern).fits(name), fit, "{pattern} {name}");
        }
        for (pattern, name, fit) in [
            ("[3D]*", "3DES-CBC", true),
            ("[!3D]*", "3DES-CBC", false),
            ("SHA[0-2]", "SHA1", true),
            ("SHA[0-2]", "SHA3", false),
            ("RC4-[14]*", "RC4-128", true),
            ("[]]", "]", true),
            ("[A-]", "-", true),
            // Without an end it is no set.
            ("[RC4", "RC4", false),
            ("[RC4", "[RC4", true),
        ] {
            assert_eq!(Pattern::new(pattern).fits(name), fit, "{pattern} {name}");
        }
    }

    #[test]
    fn a_set_of_characters_takes_out_what_fits() {
        let found = scan(
            "SITE.pol",
            "hash = SHA2-256 SHA1 MD5\n\
             hash = -[SM][HD][A5]1 -MD[!4]\n\
             cipher = AES-256-GCM RC4-128 3DES-CBC\n\
             cipher = -[!A]*\n",
        );
        assert!(lines_of(&found, Family::Sha1).is_empty());
        assert!(lines_of(&found, Family::Md5).is_empty());
        assert_eq!(lines_of(&found, Family::Sha2), [1]);
        assert!(lines_of(&found, Family::TripleDes).is_empty());
        assert!(lines_of(&found, Family::Rc4).is_empty());
        assert_eq!(lines_of(&found, Family::Aes), [3]);
    }

    #[test]
    fn what_is_taken_out_for_every_program_one_after_the_other_is_gone() {
        let both = "cipher@{TLS,SSH} = AES-256-GCM 3DES-CBC\nmin_rsa_size@{TLS,SSH} = 1024\n";
        let tls = "cipher@TLS = -3DES-CBC\nmin_rsa_size@TLS = 2048\n";
        let ssh = "cipher@SSH = AES-256-GCM\nmin_rsa_size@SSH = 3072\n";
        let found = scan("SITE.pol", &format!("{both}{tls}{ssh}"));
        assert!(lines_of(&found, Family::TripleDes).is_empty());
        assert!(lines_of(&found, Family::Rsa).is_empty());
        assert!(property(&found, "policy.notInEffect")
            .contains(&"cipher in line 1, min_rsa_size in line 2".to_string()));
        // One of the two still has it, and so has one for which it comes back.
        for text in [
            format!("{both}{tls}"),
            format!("{both}{ssh}"),
            format!("{both}{tls}cipher@{{TLS,SSH}} = 3DES-CBC+\n{ssh}"),
            format!("{both}{tls}#{ssh}"),
        ] {
            assert_eq!(
                lines_of(&scan("SITE.pol", &text), Family::TripleDes),
                [1],
                "{text}"
            );
        }
        // All programs but those of SSH, and then those of SSH.
        let found = scan(
            "SITE.pol",
            "cipher = 3DES-CBC\ncipher@!SSH = -3DES-CBC\ncipher@SSH = -3DES*\n",
        );
        assert!(lines_of(&found, Family::TripleDes).is_empty());
    }

    #[test]
    fn a_policy_made_to_cost_time_is_read_in_part() {
        // A word that is longer than every name is said to be not recognised.
        let long = "A".repeat(50_000);
        let text = format!(
            "cipher = 3DES-CBC {long}\n{}",
            format!("cipher = -*{long}B\n").repeat(30)
        );
        let found = scan("SITE.pol", &text);
        assert_eq!(lines_of(&found, Family::TripleDes), [1]);
        assert_eq!(property(&found, "policy.algorithms.notRecognised").len(), 1);
        let names: String = (0..4000)
            .map(|i| format!("{}{i} ", "A".repeat(90)))
            .collect();
        let text = format!(
            "cipher = 3DES-CBC\ncipher@TLS = {}\n{}",
            names.get(..60_000).unwrap(),
            format!("cipher = -{}B\n", "*A".repeat(49)).repeat(9000)
        );
        let found = scan("SITE.pol", &text);
        assert!(found.partly_read);
        assert_eq!(lines_of(&found, Family::TripleDes), [1]);
        // Many lines of a real kind are read whole.
        let text = "cipher = 3DES-CBC+\ncipher = -3DES*\n".repeat(4000);
        let found = scan("SITE.pol", &text);
        assert!(!found.partly_read);
        assert!(lines_of(&found, Family::TripleDes).is_empty());
    }

    #[test]
    fn a_policy_behind_a_long_comment_is_read() {
        let text = format!("{}cipher = 3DES-CBC\n", "# FILLER\n".repeat(500));
        assert!(at(&scan("SITE.pol", &text), 501, Family::TripleDes));
    }

    #[test]
    fn keys_set_by_hand_name_their_algorithms_and_nothing_of_the_key() {
        let text = "#!/usr/sbin/setkey -f\nflush;\nadd 192.0.2.1 192.0.2.2 esp 0x201 -E 3des-cbc 0x66696c6c6572 -A hmac-md5 0x66696c6c6572;\nadd 192.0.2.1 192.0.2.2 ah 0x202\n  -A keyed-sha1 \"filler\"; # filler\nadd 192.0.2.1 192.0.2.2 esp 0x203 -E null -A hmac-sha256 0x00;\nspdadd 192.0.2.1 192.0.2.2 any -P out ipsec esp/transport//require;\n";
        for name in ["ipsec-tools.conf", "ipsec.conf", "keys"] {
            let found = scan(name, text);
            assert_eq!(property(&found, "ipsec.keys").len(), 3, "{name}");
            assert!(at(&found, 3, Family::TripleDes) && at(&found, 3, Family::Hmac));
            assert!(at(&found, 5, Family::Sha1) && at(&found, 6, Family::Hmac));
        }
        // The file with this name of strongSwan has other lines.
        let found = scan("ipsec.conf", "conn a\n  ike=aes128-sha1-modp1024\n");
        assert!(!named(&found, SETKEY));
    }

    /// What a file for setkey is said to use: the name and the line of each
    /// algorithm, whether something is said to be missing, and the entries.
    fn by_setkey(text: &str) -> (Vec<(String, u32)>, bool, usize) {
        let found = scan("setkey.conf", text);
        let mut algorithms = Vec::new();
        for asset in found.assets.iter().filter(|a| a.spec().is_some()) {
            for place in &asset.occurrences {
                algorithms.push((asset.name.clone(), place.line.unwrap_or(0)));
            }
        }
        algorithms.sort_by_key(|(name, line)| (*line, name.clone()));
        let entries = property(&found, "ipsec.keys").len();
        (algorithms, found.partly_read, entries)
    }

    fn uses(text: &str, algorithms: &[(&str, u32)], missing: bool, entries: usize) {
        let algorithms = algorithms.iter().map(|(n, l)| ((*n).to_string(), *l));
        let right = (algorithms.collect::<Vec<_>>(), missing, entries);
        assert_eq!(by_setkey(text), right, "{text}");
    }

    const ENTRY: &str = "192.0.2.1 192.0.2.2 esp 0x201";

    #[test]
    fn a_command_of_setkey_is_read_with_any_white_space() {
        let both = [("3DES-CBC", 2), ("HMAC-MD5", 3)];
        for blank in ["\t", "", "  \t "] {
            let text =
                format!("add {ENTRY}\n{blank}-E 3des-cbc 0x6666\n{blank}-A hmac-md5 0x6666;\n");
            uses(&text, &both, false, 1);
            uses(&text.replace('\n', "\r\n"), &both, false, 1);
            uses(&text.replace(' ', "\t"), &both, false, 1);
            uses(
                &format!("# {}", text.trim_end().replace('\n', "\n# ")),
                &[],
                false,
                0,
            );
            // Without its end the command is not run.
            uses(text.trim_end().trim_end_matches(';'), &[], true, 0);
            uses(
                &format!("add 192.0.2.9 192.0.2.2 esp 7 -E des-cbc \"filler\";{text}"),
                &[("DES-CBC", 1), both[0], both[1]],
                false,
                2,
            );
        }
        uses(
            &format!("add {ENTRY} -E\n3des-cbc\n0x6666\n-A\nhmac-md5 0x6666\n;"),
            &[("3DES-CBC", 2), ("HMAC-MD5", 5)],
            false,
            1,
        );
        uses(
            &format!("add {ENTRY} -E3des-cbc\"filler\"-A hmac-md5\"filler\";"),
            &[("3DES-CBC", 1), ("HMAC-MD5", 1)],
            false,
            1,
        );
    }

    #[test]
    fn a_key_in_quotation_marks_can_hold_every_sign() {
        for key in [
            "filler#def",
            "filler;def",
            "filler -E des-cbc",
            "#;filler",
            "filler\n#;\n",
        ] {
            let end = 1 + u32::from(key.contains('\n')) * 2;
            let text = format!(
                "add {ENTRY} -E aes-cbc \"{key}\" -A hmac-sha256 0x6666;\nadd 192.0.2.3 192.0.2.2 esp 0x202 -E des-cbc \"{key}\" -A hmac-md5 0x66; # it's\n"
            );
            let last = 2 * end;
            uses(
                &text,
                &[
                    ("AES-CBC", 1),
                    ("HMAC-SHA-256", end),
                    ("DES-CBC", end + 1),
                    ("HMAC-MD5", last),
                ],
                false,
                2,
            );
        }
        // The other half of the marks is missing: nothing behind is known.
        let open =
            format!("add {ENTRY} -E des-cbc 0x66;\nadd {ENTRY} -E aes-cbc \"filler;\nflush;\n");
        uses(&open, &[("DES-CBC", 1)], true, 1);
    }

    #[test]
    fn an_entry_that_is_taken_away_again_is_not_in_use() {
        let add = format!("add {ENTRY} -E 3des-cbc 0x6666;\n");
        let there = [("3DES-CBC", 1)];
        for gone in [
            "delete 192.0.2.1 192.0.2.2 esp 0x201;",
            "delete -4n 192.0.2.1\n\t192.0.2.2 esp-old 513;",
            "delete 192.0.2.1 192.0.2.2 esp 0x201 -m any;",
            "deleteall 192.0.2.1 192.0.2.2 esp;",
            "flush;",
            "flush esp ;",
        ] {
            uses(&format!("{add}{gone}\n"), &[], false, 0);
            uses(
                &format!("{add}# {}\n", gone.replace('\n', " ")),
                &there,
                false,
                1,
            );
            // In front of the entry it takes nothing away.
            let line = 2 + u32::from(gone.contains('\n'));
            uses(&format!("{gone}\n{add}"), &[("3DES-CBC", line)], false, 1);
            // Cut off, it is not run.
            uses(
                &format!("{add}{}", gone.trim_end_matches(';')),
                &there,
                true,
                1,
            );
        }
        for other in [
            "delete 192.0.2.1 192.0.2.2 esp 0x202;",
            "delete 192.0.2.1 192.0.2.2 ah 0x201;",
            "delete 192.0.2.2 192.0.2.1 esp 0x201;",
            "deleteall 192.0.2.1 192.0.2.2 ah;",
            "flush ah;",
            "spdflush;",
            "dump esp;",
            "spdadd 192.0.2.1/32[any] 192.0.2.2 any -P out ipsec esp/transport//require;",
        ] {
            uses(&format!("{add}{other}\n"), &there, false, 1);
        }
        uses(&format!("{add}exit;\nflush;\nadd"), &there, false, 1);
        uses(&format!("{add}something else;\n"), &there, true, 1);
        // The program stops there, and does not come to what is behind.
        for gone in ["flush", "deleteall 192.0.2.1 192.0.2.2 esp"] {
            uses(&format!("{add}something else;\n{gone};\n"), &there, true, 1);
        }
        // IPv6, and ports.
        let six = "add 2001:db8:0::1[4500] 2001:DB8::2 [4500] esp-udp 192.0.2.7 7 -m tunnel -E des-cbc 0x66;\n";
        uses(six, &[("DES-CBC", 1)], false, 1);
        for gone in [
            "2001:db8::1 2001:db8::2 esp 7",
            "2001:db8::1[4500] 2001:db8::2[4500] esp-udp 7",
        ] {
            uses(&format!("{six}delete {gone};"), &[], false, 0);
        }
        uses(
            &format!("{six}delete 2001:db8::1[500] 2001:db8::2[500] esp 7;"),
            &[("DES-CBC", 1)],
            false,
            1,
        );
        // An entry that cannot be told apart from others stays, but not for all.
        let odd = "add 192.0.2.1 192.0.2.2 esp many -E des-cbc 0x66;\n";
        uses(&format!("{odd}flush esp;"), &[("DES-CBC", 1)], false, 1);
        uses(&format!("{odd}flush;"), &[], false, 0);
    }

    #[test]
    fn of_two_entries_in_one_place_the_first_one_counts() {
        let first = format!("add {ENTRY} -E aes-cbc 0x6666;\n");
        let twice = format!("{first}add {ENTRY} -E des-cbc 0x66;\n");
        uses(&twice, &[("AES-CBC", 1)], false, 1);
        assert_eq!(
            property(&scan("setkey.conf", &twice), "ipsec.setting.notInEffect"),
            ["line 2 adds the same entry again, which is refused"]
        );
        let anew = format!("{first}delete {ENTRY};\nadd {ENTRY} -E des-cbc 0x66;\n");
        uses(&anew, &[("DES-CBC", 3)], false, 1);
        let update = format!("{first}update {ENTRY} -E des-cbc 0x66;\n");
        uses(&update, &[("AES-CBC", 1), ("DES-CBC", 2)], false, 2);
        assert_eq!(
            property(&scan("setkey.conf", &update), "ipsec.setting.twice"),
            ["it updates the entry of line 1: NetBSD takes the algorithms of the update, Linux keeps the first ones"]
        );
        let alone = format!("getspi {ENTRY};\nupdate {ENTRY} -E des-cbc 0x66;\n");
        uses(&alone, &[("DES-CBC", 2)], false, 1);
    }

    #[test]
    fn the_names_of_setkey_are_those_of_its_manual() {
        for (option, algorithm) in [
            ("-E aes-gcm-16", "AES-GCM"),
            ("-E des-32iv", "DES-CBC"),
            ("-E des-deriv", "DES-CBC"),
            ("-E aes-gmac", "AES-GMAC"),
            ("-E chacha20-poly1305", "ChaCha20-Poly1305"),
            ("-E des-cbc", "DES-CBC"),
            ("-E 3des-cbc", "3DES-CBC"),
            ("-E 3des-deriv", "3DES-CBC"),
            ("-E blowfish-cbc", "Blowfish-CBC"),
            ("-E cast128-cbc", "CAST5-128-CBC"),
            ("-E twofish-cbc", "Twofish-CBC"),
            ("-E aes-cbc", "AES-CBC"),
            ("-E rijndael-cbc", "AES-CBC"),
            ("-E aes-ctr", "AES-CTR"),
            ("-E camellia-cbc", "CAMELLIA-CBC"),
            ("-A hmac-md5", "HMAC-MD5"),
            ("-A hmac-sha1", "HMAC-SHA-1"),
            ("-A keyed-md5", "MD5"),
            ("-A keyed-sha1", "SHA-1"),
            ("-A tcp-md5", "MD5"),
            ("-A hmac-sha256", "HMAC-SHA-256"),
            ("-A hmac-sha2-256", "HMAC-SHA-256"),
            ("-A hmac-sha384", "HMAC-SHA-384"),
            ("-A hmac-sha2-384", "HMAC-SHA-384"),
            ("-A hmac-sha512", "HMAC-SHA-512"),
            ("-A hmac-sha2-512", "HMAC-SHA-512"),
            ("-A hmac-ripemd160", "HMAC-RIPEMD-160"),
            ("-A aes-xcbc-mac", "CMAC-AES-XCBC"),
            ("-A chacha20-poly1305", "ChaCha20-Poly1305"),
        ] {
            let text = format!("add {ENTRY} {option} 0x6666;\n");
            uses(&text, &[(algorithm, 1)], false, 1);
            let found = scan("setkey.conf", &text);
            assert!(property(&found, "algorithm.notRecognised").is_empty());
            let open = property(&found, "protocol.noEncryption");
            assert_eq!(!open.is_empty(), option == "-E aes-gmac", "{option}");
        }
        for option in [
            "-E aes-gcm-bogus",
            "-E aes-gcm",
            "-E aes-gcm-8",
            "-E aes-256-gcm",
            "-E des",
            "-E hmac-md5",
            "-A sha256",
            "-A md5",
            "-A des-cbc",
        ] {
            let text = format!("add {ENTRY} {option} 0x6666;\n");
            uses(&text, &[], false, 1);
            let found = scan("setkey.conf", &text);
            assert_eq!(property(&found, "algorithm.notRecognised").len(), 1);
        }
    }

    #[test]
    fn a_cipher_that_nothing_guards_is_said() {
        let why = |text: &str| property(&scan("setkey.conf", text), NO_INTEGRITY);
        let ah = "192.0.2.1 192.0.2.2 ah 0x301";
        for open in [
            format!("add {ENTRY} -E aes-cbc 0x66;"),
            format!("add {ENTRY} -E aes-cbc 0x66 -A null;"),
            format!("add {ENTRY} -E aes-cbc 0x66; # -A hmac-sha256 0x66"),
            format!("add {ah} -A hmac-sha256 0x66; add {ENTRY} -E aes-cbc 0x66; delete {ah};"),
            format!("add 192.0.2.2 192.0.2.1 ah 5 -A hmac-sha256 6; add {ENTRY} -E aes-cbc 0x66;"),
        ] {
            let right = ["AES-CBC is set without an algorithm for authentication"];
            assert_eq!(why(&open), right, "{open}");
        }
        for guarded in [
            format!("add {ENTRY} -E aes-cbc 0x66 -A hmac-sha256 0x66;"),
            format!("add {ENTRY} -E aes-cbc 0x66; add {ah} -A hmac-sha256 0x66;"),
            format!("add {ENTRY} -E aes-gcm-16 0x66;"),
            format!("add {ENTRY} -E chacha20-poly1305 0x66;"),
            format!("add {ENTRY} -E null -A null;"),
            format!("add {ah} -A hmac-sha256 0x66;"),
        ] {
            assert!(why(&guarded).is_empty(), "{guarded}");
        }
    }

    #[test]
    fn many_commands_for_one_number_are_read_quickly() {
        let entry = |port: u32| format!("192.0.2.1[{port}] 192.0.2.2[4500] esp 7");
        let mut text = String::new();
        for port in 0..20_000 {
            text += &format!("add {} -E des-cbc 0x66;\n", entry(port));
        }
        for port in 1..20_000 {
            text += &format!(
                "delete {};\ndelete {};\n",
                entry(port + 20_000),
                entry(port)
            );
        }
        let begin = std::time::Instant::now();
        uses(&text, &[("DES-CBC", 1)], false, 1);
        assert!(begin.elapsed().as_secs() < 20);
    }

    #[test]
    fn nothing_of_setkey_is_missing_in_a_file_of_strongswan() {
        let found = scan(
            "ipsec.conf",
            "conn a\n  # it's -e or -a\n  leftid=\"C=XX; O=a\n  ike=aes128-sha256-modp2048;\n",
        );
        assert!(!named(&found, SETKEY) && !found.partly_read);
    }

    /// The smallest size of a key counts where something uses such a key, as
    /// in a policy of NSS.
    #[test]
    fn a_smallest_size_without_a_use_is_said_and_is_no_finding() {
        let lists = "group = X25519\nkey_exchange = ECDHE-ECDSA\nsign = ECDSA-SHA2-256\n";
        let sizes = "min_rsa_size = 1023\nmin_dh_size = 1023\nmin_dsa_size = 1023\n";
        let small = |file: &str, more: &str| {
            let found = scan(file, &format!("{lists}{sizes}{more}"));
            assert_eq!(
                property(&found, "policy.smallestKeys"),
                ["RSA 1023, DH 1023, DSA 1023"],
                "{more}"
            );
            let of = |family: Family| {
                let mut specs = found.assets.iter().filter_map(|a| a.spec());
                specs.any(|spec| spec.family == family && spec.key_bits == Some(1023))
            };
            (of(Family::Rsa), of(Family::Dh), of(Family::Dsa))
        };
        for (more, expected) in [
            ("", (false, false, false)),
            ("sign = RSA-SHA2-256+\n", (true, false, false)),
            ("key_exchange = RSA+\n", (true, false, false)),
            ("sign@SSH = RSA-SHA2-256\n", (true, false, false)),
            ("sign = DSA-SHA2-256+\n", (false, false, true)),
            ("group = FFDHE-2048+\n", (false, true, false)),
            ("key_exchange = DHE-GSS+\n", (false, true, false)),
            ("#sign = RSA-SHA2-256+\n", (false, false, false)),
        ] {
            assert_eq!(small("SITE.pol", more), expected, "{more}");
        }
        // A module changes a policy that the file does not hold.
        assert_eq!(small("SITE.pmod", ""), (true, true, true));
        // Without a list nothing says that the key is not used.
        let found = scan("SITE.pol", "min_rsa_size = 1023\n");
        assert!(named(&found, "RSA-1023"));
    }
}
