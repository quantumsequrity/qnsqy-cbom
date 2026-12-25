//! The policy files of two TLS libraries: GnuTLS and NSS.
//!
//! Both libraries read a file that says which algorithms and protocol
//! versions a system allows, whatever an application asks for. On Fedora
//! and Red Hat Enterprise Linux the system-wide crypto policy writes these
//! files (`gnutls.config` and `nss.config` in
//! `/etc/crypto-policies/back-ends`; they are links, so a scan of
//! `/usr/share/crypto-policies` reads what they point at). An administrator
//! can write them by hand too (`/etc/gnutls/config`).
//!
//! GnuTLS (its manual, "System-wide configuration of the library"): in
//! `allowlist` mode the file lists what is enabled: versions, ciphers, key
//! exchanges, groups and signature algorithms. Without that mode it lists
//! what is taken away from the library's own defaults. This reader then
//! reports the names and does not say what remains, because that depends
//! on the version of the library. The mode counts in `[global]` only, and
//! the library passes over the settings of the other mode (its source,
//! `lib/priority.c`): so does this reader, and it names their lines.
//!
//! NSS (its source, `lib/pk11wrap/pk11pars.c`): one line,
//! `config="disallow=ALL allow=..."`, with names separated by colons. A
//! name can carry the uses it is allowed for after a slash
//! (`aes256-gcm/ssl`), and some entries set a bound (`tls-version-min=tls1.2`,
//! `RSA-MIN=2048`). NSS applies four lists, each of which may be missing:
//! `disallow`, `allow`, `disable` and `enable`, in this order wherever they
//! stand in the line. This reader reports what is allowed for TLS after all
//! four when the line has `disallow=ALL`, which is how the system policy
//! writes it. Without it, it names what `enable` switches on and says what
//! the lists have. Of two bounds of one name, and of two lines `config=` in
//! one block, the last one counts; the blocks are applied one after the
//! other. Only the names in the tables of NSS are names, each with the uses
//! that TLS asks for. The line names the lowest version only, so the asset
//! says "this version and later" and does not name the newest.

use std::collections::BTreeMap;

use super::services::directory;
use super::{keys, tlsconf, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{names, tls_names};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Class, Curve, Family, Found, Occurrence, ProtocolAsset,
    ProtocolType, Related, RsaScheme,
};
use crate::parse::looks_like_text;
use crate::parse::pem::find_ignoring_case;

/// What this reader looks for.
pub const ABOUT: &str =
    "The policy files of GnuTLS and NSS: which TLS versions, ciphers, key exchanges and \
     signature algorithms a system allows (the system-wide crypto policy of Fedora and Red Hat \
     Enterprise Linux writes them)";

/// The largest policy file read.
const MAX_FILE: u64 = 1024 * 1024;
/// The most names taken from one file.
const MAX_NAMES: usize = 2_000;
/// The most characters of a list that are kept in a property.
const MAX_SHOWN: usize = 600;

/// One protocol version that a policy enables.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Enabled {
    kind: ProtocolType,
    /// The version as CycloneDX writes it, such as "1.2"; `None` when the
    /// file gives the lowest version only
    number: Option<&'static str>,
    /// How the version is shown
    label: String,
    /// Why the version is weak, when it is
    weak: Option<String>,
    /// Whether post-quantum key exchange exists for this version
    modern: bool,
}

/// An algorithm that a policy names, with the line that names it.
type Choice = (u32, AlgorithmSpec);

/// What one policy file allows.
#[derive(Debug, Default)]
struct Policy {
    product: &'static str,
    line: u32,
    versions: Vec<Enabled>,
    /// Key exchange methods named for TLS 1.2 and earlier
    key_exchange: Vec<Choice>,
    /// Groups: key exchange for every version
    groups: Vec<Choice>,
    /// Curves permitted without evidence of a particular operation.
    curves: Vec<Choice>,
    ciphers: Vec<Choice>,
    signatures: Vec<Choice>,
    macs: Vec<Choice>,
    /// Hash functions that the policy calls secure
    hashes: Vec<Choice>,
    not_recognised: Vec<String>,
    /// What stands in the file and does not count, each with its line
    not_in_effect: Vec<String>,
    /// Properties of the asset
    notes: Vec<(String, String)>,
    /// The file takes away from the library's defaults: nothing is listed
    /// as enabled
    takes_away: bool,
    /// The file changes the defaults of the library and switches algorithms
    /// on: those are listed, and the rest is not known
    switches_on: bool,
    /// The file disallows everything and allows no algorithm by name
    allows_no_algorithm: bool,
    /// The file has more names than are read
    cut: bool,
    /// Why the policy allows a connection without encryption
    no_encryption: Option<String>,
}

/// Priority texts of GnuTLS, each with its line. Every one is a list of its
/// own, which programs are given or ask for by its name (`@SYSTEM`).
type Texts = Vec<(u32, String)>;

fn clip(text: &str) -> String {
    if text.len() <= MAX_SHOWN {
        return text.to_string();
    }
    let cut = (0..=MAX_SHOWN)
        .rev()
        .find(|i| text.is_char_boundary(*i))
        .unwrap_or(0);
    format!("{}...", text.get(..cut).unwrap_or(""))
}

fn push_once(list: &mut Vec<Choice>, line: u32, spec: AlgorithmSpec) {
    let choice = (line, spec);
    if !list.contains(&choice) {
        list.push(choice);
    }
}

impl Policy {
    /// Keep the name of something that stands in the file and does not count.
    fn leave_out(&mut self, name: &str, line: u32) {
        self.not_in_effect.push(format!("{name} in line {line}"));
    }
}

/// A TLS or DTLS version by the name both libraries use: `TLS1.2`,
/// `tls1.3`, `DTLS1.0`, `SSL3.0`.
fn version(name: &str) -> Option<Enabled> {
    let lower = name.trim().to_ascii_lowercase();
    if let Some(number) = lower.strip_prefix("dtls") {
        let (number, weak, modern) = match number {
            "1.0" => ("1.0", Some("DTLS 1.0 is enabled"), false),
            "1.2" => ("1.2", None, false),
            "1.3" => ("1.3", None, true),
            _ => return None,
        };
        return Some(Enabled {
            kind: ProtocolType::Dtls,
            number: Some(number),
            label: format!("DTLS {number}"),
            weak: weak.map(str::to_string),
            modern,
        });
    }
    let found = tlsconf::Version::parse(&lower)?;
    Some(Enabled {
        kind: ProtocolType::Tls,
        number: Some(found.number()),
        label: found.label().to_string(),
        weak: found.weak().map(str::to_string),
        modern: found == tlsconf::Version::Tls13,
    })
}

/// A key exchange of TLS 1.2 and earlier by its name: `ECDHE-RSA`, `RSA`,
/// `DHE-DSS`. The second half of such a name is how the server proves who
/// it is, which the signature algorithms of the policy say.
pub(super) fn key_exchange(name: &str) -> Option<AlgorithmSpec> {
    let upper = name.trim().to_ascii_uppercase();
    let first = upper.split('-').next().unwrap_or("");
    match first {
        "ECDHE" => Some(AlgorithmSpec::new(Family::Ecdh).ephemeral()),
        "ECDH" => Some(AlgorithmSpec::new(Family::Ecdh)),
        "DHE" => Some(AlgorithmSpec::new(Family::Dh).ephemeral()),
        "DH" => Some(AlgorithmSpec::new(Family::Dh)),
        "RSA" if upper == "RSA" => {
            Some(AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Encryption))
        }
        _ => None,
    }
}

/// The rest of a text behind a name, whose letters may be small or capital.
fn starts_with_name<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    let (start, rest) = text.split_at_checked(name.len())?;
    start.eq_ignore_ascii_case(name).then_some(rest)
}

/// A group by its name in a policy: the names of TLS, with `GROUP-` before
/// them in GnuTLS, and the names NSS gives the hybrid groups.
fn group(name: &str) -> Option<AlgorithmSpec> {
    let trimmed = name.trim();
    let bare = starts_with_name(trimmed, "GROUP-").unwrap_or(trimmed);
    // GnuTLS writes a hybrid group with a dash between its two halves;
    // the registered name has none.
    let compact: String = bare.chars().filter(|c| !matches!(c, '-' | '_')).collect();
    let registered = match compact.to_ascii_lowercase().as_str() {
        "mlkem768x25519" => "X25519MLKEM768",
        "mlkem768secp256r1" => "SecP256r1MLKEM768",
        "mlkem1024secp384r1" => "SecP384r1MLKEM1024",
        _ => compact.as_str(),
    };
    tls_names::group(registered)
}

pub(super) fn mac(name: &str) -> Option<AlgorithmSpec> {
    let digest = names::digest(
        name.trim()
            .trim_start_matches("HMAC-")
            .trim_start_matches("hmac-"),
    )?;
    Some(AlgorithmSpec::new(Family::Hmac).with_digest(digest))
}

/// The signature algorithm a name of GnuTLS stands for (`RSA-SHA256`,
/// `RSA-PSS-RSAE-SHA256`, `ECDSA-SECP256R1-SHA256`, `EdDSA-Ed25519`,
/// `ML-DSA-65`): read as the name of an algorithm, else as the signature
/// scheme of TLS that is written with the same words.
fn signature(name: &str) -> Option<AlgorithmSpec> {
    let trimmed = name.trim();
    names::parse(trimmed)
        .or_else(|| tls_names::signature_scheme(&trimmed.to_ascii_lowercase().replace('-', "_")))
}

// ----------------------------------------------------------------- GnuTLS

/// The settings of the two modes: the name in the mode that lists what is
/// enabled, and the name in the one that takes away. The library passes over
/// those of the other mode (`lib/priority.c`, `override_allowed`).
const BY_MODE: [(&str, &str); 9] = [
    ("secure-hash", "insecure-hash"),
    ("secure-sig", "insecure-sig"),
    ("secure-sig-for-cert", "insecure-sig-for-cert"),
    ("enabled-version", "disabled-version"),
    ("enabled-curve", "disabled-curve"),
    ("tls-enabled-cipher", "tls-disabled-cipher"),
    ("tls-enabled-group", "tls-disabled-group"),
    ("tls-enabled-kx", "tls-disabled-kx"),
    ("tls-enabled-mac", "tls-disabled-mac"),
];

/// The profiles for the check of certificates (`lib/profiles.c`).
const PROFILES: [&str; 9] = [
    "very weak",
    "low",
    "legacy",
    "medium",
    "high",
    "ultra",
    "future",
    "suiteb128",
    "suiteb192",
];

/// One setting of an INI file.
struct IniSetting<'a> {
    line: u32,
    section: &'a str,
    /// As it is written: the library compares it without regard to capitals
    key: &'a str,
    value: &'a str,
}

/// The longest name of a section or a setting that is compared: no name that
/// GnuTLS knows is longer. The text of a longer one is not copied for each
/// line that belongs to it.
const MAX_INI_NAME: usize = 49;

/// A name of an INI file in small letters.
fn ini_name(name: &str) -> String {
    if name.len() > MAX_INI_NAME {
        return String::new();
    }
    name.to_ascii_lowercase()
}

/// The text before a comment at the end of a line: `;` behind a blank.
fn before_comment(text: &str) -> &str {
    let mut blank = false;
    for (at, c) in text.char_indices() {
        if blank && c == ';' {
            return text.get(..at).unwrap_or(text).trim();
        }
        blank = c.is_whitespace();
    }
    text.trim()
}

/// The settings of an INI file as `inih` reads it, the parser in GnuTLS: a
/// name ends at `=` or `:`, and an indented line behind a setting is one
/// more value of it. With them the first line that is no setting and no
/// section, and how many such lines there are.
fn ini(text: &str) -> (Vec<IniSetting<'_>>, Option<u32>, usize) {
    let mut settings = Vec::new();
    let mut broken = None;
    let mut broken_count = 0;
    let mut section = "";
    let mut before = "";
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    for (index, raw) in text.lines().enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        let line = raw.trim();
        if line.is_empty() || line.starts_with(['#', ';']) {
            continue;
        }
        if raw.starts_with(char::is_whitespace) && !before.is_empty() {
            settings.push(IniSetting {
                line: number,
                section,
                key: before,
                value: before_comment(line),
            });
            continue;
        }
        if let Some((name, _)) = line.strip_prefix('[').and_then(|rest| rest.split_once(']')) {
            section = name;
            before = "";
            continue;
        }
        match line.split_once(['=', ':']) {
            Some((key, value)) if !line.starts_with('[') => {
                before = key.trim();
                settings.push(IniSetting {
                    line: number,
                    section,
                    key: before,
                    value: before_comment(value),
                });
            }
            _ => {
                broken_count += 1;
                broken = broken.or(Some(number));
            }
        }
    }
    (settings, broken, broken_count)
}

/// Whether the file lists what is enabled. The library reads this in a
/// first pass, in `[global]` only, and the last line counts.
fn lists_enabled(settings: &[IniSetting<'_>], policy: &mut Policy) -> bool {
    let mut mode: Option<(u32, bool)> = None;
    for setting in settings {
        if !setting.section.eq_ignore_ascii_case("global")
            || !setting.key.eq_ignore_ascii_case("override-mode")
        {
            continue;
        }
        let allowlist = match first_word(setting.value).to_ascii_lowercase().as_str() {
            "allowlist" => true,
            "blocklist" => false,
            other => {
                policy.not_recognised.push(format!("override-mode={other}"));
                continue;
            }
        };
        if let Some((line, before)) = mode.replace((setting.line, allowlist)) {
            if before != allowlist {
                policy.leave_out("override-mode", line);
            }
        }
    }
    mode.is_some_and(|(_, allowlist)| allowlist)
}

/// The library takes the first word of a value.
fn first_word(value: &str) -> &str {
    value.split_whitespace().next().unwrap_or("")
}

/// Read the configuration file of GnuTLS.
fn gnutls(text: &str) -> (Option<Policy>, Texts) {
    let mut texts = Texts::new();
    let mut policy = Policy {
        product: "GnuTLS",
        ..Policy::default()
    };
    let (settings, broken, broken_count) = ini(text);
    let allowlist = lists_enabled(&settings, &mut policy);
    let mut seen = false;
    let mut taken: Vec<String> = Vec::new();
    let mut priorities: Vec<String> = Vec::new();
    let mut default_priority: Option<(u32, String)> = None;
    let mut profile: Option<(u32, String)> = None;
    for (count, setting) in settings.iter().enumerate() {
        if count >= MAX_NAMES {
            policy.cut = true;
            break;
        }
        let (here, key) = (setting.line, ini_name(setting.key));
        let (key, in_section) = (key.as_str(), ini_name(setting.section));
        let of_mode = BY_MODE.iter().find_map(|(list, away)| {
            ((*list == key) || (*away == key)).then_some((*list == key) == allowlist)
        });
        let known = of_mode.is_some()
            || matches!(
                key,
                "override-mode" | "min-verification-profile" | "default-priority-string"
            );
        if !known {
            if setting.section.is_empty() || in_section == "priorities" {
                texts.push((here, setting.value.to_string()));
                priorities.push(format!(
                    "{}={}",
                    setting.key.to_ascii_uppercase(),
                    setting.value
                ));
            }
            continue;
        }
        if !seen {
            seen = true;
            policy.line = here;
        }
        // Each setting counts in its own section and in its own mode.
        let section = if key == "override-mode" {
            "global"
        } else {
            "overrides"
        };
        if in_section != section || of_mode == Some(false) {
            policy.leave_out(key, here);
            continue;
        }
        let value = first_word(setting.value);
        if value.is_empty() {
            // An empty string of priorities takes the earlier one back.
            if key == "default-priority-string" {
                if let Some((line, _)) = default_priority.take() {
                    policy.leave_out(key, line);
                }
            } else {
                policy.not_recognised.push(format!("{key}="));
            }
            continue;
        }
        if of_mode.is_some() && !allowlist {
            taken.push(format!("{key}={value}"));
            continue;
        }
        let unknown = |policy: &mut Policy| policy.not_recognised.push(setting.value.to_string());
        match key {
            "enabled-version" => match version(value) {
                Some(found) => {
                    if !policy.versions.contains(&found) {
                        policy.versions.push(found);
                    }
                }
                None => unknown(&mut policy),
            },
            "tls-enabled-cipher" if value.eq_ignore_ascii_case("NULL") => {
                policy.no_encryption = Some("the policy enables the cipher NULL".to_string());
            }
            "tls-enabled-cipher" => match names::parse(value) {
                Some(spec) => push_once(&mut policy.ciphers, here, spec),
                None => unknown(&mut policy),
            },
            "tls-enabled-kx" => match key_exchange(value) {
                Some(spec) => push_once(&mut policy.key_exchange, here, spec),
                None => unknown(&mut policy),
            },
            "tls-enabled-group" => match group(value) {
                Some(spec) => push_once(&mut policy.groups, here, spec),
                None => unknown(&mut policy),
            },
            // Signatures in the protocol, and signatures on certificates.
            "secure-sig" | "secure-sig-for-cert" => match signature(value) {
                Some(spec) => push_once(&mut policy.signatures, here, spec),
                None => unknown(&mut policy),
            },
            // Generic EC curves can be used for signing or key agreement.
            "enabled-curve" => match names::curve(value) {
                Some(curve @ (Curve::Curve25519 | Curve::Curve448)) => {
                    push_once(
                        &mut policy.groups,
                        here,
                        AlgorithmSpec::new(Family::Xdh).on(curve),
                    );
                }
                Some(curve @ (Curve::Ed25519 | Curve::Ed448)) => {
                    push_once(
                        &mut policy.signatures,
                        here,
                        AlgorithmSpec::new(Family::EdDsa).on(curve),
                    );
                }
                Some(curve) => push_once(
                    &mut policy.curves,
                    here,
                    AlgorithmSpec::new(Family::Ec).on(curve),
                ),
                None => unknown(&mut policy),
            },
            "secure-hash" => match names::digest(value) {
                Some(digest) => push_once(&mut policy.hashes, here, digest.spec()),
                None => unknown(&mut policy),
            },
            // "AEAD" says that the cipher itself protects integrity.
            "tls-enabled-mac" if !value.eq_ignore_ascii_case("AEAD") => match mac(value) {
                Some(spec) => push_once(&mut policy.macs, here, spec),
                None => unknown(&mut policy),
            },
            "min-verification-profile" => {
                // The library passes over a name that it does not know.
                if !PROFILES
                    .iter()
                    .any(|known| known.eq_ignore_ascii_case(setting.value))
                {
                    policy
                        .not_recognised
                        .push(format!("{key}={}", setting.value));
                } else if let Some((line, _)) = profile.replace((here, setting.value.to_string())) {
                    policy.leave_out(key, line);
                }
            }
            "default-priority-string" => {
                if let Some((line, _)) = default_priority.replace((here, value.to_string())) {
                    policy.leave_out(key, line);
                }
            }
            _ => {}
        }
    }
    // One line that is none, and the library leaves the whole file aside. A
    // text with many of them is a document that shows a policy.
    let broken = broken.filter(|_| broken_count < settings.len());
    if broken.is_some() {
        texts.clear();
    }
    if !seen {
        return (None, texts);
    }
    if let Some((_, profile)) = profile {
        policy
            .notes
            .push(("gnutls.minVerificationProfile".to_string(), profile));
    }
    if let Some((line, priority)) = default_priority {
        priorities.push(format!("default-priority-string={priority}"));
        if broken.is_none() {
            texts.push((line, priority));
        }
    }
    if let Some(line) = broken {
        policy.notes.push((
            "policy.note".to_string(),
            format!("line {line} is no setting and no section: GnuTLS does not use a file with such a line"),
        ));
    }
    if !priorities.is_empty() {
        policy
            .notes
            .push(("gnutls.priorities".to_string(), clip(&priorities.join(" "))));
    }
    if !taken.is_empty() {
        policy
            .notes
            .push(("gnutls.takenAway".to_string(), clip(&taken.join(" "))));
    }
    policy.notes.push((
        "policy.mode".to_string(),
        if allowlist {
            "the file lists what is enabled".to_string()
        } else {
            "the file takes algorithms away from the defaults of the library; what remains depends on its version"
                .to_string()
        },
    ));
    policy.takes_away = !allowlist;
    (Some(policy), texts)
}

// -------------------------------------------------------------------- NSS

/// What a name is allowed for: the bulk ciphers and MACs of TLS, its key
/// exchange (groups and signatures too), signatures of every kind, and all
/// other uses together (stored keys, mail, certificates).
const SSL: u8 = 1;
const KEY_EXCHANGE: u8 = 2;
const SIGNATURE: u8 = 4;
const OTHER: u8 = 8;
const EVERY_USE: u8 = SSL | KEY_EXCHANGE | SIGNATURE | OTHER;

/// The names of `pk11pars.c` that have cipher suites in NSS (`ssl3con.c`,
/// `cipher_suite_defs`): `enable=ALL` switches all of them on.
const IN_SUITES: &[&str] = &[
    "AES128-CBC",
    "AES256-CBC",
    "AES128-GCM",
    "AES256-GCM",
    "CAMELLIA128-CBC",
    "CAMELLIA256-CBC",
    "CHACHA20-POLY1305",
    "SEED-CBC",
    "DES-EDE3-CBC",
    "DES-CBC",
    "NULL-CIPHER",
    "RC4",
    "HMAC-MD5",
    "HMAC-SHA1",
    "HMAC-SHA256",
    "HMAC-SHA384",
    "RSA",
    "DHE-RSA",
    "DHE-DSS",
    "ECDHE-ECDSA",
    "ECDHE-RSA",
    "ECDH-ECDSA",
    "ECDH-RSA",
];

/// What a name in the policy line of NSS is.
#[derive(Debug, Clone, PartialEq, Eq)]
enum NssKind {
    KeyExchange(AlgorithmSpec),
    Group(AlgorithmSpec),
    Mac(AlgorithmSpec),
    Cipher(AlgorithmSpec),
    Signature(AlgorithmSpec),
    /// The cipher that does not encrypt
    NoCipher,
    /// A hash on its own is no part of the protocol's own list.
    Hash,
    /// For stored data or mail only
    NotForTls,
    /// No algorithm, but a demand on every connection
    Demand,
}

impl NssKind {
    /// The part that a name has, by the tables of NSS (`pk11pars.c`,
    /// `algOptLists`). It passes over every other name.
    fn of(name: &str) -> Option<Self> {
        Some(match name {
            "AES128-CBC" | "AES192-CBC" | "AES256-CBC" | "AES128-GCM" | "AES192-GCM"
            | "AES256-GCM" | "CAMELLIA128-CBC" | "CAMELLIA192-CBC" | "CAMELLIA256-CBC"
            | "CHACHA20-POLY1305" | "SEED-CBC" | "DES-EDE3-CBC" | "DES-40-CBC" | "DES-CBC"
            | "RC2" | "RC4" | "IDEA" => Self::Cipher(names::parse(name)?),
            "NULL-CIPHER" => Self::NoCipher,
            "HMAC-MD5" | "HMAC-SHA1" | "HMAC-SHA224" | "HMAC-SHA256" | "HMAC-SHA384"
            | "HMAC-SHA512" | "HMAC-SHA3-224" | "HMAC-SHA3-256" | "HMAC-SHA3-384"
            | "HMAC-SHA3-512" => Self::Mac(mac(name)?),
            "RSA" | "RSA-EXPORT" | "DHE-RSA" | "DHE-DSS" | "DH-RSA" | "DH-DSS" | "ECDHE-ECDSA"
            | "ECDHE-RSA" | "ECDH-ECDSA" | "ECDH-RSA" => Self::KeyExchange(key_exchange(name)?),
            // The name NSS gives signatures of PKCS #1 version 1.5.
            "RSA-PKCS" => Self::Signature(
                AlgorithmSpec::new(Family::Rsa).scheme(RsaScheme::Pkcs1v15Signature),
            ),
            "DSA" | "RSA-PSS" | "ECDSA" | "ED25519" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" => {
                Self::Signature(names::parse(name)?)
            }
            "MD2" | "MD4" | "MD5" | "SHA1" | "SHA224" | "SHA256" | "SHA384" | "SHA512"
            | "SHA3-224" | "SHA3-256" | "SHA3-384" | "SHA3-512" => Self::Hash,
            "RC2-40-CBC" | "RC2-64-CBC" | "RC2-128-CBC" | "RSA-OAEP" | "ECDH" | "DH" => {
                Self::NotForTls
            }
            "TLS-REQUIRE-EMS" => Self::Demand,
            "XYBER768D00" => Self::Group(group("X25519Kyber768Draft00")?),
            "CURVE25519" | "X25519MLKEM768" | "SECP256R1MLKEM768" | "SECP384R1MLKEM1024"
            | "MLKEM512" | "MLKEM768" | "MLKEM1024" | "PRIME192V2" | "PRIME192V3"
            | "PRIME239V1" | "PRIME239V2" | "PRIME239V3" | "SECP112R1" | "SECP112R2"
            | "SECP128R1" | "SECP128R2" | "SECP160K1" | "SECP160R1" | "SECP160R2" | "SECP192K1"
            | "SECP192R1" | "SECP224K1" | "SECP256K1" | "SECP256R1" | "SECP384R1" | "SECP521R1"
            | "C2PNB163V1" | "C2PNB163V2" | "C2PNB163V3" | "C2PNB176V1" | "C2TNB191V1"
            | "C2TNB191V2" | "C2TNB191V3" | "C2ONB191V4" | "C2ONB191V5" | "C2PNB208W1"
            | "C2TNB239V1" | "C2TNB239V2" | "C2TNB239V3" | "C2ONB239V4" | "C2ONB239V5"
            | "C2PNB272W1" | "C2PNB304W1" | "C2TNB359V1" | "C2PNB368W1" | "C2TNB431R1"
            | "SECT113R1" | "SECT131R1" | "SECT131R2" | "SECT163K1" | "SECT163R1" | "SECT163R2"
            | "SECT193R1" | "SECT193R2" | "SECT233K1" | "SECT233R1" | "SECT239K1" | "SECT283K1"
            | "SECT283R1" | "SECT409K1" | "SECT409R1" | "SECT571K1" | "SECT571R1" => {
                Self::Group(group(name).or_else(|| names::parse(name))?)
            }
            _ => return None,
        })
    }

    /// The uses that the name stands for when it names none itself.
    fn all_uses(&self) -> u8 {
        match self {
            Self::Cipher(_) | Self::Mac(_) | Self::NoCipher => SSL | OTHER,
            Self::KeyExchange(_) | Self::Demand => KEY_EXCHANGE,
            Self::Group(_) => KEY_EXCHANGE | OTHER,
            Self::Signature(_) | Self::Hash => KEY_EXCHANGE | SIGNATURE | OTHER,
            Self::NotForTls => OTHER,
        }
    }

    /// The uses without which TLS leaves it aside (`ssl3con.c`,
    /// `ssl3_ApplyNSSPolicy` and `ssl_SchemePolicyOK`): a signature and its
    /// hash need two.
    fn needs(&self) -> u8 {
        match self {
            Self::Cipher(_) | Self::Mac(_) | Self::NoCipher => SSL,
            Self::KeyExchange(_) | Self::Group(_) | Self::Demand => KEY_EXCHANGE,
            Self::Signature(_) | Self::Hash => KEY_EXCHANGE | SIGNATURE,
            Self::NotForTls => 0,
        }
    }

    /// `disable` and `enable` switch cipher suites only, and a suite is made
    /// of a key exchange, a cipher and a MAC.
    fn in_suites(&self) -> bool {
        matches!(
            self,
            Self::KeyExchange(_) | Self::Mac(_) | Self::Cipher(_) | Self::NoCipher
        )
    }
}

/// The four lists of a policy line, in the order in which NSS applies them,
/// whatever their order in the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Operation {
    Disallow,
    Allow,
    Disable,
    Enable,
}

/// Each with its name, and with the property that has it as it is written.
const OPERATIONS: &[(Operation, &str, &str)] = &[
    (Operation::Disallow, "disallow", "nss.disallow"),
    (Operation::Allow, "allow", "nss.allow"),
    (Operation::Disable, "disable", "nss.disable"),
    (Operation::Enable, "enable", "nss.enable"),
];

/// What holds for one name, or for all that are not named.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Standing {
    allowed: u8,
    /// Whether the line switches the suites with it on or off; `None` leaves
    /// that to the library
    switched: Option<bool>,
}

impl Standing {
    /// `secmod_setPolicyOperation` of NSS: "Enable: operation is enabled by
    /// default. Implies allowed."
    fn apply(&mut self, operation: Operation, uses: u8) {
        match operation {
            Operation::Disallow => self.allowed &= !uses,
            Operation::Allow => self.allowed |= uses,
            Operation::Disable | Operation::Enable => {
                let on = operation == Operation::Enable;
                if on {
                    self.allowed |= uses;
                }
                if uses & (SSL | KEY_EXCHANGE) != 0 {
                    self.switched = Some(on);
                }
            }
        }
    }
}

/// A name of the policy with what holds for it after the lists so far.
struct Named {
    name: String,
    kind: NssKind,
    /// As it is written, where it was changed last
    item: String,
    line: u32,
    standing: Standing,
}

/// The uses behind the slash of a name, and whether all of them are known.
fn nss_uses(text: &str) -> (u8, bool) {
    let mut uses = 0;
    let mut known = true;
    for word in text.split(',').filter(|word| !word.is_empty()) {
        uses |= match word.to_ascii_lowercase().as_str() {
            "ssl" => SSL,
            "ssl-key-exchange" => KEY_EXCHANGE,
            "key-exchange" => KEY_EXCHANGE | OTHER,
            "signature" => SIGNATURE,
            "all-signature" => SIGNATURE | OTHER,
            "all" => EVERY_USE,
            "none" => 0,
            "cert-signature"
            | "cms-signature"
            | "smime-signature"
            | "pkcs12"
            | "pkcs12-legacy"
            | "pkcs12-encrypt"
            | "smime"
            | "smime-legacy"
            | "smime-encrypt"
            | "smime-key-exchange"
            | "smime-key-exchange-legacy"
            | "smime-key-exchange-encrypt"
            | "legacy" => OTHER,
            _ => {
                known = false;
                0
            }
        };
    }
    (uses, known)
}

/// One value of a line of parameters, as `NSSUTIL_ArgFetchValue` takes it: up
/// to the next space or, when it begins with a quote or a bracket, up to the
/// other one. With it what stands behind it, and whether the quote ends.
fn nss_value(text: &str) -> (String, &str, bool) {
    let (end, body) = match text.chars().next() {
        Some(quote @ ('"' | '\'')) => (Some(quote), text.get(1..)),
        Some('<') => (Some('>'), text.get(1..)),
        Some('{') => (Some('}'), text.get(1..)),
        Some('[') => (Some(']'), text.get(1..)),
        Some('(') => (Some(')'), text.get(1..)),
        _ => (None, Some(text)),
    };
    let body = body.unwrap_or("");
    let mut value = String::new();
    let mut escaped = false;
    for (at, c) in body.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
            continue;
        } else if end.map_or(c.is_ascii_whitespace(), |end| c == end) {
            return (value, body.get(at + 1..).unwrap_or(""), true);
        }
        value.push(c);
    }
    (value, "", end.is_none())
}

/// The next parameter of a line, its name with its value, and what stands
/// behind it.
fn nss_next(text: &str) -> Option<(&str, String, bool, &str)> {
    let mut rest = text.trim_start();
    loop {
        let end = rest.find(|c: char| c == '=' || c.is_ascii_whitespace())?;
        let (word, behind) = rest.split_at_checked(end)?;
        if let Some(value) = behind.strip_prefix('=') {
            let (value, behind, closed) = nss_value(value);
            return Some((word, value, closed, behind));
        }
        rest = behind.trim_start();
    }
}

/// The value of a parameter by its name, in letters of any case, as
/// `NSSUTIL_ArgGetParamValue` finds it: the first one counts.
fn nss_param(text: &str, name: &str) -> Option<(String, bool)> {
    let mut rest = text;
    while let Some((word, value, closed, behind)) = nss_next(rest) {
        if word.eq_ignore_ascii_case(name) {
            return Some((value, closed));
        }
        rest = behind;
    }
    None
}

/// One line `config=` of a module list.
struct Config {
    line: u32,
    text: String,
    /// The word at the end of a line whose closing quote is missing. It may
    /// be half a word, and `RSA-MIN=20` the start of 2048: it is named and
    /// not judged.
    half: Option<String>,
    /// The line is longer than what NSS reads in one piece.
    long: bool,
}

impl Config {
    fn new(line: u32, mut text: String, closed: bool, long: bool) -> Self {
        let half = (!closed && !long).then(|| {
            let end = text
                .rfind(|c: char| c == ':' || c.is_ascii_whitespace())
                .map_or(0, |at| at + 1);
            let half = text.get(end..).unwrap_or("").to_string();
            text.truncate(end);
            half
        });
        Self {
            line,
            text,
            half,
            long,
        }
    }
}

/// The most bytes of a line that NSS reads in one piece (`utilmod.c`,
/// `MAX_LINE_LENGTH`). What stands behind them is a line of its own to it.
const NSS_LINE: usize = 2047;

/// The start of a line that NSS reads in one piece, and whether more follows.
fn nss_piece(line: &str) -> (&str, bool) {
    if line.len() <= NSS_LINE {
        return (line, false);
    }
    let end = (0..=NSS_LINE)
        .rev()
        .find(|end| line.is_char_boundary(*end))
        .unwrap_or(0);
    (line.get(..end).unwrap_or(""), true)
}

/// The policy lines of a module list of NSS, those of each module together:
/// an empty line ends a module, and `#` begins a comment only at the start of
/// a line (`utilmod.c`, `nssutil_ReadSecmodDB`).
fn nss_modules(text: &str, own: bool) -> Vec<Vec<Config>> {
    let mut modules = vec![Vec::new()];
    for (number, line) in (1u32..).zip(text.lines()) {
        if line.is_empty() {
            modules.push(Vec::new());
            continue;
        }
        if line.starts_with('#') {
            continue;
        }
        let (piece, long) = nss_piece(line);
        let line = piece.trim_start();
        let mut configs = Vec::new();
        match line.split_once('=') {
            // NSS puts a value without a quote into quotes, up to the end of
            // the line. Other files have such lines too.
            Some((word, value)) if !value.starts_with('"') => {
                let word = word.split_whitespace().last().unwrap_or("");
                if own && word.eq_ignore_ascii_case("config") {
                    configs.push(Config::new(number, value.to_string(), true, long));
                }
            }
            _ => {
                let mut rest = line;
                while let Some((word, value, closed, behind)) = nss_next(rest) {
                    if word.eq_ignore_ascii_case("config") {
                        configs.push(Config::new(number, value, closed, long));
                    }
                    rest = behind;
                }
            }
        }
        if let Some(module) = modules.last_mut() {
            module.append(&mut configs);
        }
    }
    modules
}

/// The number that a value of NSS stands for (`pk11pars.c`,
/// `secmod_getPolicyOptValue`): the digits at its start, else the name of a
/// version, else names of what a size holds for, which are one bit each.
fn nss_number(value: &str) -> Option<i64> {
    let text = value.trim_start();
    let digits = text.strip_prefix(['+', '-']).unwrap_or(text);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    let number = digits.get(..end).unwrap_or("").parse::<i64>().unwrap_or(0);
    if number != 0 || value.starts_with('0') {
        return Some(if text.starts_with('-') {
            -number
        } else {
            number
        });
    }
    let lower = value.to_ascii_lowercase();
    Some(match lower.as_str() {
        "ssl2.0" => 0x002,
        "ssl3.0" => 0x300,
        "ssl3.1" | "tls1.0" => 0x301,
        "tls1.1" | "dtls1.0" | "dtls1.1" => 0x302,
        "tls1.2" | "dtls1.2" => 0x303,
        "tls1.3" | "dtls1.3" => 0x304,
        _ => {
            let flags = lower
                .strip_suffix([',', '|', '+'])
                .unwrap_or(lower.as_str());
            let known = flags.split([',', '|', '+']).all(|flag| {
                matches!(
                    flag,
                    "key-size-ssl"
                        | "key-size-sign"
                        | "key-size-verify"
                        | "key-size-smime"
                        | "key-size-all"
                )
            });
            return known.then_some(1);
        }
    })
}

/// A version by its number in the protocol. 0 sets no bound.
fn nss_version(number: i64, dtls: bool) -> Option<Enabled> {
    version(match (number, dtls) {
        (0x002, false) => "ssl2.0",
        (0x300, false) => "ssl3.0",
        (0x301, false) => "tls1.0",
        (0x302, false) => "tls1.1",
        (0x303, false) => "tls1.2",
        (0x304, false) => "tls1.3",
        (0x302, true) => "dtls1.0",
        (0x303, true) => "dtls1.2",
        (0x304, true) => "dtls1.3",
        _ => return None,
    })
}

/// The bounds that NSS knows (`pk11pars.c`, `freeOptList`).
const NSS_BOUNDS: [&str; 9] = [
    "RSA-MIN",
    "DH-MIN",
    "DSA-MIN",
    "ECC-MIN",
    "KEY-SIZE-FLAGS",
    "TLS-VERSION-MIN",
    "TLS-VERSION-MAX",
    "DTLS-VERSION-MIN",
    "DTLS-VERSION-MAX",
];

/// Read the policy lines of NSS. `own` says that the file is one of NSS by
/// its name; another one has to show it.
fn nss(text: &str, own: bool) -> Option<Policy> {
    let own = own
        || text
            .lines()
            .any(|line| starts_with_name(line.trim_start(), "NSS=").is_some());
    let mut policy = Policy {
        product: "NSS",
        ..Policy::default()
    };
    // Before the lines everything is allowed, and what is switched on is
    // left to the library.
    let mut rest = Standing {
        allowed: EVERY_USE,
        switched: None,
    };
    let mut list: Vec<Named> = Vec::new();
    // What is allowed for stored data or mail only, not for TLS: each name
    // with the item as it is written.
    let mut other_uses: Vec<(String, String)> = Vec::new();
    // Each bound with its value as it is written and as a number, and its
    // line: the last one counts.
    let mut bounds: BTreeMap<&'static str, (String, i64, u32)> = BTreeMap::new();
    // Whether the word `ALL` allowed everything for TLS.
    let mut allows_all = false;
    let mut written: Vec<(&str, Vec<String>)> = OPERATIONS
        .iter()
        .map(|(_, _, property)| (*property, Vec::new()))
        .collect();
    // What is to be said of the lines themselves
    let mut said: Vec<String> = Vec::new();
    let mut first_line = None;
    let mut count = 0;
    let mut is_policy = false;
    'modules: for module in nss_modules(text, own) {
        // In one module the last line `config=` replaces the ones before it
        // (`utilparst.h`, `NSSUTIL_HANDLE_STRING_ARG`).
        let mut configs = module.into_iter().rev();
        let Some(config) = configs.next() else {
            continue;
        };
        let Config {
            line,
            text,
            half,
            long,
        } = config;
        let replaced: Vec<u32> = configs.map(|config| config.line).collect();
        let before = count;
        if let Some(half) = &half {
            first_line.get_or_insert(line);
            policy.cut = true;
            said.push(format!("line {line} breaks off without its closing quote"));
            if !half.is_empty() {
                policy.not_recognised.push(half.clone());
            }
        }
        if long {
            said.push(format!(
                "line {line} is longer than the {NSS_LINE} bytes that NSS reads in one piece: \
                 what stands behind them does not count"
            ));
        }
        let mut stopped = false;
        'lists: for ((operation, word, _), (_, written)) in OPERATIONS.iter().zip(&mut written) {
            let Some((items, ended)) = nss_param(&text, word) else {
                continue;
            };
            for item in items
                .split(':')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                if count >= MAX_NAMES {
                    policy.cut = true;
                    break 'modules;
                }
                count += 1;
                first_line.get_or_insert(line);
                // A bound: the lowest version, the smallest key.
                if let Some((name, value)) = item.split_once('=') {
                    let known = NSS_BOUNDS
                        .into_iter()
                        .find(|known| known.eq_ignore_ascii_case(name));
                    let Some(name) = known else {
                        policy.not_recognised.push(item.to_string());
                        continue;
                    };
                    is_policy = true;
                    let Some(number) = nss_number(value) else {
                        // `secmod_applyCryptoPolicy` gives up here, and with
                        // it the lists that come after this one.
                        policy.not_recognised.push(item.to_string());
                        said.push(format!("NSS stops reading line {line} at {item}"));
                        stopped = true;
                        break 'lists;
                    };
                    let dtls = name.starts_with("DTLS");
                    if name.contains("VERSION")
                        && number != 0
                        && nss_version(number, dtls).is_none()
                    {
                        policy.not_recognised.push(item.to_string());
                    }
                    let bound = (value.to_string(), number, line);
                    if let Some((before, _, at)) = bounds.insert(name, bound) {
                        if before != value {
                            policy.leave_out(&format!("{name}={before}"), at);
                        }
                    }
                    continue;
                }
                written.push(item.to_string());
                // A name, and after a slash the uses it is meant for. With
                // no slash it is meant for every use that it has.
                let (name, uses) = match item.split_once('/') {
                    Some((name, uses)) => (name, Some(uses)),
                    None => (item, None),
                };
                let uses = uses.map(|uses| {
                    let (uses, known) = nss_uses(uses);
                    if !known {
                        policy.not_recognised.push(item.to_string());
                    }
                    uses
                });
                let name = match name.to_ascii_uppercase().as_str() {
                    "ALL" => {
                        is_policy |= *operation == Operation::Disallow;
                        for named in &mut list {
                            let uses = uses.unwrap_or_else(|| named.kind.all_uses());
                            named.standing.apply(*operation, uses);
                        }
                        let uses = uses.unwrap_or(EVERY_USE);
                        if *operation == Operation::Disallow && uses & OTHER != 0 {
                            other_uses.clear();
                        }
                        rest.apply(*operation, uses);
                        let for_tls = uses & (SSL | KEY_EXCHANGE);
                        match operation {
                            Operation::Allow | Operation::Enable => allows_all |= for_tls != 0,
                            Operation::Disallow if for_tls == SSL | KEY_EXCHANGE => {
                                allows_all = false;
                            }
                            _ => {}
                        }
                        continue;
                    }
                    // Two names of one entry in NSS
                    "PRIME256V1" => "SECP256R1".to_string(),
                    "PRIME192V1" => "SECP192R1".to_string(),
                    "MLKEM768X25519" => "X25519MLKEM768".to_string(),
                    name => name.to_string(),
                };
                let Some(kind) = NssKind::of(&name) else {
                    policy.not_recognised.push(item.to_string());
                    continue;
                };
                is_policy = true;
                let uses = uses.unwrap_or_else(|| kind.all_uses());
                match operation {
                    Operation::Disallow if uses & OTHER != 0 => {
                        other_uses.retain(|(known, _)| *known != name);
                    }
                    Operation::Allow | Operation::Enable
                        if uses & OTHER != 0 && uses & kind.needs() == 0 =>
                    {
                        other_uses.push((name.clone(), item.to_string()));
                    }
                    _ => {}
                }
                let at = list.iter().position(|named| named.name == name);
                let mut named = match at {
                    Some(at) => list.remove(at),
                    None => Named {
                        standing: Standing {
                            // A demand is off until a list turns it on
                            // (`secoid.c`, `SECOID_Init`).
                            allowed: if kind == NssKind::Demand && !allows_all {
                                0
                            } else {
                                rest.allowed & kind.all_uses()
                            },
                            ..rest
                        },
                        name,
                        kind,
                        item: String::new(),
                        line,
                    },
                };
                named.standing.apply(*operation, uses);
                named.item = item.to_string();
                named.line = line;
                list.push(named);
            }
            if !ended {
                policy
                    .not_recognised
                    .push(format!("{word}= without its closing quote"));
            }
        }
        if count > before || half.is_some() {
            for line in replaced.into_iter().rev() {
                policy.leave_out("config", line);
            }
            // "this has to be last. Everything after this will be a noop"
            let locks = nss_param(&text, "flags").is_some_and(|(flags, _)| {
                flags
                    .split(',')
                    .any(|flag| flag.eq_ignore_ascii_case("policy-lock"))
            });
            if locks && !stopped {
                break;
            }
        }
    }
    policy.line = first_line.filter(|_| own || is_policy)?;
    if !said.is_empty() {
        let said = clip(&said.join("; "));
        policy.notes.push(("policy.note".to_string(), said));
    }
    let policy_line = policy.line;
    // The lines list what is allowed when nothing else is.
    let from_nothing = rest.allowed & (SSL | KEY_EXCHANGE) == 0;
    policy.takes_away = !from_nothing;
    policy.notes.push((
        "policy.mode".to_string(),
        if from_nothing {
            "the line disallows everything and lists what is allowed"
        } else if allows_all {
            "the line allows everything that the library knows (ALL); what is on depends on its version"
        } else {
            "the line changes the defaults of the library; what remains depends on its version"
        }
        .to_string(),
    ));
    if !from_nothing {
        // What remains is not known, so the lists are said as they stand.
        for (property, items) in &written {
            if !items.is_empty() {
                policy
                    .notes
                    .push(((*property).to_string(), clip(&items.join(" "))));
            }
        }
    }
    // `enable=ALL`: the suites with a name that no list has are on too.
    if rest.switched == Some(true) {
        for name in IN_SUITES {
            if list.iter().any(|named| named.name == *name) {
                continue;
            }
            if let Some(kind) = NssKind::of(name) {
                list.push(Named {
                    name: (*name).to_string(),
                    kind,
                    item: (*name).to_string(),
                    line: policy_line,
                    standing: rest,
                });
            }
        }
    }
    let mut switched_off: Vec<String> = Vec::new();
    for named in list {
        let Standing { allowed, switched } = named.standing;
        let needs = named.kind.needs();
        if needs == 0 || allowed & needs != needs {
            if from_nothing && allowed & needs != 0 {
                // One of two uses is none for TLS.
                other_uses.push((named.name, named.item));
            } else if from_nothing && allowed & !OTHER != 0 {
                // A use that the name does not have
                policy.not_recognised.push(named.item);
            }
            continue;
        }
        if named.kind == NssKind::Demand {
            let on = ("nss.tls-require-ems".to_string(), "on".to_string());
            policy.notes.push(on);
            continue;
        }
        if named.kind.in_suites() && switched == Some(false) {
            switched_off.push(named.item);
            continue;
        }
        // Without `disallow=ALL` only what is switched on is known.
        if !from_nothing {
            if !named.kind.in_suites() || switched != Some(true) {
                continue;
            }
            policy.switches_on = true;
        }
        let line = named.line;
        match named.kind {
            NssKind::KeyExchange(spec) => push_once(&mut policy.key_exchange, line, spec),
            NssKind::Group(spec) => push_once(&mut policy.groups, line, spec),
            NssKind::Mac(spec) => push_once(&mut policy.macs, line, spec),
            NssKind::Cipher(spec) => push_once(&mut policy.ciphers, line, spec),
            NssKind::Signature(spec) => push_once(&mut policy.signatures, line, spec),
            NssKind::NoCipher => {
                policy.no_encryption = Some(format!(
                    "the policy allows cipher suites that do not encrypt ({})",
                    named.item
                ));
            }
            NssKind::Hash | NssKind::NotForTls | NssKind::Demand => {}
        }
    }
    if !switched_off.is_empty() {
        policy.notes.push((
            "nss.offByDefault".to_string(),
            clip(&switched_off.join(" ")),
        ));
    }
    for (name, (value, number, _)) in &bounds {
        let value = if !name.ends_with("VERSION-MIN") {
            clip(value)
        } else if *number == 0 {
            "0: the line sets no lowest version".to_string()
        } else {
            continue;
        };
        let property = format!("nss.{}", name.to_ascii_lowercase());
        policy.notes.push((property, value));
    }
    // The smallest key the line allows is the weakest case it allows. A
    // bound of 0 names no size.
    let bound = |name: &str| {
        let (_, number, _) = bounds.get(name)?;
        u32::try_from(*number).ok().filter(|bits| *bits > 0)
    };
    for (_, spec) in policy
        .key_exchange
        .iter_mut()
        .chain(policy.signatures.iter_mut())
    {
        let smallest = match spec.family {
            Family::Rsa => bound("RSA-MIN"),
            Family::Dh => bound("DH-MIN"),
            Family::Dsa => bound("DSA-MIN"),
            Family::Ec | Family::Ecdh | Family::Ecdsa if spec.curve.is_none() => bound("ECC-MIN"),
            _ => None,
        };
        if spec.key_bits.is_none() {
            spec.key_bits = smallest;
        }
    }
    if ["RSA-MIN", "DH-MIN", "DSA-MIN", "ECC-MIN"]
        .iter()
        .any(|name| bound(name).is_some())
    {
        policy.notes.push((
            "policy.keySizes".to_string(),
            "the minimum sizes apply to keys whose size or curve is otherwise unspecified"
                .to_string(),
        ));
    }
    if from_nothing && !other_uses.is_empty() {
        let items: Vec<String> = other_uses.into_iter().map(|(_, item)| item).collect();
        policy.notes.push((
            "nss.allowedForOtherUses".to_string(),
            clip(&items.join(" ")),
        ));
    }
    // Keep each transport separate. An open-ended range can include 1.3,
    // while an upper bound earlier than 1.3 excludes its groups.
    for (dtls, min, max) in [
        (false, "TLS-VERSION-MIN", "TLS-VERSION-MAX"),
        (true, "DTLS-VERSION-MIN", "DTLS-VERSION-MAX"),
    ] {
        let limit = |name: &str| {
            let bound = bounds.get(name);
            bound.and_then(|(_, number, _)| nss_version(*number, dtls))
        };
        let high = limit(max);
        let Some(mut low) = limit(min) else {
            if let Some(mut high) = high {
                high.label = format!("up to {}", high.label);
                high.number = None;
                policy.versions.push(high);
            }
            continue;
        };
        if let Some(high) = high {
            if low.number != high.number {
                let rank = |v: &Enabled| match v.number {
                    Some("2.0") => 0,
                    Some("3.0") => 1,
                    Some("1.0") => 2,
                    Some("1.1") => 3,
                    Some("1.2") => 4,
                    _ => 5,
                };
                if rank(&low) > rank(&high) {
                    policy.not_recognised.push(format!(
                        "inconsistent bounds {} to {}",
                        low.label, high.label
                    ));
                }
                low.label = format!("{} to {}", low.label, high.label);
                low.number = None;
                low.modern = high.modern;
            }
        } else {
            low.label = format!("{} and later", low.label);
            if !low.modern {
                low.number = None;
                low.modern = true;
            }
        }
        policy.versions.push(low);
    }
    let no_algorithm = policy.ciphers.is_empty()
        && policy.groups.is_empty()
        && policy.key_exchange.is_empty()
        && policy.signatures.is_empty()
        && policy.macs.is_empty()
        && policy.no_encryption.is_none()
        && switched_off.is_empty()
        && !policy.cut;
    // A line that disallows everything and allows no algorithm for TLS (the
    // policy level EMPTY of a system): TLS has nothing to work with, which
    // is not the same as leaving the choice to the library.
    if from_nothing && no_algorithm {
        policy.allows_no_algorithm = true;
        policy.notes.push((
            "policy.allows".to_string(),
            "no algorithm for TLS: the line disallows everything and allows none by name"
                .to_string(),
        ));
    }
    Some(policy)
}

// ------------------------------------------------------------------- both

fn emit(policy: &Policy, rel: &str, file: &str, out: &mut Found) {
    let occurrence = Occurrence::at(rel)
        .line(policy.line)
        .symbol(policy.product.to_string());
    // A file that enables no version by name still sets a policy: one entry
    // with the version left open.
    let open = Enabled {
        kind: ProtocolType::Tls,
        number: None,
        label: "TLS".to_string(),
        weak: None,
        modern: true,
    };
    let versions: Vec<&Enabled> = if policy.versions.is_empty() {
        vec![&open]
    } else {
        policy.versions.iter().collect()
    };
    let all_labels: Vec<&str> = policy.versions.iter().map(|v| v.label.as_str()).collect();
    for enabled in versions {
        // TLS 1.3 and DTLS 1.3 have their own, shorter lists: no key
        // exchange by name, authenticated ciphers only, no separate MAC.
        let one_three = enabled.number == Some("1.3");
        let mut protocol = ProtocolAsset::new(enabled.kind, enabled.number);
        let mut references: Vec<String> = Vec::new();
        let mut relate =
            |protocol: &mut ProtocolAsset, role: &str, (line, spec): &Choice, out: &mut Found| {
                let place = occurrence.clone().line(*line);
                let reference = keys::emit_algorithm(out, spec, Basis::Read, &place, &[], None);
                let related = Related::new(role, &reference);
                if !protocol.related.contains(&related) {
                    protocol.related.push(related);
                }
                if !references.contains(&reference) {
                    references.push(reference);
                }
            };
        if !policy.takes_away || policy.switches_on {
            for choice in &policy.groups {
                // A post-quantum or hybrid group needs version 1.3.
                if !enabled.modern && choice.1.class() != Class::ClassicalPublicKey {
                    continue;
                }
                relate(&mut protocol, "keyExchange", choice, out);
            }
            if !one_three {
                for choice in &policy.key_exchange {
                    relate(&mut protocol, "keyExchange", choice, out);
                }
                for choice in &policy.macs {
                    relate(&mut protocol, "mac", choice, out);
                }
            }
            for choice in &policy.ciphers {
                let authenticated = choice.1.mode.is_some_and(|mode| mode.is_authenticated())
                    || choice
                        .1
                        .parameter_set
                        .as_deref()
                        .is_some_and(|set| set.contains("Poly1305"));
                if one_three && !authenticated {
                    continue;
                }
                relate(&mut protocol, "encryption", choice, out);
            }
            for choice in &policy.curves {
                relate(&mut protocol, "curve", choice, out);
            }
            for choice in &policy.signatures {
                relate(&mut protocol, "signature", choice, out);
            }
            for choice in &policy.hashes {
                relate(&mut protocol, "digest", choice, out);
            }
        }
        let id = keys::public_id(
            format!(
                "{} policy at {rel} {} {}",
                policy.product,
                enabled.kind.as_str(),
                enabled.label
            )
            .as_bytes(),
        );
        let bom_ref = format!("crypto/protocol/{id}");
        let mut asset = Asset::new(
            bom_ref.clone(),
            format!("{} settings: {} policy, {file}", enabled.label, policy.product),
            AssetKind::Protocol(Box::new(protocol)),
            Basis::Read,
            occurrence.clone(),
        )
        .with("tls.product", format!("{} policy", policy.product))
        .with(
            "tls.versions",
            if all_labels.is_empty() {
                "not set in this file".to_string()
            } else {
                all_labels.join(", ")
            },
        )
        .described(
            "What the policy file of a TLS library allows on this system. An application can ask for less, \
             not for more.",
        );
        // TLS 1.3 has no suite without a cipher.
        if let Some(reason) = policy.no_encryption.as_ref().filter(|_| !one_three) {
            asset = asset.with("protocol.noEncryption", reason.clone());
        }
        if let Some(reason) = &enabled.weak {
            asset = asset.with("protocol.weakVersion", reason.clone());
        }
        // Whether the file decides the key exchange.
        let leaves_it_open =
            policy.takes_away || (policy.groups.is_empty() && policy.key_exchange.is_empty());
        if leaves_it_open && !policy.allows_no_algorithm {
            asset = asset.with(
                "tls.keyExchange.default",
                "the file does not set the groups",
            );
        }
        if !policy.not_recognised.is_empty() {
            asset = asset.with(
                "policy.notRecognised",
                clip(&policy.not_recognised.join(" ")),
            );
        }
        if !policy.not_in_effect.is_empty() {
            asset = asset.with("policy.notInEffect", clip(&policy.not_in_effect.join(", ")));
        }
        for (name, value) in &policy.notes {
            asset = asset.with(name, value.clone());
        }
        out.add(asset);
        for reference in references {
            out.uses(&bom_ref, &reference);
        }
    }
}

/// Read one file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    if !looks_like_text(head) {
        return Ok(());
    }
    // The names count in small and in capital letters.
    let has = |word: &[u8]| find_ignoring_case(head, word).is_some();
    let is_gnutls = has(b"[overrides]") || has(b"override-mode") || has(b"[priorities]");
    let own = view.written_name().eq_ignore_ascii_case("nss.config");
    // `disallow=`, `allow=`, `disable=` and `enable=`
    let is_nss = has(b"config=") && (has(b"allow=") || has(b"able="));
    if !is_gnutls && !is_nss {
        return Ok(());
    }
    let rel = view.rel().to_string();
    let file = view.written_name().to_string();
    let Some(data) = view.full(MAX_FILE.min(cx.limits.max_file_bytes))? else {
        // A policy file that is larger than the scan reads: said, not passed
        // over in silence.
        out.partly_read = true;
        return Ok(());
    };
    let text = crate::parse::text(data);
    let (policy, texts) = match if is_nss { nss(&text, own) } else { None } {
        None if is_gnutls => gnutls(&text),
        policy => (policy, Texts::new()),
    };
    if let Some(policy) = policy {
        out.partly_read |= policy.cut;
        emit(&policy, &rel, &file, out);
    }
    for (line, text) in texts
        .iter()
        .filter(|(_, text)| directory::is_priority(text))
    {
        let mut settings = tlsconf::Policy::new("GnuTLS priority text", "", *line);
        directory::priority(&mut settings, *line, text);
        if settings.is_set() {
            settings.emit(&rel, out);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::Inventory;

    fn scan(name: &str, text: &str) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, text.as_bytes().to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn protocols(found: &Found) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .collect()
    }

    fn algorithm_names(found: &Found) -> Vec<String> {
        found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Algorithm(_)))
            .map(|a| a.name.clone())
            .collect()
    }

    fn rules(found: Found) -> Vec<(String, &'static str)> {
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings
            .iter()
            .map(|f| (f.asset_name.clone(), f.rule))
            .collect()
    }

    /// As the system policy of Fedora writes the file of GnuTLS, shortened.
    const GNUTLS: &str = "[global]\noverride-mode = allowlist\n\n[overrides]\nsecure-hash = SHA256\n\
        tls-enabled-mac = AEAD\ntls-enabled-mac = SHA1\ntls-enabled-group = GROUP-X25519-MLKEM768\n\
        tls-enabled-group = GROUP-X25519\ntls-enabled-group = GROUP-SECP256R1\nsecure-sig = ML-DSA-65\n\
        secure-sig = ECDSA-SECP256R1-SHA256\nsecure-sig = RSA-PSS-RSAE-SHA256\nsecure-sig = EdDSA-Ed25519\n\
        secure-sig-for-cert = RSA-SHA1\nenabled-curve = X25519\ntls-enabled-cipher = AES-256-GCM\n\
        tls-enabled-cipher = CHACHA20-POLY1305\ntls-enabled-cipher = AES-128-CBC\ntls-enabled-kx = ECDHE-RSA\n\
        tls-enabled-kx = RSA\nenabled-version = TLS1.3\nenabled-version = TLS1.2\nenabled-version = DTLS1.2\n\
        min-verification-profile = medium\n\n[priorities]\nSYSTEM=NONE\n";

    /// Every algorithm carries the line that names it, twice when two lines
    /// do.
    #[test]
    fn each_algorithm_of_a_policy_has_its_own_line() {
        let found = scan(
            "gnutls.config",
            "[global]\noverride-mode = allowlist\n\n[overrides]\nsecure-hash = SHA256\n\
             tls-enabled-mac = AEAD\ntls-enabled-cipher = AES-256-GCM\n\
             tls-enabled-group = GROUP-X25519-MLKEM768\nsecure-sig = ECDSA-SECP256R1-SHA256\n\
             secure-sig = ML-DSA-65\nenabled-version = TLS1.3\nenabled-version = TLS1.2\n\
             secure-sig-for-cert = ML-DSA-65\n",
        );
        let lines = |name: &str| -> Vec<u32> {
            let mut lines: Vec<u32> = found
                .assets
                .iter()
                .filter(|a| a.name == name && matches!(a.kind, AssetKind::Algorithm(_)))
                .filter_map(|a| a.occurrences[0].line)
                .collect();
            lines.sort_unstable();
            lines.dedup();
            lines
        };
        assert_eq!(lines("SHA-256"), [5]);
        assert_eq!(lines("AES-256-GCM"), [7]);
        assert_eq!(lines("X25519MLKEM768"), [8]);
        assert_eq!(lines("ECDSA-P-256-SHA-256"), [9]);
        assert_eq!(lines("ML-DSA-65"), [10, 13]);
        for settings in found.assets.iter().filter(|a| a.name.contains("GnuTLS")) {
            assert_eq!(settings.occurrences[0].line, Some(2));
        }
    }

    #[test]
    fn a_policy_with_more_names_than_are_read_says_so() {
        let many = |count: usize| {
            let names: String = (0..count)
                .map(|_| "tls-enabled-cipher = AES-256-GCM\n")
                .collect();
            format!("[global]\noverride-mode = allowlist\n[overrides]\n{names}")
        };
        assert!(!scan("gnutls.config", &many(500)).partly_read);
        assert!(scan("gnutls.config", &many(MAX_NAMES + 1)).partly_read);
        // NSS reads the first bytes of a line only, so that many names need
        // many modules.
        let modules = |count: usize| {
            let names = vec!["aes256-gcm"; 100].join(":");
            format!("NSS=flags=policyOnly\nconfig=\"disallow=ALL allow={names}\"\n\n").repeat(count)
        };
        assert!(!scan("nss.config", &modules(5)).partly_read);
        assert!(scan("nss.config", &modules(MAX_NAMES / 100 + 1)).partly_read);
    }

    #[test]
    fn the_policy_of_gnutls_gives_one_entry_for_each_version_it_enables() {
        let found = scan("back-ends/gnutls.config", GNUTLS);
        let list = protocols(&found);
        let names: Vec<&str> = list.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "TLS 1.3 settings: GnuTLS policy, gnutls.config",
                "TLS 1.2 settings: GnuTLS policy, gnutls.config",
                "DTLS 1.2 settings: GnuTLS policy, gnutls.config",
            ]
        );
        let related = |asset: &Asset, role: &str| -> usize {
            match &asset.kind {
                AssetKind::Protocol(p) => p.related.iter().filter(|r| r.role == role).count(),
                _ => 0,
            }
        };
        // TLS 1.3: three groups, the two authenticated ciphers, no key
        // exchange by name and no MAC.
        assert_eq!(related(list[0], "keyExchange"), 3);
        assert_eq!(related(list[0], "encryption"), 2);
        assert_eq!(related(list[0], "mac"), 0);
        // TLS 1.2: the two classical groups and the two named exchanges,
        // every cipher, the MAC.
        assert_eq!(related(list[1], "keyExchange"), 4);
        assert_eq!(related(list[1], "encryption"), 3);
        assert_eq!(related(list[1], "mac"), 1);
        // The four signatures of the protocol and the one allowed on
        // certificates (RSA over SHA-1); the hash that is called secure.
        assert_eq!(related(list[1], "signature"), 5);
        assert_eq!(related(list[1], "digest"), 1);
        assert_eq!(
            list[0].properties["tls.versions"],
            "TLS 1.3, TLS 1.2, DTLS 1.2"
        );
        assert_eq!(
            list[0].properties["gnutls.minVerificationProfile"],
            "medium"
        );
        assert_eq!(list[0].properties["gnutls.priorities"], "SYSTEM=NONE");
        assert!(list[0].properties["policy.mode"].contains("lists what is enabled"));
        assert_eq!(list[0].occurrences[0].line, Some(2));
        let algorithms = algorithm_names(&found);
        for expected in [
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "AES-128-CBC",
            "ML-DSA-65",
            "Ed25519",
            "HMAC-SHA-1",
            "RSA-PSS-SHA-256",
            "RSA-PKCS1-1.5-SHA-1",
            "SHA-256",
        ] {
            assert!(
                algorithms.iter().any(|n| n == expected),
                "{expected} in {algorithms:?}"
            );
        }
        assert!(!list
            .iter()
            .any(|a| a.properties.contains_key("policy.notRecognised")));
    }

    #[test]
    fn every_setting_of_a_gnutls_allow_list_is_read_or_said() {
        // A weak signature for certificates, a weak curve and a name this
        // tool does not know: none of them passes without a word.
        let text =
            "[global]\noverride-mode = allowlist\n[overrides]\nsecure-sig-for-cert = RSA-SHA1\n\
            enabled-curve = SECP192R1\nenabled-curve = FUTURECURVE9\nsecure-hash = FUTUREHASH\n\
            enabled-version = TLS1.3\n";
        let found = scan("gnutls.config", text);
        let algorithms = algorithm_names(&found);
        assert!(
            algorithms.iter().any(|n| n == "RSA-PKCS1-1.5-SHA-1"),
            "{algorithms:?}"
        );
        assert!(
            algorithms.iter().any(|n| n == "EC-P-192")
                && !algorithms.iter().any(|n| n == "ECDSA-P-192"),
            "{algorithms:?}"
        );
        let said = &protocols(&found)[0].properties["policy.notRecognised"];
        assert!(
            said.contains("FUTURECURVE9") && said.contains("FUTUREHASH"),
            "{said}"
        );
    }

    #[test]
    fn an_old_version_and_a_key_exchange_that_can_be_recorded_are_found() {
        let legacy = GNUTLS.replace(
            "enabled-version = DTLS1.2",
            "enabled-version = TLS1.0\nenabled-version = DTLS1.0",
        );
        let found = scan("gnutls.txt", &legacy);
        let weak: Vec<&str> = protocols(&found)
            .iter()
            .filter_map(|a| a.properties.get("protocol.weakVersion").map(String::as_str))
            .collect();
        assert_eq!(weak, vec!["TLS 1.0 is enabled", "DTLS 1.0 is enabled"]);
        let rules = rules(found);
        assert!(
            rules
                .iter()
                .any(|(_, rule)| *rule == "weak/protocol-version"),
            "{rules:?}"
        );
        // Key exchange with RSA, and with classical groups, protects what
        // is sent with an algorithm a quantum computer breaks.
        assert!(
            rules.iter().any(|(_, rule)| rule.starts_with("quantum/")),
            "{rules:?}"
        );
    }

    #[test]
    fn a_file_of_gnutls_that_takes_away_names_no_algorithm_as_enabled() {
        let text = "[overrides]\ntls-disabled-cipher = 3DES-CBC\ninsecure-hash = MD5\ndisabled-version = TLS1.0\n";
        let found = scan("config", text);
        let list = protocols(&found);
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].name, "TLS settings: GnuTLS policy, config");
        assert!(list[0].properties["policy.mode"].contains("takes algorithms away"));
        assert!(list[0].properties["gnutls.takenAway"].contains("tls-disabled-cipher=3DES-CBC"));
        assert!(list[0].properties.contains_key("tls.keyExchange.default"));
        assert!(algorithm_names(&found).is_empty());
    }

    /// As the system policy of Fedora writes the file of NSS, shortened.
    const NSS: &str = "library=p11-kit-proxy.so\nname=p11-kit-proxy\n\n\nlibrary=\nname=Policy\n\
        NSS=flags=policyOnly,moduleDB\nconfig=\"disallow=ALL allow=HMAC-SHA256:HMAC-SHA1:mlkem768x25519:\
        CURVE25519:SECP256R1:aes256-gcm/ssl:chacha20-poly1305/ssl:aes256-cbc:des-ede3-cbc/pkcs12-legacy,smime:\
        rc2-40-cbc/pkcs12-legacy,smime-legacy:SHA256:SHA1/pkcs12-legacy:ECDHE-RSA/ssl-key-exchange:\
        RSA/ssl-key-exchange:DHE-RSA/ssl-key-exchange:RSA-OAEP/smime-key-exchange:ML-DSA-65:ECDSA:ED25519:\
        RSA-PSS:RSA-PKCS:tls-version-min=tls1.2:dtls-version-min=dtls1.2:DH-MIN=2048:DSA-MIN=2048:RSA-MIN=2048\"\n";

    #[test]
    fn nss_filters_by_both_version_bounds() {
        let scan_range = |bounds| {
            scan(
                "nss.config",
                &NSS.replace("tls-version-min=tls1.2:dtls-version-min=dtls1.2", bounds),
            )
        };
        let only13 = algorithm_names(&scan_range("tls-version-min=tls1.3"));
        assert!(
            !only13.is_empty()
                && !only13
                    .iter()
                    .any(|n| n.contains("CBC") || n.starts_with("HMAC-")),
            "{only13:?}"
        );
        for bounds in [
            "tls-version-max=tls1.2",
            "tls-version-min=tls1.2:tls-version-max=tls1.2",
        ] {
            let older = algorithm_names(&scan_range(bounds));
            assert!(
                !older.is_empty()
                    && !older
                        .iter()
                        .any(|n| n.to_ascii_lowercase().contains("mlkem")),
                "{older:?}"
            );
        }
    }

    #[test]
    fn the_policy_line_of_nss_gives_what_is_allowed_for_tls() {
        let found = scan("back-ends/nss.config", NSS);
        let list = protocols(&found);
        let names: Vec<&str> = list.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            vec![
                "TLS 1.2 and later settings: NSS policy, nss.config",
                "DTLS 1.2 and later settings: NSS policy, nss.config",
            ]
        );
        let tls = list[0];
        assert_eq!(tls.occurrences[0].line, Some(8));
        assert_eq!(tls.properties["nss.rsa-min"], "2048");
        assert!(tls.properties["policy.mode"].contains("disallows everything"));
        // What is allowed for stored data and mail only is kept apart.
        let other = &tls.properties["nss.allowedForOtherUses"];
        assert!(
            other.contains("rc2-40-cbc/pkcs12-legacy,smime-legacy")
                && other.contains("RSA-OAEP/smime-key-exchange")
        );
        let algorithms = algorithm_names(&found);
        for expected in [
            "AES-256-GCM",
            "ChaCha20-Poly1305",
            "AES-256-CBC",
            "ECDHE",
            "RSA-PKCS1-1.5-2048",
            "FFDHE-2048",
            "ML-DSA-65",
            "Ed25519",
            "HMAC-SHA-256",
        ] {
            assert!(
                algorithms.iter().any(|n| n == expected),
                "{expected} in {algorithms:?}"
            );
        }
        // Not for TLS: the cipher of old keystores, and a hash on its own.
        assert!(!algorithms
            .iter()
            .any(|n| n.starts_with("3DES") || n.starts_with("RC2") || n == "SHA-256"));
        assert!(
            !tls.properties.contains_key("policy.notRecognised"),
            "{:?}",
            tls.properties.get("policy.notRecognised")
        );
    }

    #[test]
    fn a_key_exchange_of_nss_without_its_use_is_one() {
        let policy = |allow: &str| {
            scan(
                "nss.config",
                &format!("library=\nname=Policy\nNSS=flags=policyOnly,moduleDB\nconfig=\"disallow=ALL allow={allow}\"\n"),
            )
        };
        let rest = "HMAC-SHA256:SECP256R1:aes256-gcm:SHA256:tls-version-min=tls1.2:RSA-MIN=2048:DH-MIN=2048";
        for name in [
            "ECDHE-RSA",
            "ECDHE-ECDSA",
            "DHE-RSA",
            "DHE-DSS",
            "ECDH-RSA",
            "DH-DSS",
            "RSA",
        ] {
            let found = policy(&format!("{name}:{rest}"));
            let with_use = policy(&format!("{name}/ssl-key-exchange:{rest}"));
            for policy in protocols(&found) {
                assert!(
                    !policy.properties.contains_key("policy.notRecognised"),
                    "{name}: {:?}",
                    policy.properties
                );
            }
            let names = algorithm_names(&found);
            for expected in algorithm_names(&with_use) {
                assert!(names.contains(&expected), "{name}: {expected} in {names:?}");
            }
            assert_ne!(names, algorithm_names(&policy(rest)), "{name}");
        }
        // A name of nothing is still said.
        let found = policy(&format!("XDHE-RSA:{rest}"));
        assert_eq!(
            protocols(&found)[0].properties["policy.notRecognised"],
            "XDHE-RSA"
        );
    }

    #[test]
    fn a_small_key_that_the_line_allows_is_the_weakest_case() {
        let legacy = NSS
            .replace("RSA-MIN=2048", "RSA-MIN=1024")
            .replace("tls-version-min=tls1.2", "tls-version-min=tls1.0");
        let found = scan("nss.txt", &legacy);
        assert!(algorithm_names(&found)
            .iter()
            .any(|n| n == "RSA-PKCS1-1.5-1024"));
        let rules = rules(found);
        assert!(
            rules.iter().any(|(_, rule)| *rule == "weak/key-size"),
            "{rules:?}"
        );
        assert!(
            rules
                .iter()
                .any(|(_, rule)| *rule == "weak/protocol-version"),
            "{rules:?}"
        );
    }

    #[test]
    fn a_line_of_nss_that_allows_no_algorithm_says_so() {
        // The policy level EMPTY of a system: everything is disallowed, and
        // what is "allowed" are bounds of zero.
        let found = scan(
            "nss.txt",
            "library=\nname=Policy\nNSS=flags=policyOnly,moduleDB\nconfig=\"disallow=ALL \
             allow=tls-version-min=0:dtls-version-min=0:DH-MIN=0:DSA-MIN=0:RSA-MIN=0\"\n",
        );
        let policy = protocols(&found);
        assert_eq!(policy.len(), 1);
        assert_eq!(found.assets.len(), 1);
        let properties = &policy[0].properties;
        assert!(properties["policy.allows"].starts_with("no algorithm"));
        assert!(properties["nss.tls-version-min"].starts_with("0:"));
        assert!(!properties.contains_key("policy.notRecognised"));
        assert!(!properties.contains_key("tls.keyExchange.default"));
        // A version that is neither a name nor zero is said.
        let odd = scan(
            "nss.txt",
            "config=\"disallow=ALL allow=tls-version-min=tls9.9:RSA-MIN=2048\"\n",
        );
        assert!(protocols(&odd)[0].properties["policy.notRecognised"].contains("tls9.9"));
    }

    /// The policy file of NSS with these lines behind the names of the module.
    fn nss_file(lines: &str) -> Found {
        scan(
            "nss.config",
            &format!("library=\nname=Policy\nNSS=flags=policyOnly,moduleDB\n{lines}"),
        )
    }

    /// The one entry of a policy.
    fn only(found: &Found) -> &Asset {
        let list = protocols(found);
        assert_eq!(list.len(), 1, "{list:?}");
        list[0]
    }

    fn property<'a>(asset: &'a Asset, name: &str) -> &'a str {
        asset.properties.get(name).map_or("", String::as_str)
    }

    #[test]
    fn the_last_bound_of_a_name_counts() {
        let found = nss_file(
            "config=\"disallow=ALL allow=RSA-MIN=1024:DH-MIN=1023:tls-version-min=tls1.0:\
             RSA/ssl-key-exchange:DHE-RSA/ssl-key-exchange:AES256-GCM/ssl:\
             rsa-min=3072:DH-MIN=2048:TLS-VERSION-MIN=tls1.2\"\n",
        );
        let policy = only(&found);
        assert_eq!(
            policy.name,
            "TLS 1.2 and later settings: NSS policy, nss.config"
        );
        assert_eq!(property(policy, "tls.versions"), "TLS 1.2 and later");
        assert_eq!(property(policy, "nss.rsa-min"), "3072");
        assert_eq!(property(policy, "nss.dh-min"), "2048");
        assert_eq!(
            property(policy, "policy.notInEffect"),
            "RSA-MIN=1024 in line 4, DH-MIN=1023 in line 4, TLS-VERSION-MIN=tls1.0 in line 4"
        );
        assert_eq!(
            algorithm_names(&found),
            ["RSA-PKCS1-1.5-3072", "FFDHE-2048", "AES-256-GCM"]
        );
        let rules = rules(found);
        assert!(
            !rules.iter().any(|(_, rule)| rule.starts_with("weak/")),
            "{rules:?}"
        );
        // The other way round the small one counts.
        let found = nss_file(
            "config=\"disallow=ALL allow=RSA-MIN=3072:RSA-MIN=1024:RSA/ssl-key-exchange:\
             tls-version-min=tls1.2:tls-version-min=tls1.0\"\n",
        );
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5-1024"]);
        assert_eq!(
            property(only(&found), "protocol.weakVersion"),
            "TLS 1.0 is enabled"
        );
    }

    #[test]
    fn a_bound_counts_in_every_list_and_zero_takes_it_away() {
        // `allow` is worked off behind `disallow`, wherever it stands.
        let found = nss_file(
            "config=\"allow=RSA-MIN=2048:RSA/ssl-key-exchange disallow=ALL:RSA-MIN=1024\"\n",
        );
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5-2048"]);
        let found = nss_file(
            "config=\"disallow=ALL allow=RSA-MIN=2048:RSA/ssl-key-exchange:tls-version-min=tls1.2:\
             RSA-MIN=0:tls-version-min=0\"\n",
        );
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5"]);
        let policy = only(&found);
        assert_eq!(policy.name, "TLS settings: NSS policy, nss.config");
        assert_eq!(property(policy, "nss.rsa-min"), "0");
        assert!(property(policy, "nss.tls-version-min").starts_with("0:"));
        // A value that is none replaces nothing and is said.
        let found = nss_file(
            "config=\"disallow=ALL allow=RSA-MIN=2048:RSA/ssl-key-exchange:RSA-MIN=big\"\n",
        );
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5-2048"]);
        assert_eq!(
            property(only(&found), "policy.notRecognised"),
            "RSA-MIN=big"
        );
        // Versions by their number in the protocol: 770 is TLS 1.1.
        let found = nss_file(
            "config=\"disallow=ALL allow=AES256-GCM:tls-version-min=770:dtls-version-min=dtls1.1\"\n",
        );
        let names: Vec<&str> = protocols(&found).iter().map(|a| a.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "TLS 1.1 and later settings: NSS policy, nss.config",
                "DTLS 1.0 and later settings: NSS policy, nss.config"
            ]
        );
    }

    #[test]
    fn the_last_policy_line_of_a_block_counts() {
        let old = "config=\"disallow=ALL allow=tls-version-min=tls1.0:DES-EDE3-CBC\"\n";
        let good = "config=\"disallow=ALL allow=tls-version-min=tls1.2:AES256-GCM\"\n";
        let found = nss_file(&format!("{old}{good}"));
        let policy = only(&found);
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
        assert_eq!(property(policy, "tls.versions"), "TLS 1.2 and later");
        assert_eq!(property(policy, "policy.notInEffect"), "config in line 4");
        assert_eq!(policy.occurrences[0].line, Some(5));
        assert!(!found.partly_read);
        // The other way round the old one is in force.
        assert_eq!(
            algorithm_names(&nss_file(&format!("{good}{old}"))),
            ["3DES-CBC"]
        );
        // A line that is commented out replaces nothing.
        let found = nss_file(&format!("{good}#{old}"));
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
        assert_eq!(property(only(&found), "policy.notInEffect"), "");
        // Capital letters, blanks in front and no quotes are legal.
        for line in [
            good.replace("config", "Config")
                .replace("allow=", "ALLOW=")
                .replace("disALLOW", "Disallow"),
            format!("  {good}"),
            good.replace('"', ""),
        ] {
            let found = nss_file(&format!("{old}{line}"));
            assert_eq!(algorithm_names(&found), ["AES-256-GCM"], "{line}");
        }
        // The line that counts names nothing as allowed, and says what it
        // takes away.
        let found = nss_file(&format!("{old}config=\"disallow=MD5:RC4/ssl\"\n"));
        let policy = only(&found);
        assert!(algorithm_names(&found).is_empty());
        assert_eq!(property(policy, "nss.disallow"), "MD5 RC4/ssl");
        assert_eq!(property(policy, "policy.notInEffect"), "config in line 4");
    }

    #[test]
    fn a_policy_in_a_second_block_is_applied_after_the_first() {
        // Each module of the list is loaded in turn, and each has its policy
        // (`pk11pars.c`, `SECMOD_CreateModuleEx`).
        let block = "library=\nname=Two\nNSS=flags=policyOnly\n";
        let two = |second: &str| {
            nss_file(&format!(
                "config=\"disallow=ALL allow=AES256-GCM\"\n\n{block}{second}"
            ))
        };
        let found = two("config=\"allow=RC4\"\n");
        assert_eq!(algorithm_names(&found), ["AES-256-GCM", "RC4"]);
        assert!(!found.partly_read);
        assert_eq!(property(only(&found), "policy.notInEffect"), "");
        // The second takes away all that the first allowed.
        let found = two("config=\"disallow=ALL allow=RC4\"\n");
        assert_eq!(algorithm_names(&found), ["RC4"]);
        // A second block without a policy is nothing to say.
        let found = two("");
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
        assert_eq!(property(only(&found), "policy.note"), "");
    }

    #[test]
    fn nss_stops_at_a_bound_that_it_cannot_read() {
        // `secmod_applyCryptoPolicy` gives up there, with the lists behind it.
        let found = nss_file(
            "config=\"disallow=ALL allow=AES256-GCM:RSA-MIN=big:RC4 enable=DES-EDE3-CBC\"\n",
        );
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
        let policy = only(&found);
        assert_eq!(property(policy, "policy.notRecognised"), "RSA-MIN=big");
        assert_eq!(
            property(policy, "policy.note"),
            "NSS stops reading line 4 at RSA-MIN=big"
        );
        // A name that it does not know is passed over.
        let found = nss_file("config=\"disallow=ALL allow=NEW-MIN=5:AES256-GCM\"\n");
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
        for flags in ["KEY-SIZE-SSL,key-size-sign", "KEY-SIZE-ALL", "3"] {
            let config = format!("config=\"disallow=ALL allow=KEY-SIZE-FLAGS={flags}:RC4\"\n");
            let found = nss_file(&config);
            assert_eq!(algorithm_names(&found), ["RC4"], "{flags}");
            assert_eq!(property(only(&found), "nss.key-size-flags"), flags);
        }
    }

    #[test]
    fn a_policy_line_that_breaks_off_is_read_to_there() {
        // Half of `RSA-MIN=2048` is no key of 20 bits.
        let found =
            nss_file("config=\"disallow=ALL allow=AES256-GCM/ssl:RSA/ssl-key-exchange:RSA-MIN=20");
        assert!(found.partly_read);
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5", "AES-256-GCM"]);
        assert_eq!(property(only(&found), "policy.notRecognised"), "RSA-MIN=20");
        let found = nss_file("config=\"disallow=AL");
        assert!(found.partly_read);
        assert_eq!(only(&found).name, "TLS settings: NSS policy, nss.config");
    }

    #[test]
    fn what_a_line_of_nss_enables_is_allowed() {
        let found = nss_file("config=\"disallow=ALL allow=AES256-GCM/ssl enable=RC4/ssl\"\n");
        assert_eq!(algorithm_names(&found), ["AES-256-GCM", "RC4"]);
        // Without `disallow=ALL` the names are given, and none as the whole.
        let found = nss_file("config=\"allow=RC4/ssl:RSA-MIN=1024\"\n");
        assert!(algorithm_names(&found).is_empty());
        assert_eq!(property(only(&found), "nss.allow"), "RC4/ssl");
        assert_eq!(property(only(&found), "nss.rsa-min"), "1024");
    }

    #[test]
    fn a_setting_of_the_other_mode_of_gnutls_does_not_count() {
        let settings = "[overrides]\nenabled-version = TLS1.0\ntls-enabled-cipher = 3DES-CBC\n\
             tls-disabled-cipher = AES-128-CBC\n";
        // The mode that takes away: it is the default, and the last line
        // with a mode counts.
        for global in [
            "",
            "[global]\noverride-mode = blocklist\n",
            "[global]\noverride-mode = allowlist\noverride-mode = blocklist\n",
        ] {
            let found = scan("gnutls.config", &format!("{global}{settings}"));
            let policy = only(&found);
            assert_eq!(policy.name, "TLS settings: GnuTLS policy, gnutls.config");
            assert!(property(policy, "policy.mode").contains("takes algorithms away"));
            assert_eq!(property(policy, "protocol.weakVersion"), "");
            assert_eq!(
                property(policy, "gnutls.takenAway"),
                "tls-disabled-cipher=AES-128-CBC"
            );
            assert!(algorithm_names(&found).is_empty());
            let first = global.lines().count() + 2;
            let left_out = property(policy, "policy.notInEffect").to_string();
            assert!(
                left_out.ends_with(&format!(
                    "enabled-version in line {first}, tls-enabled-cipher in line {}",
                    first + 1
                )),
                "{left_out}"
            );
            let rules = rules(found);
            assert!(
                !rules.iter().any(|(_, rule)| rule.starts_with("weak/")),
                "{rules:?}"
            );
        }
        // The mode that lists, wherever `[global]` stands.
        for text in [
            format!("[global]\noverride-mode = blocklist\noverride-mode = allowlist\n{settings}"),
            format!("{settings}[GLOBAL]\nOverride-Mode: AllowList ; as Fedora\n"),
        ] {
            let found = scan("gnutls.config", &text);
            let policy = only(&found);
            assert_eq!(
                policy.name,
                "TLS 1.0 settings: GnuTLS policy, gnutls.config"
            );
            assert_eq!(algorithm_names(&found), ["3DES-CBC"]);
            assert_eq!(property(policy, "gnutls.takenAway"), "");
            assert!(property(policy, "policy.notInEffect").contains("tls-disabled-cipher in line"));
        }
    }

    #[test]
    fn a_setting_of_gnutls_counts_in_its_own_section() {
        let found = scan(
            "gnutls.config",
            "[overrides]\noverride-mode = allowlist\nenabled-version = TLS1.0\n\
             tls-enabled-cipher = 3DES-CBC\n",
        );
        let policy = only(&found);
        assert!(property(policy, "policy.mode").contains("takes algorithms away"));
        assert!(algorithm_names(&found).is_empty());
        assert_eq!(
            property(policy, "policy.notInEffect"),
            "override-mode in line 2, enabled-version in line 3, tls-enabled-cipher in line 4"
        );
        let found = scan(
            "gnutls.config",
            "[global]\noverride-mode = allowlist\nenabled-version = TLS1.0\n[overrides]\n\
             enabled-version = TLS1.2\n",
        );
        assert_eq!(property(only(&found), "tls.versions"), "TLS 1.2");
        assert_eq!(
            property(only(&found), "policy.notInEffect"),
            "enabled-version in line 3"
        );
    }

    #[test]
    fn the_file_of_gnutls_is_read_as_its_parser_reads_it() {
        let found = scan(
            "gnutls.config",
            "[global]\noverride-mode = allowlist\noverride-mode = other\n[overrides]\n\
             TLS-Enabled-Cipher: AES-256-GCM ; the first\n\tAES-128-GCM\n;enabled-version = TLS1.0\n\
             # enabled-version = TLS1.1\nenabled-version =TLS1.3\nenabled-version =\n\
             min-verification-profile = low\nmin-verification-profile = medium\n\
             default-priority-string = NORMAL:-VERS-ALL\nenabled-ver",
        );
        let policy = only(&found);
        assert_eq!(property(policy, "tls.versions"), "TLS 1.3");
        assert_eq!(algorithm_names(&found), ["AES-256-GCM", "AES-128-GCM"]);
        assert_eq!(
            property(policy, "policy.notRecognised"),
            "override-mode=other enabled-version="
        );
        assert_eq!(
            property(policy, "policy.notInEffect"),
            "min-verification-profile in line 11"
        );
        assert_eq!(property(policy, "gnutls.minVerificationProfile"), "medium");
        assert_eq!(
            property(policy, "gnutls.priorities"),
            "default-priority-string=NORMAL:-VERS-ALL"
        );
        assert!(property(policy, "policy.note").starts_with("line 14 is no setting"));
        // The PIN of a module is not an answer.
        let found = scan(
            "gnutls.config",
            "[provider]\npin = 0000\n[overrides]\ndisabled-version = TLS1.0\n",
        );
        assert!(!format!("{:?}", found.assets).contains("0000"));
    }

    /// The policy line of NSS in its module, and what is read from it.
    fn nss_line(config: &str) -> Found {
        scan(
            "nss.config",
            &format!("library=\nname=Policy\nNSS=flags=policyOnly,moduleDB\nconfig={config}\n"),
        )
    }

    /// The names of the algorithms in the order of the alphabet, and the one
    /// policy; every entry has the line of the policy.
    fn answer(found: &Found, line: u32) -> (Vec<String>, Asset) {
        for asset in &found.assets {
            assert_eq!(asset.occurrences[0].line, Some(line), "{}", asset.name);
        }
        let mut names = algorithm_names(found);
        names.sort();
        let list = protocols(found);
        assert_eq!(list.len(), 1);
        (names, list[0].clone())
    }

    /// The policy that the tests below change.
    const ALLOW: &str = "allow=ECDHE-RSA/ssl-key-exchange:SECP256R1:HMAC-SHA256:aes256-gcm/ssl:\
        SHA256:RSA-PSS:tls-version-min=tls1.2:RSA-MIN=2048";
    const ALLOWED: [&str; 5] = [
        "AES-256-GCM",
        "ECDHE",
        "ECDHE-P-256",
        "HMAC-SHA-256",
        "RSA-2048-PSS",
    ];

    fn with(more: &[&'static str]) -> Vec<&'static str> {
        let mut names = ALLOWED.to_vec();
        names.extend(more);
        names.sort_unstable();
        names
    }

    #[test]
    fn a_line_of_nss_that_disallows_all_and_allows_nothing_is_a_policy() {
        let none = "no algorithm for TLS: the line disallows everything and allows none by name";
        for config in [
            "\"disallow=ALL allow=\"",
            "\"disallow=ALL\"",
            "\"allow= disallow=ALL\"",
            "\"disallow=all/all\"",
            "\"disallow=ALL/ssl,ssl-key-exchange enable= disable=\"",
            "\"disallow=RC4:ALL allow=SHA256\"",
            "disallow=ALL",
            // Taken back for one name, and never given for the other
            "\"disallow=ALL allow=aes256-gcm/none\"",
        ] {
            let found = nss_line(config);
            let (names, policy) = answer(&found, 4);
            assert!(names.is_empty(), "{config}: {names:?}");
            assert_eq!(policy.name, "TLS settings: NSS policy, nss.config");
            assert_eq!(policy.properties["policy.allows"], none, "{config}");
            assert!(!policy.properties.contains_key("policy.notRecognised"));
            assert!(!policy.properties.contains_key("tls.keyExchange.default"));
        }
        // The line alone, as somebody writes it by hand.
        let found = scan("nss.config", "config=\"disallow=ALL allow=\"\n");
        assert_eq!(answer(&found, 1).1.properties["policy.allows"], none);
        // Allowed for something else than TLS
        let found = nss_line("\"disallow=ALL allow=rc4/pkcs12-legacy:SECP256R1/cert-signature\"");
        let (names, policy) = answer(&found, 4);
        assert!(names.is_empty(), "{names:?}");
        assert_eq!(
            policy.properties["nss.allowedForOtherUses"],
            "rc4/pkcs12-legacy SECP256R1/cert-signature"
        );
    }

    #[test]
    fn a_line_of_nss_that_takes_some_away_says_which_and_names_none_as_enabled() {
        let found = nss_line("\"disallow=MD5:RC4:DES-EDE3-CBC disable=aes128-cbc\"");
        let (names, policy) = answer(&found, 4);
        assert!(names.is_empty(), "{names:?}");
        assert_eq!(policy.name, "TLS settings: NSS policy, nss.config");
        assert_eq!(policy.properties["nss.disallow"], "MD5 RC4 DES-EDE3-CBC");
        assert_eq!(policy.properties["nss.disable"], "aes128-cbc");
        assert_eq!(policy.properties["nss.offByDefault"], "aes128-cbc");
        assert_eq!(
            policy.properties["policy.mode"],
            "the line changes the defaults of the library; what remains depends on its version"
        );
        assert!(!policy.properties.contains_key("policy.allows"));
        assert!(rules(found)
            .iter()
            .all(|(_, rule)| !rule.starts_with("weak/")));
        // What it allows on top is allowed without it too, so that nothing
        // says that it is in use; what it switches on is in use.
        let found = nss_line("\"allow=des-ede3-cbc/ssl enable=rc4/ssl\"");
        let (names, policy) = answer(&found, 4);
        assert_eq!(names, ["RC4"]);
        assert_eq!(policy.properties["nss.allow"], "des-ede3-cbc/ssl");
        assert_eq!(policy.properties["nss.enable"], "rc4/ssl");
        assert!(rules(found).contains(&(policy.name.clone(), "weak/rc4")));
        // Everything allowed again: the lists do not say what is in use.
        let found = nss_line("\"disallow=ALL allow=ALL\"");
        let (names, policy) = answer(&found, 4);
        assert!(names.is_empty() && !policy.properties.contains_key("policy.allows"));
        // Everything switched on, also what does not encrypt.
        let found = nss_line("\"disable=rc4 enable=ALL\"");
        let (names, policy) = answer(&found, 4);
        for name in ["RC4", "3DES-CBC", "DES-CBC", "AES-256-GCM", "HMAC-MD5"] {
            assert!(names.iter().any(|n| n == name), "{name} in {names:?}");
        }
        assert!(policy.properties["protocol.noEncryption"].contains("NULL-CIPHER"));
    }

    #[test]
    fn the_four_lists_of_nss_are_applied_in_its_order() {
        let read = |more: &str| {
            let found = nss_line(&format!("\"{}\"", more.replace("ALLOW", ALLOW)));
            let (names, policy) = answer(&found, 4);
            (names, policy.properties, rules(found))
        };
        let (names, _, plain) = read("disallow=ALL ALLOW");
        assert_eq!(names, ALLOWED);
        assert!(plain.iter().all(|(_, rule)| !rule.starts_with("weak/")));
        // The order in the line does not matter, and `enable` allows too.
        for line in [
            "disallow=ALL ALLOW enable=des-ede3-cbc/ssl:rc4/ssl",
            "enable=des-ede3-cbc/ssl:rc4/ssl ALLOW disallow=ALL:RC4",
            "disallow=ALL ALLOW disable=rc4:des-ede3-cbc enable=DES-EDE3-CBC:RC4/all",
            "Disallow=all  ALLOW\tEnable=(des-ede3-cbc/SSL:rc4/pkcs12,ssl)",
        ] {
            let (names, _, rules) = read(line);
            assert_eq!(names, with(&["3DES-CBC", "RC4"]), "{line}");
            for rule in ["weak/triple-des", "weak/rc4"] {
                let policy = "TLS 1.2 and later settings: NSS policy, nss.config";
                assert!(
                    rules.contains(&(policy.to_string(), rule)),
                    "{line}: {rules:?}"
                );
            }
        }
        // For stored keys only
        let (names, properties, _) = read("disallow=ALL ALLOW enable=rc4/pkcs12");
        assert_eq!(names, ALLOWED);
        assert_eq!(properties["nss.allowedForOtherUses"], "rc4/pkcs12");
        // Allowed and switched off; a group is no part of a suite and stays.
        let (names, properties, rules) = read("disallow=ALL ALLOW:rc4/ssl disable=rc4:SECP256R1");
        assert_eq!(names, ALLOWED);
        assert_eq!(properties["nss.offByDefault"], "rc4");
        assert!(rules.iter().all(|(_, rule)| *rule != "weak/rc4"));
        // All off, one on again
        let (names, properties, _) = read("disallow=ALL ALLOW disable=ALL enable=aes256-gcm/ssl");
        assert_eq!(names, ["AES-256-GCM", "ECDHE-P-256", "RSA-2048-PSS"]);
        assert_eq!(
            properties["nss.offByDefault"],
            "ECDHE-RSA/ssl-key-exchange HMAC-SHA256"
        );
        // Nothing on, and yet not nothing allowed
        let (_, properties, _) = read("disallow=ALL allow=rc4/ssl disable=ALL");
        assert!(!properties.contains_key("policy.allows"));
    }

    #[test]
    fn a_list_or_a_name_of_nss_that_stands_twice() {
        // The first list of one name counts, and a limit is overwritten.
        let found = nss_line(
            "\"disallow=ALL allow=aes256-gcm/ssl:tls-version-min=tls1.0:tls-version-min=tls1.2 \
             allow=rc4/ssl\"",
        );
        let (names, policy) = answer(&found, 4);
        assert_eq!(names, ["AES-256-GCM"]);
        assert_eq!(
            policy.name,
            "TLS 1.2 and later settings: NSS policy, nss.config"
        );
        assert!(!policy.properties.contains_key("protocol.weakVersion"));
        let found = nss_line("\"disallow=ALL allow=RSA-MIN=2048:RSA-PSS:RSA-MIN=1024\"");
        assert_eq!(answer(&found, 4).0, ["RSA-1024-PSS"]);
        // Two uses of one name add up, and two names can mean one group.
        let found = nss_line("\"disallow=ALL allow=rc4/pkcs12:rc4/ssl:SECP256R1:prime256v1\"");
        let (names, policy) = answer(&found, 4);
        assert_eq!(names, ["ECDHE-P-256", "RC4"]);
        assert_eq!(policy.properties["nss.allowedForOtherUses"], "rc4/pkcs12");
        // Of two lines in one module the last counts (`utilparst.h`). Another
        // module comes after it, and changes what the first one left.
        let first = "library=\nname=A\nNSS=flags=policyOnly\nconfig=\"disallow=ALL allow=aes256-gcm/ssl\"\n";
        let more = "config=\"enable=rc4/ssl\"\n";
        let found = scan("pkcs11.txt", &format!("{first}{more}"));
        let (names, policy) = answer(&found, 5);
        assert_eq!(names, ["RC4"]);
        assert_eq!(policy.properties["policy.notInEffect"], "config in line 4");
        let found = scan("pkcs11.txt", &format!("{first}\nlibrary=\n{more}"));
        assert_eq!(algorithm_names(&found), ["AES-256-GCM", "RC4"]);
        let line = |name: &str| {
            let asset = found.assets.iter().find(|a| a.name == name);
            asset.and_then(|a| a.occurrences[0].line)
        };
        assert_eq!((line("AES-256-GCM"), line("RC4")), (Some(4), Some(7)));
        // Locked: nothing after it changes the policy.
        let locked = first.replace("disallow", "flags=policy-lock disallow");
        let found = scan("pkcs11.txt", &format!("{locked}\nlibrary=\n{more}"));
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
    }

    #[test]
    fn a_line_of_nss_that_is_commented_out_or_cut_off() {
        let weak = "library=\nNSS=flags=policyOnly\n#config=\"disallow=ALL allow=rc4/ssl\"\n";
        assert!(scan("nss.config", weak).is_empty());
        let found = scan(
            "nss.config",
            &format!("{weak}config=\"disallow=ALL allow=aes256-gcm/ssl\"\n"),
        );
        assert_eq!(answer(&found, 4).0, ["AES-256-GCM"]);
        // Cut off in the middle: what stands there, and that it is cut.
        let found = nss_line("\"disallow=ALL allow=aes256-gcm/ssl:des-ed");
        let (names, policy) = answer(&found, 4);
        assert_eq!(names, ["AES-256-GCM"]);
        assert_eq!(policy.properties["policy.notRecognised"], "des-ed");
        assert_eq!(
            policy.properties["policy.note"],
            "line 4 breaks off without its closing quote"
        );
        assert!(found.partly_read);
        let found = nss_line("\"disallow=ALL allow=aes256-gcm/sls enable=rc4/ssl-key-exchange\"");
        let (names, policy) = answer(&found, 4);
        assert!(names.is_empty());
        assert_eq!(
            policy.properties["policy.notRecognised"],
            "aes256-gcm/sls rc4/ssl-key-exchange"
        );
        // Nothing is changed, and a script that has such words is no policy.
        assert!(nss_line("\"disallow= allow=\"").is_empty());
        for script in [
            "config=\"enable=true disable=false\"\n",
            "config=\"allow=all\"\n",
            "run --config=\"allow=10.0.0.0/8\"\n",
        ] {
            assert!(scan("setup.sh", script).is_empty(), "{script}");
        }
    }

    #[test]
    fn a_name_of_nss_counts_for_the_uses_that_tls_asks_for() {
        // As newer policies of the system write them, each with its uses.
        let found = nss_file(
            "config=\"disallow=ALL allow=SECP256R1/ssl-key-exchange,cert-signature:\
             RSA-PSS/ssl-key-exchange,signature:ECDSA/ssl-key-exchange:ecdsa/all-signature:\
             AES256-GCM/ssl\"\n",
        );
        assert_eq!(
            algorithm_names(&found),
            ["ECDHE-P-256", "AES-256-GCM", "RSA-PSS", "ECDSA"]
        );
        assert_eq!(property(only(&found), "nss.allowedForOtherUses"), "");
        // Only one of two uses is none for TLS, and a name has no use that is
        // not its own.
        let found = nss_file(
            "config=\"disallow=ALL allow=SECP256R1/ssl:RC4/ssl-key-exchange:RSA-PSS/signature:\
             DES-CBC/none:RSA-OAEP:ECDH:DH:RC2-40-CBC/ssl:AES128-GCM\"\n",
        );
        assert_eq!(algorithm_names(&found), ["AES-128-GCM"]);
        assert_eq!(
            property(only(&found), "nss.allowedForOtherUses"),
            "RSA-OAEP ECDH DH RSA-PSS/signature"
        );
        assert_eq!(
            property(only(&found), "policy.notRecognised"),
            "SECP256R1/ssl RC4/ssl-key-exchange RC2-40-CBC/ssl"
        );
        let found =
            nss_file("config=\"disallow=ALL allow=RSA-PKCS/smime-key-exchange:RSA-PKCS\"\n");
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5"]);
        assert_eq!(
            property(only(&found), "nss.allowedForOtherUses"),
            "RSA-PKCS/smime-key-exchange"
        );
        // `RSA` is the key exchange only.
        let found = nss_file("config=\"disallow=ALL allow=RSA:TLS-REQUIRE-EMS\"\n");
        assert_eq!(algorithm_names(&found), ["RSA-PKCS1-1.5"]);
        assert_eq!(property(only(&found), "nss.tls-require-ems"), "on");
        assert_eq!(property(only(&found), "policy.notRecognised"), "");
    }

    #[test]
    fn a_name_that_nss_does_not_have_allows_nothing() {
        let found = nss_file("config=\"disallow=ALL allow=3DES-CBC:AES-256-GCM:RC4-128:RC4\"\n");
        assert_eq!(algorithm_names(&found), ["RC4"]);
        assert_eq!(
            property(only(&found), "policy.notRecognised"),
            "3DES-CBC AES-256-GCM RC4-128"
        );
    }

    /// Each name of the tables of NSS that is an algorithm of TLS is read.
    #[test]
    fn the_names_of_nss_are_known() {
        for (name, expected) in [
            ("aes192-gcm", "AES-192-GCM"),
            ("CAMELLIA128-CBC", "CAMELLIA-128-CBC"),
            ("seed-cbc", "SEED-128-CBC"),
            ("des-ede3-cbc", "3DES-CBC"),
            ("des-40-cbc", "DES-40-CBC"),
            ("idea", "IDEA"),
            ("rc2", "RC2"),
            ("HMAC-SHA3-256", "HMAC-SHA3-256"),
            ("curve25519", "x25519"),
            ("PRIME256V1", "ECDHE-P-256"),
            ("SECT163K1", "ECDHE-sect163k1"),
            ("C2PNB163V1", "EC-c2pnb163v1"),
            ("MLKEM1024", "ML-KEM-1024"),
            ("DH-DSS", "FFDH"),
            ("DSA", "DSA"),
            ("RSA-PKCS", "RSA-PKCS1-1.5"),
            ("ML-DSA-87", "ML-DSA-87"),
        ] {
            let found = nss_file(&format!("config=\"disallow=ALL allow={name}\"\n"));
            assert_eq!(algorithm_names(&found), [expected], "{name}");
        }
        for (name, hybrid) in [
            ("mlkem768x25519", "X25519MLKEM768"),
            ("SECP384R1MLKEM1024", "SecP384r1MLKEM1024"),
            ("XYBER768D00", "X25519Kyber768Draft00"),
        ] {
            let found = nss_file(&format!("config=\"disallow=ALL allow={name}\"\n"));
            assert!(
                algorithm_names(&found).iter().any(|n| n == hybrid),
                "{name}"
            );
        }
    }

    #[test]
    fn a_line_of_nss_that_allows_all_is_not_one_that_allows_nothing() {
        for allow in ["allow=ALL", "allow=all/ssl:RC4", "enable=ALL"] {
            let found = nss_file(&format!("config=\"disallow=ALL {allow}\"\n"));
            let policy = only(&found);
            // What is switched on is known, and what is only allowed is not.
            let switched_on = allow == "enable=ALL";
            assert_eq!(algorithm_names(&found).is_empty(), !switched_on, "{allow}");
            assert_eq!(property(policy, "policy.allows"), "", "{allow}");
            assert!(property(policy, "policy.mode").contains("allows everything"));
            assert_eq!(property(policy, "policy.notRecognised"), "");
        }
        // For mail only it opens nothing for TLS.
        let found = nss_file("config=\"disallow=ALL allow=ALL/smime:RC4\"\n");
        assert_eq!(algorithm_names(&found), ["RC4"]);
        // `ALL` with its uses takes everything of TLS away too.
        let found = nss_file("config=\"disallow=ALL/all allow=RC4\"\n");
        assert_eq!(algorithm_names(&found), ["RC4"]);
        let found = nss_file("config=\"disallow=ALL/smime allow=RC4\"\n");
        assert!(algorithm_names(&found).is_empty());
    }

    #[test]
    fn nss_stops_at_a_value_that_it_does_not_understand() {
        let found = nss_file(
            "config=\"disallow=ALL allow=AES256-GCM:foo=1:tls-version-min=tls9.9:RC4 enable=DES-CBC\"\n",
        );
        let policy = only(&found);
        assert_eq!(algorithm_names(&found), ["AES-256-GCM"]);
        assert_eq!(
            property(policy, "policy.notRecognised"),
            "foo=1 tls-version-min=tls9.9"
        );
        assert_eq!(
            property(policy, "policy.note"),
            "NSS stops reading line 4 at tls-version-min=tls9.9"
        );
        // What it works off before that counts, wherever it stands.
        let found = nss_file("config=\"enable=RC4:RSA-MIN=big allow=DES-CBC disallow=ALL\"\n");
        assert_eq!(algorithm_names(&found), ["DES-CBC", "RC4"]);
    }

    #[test]
    fn a_policy_that_permits_no_encryption_is_found() {
        let list = "[global]\noverride-mode = allowlist\n[overrides]\ntls-enabled-cipher = NULL\n";
        for (found, reason) in [
            (
                nss_file("config=\"disallow=ALL allow=NULL-CIPHER:AES256-GCM\"\n"),
                "the policy allows cipher suites that do not encrypt (NULL-CIPHER)",
            ),
            (
                scan("gnutls.config", list),
                "the policy enables the cipher NULL",
            ),
        ] {
            assert_eq!(property(only(&found), "protocol.noEncryption"), reason);
            assert_eq!(property(only(&found), "policy.notRecognised"), "");
            assert!(rules(found)
                .iter()
                .any(|(_, rule)| *rule == "weak/no-encryption"));
        }
        // TLS 1.3 has no such suite, and what is taken away is not enabled.
        for text in [
            format!("{list}enabled-version = TLS1.3\n"),
            "[overrides]\ntls-disabled-cipher = NULL\n".to_string(),
        ] {
            let found = scan("gnutls.config", &text);
            assert_eq!(property(only(&found), "protocol.noEncryption"), "");
        }
    }

    #[test]
    fn a_line_of_nss_is_taken_apart_as_nss_does_it() {
        for line in [
            "NSS=\"flags=policyOnly\" config=\"disallow=ALL allow=RC4\"\n",
            "config=\"disallow='ALL' allow=<RC4>\"\n",
            "config=\"disallow=\\\"ALL\\\" allow=\\\"RC4\\\"\"\n",
            "config=disallow=ALL allow=RC4\n",
        ] {
            assert_eq!(algorithm_names(&nss_file(line)), ["RC4"], "{line}");
        }
        // Behind a first value without quotes all of the line is that value.
        let found = nss_file("name=Policy config=\"disallow=ALL allow=RC4\"\n");
        assert!(found.is_empty());
    }

    #[test]
    fn what_stands_behind_the_first_bytes_of_a_long_line_does_not_count_for_nss() {
        let line = |count: usize| {
            let names = vec!["aes256-gcm"; count].join(":");
            format!("config=\"disallow=ALL allow={names}:RC4\"\n")
        };
        let short = nss_file(&line(180));
        assert_eq!(algorithm_names(&short), ["AES-256-GCM", "RC4"]);
        assert_eq!(property(only(&short), "policy.note"), "");
        let long = nss_file(&line(20_000));
        assert_eq!(algorithm_names(&long), ["AES-256-GCM"]);
        assert!(property(only(&long), "policy.note").starts_with("line 4 is longer than the 2047"));
    }

    #[test]
    fn the_names_of_gnutls_and_nss_count_in_every_kind_of_letters() {
        let found = scan(
            "gnutls.config",
            "[GLOBAL]\nOverride-Mode = AllowList\n[OverRides]\nTLS-enabled-Cipher = 3des-cbc\n\
             tls-enabled-group = Group-SECP256R1\n",
        );
        assert_eq!(algorithm_names(&found), ["ECDHE-P-256", "3DES-CBC"]);
        let found = scan("nss.config", "ConFig=\"DisAllow=All AlLow=rc4\"\n");
        assert_eq!(algorithm_names(&found), ["RC4"]);
    }

    #[test]
    fn a_later_line_of_gnutls_without_a_known_value() {
        let found = scan(
            "gnutls.config",
            "[overrides]\nmin-verification-profile = medium\nmin-verification-profile = strong\n\
             default-priority-string = NORMAL:+3DES-CBC\ndefault-priority-string =\n",
        );
        let policy = only(&found);
        assert_eq!(property(policy, "gnutls.minVerificationProfile"), "medium");
        assert_eq!(
            property(policy, "policy.notRecognised"),
            "min-verification-profile=strong"
        );
        assert_eq!(property(policy, "gnutls.priorities"), "");
        assert_eq!(
            property(policy, "policy.notInEffect"),
            "default-priority-string in line 4"
        );
    }

    /// GnuTLS, "Priority strings" and "System-wide configuration of the
    /// library": `default-priority-string` is the list of every program that
    /// asks for none, and a program can ask for one of `[priorities]`.
    #[test]
    fn a_priority_text_in_the_file_of_gnutls_is_judged() {
        for (text, algorithms, weak) in [
            (
                "[overrides]\ndefault-priority-string = NORMAL:+3DES-CBC:+VERS-TLS1.0\n",
                vec!["3DES-CBC"],
                vec!["weak/protocol-version", "weak/triple-des"],
            ),
            (
                "[priorities]\nSYSTEM=NONE:+VERS-TLS1.2:+AES-256-GCM:+ECDHE-RSA:+AEAD\n",
                vec!["AES-256-GCM", "ECDHE"],
                vec![],
            ),
            (
                "[overrides]\ntls-disabled-cipher = DES-CBC\n[priorities]\nMINE=NONE:+VERS-TLS1.2:+3DES-CBC\n",
                vec!["3DES-CBC"],
                vec!["weak/triple-des"],
            ),
            // What is left to the library, what is taken back, and a file
            // that the library does not use
            ("[overrides]\ndefault-priority-string = NORMAL\n", vec![], vec![]),
            (
                "[overrides]\ndefault-priority-string = NORMAL:+3DES-CBC\ndefault-priority-string =\n",
                vec![],
                vec![],
            ),
            (
                "[priorities]\nSYSTEM=NORMAL:+3DES-CBC\nMINE=NORMAL\nno setting\n",
                vec![],
                vec![],
            ),
            // The same word in the settings of another program
            ("[priorities]\nhigh = 3DES-CBC\nlow = 2\n", vec![], vec![]),
        ] {
            let found = scan("gnutls.config", text);
            let mut names = algorithm_names(&found);
            names.sort();
            assert_eq!(names, algorithms, "{text}");
            let mut rules: Vec<_> = rules(found).into_iter().map(|(_, rule)| rule).collect();
            rules.retain(|rule| rule.starts_with("weak/"));
            rules.sort_unstable();
            rules.dedup();
            assert_eq!(rules, weak, "{text}");
        }
    }

    /// The name of a section or a setting is not copied for each line under
    /// it: 80 KB of text took 400 MB, and a megabyte took all there is.
    #[test]
    fn a_long_name_in_a_file_of_gnutls_is_kept_once() {
        let long = "s".repeat(400_000);
        for text in [
            format!("[{long}]\n{}", "a=\n".repeat(100_000)),
            format!("{long}=1\n{}", " a\n".repeat(100_000)),
        ] {
            let (settings, _, _) = ini(&text);
            assert!(settings.len() >= 100_000);
            let all = text.as_bytes().as_ptr_range();
            assert!(settings.iter().all(|setting| {
                [setting.section, setting.key]
                    .iter()
                    .all(|name| name.is_empty() || all.contains(&name.as_ptr()))
            }));
        }
    }

    /// `pk11pars.c`: `RSA` stands in the list of key exchanges alone, and the
    /// signature is `RSA-PKCS`.
    #[test]
    fn rsa_in_a_line_of_nss_is_the_key_exchange() {
        for (name, signs, exchanges) in [
            ("RSA", false, true),
            ("RSA/ssl-key-exchange", false, true),
            ("RSA-PKCS", true, false),
        ] {
            let found = nss_file(&format!(
                "config=\"disallow=ALL allow={name}:AES256-GCM:tls-version-min=tls1.2\"\n"
            ));
            let used = |scheme: RsaScheme| {
                found
                    .assets
                    .iter()
                    .filter_map(Asset::spec)
                    .any(|spec| spec.family == Family::Rsa && spec.rsa_scheme == Some(scheme))
            };
            let list = algorithm_names(&found);
            assert_eq!(
                used(RsaScheme::Pkcs1v15Signature),
                signs,
                "{name}: {list:?}"
            );
            assert_eq!(
                used(RsaScheme::Pkcs1v15Encryption),
                exchanges,
                "{name}: {list:?}"
            );
        }
    }

    #[test]
    fn other_files_give_nothing() {
        assert!(scan("notes.txt", "override-mode is a setting of GnuTLS\n").is_empty());
        assert!(scan(
            "pkcs11.txt",
            "library=libnsssysinit.so\nname=NSS Internal PKCS #11 Module\n"
        )
        .is_empty());
        assert!(scan("app.ini", "[overrides]\ncolour = blue\n").is_empty());
        assert!(scan("config", "config=\"allow=\"\n").is_empty());
    }

    /// A smallest size without anything that uses such a key is said, and is
    /// no finding.
    #[test]
    fn a_smallest_size_of_nss_is_a_finding_where_something_uses_it() {
        for (names, bound, weak) in [
            ("RSA-PKCS:", "RSA-MIN", true),
            ("RSA-PSS:", "RSA-MIN", true),
            ("RSA:", "RSA-MIN", true),
            ("", "RSA-MIN", false),
            ("DHE-RSA:", "DH-MIN", true),
            ("ECDHE-RSA:", "DH-MIN", false),
            ("DSA:", "DSA-MIN", true),
            ("ECDSA:", "DSA-MIN", false),
        ] {
            let line =
                format!("disallow=ALL allow={names}AES256-GCM:{bound}=1023:tls-version-min=tls1.2");
            let found = nss_file(&format!("config=\"{line}\"\n"));
            let name = format!("nss.{}", bound.to_ascii_lowercase());
            assert_eq!(property(only(&found), &name), "1023", "{line}");
            let has = rules(found)
                .iter()
                .any(|(_, rule)| *rule == "weak/key-size");
            assert_eq!(has, weak, "{line}");
        }
    }
}
