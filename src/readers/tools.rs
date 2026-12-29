//! Settings of tools and servers whose files have a form of their own: the
//! defaults that `openssl`, easy-rsa, GnuPG, curl and wget work with, and
//! the TLS settings of vsftpd, ProFTPD, Squid and FreeRADIUS; and
//! `crypttab`, EncFS, the options of pppd, `Info.plist` and Citrix files.
//!
//! A file is known by its name. Of a file only the settings that name an
//! algorithm, a size or a version are taken. A password or a path in it
//! reaches no output.
//!
//! Sources: the manual pages config(5), req(1), ca(1), gpg(1), curl(1) and
//! vsftpd.conf(5); the manual of wget; `vars.example` of easy-rsa; the
//! documents of ProFTPD (`mod_tls`), Squid (`https_port`, `cache_peer`,
//! `tls_outgoing_options`) and FreeRADIUS (`mods-available/eap`). Which of two
//! lines for one setting counts ([`Counts`]) stands in the source of each
//! program: `tool_getparam.c` of curl, `init.c` of wget, `parseconf.c` of
//! vsftpd, `nrpe.c` of NRPE, `conffile.c` of FreeRADIUS, `mod_tls.c` and
//! `dirtree.c` of ProFTPD.

use super::conftext::unquote;
use super::network::{self, Setting};
use super::tlsconf::{Block, Version, IBM_HTTP_PROXY, IBM_HTTP_SERVER, RADIUS};
use super::tlsoff::{self, Off, Reach};
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Basis, Family, Found, HashAlg, ProtocolType};
use crate::parse::looks_like_text;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

/// What this reader looks for.
pub const ABOUT: &str =
    "Defaults of tools (openssl.cnf, easy-rsa vars, gpg.conf, .curlrc, .wgetrc) \
     the TLS settings of vsftpd, ProFTPD, Squid and FreeRADIUS, crypttab, EncFS volume \
     files, PPP options, Info.plist of apps, connection files of Citrix, IBM HTTP Server, \
     and the encryption of xrdp";

/// Reads the text of one kind of file: the text, its place, and the result.
type Read = fn(&str, &str, &mut Found);

/// The reader for a file, by its name and the folder it lies in.
fn reader(path: &str) -> Option<Read> {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    let inside = |folder: &str| path.contains(folder);
    Some(match name {
        "vsftpd.conf" => vsftpd,
        _ if of_nrpe(name) => nrpe,
        "proftpd.conf" => proftpd,
        "tls.conf" if inside("proftpd") => proftpd,
        "squid.conf" => squid,
        _ if of_radius(&path, name) => radius,
        "vars" | "vars.bat" | "vars.example" => easy_rsa,
        "gpg.conf" | "gpg-agent.conf" => gnupg,
        "options" if inside(".gnupg/") => gnupg,
        ".curlrc" | "_curlrc" | "curlrc" => curl,
        ".wgetrc" | "_wgetrc" | "wgetrc" => wget,
        "openssl.conf" | "opensslcnf.config" | "opensslcnf.txt" => openssl,
        "crypttab" => crypttab,
        "xrdp.ini" => xrdp,
        "options.pptpd" | "pptpd-options" | "options.pptp" | "options.xl2tpd" => ppp,
        "options" if inside("ppp/") => ppp,
        _ if inside("ppp/peers/") => ppp,
        "info.plist" => plist,
        ".encfs6.xml" => encfs,
        _ if name.ends_with(".ica") => citrix,
        _ if name.ends_with(".cnf") || name.starts_with("openssl.cnf") => openssl,
        _ => return None,
    })
}

/// Whether the TLS settings of a file are read here, by the grammar of its
/// product, and not by the reader that goes by the names of settings alone.
///
/// Only names that no other product uses stand here. An `eap.conf` may be a
/// site of nginx, and so may a `tls.conf`: for the files of FreeRADIUS see
/// [`taken_for_radius`].
pub(super) fn has_its_own_grammar(path: &str) -> bool {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    of_nrpe(name)
        || matches!(name, "vsftpd.conf" | "squid.conf" | "proftpd.conf")
        || matches!(
            name,
            ".curlrc" | "_curlrc" | "curlrc" | ".wgetrc" | "_wgetrc" | "wgetrc"
        )
}

/// The files of FreeRADIUS that have TLS settings, by the path and the name
/// in small letters.
fn of_radius(path: &str, name: &str) -> bool {
    matches!(name, "eap" | "eap.conf" | "inner-eap")
        || (matches!(name, "radiusd.conf" | "proxy.conf" | "tls")
            && (path.contains("radius") || path.contains("raddb")))
}

/// The lines with the lowest and the highest version that [`radius`] takes
/// from a file, so that the reader that goes by the names of settings alone
/// leaves them out: the two share the names of these settings. All other
/// lines stay with that reader, because the name of the file does not prove
/// that it belongs to FreeRADIUS. Of `xrdp.ini` it is what is said of TLS where
/// the server does without it.
pub(super) fn taken_for_radius(path: &str, text: &str) -> BTreeSet<u32> {
    let path = path.to_ascii_lowercase();
    let name = path.rsplit('/').next().unwrap_or_default();
    if name == "xrdp.ini" {
        let of_tls = XrdpSettings::of(text).not_in_effect();
        return of_tls.into_iter().map(|(number, _)| number).collect();
    }
    if !of_radius(&path, name) {
        return BTreeSet::new();
    }
    lines(text)
        .filter(|(_, line)| {
            let (name, value) = pair(line);
            matches!(name.as_str(), "tls_min_version" | "tls_max_version")
                && Version::parse(value).is_some()
        })
        .map(|(number, _)| number)
        .collect()
}

/// `nrpe.cfg` and its parts (`nrpe_local.cfg`), by the name in small letters.
fn of_nrpe(name: &str) -> bool {
    name.starts_with("nrpe") && name.ends_with(".cfg")
}

/// The agent of Nagios (the sample `nrpe.cfg` of NRPE). `SSLv3+` stands for
/// that version and all above it, and `SSLv3` for that one alone.
fn nrpe(text: &str, rel: &str, out: &mut Found) {
    let mut scope = Scope::default();
    for (number, line) in lines(text) {
        let (name, value) = pair(line);
        match name.as_str() {
            "ssl_version" => scope.last(number, "ssl_version", value),
            "ssl_cipher_list" => scope.last(number, "ssl_cipher_list", value),
            _ => {}
        }
    }
    let mut block = Block::new("NRPE");
    for (line, name, value) in scope.fill(&mut block, out) {
        match (name, value.strip_suffix('+')) {
            ("ssl_version", Some(from)) => block.min(line, from),
            ("ssl_version", None) => block.versions(line, value),
            _ => block.ciphers(line, value),
        }
    }
    block.emit(rel, out);
}

/// Which line counts when a program is given one setting several times.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Counts {
    First,
    Last,
}

/// A line with a setting.
#[derive(Debug, Clone, Copy)]
struct Row<'a> {
    line: u32,
    value: &'a str,
    /// It stands under a condition, and may not hold
    maybe: bool,
    /// It stands in `<Global>`, which ProFTPD reads after the server's own
    global: bool,
}

impl<'a> Row<'a> {
    fn new(line: u32, value: &'a str) -> Self {
        Self {
            line,
            value,
            maybe: false,
            global: false,
        }
    }
}

/// The most lines under conditions that are kept for one setting, and the most
/// that are named as not in effect.
const MOST_LINES: usize = 100;

/// The settings of one scope of a file, such as a section: lines in it can
/// replace each other, and lines of another scope cannot.
#[derive(Default)]
struct Scope<'a> {
    rows: BTreeMap<&'static str, Vec<Row<'a>>>,
    /// The lines that do not count, each with the reason
    void: Vec<String>,
    cut: bool,
}

impl<'a> Scope<'a> {
    /// A setting of which the last line counts.
    fn last(&mut self, line: u32, name: &'static str, value: &'a str) {
        self.take(Counts::Last, name, Row::new(line, value));
    }

    /// A setting of which the first line counts.
    fn first(&mut self, line: u32, name: &'static str, value: &'a str) {
        self.take(Counts::First, name, Row::new(line, value));
    }

    fn take(&mut self, counts: Counts, name: &'static str, new: Row<'a>) {
        let rows = self.rows.entry(name).or_default();
        let mut why = Vec::new();
        match counts {
            Counts::First => {
                // Behind a line that holds in any case, no other is taken.
                if let Some(old) = rows.last().filter(|old| !old.maybe) {
                    why.push(format!(
                        "line {} ({name}): line {} sets it already, and the first one counts",
                        new.line, old.line
                    ));
                }
            }
            Counts::Last if !new.maybe => {
                for old in rows.drain(..).take(MOST_LINES) {
                    why.push(if new.line == old.line {
                        format!(
                            "line {} ({name}): the line sets it twice, and the last one counts",
                            old.line
                        )
                    } else if new.global && !old.global {
                        format!(
                            "line {} ({name}): line {} in <Global> sets it again, and is read \
                             after the lines of a server",
                            old.line, new.line
                        )
                    } else {
                        format!(
                            "line {} ({name}): line {} sets it again, and the last one counts",
                            old.line, new.line
                        )
                    });
                }
            }
            Counts::Last => {}
        }
        if counts != Counts::First || why.is_empty() {
            if new.maybe && rows.len() >= MOST_LINES {
                self.cut = true;
            } else {
                rows.push(new);
            }
        }
        let room = MOST_LINES.saturating_sub(self.void.len());
        self.void.extend(why.into_iter().take(room));
    }

    /// Say in a block which lines do not count, and give those that do, in
    /// the order in which the program reads them.
    fn fill(self, block: &mut Block, out: &mut Found) -> Vec<(u32, &'static str, &'a str)> {
        out.partly_read |= self.cut;
        for why in self.void {
            block.not_counted(why);
        }
        let mut rows: Vec<(&'static str, Row<'a>)> = self
            .rows
            .into_iter()
            .flat_map(|(name, rows)| rows.into_iter().map(move |row| (name, row)))
            .collect();
        rows.sort_by_key(|(_, row)| (row.global, row.line));
        rows.into_iter()
            .map(|(name, row)| (row.line, name, row.value))
            .collect()
    }
}

/// The lines that are no comment, with their numbers from 1.
fn lines(text: &str) -> impl Iterator<Item = (u32, &str)> {
    text.lines()
        .enumerate()
        .map(|(at, line)| (u32::try_from(at + 1).unwrap_or(u32::MAX), line.trim()))
        .filter(|(_, line)| !line.is_empty() && !line.starts_with(['#', ';']))
}

/// The name of a setting in small letters and its value: `name = value`,
/// `name value` or `name: value`. A comment behind the value is left out.
fn pair(line: &str) -> (String, &str) {
    let end = line
        .find(|c: char| c.is_whitespace() || matches!(c, '=' | ':'))
        .unwrap_or(line.len());
    let (name, value) = line.split_at(end);
    let value = value
        .trim_start()
        .trim_start_matches([':', '='])
        .trim_start_matches('>');
    let value = [" #", "\t#", " ;"]
        .iter()
        .fold(value, |value, mark| value.split(*mark).next().unwrap_or(""));
    (name.to_ascii_lowercase(), unquote(value.trim()))
}

fn yes(value: &str) -> bool {
    matches!(
        value.to_ascii_lowercase().as_str(),
        "yes" | "true" | "on" | "1"
    )
}

/// The algorithm of a word, when it names one.
fn algorithm(word: &str) -> Option<AlgorithmSpec> {
    names::parse(word)
}

/// A setting that names an algorithm. A name that is not known is said, and
/// is not shown.
fn name_one(setting: &mut Setting, line: u32, role: &'static str, word: &str) {
    match algorithm(word) {
        Some(spec) => setting.algorithm(line, role, spec),
        None => setting.unknown("algorithm.notRecognised"),
    }
}

// ------------------------------------------------------------------ tools

/// The property that says whether OpenSSL takes signatures over SHA-1.
pub(crate) const SHA1_SIGNATURES: &str = "openssl.sha1Signatures";
/// Its value where every program can.
pub(crate) const ALLOWED: &str = "allowed";
/// The property of the provider with the retired algorithms.
pub(crate) const LEGACY_PROVIDER: &str = "openssl.legacyProvider";
/// Its value where every program has it.
pub(crate) const SWITCHED_ON: &str = "switched on";

/// The settings of one section of `openssl.cnf`: of a name that stands twice,
/// the last counts (config(5)).
type Section<'a> = std::collections::BTreeMap<String, (u32, &'a str)>;

/// What `openssl.cnf` switches for every program that uses the library.
///
/// The library starts at the section that `openssl_conf` names. From there
/// `alg_section` leads to the settings for all algorithms, `providers` to the
/// providers, and `ssl_conf` to the TLS settings, whose versions and lists the
/// reader of TLS settings takes. A section that nothing leads to counts only
/// when another file leads to it, which is said.
///
/// Sources: config(5) and OSSL_PROVIDER-legacy(7) of OpenSSL 3.5, and
/// SSL_CONF_cmd(3) for `UnsafeLegacyRenegotiation`. The switch
/// `rh-allow-sha1-signatures` is one of Red Hat (release notes of Red Hat
/// Enterprise Linux 9.1, security) and stands in the files of the package
/// crypto-policies, where the policy LEGACY sets it to `yes`.
fn openssl_library(text: &str, rel: &str, out: &mut Found) {
    let mut sections: std::collections::BTreeMap<&str, Section<'_>> =
        std::collections::BTreeMap::new();
    let mut current = "default";
    for (number, line) in lines(text) {
        if let Some(rest) = line.strip_prefix('[') {
            current = rest.split(']').next().unwrap_or_default().trim();
            continue;
        }
        let (name, value) = pair(line);
        sections
            .entry(current)
            .or_default()
            .insert(name, (number, value));
    }
    let value = |section: &str, name: &str| -> Option<(u32, &str)> {
        sections.get(section)?.get(name).copied()
    };
    // The parts that crypto-policies writes are taken into a file whose first
    // section has this name.
    let part = rel
        .rsplit('/')
        .next()
        .is_some_and(|name| name.to_ascii_lowercase().starts_with("opensslcnf"));
    let first = match value("default", "openssl_conf") {
        Some((_, name)) => name,
        None if part => "openssl_init",
        None => "",
    };
    let mut setting: Option<Setting> = None;
    let new = |line| {
        Setting::new(
            "OpenSSL settings for every program",
            ProtocolType::Other,
            line,
        )
    };
    let algorithms = value(first, "alg_section").map(|(_, name)| name);
    for (name, section) in &sections {
        let Some(&(line, switch)) = section.get("rh-allow-sha1-signatures") else {
            continue;
        };
        let words = match (yes(switch), algorithms == Some(*name)) {
            (true, true) => ALLOWED,
            (true, false) => {
                "allowed in a section that nothing in this file leads to: another file may"
            }
            (false, true) => "not allowed",
            (false, false) => continue,
        };
        let setting = setting.get_or_insert_with(|| new(line));
        setting.note(SHA1_SIGNATURES, words);
        if algorithms == Some(*name) {
            break;
        }
    }
    if let Some((line, wanted)) = algorithms.and_then(|name| value(name, "default_properties")) {
        // Only the words that stand for the validated module are repeated.
        let words = match wanted {
            "fips=yes" => "fips=yes: only algorithms of a module that says so",
            "?fips=yes" => "?fips=yes: algorithms of a module that says so, where there are any",
            _ => "set, and not one of the known forms",
        };
        setting
            .get_or_insert_with(|| new(line))
            .note("openssl.defaultProperties", words);
    }
    if let Some((_, providers)) = value(first, "providers") {
        let legacy = value(providers, "legacy").and_then(|(_, name)| value(name, "activate"));
        if let Some((line, switch)) = legacy {
            // The manual of 3.2 and before says that the value does not count.
            let words = if yes(switch) {
                SWITCHED_ON
            } else {
                "named with a value that switches it on in old releases only"
            };
            setting
                .get_or_insert_with(|| new(line))
                .note(LEGACY_PROVIDER, words);
        }
    }
    if let Some((_, tls)) = value(first, "ssl_conf") {
        let options = value(tls, "system_default").and_then(|(_, name)| value(name, "options"));
        if let Some((line, options)) = options {
            let on = |wanted: &str| {
                options
                    .split([',', ' '])
                    .any(|word| word.trim_start_matches('+').eq_ignore_ascii_case(wanted))
            };
            let words = if on("UnsafeLegacyRenegotiation") {
                "allowed for servers and clients"
            } else if on("UnsafeLegacyServerConnect") {
                "allowed for clients"
            } else {
                ""
            };
            if !words.is_empty() {
                setting
                    .get_or_insert_with(|| new(line))
                    .note("openssl.renegotiationWithoutRfc5746", words);
            }
        }
    }
    if let Some(setting) = setting {
        setting.emit(rel, out);
    }
}

/// Sections of `openssl.cnf` for requests, for a certificate authority and
/// for time stamps, and what the file switches for the whole library.
fn openssl(text: &str, rel: &str, out: &mut Found) {
    openssl_library(text, rel, out);
    let mut current: Option<Setting> = None;
    for (number, line) in lines(text) {
        if line.starts_with('[') {
            if let Some(setting) = current.take() {
                setting.emit(rel, out);
            }
            continue;
        }
        let (name, value) = pair(line);
        let new = || {
            Setting::new(
                "OpenSSL defaults for keys and certificates",
                ProtocolType::Other,
                number,
            )
        };
        match name.as_str() {
            // The two words say: the digest of the key type, and that of the
            // request.
            "default_md" if !matches!(value, "default" | "preserve") => {
                name_one(
                    current.get_or_insert_with(new),
                    number,
                    "signatureDigest",
                    value,
                );
            }
            "digests" | "signer_digest" => {
                for word in value.split([',', ' ']).filter(|w| !w.is_empty()) {
                    name_one(current.get_or_insert_with(new), number, "digest", word);
                }
            }
            "default_bits" => {
                let setting = current.get_or_insert_with(new);
                match value
                    .parse::<u32>()
                    .ok()
                    .filter(|b| (128..=65_536).contains(b))
                {
                    Some(bits) => {
                        let spec = AlgorithmSpec::new(Family::Rsa).bits(bits);
                        setting.algorithm(number, "newKey", spec);
                    }
                    None => setting.unknown("algorithm.notRecognised"),
                }
            }
            "encrypt_key" | "encrypt_rsa_key" if !yes(value) => {
                current.get_or_insert_with(new).note(
                    "newKey.protection",
                    "a new private key is written without a password",
                );
            }
            _ => {}
        }
    }
    if let Some(setting) = current {
        setting.emit(rel, out);
    }
}

/// `vars` of easy-rsa, in the forms of version 2 (`export KEY_SIZE=1024`) and
/// version 3 (`set_var EASYRSA_KEY_SIZE 2048`), and of the file for Windows.
fn easy_rsa(text: &str, rel: &str, out: &mut Found) {
    let mut size = None;
    let mut digest = None;
    let mut kind = String::from("rsa");
    let mut curve = None;
    let mut first = None;
    for (number, line) in lines(text) {
        let line = ["export ", "set_var ", "set "]
            .iter()
            .find_map(|start| line.strip_prefix(start))
            .unwrap_or(line)
            .trim();
        let (name, value) = pair(line);
        match name.as_str() {
            "key_size" | "easyrsa_key_size" => {
                size = value.parse::<u32>().ok().map(|n| (number, n))
            }
            "easyrsa_digest" => digest = Some((number, value)),
            "easyrsa_algo" => kind = value.to_ascii_lowercase(),
            "easyrsa_curve" => curve = Some((number, value)),
            _ => continue,
        }
        first.get_or_insert(number);
    }
    let Some(first) = first else { return };
    let label = "easy-rsa defaults for keys and certificates";
    let mut setting = Setting::new(label, ProtocolType::Other, first);
    if let Some((number, bits)) = size.filter(|_| kind == "rsa") {
        setting.algorithm(number, "newKey", AlgorithmSpec::new(Family::Rsa).bits(bits));
    }
    if let Some((number, name)) = curve.filter(|_| kind != "rsa") {
        match names::curve(name) {
            Some(curve) => {
                setting.algorithm(number, "newKey", AlgorithmSpec::new(Family::Ec).on(curve));
            }
            None => name_one(&mut setting, number, "newKey", name),
        }
    }
    if let Some((number, name)) = digest {
        name_one(&mut setting, number, "signatureDigest", name);
    }
    setting.emit(rel, out);
}

/// `gpg.conf`: the algorithms that a user has set, in place of the defaults.
fn gnupg(text: &str, rel: &str, out: &mut Found) {
    let mut setting: Option<Setting> = None;
    // Each option sets one variable, so the last line of it counts
    // (`main` in `gpg.c`).
    let last: std::collections::HashMap<String, u32> = lines(text)
        .map(|(number, line)| (pair(line.trim_start_matches("--")).0.to_string(), number))
        .collect();
    for (number, line) in lines(text) {
        let (name, value) = pair(line.trim_start_matches("--"));
        if last.get(name.as_str()) != Some(&number) {
            continue;
        }
        let new = || Setting::new("GnuPG options", ProtocolType::Other, number);
        let role = match name.as_str() {
            "cipher-algo" | "s2k-cipher-algo" | "personal-cipher-preferences" => "encryption",
            "digest-algo" | "cert-digest-algo" | "personal-digest-preferences" => "signatureDigest",
            "s2k-digest-algo" => "keyDerivation",
            "default-preference-list" => "preference",
            "s2k-mode" if matches!(value, "0" | "1") => {
                current_note(
                    &mut setting,
                    new,
                    "s2k.mode",
                    "the passphrase is hashed once",
                );
                continue;
            }
            "s2k-count" => {
                if let Ok(count) = value.parse::<u64>() {
                    setting
                        .get_or_insert_with(new)
                        .note("s2k.count", count.to_string());
                }
                continue;
            }
            "allow-weak-digest-algos" => {
                let what = "signatures made with MD5 are accepted";
                current_note(&mut setting, new, "digest.weak", what);
                continue;
            }
            _ => continue,
        };
        for word in value.split([' ', ',', '\t']).filter(|w| !w.is_empty()) {
            // Names of compression, and of the kinds of keys, are no find.
            let lower = word.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "zlib"
                    | "zip"
                    | "bzip2"
                    | "uncompressed"
                    | "none"
                    | "mdc"
                    | "no-mdc"
                    | "ks-modify"
                    | "no-ks-modify"
            ) {
                continue;
            }
            name_one(setting.get_or_insert_with(new), number, role, word);
        }
    }
    if let Some(setting) = setting {
        setting.emit(rel, out);
    }
}

fn current_note(
    setting: &mut Option<Setting>,
    new: impl FnOnce() -> Setting,
    name: &'static str,
    value: &str,
) {
    setting.get_or_insert_with(new).note(name, value);
}

/// curl keeps one lowest version, whichever of its options names it.
const CURL_VERSIONS: &[&str] = &["tlsv1", "tlsv1.0", "tlsv1.1", "tlsv1.2", "tlsv1.3"];
/// "This option previously asked curl to use SSLv3, but is now ignored (added
/// in 7.77.0)" (curl(1), `--sslv3`; the same for `--sslv2`).
const CURL_OLD_VERSIONS: &[&str] = &["sslv2", "sslv3"];
/// The letters of curl that take a value (`tool_getparam.c`). In `-kL` each
/// letter is an option; behind one of these the value begins.
const CURL_WITH_VALUE: &str = "ACDEFHKPQTUXYbcdehmortuwxyz";

/// The options of one line of `.curlrc`, each with its value. A letter has
/// one dash and counts as it is written: `-k` is `--insecure`, and `-K` reads
/// another file.
fn curl_options(line: &str) -> Vec<(String, &str)> {
    let long = match line.strip_prefix('-') {
        None => line,
        Some(rest) => match rest.strip_prefix('-') {
            Some(long) => long,
            None => {
                return rest
                    .chars()
                    .take_while(|c| !c.is_whitespace() && !CURL_WITH_VALUE.contains(*c))
                    .filter_map(|letter| {
                        Some(match letter {
                            'k' => "insecure",
                            '1' => "tlsv1",
                            '2' => "sslv2",
                            '3' => "sslv3",
                            ':' => "next",
                            _ => return None,
                        })
                    })
                    .map(|name| (name.to_string(), ""))
                    .collect();
            }
        },
    };
    vec![pair(long)]
}

/// `.curlrc`: options as on the command line, with or without `--`. The form
/// `--name=value` is one too since curl 8.16.0 (curl(1), "OPTIONS").
fn curl(text: &str, rel: &str, out: &mut Found) {
    let mut scope = Scope::default();
    let mut has_url = false;
    let options = lines(text)
        .flat_map(|(number, line)| curl_options(line).into_iter().map(move |one| (number, one)));
    for (number, (name, value)) in options {
        match name.as_str() {
            "tls-max" => scope.last(number, "tls-max", value),
            "ciphers" => scope.last(number, "ciphers", value),
            "tls13-ciphers" => scope.last(number, "tls13-ciphers", value),
            "curves" => scope.last(number, "curves", value),
            "insecure" => scope.last(number, "insecure", "yes"),
            "no-insecure" => scope.last(number, "insecure", "no"),
            "url" => has_url = true,
            // The options of the next transfer start again from nothing, but
            // only behind an address (`process_config_result`).
            "next" if has_url => {
                emit_curl(std::mem::take(&mut scope), rel, out);
                has_url = false;
            }
            name => {
                if let Some(version) = CURL_VERSIONS.iter().find(|one| **one == name) {
                    scope.last(number, "lowest version", version);
                } else if let Some(old) = CURL_OLD_VERSIONS.iter().find(|one| **one == name) {
                    scope.last(number, "version of SSL", old);
                }
            }
        }
    }
    emit_curl(scope, rel, out);
}

/// Report the options of one transfer.
fn emit_curl(mut scope: Scope<'_>, rel: &str, out: &mut Found) {
    let mut block = Block::new("curl");
    let lowest = scope
        .rows
        .get("lowest version")
        .and_then(|rows| rows.last());
    if let Some(lowest) = lowest.map(|row| row.line) {
        for old in scope.rows.remove("version of SSL").into_iter().flatten() {
            block.not_counted(format!(
                "line {} ({}): curl passes over it since 7.77.0, and line {lowest} counts; before \
                 that the last of the two did",
                old.line, old.value
            ));
        }
    }
    for (line, name, value) in scope.fill(&mut block, out) {
        match name {
            "version of SSL" => {
                block.versions(line, value);
                block.note(
                    line,
                    "tls.versions.note",
                    "curl 7.77.0 and later passes over this word, and leaves the version to its \
                     library",
                );
            }
            "lowest version" => block.min(line, value),
            "tls-max" => block.max(line, value),
            "ciphers" => block.ciphers(line, value),
            "tls13-ciphers" => block.suites13(line, value),
            "curves" => block.groups(line, value),
            "insecure" if value == "yes" => block.note(line, "certificateCheck", "off"),
            _ => {}
        }
    }
    block.emit(rel, out);
}

/// The value of `secure_protocol`, one of the names of
/// `cmd_spec_secure_protocol` in `init.c`. The manual says that a version
/// "forces the use of the corresponding protocol", but one of TLS is the
/// lowest version: `SSL_CTX_set_min_proto_version` in `openssl.c`, and
/// "NORMAL:-VERS-SSL3.0:-VERS-TLS1.0:-VERS-TLS1.1" for `TLSv1_2` in
/// `gnutls.c`.
fn wget_version(line: u32, value: &str, block: &mut Block) {
    match value.to_ascii_lowercase().as_str() {
        // The choice is left to the library. The line can take back another.
        "auto" => block.versions(line, value),
        "tlsv1" | "tlsv1_1" | "tlsv1_2" => {
            block.min(line, value);
            block.note(
                line,
                "tls.versions.note",
                "this version and later ones; a wget before 1.19.3, or with a library before \
                 OpenSSL 1.1.0, takes this version alone unless it was built with GnuTLS",
            );
        }
        "sslv2" | "sslv3" | "tlsv1_3" => block.versions(line, value),
        // No key exchange with RSA alone. Which suites are left, the library
        // decides.
        "pfs" => block.note(line, "tls.setting.secure_protocol", "PFS"),
        // wget refuses it, and an empty one too.
        "" => block.unknown_versions(line, "(empty)"),
        _ => block.unknown_versions(line, value),
    }
}

/// `.wgetrc`
fn wget(text: &str, rel: &str, out: &mut Found) {
    let mut scope = Scope::default();
    for (number, line) in lines(text) {
        let (name, value) = pair(line);
        match name.replace(['_', '-'], "").as_str() {
            "secureprotocol" => scope.last(number, "secure_protocol", value),
            "ciphers" => scope.last(number, "ciphers", value),
            "checkcertificate" => scope.last(number, "check_certificate", value),
            _ => {}
        }
    }
    let mut block = Block::new("wget");
    for (line, name, value) in scope.fill(&mut block, out) {
        match name {
            "secure_protocol" => wget_version(line, value, &mut block),
            "ciphers" => block.ciphers(line, value),
            _ if !yes(value) => block.note(line, "certificateCheck", "off"),
            _ => {}
        }
    }
    block.emit(rel, out);
}

// ---------------------------------------------------------------- servers

/// The settings of vsftpd for the versions, and the version of each.
const VSFTPD_VERSIONS: &[(&str, &str)] = &[
    ("ssl_sslv2", "SSLv2"),
    ("ssl_sslv3", "SSLv3"),
    ("ssl_tlsv1", "TLSv1"),
    ("ssl_tlsv1_0", "TLSv1"),
    ("ssl_tlsv1_1", "TLSv1.1"),
    ("ssl_tlsv1_2", "TLSv1.2"),
    ("ssl_tlsv1_3", "TLSv1.3"),
];

fn vsftpd(text: &str, rel: &str, out: &mut Found) {
    let mut scope = Scope::default();
    let mut on = false;
    // The line that switches TLS off, the settings that are not in use then,
    // and whether only the own computer reaches the server.
    let mut off = None;
    let mut unused = BTreeSet::new();
    let mut here = false;
    for (number, line) in lines(text) {
        let (name, value) = pair(line);
        match name.as_str() {
            "ssl_enable" => {
                on = yes(value);
                off = (tlsoff::yes_or_no(value) == Some(false)).then_some(number);
            }
            "listen_address" | "listen_address6" => here = tlsoff::only_here(value),
            "ssl_ciphers" => {
                scope.last(number, "ssl_ciphers", value);
                unused.insert(number);
            }
            name => {
                if let Some((name, _)) = VSFTPD_VERSIONS.iter().find(|(one, _)| *one == name) {
                    scope.last(number, name, value);
                    unused.insert(number);
                }
            }
        }
    }
    // Without this switch the server speaks no TLS.
    if on {
        let mut block = Block::new("vsftpd");
        for (line, name, value) in scope.fill(&mut block, out) {
            match VSFTPD_VERSIONS.iter().find(|(one, _)| *one == name) {
                Some((_, version)) if yes(value) => block.versions(line, version),
                Some(_) => {}
                None => block.ciphers(line, value),
            }
        }
        block.emit(rel, out);
    } else if let Some(line) = off {
        let reach = if here {
            Reach::Here
        } else {
            Reach::Server(None)
        };
        let mut off = Off::new("vsftpd", line, "ssl_enable = no", reach);
        off.lines = unused;
        off.emit(rel, Basis::Read, out);
    }
}

/// The text of `xrdp.ini` without what xrdp does not read: what stands behind
/// the first `#` or `;` of a line, the sections but the first `[Globals]`
/// (`common/file.c`), and of two lines for one setting of TLS the first one
/// (`xrdp_rdp_read_config` in `xrdp_rdp.c`). The numbers of the lines stay.
/// Every other file stays as it is.
pub(super) fn as_xrdp_reads_it<'a>(path: &str, text: Cow<'a, str>) -> Cow<'a, str> {
    let name = path.rsplit('/').next().unwrap_or_default();
    if !name.eq_ignore_ascii_case("xrdp.ini") {
        return text;
    }
    let mut lines: Vec<&str> = text
        .lines()
        .map(|line| line.split(['#', ';']).next().unwrap_or_default())
        .collect();
    let section = |line: &str| {
        let name = line.trim().strip_prefix('[')?.split(']').next()?;
        Some(name.eq_ignore_ascii_case("globals"))
    };
    let begin = lines.iter().position(|line| section(line) == Some(true));
    if let Some(begin) = begin {
        let mut inside = false;
        for (at, line) in lines.iter_mut().enumerate() {
            if section(line).is_some() {
                inside = at == begin;
            }
            if !inside {
                *line = "";
            }
        }
    }
    for setting in ["ssl_protocols", "tls_ciphers"] {
        let sets = |line: &&mut &str| {
            let name = line.split_once('=').map(|(name, _)| name.trim());
            name.is_some_and(|name| name.eq_ignore_ascii_case(setting))
        };
        // The last one counts.
        for line in lines.iter_mut().rev().filter(sets).skip(1) {
            *line = "";
        }
    }
    Cow::Owned(lines.join("\n"))
}

/// The settings of `xrdp.ini` that say how it encrypts. The file is read as
/// `common/file.c` of xrdp does: of the first section `[Globals]` alone, each
/// line up to the first `#` or `;` ("these mean skip the rest of the line"),
/// wherever it stands.
#[derive(Default)]
struct XrdpSettings {
    layer: Option<(u32, String)>,
    level: Option<String>,
    /// The lines that say which versions and ciphers TLS has
    of_tls: Vec<(u32, &'static str)>,
}

impl XrdpSettings {
    fn of(text: &str) -> Self {
        let mut found = Self::default();
        let mut in_globals = false;
        for (number, line) in (1u32..).zip(text.lines()) {
            let line = line.split(['#', ';']).next().unwrap_or_default().trim();
            if let Some(name) = line.strip_prefix('[') {
                if in_globals {
                    break;
                }
                in_globals = name
                    .split(']')
                    .next()
                    .is_some_and(|name| name.eq_ignore_ascii_case("globals"));
                continue;
            }
            let Some((name, value)) = line.split_once('=').filter(|_| in_globals) else {
                continue;
            };
            let value = value.trim().to_ascii_lowercase();
            match name.trim().to_ascii_lowercase().as_str() {
                "security_layer" => found.layer = Some((number, value)),
                "crypt_level" => found.level = Some(value),
                "ssl_protocols" => found.of_tls.push((number, "ssl_protocols")),
                "tls_ciphers" => found.of_tls.push((number, "tls_ciphers")),
                _ => {}
            }
        }
        found
    }

    /// The lines about TLS that count for nothing: `ssl_protocols` "is
    /// effective only if security_layer is set to tls or negotiate"
    /// (xrdp.ini(5)).
    fn not_in_effect(&self) -> Vec<(u32, &'static str)> {
        match &self.layer {
            Some((_, layer)) if layer == "rdp" => self.of_tls.clone(),
            _ => Vec::new(),
        }
    }
}

/// xrdp, a server for Remote Desktop. With `security_layer=rdp` it encrypts by
/// the old way of RDP itself and never by TLS, and with `negotiate` for a
/// client that does not ask for TLS; `crypt_level` says how. Of two lines the
/// last one counts, and an unknown layer is `negotiate`, an unknown level
/// `high` (`xrdp_rdp_read_config` in `xrdp_rdp.c`, `xrdp_iso_negotiate_security`
/// in `xrdp_iso.c`, `xrdp_sec_init_rdp_security` in `xrdp_sec.c`).
fn xrdp(text: &str, rel: &str, out: &mut Found) {
    let settings = XrdpSettings::of(text);
    let not_in_effect = settings.not_in_effect();
    let level = settings.level;
    let Some((at, layer)) = settings.layer.filter(|(_, layer)| layer != "tls") else {
        return;
    };
    let mut setting = Setting::new("xrdp (Remote Desktop)", ProtocolType::Other, at);
    if layer == "rdp" {
        setting.note("rdp.securityLayer", "RDP");
    } else {
        setting.note("rdp.securityLayer", "negotiated");
        setting.note(
            "rdp.withoutNegotiation",
            "a client that does not ask for TLS gets the encryption of RDP itself",
        );
    }
    if !not_in_effect.is_empty() {
        let lines = not_in_effect
            .iter()
            .map(|(number, name)| format!("line {number} ({name}): xrdp uses no TLS with rdp"));
        setting.note(
            "tls.setting.notInEffect",
            lines.take(10).collect::<Vec<_>>().join("; "),
        );
    }
    let rc4 = |bits| Some(AlgorithmSpec::new(Family::Rc4).bits(bits));
    let (shown, spec) = match level.as_deref() {
        Some("none") => ("none", None),
        Some("low") => ("low: what the computer sends is not encrypted", rc4(40)),
        Some("medium") => ("client compatible", rc4(40)),
        Some("fips") => (
            "FIPS compliant",
            Some(AlgorithmSpec::new(Family::TripleDes)),
        ),
        Some(_) => ("high", rc4(128)),
        None => (network::DEFAULT, None),
    };
    setting.note("rdp.encryptionLevel", shown);
    let open = match level.as_deref() {
        Some("none") => Some("xrdp encrypts nothing by itself with crypt_level=none"),
        Some("low") => Some(
            "xrdp encrypts only what is sent to this computer, not what it sends itself, with \
             crypt_level=low",
        ),
        None => Some("xrdp encrypts nothing by itself where crypt_level is not set"),
        Some(_) => None,
    };
    if let Some(open) = open {
        let of_whom = if layer == "rdp" {
            ""
        } else {
            ", for a client that does not ask for TLS"
        };
        setting.note("protocol.noEncryption", format!("{open}{of_whom}"));
    }
    if let Some(spec) = spec {
        setting.algorithm(at, "encryption", spec);
    }
    setting.emit(rel, out);
}

/// The settings of ProFTPD, each with the line that counts when a server has
/// several. `mod_tls.c` takes the first line that `find_config()` gives, and
/// for the cipher suites it goes on to the last one, with those of TLS 1.3
/// kept apart.
const PROFTPD_COUNTS: &[(&str, Counts)] = &[
    ("TLSProtocol", Counts::First),
    ("TLSECDHCurve", Counts::First),
    ("TLSCipherSuite", Counts::Last),
    (PROFTPD_SUITES13, Counts::Last),
];
const PROFTPD_SUITES13: &str = "TLSCipherSuite TLSv1.3";

/// One server of ProFTPD: the main one, a `<VirtualHost>`, or what stands in
/// `<Global>` for all of them.
#[derive(Default)]
struct FtpServer<'a> {
    scope: Scope<'a>,
    /// The lines of its TLS settings
    lines: BTreeSet<u32>,
    /// The first `TLSEngine` of its own: the line, and whether it is on
    engine: Option<(u32, bool)>,
    context: String,
}

impl<'a> FtpServer<'a> {
    fn of(context: String) -> Self {
        Self {
            context,
            ..Self::default()
        }
    }

    /// Add the settings of `<Global>`: ProFTPD puts them behind those of each
    /// server when the file is read (`fixup_globals` in `dirtree.c`).
    fn with(mut self, global: &Scope<'a>) -> Self {
        for (name, counts) in PROFTPD_COUNTS {
            for row in global.rows.get(name).into_iter().flatten() {
                self.scope.take(*counts, name, *row);
            }
        }
        self
    }

    fn emit(self, rel: &str, out: &mut Found) {
        let mut block = Block::new("ProFTPD");
        for (line, name, value) in self.scope.fill(&mut block, out) {
            // A version may stand in front of a list of cipher suites.
            let list = value.split_whitespace().next_back().unwrap_or(value);
            match name {
                "TLSProtocol" => block.versions(line, value),
                "TLSECDHCurve" => block.groups(line, value),
                PROFTPD_SUITES13 => block.suites13(line, list),
                _ => block.ciphers(line, list),
            }
        }
        block.emit(rel, out);
    }

    /// Report that TLS is off here, by this line.
    fn off(self, line: u32, reach: Reach, rel: &str, out: &mut Found) {
        let mut off = Off::new("ProFTPD", line, "TLSEngine off", reach);
        off.context = self.context;
        off.lines = self.lines;
        off.emit(rel, Basis::Read, out);
    }
}

/// ProFTPD. `TLSEngine` of `mod_tls` stands for the main server, for one
/// `<VirtualHost>` or in `<Global>` for all of them ("Context: server config,
/// <VirtualHost>, <Global>"). A virtual host takes nothing from the main
/// server.
fn proftpd(text: &str, rel: &str, out: &mut Found) {
    let mut main = FtpServer::default();
    let mut global = FtpServer::default();
    let mut hosts: Vec<FtpServer<'_>> = Vec::new();
    let (mut in_host, mut in_global) = (false, false);
    // The conditions around a line: whether one holds is not known, but
    // `<IfModule mod_tls.c>` says nothing against the lines in it.
    let mut conditions: Vec<bool> = Vec::new();
    let mut open = 0usize;
    for (number, line) in lines(text) {
        if let Some(tag) = line.strip_prefix('<') {
            let tag = tag.trim_end_matches('>').to_ascii_lowercase();
            if tag.starts_with("virtualhost") {
                hosts.push(FtpServer::of(format!("VirtualHost, line {number}")));
                in_host = true;
            } else if tag.starts_with("/virtualhost") {
                in_host = false;
            } else if tag.starts_with("global") || tag.starts_with("/global") {
                in_global = tag.starts_with('g');
            } else if tag.starts_with("if") {
                let known = tag.starts_with("ifmodule") && !tag.contains('!');
                conditions.push(!known);
                open += usize::from(!known);
            } else if tag.starts_with("/if") && conditions.pop() == Some(true) {
                open -= 1;
            }
            continue;
        }
        let (name, value) = pair(line);
        let host = if in_host { hosts.last_mut() } else { None };
        let is_global = in_global && host.is_none();
        let other = if is_global { &mut global } else { &mut main };
        let server = host.unwrap_or(other);
        let name = match name.as_str() {
            "tlsengine" => {
                let engine = tlsoff::yes_or_no(value).map(|on| (number, on));
                // Under a condition it may be on. That it may be off is no
                // word against what stands behind it.
                if server.engine.is_none() && (open == 0 || engine.is_some_and(|(_, on)| on)) {
                    server.engine = engine;
                }
                continue;
            }
            "tlsprotocol" => "TLSProtocol",
            "tlsecdhcurve" => "TLSECDHCurve",
            "tlsciphersuite" => {
                let mut words = value.split_whitespace();
                let first = words.next().unwrap_or("");
                if first.eq_ignore_ascii_case("TLSv1.3") && words.next().is_some() {
                    PROFTPD_SUITES13
                } else {
                    "TLSCipherSuite"
                }
            }
            _ => continue,
        };
        server.lines.insert(number);
        let row = Row {
            maybe: open > 0,
            global: is_global,
            ..Row::new(number, value)
        };
        if let Some((name, counts)) = PROFTPD_COUNTS.iter().find(|(one, _)| *one == name) {
            server.scope.take(*counts, name, row);
        }
    }
    let for_all = global.engine;
    let off = |server: &FtpServer<'_>| {
        let engine = server.engine.or(for_all);
        engine.filter(|(_, on)| !on).map(|(line, _)| line)
    };
    let host_on = hosts
        .iter()
        .any(|host| host.engine.or(for_all).is_some_and(|(_, on)| on));
    let mut hosts_with: Vec<(Option<u32>, FtpServer<'_>)> = Vec::new();
    for host in hosts.into_iter().filter(|host| !host.lines.is_empty()) {
        hosts_with.push(match off(&host) {
            Some(line) => (Some(line), host),
            None => (None, host.with(&global.scope)),
        });
    }
    match off(&main) {
        Some(line) if !host_on => {
            main.lines.append(&mut global.lines);
            main.off(line, Reach::Server(None), rel, out);
        }
        // What stands in `<Global>` is in use for the virtual hosts.
        Some(line) => {
            if !main.lines.is_empty() {
                main.off(line, Reach::Part, rel, out);
            }
            global.emit(rel, out);
        }
        None => {
            let mut main = main.with(&global.scope);
            main.scope.cut |= global.scope.cut;
            main.scope.void.append(&mut global.scope.void);
            main.emit(rel, out);
        }
    }
    for (off, host) in hosts_with {
        match off {
            Some(line) => host.off(line, Reach::Part, rel, out),
            None => host.emit(rel, out),
        }
    }
}

/// The product of a port of Squid, and that of its connections to servers.
const SQUID: &str = "Squid";
const SQUID_OUT: &str = "Squid (connection to servers)";

/// The lines of Squid: one that ends with a backslash goes on in the next
/// one, but not a comment (`parseOneConfigFile` in `cache_cf.cc`).
fn squid_lines(text: &str) -> Vec<(u32, Cow<'_, str>)> {
    let mut all: Vec<(u32, Cow<'_, str>)> = Vec::new();
    let mut goes_on = false;
    for (number, line) in (1u32..).zip(text.lines()) {
        if line.starts_with('#') {
            continue;
        }
        let part = line.trim_end();
        let part = part.strip_suffix('\\').unwrap_or(part);
        match all.last_mut().filter(|_| goes_on) {
            Some((_, whole)) => whole.to_mut().push_str(part),
            None => all.push((number, Cow::Borrowed(part))),
        }
        goes_on = line.trim_end().ends_with('\\');
    }
    all
}

/// The names of one option of Squid, on a port, for a server and in the old
/// lines.
fn option_of_squid(name: &str) -> Option<&'static str> {
    Some(match name {
        "cipher" | "sslcipher" | "tls-cipher" => "cipher",
        "min-version" | "tls-min-version" => "min-version",
        "version" | "sslversion" => "version",
        "options" | "ssloptions" | "tls-options" => "options",
        "tls-dh" => "tls-dh",
        _ => return None,
    })
}

/// Squid: each line is a port or a connection to a server. Of an option that a
/// line has twice the last one counts (`PeerOptions::parse` in
/// `PeerOptions.cc` puts each into the same place). The lines
/// `tls_outgoing_options`, and `sslproxy_...` of older releases, all fill one
/// set of options, that of the connections without a `cache_peer`.
fn squid(text: &str, rel: &str, out: &mut Found) {
    let lines = squid_lines(text);
    let mut outgoing = Scope::default();
    // The line that switches TLS off there, and the lines before it.
    let mut taken_back: Option<(u32, BTreeSet<u32>)> = None;
    for (number, line) in &lines {
        let number = *number;
        // A word that begins with `#` starts a comment (`ConfigParser.cc`).
        let mut words = line
            .split_whitespace()
            .take_while(|word| !word.starts_with('#'));
        let first = words.next().unwrap_or("").to_ascii_lowercase();
        let own = match first.as_str() {
            "https_port" | "http_port" | "ftp_port" => Some(SQUID),
            "cache_peer" => Some(SQUID_OUT),
            "tls_outgoing_options"
            | "sslproxy_options"
            | "sslproxy_cipher"
            | "sslproxy_version" => None,
            _ => continue,
        };
        let mut scope = Scope::default();
        for word in words {
            if own.is_none() && word == "disable" {
                let before = std::mem::take(&mut outgoing);
                let lines = before.rows.values().flatten().map(|row| row.line);
                let (_, all) = taken_back.take().unwrap_or_default();
                taken_back = Some((number, lines.chain(all).collect()));
                continue;
            }
            let (name, value) = match (word.split_once('='), first.as_str()) {
                (_, "sslproxy_options") => ("options", word),
                (_, "sslproxy_cipher") => ("cipher", word),
                (_, "sslproxy_version") => ("version", word),
                (Some((name, value)), _) => match option_of_squid(&name.to_ascii_lowercase()) {
                    Some(name) => (name, value),
                    None => continue,
                },
                (None, _) => continue,
            };
            if own.is_some() {
                scope.last(number, name, value);
            } else {
                outgoing.last(number, name, value);
            }
        }
        if let Some(product) = own {
            emit_squid(product, scope, rel, out);
        }
    }
    if let Some((line, lines)) = taken_back.filter(|(_, lines)| !lines.is_empty()) {
        let setting = "tls_outgoing_options disable";
        let mut off = Off::new(SQUID_OUT, line, setting, Reach::Part);
        off.lines = lines;
        off.emit(rel, Basis::Read, out);
    }
    emit_squid(SQUID_OUT, outgoing, rel, out);
}

/// Report one port, one server or the options of all other connections.
fn emit_squid(product: &'static str, mut scope: Scope<'_>, rel: &str, out: &mut Found) {
    // "only use if tls-min-version=N.N is not present" (`PeerOptions.cc`).
    let least = scope.rows.get("min-version").and_then(|rows| rows.last());
    if let Some(least) = least.map(|row| row.line) {
        for old in scope.rows.remove("version").unwrap_or_default() {
            scope.void.push(format!(
                "line {} (version): the lowest version in line {least} takes its place",
                old.line
            ));
        }
    }
    let mut block = Block::new(product);
    for (number, name, value) in scope.fill(&mut block, out) {
        match name {
            "cipher" => block.ciphers(number, value),
            "min-version" => block.min(number, value),
            "version" => match value {
                "2" => block.versions(number, "SSLv2"),
                "3" => block.versions(number, "SSLv3"),
                "4" => block.versions(number, "TLSv1"),
                "5" => block.versions(number, "TLSv1.1"),
                "6" => block.versions(number, "TLSv1.2"),
                _ => {}
            },
            "options" => {
                for option in value.split([',', ':', '+']) {
                    if let Some(version) = option.to_ascii_uppercase().strip_prefix("NO_") {
                        block.disable(number, &version.replace("V1_", "V1."));
                    }
                }
            }
            // The curve stands in front of the path of the parameters.
            _ => {
                if let Some((curve, _)) = value.split_once(':') {
                    block.groups(number, curve);
                }
            }
        }
    }
    block.emit(rel, out);
}

/// The deepest section of FreeRADIUS that is read.
const RADIUS_DEEPEST: usize = 64;

/// The settings of FreeRADIUS. In each section the first line for a setting
/// counts: `cf_item_parse` in `conffile.c` warns of "Ignoring duplicate
/// configuration item" for the next one.
const OF_RADIUS: &[&str] = &[
    "tls_min_version",
    "tls_max_version",
    "cipher_list",
    "ecdh_curve",
    "disable_tlsv1",
    "disable_tlsv1_1",
    "disable_tlsv1_2",
    "default_eap_type",
];

fn radius(text: &str, rel: &str, out: &mut Found) {
    // The sections around a line, the inner one last. A setting can stand
    // behind a section in its section.
    let mut open: Vec<Scope<'_>> = Vec::new();
    let mut scope = Scope::default();
    for (number, line) in lines(text) {
        let words = line.split(" #").next().unwrap_or(line);
        let words = words.split("\t#").next().unwrap_or(words).trim_end();
        if words.starts_with('}') {
            let outer = open.pop().unwrap_or_default();
            emit_radius(std::mem::replace(&mut scope, outer), rel, out);
        }
        if words.ends_with('{') {
            if open.len() >= RADIUS_DEEPEST {
                out.partly_read = true;
                break;
            }
            open.push(std::mem::take(&mut scope));
            continue;
        }
        let (name, value) = pair(line);
        if let Some(name) = OF_RADIUS.iter().find(|one| **one == name) {
            scope.first(number, name, value);
        }
    }
    for scope in open.into_iter().chain([scope]) {
        emit_radius(scope, rel, out);
    }
}

/// Report one section of FreeRADIUS.
fn emit_radius(scope: Scope<'_>, rel: &str, out: &mut Found) {
    let mut block = Block::new(RADIUS);
    for (line, name, value) in scope.fill(&mut block, out) {
        match name {
            "tls_min_version" => block.min(line, value),
            "tls_max_version" => block.max(line, value),
            "cipher_list" => block.ciphers(line, value),
            "ecdh_curve" => block.groups(line, value),
            "disable_tlsv1" if yes(value) => block.disable(line, "TLSv1"),
            "disable_tlsv1_1" if yes(value) => block.disable(line, "TLSv1.1"),
            "disable_tlsv1_2" if yes(value) => block.disable(line, "TLSv1.2"),
            "default_eap_type" => {
                let mut setting =
                    Setting::new("FreeRADIUS sign-in (EAP)", ProtocolType::Other, line);
                let hash = |digest: HashAlg| digest.spec();
                match value {
                    "md5" => setting.algorithm(line, "authentication", hash(HashAlg::Md5)),
                    // Both answer a challenge with DES under the MD4 hash of
                    // the password (RFC 2759).
                    "leap" | "mschapv2" => {
                        setting.algorithm(line, "authentication", hash(HashAlg::Md4));
                        let des = AlgorithmSpec::new(Family::Des);
                        setting.algorithm(line, "authentication", des);
                    }
                    _ => continue,
                }
                setting.emit(rel, out);
            }
            _ => {}
        }
    }
    block.emit(rel, out);
}

/// The words that only IBM HTTP Server has beside those of Apache httpd.
const IBM_HTTP: &[&str] = &["sslcipherspec", "sslprotocoldisable", "sslprotocolenable"];

/// The lines of Apache httpd: one that ends with a backslash goes on in the
/// next one, a comment too. The number is that of the first line.
fn apache_lines(text: &str) -> Vec<(u32, Cow<'_, str>)> {
    let mut all: Vec<(u32, Cow<'_, str>)> = Vec::new();
    let mut goes_on = false;
    for (at, line) in text.lines().enumerate() {
        let part = line.strip_suffix('\\').unwrap_or(line);
        match all.last_mut().filter(|_| goes_on) {
            Some((_, whole)) => whole.to_mut().push_str(part),
            None => {
                let number = u32::try_from(at + 1).unwrap_or(u32::MAX);
                all.push((number, Cow::Borrowed(part)));
            }
        }
        goes_on = part.len() < line.len();
    }
    all
}

/// A virtual host of IBM HTTP Server: what it sets for its clients, and what
/// for the servers behind it.
struct IbmHost {
    clients: Block,
    behind: Block,
    /// A line speaks of the servers behind it alone
    names_behind: bool,
    /// The suites for the clients: the line, the version in front, the suite
    suites: Vec<(u32, String, String)>,
    /// The lines of the settings for the clients
    lines: BTreeSet<u32>,
    /// The last `SSLEnable` or `SSLDisable`: the line, and whether it is on
    switch: Option<(u32, bool)>,
    context: String,
}

impl IbmHost {
    fn new() -> Self {
        Self {
            clients: Block::new(IBM_HTTP_SERVER),
            behind: Block::new(IBM_HTTP_PROXY),
            names_behind: false,
            suites: Vec::new(),
            lines: BTreeSet::new(),
            switch: None,
            context: String::new(),
        }
    }

    /// `SSLProtocolDisable [PROXY|SERVER] SSLv2|SSLv3|TLSv10|...`: without a
    /// word in front a line is for both kinds of connections, and those to
    /// the servers behind have an entry where a line names them. "The
    /// SSLProtocolEnable directive allows you to enable individual SSL
    /// protocols": it adds to the default, and is no full list. (IBM,
    /// `mod_ibm_ssl`)
    fn versions(&mut self, line: u32, value: &str, set: fn(&mut Block, u32, &str)) {
        let words = value.split_whitespace();
        let mut words = words.map(|word| word.trim_matches('"')).peekable();
        let first = words.peek().map(|word| word.to_ascii_lowercase());
        let (clients, behind) = match first.as_deref() {
            Some("server") => (true, false),
            Some("proxy") => (false, true),
            _ => (true, true),
        };
        self.names_behind |= !clients;
        if clients {
            self.lines.insert(line);
        }
        if clients != behind {
            words.next();
        }
        for word in words {
            // `TLSv10` stands for TLS 1.0.
            let version = match word.to_ascii_lowercase().as_str() {
                "tlsv10" => "TLSv1",
                "tlsv11" => "TLSv1.1",
                "tlsv12" => "TLSv1.2",
                "tlsv13" => "TLSv1.3",
                _ => word,
            };
            for (is_meant, block) in [(clients, &mut self.clients), (behind, &mut self.behind)] {
                if is_meant {
                    set(block, line, version);
                }
            }
        }
    }

    /// `SSLCipherSpec [version] [+|-]suite ...`: "each occurrence of this
    /// directive will add the associated cipher spec to that context's
    /// existing cipher suite list", a suite with a minus is taken out of it,
    /// and `NONE` empties it (IBM, `mod_ibm_ssl`).
    fn cipher_spec(&mut self, line: u32, value: &str) {
        self.lines.insert(line);
        let words = value.split_whitespace().map(|word| word.trim_matches('"'));
        let mut version = String::from("all");
        for (at, word) in words.enumerate() {
            let lower = word.to_ascii_lowercase();
            if at == 0 && (lower == "all" || Version::parse(&with_a_dot(&lower)).is_some()) {
                version = lower;
                continue;
            }
            let (adds, name) = match lower.strip_prefix('-') {
                Some(name) => (false, name),
                None => (true, lower.trim_start_matches('+')),
            };
            let is_suite = name.contains("_with_") || name.starts_with("tls_");
            if adds && is_suite {
                self.suites.push((line, version.clone(), name.to_string()));
                continue;
            }
            if adds && name != "none" {
                continue;
            }
            let is_gone = |of: &str, suite: &str| {
                (version == "all" || of == version) && (adds || suite == name)
            };
            let mut gone = BTreeSet::new();
            self.suites.retain(|(first, of, suite)| {
                let stays = !is_gone(of, suite);
                if !stays && *first != line {
                    gone.insert(*first);
                }
                stays
            });
            for first in gone.into_iter().take(MOST_LINES) {
                self.clients.not_counted(format!(
                    "line {first} (SSLCipherSpec): line {line} takes a suite of it out again"
                ));
            }
        }
    }

    fn emit(mut self, rel: &str, out: &mut Found) {
        if let Some((line, false)) = self.switch {
            if !self.lines.is_empty() {
                let mut off = Off::new(IBM_HTTP_SERVER, line, "SSLDisable", Reach::Part);
                off.context = self.context;
                off.lines = self.lines;
                off.emit(rel, Basis::Read, out);
            }
        } else {
            for (line, _, suite) in std::mem::take(&mut self.suites) {
                self.clients.suite(line, &suite.to_ascii_uppercase());
            }
            self.clients.emit(rel, out);
        }
        if self.names_behind {
            self.behind.emit(rel, out);
        }
    }
}

/// `TLSv12` with the dot that other programs write.
fn with_a_dot(version: &str) -> String {
    match version.strip_prefix("tlsv1") {
        Some(minor) if minor.len() == 1 => format!("tlsv1.{minor}"),
        _ => version.to_string(),
    }
}

/// IBM HTTP Server. `SSLEnable` and `SSLDisable` hold for one virtual host or
/// for the main server, and a virtual host takes neither from it. "SSLDisable
/// [...] causes the server to not do any SSL processing" there (IBM,
/// `mod_ibm_ssl`). Without either line the entry stands, because the file may
/// be a part of another one.
fn ibm_http(text: &str, rel: &str, out: &mut Found) {
    let mut main = IbmHost::new();
    let mut inner: Option<IbmHost> = None;
    for (number, line) in apache_lines(text) {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let lower = line.to_ascii_lowercase();
        if lower.starts_with("<virtualhost") || lower.starts_with("</virtualhost") {
            if let Some(host) = inner.take() {
                host.emit(rel, out);
            }
            inner = lower.starts_with("<v").then(|| IbmHost {
                context: format!("VirtualHost, line {number}"),
                ..IbmHost::new()
            });
            continue;
        }
        let host = inner.as_mut().unwrap_or(&mut main);
        let (name, value) = pair(line);
        match name.as_str() {
            "sslenable" => host.switch = Some((number, true)),
            "ssldisable" => host.switch = Some((number, false)),
            "sslprotocoldisable" => host.versions(number, value, Block::disable),
            "sslprotocolenable" => host.versions(number, value, Block::enable),
            "sslcipherspec" => host.cipher_spec(number, value),
            _ => {}
        }
    }
    for host in inner.into_iter().chain([main]) {
        host.emit(rel, out);
    }
}

// ---------------------------------------------- disks, telephone, programs

/// Whether an option of `crypttab` stands for a volume that has a header, or
/// for one that has none. `None` when it says nothing about that.
fn volume_has_header(option: &str) -> Option<bool> {
    match option.split('=').next()? {
        "plain" | "swap" | "tmp" => Some(false),
        "luks" | "key-slot" | "keyslot" | "header" | "bitlk" | "veracrypt" => Some(true),
        name => name.starts_with("tcrypt").then_some(true),
    }
}

/// `crypttab`: a volume, its device, its key file and its options. A volume
/// with a header names its cipher there, and what the options say of a
/// cipher, a hash and a size is then ignored: "luks: Force LUKS mode. When
/// this mode is used, the following options are ignored since they are
/// provided by the LUKS header" (crypttab(5) of systemd, and the same for
/// `tcrypt`). Of two options with one name the last one counts
/// (`parse_one_option` in its source).
fn crypttab(text: &str, rel: &str, out: &mut Found) {
    for (number, line) in lines(text) {
        let Some(options) = line.split_whitespace().nth(3) else {
            continue;
        };
        let value = |name: &str| {
            options
                .rsplit(',')
                .filter_map(|option| option.split_once('='))
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value)
        };
        let label = "Encrypted volume (crypttab)";
        let mut setting = Setting::new(label, ProtocolType::Other, number);
        if options.rsplit(',').find_map(volume_has_header) == Some(true) {
            let named = ["cipher", "hash", "size"];
            let named: Vec<&str> = named.into_iter().filter(|n| value(n).is_some()).collect();
            if !named.is_empty() {
                let why = format!("{}: the header of the volume decides", named.join(", "));
                setting.note("container.optionsNotInEffect", why);
                setting.emit(rel, out);
            }
            continue;
        }
        let mut stated = false;
        if let Some(cipher) = value("cipher") {
            let bits = value("size").and_then(|size| size.parse().ok());
            let spec = super::containers::dmcrypt_cipher(cipher, bits).map(|(spec, _)| spec);
            // The name of a cipher that is not known is not shown.
            match (spec, cipher.split('-').next().and_then(algorithm)) {
                (None, _) => setting.note(
                    "container.noEncryption",
                    "The volume is not encrypted: the cipher cipher_null encrypts nothing",
                ),
                (Some(spec), _) if spec.family != Family::Unknown => {
                    setting.algorithm(number, "encryption", spec);
                }
                (_, named) => {
                    if let Some(named) = named {
                        setting.algorithm(number, "encryption", named);
                    }
                    setting.unknown("algorithm.notRecognised");
                }
            }
            stated = true;
        }
        if let Some(hash) = value("hash").filter(|hash| *hash != "plain") {
            // `sha256:20` cuts the hash to 20 bytes.
            let hash = hash.split(':').next().unwrap_or(hash);
            name_one(&mut setting, number, "keyDerivation", hash);
            stated = true;
        }
        if stated {
            setting.emit(rel, out);
        }
    }
}

/// The options of pppd, for PPTP and L2TP: how the other side signs in, and
/// MPPE, which is RC4 (RFC 3078).
fn ppp(text: &str, rel: &str, out: &mut Found) {
    let mut setting: Option<Setting> = None;
    for (number, line) in lines(text) {
        let new = || Setting::new("PPP options", ProtocolType::Other, number);
        let rc4 = |bits: u32| AlgorithmSpec::new(Family::Rc4).bits(bits);
        let words: Vec<&str> = line.split([' ', '\t', ',']).collect();
        let (role, specs): (&'static str, Vec<AlgorithmSpec>) = match words.as_slice() {
            ["require-mppe-40" | "+mppe-40", ..] => ("encryption", vec![rc4(40)]),
            ["require-mppe-128" | "+mppe-128", ..] => ("encryption", vec![rc4(128)]),
            ["require-mppe" | "+mppe", ..] | ["mppe", "required", ..] => {
                ("encryption", vec![AlgorithmSpec::new(Family::Rc4)])
            }
            // The answer to the challenge is DES under the MD4 hash of the
            // password (RFC 2433, RFC 2759).
            ["require-mschap" | "+mschap" | "require-mschap-v2" | "+mschap-v2", ..] => (
                "authentication",
                vec![HashAlg::Md4.spec(), AlgorithmSpec::new(Family::Des)],
            ),
            ["require-chap" | "+chap", ..] => ("authentication", vec![HashAlg::Md5.spec()]),
            ["require-pap" | "+pap", ..] => {
                let what = "the password is sent in the clear (PAP)";
                current_note(&mut setting, new, "authentication", what);
                continue;
            }
            ["refuse-mppe-128", ..] => {
                current_note(&mut setting, new, "encryption.refused", "RC4 with 128 bits");
                continue;
            }
            ["nomppe" | "noccp", ..] => {
                current_note(&mut setting, new, "encryption", "off");
                continue;
            }
            _ => continue,
        };
        let setting = setting.get_or_insert_with(new);
        for spec in specs {
            setting.algorithm(number, role, spec);
        }
    }
    if let Some(setting) = setting {
        setting.emit(rel, out);
    }
}

/// The transport security settings of an app for Apple's systems, in the
/// form of XML: a key, and the value in the element behind it.
fn plist(text: &str, rel: &str, out: &mut Found) {
    let mut block = Block::new("App Transport Security");
    let mut key = String::new();
    for (index, line) in text.lines().enumerate() {
        let number = u32::try_from(index + 1).unwrap_or(u32::MAX);
        for part in line.split('<').skip(1) {
            let Some((tag, value)) = part.split_once('>') else {
                continue;
            };
            let value = value.trim();
            let off = tag.starts_with("false");
            let on = tag.starts_with("true");
            match tag {
                "key" => {
                    key = value.replace("Temporary", "");
                    continue;
                }
                _ if tag.starts_with('/') => continue,
                _ => {}
            }
            match key.as_str() {
                "NSExceptionMinimumTLSVersion" if tag == "string" => {
                    // One entry for each domain, whose name is not shown.
                    std::mem::replace(&mut block, Block::new("App Transport Security"))
                        .emit(rel, out);
                    block.min(number, value);
                }
                "NSAllowsArbitraryLoads" if on => {
                    block.note(number, "ats", "off: connections without TLS are allowed");
                }
                "NSExceptionAllowsInsecureHTTPLoads" if on => {
                    block.note(
                        number,
                        "ats.exception",
                        "connections without TLS are allowed",
                    );
                }
                "NSExceptionRequiresForwardSecrecy" if off => {
                    block.note(number, "ats.forwardSecrecy", "not required");
                }
                _ => {}
            }
            key.clear();
        }
    }
    block.emit(rel, out);
}

/// The value of the first element of this name.
fn element<'a>(text: &'a str, name: &str) -> Option<(u32, &'a str)> {
    let start = text.find(&format!("<{name}"))?;
    let rest = text.get(start..)?;
    let from = rest.find('>')? + 1;
    let value = rest.get(from..)?.split('<').next()?.trim();
    let line = text.get(..start)?.matches('\n').count() + 1;
    Some((u32::try_from(line).ok()?, value))
}

/// The volume file of EncFS: the cipher, the size of its key, and the rounds
/// of the key derivation. The encrypted key and the salt in it are not read.
fn encfs(text: &str, rel: &str, out: &mut Found) {
    let Some(at) = text.find("<cipherAlg") else {
        return;
    };
    let before = text.get(..at).unwrap_or_default().matches('\n').count();
    let Some((line, name)) = text.get(at..).and_then(|rest| element(rest, "name")) else {
        return;
    };
    let line = line + u32::try_from(before).unwrap_or(0);
    let mut setting = Setting::new("EncFS volume", ProtocolType::Other, line);
    let bits = element(text, "keySize").and_then(|(_, bits)| bits.parse::<u32>().ok());
    match algorithm(name.strip_prefix("ssl/").unwrap_or(name)) {
        Some(mut spec) => {
            spec.key_bits = bits.or(spec.key_bits);
            setting.algorithm(line, "encryption", spec);
        }
        None => setting.unknown("algorithm.notRecognised"),
    }
    if let Some(rounds) = element(text, "kdfIterations").and_then(|(_, n)| n.parse::<u64>().ok()) {
        setting.note("protection.kdf.iterations", rounds.to_string());
    }
    setting.emit(rel, out);
}

/// A connection file of Citrix: the RC5 encryption of its own protocol, and
/// the lowest version of TLS.
fn citrix(text: &str, rel: &str, out: &mut Found) {
    for (number, line) in lines(text) {
        if out.cut {
            break;
        }
        let (name, value) = pair(line);
        match name.as_str() {
            "encryptionlevelsession" => {
                let label = "Citrix session encryption";
                let mut setting = Setting::new(label, ProtocolType::Other, number);
                match value.to_ascii_lowercase().strip_prefix("encrc5-") {
                    Some("0") => setting.note("encryption", "for the sign-in only"),
                    Some(bits @ ("40" | "56" | "128")) => {
                        let mut spec = AlgorithmSpec::new(Family::Rc5);
                        spec.key_bits = bits.parse().ok();
                        setting.algorithm(number, "encryption", spec);
                    }
                    _ => setting.unknown("algorithm.notRecognised"),
                }
                setting.emit(rel, out);
            }
            "minimumtls" => {
                let mut block = Block::new("Citrix");
                block.min(number, value.trim_start_matches(['v', 'V']));
                block.emit(rel, out);
            }
            _ => {}
        }
    }
}

/// Read one file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let reader = match reader(view.place()) {
        Some(reader) => reader,
        None if view.ext() == "conf"
            && looks_like_text(view.head())
            && view
                .full(cx.limits.max_file_bytes)?
                .and_then(|data| std::str::from_utf8(data).ok())
                .is_some_and(|text| network::mentions(text, IBM_HTTP)) =>
        {
            ibm_http
        }
        None => return Ok(()),
    };
    let rel = view.rel().to_string();
    if let Some(text) = network::text(
        view,
        cx,
        &["cipher", "tls", "ssl", "digest", "security_layer"],
        out,
    )? {
        reader(text, &rel, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::model::{Asset, AssetKind, Family, Found};
    use crate::readers::network::scan;

    /// The names of the algorithms that were found, the versions of TLS, and
    /// the notes on what is weak.
    fn said(found: &Found) -> Vec<String> {
        let mut out: Vec<String> = found
            .assets
            .iter()
            .filter_map(|asset| match &asset.kind {
                AssetKind::Protocol(protocol) => {
                    Some(format!("version {}", protocol.version.as_deref()?))
                }
                _ => asset.spec().map(|spec| spec.name()),
            })
            .collect();
        out.sort();
        out.dedup();
        out
    }

    fn has(name: &str, text: &str, expected: &[&str]) {
        let found = scan(name, text);
        let said = said(&found);
        for one in expected {
            assert!(
                said.iter().any(|name| name == one),
                "{name}: {one} is not in {said:?}"
            );
        }
        assert!(found.not_understood.is_none(), "{name}");
    }

    fn notes(name: &str, text: &str) -> Vec<String> {
        scan(name, text)
            .assets
            .iter()
            .flat_map(|asset| asset.properties.iter())
            .map(|(name, value)| format!("{name}={value}"))
            .collect()
    }

    #[test]
    fn the_defaults_of_openssl_and_easy_rsa_are_read() {
        let text = "[ req ]\ndefault_bits = 1024 # small\ndefault_md = md5\nencrypt_key = no\n\
                    input_password = FILLER\n[ CA_default ]\ndefault_md = sha1\n[ tsa ]\n\
                    digests = sha256, sha512\n";
        has(
            "openssl.cnf",
            text,
            &["RSA-1024", "MD5", "SHA-1", "SHA-512"],
        );
        assert!(notes("openssl.cnf", text)
            .iter()
            .any(|note| note.contains("without a password")));
        assert!(scan("my.cnf", "[mysqld]\nport = 1\n").assets.is_empty());
        has(
            "vars",
            "export KEY_SIZE=1024\nexport KEY_CN=FILLER\n",
            &["RSA-1024"],
        );
        let three = "set_var EASYRSA_ALGO ec\nset_var EASYRSA_CURVE secp384r1\n\
                     set_var EASYRSA_KEY_SIZE 2048\nset_var EASYRSA_DIGEST \"sha1\"\n";
        has("pki/vars", three, &["EC-P-384", "SHA-1"]);
        assert!(!said(&scan("vars", three)).contains(&"RSA-2048".to_string()));
        assert!(scan("vars", "#set_var EASYRSA_DIGEST \"md5\"\nPORT=1\n")
            .assets
            .is_empty());
    }

    #[test]
    fn what_openssl_switches_for_every_program_is_named() {
        let rules = |found: Found| -> Vec<String> {
            let mut inventory = crate::model::Inventory::new(100);
            inventory.absorb(found);
            inventory.finish();
            crate::assess::assess(&mut inventory);
            let findings = inventory.findings.iter();
            findings
                .map(|f| format!("{}[{}]", f.rule, f.severity.as_str()))
                .collect()
        };
        let old = "openssl_conf = start\n[start]\nalg_section = evp\nproviders = p\nssl_conf = s\n\
                   [evp]\nrh-allow-sha1-signatures = no\nrh-allow-sha1-signatures = yes\n\
                   [p]\ndefault = d\nlegacy = l\n[d]\nactivate = 1\n[l]\nactivate = yes\n\
                   [s]\nsystem_default = t\n[t]\nOptions = UnsafeLegacyRenegotiation\n\
                   [req]\ndistinguished_name = dn\n";
        let found = scan("ssl/openssl.cnf", old);
        let said = notes("ssl/openssl.cnf", old);
        for one in [
            "openssl.sha1Signatures=allowed",
            "openssl.legacyProvider=switched on",
            "openssl.renegotiationWithoutRfc5746=allowed for servers and clients",
        ] {
            assert!(said.iter().any(|note| note == one), "{one}: {said:?}");
        }
        assert_eq!(
            rules(found),
            ["weak/sha1-signature[medium]", "weak/legacy-cipher[low]"]
        );
        // The part that crypto-policies writes has no `openssl_conf`.
        let part =
            "CipherString = @SECLEVEL=1:HIGH\n[openssl_init]\nalg_section = evp_properties\n\
                    [evp_properties]\nrh-allow-sha1-signatures = yes\n";
        assert!(rules(scan("back-ends/opensslcnf.config", part))
            .contains(&"weak/sha1-signature[medium]".to_string()));
        // Nothing in the file leads to the section, or the switch is off.
        let alone = "[evp]\nrh-allow-sha1-signatures = yes\n";
        assert!(notes("a.cnf", alone)
            .iter()
            .any(|note| note.contains("nothing in this file leads to")));
        assert!(rules(scan("a.cnf", alone)).is_empty());
        for text in [
            "openssl_conf = s\n[s]\nalg_section = e\n[e]\nrh-allow-sha1-signatures = no\n",
            "openssl_conf = s\n[s]\nproviders = p\n[p]\nlegacy = l\n[l]\nactivate = 0\n",
            "openssl_conf = s\n[s]\nalg_section = e\n[e]\ndefault_properties = fips=yes\n",
            "openssl_conf = s\n[s]\nalg_section = s\nproviders = s\nlegacy = s\n",
        ] {
            assert!(rules(scan("openssl.cnf", text)).is_empty(), "{text}");
        }
        for cut in 0..old.len() {
            scan("openssl.cnf", &old[..cut]);
        }
    }

    #[test]
    fn the_options_of_gnupg_curl_and_wget_are_read() {
        let text =
            "# x\ncipher-algo 3DES\ndigest-algo SHA1\npersonal-cipher-preferences AES256 CAST5\n\
                    default-preference-list SHA512 AES256 ZLIB\ndefault-key FILLER\n";
        has("gpg.conf", text, &["3DES", "SHA-1", "AES-256", "CAST5"]);
        let twice = said(&scan("gpg.conf", "digest-algo MD5\ndigest-algo SHA512\n"));
        assert!(!twice.contains(&"MD5".to_string()), "{twice:?}");
        let curl =
            "insecure\ntlsv1.0\ntls-max = 1.1\nciphers = \"RC4-SHA\"\nuser = \"FILLER:FILLER\"\n";
        has(".curlrc", curl, &["version 1.0", "version 1.1", "RC4-128"]);
        assert!(notes(".curlrc", curl)
            .iter()
            .any(|note| note.ends_with("certificateCheck=off")));
        has(
            ".wgetrc",
            "check_certificate = off\nsecure_protocol = SSLv3\npassword = FILLER\n",
            &["version 3.0"],
        );
        // Without the check anyone can answer in the place of the server.
        for (name, text, found) in [
            (".curlrc", "insecure\n", true),
            (".wgetrc", "check_certificate = off\n", true),
            (".wgetrc", "check_certificate = on\n", false),
            (".curlrc", "tlsv1.2\n", false),
        ] {
            let mut list = crate::model::Inventory::new(100);
            list.absorb(scan(name, text));
            crate::assess::assess(&mut list);
            let rules: Vec<&str> = list.findings.iter().map(|one| one.rule).collect();
            assert_eq!(
                rules.contains(&"weak/peer-not-checked"),
                found,
                "{text}: {rules:?}"
            );
        }
        // A choice that is left open is no version.
        assert!(scan("wgetrc", "secure_protocol = auto\n").assets.is_empty());
    }

    /// The header of a volume names its cipher, and the options for it are
    /// ignored then. The type and every value can stand twice: the last one
    /// counts.
    #[test]
    fn the_options_of_a_volume_count_only_without_a_header() {
        let of = |options: &str| {
            let text =
                format!("#old /dev/FILLER none plain,cipher=rc4\nx /dev/FILLER\tnone\t{options}\n");
            said(&scan("crypttab", &text))
        };
        let old = "cipher=des3_ede-cbc-plain,hash=sha1,size=192";
        let named = ["3DES-168-CBC", "SHA-1", "version "];
        for first in ["plain,", "swap,", "tmp=ext4,", "luks,plain,", ""] {
            let said = of(&format!("{first}{old}"));
            assert!(
                said.iter().zip(named).all(|(a, b)| a.starts_with(b)),
                "{first}: {said:?}"
            );
            assert!(!said.is_empty(), "{first}");
        }
        for first in [
            "luks",
            "plain,luks",
            "keyslot=1",
            "header=/x",
            "bitlk",
            "tcrypt",
            "tcrypt-veracrypt",
        ] {
            // The volume is an entry, without what its options name.
            let said = of(&format!("{first},{old}"));
            assert!(
                !said.iter().any(|a| a.contains("DES") || a.contains("SHA")),
                "{first}: {said:?}"
            );
            let text = format!("x /dev/FILLER none {first},{old}\n");
            let why =
                "container.optionsNotInEffect=cipher, hash, size: the header of the volume decides";
            assert!(
                notes("crypttab", &text).contains(&why.to_string()),
                "{first}"
            );
            let bare = format!("x /dev/FILLER none {first},discard\n");
            assert!(scan("crypttab", &bare).assets.is_empty(), "{first}");
        }
        let twice = of("plain,cipher=des-cbc-plain,size=64,cipher=aes-xts-plain64,size=512");
        assert!(twice.contains(&"AES-256-XTS".to_string()), "{twice:?}");
        assert!(!twice.contains(&"DES-CBC".to_string()), "{twice:?}");
        // Nothing encrypted, and a mode that is not known.
        let null = notes(
            "crypttab",
            "x /dev/FILLER none plain,cipher=cipher_null-ecb\n",
        );
        let why = "The volume is not encrypted: the cipher cipher_null encrypts nothing";
        assert!(null.contains(&format!("container.noEncryption={why}")));
        let wide = "x /dev/FILLER none plain,cipher=des3_ede-wide-plain\n";
        has("crypttab", wide, &["3DES"]);
        let wide = notes("crypttab", wide);
        assert!(wide
            .iter()
            .any(|note| note.starts_with("algorithm.notRecognised=")));
    }

    #[test]
    fn volumes_dial_up_and_apps_are_read() {
        has(
            "crypttab",
            "# x\nold /dev/FILLER /FILLER plain,cipher=des-cbc-plain,hash=ripemd160\n\
             two /dev/FILLER none cipher=aes-xts-plain64,size=512,hash=sha512\n",
            &["DES-CBC", "RIPEMD-160", "AES-256-XTS", "SHA-512"],
        );
        has(
            "ppp/options.pptpd",
            "name FILLER\nrequire-mschap-v2\nrequire-mppe-40\n",
            &["RC4-40", "MD4", "DES"],
        );
        has(
            "App/Info.plist",
            "<plist><dict><key>FILLER.example</key><dict>\n\
             <key>NSExceptionMinimumTLSVersion</key>\n<string>TLSv1.0</string>\n\
             <key>NSExceptionRequiresForwardSecrecy</key><false/></dict></dict></plist>",
            &["version 1.0"],
        );
        assert!(scan(
            "Info.plist",
            "<plist><dict><key>CFBundleName</key><string>x</string>"
        )
        .assets
        .is_empty());
        has(
            ".encfs6.xml",
            "<c>\n<cipherAlg class_id=\"1\">\n<name>ssl/aes</name>\n<major>3</major></cipherAlg>\n\
             <keySize>192</keySize>\n<encodedKeyData>FILLER</encodedKeyData>\n\
             <kdfIterations>500</kdfIterations></c>",
            &["AES-192"],
        );
        has(
            "app.ica",
            "[App]\nEncryptionLevelSession=EncRC5-128\nMinimumTLS=1.0\nClearPassword=FILLER\n",
            &["version 1.0", "RC5-128"],
        );
        has(
            "conf/httpd.conf",
            "<VirtualHost *:443>\nSSLEnable\nSSLProtocolDisable SSLv2\nSSLProtocolEnable SSLv3 TLSv10\n\
             SSLCipherSpec ALL -SSL_RSA_WITH_DES_CBC_SHA +SSL_RSA_WITH_RC4_128_MD5\n\
             KeyFile /FILLER/key.kdb\n</VirtualHost>\n",
            &["RC4-128", "version 3.0", "version 1.0"],
        );
        has(
            "listener.ora",
            "SSL_VERSION = 1.0\nSSL_CIPHER_SUITES = (SSL_RSA_WITH_RC4_128_MD5)\n",
            &["RC4-128", "version 1.0"],
        );
    }

    #[test]
    fn the_servers_say_their_versions_and_their_ciphers() {
        let ftp = "ssl_enable=YES\nssl_sslv2=YES\nssl_sslv3=YES\nssl_tlsv1=NO\n\
                   ssl_ciphers=DES-CBC3-SHA\nrsa_private_key_file=/FILLER\n";
        has(
            "vsftpd.conf",
            ftp,
            &["version 2.0", "version 3.0", "3DES-168-CBC"],
        );
        assert!(!said(&scan("vsftpd.conf", ftp)).contains(&"version 1.0".to_string()));
        // Switched off: one entry says so, with no version and no cipher.
        let off = scan(
            "vsftpd.conf",
            &ftp.replace("ssl_enable=YES", "ssl_enable=NO"),
        );
        assert_eq!((off.assets.len(), said(&off)), (1, Vec::new()));
        has(
            "proftpd.conf",
            "<IfModule mod_tls.c>\n TLSEngine on\n TLSProtocol SSLv3 TLSv1\n \
             TLSCipherSuite HIGH:RC4-MD5\n TLSRSACertificateKeyFile /FILLER\n</IfModule>\n",
            &["version 3.0", "version 1.0", "RC4-128"],
        );
        has(
            "squid.conf",
            "http_port 3128\nhttps_port 3129 tls-cert=/FILLER.pem options=NO_SSLv2,NO_TLSv1_1 \
             tls-min-version=1.0 cipher=DES-CBC3-SHA tls-dh=prime256v1:/FILLER\n\
             cache_peer FILLER parent 443 0 ssl sslversion=3 sslcipher=RC4-SHA login=FILLER\n",
            &["version 1.0", "version 3.0", "3DES-168-CBC", "RC4-128"],
        );
        has(
            "raddb/mods-enabled/eap",
            "eap {\n default_eap_type = md5\n tls-config tls-common {\n  \
             private_key_password = FILLER\n  tls_min_version = \"1.0\"\n  \
             tls_max_version = \"1.1\"\n  cipher_list = \"RC4-SHA\"\n  ecdh_curve = \"secp384r1\"\n }\n}\n",
            &["MD5", "version 1.0", "version 1.1", "RC4-128"],
        );
        has(
            "sip.conf",
            "[general]\ntlsenable=yes\ntlsclientmethod=sslv3\ntlscipher=RC4-SHA\nsecret=FILLER\n",
            &["version 3.0", "RC4-128"],
        );
        has(
            "pjsip.conf",
            "[transport]\ntype=transport\nmethod=tlsv1_1\ncipher=AES128-SHA,DES-CBC3-SHA\n\
             [phone]\ndtls_fingerprint=SHA-1\npassword=FILLER\n",
            &["version 1.1", "3DES-168-CBC", "SHA-1"],
        );
    }

    /// The versions of a file, what it says of them, and its weak ones.
    fn of_versions(name: &str, text: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
        let found = scan(name, text);
        let all = |property: &str| {
            let values = found
                .assets
                .iter()
                .filter_map(|a| a.properties.get(property));
            let mut all: Vec<String> = values.cloned().collect();
            all.dedup();
            all
        };
        (
            all("tls.versions"),
            all("tls.versions.note"),
            all("protocol.weakVersion"),
        )
    }

    #[test]
    fn freeradius_never_has_ssl_3_and_starts_where_its_release_does() {
        let eap = |lines: &str| {
            let text = format!("eap {{\n tls-config tls-common {{\n{lines} }}\n}}\n");
            of_versions("raddb/mods-available/eap", &text)
        };
        let (versions, note, weak) = eap("  disable_tlsv1 = yes\n");
        assert_eq!(versions, ["TLS 1.2"]);
        assert_eq!(weak, Vec::<String>::new());
        assert_eq!(note.len(), 1);
        assert!(note[0].starts_with(
            "also on, by release: TLS 1.1 with FreeRADIUS 3.0.21 and earlier; TLS 1.3 with some"
        ));
        // Commented out, switched off with `no`, and cut off half way.
        assert!(eap("#  disable_tlsv1 = yes\n").0.is_empty());
        assert!(eap("  disable_tlsv1 = no\n").0.is_empty());
        assert!(eap("  disable_tls").0.is_empty());
        // Without TLS 1.2 only the old releases start.
        let (versions, _, weak) = eap("  disable_tlsv1_2 = yes\n  disable_tlsv1 = yes\n");
        assert_eq!(versions, ["TLS 1.1"]);
        assert_eq!(weak, ["TLS 1.1 is enabled"]);
        // What the file names is as it was, and TLS 1.3 needs its own word.
        let (versions, note, _) = eap("  tls_min_version = \"1.1\"\n  tls_max_version = \"1.3\"\n");
        assert_eq!(
            (versions, note.len()),
            (vec!["TLS 1.1, TLS 1.2, TLS 1.3".to_string()], 0)
        );
        let (versions, note, weak) = eap("  tls_min_version = \"1.1\"\n");
        assert_eq!(versions, ["TLS 1.1, TLS 1.2"]);
        assert_eq!(weak, ["TLS 1.1 is enabled"]);
        assert!(note[0].contains("TLS 1.3 with some"));
        assert_eq!(eap("  tls_min_version = \"1.3\"\n").0, ["TLS 1.3"]);
        // Of two lines the first one counts.
        let (versions, _, weak) = eap("  tls_min_version = \"1.0\"\n  tls_min_version = \"1.2\"\n");
        assert_eq!(versions, ["TLS 1.0, TLS 1.1, TLS 1.2"]);
        assert_eq!(weak, ["TLS 1.0 is enabled", "TLS 1.1 is enabled"]);
        assert!(eap("  disable_tlsv1 = no\n  disable_tlsv1 = yes\n")
            .0
            .is_empty());
        let text = "tls {\n cipher_list = \"AES128-SHA\"\n cipher_list = \"RC4-SHA\"\n}\n";
        let found = scan("raddb/sites-enabled/tls", text);
        let all = |name: &str| -> Vec<String> {
            let values = found.assets.iter().filter_map(|a| a.properties.get(name));
            values.cloned().collect()
        };
        assert_eq!(all("tls.cipherList"), ["AES128-SHA"]);
        assert_eq!(
            all("tls.setting.notInEffect"),
            ["line 3 (cipher_list): line 2 sets it already, and the first one counts"]
        );
        // A section goes on behind another one inside it, also in a file that
        // is cut off.
        for end in [" }\n}\n", ""] {
            let text = format!(
                "eap {{ # x\n tls-config a {{\n  tls_max_version = \"1.2\"\n  cache {{\n   \
                 enable = yes\n  }}\n  tls_min_version = \"1.1\"\n{end}"
            );
            let (versions, note, _) = of_versions("raddb/mods-available/eap", &text);
            assert_eq!(
                (versions, note.len()),
                (vec!["TLS 1.1, TLS 1.2".to_string()], 0)
            );
        }
        // One reader takes the file, so that one setting is one entry.
        let text = "tls {\n tls_min_version = \"1.2\"\n tls_max_version = \"1.2\"\n}\n";
        assert_eq!(scan("raddb/sites-enabled/tls", text).assets.len(), 1);
    }

    #[test]
    fn sections_of_freeradius_are_read_to_a_certain_depth() {
        let of = |deep: usize| {
            let settings = " tls_min_version = \"1.2\"\n tls_max_version = \"1.2\"\n";
            let found = scan("raddb/mods-enabled/eap", &("a {\n".repeat(deep) + settings));
            (found.assets.len(), found.partly_read)
        };
        assert_eq!(of(super::RADIUS_DEEPEST), (1, false));
        assert_eq!(of(super::RADIUS_DEEPEST + 1), (0, true));
        assert_eq!(of(200_000), (0, true));
    }

    #[test]
    fn ibm_http_server_has_ssl_3_only_in_old_releases() {
        let (versions, note, weak) = of_versions(
            "httpd.conf",
            "SSLEnable\nSSLProtocolDisable TLSv10 TLSv11\n",
        );
        assert_eq!(versions, ["TLS 1.2, TLS 1.3"]);
        assert_eq!(weak, Vec::<String>::new());
        assert_eq!(note.len(), 1);
        assert!(note[0].contains("SSL 3.0 with IBM HTTP Server before 8.0.0.10, 8.5.5.4"));
        // Two words in quotes, and a line that goes on, are the same.
        for text in [
            "SSLProtocolDisable \"TLSv10\" tlsv11\n",
            "SSLProtocolDisable TLSv10 \\\n  TLSv11\n",
            "SSLProtocolDisable TLSv10\nSSLProtocolDisable TLSv11\n",
        ] {
            let found = of_versions("httpd.conf", text);
            assert_eq!(found.0, versions, "{text}");
            assert_eq!(found.1, note, "{text}");
        }
        // A comment goes on too.
        let text = "#SSLEnable \\\nSSLProtocolDisable TLSv10\n";
        assert!(scan("httpd.conf", text).assets.is_empty());
        // TLS 1.0 and 1.1 are off by themselves since 8.5.5.20 and 9.0.5.9.
        let (versions, note, weak) = of_versions("httpd.conf", "SSLProtocolDisable SSLv3 TLSv10\n");
        assert_eq!(versions, ["TLS 1.2, TLS 1.3"]);
        assert_eq!(weak, Vec::<String>::new());
        assert_eq!(
            note,
            ["also on, by release: TLS 1.1 with IBM HTTP Server before 8.5.5.20 and 9.0.5.9. The \
              file does not say which release reads it"]
        );
        // Switched on by name it counts.
        let (_, _, weak) = of_versions("httpd.conf", "SSLProtocolEnable SSLv3\n");
        assert_eq!(weak, ["SSL 3.0 is enabled"]);
        let note = "also on, by release: SSL 3.0 with IBM HTTP Server before 8.0.0.10, 8.5.5.4 \
                    and 9.0.0.0; TLS 1.0 with IBM HTTP Server before 8.5.5.20 and 9.0.5.9. The \
                    file does not say which release reads it";
        assert_eq!(
            of_versions(
                "httpd.conf",
                "SSLProtocolDisable SSLv2\nSSLProtocolEnable TLSv11\n"
            ),
            (
                vec!["TLS 1.1, TLS 1.2, TLS 1.3".to_string()],
                vec![note.to_string()],
                vec!["TLS 1.1 is enabled".to_string()]
            )
        );
        assert!(scan("httpd.conf", "#SSLProtocolDisable TLSv10\n")
            .assets
            .is_empty());
    }

    /// The entries for settings of a file of IBM HTTP Server: the version, the
    /// product, all versions with how that is known, and the suites.
    fn of_ibm(text: &str) -> Vec<String> {
        let found = scan("httpd.conf", text);
        let settings = found.assets.iter().filter_map(|asset| match &asset.kind {
            crate::model::AssetKind::Protocol(protocol) => Some((asset, protocol)),
            _ => None,
        });
        settings
            .map(|(asset, protocol)| {
                let said = |name: &str| asset.properties.get(name).cloned().unwrap_or_default();
                let suites: Vec<&str> = protocol
                    .cipher_suites
                    .iter()
                    .filter_map(|suite| suite.name.as_deref())
                    .collect();
                format!(
                    "{} of {}: {} ({}) {}",
                    protocol.version.as_deref().unwrap_or("open"),
                    said("tls.product"),
                    said("tls.versions"),
                    said("tls.versions.basis"),
                    suites.join(" ")
                )
                .trim_end()
                .to_string()
            })
            .collect()
    }

    /// "The SSLProtocolEnable directive allows you to enable individual SSL
    /// protocols" (IBM, `mod_ibm_ssl`): the others stay as they are.
    #[test]
    fn ibm_http_server_adds_a_version_and_leaves_the_others_as_they_are() {
        const ON: &str = "(turned on in this file)";
        const LEFT: &str = "(every version this file does not turn off)";
        for line in [
            "SSLProtocolEnable TLSv12",
            "sslprotocolenable \"tlsv12\"",
            "SSLProtocolEnable SERVER TLSv12",
            "SSLProtocolEnable \\\n TLSv12",
            "SSLProtocolDisable TLSv12\nSSLProtocolEnable TLSv12",
        ] {
            let said = of_ibm(&format!("SSLEnable\n{line}\n"));
            assert_eq!(
                said,
                [format!("1.2 of IBM HTTP Server: TLS 1.2 {ON}")],
                "{line}"
            );
            // So it is not said that TLS 1.3 is off.
            let mut list = crate::model::Inventory::new(100);
            list.absorb(scan("httpd.conf", &format!("{line}\n")));
            crate::assess::assess(&mut list);
            let mut findings = list.findings.iter();
            assert!(
                !findings.any(|one| one.rule == "quantum/tls13-left-out"),
                "{line}"
            );
        }
        assert_eq!(
            of_ibm("SSLProtocolEnable TLSv12\nSSLProtocolDisable TLSv12 TLSv10\n"),
            [format!("1.3 of IBM HTTP Server: TLS 1.3 {LEFT}")]
        );
        assert!(of_ibm("#SSLProtocolEnable TLSv10\nSSLProtocolEnable\n").is_empty());
        // A suite that the version cannot use is for one of the others.
        let gcm = "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        let cbc = "TLS_RSA_WITH_AES_128_CBC_SHA";
        assert_eq!(
            of_ibm(&format!(
                "SSLProtocolEnable TLSv11\nSSLCipherSpec ALL {cbc} {gcm}\n"
            )),
            [
                format!("1.1 of IBM HTTP Server: TLS 1.1 {ON} {cbc}"),
                format!("open of IBM HTTP Server: TLS 1.1 {ON} {cbc} {gcm}"),
            ]
        );
        assert_eq!(
            of_ibm(&format!("SSLProtocolEnable TLSv11\nSSLCipherSpec {cbc}\n")),
            [format!("1.1 of IBM HTTP Server: TLS 1.1 {ON} {cbc}")]
        );
        // The same where a version is turned off: DES is for TLS 1.0 and 1.1,
        // which the releases before 8.5.5.20 and 9.0.5.9 have by themselves.
        let des = "TLS_RSA_WITH_DES_CBC_SHA";
        assert_eq!(
            of_ibm(&format!(
                "SSLProtocolDisable TLSv12\nSSLCipherSpec ALL {des}\n"
            )),
            [
                format!("1.3 of IBM HTTP Server: TLS 1.3 {LEFT}"),
                format!("open of IBM HTTP Server: TLS 1.3 {LEFT} {des}"),
            ]
        );
        // None of them is left for a suite that needs TLS 1.2, and none at all
        // where the file turns the old ones off too.
        for text in [
            format!("SSLProtocolDisable TLSv12\nSSLCipherSpec ALL {gcm}\n"),
            format!("SSLProtocolDisable SSLv3 TLSv10 TLSv11 TLSv12\nSSLCipherSpec ALL {des}\n"),
        ] {
            assert_eq!(
                of_ibm(&text),
                [format!("1.3 of IBM HTTP Server: TLS 1.3 {LEFT}")],
                "{text}"
            );
        }
        // The connections to the servers behind it have versions of their own,
        // and TLS 1.3 is off there by itself.
        assert_eq!(
            of_ibm("SSLProtocolEnable PROXY TLSv10\nSSLProtocolDisable SERVER TLSv10\n"),
            [
                format!("1.2 of IBM HTTP Server: TLS 1.2, TLS 1.3 {LEFT}"),
                format!("1.3 of IBM HTTP Server: TLS 1.2, TLS 1.3 {LEFT}"),
                format!("1.0 of IBM HTTP Server (proxy connection): TLS 1.0 {ON}"),
            ]
        );
        assert_eq!(
            of_ibm("SSLProtocolDisable proxy TLSv10 TLSv11\n"),
            [format!(
                "1.2 of IBM HTTP Server (proxy connection): TLS 1.2 {LEFT}"
            )]
        );
        // A line without a word in front is for both.
        assert_eq!(
            of_ibm("SSLProtocolDisable TLSv10\nSSLProtocolEnable PROXY TLSv13\n"),
            [
                format!("1.2 of IBM HTTP Server: TLS 1.2, TLS 1.3 {LEFT}"),
                format!("1.3 of IBM HTTP Server: TLS 1.2, TLS 1.3 {LEFT}"),
                format!("1.2 of IBM HTTP Server (proxy connection): TLS 1.2, TLS 1.3 {LEFT}"),
                format!("1.3 of IBM HTTP Server (proxy connection): TLS 1.2, TLS 1.3 {LEFT}"),
            ]
        );
    }

    /// `xrdp_rdp_read_config` of xrdp: the section, the last line, the words in
    /// any case of their letters, and what counts for a word that is not known.
    #[test]
    fn xrdp_without_tls_has_the_encryption_of_rdp_itself() {
        let of = |text: &str| {
            let found = scan("xrdp.ini", text);
            let mut said: Vec<String> = Vec::new();
            for asset in &found.assets {
                if asset.spec().is_some() {
                    said.push(format!("{}@{:?}", asset.name, asset.occurrences[0].line));
                }
                for name in ["rdp.securityLayer", "protocol.noEncryption"] {
                    said.extend(asset.properties.get(name).cloned());
                }
            }
            said.sort();
            said
        };
        let nothing = Vec::<String>::new();
        let open = "xrdp encrypts nothing by itself";
        for (text, want) in [
            (
                "[Globals]\nsecurity_layer=rdp\ncrypt_level=high\n",
                vec!["RC4-128@Some(2)", "RDP"],
            ),
            (
                "[globals]\r\nSecurity_Layer = RDP\r\nCrypt_Level = Medium\r\n",
                vec!["RC4-40@Some(2)", "RDP"],
            ),
            (
                "[Globals]\ncrypt_level=fips\nsecurity_layer=negotiate\n",
                vec!["3DES@Some(3)", "negotiated"],
            ),
            (
                "[Globals]\nsecurity_layer=tls\nsecurity_layer=rdp\ncrypt_level=strong\n",
                vec!["RC4-128@Some(3)", "RDP"],
            ),
            // A remark behind a value is no part of it.
            (
                "[Globals]\nsecurity_layer=rdp ; old clients\ncrypt_level=medium# weak\n",
                vec!["RC4-40@Some(2)", "RDP"],
            ),
            // xrdp reads the first section of this name alone.
            (
                "[Globals]\nsecurity_layer=rdp\ncrypt_level=high\n[Xorg]\n[Globals]\nsecurity_layer=tls\n",
                vec!["RC4-128@Some(2)", "RDP"],
            ),
        ] {
            assert_eq!(of(text), want, "{text}");
        }
        for (text, layer, end) in [
            (
                "[Globals]\nsecurity_layer=rdp\ncrypt_level=none\n",
                "RDP",
                " with crypt_level=none",
            ),
            (
                "[Globals]\nsecurity_layer=rdp\n#crypt_level=high\n",
                "RDP",
                " where crypt_level is not set",
            ),
            (
                "[Globals]\nsecurity_layer=other\ncrypt_level=none\n",
                "negotiated",
                " with crypt_level=none, for a client that does not ask for TLS",
            ),
        ] {
            assert_eq!(
                of(text),
                [layer.to_string(), format!("{open}{end}")],
                "{text}"
            );
        }
        let low = of("[Globals]\nsecurity_layer=rdp\ncrypt_level=low\n");
        assert_eq!(low.len(), 3);
        assert_eq!(low[0], "RC4-40@Some(2)");
        assert!(low[2].contains("only what is sent to this computer"));
        for text in [
            "[Globals]\nsecurity_layer=tls\ncrypt_level=high\n",
            "[Globals]\nsecurity_layer=rdp\nsecurity_layer=tls\n",
            "[Globals]\nsecurity_layer=tls ; nothing else\ncrypt_level=low\n",
            "[Globals]\nsecurity_layer=tls#rdp\ncrypt_level=low\n",
            "[Globals]\n;security_layer=rdp\ncrypt_level=high\n",
            "[Xorg]\nsecurity_layer=rdp\n",
            "[Globals]\nsecurity_layer\n",
        ] {
            assert_eq!(of(text), nothing, "{text}");
        }
    }

    /// xrdp.ini(5) of `ssl_protocols`: "This parameter is effective only if
    /// security_layer is set to tls or negotiate."
    #[test]
    fn what_xrdp_says_of_tls_counts_only_where_it_uses_tls() {
        let of = |layer: &str| {
            let text = format!(
                "[Globals]\n{layer}\ncrypt_level=high\nssl_protocols=SSLv3, TLSv1.2\n\
                 tls_ciphers=DES-CBC3-SHA\n"
            );
            let found = crate::readers::network::scan("xrdp.ini", &text);
            let versions = found
                .assets
                .iter()
                .find_map(|a| a.properties.get("tls.versions").cloned());
            let void = found
                .assets
                .iter()
                .find_map(|a| a.properties.get("tls.setting.notInEffect").cloned());
            let old = found.assets.iter().any(|a| a.name.contains("3DES"));
            let missing = found.assets.iter().any(|a| {
                let source = a.properties.get("tls.cipherSuites.source");
                source.is_some_and(|said| said.starts_with("no setting"))
            });
            assert!(!missing, "{layer}: the file has the setting tls_ciphers");
            (versions, void, old)
        };
        let void = "line 4 (ssl_protocols): xrdp uses no TLS with rdp; \
                    line 5 (tls_ciphers): xrdp uses no TLS with rdp";
        assert_eq!(
            of("security_layer=rdp"),
            (None, Some(void.to_string()), false)
        );
        let text = "[Globals]\nssl_protocols=TLSv1.2 ; not TLSv1\n\
                    tls_ciphers=AES128-SHA ;DES-CBC3-SHA\n#tls_ciphers=RC4-SHA\n";
        let found = crate::readers::network::scan("xrdp.ini", text);
        let all = format!("{:?}", found.assets);
        assert!(all.contains("AES-128") && all.contains("TLS 1.2"));
        for remark in ["3DES", "RC4", "TLS 1.0", "DES-CBC3", "not TLSv1"] {
            assert!(!all.contains(remark), "{remark}");
        }
        // The last of two lines counts, and no other section.
        let text = "[Globals]\nssl_protocols=SSLv3\nTLS_Ciphers = RC4-SHA\nssl_protocols=TLSv1.2\n\
                    tls_ciphers=AES128-SHA\n[Xorg]\ntls_ciphers=DES-CBC3-SHA\n[Globals]\n\
                    ssl_protocols=TLSv1\n";
        let found = crate::readers::network::scan("xrdp.ini", text);
        let all = format!("{:?}", found.assets);
        for name in ["RC4", "3DES", "SSL 3.0", "TLS 1.0"] {
            assert!(!all.contains(name), "{name}");
        }
        let one = |name: &str| found.assets.iter().find(|a| a.name.contains(name)).unwrap();
        assert_eq!(one("AES-128").occurrences[0].line, Some(5));
        assert_eq!(one("TLS 1.2").properties["tls.versions"], "TLS 1.2");
        for layer in [
            "security_layer=negotiate",
            "security_layer=tls",
            "security_layer=rdp\nsecurity_layer=tls",
            ";security_layer=rdp",
        ] {
            let (versions, void, old) = of(layer);
            assert_eq!(versions.as_deref(), Some("SSL 3.0, TLS 1.2"), "{layer}");
            assert!(old, "{layer}");
            assert_eq!(void, None, "{layer}");
        }
    }

    /// Squid has no lowest version of its own in what it says of `options`.
    #[test]
    fn squid_keeps_every_version_that_is_not_switched_off() {
        let (versions, _, weak) = of_versions(
            "squid.conf",
            "https_port 3129 tls-cert=/FILLER options=NO_TLSv1\n",
        );
        assert_eq!(versions, ["SSL 3.0, TLS 1.1, TLS 1.2, TLS 1.3"]);
        assert_eq!(weak, ["SSL 3.0 is enabled", "TLS 1.1 is enabled"]);
    }

    /// The entries for settings of TLS, each with its line, and every group
    /// and finding about an old version with its line.
    fn entries(name: &str, text: &str) -> Vec<String> {
        let mut list = crate::model::Inventory::new(100);
        list.absorb(scan(name, text));
        crate::assess::assess(&mut list);
        let mut out = Vec::new();
        for asset in list.assets() {
            let lines: Vec<u32> = asset
                .occurrences
                .iter()
                .filter_map(|one| one.line)
                .collect();
            out.push(format!("{} {lines:?}", asset.name));
        }
        for one in &list.findings {
            if one.rule.starts_with("weak/protocol") {
                out.push(one.rule.to_string());
            }
        }
        out.sort();
        out
    }

    #[test]
    fn each_form_of_a_line_for_curl_is_reported_once() {
        for line in [
            "curves = \"X25519:P-256\"",
            "curves: X25519:P-256",
            "curves=X25519:P-256",
            "curves X25519:P-256",
            "--curves X25519:P-256",
            "--curves\t\"X25519:P-256\"",
            "--curves=X25519:P-256",
        ] {
            for name in [".curlrc", "home/_curlrc", ".config/curlrc", ".CURLRC"] {
                let file = name.rsplit('/').next().unwrap();
                let settings = format!("TLS settings: curl, {file} [2]");
                assert_eq!(
                    entries(name, &format!("# groups\n{line}\n")),
                    ["ECDHE-P-256 [2]", &settings, "x25519 [2]"],
                    "{name}: {line}"
                );
            }
        }
        // A comment, and a line that was cut off before its value.
        for text in ["#curves = X25519\n", "  # --curves X25519\n", "curv"] {
            assert!(entries(".curlrc", text).is_empty(), "{text}");
        }
        // Set twice: no line stands there a second time under another name.
        let twice = entries(".curlrc", "curves = X25519\ncurves = P-256\n");
        let settings = twice.iter().filter(|one| one.starts_with("TLS"));
        assert_eq!(settings.count(), 1, "{twice:?}");
        // In a file of another name the word is no option of curl.
        assert!(!entries("curl.txt", "curves = X25519\n")
            .iter()
            .any(|one| one.contains("curl,")));
        assert_eq!(
            entries(".wgetrc", "secure_protocol = TLSv1_1\n"),
            [
                "TLS 1.1 settings: wget, .wgetrc [1]",
                "TLS 1.2 settings: wget, .wgetrc [1]",
                "TLS 1.3 settings: wget, .wgetrc [1]",
                "weak/protocol-version"
            ]
        );
    }

    #[test]
    fn each_version_of_freeradius_is_reported_once() {
        let text = "eap {\n tls-config a {\n  # tls_min_version = \"1.0\"\n  \
                    tls_min_version = \"1.1\"\n  TLS_MAX_VERSION = 1.2\n }\n}\n";
        for name in [
            "raddb/mods-available/eap",
            "etc/freeradius/3.0/mods-enabled/inner-eap",
            "raddb/eap.conf",
            "eap",
            "raddb/sites-available/tls",
            "raddb/proxy.conf",
        ] {
            let file = name.rsplit('/').next().unwrap();
            let one = |version| format!("TLS {version} settings: FreeRADIUS, {file} [4]");
            assert_eq!(
                entries(name, text),
                [one("1.1"), one("1.2"), "weak/protocol-version".into()],
                "{name}"
            );
        }
        // Cut off in the value: the reader of FreeRADIUS does not take it.
        assert_eq!(
            entries(
                "raddb/sites-available/tls",
                "tls {\n tls_max_version = \"1.2"
            ),
            ["TLS 1.2 settings: TLS settings, tls [2]"]
        );
        // Set twice: neither line stands there under a second name.
        let twice = "tls {\n tls_max_version = \"1.1\"\n tls_max_version = \"1.2\"\n}\n";
        let said = entries("raddb/sites-available/tls", twice);
        let settings: Vec<_> = said
            .iter()
            .filter(|one| one.contains("settings:"))
            .collect();
        assert_eq!(settings.len(), 1, "{said:?}");
        assert!(settings[0].contains("FreeRADIUS, tls"), "{said:?}");
        // A value on the line below is taken by the general reader alone.
        let below = entries(
            "raddb/sites-available/tls",
            "tls {\n tls_max_version = \\\n  \"1.1\"\n}\n",
        );
        assert!(
            below
                .iter()
                .any(|one| one.contains(": TLS settings, tls [2]")),
            "{below:?}"
        );
        assert!(
            !below.iter().any(|one| one.contains("FreeRADIUS")),
            "{below:?}"
        );
    }

    #[test]
    fn a_file_of_another_product_with_a_name_of_freeradius_is_read() {
        for name in ["other/tls", "other/proxy.conf"] {
            let file = name.rsplit('/').next().unwrap();
            let one = |version| format!("TLS {version} settings: TLS settings, {file} [1]");
            assert_eq!(
                entries(name, "tls_min_version = \"1.1\"\n"),
                [
                    one("1.1"),
                    one("1.2"),
                    one("1.3"),
                    "weak/protocol-version".into()
                ]
            );
        }
        for name in [
            "nginx/conf.d/eap.conf",
            "srv/radius-portal/nginx/proxy.conf",
            "srv/proftpd-web/nginx/tls.conf",
        ] {
            let file = name.rsplit('/').next().unwrap();
            assert_eq!(
                entries(
                    name,
                    "server {\n listen 443 ssl;\n ssl_protocols TLSv1.1;\n}\n"
                ),
                [
                    format!("TLS 1.1 settings: nginx, {file} [3]"),
                    "weak/protocol-version".into()
                ],
                "{name}"
            );
        }
    }

    /// What is said of a file: each version and algorithm with its line, the
    /// lines that are not in effect, and the rules that it breaks. Findings
    /// about quantum computers are left out.
    fn answer(name: &str, text: &str) -> (Vec<String>, Vec<String>, Vec<&'static str>) {
        let found = scan(name, text);
        assert!(
            !found.partly_read && found.not_understood.is_none(),
            "{name}"
        );
        let mut said = Vec::new();
        let mut void = Vec::new();
        for asset in &found.assets {
            let what = match &asset.kind {
                AssetKind::Protocol(protocol) => protocol.version.clone().unwrap_or_default(),
                _ => asset.name.clone(),
            };
            let lines = asset.occurrences.iter().filter_map(|place| place.line);
            said.extend(lines.map(|line| format!("{what}@{line}")));
            void.extend(asset.properties.get("tls.setting.notInEffect").cloned());
        }
        let mut list = crate::model::Inventory::new(100);
        list.absorb(found);
        crate::assess::assess(&mut list);
        let mut rules: Vec<&str> = list.findings.iter().map(|one| one.rule).collect();
        rules.retain(|rule| rule.starts_with("weak/"));
        for list in [&mut said, &mut void] {
            list.sort();
            list.dedup();
        }
        rules.sort_unstable();
        rules.dedup();
        (said, void, rules)
    }

    const OLD: &str = "DES-CBC3-SHA";
    const GOOD: &str = "ECDHE-RSA-AES256-GCM-SHA384";

    /// A setting that is given twice, in both orders, and with one of the two
    /// lines as a comment: only the line that counts is in use.
    #[test]
    fn of_two_lines_for_one_setting_the_one_that_counts_is_in_use() {
        // The file, what stands in front, a line with the version, one with
        // the ciphers, what stands behind, the old and the good version, how
        // the two settings are named, and whether the first line counts.
        type Case = (
            &'static str,
            &'static str,
            fn(&str) -> String,
            fn(&str) -> String,
            &'static str,
            [&'static str; 2],
            [&'static str; 2],
            [bool; 2],
        );
        let cases: &[Case] = &[
            (
                ".curlrc",
                "",
                |v| v.to_string(),
                |c| format!("ciphers = \"{c}\""),
                "",
                ["tlsv1.0\ntls-max = 1.2", "tlsv1.2\ntls-max = 1.2"],
                ["lowest version", "ciphers"],
                [false; 2],
            ),
            (
                ".wgetrc",
                "",
                |v| format!("secure_protocol = {v}"),
                |c| format!("Ciphers = {c}"),
                "",
                ["TLSv1", "TLSv1_2"],
                ["secure_protocol", "ciphers"],
                [false; 2],
            ),
            (
                "etc/nrpe.cfg",
                "",
                |v| format!("ssl_version={v}"),
                |c| format!("ssl_cipher_list={c}"),
                "",
                ["TLSv1", "TLSv1.2"],
                ["ssl_version", "ssl_cipher_list"],
                [false; 2],
            ),
            (
                "raddb/mods-enabled/eap",
                "tls-config a { # one\n",
                |v| format!("tls_min_version = \"{v}\""),
                |c| format!("cipher_list = \"{c}\""),
                "tls_max_version = \"1.2\"\n}\n",
                ["1.0", "1.2"],
                ["tls_min_version", "cipher_list"],
                [true; 2],
            ),
            (
                "proftpd.conf",
                "TLSEngine on\n",
                |v| format!("TLSProtocol {v}"),
                |c| format!("TLSCipherSuite {c}"),
                "",
                ["TLSv1", "TLSv1.2"],
                ["TLSProtocol", "TLSCipherSuite"],
                [true, false],
            ),
        ];
        let old_version = "weak/protocol-version";
        for (name, front, version, ciphers, behind, versions, names, first) in cases {
            for turned in [false, true] {
                let [mut one, mut two] = [(versions[0], OLD), (versions[1], GOOD)];
                if turned {
                    std::mem::swap(&mut one, &mut two);
                }
                let both = |v: &str, c: &str| [version(v), ciphers(c)].join("\n") + "\n";
                let text = format!(
                    "{front}{}{}{behind}",
                    both(one.0, one.1),
                    both(two.0, two.1)
                );
                let (said, void, rules) = answer(name, &text);
                let is_old = |at: usize| first[at] != turned;
                assert_eq!(
                    rules.contains(&old_version),
                    is_old(0),
                    "{text}{said:?} {rules:?}"
                );
                let algorithm = said.iter().any(|one| one.starts_with("3DES-168-CBC@"));
                assert_eq!(algorithm, is_old(1), "{text}{said:?}");
                let aes = said.iter().any(|one| one.starts_with("AES-256-GCM@"));
                // TLS 1.0 alone has no suite with GCM.
                let has_gcm = said.iter().any(|one| one.starts_with("1.2@"));
                assert_eq!(aes, !is_old(1) && has_gcm, "{text}{said:?}");
                assert_eq!(rules.contains(&"weak/triple-des"), is_old(1), "{rules:?}");
                for at in [0, 1] {
                    let why = if first[at] {
                        "sets it already, and the first one counts"
                    } else {
                        "sets it again, and the last one counts"
                    };
                    let says = void.iter().all(|void| {
                        void.split(" | ").any(|one| {
                            one.contains(&format!("({})", names[at])) && one.ends_with(why)
                        })
                    });
                    assert!(says && !void.is_empty(), "{name}: {void:?}");
                }
                // The second pair of lines as a comment, or cut off.
                for rest in [
                    "",
                    &format!(
                        "#{}\n#{}\n",
                        version(two.0).replace('\n', "\n#"),
                        ciphers(two.1)
                    ),
                ] {
                    let text = format!("{front}{}{rest}{behind}", both(one.0, one.1));
                    let (said, void, rules) = answer(name, &text);
                    assert_eq!(void, Vec::<String>::new(), "{text}");
                    assert_eq!(rules.contains(&old_version), !turned, "{text}{said:?}");
                    assert_eq!(rules.contains(&"weak/triple-des"), !turned, "{text}");
                }
            }
        }
    }

    /// Every value of `cmd_spec_secure_protocol` in `init.c` of wget, and some
    /// that it refuses.
    #[test]
    fn a_version_of_wget_is_the_lowest_one_and_not_the_only_one() {
        let said = |text: &str| -> Vec<(String, Option<String>, Option<String>)> {
            let found = scan(".wgetrc", text);
            let of = |asset: &Asset, name: &str| asset.properties.get(name).cloned();
            let mut said: Vec<_> = found
                .assets
                .iter()
                .filter(|asset| asset.name.contains("wget"))
                .map(|asset| {
                    let name = asset.name.split(" settings").next().unwrap().to_string();
                    let other = of(asset, "tls.setting.secure_protocol");
                    (name, of(asset, "tls.versions.notRecognised"), other)
                })
                .collect();
            said.sort();
            said
        };
        let versions = |names: &[&str]| -> Vec<(String, Option<String>, Option<String>)> {
            names.iter().map(|n| (n.to_string(), None, None)).collect()
        };
        for (value, names) in [
            ("SSLv3", &["SSL 3.0"][..]),
            ("TLSv1", &["TLS 1.0", "TLS 1.1", "TLS 1.2", "TLS 1.3"]),
            ("tlsv1_1", &["TLS 1.1", "TLS 1.2", "TLS 1.3"]),
            ("TLSv1_2", &["TLS 1.2", "TLS 1.3"]),
            ("TLSv1_3", &["TLS 1.3"]),
            ("auto", &[]),
        ] {
            let text = format!("secure_protocol = {value}\n");
            assert_eq!(said(&text), versions(names), "{value}");
            assert!(said(&format!("# {text}")).is_empty(), "{value}");
        }
        let name = "TLS".to_string();
        let pfs = (name.clone(), None, Some("PFS".to_string()));
        assert_eq!(said("secure_protocol = pfs\n"), std::slice::from_ref(&pfs));
        assert_eq!(
            said("secure_protocol = SSLv3\nsecure_protocol = PFS\n"),
            [pfs]
        );
        // The last line leaves it to the library.
        assert_eq!(
            said("secure_protocol = SSLv3\nsecure_protocol = auto\n"),
            versions(&["TLS"])
        );
        for (value, shown) in [("TLSv1.2", "TLSv1.2"), ("any", "any"), ("", "(empty)")] {
            let text = format!("secure_protocol = SSLv3\nsecure_protocol = {value}\n");
            let refused = (name.clone(), Some(shown.to_string()), None);
            assert_eq!(said(&text), [refused], "{value}");
        }
    }

    #[test]
    fn the_exact_answer_names_the_line_that_counts_and_the_one_that_does_not() {
        let twice = "secure_protocol = SSLv3\nsecure_protocol = TLSv1_2\n";
        assert_eq!(
            answer(".wgetrc", twice),
            (
                vec!["1.2@2".to_string(), "1.3@2".to_string()],
                vec![
                    "line 1 (secure_protocol): line 2 sets it again, and the last one counts"
                        .to_string()
                ],
                vec![]
            )
        );
        let (said, _, rules) = answer(
            ".wgetrc",
            "secure_protocol = TLSv1_2\nsecure_protocol = SSLv3\n",
        );
        assert_eq!(
            (said, rules),
            (vec!["3.0@2".to_string()], vec!["weak/protocol-version"])
        );
        // The first line of FreeRADIUS counts, and it leaves TLS 1.0 on.
        let radius = "tls {\n tls_min_version = \"1.0\"\n tls_min_version = \"1.2\"\n tls_max_version = \"1.2\"\n}\n";
        assert_eq!(
            answer("raddb/mods-enabled/eap", radius),
            (
                vec![
                    "1.0@2".to_string(),
                    "1.1@2".to_string(),
                    "1.2@2".to_string()
                ],
                vec![
                    "line 3 (tls_min_version): line 2 sets it already, and the first one counts"
                        .to_string()
                ],
                vec!["weak/protocol-version"]
            )
        );
        // Curves: the last one of curl, the first one of ProFTPD.
        let has = |name: &str, text: &str, one: &str| {
            answer(name, text)
                .0
                .iter()
                .any(|said| said.starts_with(one))
        };
        let curl = "curves = X25519\ncurves = secp384r1\n";
        assert!(has(".curlrc", curl, "ECDHE-P-384@2") && !has(".curlrc", curl, "x25519@"));
        let ftp = "TLSEngine on\nTLSECDHCurve X25519\nTLSECDHCurve secp384r1\n";
        assert!(has("proftpd.conf", ftp, "x25519@2") && !has("proftpd.conf", ftp, "ECDHE-P-384@"));
    }

    /// The letters of curl count as they are written, alone and together.
    #[test]
    fn a_letter_of_curl_is_the_option_that_it_stands_for() {
        let unchecked = "weak/peer-not-checked";
        for text in [
            "-k",
            "-kL",
            "-sSk",
            "-Lk # x",
            "--insecure",
            "insecure",
            "\t-k",
        ] {
            assert_eq!(
                answer(".curlrc", &format!("{text}\n")).2,
                [unchecked],
                "{text}"
            );
        }
        // Another file of settings, a value behind a letter, a word that is
        // no option, and a comment.
        for text in [
            "-K other.rc",
            "-K=k",
            "-ok",
            "-sok",
            "-L",
            "-",
            "k",
            "K other.rc",
            "#-k",
            "-k\n--no-insecure",
        ] {
            let (said, _, rules) = answer(".curlrc", &format!("{text}\n"));
            assert_eq!((said, rules), (vec![], vec![]), "{text}");
        }
        assert_eq!(answer(".curlrc", "-1\n"), answer(".curlrc", "tlsv1\n"));
        // `-:` starts the next transfer behind an address.
        let next = "url = \"https://a.example\"\ntlsv1.2\n-:\ntlsv1.0\n";
        let (said, void, _) = answer(".curlrc", next);
        assert!(void.is_empty(), "{void:?}");
        assert!(said.contains(&"1.2@2".to_string()) && said.contains(&"1.0@4".to_string()));
    }

    /// curl passes over its options for SSL since 7.77.0.
    #[test]
    fn a_version_of_ssl_does_not_replace_one_of_tls_for_curl() {
        for (text, void) in [
            ("tlsv1.2\ntls-max 1.2\nsslv3\n", (3, 1)),
            ("--sslv3\n--tlsv1.2\n--tls-max 1.2\n", (1, 2)),
        ] {
            let (said, why, rules) = answer(".curlrc", text);
            assert_eq!((said, rules), (vec![format!("1.2@{}", void.1)], vec![]));
            assert!(
                why.len() == 1
                    && why[0].starts_with(&format!("line {} (sslv3)", void.0))
                    && why[0].contains(&format!("line {} counts", void.1)),
                "{why:?}"
            );
        }
        // Alone it is named, with the word that a curl of today passes it over.
        for text in ["sslv3\n", "-3\n", "#tlsv1.2\nsslv3\n"] {
            let (said, _, rules) = answer(".curlrc", text);
            assert_eq!(said.len(), 1, "{text}{said:?}");
            assert!(said[0].starts_with("3.0@"), "{said:?}");
            assert_eq!(rules, ["weak/protocol-version"]);
            let found = scan(".curlrc", text);
            let note = &found.assets[0].properties["tls.versions.note"];
            assert!(note.starts_with("curl 7.77.0"), "{note}");
        }
    }

    /// What wget calls its protocol is the lowest version.
    #[test]
    fn the_version_of_wget_is_the_lowest_one() {
        for (value, versions) in [
            ("TLSv1", &["1.0@1", "1.1@1", "1.2@1", "1.3@1"][..]),
            ("tlsv1_1", &["1.1@1", "1.2@1", "1.3@1"]),
            ("\"TLSv1_2\"", &["1.2@1", "1.3@1"]),
            ("TLSv1_3", &["1.3@1"]),
            ("SSLv3", &["3.0@1"]),
            ("auto", &[]),
        ] {
            let (mut said, _, _) = answer(".wgetrc", &format!("secure_protocol = {value}\n"));
            said.sort();
            assert_eq!(said, versions, "{value}");
        }
        // `openssl.c` calls `SSL_CTX_set_min_proto_version` in 1.19.3, and
        // not in 1.19.2.
        let note = |value: &str| {
            let found = scan(".wgetrc", &format!("secure_protocol = {value}\n"));
            let of = |asset: &Asset| asset.properties.get("tls.versions.note").cloned();
            found.assets.iter().find_map(of)
        };
        assert_eq!(
            note("TLSv1_2").as_deref(),
            Some(
                "this version and later ones; a wget before 1.19.3, or with a library before \
                 OpenSSL 1.1.0, takes this version alone unless it was built with GnuTLS"
            )
        );
        assert_eq!(note("TLSv1_3"), None);
    }

    /// A switch that a later line takes back is as if it was never there, and
    /// the other way round it is on.
    #[test]
    fn a_switch_that_is_taken_back_gives_no_finding() {
        let unchecked = "weak/peer-not-checked";
        let version = "weak/protocol-version";
        for (name, front, on, off, rule) in [
            (
                ".wgetrc",
                "",
                "check_certificate = off",
                "check_certificate = on",
                unchecked,
            ),
            (".curlrc", "", "insecure", "no-insecure", unchecked),
            (".curlrc", "", "-k", "--no-insecure", unchecked),
            (
                "vsftpd.conf",
                "ssl_enable=YES\nssl_tlsv1_2=YES\n",
                "ssl_tlsv1=YES",
                "ssl_tlsv1=NO",
                version,
            ),
        ] {
            let rules = |text: &str| answer(name, &format!("{front}{text}")).2;
            assert_eq!(
                rules(&format!("{on}\n{off}\n")),
                Vec::<&str>::new(),
                "{name}"
            );
            assert_eq!(rules(&format!("{off}\n{on}\n")), [rule], "{name}");
            assert_eq!(rules(&format!("{on}\n#{off}\n")), [rule], "{name}");
        }
        let ftp = "ssl_enable=YES\nssl_tlsv1=YES\nssl_tlsv1_2=YES\nssl_ciphers=DES-CBC3-SHA\n\
                   ssl_tlsv1=NO\nssl_ciphers=ECDHE-RSA-AES256-GCM-SHA384\n";
        let (said, void, rules) = answer("vsftpd.conf", ftp);
        assert!(said.contains(&"1.2@3".to_string()), "{said:?}");
        assert!(!said
            .iter()
            .any(|one| one.starts_with("1.0@") || one.starts_with("3DES")));
        assert_eq!(
            (void, rules),
            (
                vec![
                    "line 2 (ssl_tlsv1): line 5 sets it again, and the last one counts | \
                      line 4 (ssl_ciphers): line 6 sets it again, and the last one counts"
                        .to_string()
                ],
                vec![]
            )
        );
        // Of the switch itself the last line counts, too.
        let off = answer("vsftpd.conf", &format!("{ftp}ssl_enable=NO\n"));
        assert_eq!(off.0, ["@7"]);
    }

    /// Only lines of one scope replace each other.
    #[test]
    fn lines_of_another_section_or_server_replace_nothing() {
        let versions = |name: &str, text: &str| -> Vec<String> {
            let (mut said, void, _) = answer(name, text);
            assert_eq!(void, Vec::<String>::new(), "{text}");
            said.retain(|one| one.starts_with("1."));
            said
        };
        let radius = "tls-config a {\n tls_min_version = 1.2\n tls_max_version = 1.2\n}\n\
                      tls-config b {\n tls_min_version = 1.1\n tls_max_version = 1.1\n}\n";
        assert_eq!(
            versions("raddb/mods-enabled/eap", radius),
            ["1.1@6", "1.2@2"]
        );
        let ftp = "TLSEngine on\nTLSProtocol TLSv1.2\n<VirtualHost a>\nTLSEngine on\n\
                   TLSProtocol TLSv1.1\n</VirtualHost>\n";
        assert_eq!(versions("proftpd.conf", ftp), ["1.1@5", "1.2@2"]);
        let curl =
            "tlsv1.1\ntls-max 1.1\nurl = \"https://a.example\"\nnext\ntlsv1.2\ntls-max 1.2\n";
        assert_eq!(versions(".curlrc", curl), ["1.1@1", "1.2@5"]);
        // Without an address in front of it, `next` starts nothing.
        let one = answer(".curlrc", "insecure\nnext\nno-insecure\n");
        assert_eq!(one.0, Vec::<String>::new());
        let two = answer(".curlrc", "insecure\nurl = a.example\nnext\nno-insecure\n");
        assert_eq!(two.2, ["weak/peer-not-checked"]);
        // A setting goes on behind an inner section.
        let around = "tls {\n tls_min_version = 1.2\n verify {\n }\n tls_min_version = 1.0\n \
                      tls_max_version = 1.2\n}\n";
        assert_eq!(answer("raddb/mods-enabled/eap", around).0, ["1.2@2"]);
        let eap = "eap {\n default_eap_type = peap\n default_eap_type = md5\n ttls {\n  \
                   default_eap_type = mschapv2\n }\n}\n";
        let (said, _, _) = answer("raddb/mods-enabled/eap", eap);
        assert!(said.contains(&"MD4@5".to_string()) && !said.contains(&"MD5@3".to_string()));
    }

    /// `<Global>` stands behind the lines of each server, wherever it is
    /// written, and a line under a condition may hold or not.
    #[test]
    fn proftpd_reads_global_after_a_server_and_conditions_may_hold() {
        let said = |text: &str| {
            let mut said = answer("proftpd.conf", text).0;
            said.retain(|one| {
                one.starts_with("1.") || one.starts_with("3DES") || one.starts_with("AES")
            });
            said
        };
        let global = "<Global>\nTLSEngine on\nTLSProtocol TLSv1\nTLSCipherSuite ECDHE-RSA-AES256-GCM-SHA384\n</Global>\n";
        let own = "TLSProtocol TLSv1.2\nTLSCipherSuite DES-CBC3-SHA\n";
        assert_eq!(said(&format!("{global}{own}")), ["1.2@6", "AES-256-GCM@4"]);
        let host = format!("{global}<VirtualHost a>\n{own}</VirtualHost>\n");
        assert_eq!(said(&host), ["1.0@3", "1.2@7", "AES-256-GCM@4"]);
        // The suites of TLS 1.3 are a list of their own.
        let apart = "TLSEngine on\nTLSCipherSuite TLSv1.3 TLS_AES_256_GCM_SHA384\n\
                     TLSCipherSuite TLSv1.2 DES-CBC3-SHA\n";
        assert_eq!(said(apart), ["3DES-168-CBC@3", "AES-256-GCM@2"]);
        let maybe =
            "TLSEngine on\n<IfDefine OLD>\nTLSProtocol TLSv1.1\n</IfDefine>\nTLSProtocol TLSv1.2\n";
        assert_eq!(said(maybe), ["1.1@3", "1.2@3"]);
        let never =
            "TLSEngine on\nTLSProtocol TLSv1.2\n<IfDefine OLD>\nTLSProtocol TLSv1.1\n</IfDefine>\n";
        assert_eq!(said(never), ["1.2@2"]);
        // Of the switch the first line counts.
        assert_eq!(
            said("TLSEngine on\nTLSEngine off\nTLSProtocol TLSv1.1\n"),
            ["1.1@3"]
        );
        assert_eq!(
            answer(
                "proftpd.conf",
                "TLSEngine off\nTLSEngine on\nTLSProtocol TLSv1.1\n"
            )
            .0,
            ["@1"]
        );
    }

    #[test]
    fn many_lines_under_conditions_are_said_to_be_read_in_part() {
        let many =
            "TLSEngine on\n<IfDefine A>\n".to_string() + &"TLSProtocol TLSv1.2\n".repeat(200);
        assert!(scan("proftpd.conf", &many).partly_read);
    }

    /// `PeerOptions::parse` of Squid: the last value of an option counts.
    #[test]
    fn of_two_options_of_squid_the_last_one_counts() {
        let named = |text: &str| {
            let found = scan("squid.conf", text);
            let mut names: Vec<String> = found
                .assets
                .iter()
                .filter(|asset| asset.spec().is_some())
                .map(|asset| asset.name.clone())
                .collect();
            names.sort();
            let void = found
                .assets
                .iter()
                .find_map(|a| a.properties.get("tls.setting.notInEffect").cloned());
            (names.iter().any(|n| n.starts_with("RC4")), void)
        };
        let rc4 = "cipher=RC4-SHA";
        let aes = "cipher=AES128-SHA";
        for (text, weak, says) in [
            (format!("https_port 1 {rc4} {aes}\n"), false, true),
            (format!("https_port 1 {aes} tls-{rc4}\n"), true, true),
            (format!("https_port 1 {rc4} \\\n  {aes}\n"), false, true),
            (format!("https_port 1 {rc4}\n"), true, false),
            // Another port is another port, and a comment is none.
            (
                format!("https_port 1 {rc4}\nhttps_port 2 {aes}\n"),
                true,
                false,
            ),
            (format!("https_port 1 {aes} # {rc4}\n"), false, false),
            (
                format!("# https_port 1 {rc4} \\\nhttps_port 1 {aes}\n"),
                false,
                false,
            ),
            // All of these lines fill one set of options.
            (
                format!("tls_outgoing_options {rc4}\ntls_outgoing_options {aes}\n"),
                false,
                true,
            ),
            (
                format!("sslproxy_cipher RC4-SHA\ntls_outgoing_options {aes}\n"),
                false,
                true,
            ),
            (
                format!("tls_outgoing_options {rc4}\ntls_outgoing_options min-version=1.2\n"),
                true,
                false,
            ),
            (
                format!("tls_outgoing_options {rc4}\ntls_outgoing_options disable\n"),
                false,
                true,
            ),
        ] {
            let (has, void) = named(&text);
            assert_eq!(has, weak, "{text}");
            assert_eq!(void.is_some(), says, "{text}: {void:?}");
        }
        let versions = |text: &str| of_versions("squid.conf", text).0;
        let two = versions("https_port 1 tls-min-version=1.0 tls-min-version=1.2\n");
        assert_eq!(two, versions("https_port 1 tls-min-version=1.2\n"));
        // The options do not add up.
        let two = versions("https_port 1 options=NO_TLSv1 options=NO_SSLv3\n");
        assert_eq!(two, versions("https_port 1 options=NO_SSLv3\n"));
        let old = versions("https_port 1 version=4 tls-min-version=1.2\n");
        assert_eq!(old, versions("https_port 1 tls-min-version=1.2\n"));
    }

    #[test]
    fn what_ibm_http_server_switches_off_or_takes_back_is_not_in_use() {
        let named = |text: &str| {
            let found = scan("httpd.conf", text);
            let has = |family: Family| {
                found
                    .assets
                    .iter()
                    .filter_map(Asset::spec)
                    .any(|s| s.family == family)
            };
            let off = found
                .assets
                .iter()
                .any(|a| a.properties.contains_key("tls.switchedOff"));
            (has(Family::Rc4), has(Family::TripleDes), off)
        };
        let rc4 = "SSLCipherSpec SSL_RSA_WITH_RC4_128_MD5\n";
        let des = "SSLCipherSpec SSL_RSA_WITH_3DES_EDE_CBC_SHA\n";
        let host = |inside: &str| format!("<VirtualHost *:443>\n{inside}</VirtualHost>\n");
        for (text, expected) in [
            (host(&format!("SSLEnable\n{rc4}")), (true, false, false)),
            (host(&format!("SSLDisable\n{rc4}")), (false, false, true)),
            (host(&format!("{rc4}ssldisable\n")), (false, false, true)),
            (host(&format!("#SSLDisable\n{rc4}")), (true, false, false)),
            (host(&format!("SSLDisable\nSSLEnable\n{rc4}")), (true, false, false)),
            // The main server and a virtual host are two places.
            (format!("{}SSLDisable\n", host(&format!("SSLEnable\n{rc4}"))), (true, false, false)),
            (format!("{des}{}SSLDisable\n", host(&format!("SSLEnable\n{rc4}"))), (true, false, true)),
            // Each line adds to the list, and a minus takes away.
            (host(&format!("SSLEnable\n{rc4}{des}")), (true, true, false)),
            (host(&format!("SSLEnable\n{rc4}{des}SSLCipherSpec ALL -SSL_RSA_WITH_RC4_128_MD5\n")), (false, true, false)),
            (host(&format!("SSLEnable\n{rc4}SSLCipherSpec ALL NONE\n{des}")), (false, true, false)),
            (host("SSLEnable\nSSLCipherSpec TLSv12 +SSL_RSA_WITH_RC4_128_MD5\nSSLCipherSpec TLSv10 -SSL_RSA_WITH_RC4_128_MD5\n"), (true, false, false)),
            (host(&format!("SSLEnable\nSSLCipherSpec ALL -SSL_RSA_WITH_RC4_128_MD5\n{rc4}")), (true, false, false)),
        ] {
            assert_eq!(named(&text), expected, "{text}");
        }
        let cut = named("<VirtualHost *:443>\nSSLCipherSpec SSL_RSA_WITH_RC4_128_MD5\nSSLDisable");
        assert_eq!(cut, (false, false, true));
    }
}
