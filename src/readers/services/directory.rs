//! Settings of directory, name and mail servers: OpenLDAP, BIND, sendmail,
//! Exim and Cyrus IMAP.
//!
//! The names and their meaning are those of the manuals: slapd.conf(5),
//! slapd-config(5) and ldap.conf(5); the BIND 9 Administrator Reference
//! Manual; the Sendmail Installation and Operation Guide and `cf/README`; the
//! Exim specification; imapd.conf(5) of Cyrus.
use super::{
    braces::{self, Ends, Statement},
    document, lines,
    network::{self, Setting, DEFAULT, KEPT_AS_THEY_ARE},
    own_name, trim, Ctx,
};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::names;
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Family, Found, HashAlg, MaterialAsset, MaterialType,
    Occurrence, Protection, ProtocolType,
};
use crate::parse::pem::decode_base64;
use crate::readers::tlsconf::{Policy, Version};
use crate::readers::{dnssec, keys, libpolicy};
use std::borrow::Cow;
use std::collections::BTreeMap;

pub(in crate::readers) const ABOUT: &str = "OpenLDAP slapd.conf, ldap.conf and cn=config, BIND named.conf, rndc.conf, rndc.key and other TSIG keys, sendmail.cf and sendmail.mc, exim.conf and Cyrus imapd.conf: TLS, password hashing, DNSSEC policies and trust anchors";

const OPENLDAP: &str = "OpenLDAP";
const OPENLDAP_CLIENT: &str = "OpenLDAP (client)";
const BIND: &str = "BIND";
const SENDMAIL: &str = "sendmail (server)";
const SENDMAIL_CLIENT: &str = "sendmail (client)";
const EXIM: &str = "Exim";
const EXIM_CLIENT: &str = "Exim (client)";
const CYRUS: &str = "Cyrus IMAP";

/// The most transports of Exim that are told apart.
const MAX_PLACES: usize = 1_000;

/// What a setting for ciphers says when it holds no list.
const EXPANDED: &str = "the value is worked out when the program runs, and was not read";

pub(in crate::readers) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let path = rel.to_ascii_lowercase();
    let mut words: &[&str] = &[];
    let reader: fn(&str, &str, &mut Found) = match own_name(view.name()) {
        "slapd.conf" => slapd,
        "ldap.conf" | "ldaprc" | ".ldaprc" => ldap_client,
        "imapd.conf" => cyrus,
        "sendmail.cf" | "submit.cf" | "sendmail.mc" | "submit.mc" => sendmail,
        "exim.conf" | "exim4.conf" | "exim.configure" => exim,
        "rndc.key" | "rndc.conf" | "bind.keys" => bind,
        name if name.starts_with("named.") && name.contains(".conf") => bind,
        _ if document(view.ext()) || !crate::parse::looks_like_text(view.head()) => return Ok(()),
        name if name.ends_with(".mc") => {
            words = &["confcipher_list", "confserver_ssl_options"];
            sendmail
        }
        _ if view.ext() == "ldif" => {
            words = &["olctls", "olcpasswordhash"];
            config_ldif
        }
        // A part of the settings of Exim, as Debian divides them.
        _ if path.contains("exim") => {
            words = &["tls_require_ciphers", "openssl_options", "dkim_hash"];
            exim_part
        }
        // `tsig-keygen` and `nsupdate` leave the choice of a name, and
        // the DHCP server of the same maker writes its keys the same way.
        _ if matches!(
            view.ext(),
            "" | "conf" | "key" | "keys" | "tsig" | "local" | "inc" | "options" | "include"
        ) =>
        {
            words = &["hmac-"];
            tsig_keys
        }
        _ => return Ok(()),
    };
    let text = if words.is_empty() {
        network::text(view, cx, words, out)?
    } else {
        super::text(view, cx, words, out)?
    };
    if let Some(text) = text {
        reader(text, &rel, out);
    }
    Ok(())
}

/// The name of a setting and its value, divided by white space.
fn spaced(line: &str) -> Option<(&str, &str)> {
    let (name, value) = line.split_once(|c: char| c.is_ascii_whitespace())?;
    (!line.starts_with('#')).then_some((name, trim(value)))
}

/// Whether a value for ciphers is a priority text of GnuTLS and no list of
/// OpenSSL. Debian builds OpenLDAP and Exim with GnuTLS.
pub(in crate::readers) fn is_priority(value: &str) -> bool {
    let words = [
        "NORMAL",
        "SECURE",
        "SECURE128",
        "SECURE192",
        "SECURE256",
        "SUITEB128",
        "SUITEB192",
        "PERFORMANCE",
        "PFS",
        "LEGACY",
        "NONE",
    ];
    value.starts_with('@')
        || value.split([':', ',']).any(|item| {
            let item = item.trim().trim_start_matches(['+', '-', '!']);
            item.starts_with("VERS-") || words.contains(&item)
        })
}

/// A priority text of GnuTLS (the GnuTLS manual, "Priority strings"). What
/// its first word stands for is the library's choice: only what the text adds
/// by name is read, and the versions when it lists them all.
pub(in crate::readers) fn priority(policy: &mut Policy, line: u32, value: &str) {
    policy.note("tls.priority", value);
    policy.note(
        "tls.cipherSuites.source",
        "chosen by GnuTLS from the words of the priority text",
    );
    let mut lists_versions = false;
    let mut off: Vec<&str> = Vec::new();
    for item in value.split([':', ',']).map(str::trim) {
        if item == "NONE" {
            lists_versions = true;
        }
        let (adds, name) = match item.chars().next() {
            Some('+') => (true, item.get(1..).unwrap_or("")),
            Some('-' | '!') => (false, item.get(1..).unwrap_or("")),
            _ => continue,
        };
        if let Some(version) = name.strip_prefix("VERS-") {
            let all = version.ends_with("ALL");
            match (adds, Version::parse(version)) {
                (false, _) if all => lists_versions = true,
                (true, Some(version)) if lists_versions => policy.version(version),
                (true, Some(version)) => policy.also(version),
                (false, Some(version)) => off.push(version.label()),
                _ => {}
            }
            continue;
        }
        if !adds {
            continue;
        }
        if let Some(group) = name
            .strip_prefix("GROUP-")
            .or_else(|| name.strip_prefix("CURVE-"))
        {
            if group != "ALL" {
                policy.groups(line, group);
            }
        } else if let Some(spec) = libpolicy::key_exchange(name) {
            policy.uses(line, "keyExchange", spec);
        } else if let Some(spec) = libpolicy::mac(name) {
            policy.uses(line, "mac", spec);
        } else if let Some(spec) = names::parse(name).filter(|_| name.contains('-')) {
            policy.uses(line, "encryption", spec);
        }
    }
    if !off.is_empty() {
        policy.note("tls.versions.off", off.join(", "));
    }
}

/// A setting for the ciphers of TLS 1.2 and earlier, for a program that may
/// be built with OpenSSL or with GnuTLS.
pub(super) fn ciphers(policy: &mut Policy, line: u32, value: &str) {
    if value.is_empty() {
        return;
    }
    if value.contains('$') {
        policy.note("tls.cipherList.notRecognised", EXPANDED);
    } else if is_priority(value) {
        priority(policy, line, value);
    } else {
        policy.cipher_list(line, value);
    }
}

/// `TLSProtocolMin 3.1`: the number that the protocol itself writes, 3.0 for
/// SSL 3.0 and 3.1 for TLS 1.0 (slapd.conf(5)). The part behind the point may
/// be left out.
fn lowest(policy: &mut Policy, value: &str) {
    let version = match value {
        "2" | "2.0" => Version::Ssl2,
        "3" | "3.0" => Version::Ssl3,
        "3.1" => Version::Tls10,
        "3.2" => Version::Tls11,
        "3.3" => Version::Tls12,
        "3.4" => Version::Tls13,
        _ => {
            policy.note(
                "tls.minVersion.notRecognised",
                "unrecognised or incomplete setting",
            );
            return;
        }
    };
    policy.at_least(version);
}

/// The schemes for passwords that OpenLDAP names in braces, one or several.
/// The server keeps a password once for each of them (`passwd_extop` in
/// `passwd.c`).
fn password_schemes(line: u32, value: &str, rel: &str, out: &mut Found) {
    let mut s = Setting::new("OpenLDAP password hashing", ProtocolType::Other, line);
    let once = |hash: HashAlg| (hash.spec(), true);
    // What is said of them together, the worst first.
    let (mut in_clear, mut by_crypt, mut hashed) = (false, false, false);
    for word in value.split_ascii_whitespace().map(trim) {
        let name = word
            .strip_prefix('{')
            .and_then(|w| w.strip_suffix('}'))
            .unwrap_or(word)
            .to_ascii_uppercase();
        let (spec, one_pass) = match name.as_str() {
            "SSHA" | "SHA" => once(HashAlg::Sha1),
            "MD5" | "SMD5" => once(HashAlg::Md5),
            "SSHA256" | "SHA256" => once(HashAlg::Sha256),
            "SSHA384" | "SHA384" => once(HashAlg::Sha384),
            "SSHA512" | "SHA512" => once(HashAlg::Sha512),
            "ARGON2" => (AlgorithmSpec::new(Family::Argon2), false),
            "PBKDF2" | "PBKDF2-SHA1" => (
                AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha1),
                false,
            ),
            "PBKDF2-SHA256" => (
                AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha256),
                false,
            ),
            "PBKDF2-SHA512" => (
                AlgorithmSpec::new(Family::Pbkdf2).with_digest(HashAlg::Sha512),
                false,
            ),
            // The scheme behind it is the choice of crypt(3), and of
            // `password-crypt-salt-format`.
            "CRYPT" => {
                by_crypt = true;
                continue;
            }
            "CLEARTEXT" => {
                in_clear = true;
                continue;
            }
            _ => {
                s.unknown("passwordHash.scheme.notRecognised");
                continue;
            }
        };
        if one_pass {
            s.note("passwordHash.lowestCost", "1");
        }
        hashed = true;
        s.algorithm(line, "passwordHash", spec);
    }
    let said = [
        (in_clear, KEPT_AS_THEY_ARE),
        (by_crypt, "crypt: the C library decides"),
        (hashed, "configured"),
    ];
    let said: Vec<&str> = said
        .iter()
        .filter_map(|(holds, words)| holds.then_some(*words))
        .collect();
    if !said.is_empty() {
        s.note("passwordHash.scheme", said.join("; "));
    }
    s.emit(rel, out);
}

/// The settings of OpenLDAP whose name begins with one of `names` (in lower
/// case), each on one line and with the number of its first one. A line that
/// begins with a blank goes on with the one above it, also with a comment. In
/// `slapd.conf` a backslash at the end takes in the next line (`fp_getline` in
/// `config.c`), and in LDIF the blank is no part of the value (RFC 2849). A
/// value in base64 is left out: it may be a key.
fn unfolded(text: &str, ldif: bool, names: &[&str]) -> Vec<(u32, String)> {
    let mut found: Vec<(u32, String)> = Vec::new();
    // Whether the line above is one of these settings, whether there is
    // anything in it, and whether it ends with a backslash.
    let (mut open, mut above, mut takes_next) = (false, false, false);
    for (n, line) in (1u32..).zip(text.lines()) {
        let goes_on = above && (takes_next || line.starts_with([' ', '\t']));
        above = goes_on || !line.trim().is_empty();
        takes_next = !ldif && line.ends_with('\\') && !line.ends_with("\\\\");
        let mut part = line;
        if goes_on {
            if ldif {
                part = line.get(1..).unwrap_or("");
            }
        } else {
            let is_its_name = |name: &&str| {
                let start = line.trim_start().get(..name.len());
                start.is_some_and(|start| start.eq_ignore_ascii_case(name))
            };
            open = names.iter().any(is_its_name);
            if open {
                found.push((n, String::new()));
            }
        }
        let Some((_, whole)) = found.last_mut().filter(|_| open) else {
            continue;
        };
        if ldif && !goes_on {
            if let Some((name, _)) = line.split_once(':').filter(|(_, v)| v.starts_with(':')) {
                whole.push_str(name);
                whole.push_str("::");
                open = false;
                continue;
            }
        }
        whole.push_str(part);
        if takes_next {
            whole.pop();
        }
    }
    found
}

/// The settings of OpenLDAP for TLS. Of two lines for one setting the last one
/// counts (`ldap_pvt_tls_set_option` in `tls2.c`).
#[derive(Default)]
struct TlsLines {
    /// The line and the value of each setting, by its name in lower case
    set: BTreeMap<String, (u32, String)>,
    /// The lines that do not count
    again: Vec<String>,
}

impl TlsLines {
    fn take(&mut self, line: u32, name: &str, value: &str) {
        let set = (line, value.to_string());
        let before = self.set.insert(name.to_string(), set);
        if let Some((before, _)) = before.filter(|_| self.again.len() < 12) {
            self.again.push(format!(
                "line {before} ({name}): line {line} sets it again, and the last one counts"
            ));
        }
    }

    fn emit(self, product: &'static str, rel: &str, out: &mut Found) {
        let mut set: Vec<_> = self.set.into_iter().collect();
        set.sort_by_key(|(_, (line, _))| *line);
        let Some((_, (first, _))) = set.first() else {
            return;
        };
        let mut policy = Policy::new(product, "", *first);
        for (name, (line, value)) in &set {
            match name.as_str() {
                "tlsciphersuite" | "tls_cipher_suite" | "tls_ciphers" => {
                    ciphers(&mut policy, *line, value);
                }
                "tlsprotocolmin" | "tls_protocol_min" => lowest(&mut policy, value),
                "tlsecname" | "tls_ecname" => policy.groups(*line, value),
                _ => {}
            }
        }
        for line in self.again {
            policy.not_counted(line);
        }
        policy.emit(rel, out);
    }
}

/// `slapd.conf`, the settings of the directory server.
fn slapd(text: &str, rel: &str, out: &mut Found) {
    let mut tls = TlsLines::default();
    let mut hashing = false;
    for (n, line) in unfolded(text, false, &["password-hash", "tls"]) {
        let line = line.trim();
        let (name, value) = spaced(line).unwrap_or((line, ""));
        let name = name.to_ascii_lowercase();
        hashing |= name == "password-hash";
        if value.is_empty() {
            // It has no meaning without a value: the file may be cut off here.
            out.partly_read = true;
        } else if name == "password-hash" {
            password_schemes(n, value, rel, out);
        } else if of_the_server(&name) {
            tls.take(n, &name, value);
        }
    }
    tls.emit(OPENLDAP, rel, out);
    if !hashing {
        let mut s = Setting::new("OpenLDAP password hashing", ProtocolType::Other, 1);
        s.note("passwordHash.scheme", DEFAULT);
        s.emit(rel, out);
    }
}

/// Whether a name in lower case is a setting for TLS of the directory server.
fn of_the_server(name: &str) -> bool {
    matches!(
        name,
        "tlsciphersuite"
            | "tlsprotocolmin"
            | "tlsecname"
            | "tlsdhparamfile"
            | "tlscertificatefile"
            | "tlscertificatekeyfile"
            | "tlscacertificatefile"
            | "tlscacertificatepath"
    )
}

/// `cn=config`: the same settings as attributes of LDIF.
fn config_ldif(text: &str, rel: &str, out: &mut Found) {
    let mut tls = TlsLines::default();
    for (n, line) in unfolded(text, true, &["olctls", "olcpasswordhash"]) {
        let (name, value) = line.split_once(':').unwrap_or((&line, ""));
        let name = name.trim_start().to_ascii_lowercase();
        let name = name.strip_prefix("olc").unwrap_or(&name);
        let value = value.trim();
        // `name:: value` holds the value in base64, and a name without a value
        // may be the place where the file is cut off.
        if value.is_empty() || value.starts_with(':') {
            out.partly_read = true;
        } else if name == "passwordhash" {
            password_schemes(n, value, rel, out);
        } else if of_the_server(name) {
            tls.take(n, name, value);
        }
    }
    tls.emit(OPENLDAP, rel, out);
}

/// `ldap.conf`: what the programs that ask a directory server set. The file
/// of the same name of `nss_ldap` and `pam_ldap` has `tls_ciphers`.
fn ldap_client(text: &str, rel: &str, out: &mut Found) {
    let mut tls = TlsLines::default();
    for (n, line) in lines(text) {
        let Some((name, value)) = spaced(line) else {
            continue;
        };
        let name = name.to_ascii_lowercase();
        if matches!(
            name.as_str(),
            "tls_cipher_suite" | "tls_ciphers" | "tls_protocol_min" | "tls_ecname"
        ) {
            tls.take(n, &name, value);
        }
    }
    tls.emit(OPENLDAP_CLIENT, rel, out);
}

/// `imapd.conf` of Cyrus. A setting may have the name of a service in front
/// (`imaps_tls_ciphers`), for that service alone.
fn cyrus(text: &str, rel: &str, out: &mut Found) {
    const SETTINGS: [&str; 6] = [
        "tls_ciphers",
        "tls_cipher_list",
        "tls_versions",
        "tls_eccurve",
        "tls_server_cert",
        "tls_cert_file",
    ];
    let mut all: Vec<(String, Policy, bool)> = Vec::new();
    for (n, line) in lines(text) {
        let Some((name, value)) = line
            .split_once(':')
            .filter(|_| !line.starts_with('#'))
            .map(|(name, value)| (name.trim().to_ascii_lowercase(), trim(value)))
        else {
            continue;
        };
        let Some((service, setting)) = SETTINGS
            .iter()
            .find_map(|own| name.strip_suffix(own).map(|service| (service, *own)))
            .filter(|(service, _)| service.is_empty() || service.ends_with('_'))
        else {
            continue;
        };
        let at = match all.iter().position(|(own, ..)| own == service) {
            Some(at) => at,
            None if all.len() >= 64 => {
                out.partly_read = true;
                break;
            }
            None => {
                let place = if service.is_empty() {
                    String::new()
                } else {
                    format!("one service, line {n}")
                };
                all.push((service.to_string(), Policy::new(CYRUS, &place, n), true));
                all.len() - 1
            }
        };
        let Some((_, policy, used)) = all.get_mut(at) else {
            continue;
        };
        match setting {
            "tls_versions" => {
                for word in value.split_ascii_whitespace() {
                    match Version::parse(word) {
                        Some(version) => policy.version(version),
                        None => policy.note(
                            "tls.versions.notRecognised",
                            "unrecognised or incomplete setting",
                        ),
                    }
                }
            }
            "tls_eccurve" => policy.groups(n, value),
            "tls_server_cert" | "tls_cert_file" => *used = !value.eq_ignore_ascii_case("disabled"),
            _ => ciphers(policy, n, value),
        }
    }
    for (_, policy, _) in all.iter().filter(|(.., used)| *used) {
        policy.emit(rel, out);
    }
}

/// The version of SSL or TLS that an option of OpenSSL turns off:
/// `SSL_OP_NO_SSLv3`, or `no_sslv3` as Exim writes it.
fn turned_off(option: &str) -> Option<Version> {
    let lower = option.to_ascii_lowercase();
    Some(match lower.strip_prefix("ssl_op_").unwrap_or(&lower) {
        "no_sslv2" => Version::Ssl2,
        "no_sslv3" => Version::Ssl3,
        "no_tlsv1" => Version::Tls10,
        "no_tlsv1_1" => Version::Tls11,
        "no_tlsv1_2" => Version::Tls12,
        "no_tlsv1_3" => Version::Tls13,
        _ => return None,
    })
}

/// A list of options of OpenSSL: a name turns an option on, one behind a
/// minus sign turns it off. `off` holds the versions that are off before.
fn options(policy: &mut Policy, value: &str, off: &[Version]) {
    let mut off: Vec<Version> = off.to_vec();
    let mut names_one = false;
    for word in value.split(|c: char| c.is_ascii_whitespace() || c == ',') {
        let clears = word.starts_with('-');
        let word = word.trim_start_matches(['+', '-']);
        if word.starts_with(|c: char| c.is_ascii_digit()) {
            policy.note(
                "tls.options.notRecognised",
                "an option is given by its number, and was not read",
            );
        }
        let Some(version) = turned_off(word) else {
            continue;
        };
        names_one = true;
        off.retain(|v| *v != version);
        if !clears {
            off.push(version);
        }
    }
    if names_one {
        // SSL 2.0 counts only where a file turns it on by name.
        if off.is_empty() {
            policy.also(Version::Ssl2);
        }
        for version in off {
            policy.without(version);
        }
    }
}

/// The name and value of a setting in `sendmail.mc`:
/// ``define(`confCIPHER_LIST', `HIGH:!aNULL')dnl``.
fn defined(line: &str) -> Option<(&str, &str)> {
    let inside = line.strip_prefix("define(")?.trim_start();
    let (name, rest) = inside.strip_prefix('`')?.split_once('\'')?;
    let value = rest.trim_start().strip_prefix(',')?.trim_start();
    let (value, _) = value
        .strip_prefix('`')
        .and_then(|value| value.split_once('\''))
        .or_else(|| value.split_once(')'))?;
    Some((name.trim(), value.trim()))
}

/// `sendmail.cf`, and the `sendmail.mc` that it is made from.
fn sendmail(text: &str, rel: &str, out: &mut Found) {
    let mut set: Vec<(&str, u32, &str)> = Vec::new();
    for (n, line) in lines(text) {
        let setting = defined(line).or_else(|| {
            let (name, value) = line.strip_prefix("O ")?.split_once('=')?;
            Some((name.trim(), value.trim()))
        });
        let Some((name, value)) = setting else {
            continue;
        };
        let name = match name {
            "confCIPHER_LIST" => "CipherList",
            "confSERVER_SSL_OPTIONS" => "ServerSSLOptions",
            "confCLIENT_SSL_OPTIONS" => "ClientSSLOptions",
            "confDH_PARAMETERS" => "DHParameters",
            "confCERT_FINGERPRINT_ALGORITHM" => "CertFingerprintAlgorithm",
            "confSERVER_CERT" => "ServerCertFile",
            "confCLIENT_CERT" => "ClientCertFile",
            "CipherList"
            | "ServerSSLOptions"
            | "ClientSSLOptions"
            | "DHParameters"
            | "CertFingerprintAlgorithm"
            | "ServerCertFile"
            | "ClientCertFile" => name,
            _ => continue,
        };
        // The last one of a name counts.
        set.retain(|(own, ..)| *own != name);
        if !value.is_empty() {
            set.push((name, n, value));
        }
    }
    let of = |name: &str| {
        set.iter()
            .find(|(own, ..)| *own == name)
            .map(|(_, n, value)| (*n, *value))
    };
    for (product, options_name, certificate, own) in [
        (SENDMAIL, "ServerSSLOptions", "ServerCertFile", true),
        (SENDMAIL_CLIENT, "ClientSSLOptions", "ClientCertFile", false),
    ] {
        let names = [
            options_name,
            certificate,
            "CipherList",
            "DHParameters",
            "CertFingerprintAlgorithm",
        ];
        // The client uses TLS without a setting for it. So it is said for the
        // settings of a running sendmail, and for the server only with one.
        let shared = if own { names.len() } else { 2 };
        let first = names
            .iter()
            .take(shared)
            .filter_map(|name| of(name).map(|(n, _)| n))
            .min();
        let running = !own && set.is_empty() && !rel.ends_with(".mc");
        let Some(line) = first.or_else(|| running.then_some(1)) else {
            continue;
        };
        let mut policy = Policy::new(product, "", line);
        if let Some((n, value)) = of("CipherList") {
            ciphers(&mut policy, n, value);
        }
        if let Some((_, value)) = of(options_name) {
            options(&mut policy, value, &[]);
        }
        if let Some((n, value)) = of("DHParameters").filter(|_| own) {
            // The first character counts: 5 stands for a prime of 512 bits,
            // 1 for one of 1024, 2 and `i` for one of 2048.
            let bits = match value.chars().next() {
                Some('5') => Some(512),
                Some('1') => Some(1024),
                Some('2' | 'i') => Some(2048),
                _ => None,
            };
            if let Some(bits) = bits {
                let spec = AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
                policy.uses(n, "keyExchange", spec);
            }
        }
        if let Some((n, value)) = of("CertFingerprintAlgorithm") {
            match network::digest(&value.to_ascii_lowercase()) {
                Some(hash) => policy.uses(n, "digest", hash.spec()),
                None => policy.note(
                    "tls.fingerprint.notRecognised",
                    "unrecognised or incomplete setting",
                ),
            }
        }
        policy.emit(rel, out);
    }
}

/// The lines of a file of Exim, with a line that ends in a backslash joined
/// to the next one. Each keeps the number of its first line.
fn joined(text: &str) -> Vec<(u32, Cow<'_, str>)> {
    let mut all: Vec<(u32, Cow<'_, str>)> = Vec::new();
    let mut open = false;
    for (n, line) in lines(text) {
        let goes_on = line.ends_with('\\');
        let part = line.trim_end_matches('\\').trim_end();
        match all.last_mut().filter(|_| open) {
            // A comment between the parts is passed over.
            Some(_) if line.starts_with('#') => continue,
            Some((_, whole)) => whole.to_mut().push_str(part),
            None => all.push((n, Cow::Borrowed(part))),
        }
        open = goes_on;
    }
    all
}

/// The whole settings of Exim: without a line for it, Exim offers TLS and
/// uses it as a client.
fn exim(text: &str, rel: &str, out: &mut Found) {
    exim_settings(text, rel, true, out);
}

/// One of several files with the settings of Exim.
fn exim_part(text: &str, rel: &str, out: &mut Found) {
    exim_settings(text, rel, false, out);
}

fn exim_settings(text: &str, rel: &str, whole: bool, out: &mut Found) {
    // The settings of the server, then those of each transport.
    let mut policies = vec![(Policy::new(EXIM, "", 0), whole)];
    let mut transports = rel.contains("transport");
    if transports {
        policies.push((Policy::new(EXIM_CLIENT, "", 0), false));
    }
    let mut offered = true;
    for (n, line) in joined(text) {
        let line = line.as_ref();
        if let Some(section) = line.strip_prefix("begin ") {
            transports = section.trim() == "transports";
            continue;
        }
        if transports && line.ends_with(':') && !line.contains('=') {
            if policies.len() >= MAX_PLACES {
                out.partly_read = true;
                break;
            }
            let place = format!("a transport, line {n}");
            policies.push((Policy::new(EXIM_CLIENT, &place, 0), false));
            continue;
        }
        let Some((name, value)) = line
            .split_once('=')
            .filter(|_| !line.starts_with('#'))
            .map(|(name, value)| (name.trim(), trim(value)))
        else {
            continue;
        };
        let Some((policy, used)) = policies.last_mut() else {
            return;
        };
        match name {
            "tls_advertise_hosts" => {
                offered = !value.is_empty();
                continue;
            }
            "tls_require_ciphers" => ciphers(policy, n, value),
            // By default the two versions of SSL are off (the Exim
            // specification, "openssl_options").
            "openssl_options" if !value.contains('$') => {
                options(policy, value, &[Version::Ssl2, Version::Ssl3]);
            }
            "openssl_options" => policy.note("tls.options.notRecognised", EXPANDED),
            "tls_eccurve" if !value.contains('$') => policy.groups(n, value),
            "tls_eccurve" => policy.note("tls.groups.notRecognised", EXPANDED),
            "tls_dhparam" if !value.contains('$') && !value.starts_with('/') => {
                dh_parameters(policy, n, value);
            }
            "dkim_hash" | "dkim_verify_hashes" => {
                dkim(n, name, value, rel, out);
                continue;
            }
            _ => continue,
        }
        policy.found_at(n);
        *used = true;
    }
    for (at, (mut policy, used)) in policies.into_iter().enumerate() {
        if used && (at > 0 || offered) {
            policy.found_at(1);
            policy.emit(rel, out);
        }
    }
}

/// The names of `tls_dhparam` for the parameters that Exim holds itself.
fn dh_parameters(policy: &mut Policy, line: u32, value: &str) {
    let bits = match value {
        "historic" | "none" | "" => return,
        "default" | "ike23" | "ike24" | "ike14" | "ffdhe2048" => 2048,
        "ike1" => 768,
        "ike2" | "ike22" => 1024,
        "ike5" => 1536,
        "ike15" | "ffdhe3072" => 3072,
        "ike16" | "ffdhe4096" => 4096,
        "ike17" | "ffdhe6144" => 6144,
        "ike18" | "ffdhe8192" => 8192,
        _ => {
            policy.note(
                "tls.dhParameters.notRecognised",
                "unrecognised or incomplete setting",
            );
            return;
        }
    };
    let spec = AlgorithmSpec::new(Family::Dh).bits(bits).ephemeral();
    policy.uses(line, "keyExchange", spec);
}

/// The hashes with which Exim signs a mail (DKIM), or accepts a signature.
fn dkim(line: u32, name: &str, value: &str, rel: &str, out: &mut Found) {
    let label = if name == "dkim_hash" {
        "Exim DKIM signing"
    } else {
        "Exim DKIM verification"
    };
    let mut s = Setting::new(label, ProtocolType::Other, line);
    for word in super::items(value) {
        match network::digest(&word.to_ascii_lowercase()) {
            Some(hash) => s.algorithm(line, "digest", hash.spec()),
            None => s.unknown("dkim.hash.notRecognised"),
        }
    }
    s.emit(rel, out);
}

/// The settings of BIND, and of the programs that share its keys.
fn bind(text: &str, rel: &str, out: &mut Found) {
    match braces::read(text, 1, Ends::Semicolon) {
        Some(statements) => {
            for statement in &statements {
                name_server(statement, rel, out);
            }
        }
        None => out.partly_read = true,
    }
}

/// A file with a key for updates and transfers (TSIG, RFC 8945), whatever its
/// name is.
fn tsig_keys(text: &str, rel: &str, out: &mut Found) {
    let Some(statements) = braces::read(text, 1, Ends::Semicolon) else {
        return;
    };
    for statement in statements.iter().filter(|s| s.word(0) == "key" && s.block) {
        tsig(statement, rel, out);
    }
}

fn name_server(statement: &Statement<'_>, rel: &str, out: &mut Found) {
    match statement.word(0) {
        "key" if statement.block => tsig(statement, rel, out),
        "options" if statement.block => {
            validation(statement, rel, out);
            choices(statement, rel, out);
        }
        "view" => {
            choices(statement, rel, out);
            for inside in &statement.inside {
                if inside.word(0) != "options" {
                    name_server(inside, rel, out);
                }
            }
        }
        "dnssec-policy" if statement.block => signing(statement, rel, out),
        // A zone that uses the policy that BIND has by itself.
        "zone" => {
            for policy in &statement.inside {
                if policy.word(0) == "dnssec-policy" && policy.word(1) == "default" {
                    built_in_policy(policy.line, rel, out);
                }
            }
        }
        "tls" if statement.block => name_server_tls(statement, rel, out),
        "trust-anchors" | "managed-keys" | "trusted-keys" if statement.block => {
            for anchor in &statement.inside {
                trust_anchor(anchor, rel, out);
            }
        }
        _ => {}
    }
}

/// The hash of a name for HMAC in BIND: `hmac-sha256`, `hmac-md5`, also with
/// the number of bits that are kept (`hmac-sha256-128`) and with the name that
/// the record itself holds (`HMAC-MD5.SIG-ALG.REG.INT.`).
fn hmac(name: &str) -> Option<AlgorithmSpec> {
    let lower = name.to_ascii_lowercase();
    let lower = lower.trim_end_matches('.');
    let lower = lower.strip_suffix(".sig-alg.reg.int").unwrap_or(lower);
    let hash = lower.strip_prefix("hmac-")?;
    let (hash, kept) = hash.split_once('-').unwrap_or((hash, "0"));
    kept.parse::<u16>().ok()?;
    let digest = network::digest(hash)?;
    Some(AlgorithmSpec::new(Family::Hmac).with_digest(digest))
}

/// `key "name" { algorithm hmac-md5; secret "..."; };`. Neither the name nor
/// the secret goes any further than this function.
fn tsig(statement: &Statement<'_>, rel: &str, out: &mut Found) {
    let line = statement.line;
    let Some(algorithm) = statement.child("algorithm") else {
        out.partly_read = true;
        return;
    };
    let at = |line| {
        Occurrence::at(rel)
            .line(line)
            .symbol("TSIG key".to_string())
    };
    let spec = hmac(algorithm.word(1));
    let known = spec.is_some();
    let mut spec = spec.unwrap_or_else(|| AlgorithmSpec::unknown("TSIG algorithm not recognised"));
    let secret = statement
        .child("secret")
        .and_then(|secret| decode_base64(secret.word(1)))
        .filter(|secret| !secret.is_empty());
    if let Some(secret) = secret.as_ref().filter(|_| spec.family == Family::Hmac) {
        // A key that is too short is part of what is judged.
        spec.key_bits = u32::try_from(secret.len().saturating_mul(8))
            .ok()
            .filter(|bits| *bits < 112);
    }
    let used = keys::emit_algorithm(out, &spec, Basis::Read, &at(algorithm.line), &[], None);
    let Some(secret) = secret else {
        // The name of an algorithm without a key says what is to be used.
        let mut s = Setting::new("TSIG key", ProtocolType::Other, line);
        if known {
            s.algorithm(algorithm.line, "mac", spec);
        } else {
            s.unknown("tsig.algorithm.notRecognised");
        }
        s.emit(rel, out);
        return;
    };
    let bits = u64::try_from(secret.len()).unwrap_or(0).saturating_mul(8);
    let mut material = MaterialAsset::new(MaterialType::SecretKey);
    material.format = Some("BIND".to_string());
    material.size_bits = Some(bits);
    material.algorithm = Some(used.clone());
    material.secured_by = Some(Protection {
        mechanism: "None".to_string(),
        algorithm: None,
    });
    let occurrence = at(line);
    let (place, mark) = keys::secret_ref(out, "secret-key", &occurrence, &secret);
    let reference = out.add(
        Asset::new(
            place,
            "TSIG key".to_string(),
            AssetKind::Material(Box::new(material)),
            Basis::Read,
            occurrence,
        )
        .holding_secret(mark)
        .with("kind", "secret-key")
        .with("protection", "none"),
    );
    out.uses(&reference, &used);
}

/// Whether BIND checks the signatures of the zones that it asks for.
fn validation(options: &Statement<'_>, rel: &str, out: &mut Found) {
    let set = options
        .child("dnssec-validation")
        .or_else(|| options.child("dnssec-enable").filter(|s| s.word(1) == "no"));
    let line = set.map_or(options.line, |s| s.line);
    let mut s = Setting::new("BIND DNSSEC validation", ProtocolType::Other, line);
    match set.map(|s| s.word(1)) {
        None => s.note("dnssec.validation", DEFAULT),
        Some("auto") => s.note("dnssec.validation", "on, with the trust anchors of BIND"),
        Some("yes") => s.note("dnssec.validation", "on"),
        Some("no") => s.note("dnssec.validation", "off"),
        Some(_) => s.unknown("dnssec.validation.notRecognised"),
    }
    s.emit(rel, out);
}

/// Choices of algorithms among the options, and in a view. What stands in
/// `disable-algorithms` and `disable-ds-digests` is turned off, and is left
/// out.
fn choices(options: &Statement<'_>, rel: &str, out: &mut Found) {
    for option in &options.inside {
        let (name, value) = (option.word(0), option.word(1));
        let line = option.line;
        match name {
            "dnssec-policy" if value == "default" => built_in_policy(line, rel, out),
            "session-keyalg" => {
                let mut s = Setting::new("BIND session key", ProtocolType::Other, line);
                match hmac(value) {
                    Some(spec) => s.algorithm(line, "mac", spec),
                    None => s.unknown("tsig.algorithm.notRecognised"),
                }
                s.emit(rel, out);
            }
            "cookie-algorithm" => {
                let mut s = Setting::new("BIND DNS cookies", ProtocolType::Other, line);
                match value {
                    "aes" => s.algorithm(line, "mac", AlgorithmSpec::new(Family::Aes).bits(128)),
                    "sha1" | "sha256" => {
                        if let Some(hash) = network::digest(value) {
                            let spec = AlgorithmSpec::new(Family::Hmac).with_digest(hash);
                            s.algorithm(line, "mac", spec);
                        }
                    }
                    "siphash24" => s.note("dns.cookieAlgorithm", "SipHash-2-4"),
                    _ => s.unknown("dns.cookieAlgorithm.notRecognised"),
                }
                s.emit(rel, out);
            }
            _ => {}
        }
    }
}

/// `dnssec-policy default`: which algorithm it stands for depends on the
/// version of BIND.
fn built_in_policy(line: u32, rel: &str, out: &mut Found) {
    let mut s = Setting::new("BIND DNSSEC policy", ProtocolType::Other, line);
    s.note("dnssec.algorithm", DEFAULT);
    s.emit(rel, out);
}

/// The keys with which a policy has BIND sign a zone:
/// `ksk lifetime unlimited algorithm rsasha1 1024;`.
fn signing(statement: &Statement<'_>, rel: &str, out: &mut Found) {
    let mut s = Setting::new("BIND DNSSEC policy", ProtocolType::Other, statement.line);
    let keys = statement.child("keys");
    if keys.is_none_or(|keys| keys.inside.is_empty()) {
        s.note("dnssec.algorithm", DEFAULT);
    }
    for key in keys.map_or(&[][..], |keys| &keys.inside) {
        let mut words = key.words.iter().skip_while(|w| w.1 != "algorithm").skip(1);
        let Some((line, name)) = words.next() else {
            s.unknown("dnssec.algorithm.notRecognised");
            continue;
        };
        let Some(mut spec) = dnssec::number_of(name).and_then(dnssec::algorithm) else {
            s.unknown("dnssec.algorithm.notRecognised");
            continue;
        };
        let size = words
            .next()
            .and_then(|(_, size)| size.parse::<u32>().ok())
            .filter(|bits| (512..=4096).contains(bits));
        if spec.family == Family::Rsa {
            match size {
                Some(bits) => spec = spec.bits(bits),
                None => s.note("dnssec.keySize", DEFAULT),
            }
        }
        s.algorithm(*line, "signature", spec);
    }
    for digest in statement
        .child("cds-digest-types")
        .map_or(&[][..], |list| &list.inside)
    {
        match ds_digest(digest.word(0)) {
            Some(hash) => {
                s.algorithm(digest.line, "digest", hash.spec());
                // RFC 9905, sections 2 and 5: "MUST NOT" for a delegation. For
                // the validation, and so for a trust anchor, SHA-1 stays
                // "RECOMMENDED".
                if hash == HashAlg::Sha1 {
                    s.note(dnssec::USE_FOR_DELEGATION, "MUST NOT");
                }
            }
            None => s.unknown("dnssec.digest.notRecognised"),
        }
    }
    s.emit(rel, out);
}

/// The hash of a DS record, by its number or its name in the registry.
fn ds_digest(word: &str) -> Option<HashAlg> {
    match word {
        "1" => Some(HashAlg::Sha1),
        "2" => Some(HashAlg::Sha256),
        "4" => Some(HashAlg::Sha384),
        name => network::digest(&name.to_ascii_lowercase()),
    }
}

/// A key or the hash of a key that BIND trusts for a zone.
fn trust_anchor(anchor: &Statement<'_>, rel: &str, out: &mut Found) {
    let line = anchor.line;
    let words: Vec<&str> = anchor.words.iter().skip(1).map(|w| w.1).collect();
    let occurrence = || {
        Occurrence::at(rel)
            .line(line)
            .symbol("BIND trust anchor".to_string())
    };
    let read = match words.as_slice() {
        ["static-key" | "initial-key", flags, "3", algorithm, key]
        | [flags, "3", algorithm, key] => match (flags.parse(), dnssec::number_of(algorithm)) {
            (Ok(flags), Some(number)) => {
                dnssec::trusted_key(flags, number, key, &occurrence(), out)
            }
            _ => false,
        },
        ["static-ds" | "initial-ds", _, algorithm, digest, _] => {
            let spec = dnssec::number_of(algorithm).and_then(dnssec::algorithm);
            match (spec, ds_digest(digest)) {
                (Some(spec), Some(hash)) => {
                    let mut s = Setting::new("BIND trust anchor", ProtocolType::Other, line);
                    s.algorithm(line, "signature", spec);
                    s.algorithm(line, "digest", hash.spec());
                    s.emit(rel, out);
                    true
                }
                _ => false,
            }
        }
        _ => false,
    };
    out.partly_read |= !read;
}

/// `tls name { protocols { TLSv1.2; }; ciphers "..."; cipher-suites "..."; };`
fn name_server_tls(statement: &Statement<'_>, rel: &str, out: &mut Found) {
    let line = statement.line;
    let mut policy = Policy::new(BIND, &format!("tls statement, line {line}"), line);
    for setting in &statement.inside {
        match setting.word(0) {
            "protocols" => {
                for (_, word) in setting.values() {
                    match Version::parse(word) {
                        Some(version) => policy.version(version),
                        None => policy.note(
                            "tls.versions.notRecognised",
                            "unrecognised or incomplete setting",
                        ),
                    }
                }
            }
            "ciphers" => policy.cipher_list(setting.line, setting.word(1)),
            "cipher-suites" => policy.suites13(setting.line, setting.word(1)),
            _ => {}
        }
    }
    policy.emit(rel, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::readers::network::{at, scan};

    fn named<'a>(found: &'a Found, start: &str) -> Vec<&'a Asset> {
        found
            .assets
            .iter()
            .filter(|a| a.name.starts_with(start))
            .collect()
    }

    /// The entries for TLS: the name without the file, and the versions.
    fn versions(found: &Found) -> Vec<String> {
        found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("tls.product"))
            .map(|a| a.name.split(" settings: ").collect::<Vec<_>>().join(", "))
            .map(|name| name.rsplit_once(", ").unwrap().0.to_string())
            .collect()
    }

    fn property<'a>(found: &'a Found, name: &str) -> Vec<&'a str> {
        found
            .assets
            .iter()
            .filter_map(|a| a.properties.get(name))
            .map(String::as_str)
            .collect()
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut rules: Vec<_> = inv.findings.iter().map(|f| f.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    #[test]
    fn the_directory_server_is_read_with_its_versions_ciphers_and_password_scheme() {
        let text = "include /etc/x.schema\n# TLSCipherSuite NULL\nTLSCipherSuite HIGH:MEDIUM:+SSLv3:RC4-SHA\nTLSProtocolMin 3.1\nrootpw filler\npassword-hash {MD5}\n";
        let found = scan("slapd.conf", text);
        assert_eq!(
            versions(&found),
            [
                "TLS 1.0, OpenLDAP",
                "TLS 1.1, OpenLDAP",
                "TLS 1.2, OpenLDAP",
                "TLS 1.3, OpenLDAP"
            ]
        );
        assert!(at(&found, 3, Family::Rc4) && at(&found, 6, Family::Md5));
        assert!(!found.partly_read);
        let rules = rules(found);
        for rule in [
            "weak/rc4",
            "weak/protocol-version",
            "weak/password-hash",
            "weak/broken-hash",
        ] {
            assert!(rules.contains(&rule), "{rule}: {rules:?}");
        }
        for (value, expected) in [("3.0", "SSL 3.0"), ("3.3", "TLS 1.2"), ("3.4", "TLS 1.3")] {
            let found = scan("slapd.conf", &format!("tlsprotocolmin {value}\n"));
            assert!(versions(&found)[0].starts_with(expected), "{value}");
        }
        assert_eq!(
            property(
                &scan("slapd.conf", "TLSProtocolMin 771\n"),
                "tls.minVersion.notRecognised"
            )
            .len(),
            1
        );
        // The same settings as attributes, in the folder that replaced the file.
        let found = scan(
            "slapd.d/cn=config.ldif",
            "dn: cn=config\nolcTLSCipherSuite: RC4-SHA\nolcTLSProtocolMin: 3.2\nolcPasswordHash: {SSHA}\nolcRootPW:: ZmlsbGVy\n",
        );
        assert!(at(&found, 2, Family::Rc4) && at(&found, 4, Family::Sha1));
        assert_eq!(versions(&found).len(), 3);
        assert!(!found.partly_read);
        // A program that asks the server.
        let found = scan(
            "ldap.conf",
            "URI ldaps://x\nTLS_CIPHER_SUITE DES-CBC3-SHA\nTLS_PROTOCOL_MIN 3.1\n",
        );
        assert_eq!(versions(&found)[0], "TLS 1.0, OpenLDAP (client)");
        assert!(at(&found, 2, Family::TripleDes));
    }

    /// What is said of the scheme for passwords, and the messages about it.
    fn hashing(name: &str, text: &str) -> (String, Vec<String>) {
        let found = scan(name, text);
        let scheme = property(&found, "passwordHash.scheme").join(" | ");
        let mut inv = crate::model::Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let about = inv.findings.iter();
        let about = about.filter(|f| f.rule == "weak/password-hash");
        (scheme, about.map(|f| f.message.clone()).collect())
    }

    #[test]
    fn passwords_that_openldap_keeps_in_clear_get_a_finding() {
        let clear = "none: passwords are kept as they are";
        let message = "The setting keeps new passwords as they are, without a hash: whoever can read them knows them.";
        for (value, also) in [
            ("{CLEARTEXT}", ""),
            ("\"{cleartext}\"", ""),
            ("{CLEARTEXT} {SSHA512}", "; configured"),
            ("{SSHA512}\t{CLEARTEXT}", "; configured"),
            ("{SSHA512}\n\t{CLEARTEXT}", "; configured"),
            ("{SSHA512} \\\n{CLEARTEXT}\nloglevel 0", "; configured"),
            (
                "{CRYPT} {CLEARTEXT} {ARGON2}",
                "; crypt: the C library decides; configured",
            ),
        ] {
            let said = (format!("{clear}{also}"), vec![message.to_string()]);
            let text = format!("Password-Hash {value}\n");
            assert_eq!(hashing("slapd.conf", &text), said, "{value}");
        }
        for (value, also) in [
            ("{CLEARTEXT}", ""),
            ("{SSHA}\nolcLogLevel: 0\nolcPasswordHash:{CLEAR\n TEXT}", ""),
            ("{SSHA512} {CLEARTEXT}", "; configured"),
        ] {
            let text = format!("dn: olcDatabase={{-1}}frontend\nolcPasswordHash: {value}\n");
            let (scheme, about) = hashing("frontend.ldif", &text);
            assert!(scheme.ends_with(&format!("{clear}{also}")), "{scheme}");
            assert!(about.iter().any(|text| text == message), "{value}");
        }
        // Two settings add up, and each has its line.
        let found = scan(
            "slapd.conf",
            "password-hash {SSHA}\npassword-hash {CLEARTEXT}\n",
        );
        assert!(at(&found, 1, Family::Sha1));
        assert_eq!(
            property(&found, "passwordHash.scheme"),
            ["configured", clear]
        );
        // A comment, also one that goes on in the next line.
        for text in [
            "#password-hash {CLEARTEXT}\n",
            "# password-hash {SSHA}\n  {CLEARTEXT}\n",
            "# for old clients\n  password-hash {CLEARTEXT}\n",
        ] {
            let said = (DEFAULT.to_string(), Vec::new());
            assert_eq!(hashing("slapd.conf", text), said, "{text}");
        }
        // No hash of one pass, and none that is known.
        let (scheme, about) = hashing("slapd.conf", "password-hash {CRYPT} {PBKDF2-SHA512}\n");
        assert_eq!(scheme, "crypt: the C library decides; configured");
        assert!(about.is_empty());
        let (_, about) = hashing("slapd.conf", "password-hash {SSHA512}\n");
        assert!(about.len() == 1 && about[0].contains("one pass"));
        let found = scan("slapd.conf", "password-hash {CLEAR\n");
        let unknown = property(&found, "passwordHash.scheme.notRecognised");
        assert_eq!(unknown.len(), 1);
        for (name, text) in [
            ("slapd.conf", "password-hash\n"),
            ("slapd.conf", "TLSCipherSuite"),
            ("a.ldif", "olcPasswordHash"),
            ("a.ldif", "olcPasswordHash:\n"),
        ] {
            let found = scan(name, text);
            assert!(found.partly_read, "{text}");
            assert!(versions(&found).is_empty(), "{text}");
        }
    }

    #[test]
    fn a_long_line_of_openldap_is_read_to_its_end() {
        // `slapd` writes its LDIF in lines of 78 signs.
        let text = "dn: cn=config\nolcTLSCipherSuite: ECDHE-RSA-AES256-GCM-SHA384:ECDHE-RSA-AES128-GCM-SHA256:DE\n S-CBC3-SHA\nolcTLSProtocolMin: 3.\n 1\n# olcTLSCipherSuite: RC4-\n SHA\n";
        let found = scan("slapd.d/cn=config.ldif", text);
        assert!(at(&found, 2, Family::TripleDes) && !found.partly_read);
        assert!(!found.assets.iter().any(|a| a.name.starts_with("RC4")));
        assert_eq!(versions(&found)[0], "TLS 1.0, OpenLDAP");
        // A key in base64 is not read here, and is no setting for the next line.
        let text = "olcTLSCertificateKey;binary:: QUFB\n QkJC\nolcTLSCipherSuite: RC4-SHA\n";
        let found = scan("slapd.d/cn=config.ldif", text);
        assert!(at(&found, 3, Family::Rc4) && found.partly_read);
        // Blanks and a backslash in `slapd.conf`. An empty line ends a setting.
        for text in [
            "TLSCipherSuite\n  DES-CBC3-SHA\n",
            "TLSCipherSuite AES128-SHA:\\\nDES-CBC3-SHA\n",
            "\n\tTLSCipherSuite DES-CBC3-SHA\n",
            "loglevel 0\n\n TLSCipherSuite DES-CBC3-SHA\n",
        ] {
            let found = scan("slapd.conf", text);
            let names = found.assets.iter().map(|a| a.name.as_str());
            assert!(names.clone().any(|name| name.starts_with("3DES")), "{text}");
            assert!(!found.partly_read, "{text}");
        }
    }

    #[test]
    fn of_two_lines_of_openldap_for_tls_the_last_one_counts() {
        for (name, text, product) in [
            (
                "slapd.conf",
                "TLSCipherSuite DES-CBC3-SHA\nTLSProtocolMin 3.1\nTLSProtocolMin 3.3\nTLSCipherSuite AES128-SHA\n",
                "OpenLDAP",
            ),
            (
                "ldap.conf",
                "TLS_CIPHER_SUITE DES-CBC3-SHA\nTLS_PROTOCOL_MIN 3.1\ntls_protocol_min 3.3\nTLS_CIPHER_SUITE AES128-SHA\n",
                "OpenLDAP (client)",
            ),
        ] {
            let found = scan(name, text);
            assert_eq!(
                versions(&found),
                [format!("TLS 1.2, {product}"), format!("TLS 1.3, {product}")]
            );
            assert!(at(&found, 4, Family::Aes) && !at(&found, 1, Family::TripleDes));
            let void = property(&found, "tls.setting.notInEffect")[0];
            assert!(void.contains("line 1 (") && void.contains("line 2 ("), "{void}");
        }
    }

    #[test]
    fn a_priority_text_of_gnutls_is_not_taken_for_a_cipher_list() {
        let found = scan(
            "slapd.conf",
            "TLSCipherSuite SECURE256:-VERS-SSL3.0:+ARCFOUR-128:+MD5:-3DES-CBC\n",
        );
        assert_eq!(versions(&found), ["TLS, OpenLDAP"]);
        assert_eq!(property(&found, "tls.versions.off"), ["SSL 3.0"]);
        assert!(at(&found, 1, Family::Rc4) && !at(&found, 1, Family::TripleDes));
        assert!(property(&found, "tls.cipherList").is_empty());
        let found = scan(
            "exim.conf",
            "tls_require_ciphers = NORMAL:-VERS-ALL:+VERS-TLS1.2:+VERS-TLS1.0\n",
        );
        assert_eq!(versions(&found), ["TLS 1.0, Exim", "TLS 1.2, Exim"]);
    }

    #[test]
    fn what_a_directory_server_does_not_set_is_left_to_the_default() {
        let found = scan("slapd.conf", "database mdb\nsuffix \"dc=example\"\n");
        assert_eq!(property(&found, "passwordHash.scheme"), [DEFAULT]);
        assert!(versions(&found).is_empty());
        let found = scan("slapd.conf.rpmsave", "TLSCertificateFile /x.pem\n");
        assert_eq!(versions(&found), ["TLS, OpenLDAP"]);
        assert!(scan("ldap.conf", "TLS_CACERTDIR /etc/x\nBASE dc=x\n")
            .assets
            .is_empty());
    }

    #[test]
    fn a_name_server_gives_its_keys_policies_and_trust_anchors() {
        let text = "options { directory \"/x\"; dnssec-validation no;\n session-keyalg hmac-sha1;\n disable-algorithms \".\" { RSASHA1; DSA; }; };\nkey \"filler\" { algorithm hmac-md5; secret \"AAAAAAAAAAAAAAAAAAAAAA==\"; };\ndnssec-policy \"filler\" {\n keys {\n  ksk lifetime unlimited algorithm rsasha1 1024;\n  zsk lifetime P30D algorithm 13;\n };\n};\nview \"filler\" { key filler { algorithm HMAC-SHA256-128.; secret \"AAAA\"; }; };\n";
        let found = scan("etc/named.conf", text);
        assert!(!found.partly_read);
        assert_eq!(property(&found, "dnssec.validation"), ["off"]);
        let keys = named(&found, "TSIG key");
        assert_eq!(keys.len(), 2);
        assert!(keys.iter().all(|a| a.properties["protection"] == "none"));
        let lines: Vec<_> = keys.iter().map(|a| a.occurrences[0].line).collect();
        assert_eq!(lines, [Some(4), Some(11)]);
        let hmac = |line, hash| {
            found.assets.iter().any(|a| {
                a.spec()
                    .is_some_and(|s| s.family == Family::Hmac && s.digest == Some(hash))
                    && a.occurrences.iter().any(|o| o.line == Some(line))
            })
        };
        assert!(hmac(2, HashAlg::Sha1) && hmac(4, HashAlg::Md5) && hmac(11, HashAlg::Sha256));
        assert!(found
            .assets
            .iter()
            .any(|a| a.spec().and_then(|s| s.key_bits) == Some(1024)
                && a.occurrences[0].line == Some(7)));
        assert!(at(&found, 8, Family::Ecdsa));
        // What is disabled is not in use.
        assert!(!at(&found, 3, Family::Rsa) && !at(&found, 3, Family::Dsa));
        let rules = rules(found);
        for rule in [
            "weak/broken-hash",
            "weak/sha1-signature",
            "weak/key-size",
            "protection/unencrypted-secret-key",
        ] {
            assert!(rules.contains(&rule), "{rule}: {rules:?}");
        }
    }

    #[test]
    fn a_digest_over_sha_1_is_weak_where_bind_publishes_it_and_not_where_it_trusts_it() {
        let policy = |types: &str| {
            format!(
                "dnssec-policy \"a\" {{\n keys {{ csk lifetime unlimited algorithm 13; }};\n \
                 cds-digest-types {{ {types} }};\n}};\n"
            )
        };
        let anchor = "trust-anchors { a. static-ds 1 13 1 \"ABCD\"; };\n".to_string();
        for (text, weak) in [
            (policy("1;"), true),
            (policy("2; sha-1;"), true),
            (policy("2; 4;"), false),
            (anchor, false),
        ] {
            let found = scan("named.conf", &text);
            assert!(!found.partly_read, "{text}");
            assert_eq!(rules(found).contains(&"weak/broken-hash"), weak, "{text}");
        }
    }

    #[test]
    fn a_short_tsig_key_is_weak_and_one_of_the_size_of_the_hash_is_not() {
        for (chars, weak) in [
            ("QUFBQUFBQUE=", 1),
            ("QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=", 0),
        ] {
            let text =
                format!("key \"k\" {{\n algorithm hmac-sha256;\n secret \"{chars}\";\n}};\n");
            let mut inv = crate::model::Inventory::new(100);
            inv.absorb(scan("named.conf", &text));
            inv.finish();
            crate::assess::assess(&mut inv);
            let told = inv.findings.iter().filter(|f| f.rule == "weak/key-size");
            assert_eq!(told.count(), weak, "{:?}", inv.findings);
        }
    }

    #[test]
    fn trust_anchors_and_the_tls_of_a_name_server_are_read() {
        let key = "AwEAAa".to_string() + &"A".repeat(170);
        let text = format!("trust-anchors {{\n . initial-key 257 3 8 \"{key}\n AAAA\";\n x. static-ds 1 5 1 \"ABCD\";\n}};\ntls filler {{\n protocols {{ TLSv1.1; TLSv1.2; }};\n ciphers \"DES-CBC3-SHA\";\n}};\n");
        let found = scan("named.conf.options", &text);
        assert!(!found.partly_read, "{:?}", found.assets);
        assert!(at(&found, 2, Family::Rsa) && at(&found, 4, Family::Sha1));
        assert_eq!(versions(&found), ["TLS 1.1, BIND", "TLS 1.2, BIND"]);
        assert!(at(&found, 8, Family::TripleDes));
        assert!(!at(&found, 6, Family::TripleDes));
        // A key that is no key is said.
        let broken = scan("named.conf", "trusted-keys { . 257 3 8 \"!!\"; };\n");
        assert!(broken.partly_read);
    }

    #[test]
    fn a_key_for_updates_is_read_whatever_its_file_is_called() {
        for name in ["rndc.key", "etc/keys/update.key", "dhcpd.conf", "ddns"] {
            let found = scan(
                name,
                "key x {\n\talgorithm hmac-md5;\n\tsecret \"ZmlsbGVyZmlsbGVy\";\n};\n",
            );
            assert_eq!(named(&found, "TSIG key").len(), 1, "{name}");
            assert!(at(&found, 2, Family::Hmac), "{name}");
        }
        for (name, text) in [
            ("a.conf", "hmac = hmac-md5\n"),
            (
                "a.conf",
                "# key x { algorithm hmac-md5; secret \"AAAA\"; };\n",
            ),
            ("a.conf", "zone \"x\" { algorithm hmac-md5; };\n"),
            ("a.md", "key x { algorithm hmac-md5; secret \"AAAA\"; };\n"),
        ] {
            assert!(named(&scan(name, text), "TSIG key").is_empty(), "{text}");
        }
        // An algorithm that is not known is said, and a file that breaks off.
        let found = scan(
            "rndc.key",
            "key x { algorithm hmac-new; secret \"AAAA\"; };\n",
        );
        assert_eq!(named(&found, "TSIG key").len(), 1);
        assert!(rules(found).contains(&"review/not-identified"));
        assert!(scan("named.conf", "options { directory \"/x\";\n").partly_read);
        assert!(scan("named.conf", "key x { secret \"AAAA\"; };\n").partly_read);
    }

    #[test]
    fn sendmail_is_read_in_both_of_its_forms() {
        let cf = "# O CipherList=NULL\nO CipherList=HIGH:MEDIUM:RC4-SHA:DES-CBC3-SHA\nO ServerSSLOptions=+SSL_OP_NO_SSLv2 +SSL_OP_NO_SSLv3, +SSL_OP_NO_TLSv1\nO ClientSSLOptions=+SSL_OP_NO_SSLv2 -SSL_OP_NO_SSLv3\nO DHParameters=1024\n";
        let found = scan("sendmail.cf", cf);
        assert_eq!(
            versions(&found),
            [
                "TLS 1.1, sendmail (server)",
                "TLS 1.2, sendmail (server)",
                "TLS 1.3, sendmail (server)",
                "SSL 3.0, sendmail (client)",
                "TLS 1.0, sendmail (client)",
                "TLS 1.1, sendmail (client)",
                "TLS 1.2, sendmail (client)",
                "TLS 1.3, sendmail (client)"
            ]
        );
        assert!(at(&found, 2, Family::Rc4) && at(&found, 2, Family::TripleDes));
        assert!(at(&found, 5, Family::Dh));
        assert!(rules(found).contains(&"weak/key-size"));
        let mc = "dnl define(`confCIPHER_LIST', `NULL')dnl\ndefine(`confCIPHER_LIST', `DES-CBC3-SHA')dnl\ndefine(`confDH_PARAMETERS', `5')\n";
        let found = scan("sendmail.mc", mc);
        assert_eq!(versions(&found), ["TLS, sendmail (server)"]);
        assert!(at(&found, 2, Family::TripleDes) && at(&found, 3, Family::Dh));
        // The client uses TLS without a setting, and the file says no more.
        let found = scan("sendmail.cf", "V10/Berkeley\nO MaxMessageSize=0\n");
        assert_eq!(versions(&found), ["TLS, sendmail (client)"]);
        let number = scan("submit.cf", "O ClientSSLOptions=0x02000000\n");
        assert_eq!(property(&number, "tls.options.notRecognised").len(), 1);
    }

    #[test]
    fn exim_is_read_with_its_transports_and_its_defaults() {
        let text = "tls_advertise_hosts = *\ntls_require_ciphers = ALL:RC4-SHA:\\\n  DES-CBC3-SHA\nopenssl_options = -no_sslv3 +no_tlsv1_3\nbegin transports\nfiller:\n  driver = smtp\n  tls_require_ciphers = AES128-SHA\n  dkim_hash = sha1\n  dkim_private_key = /filler\nbegin retry\n";
        let found = scan("exim.conf", text);
        assert_eq!(
            versions(&found),
            [
                "SSL 3.0, Exim",
                "TLS 1.0, Exim",
                "TLS 1.1, Exim",
                "TLS 1.2, Exim",
                "TLS, Exim (client)"
            ]
        );
        assert_eq!(property(&found, "tls.context"), ["a transport, line 6"]);
        assert!(at(&found, 2, Family::Rc4) && at(&found, 2, Family::TripleDes));
        assert!(at(&found, 9, Family::Sha1));
        // What the program works out when it runs is said to be not read.
        let found = scan(
            "exim.conf",
            "tls_require_ciphers = ${if eq{$x}{y}{RC4-SHA}{HIGH}}\n",
        );
        assert_eq!(property(&found, "tls.cipherList.notRecognised"), [EXPANDED]);
        // TLS that is offered to nobody is not in use.
        assert!(scan(
            "exim.conf",
            "tls_advertise_hosts =\ntls_require_ciphers = RC4-SHA\n"
        )
        .assets
        .is_empty());
        assert_eq!(
            versions(&scan("exim4.conf", "primary_hostname = x\n")),
            ["TLS, Exim"]
        );
        // The parts of the settings in Debian.
        let part = "etc/exim4/conf.d/main/03_exim4-config_tlsoptions";
        assert_eq!(
            versions(&scan(part, "openssl_options = +no_tlsv1\n")).len(),
            3
        );
        assert!(scan(part, "x = y\n").assets.is_empty());
    }

    #[test]
    fn cyrus_is_read_and_its_services_apart() {
        let text = "configdirectory: /var/lib/imap\ntls_server_cert: /etc/x.pem\ntls_versions: ssl3 tls1_0 tls1_1\ntls_ciphers: RC4-SHA:DES-CBC3-SHA\npop3s_tls_versions: tls1_2\nsasl_pwcheck_method: auxprop\n";
        let found = scan("imapd.conf", text);
        assert_eq!(
            versions(&found),
            [
                "SSL 3.0, Cyrus IMAP",
                "TLS 1.0, Cyrus IMAP",
                "TLS 1.1, Cyrus IMAP",
                "TLS 1.2, Cyrus IMAP"
            ]
        );
        assert_eq!(property(&found, "tls.context"), ["one service, line 5"]);
        assert!(at(&found, 4, Family::Rc4));
        assert!(!at(&found, 2, Family::Rc4));
        let off = "tls_server_cert: disabled\ntls_ciphers: RC4-SHA\n";
        assert!(scan("imapd.conf", off).assets.is_empty());
        let odd = scan("imapd.conf", "tls_versions: tls1_9\ntls_ciphers: HIGH\n");
        assert_eq!(property(&odd, "tls.versions.notRecognised").len(), 1);
    }
}
