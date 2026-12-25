//! Net-SNMP account, access and notification settings.
use super::{
    network::{self, Setting, DEFAULT},
    Ctx,
};
use crate::{
    error::Result,
    fsio::FileView,
    model::{AlgorithmSpec, Family, Found, ProtocolType},
};

pub(super) const ABOUT: &str = "Net-SNMP snmp.conf, snmpd.conf and snmptrapd.conf: user authentication and privacy, community access and notification versions";

// Keep quoted fields in one slot, even if they contain spaces, escapes or '#'.
fn fields(line: &str) -> Option<Vec<&str>> {
    let mut words = Vec::new();
    let mut start = None;
    let mut quote = None;
    let mut escaped = false;
    for (i, c) in line.char_indices() {
        if escaped {
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if let Some(q) = quote {
            if q == c {
                quote = None;
            }
        } else if c == '"' || c == '\'' {
            quote = Some(c);
        } else if c == '#' && start.is_none() {
            break;
        } else if c.is_ascii_whitespace() {
            if let Some(begin) = start.take() {
                words.push(line.get(begin..i)?);
            }
            continue;
        }
        start.get_or_insert(i);
    }
    if escaped || quote.is_some() {
        return None;
    }
    if let Some(begin) = start {
        words.push(line.get(begin..)?);
    }
    Some(words)
}

fn user(line: u32, args: &[&str], create: bool) -> Setting {
    let mut s = Setting::new("SNMPv3 user settings", ProtocolType::Other, line);
    s.version("3");
    s.note("snmp.versions", "3");
    let args = match args {
        ["-e", _, tail @ ..] if create => tail,
        ["-s", model, tail @ ..] if !create && model.eq_ignore_ascii_case("usm") => tail,
        ["-s", ..] if !create => {
            s.unknown("snmp.user.notRecognised");
            return s;
        }
        _ => args,
    };
    let rest = match args {
        [] | ["-e"] => {
            s.unknown("snmp.user.notRecognised");
            return s;
        }
        [_, tail @ ..] if create => tail,
        [_, level, ..] => {
            match Level::of_access(level) {
                Some(Level::None) => no_auth(&mut s, "noauth"),
                Some(Level::Auth) => {
                    s.note("snmp.securityLevel", "auth");
                    signed_only(&mut s);
                }
                Some(Level::Priv) => s.note("snmp.securityLevel", "priv"),
                None => s.unknown("snmp.securityLevel.notRecognised"),
            }
            &[]
        }
        [_] => {
            s.note("snmp.securityLevel", DEFAULT);
            &[]
        }
    };
    let Some((algorithm, tail)) = rest.split_first() else {
        s.note("snmp.auth", DEFAULT);
        s.note("snmp.privacy", DEFAULT);
        return s;
    };
    let tail = match tail {
        ["-m" | "-l", _, more @ ..] => more,
        ["-m" | "-l"] | [] => {
            s.unknown("snmp.auth.notRecognised");
            return s;
        }
        [_, more @ ..] => more,
    };
    algorithms(&mut s, line, Some(algorithm), tail.first().copied());
    s
}

/// What a message has to have. No word depends on the case of its letters.
#[derive(Clone, Copy, PartialEq)]
enum Level {
    None,
    Auth,
    Priv,
}

impl Level {
    /// The words of the rules for access (`_vacm_parse_access_common` in
    /// `vacm_conf.c`).
    fn of_access(word: &str) -> Option<Self> {
        Some(match unquoted(word).to_ascii_lowercase().as_str() {
            "noauth" | "noauthnopriv" => Self::None,
            "auth" | "authnopriv" => Self::Auth,
            "priv" | "authpriv" => Self::Priv,
            _ => return None,
        })
    }

    /// Those of the option `-l`, with short ones and numbers
    /// (`snmpv3_parse_arg` in `snmpv3.c`).
    fn of_option(word: &str) -> Option<Self> {
        Self::of_access(word).or(match unquoted(word).to_ascii_lowercase().as_str() {
            "1" | "nanp" => Some(Self::None),
            "2" | "anp" => Some(Self::Auth),
            "3" | "ap" => Some(Self::Priv),
            _ => None,
        })
    }
}

fn unquoted(word: &str) -> &str {
    word.trim_matches(['\'', '"'])
}

// snmp.conf(5) client defaults. Resolve overrides first. Neither a
// configured digest nor a privacy protocol implies that v3 uses it.
#[derive(Default)]
struct Defaults<'a> {
    version: Option<(u32, &'a str)>,
    level: Option<(u32, &'a str)>,
    auth: Option<(u32, &'a str)>,
    privacy: Option<(u32, &'a str)>,
}
impl<'a> Defaults<'a> {
    fn take(&mut self, line: u32, cmd: &str, args: &[&'a str], out: &mut Found) {
        let field = match cmd {
            "defversion" => &mut self.version,
            "defsecuritylevel" => &mut self.level,
            "defauthtype" => &mut self.auth,
            "defprivtype" => &mut self.privacy,
            "include" | "includefile" | "includedir" => {
                out.partly_read = true;
                return;
            }
            _ => return,
        };
        if let [value] = args {
            *field = Some((line, value.trim_matches(['\'', '"'])));
        } else {
            out.partly_read = true;
            *field = None;
        }
    }

    fn emit(self, rel: &str, out: &mut Found) {
        let Some(line) = [self.version, self.level, self.auth, self.privacy]
            .into_iter()
            .flatten()
            .map(|x| x.0)
            .min()
        else {
            return;
        };
        let mut s = Setting::new("SNMP client defaults", ProtocolType::Other, line);
        match self.version {
            Some((at, "1")) => {
                access(at, "1").emit(rel, out);
                return;
            }
            Some((at, "2c")) => {
                access(at, "2c").emit(rel, out);
                return;
            }
            Some((_, "3")) => {
                s.version("3");
                s.note("snmp.versions", "3");
            }
            None => s.note("snmp.versions", DEFAULT),
            _ => {
                s.unknown("snmp.version.notRecognised");
                out.partly_read = true;
                s.emit(rel, out);
                return;
            }
        }
        let level = self.level.map(|(_, v)| v.to_ascii_lowercase());
        match level.as_deref() {
            Some("noauthnopriv" | "1" | "nanp") => no_auth(&mut s, "noAuthNoPriv"),
            Some("authnopriv" | "2" | "anp") => {
                s.note("snmp.securityLevel", "authNoPriv");
                signed_only(&mut s);
                algorithms(
                    &mut s,
                    self.auth.map_or(line, |x| x.0),
                    self.auth.map(|x| x.1),
                    None,
                );
                s.note("snmp.privacy", "disabled");
            }
            Some("authpriv" | "3" | "ap") | None => {
                s.note(
                    "snmp.securityLevel",
                    if level.is_none() { DEFAULT } else { "authPriv" },
                );
                algorithms(
                    &mut s,
                    self.auth.map_or(line, |x| x.0),
                    self.auth.map(|x| x.1),
                    None,
                );
                if let Some((at, name)) = self.privacy {
                    s.leave_out("snmp.privacy");
                    privacy_algorithm(&mut s, at, name);
                }
            }
            _ => {
                s.unknown("snmp.securityLevel.notRecognised");
                out.partly_read = true;
            }
        }
        s.emit(rel, out);
    }
}

/// SNMPv3 without authentication and without privacy.
pub(super) fn no_auth(s: &mut Setting, level: &'static str) {
    s.note("snmp.securityLevel", level);
    s.note(
        "protocol.noEncryption",
        "SNMP permits messages without authentication or encryption",
    );
}

/// SNMPv3 with authentication and without privacy.
pub(super) fn signed_only(s: &mut Setting) {
    s.integrity_only(
        "SNMPv3 signs the messages at this level and does not encrypt them",
        "RFC 3411, section 3.4.3",
    );
}

// Net-SNMP snmpusm.c calls the Cisco key extension AES-192-C / AES-256-C.
fn privacy_algorithm(s: &mut Setting, line: u32, name: &str) {
    let lower = unquoted(name).to_ascii_lowercase();
    let algorithm = match lower.as_str() {
        "aes-192-c" => "aes-192",
        "aes-256-c" => "aes-256",
        other => other,
    };
    if let Some(spec) = network::privacy(algorithm).map(network::in_snmp) {
        s.algorithm(line, "encryption", spec);
    } else {
        s.unknown("snmp.privacy.notRecognised");
    }
}

fn algorithms(s: &mut Setting, line: u32, auth: Option<&str>, privacy: Option<&str>) {
    if let Some(algorithm) = auth {
        if let Some(hash) = network::digest(&unquoted(algorithm).to_ascii_lowercase()) {
            s.algorithm(
                line,
                "authentication",
                AlgorithmSpec::new(Family::Hmac).with_digest(hash),
            );
        } else {
            s.unknown("snmp.auth.notRecognised");
        }
    } else {
        s.note("snmp.auth", DEFAULT);
    }
    if let Some(name) = privacy {
        privacy_algorithm(s, line, name);
    } else {
        s.note("snmp.privacy", DEFAULT);
    }
}

/// The options of `snmp_parse_args.c` that have a value. `-p` is none: since
/// release 5.0 it is an error, and the port stands behind the address.
fn takes_a_value(word: &str) -> bool {
    let mut letters = word.strip_prefix('-').unwrap_or("").chars();
    letters
        .next()
        .is_some_and(|letter| "YmMOIPDvrtcZeEnulxXaAT3LsC".contains(letter))
}

/// The versions that a rule for a group speaks of. With `any` it holds for a
/// community as well as for a user (`vacm_getGroupEntry` and
/// `vacm_getAccessEntry` in `vacm.c`).
fn model(word: Option<&&str>) -> Option<&'static str> {
    match unquoted(word?).to_ascii_lowercase().as_str() {
        "v1" => Some("1"),
        "v2c" => Some("2c"),
        "any" => Some("1, 2c, 3"),
        "usm" => Some("3"),
        _ => None,
    }
}

/// A rule `access GROUP CONTEXT MODEL LEVEL`. A message with a community is of
/// the lowest level, so with a higher one `any` lets only users in.
fn rule_for_a_group(line: u32, args: &[&str]) -> Option<Setting> {
    let versions = model(args.get(2))?;
    let level = args.get(3).map(|word| Level::of_access(word));
    match (versions, level) {
        ("1" | "2c", _) | ("1, 2c, 3", Some(Some(Level::None))) => Some(access(line, versions)),
        ("3", Some(Some(Level::None))) => Some(without_protection(line, "noauth")),
        (_, Some(Some(Level::Auth))) => Some(without_privacy(line, "auth")),
        (_, Some(Some(_))) => None,
        _ => {
            let mut s = Setting::new("SNMP access or notification", ProtocolType::Other, line);
            s.note("snmp.versions", versions);
            s.unknown("snmp.securityLevel.notRecognised");
            Some(s)
        }
    }
}

/// Version 3 for a user who shows no key.
pub(super) fn without_protection(line: u32, level: &'static str) -> Setting {
    let mut s = Setting::new("SNMP access or notification", ProtocolType::Other, line);
    s.version("3");
    s.note("snmp.versions", "3");
    no_auth(&mut s, level);
    s
}

/// Version 3 for a user whose messages are signed and not encrypted.
pub(super) fn without_privacy(line: u32, level: &'static str) -> Setting {
    let mut s = Setting::new("SNMP access or notification", ProtocolType::Other, line);
    s.version("3");
    s.note("snmp.versions", "3");
    s.note("snmp.securityLevel", level);
    signed_only(&mut s);
    s
}

// Process only option positions. A credential value can itself look like a flag.
fn notification(line: u32, mut args: &[&str]) -> Setting {
    let mut s = Setting::new("SNMP notification settings", ProtocolType::Other, line);
    let (mut version, mut level, mut auth, mut privacy) = (None, None, None, None);
    // These come first, and are no options with one letter.
    while let ["-profile" | "-name" | "-tag", _, rest @ ..] = args {
        args = rest;
    }
    loop {
        let (option, value) = match args {
            [dest] if !dest.starts_with('-') => break,
            ["-d", rest @ ..] => {
                args = rest;
                continue;
            }
            // The value stands behind the letter or in the next word.
            [word, rest @ ..] if takes_a_value(word) => match (word.get(2..), rest) {
                (Some(""), [value, rest @ ..]) => {
                    args = rest;
                    (word.get(..2), *value)
                }
                (Some(value), _) if !value.is_empty() => {
                    args = rest;
                    (word.get(..2), value)
                }
                _ => {
                    s.unknown("snmp.options.notRecognised");
                    return s;
                }
            },
            _ => {
                s.unknown("snmp.options.notRecognised");
                return s;
            }
        };
        match option {
            Some("-v") => version = Some(unquoted(value).to_ascii_lowercase()),
            Some("-l") => level = Some(value),
            Some("-a") => auth = Some(value),
            Some("-x") => privacy = Some(value),
            _ => {}
        }
    }
    match version.as_deref() {
        None => s.note("snmp.versions", DEFAULT),
        Some("1") => return access(line, "1"),
        Some("2c") => return access(line, "2c"),
        Some("3") => {
            s.version("3");
            s.note("snmp.versions", "3");
            match level.map(Level::of_option) {
                Some(Some(Level::Priv)) => {
                    s.note("snmp.securityLevel", "authPriv");
                    algorithms(&mut s, line, auth, privacy);
                }
                Some(Some(Level::Auth)) => {
                    s.note("snmp.securityLevel", "authNoPriv");
                    signed_only(&mut s);
                    algorithms(&mut s, line, auth, None);
                    s.note("snmp.privacy", "disabled");
                }
                Some(Some(Level::None)) => no_auth(&mut s, "noAuthNoPriv"),
                None => s.note("snmp.securityLevel", DEFAULT),
                Some(None) => s.unknown("snmp.securityLevel.notRecognised"),
            }
        }
        _ => s.unknown("snmp.version.notRecognised"),
    }
    s
}

fn directive(line: u32, cmd: &str, args: &[&str], trap: bool) -> Option<Setting> {
    let versions = match cmd {
        "createuser" => return Some(user(line, args, true)),
        "rouser" | "rwuser" if !trap => return Some(user(line, args, false)),
        "authuser" if trap => return Some(user(line, args.get(1..).unwrap_or_default(), false)),
        "authcommunity" if trap && args.len() >= 2 => "1, 2c",
        "rocommunity" | "rwcommunity" | "rocommunity6" | "rwcommunity6"
            if !trap && !args.is_empty() =>
        {
            "1, 2c"
        }
        "com2sec" | "com2sec6" | "com2secunix" if args.len() >= 3 => "1, 2c",
        "trapsink" if !trap && !args.is_empty() => "1",
        "trap2sink" | "informsink" if !trap && !args.is_empty() => "2c",
        "trapsess" if !trap => return Some(notification(line, args)),
        // Which level a group has is said by the rule for its access.
        "group" if args.len() >= 3 => match model(args.get(1)) {
            Some("3") | None => return None,
            Some(versions) => versions,
        },
        "access" => return rule_for_a_group(line, args),
        _ => return None,
    };
    Some(access(line, versions))
}

pub(super) fn access(line: u32, versions: &'static str) -> Setting {
    let mut s = Setting::new("SNMP access or notification", ProtocolType::Other, line);
    s.note("snmp.versions", versions);
    if !versions.contains(',') {
        s.version(versions);
    }
    if versions != "3" {
        s.note(
            "protocol.noEncryption",
            "SNMP community messages have no encryption",
        );
        s.note(
            "protocol.weakVersion",
            "SNMPv1 or SNMPv2c community access or notifications",
        );
    }
    s
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let client = view.name().eq_ignore_ascii_case("snmp.conf");
    let mut defaults = Defaults::default();
    let trap = match view.name().to_ascii_lowercase().as_str() {
        "snmp.conf" | "snmpd.conf" => false,
        "snmptrapd.conf" => true,
        _ => return Ok(()),
    };
    let rel = view.rel().to_string();
    let Some(data) = network::text(view, cx, &[], out)? else {
        return Ok(());
    };
    for (i, raw) in data.lines().enumerate() {
        let Some(words) = fields(raw) else {
            out.partly_read = true;
            continue;
        };
        let Some((name, args)) = words.split_first() else {
            continue;
        };
        let line = u32::try_from(i + 1).unwrap_or(u32::MAX);
        let cmd = name.to_ascii_lowercase();
        if client {
            defaults.take(line, &cmd, args, out);
            continue;
        }
        if matches!(cmd.as_str(), "rouser" | "rwuser")
            && args.first() == Some(&"-s")
            && (args.len() < 3 || !args.get(1).is_some_and(|v| v.eq_ignore_ascii_case("usm")))
        {
            out.partly_read = true;
            continue;
        }
        if let Some(s) = directive(line, &cmd, args, trap) {
            s.emit(&rel, out);
        } else if matches!(
            cmd.as_str(),
            "com2sec"
                | "com2sec6"
                | "com2secunix"
                | "authcommunity"
                | "rocommunity"
                | "rwcommunity"
                | "rocommunity6"
                | "rwcommunity6"
                | "trapsink"
                | "trap2sink"
                | "informsink"
                | "setaccess"
                | "authgroup"
                | "authaccess"
                | "include"
                | "includefile"
                | "includedir"
        ) {
            out.partly_read = true;
        }
    }
    if client {
        defaults.emit(&rel, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::model::Family;
    use crate::readers::network::{at, scan};

    #[test]
    fn comments_lookalike_files_and_algorithm_words_in_opaque_positions_are_ignored() {
        for (name,data) in [
            ("manual.conf","createUser FILLER MD5 FILLER DES FILLER\n"),
            ("snmpd.conf","# rocommunity FILLER\n; createUser FILLER MD5 FILLER\nno trapsink FILLER\ntext rocommunity FILLER\n"),
            ("snmptrapd.conf","createUser FILLER MD5 \"FILLER DES FILLER\n# authCommunity FILLER FILLER\n"),
        ] {
            assert!(scan(name,data).assets.is_empty());
        }
        let found=scan("snmpd.conf","createUser FILLER SHA \"FILLER DES # FILLER\" AES FILLER\ntrapsess -c -v1 -v3 FILLER\n");
        assert!(at(&found, 1, Family::Aes));
        assert!(!at(&found, 1, Family::Des));
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("protocol.noEncryption")));
    }

    #[test]
    fn users_have_separate_authentication_and_privacy_fields() {
        for file in ["snmpd.conf", "snmptrapd.conf"] {
            let found = scan(
                file,
                "createUser FILLER MD5 \"FILLER FILLER\" DES FILLER\n\
                createUser -e FILLER FILLER SHA FILLER AES FILLER\n\
                createUser FILLER SHA-256 FILLER AES256 FILLER\n\
                createUser FILLER FILLER FILLER FILLER FILLER\n",
            );
            assert!(at(&found, 1, Family::Des));
            assert!(at(&found, 2, Family::Aes));
            assert!(at(&found, 3, Family::Aes));
            for (line, hash) in [(1, "HMAC-MD5"), (2, "HMAC-SHA-1"), (3, "HMAC-SHA-256")] {
                assert!(found
                    .assets
                    .iter()
                    .any(|a| a.name == hash && a.occurrences.iter().any(|o| o.line == Some(line))));
            }
            assert!(found
                .assets
                .iter()
                .any(|a| a.properties.contains_key("snmp.auth.notRecognised")
                    && a.properties.contains_key("snmp.privacy.notRecognised")));
        }
    }

    #[test]
    fn community_access_and_versioned_notifications_report_no_encryption() {
        let found = scan(
            "snmpd.conf",
            "rocommunity FILLER\nrwcommunity6 FILLER\n\
            com2sec -Cn FILLER FILLER default FILLER\ntrapsink FILLER FILLER\n\
            trap2sink FILLER FILLER\ninformsink FILLER FILLER\n\
            trapsess -v 1 -c FILLER FILLER\ngroup FILLER v1 FILLER\n\
            access FILLER FILLER v2c noauth exact FILLER FILLER FILLER\n",
        );
        let versions: Vec<_> = found
            .assets
            .iter()
            .filter(|a| a.properties.contains_key("protocol.noEncryption"))
            .filter_map(|a| a.properties.get("snmp.versions").map(String::as_str))
            .collect();
        assert_eq!(
            versions,
            ["1, 2c", "1, 2c", "1, 2c", "1", "2c", "2c", "1", "1", "2c"]
        );
        let traps = scan("snmptrapd.conf", "authCommunity log,execute FILLER\n");
        assert!(traps
            .assets
            .iter()
            .any(|a| a.properties.contains_key("protocol.noEncryption")));
    }

    #[test]
    fn notifications_use_only_explicit_and_enabled_security_options() {
        let found = scan(
            "snmpd.conf",
            "trapsess -v 3 -u FILLER -l authPriv -a SHA -A FILLER -x AES -X FILLER FILLER\n\
            trapsess -v3 -l authNoPriv -a MD5 -A FILLER -x DES -X FILLER FILLER\n\
            trapsess -c FILLER FILLER\nrouser FILLER priv\n",
        );
        assert!(at(&found, 1, Family::Hmac));
        assert!(at(&found, 1, Family::Aes));
        assert!(at(&found, 2, Family::Hmac));
        assert!(!at(&found, 2, Family::Des));
        assert!(found.assets.iter().any(|a| a.occurrences[0].line == Some(3)
            && a.properties
                .get("snmp.versions")
                .is_some_and(|v| v == "left to the default")));
        assert!(found.assets.iter().any(|a| a.occurrences[0].line == Some(4)
            && a.properties
                .get("snmp.securityLevel")
                .is_some_and(|v| v == "priv")));
    }

    #[test]
    fn flag_shaped_opaque_fields_cannot_select_a_version_or_algorithm() {
        let found=scan("snmpd.conf","trapsess -v3 -u -v1 -l noAuthNoPriv -a MD5 -x DES FILLER\ntrapsess -v3 -l FILLER -u FILLER FILLER\n");
        assert!(found
            .assets
            .iter()
            .all(|a| a.spec().is_none()
                && a.properties.get("snmp.versions").is_some_and(|v| v == "3")));
        assert_eq!(
            found
                .assets
                .iter()
                .filter(|a| a.properties.contains_key("protocol.noEncryption"))
                .count(),
            1
        );
        assert!(found.assets.iter().any(|a| a
            .properties
            .get("snmp.securityLevel")
            .is_some_and(|v| v == "noAuthNoPriv")
            && a.properties.contains_key("protocol.noEncryption")));
        assert!(found.assets.iter().any(|a| a
            .properties
            .contains_key("snmp.securityLevel.notRecognised")));
    }

    #[test]
    fn explicit_user_access_does_not_imply_a_particular_cipher() {
        for (file, line) in [
            ("snmpd.conf", "rouser FILLER auth"),
            ("snmptrapd.conf", "authUser log FILLER priv"),
        ] {
            let found = scan(file, line);
            assert!(found.assets.iter().any(|a| a
                .properties
                .get("snmp.versions")
                .is_some_and(|v| v == "3")
                && a.properties
                    .get("snmp.privacy")
                    .is_some_and(|v| v == "left to the default")));
            assert!(!found.assets.iter().any(|a| a.spec().is_some()));
        }
    }

    /// The entry of a line, as its name, its notes and its findings.
    fn entry(found: &crate::model::Found, line: u32) -> Vec<(String, String, Vec<&str>)> {
        let note = |a: &crate::model::Asset, name: &str| {
            a.properties
                .get(name)
                .cloned()
                .unwrap_or_else(|| "-".into())
        };
        found
            .assets
            .iter()
            .filter(|a| a.spec().is_none() && a.occurrences[0].line == Some(line))
            .map(|a| {
                let marks = [
                    "protocol.integrityOnly",
                    "protocol.noEncryption",
                    "protocol.weakVersion",
                    "snmp.options.notRecognised",
                    "snmp.securityLevel.notRecognised",
                ];
                (
                    note(a, "snmp.versions"),
                    note(a, "snmp.securityLevel"),
                    marks
                        .into_iter()
                        .filter(|mark| a.properties.contains_key(*mark))
                        .collect(),
                )
            })
            .collect()
    }

    /// What is said of messages that are signed and not encrypted.
    const SIGNED: [&str; 2] = ["protocol.integrityOnly", "protocol.noEncryption"];

    #[test]
    fn the_options_of_a_notification_are_read_as_net_snmp_reads_them() {
        const LEVEL: &str = "snmp.securityLevel.notRecognised";
        const OPTIONS: &str = "snmp.options.notRecognised";
        for (options, level, marks, algorithms) in [
            (
                "-v 3 -l authPriv -a SHA-256 -A FILLER -x AES -X FILLER 192.0.2.1:162",
                "authPriv",
                vec![],
                vec!["AES-CFB", "HMAC-SHA-256"],
            ),
            (
                "-v3 -lauthpriv -aSHA-256 -AFILLER -xAES -XFILLER 192.0.2.1",
                "authPriv",
                vec![],
                vec!["AES-CFB", "HMAC-SHA-256"],
            ),
            (
                "-name FILLER -tag FILLER -v 3 -l \"PRIV\" -d -L n -a \"sha\" -x \"aes\" FILLER",
                "authPriv",
                vec![],
                vec!["AES-CFB", "HMAC-SHA-1"],
            ),
            (
                "-v 3 -l 3 -a SHA -x AES FILLER",
                "authPriv",
                vec![],
                vec!["AES-CFB", "HMAC-SHA-1"],
            ),
            (
                "-v 3 -l authnopriv -a MD5 -x DES FILLER",
                "authNoPriv",
                SIGNED.to_vec(),
                vec!["HMAC-MD5"],
            ),
            (
                "-v 3 -l anp -l nanp -a MD5 -x DES FILLER",
                "noAuthNoPriv",
                vec!["protocol.noEncryption"],
                vec![],
            ),
            (
                "-v 3 -l NOAUTH FILLER",
                "noAuthNoPriv",
                vec!["protocol.noEncryption"],
                vec![],
            ),
            (
                "-v 3 -l noauthnopriv -a MD5 FILLER",
                "noAuthNoPriv",
                vec!["protocol.noEncryption"],
                vec![],
            ),
            ("-v 3 -l FILLER -a MD5 FILLER", "-", vec![LEVEL], vec![]),
            // An error since release 5.0 (`snmp_parse_args.c`).
            (
                "-v 3 -l authPriv -a SHA -p 162 FILLER",
                "-",
                vec![OPTIONS],
                vec![],
            ),
            ("-v 3 -l authPriv -a", "-", vec![OPTIONS], vec![]),
            ("-v 3 -l", "-", vec![OPTIONS], vec![]),
        ] {
            let found = scan(
                "snmpd.conf",
                &format!("#trapsess -v1 F\ntrapsess {options}\n"),
            );
            let versions = if marks == [OPTIONS] { "-" } else { "3" };
            assert_eq!(
                entry(&found, 2),
                [(versions.into(), level.into(), marks)],
                "{options}"
            );
            let mut names: Vec<_> = found
                .assets
                .iter()
                .filter(|a| a.spec().is_some())
                .map(|a| a.name.as_str())
                .collect();
            names.sort_unstable();
            assert_eq!(names, algorithms, "{options}");
        }
        assert_eq!(
            entry(&scan("snmpd.conf", "trapsess -v 2C -c FILLER FILLER\n"), 1)[0].0,
            "2c"
        );
    }

    #[test]
    fn the_level_of_a_user_may_be_written_in_any_case_and_an_unknown_one_is_said() {
        for (level, says, marks) in [
            ("noauth", "noauth", vec!["protocol.noEncryption"]),
            ("NOAUTH", "noauth", vec!["protocol.noEncryption"]),
            ("noAuthNoPriv", "noauth", vec!["protocol.noEncryption"]),
            ("\"noauth\" .1.3", "noauth", vec!["protocol.noEncryption"]),
            ("Auth", "auth", SIGNED.to_vec()),
            ("authNoPriv", "auth", SIGNED.to_vec()),
            ("PRIV", "priv", vec![]),
            ("authPriv", "priv", vec![]),
            ("", "left to the default", vec![]),
            ("# noauth", "left to the default", vec![]),
            ("noau", "-", vec!["snmp.securityLevel.notRecognised"]),
        ] {
            for (file, rule) in [
                ("snmpd.conf", "rouser"),
                ("snmpd.conf", "rwuser -s usm"),
                ("snmptrapd.conf", "authUser log"),
            ] {
                let found = scan(file, &format!("{rule} FILLER {level}\n"));
                assert_eq!(
                    entry(&found, 1),
                    [("3".into(), says.into(), marks.clone())],
                    "{rule} {level}"
                );
            }
        }
    }

    #[test]
    fn the_security_model_any_lets_communities_in() {
        let community = vec!["protocol.noEncryption", "protocol.weakVersion"];
        for (rule, versions, level, marks) in [
            (
                "group FILLER any FILLER",
                "1, 2c, 3",
                "-",
                community.clone(),
            ),
            (
                "group FILLER ANY FILLER",
                "1, 2c, 3",
                "-",
                community.clone(),
            ),
            ("group FILLER V1 FILLER", "1", "-", community.clone()),
            ("group FILLER v2c FILLER", "2c", "-", community.clone()),
            (
                "access FILLER \"\" any noauth exact all none none",
                "1, 2c, 3",
                "-",
                community.clone(),
            ),
            (
                "access FILLER \"\" v2c noauth exact all none none",
                "2c",
                "-",
                community.clone(),
            ),
            (
                "access FILLER \"\" usm noAuthNoPriv exact all none none",
                "3",
                "noauth",
                vec!["protocol.noEncryption"],
            ),
            (
                "access FILLER \"\" usm auth exact all none none",
                "3",
                "auth",
                SIGNED.to_vec(),
            ),
            // A community has no signature: only users get in.
            (
                "access FILLER \"\" any authNoPriv exact all none none",
                "3",
                "auth",
                SIGNED.to_vec(),
            ),
            (
                "access FILLER \"\" any FILLER exact all none none",
                "1, 2c, 3",
                "-",
                vec!["snmp.securityLevel.notRecognised"],
            ),
            (
                "access FILLER \"\" usm",
                "3",
                "-",
                vec!["snmp.securityLevel.notRecognised"],
            ),
        ] {
            let found = scan("snmpd.conf", &format!("{rule}\n"));
            assert_eq!(
                entry(&found, 1),
                [(versions.into(), level.into(), marks)],
                "{rule}"
            );
            assert!(!found.partly_read, "{rule}");
        }
        // Users alone, a comment, and a line that is cut off.
        for rule in [
            "group FILLER usm FILLER",
            "access FILLER \"\" any priv exact all none none",
            "access FILLER \"\" usm authPriv exact all none none",
            "# group FILLER any FILLER",
            "group FILLER any",
        ] {
            assert!(scan("snmpd.conf", rule).assets.is_empty(), "{rule}");
        }
    }
}
