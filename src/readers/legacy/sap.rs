//! Profiles of SAP (`DEFAULT.PFL` and the profiles of the instances): the
//! lists of cipher suites, the protection of SNC, and the form in which
//! passwords are stored.
//!
//! The first number of a list of suites stands for versions and options of
//! TLS. What its single bits mean is in no public document of SAP that was
//! found, so the number is named as not known. Of 918 SAP says in public that
//! it does not work with versions above TLS 1.2, and only that is reported.
//!
//! Sources, all on the SAP Help Portal and read on 22 December 2026: Setting
//! the Profile Parameters for Using SSL; Setting the SNC Profile Parameters;
//! Profile Parameters for Logon and Password; and the Checklist for Support
//! Backbone Update, section 2.4 (the number 918).

use super::{lines, network, Setting};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Family, Found, HashAlg, ProtocolType};
use std::collections::{BTreeMap, BTreeSet};

/// The property that says that password hashes of the old form are made.
pub(crate) const OLD_HASHES: &str = "sap.password.oldHashes";
/// Its value where nothing but the old form is made.
pub(crate) const ONLY_OLD: &str = "only hashes of the old form are made";
/// The property with the protection that SNC gives.
pub(crate) const SNC: &str = "sap.snc.protection";

/// The property with the highest version of TLS, where the versions below it
/// are not known.
pub(crate) const HIGHEST_VERSION: &str = "tls.versions.highest";

const WORDS: &[&str] = &[
    "ssl/ciphersuites",
    "ssl/client_ciphersuites",
    "icm/ssl_config",
    "snc/enable",
    "login/password_",
];

/// The words that such a file has when it holds something for this reader.
pub(super) fn words() -> &'static [&'static str] {
    WORDS
}

/// Whether a file is a profile: by its ending, or as a file without one in
/// the folder `profile` of a system.
pub(super) fn is_profile(rel: &str) -> bool {
    let mut parts = rel.rsplit('/');
    let name = parts.next().unwrap_or("");
    let ending = name.rsplit_once('.').map(|(_, ending)| ending);
    match ending {
        Some(ending) => ending.eq_ignore_ascii_case("pfl"),
        None => {
            let mut pieces = name.splitn(3, '_');
            let sid = pieces.next().unwrap_or_default();
            let instance = pieces.next().unwrap_or_default();
            parts.next() == Some("profile")
                || (sid.len() == 3
                    && sid.bytes().all(|b| b.is_ascii_alphanumeric())
                    && instance.len() >= 3
                    && instance.bytes().all(|b| b.is_ascii_alphanumeric())
                    && instance.bytes().rev().take(2).all(|b| b.is_ascii_digit())
                    && pieces.next().is_some_and(|host| !host.is_empty()))
        }
    }
}

type Values<'a> = BTreeMap<String, (u32, &'a str)>;

/// The parameters by name. Of a parameter that stands twice, the last counts.
fn values(text: &str) -> Values<'_> {
    lines(text)
        .filter(|(_, line)| !line.starts_with(['#', '*']))
        .filter_map(|(at, line)| {
            let (name, value) = line.split_once('=')?;
            Some((name.trim().to_ascii_lowercase(), (at, value.trim())))
        })
        .collect()
}

/// One list of cipher suites: a number, groups, names with `!`, `-` and `+`
/// before them, and after them the groups for the key exchange.
fn suites(setting: &mut Setting, line: u32, value: &str) {
    let items: Vec<&str> = value
        .split(|c: char| c == ':' || c.is_whitespace())
        .filter(|word| !word.is_empty())
        .take(500)
        .collect();
    let removed: BTreeSet<String> = items
        .iter()
        .filter_map(|word| word.strip_prefix(['!', '-']))
        .map(str::to_ascii_uppercase)
        .collect();
    let mut groups: Vec<&'static str> = Vec::new();
    for word in items {
        if word.starts_with(['!', '-']) {
            continue;
        }
        if let Ok(number) = word.parse::<u32>() {
            if number == 918 {
                setting.note(HIGHEST_VERSION, "TLS 1.2");
            }
            setting.note(
                "sap.tls.options",
                format!("{number}: which versions and options it stands for is not known"),
            );
            continue;
        }
        let last = word.starts_with('+');
        let name = word.trim_start_matches('+').to_ascii_uppercase();
        if removed.contains(&name) {
            continue;
        }
        let known: Option<&'static str> = ["HIGH", "MEDIUM", "LOW", "PFS", "EC_HIGH", "ALL"]
            .into_iter()
            .find(|group| *group == name);
        if let Some(group) = known {
            if !groups.contains(&group) {
                groups.push(group);
            }
            continue;
        }
        match name.as_str() {
            "E3DES" | "3DES" => {
                setting.algorithm(line, "encryption", AlgorithmSpec::new(Family::TripleDes));
                if last {
                    setting.note("sap.tls.tripleDes", "at the end of the list");
                }
            }
            "ENULL" | "NULL" => setting.note(
                "protocol.noEncryption",
                "the list of cipher suites names those that do not encrypt",
            ),
            "EXPORT" => setting.note(
                "tls.permits.export",
                "the list names the export cipher suites",
            ),
            _ => {
                let curve = name
                    .strip_prefix("EC_")
                    .map(|curve| curve.replacen('P', "P-", 1))
                    .and_then(|curve| names::curve(&curve));
                match curve {
                    Some(curve) => setting.algorithm(
                        line,
                        "keyExchange",
                        AlgorithmSpec::new(Family::Ecdh).on(curve),
                    ),
                    None => setting.suite(line, word.trim_start_matches('+')),
                }
            }
        }
    }
    if !groups.is_empty() {
        setting.note(
            "sap.tls.groups",
            format!(
                "{}: which cipher suites they hold depends on the library of SAP",
                groups.join(", ")
            ),
        );
    }
}

/// SNC between SAP systems and their clients.
fn snc(values: &Values<'_>, rel: &str, out: &mut Found) {
    let Some((line, enabled)) = values.get("snc/enable") else {
        return;
    };
    let mut setting = Setting::new("SAP SNC settings", ProtocolType::Other, *line);
    if *enabled != "1" {
        setting.note(SNC, "SNC is switched off");
        setting.emit(rel, out);
        return;
    }
    let level = |name: &str| {
        let (_, value) = values.get(name)?;
        Some(match *value {
            "1" => (1, "authentication only"),
            "2" => (2, "integrity without encryption"),
            "3" => (3, "encryption"),
            "9" => (9, "the highest level that is set"),
            _ => (0, "a value that is not known"),
        })
    };
    let most = level("snc/data_protection/max");
    let used = level("snc/data_protection/use");
    let effective = match used {
        Some((9, _)) => most,
        other => other,
    };
    setting.note(
        SNC,
        match effective {
            Some((_, words)) => words,
            None => network::DEFAULT,
        },
    );
    if let Some((1 | 2, words)) = effective {
        setting.note(
            "protocol.noEncryption",
            format!("SNC of this system gives {words}"),
        );
    }
    if let Some((_, words)) = level("snc/data_protection/min") {
        setting.note("sap.snc.leastAccepted", words);
    }
    let open: Vec<&str> = ["cpic", "gui", "r3int_rfc", "rfc"]
        .into_iter()
        .filter(|kind| {
            values
                .get(&format!("snc/accept_insecure_{kind}"))
                .is_some_and(|(_, value)| *value == "1")
        })
        .collect();
    if !open.is_empty() {
        setting.note("sap.snc.acceptedWithoutSnc", open.join(", "));
    }
    setting.emit(rel, out);
}

/// The form in which passwords are stored.
fn passwords(values: &Values<'_>, rel: &str, out: &mut Found) {
    let old = values.get("login/password_downwards_compatibility");
    let hash = values.get("login/password_hash_algorithm");
    let Some((line, _)) = old.or(hash) else {
        return;
    };
    let mut setting = Setting::new("SAP password settings", ProtocolType::Other, *line);
    if let Some((_, value)) = old {
        match *value {
            "0" => setting.note(OLD_HASHES, "no hashes of the old form are made"),
            "1" | "2" | "3" | "4" => setting.note(
                OLD_HASHES,
                "hashes of the old form are made beside the current ones",
            ),
            "5" => setting.note(OLD_HASHES, ONLY_OLD),
            _ => setting.unknown("sap.password.notRecognised"),
        }
    }
    // With 5 no hash of the current form is made.
    let in_effect = old.is_none_or(|(_, value)| *value != "5");
    if let Some((line, value)) = hash {
        for part in value.split(',') {
            let Some((name, value)) = part.split_once('=') else {
                continue;
            };
            let value = value.trim();
            match name.trim().to_ascii_lowercase().as_str() {
                "algorithm" => {
                    // `iSSHA-512`: iterated and salted.
                    let known = [
                        ("SHA-1", HashAlg::Sha1),
                        ("SHA-256", HashAlg::Sha256),
                        ("SHA-384", HashAlg::Sha384),
                        ("SHA-512", HashAlg::Sha512),
                    ]
                    .into_iter()
                    .find(|(hash, _)| value.eq_ignore_ascii_case(&format!("iS{hash}")));
                    match known {
                        Some((name, hash)) => {
                            setting.note("sap.password.hash", name);
                            if in_effect {
                                setting.algorithm(*line, "passwordHash", hash.spec());
                            }
                        }
                        None => setting.unknown("sap.password.notRecognised"),
                    }
                }
                "iterations" => {
                    if let Ok(count) = value.parse::<u64>() {
                        setting.note("sap.password.iterations", count.to_string());
                        if in_effect {
                            setting.note("passwordHash.lowestCost", count.to_string());
                        }
                    } else {
                        setting.unknown("sap.password.notRecognised");
                    }
                }
                _ => {}
            }
        }
    }
    setting.emit(rel, out);
}

pub(super) fn read(text: &str, rel: &str, out: &mut Found) {
    let values = values(text);
    for (name, label) in [
        ("ssl/ciphersuites", "SAP TLS settings for servers"),
        ("ssl/client_ciphersuites", "SAP TLS settings for clients"),
    ] {
        if let Some((line, value)) = values.get(name) {
            let mut setting = Setting::new(label, ProtocolType::Tls, *line);
            suites(&mut setting, *line, value);
            setting.emit(rel, out);
        }
    }
    for (name, (line, value)) in &values {
        let config = name.strip_prefix("icm/ssl_config_");
        if !config.is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())) {
            continue;
        }
        let list = value.split(',').find_map(|part| {
            let (name, list) = part.split_once('=')?;
            name.trim().eq_ignore_ascii_case("CIPHERS").then_some(list)
        });
        if let Some(list) = list {
            let label = "SAP TLS settings of a port";
            let mut setting = Setting::new(label, ProtocolType::Tls, *line);
            suites(&mut setting, *line, list);
            setting.emit(rel, out);
        }
    }
    if let Some((line, value)) = values.get("icm/https/verify_client") {
        let mut setting = Setting::new("SAP client certificates", ProtocolType::Tls, *line);
        match *value {
            "0" => setting.note("tls.clientCertificates", "not asked for"),
            "1" => setting.note("tls.clientCertificates", "accepted"),
            "2" => setting.note("tls.clientCertificates", "required"),
            _ => setting.unknown("tls.clientCertificates.notRecognised"),
        }
        setting.emit(rel, out);
    }
    snc(&values, rel, out);
    passwords(&values, rel, out);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Asset;
    use crate::readers::network::{at, scan};

    fn named<'a>(found: &'a Found, name: &str) -> &'a Asset {
        found
            .assets
            .iter()
            .find(|a| a.name == name)
            .unwrap_or_else(|| panic!("no {name}: {:?}", found.assets))
    }

    fn rules(found: Found) -> Vec<String> {
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        inventory
            .findings
            .iter()
            .map(|f| format!("{}[{}]", f.rule, f.severity.as_str()))
            .collect()
    }

    #[test]
    fn an_old_profile_is_read_and_the_number_is_not_guessed() {
        let found = scan(
            "usr/sap/ABC/SYS/profile/DEFAULT.PFL",
            "# a profile\nSAPDBHOST = filler\nssl/ciphersuites = MEDIUM:HIGH:+e3DES\n\
             ssl/client_ciphersuites = 918:PFS:HIGH::EC_P256\nsnc/enable = 1\n\
             login/password_downwards_compatibility = 5\n",
        );
        assert!(at(&found, 3, Family::TripleDes) && at(&found, 4, Family::Ecdh));
        let server = named(&found, "SAP TLS settings for servers");
        assert!(server.properties["sap.tls.groups"].starts_with("MEDIUM, HIGH: "));
        assert_eq!(
            server.properties["sap.tls.tripleDes"],
            "at the end of the list"
        );
        let client = named(&found, "SAP TLS settings for clients");
        assert_eq!(client.properties[HIGHEST_VERSION], "TLS 1.2");
        assert!(client.properties["sap.tls.options"].ends_with("is not known"));
        let snc = named(&found, "SAP SNC settings");
        assert_eq!(snc.properties[SNC], network::DEFAULT);
        let rules = rules(found);
        for rule in [
            "weak/triple-des[high]",
            "quantum/tls13-left-out[low]",
            "weak/password-hash[high]",
        ] {
            assert!(rules.iter().any(|r| r == rule), "{rule}: {rules:?}");
        }
    }

    #[test]
    fn what_a_list_takes_out_and_what_is_not_known() {
        let found = scan(
            "DEFAULT.PFL",
            "ssl/ciphersuites = 135:PFS:HIGH:!e3DES:e3DES:!eNULL::EC_P256:EC_HIGH\n\
             login/password_downwards_compatibility = 5\n\
             login/password_downwards_compatibility = 0\n\
             login/password_hash_algorithm = encoding=RFC2307, algorithm=iSSHA-512, iterations=15000, saltsize=256\n",
        );
        assert!(!at(&found, 1, Family::TripleDes));
        let server = named(&found, "SAP TLS settings for servers");
        assert_eq!(
            server.properties["sap.tls.options"],
            "135: which versions and options it stands for is not known"
        );
        assert!(!server.properties.contains_key("protocol.noEncryption"));
        let passwords = named(&found, "SAP password settings");
        assert_eq!(
            passwords.properties[OLD_HASHES],
            "no hashes of the old form are made"
        );
        assert_eq!(passwords.properties["sap.password.hash"], "SHA-512");
        assert_eq!(passwords.properties["sap.password.iterations"], "15000");
        assert!(!rules(found).iter().any(|r| r.starts_with("weak/")));
    }

    #[test]
    fn snc_without_encryption_and_lists_of_ports() {
        let found = scan(
            "profile/ABC_D00_host",
            "snc/enable = 1\nsnc/data_protection/max = 3\nsnc/data_protection/min = 1\n\
             snc/data_protection/use = 9\nsnc/accept_insecure_rfc = 1\n\
             icm/ssl_config_0 = CRED=SAPSSLX.pse,VCLIENT=1,CIPHERS=HIGH:eNULL:EXPORT:NEWGROUP\n\
             icm/HTTPS/verify_client = 2\n",
        );
        let snc = named(&found, "SAP SNC settings");
        assert_eq!(snc.properties[SNC], "encryption");
        assert_eq!(
            snc.properties["sap.snc.leastAccepted"],
            "authentication only"
        );
        assert_eq!(snc.properties["sap.snc.acceptedWithoutSnc"], "rfc");
        assert!(!snc.properties.contains_key("protocol.noEncryption"));
        let port = named(&found, "SAP TLS settings of a port");
        for name in [
            "protocol.noEncryption",
            "tls.permits.export",
            "tls.cipherSuites.notRecognised",
        ] {
            assert!(port.properties.contains_key(name), "{name}");
        }
        assert_eq!(
            named(&found, "SAP client certificates").properties["tls.clientCertificates"],
            "required"
        );
        let found = scan(
            "START.pfl",
            "snc/enable = 1\nsnc/data_protection/max = 1\nsnc/data_protection/use = 9\n",
        );
        assert!(rules(found).contains(&"weak/no-encryption[critical]".to_string()));
        let found = scan("a.pfl", "snc/enable = 0\n");
        assert_eq!(
            named(&found, "SAP SNC settings").properties[SNC],
            "SNC is switched off"
        );
        assert!(rules(found).is_empty());
    }

    #[test]
    fn a_password_hash_of_one_round_is_weak() {
        let line = |algorithm: &str, rounds: &str| {
            format!(
                "login/password_hash_algorithm = encoding=RFC2307, algorithm={algorithm}{rounds}\n"
            )
        };
        let weak = "weak/password-hash[high]".to_string();
        for (text, one, hash) in [
            (line("iSSHA-1", ", iterations=1"), true, Some("SHA-1")),
            (
                line("ISSHA-256", ",iterations=1, saltsize=96"),
                true,
                Some("SHA-256"),
            ),
            (line("iSSHA-1", ", iterations=1024"), false, Some("SHA-1")),
            (
                line("iSSHA-512", ", iterations=15000"),
                false,
                Some("SHA-512"),
            ),
            (line("iSSHA-1", ""), false, Some("SHA-1")),
            // The last of two counts.
            (
                line("iSSHA-1", ", iterations=1") + &line("iSSHA-512", ", iterations=15000"),
                false,
                Some("SHA-512"),
            ),
            (
                format!("# {}", line("iSSHA-1", ", iterations=1")),
                false,
                None,
            ),
        ] {
            let found = scan("DEFAULT.PFL", &text);
            let names: Vec<&str> = found
                .assets
                .iter()
                .filter(|asset| asset.spec().is_some())
                .map(|asset| asset.name.as_str())
                .collect();
            assert_eq!(names, hash.into_iter().collect::<Vec<_>>(), "{text}");
            assert_eq!(rules(found).contains(&weak), one, "{text}");
        }
        // Only hashes of the old form are made.
        let text =
            line("iSSHA-1", ", iterations=1") + "login/password_downwards_compatibility = 5\n";
        assert!(scan("DEFAULT.PFL", &text)
            .assets
            .iter()
            .all(|a| a.spec().is_none()));
    }

    #[test]
    fn a_number_of_rounds_that_is_none_is_said() {
        let unknown = |rounds: &str| {
            let line = format!(
                "login/password_hash_algorithm = algorithm=iSSHA-512, iterations={rounds}\n"
            );
            let found = scan("DEFAULT.PFL", &line);
            assert_eq!(
                found.assets.iter().filter(|a| a.name == "SHA-512").count(),
                1
            );
            let mut unknown = found.assets.iter();
            unknown.any(|a| a.properties.contains_key("sap.password.notRecognised"))
        };
        for rounds in ["FILLER", "", "-1", "1e4"] {
            assert!(unknown(rounds), "{rounds}");
        }
        assert!(!unknown("15000"));
    }

    #[test]
    fn other_files_of_that_name_give_nothing() {
        assert!(scan("a.pfl", "a = 1\nssl = yes\n").assets.is_empty());
        assert!(scan("home/profile", "ssl/ciphersuites = e3DES\n")
            .assets
            .is_empty());
        assert!(scan("a.pfl", "ssl/ciphersuites\nssl/ciphersuites =\n")
            .assets
            .iter()
            .all(|a| a.spec().is_none()));
    }
}
