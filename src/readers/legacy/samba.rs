//! Samba policy values. Scope is reported without share names.
use super::{cipher, lines, network, AlgorithmSpec, Family, Found, ProtocolType, Setting};
use crate::model::HashAlg;
use crate::readers::services::directory;
use crate::readers::tlsconf::Policy;
use std::collections::BTreeMap;

/// smb.conf(5): a text for GnuTLS, for the LDAP server of a domain controller.
/// It is added to the list that Samba has by itself.
const TLS_PRIORITY: &str = "tls.priority";

/// What is said of a list of algorithms from which all are taken out.
const NOTHING_LEFT: &str = "none";

fn parameter(name: &str, global: bool) -> Option<&'static str> {
    let name = name.trim().to_ascii_lowercase();
    Some(match name.as_str() {
        "smb encrypt" | "server smb encrypt" => "smb.serverEncryption",
        _ if !global => return None,
        "server min protocol" | "min protocol" => "smb.serverMinProtocol",
        "client min protocol" => "smb.clientMinProtocol",
        "server max protocol" | "max protocol" => "smb.serverMaxProtocol",
        "client max protocol" => "smb.clientMaxProtocol",
        "server signing" => "smb.serverSigning",
        "client signing" => "smb.clientSigning",
        "client smb encrypt" => "smb.clientEncryption",
        "ntlm auth" => "smb.ntlmAuth",
        "lanman auth" => "smb.lanmanAuth",
        "client lanman auth" => "smb.clientLanmanAuth",
        "client plaintext auth" => "smb.clientPlaintextAuth",
        "smb3 encryption algorithms" | "server smb3 encryption algorithms" => {
            "smb.encryptionAlgorithms"
        }
        "smb3 signing algorithms" | "server smb3 signing algorithms" => "smb.signingAlgorithms",
        "client smb3 encryption algorithms" => "smb.clientEncryptionAlgorithms",
        "client smb3 signing algorithms" => "smb.clientSigningAlgorithms",
        "tls priority" => TLS_PRIORITY,
        _ => return None,
    })
}

fn disabled(v: &str) -> bool {
    matches!(v, "no" | "off" | "false" | "never" | "disabled")
}

type Fields = BTreeMap<&'static str, (u32, String)>;

/// What a value of `ntlm auth` lets in, by smb.conf(5): `ntlmv1-permitted` is
/// also written `yes`, and `ntlmv2-only` is also written `no`. The second part
/// says whether NTLMv1 is among it, whose answer is made with single DES from
/// the MD4 hash of the password ([MS-NLMP], section 3.3.1).
fn ntlm(value: &str) -> Option<(&'static str, bool)> {
    Some(match value {
        "ntlmv1-permitted" | "yes" | "true" | "on" | "1" => {
            ("NTLMv1 (DES and MD4) and NTLMv2 (HMAC-MD5)", true)
        }
        "ntlmv2-only" | "no" | "false" | "off" | "0" => ("NTLMv2 (HMAC-MD5)", false),
        "mschapv2-and-ntlmv2-only" => (
            "NTLMv2 (HMAC-MD5), and NTLMv1 (DES and MD4) for MS-CHAPv2",
            true,
        ),
        _ => return None,
    })
}

/// Why a dialect must not be offered: those up to `NT1` are SMB 1. Samba takes
/// SMB2_02 as the lowest when nothing is set.
fn old_dialect(param: &str, dialect: &str) -> Option<&'static str> {
    let old = matches!(dialect, "CORE" | "COREPLUS" | "LANMAN1" | "LANMAN2" | "NT1");
    old.then_some(if param.ends_with("MaxProtocol") {
        "SMB 1 is the highest version that is allowed"
    } else {
        "SMB 1 is enabled"
    })
}

fn emit(fields: &Fields, global: bool, rel: &str, out: &mut Found) {
    for (&param, &(line, ref raw)) in fields {
        if param == TLS_PRIORITY {
            if directory::is_priority(raw) {
                let mut policy = Policy::new("Samba", "smb.conf", line);
                directory::priority(&mut policy, line, raw);
                policy.emit(rel, out);
            } else {
                let mut s = Setting::new("Samba security policy", ProtocolType::Tls, line);
                s.unknown("smb.policy.notRecognised");
                s.emit(rel, out);
            }
            continue;
        }
        let mut s = Setting::new("Samba security policy", ProtocolType::Other, line);
        s.note("smb.scope", if global { "global" } else { "share" });
        let value = raw.to_ascii_lowercase();
        if param == "smb.ntlmAuth" {
            if let Some((logon, first_version)) = ntlm(&value) {
                s.note(param, value);
                s.note("smb.logon", logon);
                if first_version {
                    s.algorithm(
                        line,
                        "authentication",
                        AlgorithmSpec::new(Family::Des).bits(56),
                    );
                    s.algorithm(line, "authentication", HashAlg::Md4.spec());
                }
                s.emit(rel, out);
                continue;
            }
        }
        if matches!(param, "smb.serverSigning" | "smb.clientSigning") && disabled(&value) {
            s.note(param, value);
            // smb.conf(5), `server signing`: "For the SMB2 protocol, by design,
            // signing cannot be disabled. In the case where SMB2 is negotiated,
            // if this parameter is set to disabled, it will be treated as
            // auto." A client then does not offer it.
            let why = if param == "smb.serverSigning" {
                "the server has signing switched off, so SMB 1 has none, and later versions \
                 sign only when the client requires it"
            } else {
                "the client does not offer to sign SMB messages"
            };
            s.note(network::NO_INTEGRITY, why);
            s.emit(rel, out);
            continue;
        }
        // smb.conf(5): `off` "globally will completely disable the encryption
        // feature for all connections", and "for a share has no effect".
        let encrypts = matches!(param, "smb.serverEncryption" | "smb.clientEncryption");
        if global && encrypts && (disabled(&value) || value == "0") {
            s.note(param, value);
            s.note("protocol.noEncryption", "SMB encryption is switched off");
            s.emit(rel, out);
            continue;
        }
        if disabled(&value) || value == "0" {
            out.off_lines.push((line, line));
            continue;
        }
        if param.ends_with("Protocol") {
            let v = value.to_ascii_uppercase();
            if matches!(
                v.as_str(),
                "CORE"
                    | "COREPLUS"
                    | "LANMAN1"
                    | "LANMAN2"
                    | "NT1"
                    | "SMB2"
                    | "SMB2_02"
                    | "SMB2_10"
                    | "SMB3"
                    | "SMB3_00"
                    | "SMB3_02"
                    | "SMB3_11"
            ) {
                if let Some(why) = old_dialect(param, &v) {
                    s.note("protocol.weakVersion", why);
                }
                s.note(param, v);
            } else {
                s.unknown("smb.protocol.notRecognised");
            }
        } else if param.ends_with("Algorithms") {
            let signing = matches!(
                param,
                "smb.signingAlgorithms" | "smb.clientSigningAlgorithms"
            );
            let client = matches!(
                param,
                "smb.clientEncryptionAlgorithms" | "smb.clientSigningAlgorithms"
            );
            // What switches them off. The signing of a server stays (see above).
            let control = match (client, signing) {
                (true, true) => Some("smb.clientSigning"),
                (true, false) => Some("smb.clientEncryption"),
                (false, true) => None,
                (false, false) => Some("smb.serverEncryption"),
            };
            if control
                .and_then(|name| fields.get(name))
                .is_some_and(|(_, v)| disabled(&v.to_ascii_lowercase()))
            {
                out.off_lines.push((line, line));
                continue;
            }
            let chosen: std::collections::BTreeSet<&str> = words_of_a_list(&value).collect();
            if chosen.is_empty() {
                s.note(param, NOTHING_LEFT);
                s.emit(rel, out);
                continue;
            }
            for word in chosen {
                let spec = if signing {
                    match word {
                        "aes-128-cmac" => {
                            Some(AlgorithmSpec::new(Family::Cmac).set("AES").bits(128))
                        }
                        "aes-128-gmac" => {
                            Some(AlgorithmSpec::new(Family::Gmac).set("AES").bits(128))
                        }
                        "hmac-sha256" => network::digest("sha256")
                            .map(|h| AlgorithmSpec::new(Family::Hmac).with_digest(h)),
                        _ => None,
                    }
                } else {
                    cipher(word).filter(|spec| spec.family == Family::Aes && spec.mode.is_some())
                };
                if let Some(spec) = spec {
                    s.algorithm(line, if signing { "mac" } else { "encryption" }, spec);
                } else {
                    s.unknown("smb.algorithm.notRecognised");
                }
            }
            s.note(param, "configured");
        } else if matches!(
            value.as_str(),
            "yes"
                | "1"
                | "true"
                | "required"
                | "mandatory"
                | "default"
                | "auto"
                | "if_required"
                | "desired"
                | "on"
                | "enabled"
        ) {
            match param {
                // The answer to the server is made with single DES from the LM
                // hash, which is single DES without salt ([MS-NLMP], 3.3.1).
                "smb.lanmanAuth" | "smb.clientLanmanAuth" => {
                    s.note(
                        "smb.logon",
                        "LM, also called LAN Manager (DES without salt)",
                    );
                    s.algorithm(
                        line,
                        "authentication",
                        AlgorithmSpec::new(Family::Des).bits(56),
                    );
                }
                "smb.clientPlaintextAuth" => s.note(
                    "protocol.noEncryption",
                    "the password goes in the clear to a server that takes no encrypted one",
                ),
                _ => {}
            }
            s.note(param, value);
        } else {
            s.unknown("smb.policy.notRecognised");
        }
        s.emit(rel, out);
    }
}

fn words_of_a_list(value: &str) -> impl Iterator<Item = &str> {
    value
        .split(|c: char| c == ',' || c.is_ascii_whitespace())
        .filter(|word| !word.is_empty())
}

/// The algorithms that a list leaves, by smb.conf(5) and `loadparm.c` of
/// Samba. A list that begins with a name is taken as it is, and a name with a
/// sign in it is none that Samba knows. One that begins with a sign changes
/// the list that is there: the default, or that of a line before. `None` where
/// it is too long.
fn list(param: &str, before: Option<&str>, value: &str) -> Option<String> {
    let value = value.to_ascii_lowercase();
    if words_of_a_list(&value).nth(64).is_some() {
        return None;
    }
    let mut words = words_of_a_list(&value).peekable();
    let signed = |word: &str| word.len() > 1 && word.starts_with(['-', '+']);
    if words.peek().is_none_or(|word| !signed(word)) {
        let names: Vec<&str> = words.filter(|word| !signed(word)).collect();
        return Some(names.join(","));
    }
    let default = if param.ends_with("ncryptionAlgorithms") {
        "aes-128-gcm,aes-128-ccm,aes-256-gcm,aes-256-ccm"
    } else {
        "aes-128-cmac,hmac-sha256"
    };
    let mut names: Vec<&str> = words_of_a_list(before.unwrap_or(default)).collect();
    for word in words {
        if let Some(name) = word.strip_prefix('-') {
            names.retain(|have| *have != name);
        } else if let Some(name) = word.strip_prefix('+') {
            if !names.contains(&name) {
                names.push(name);
            }
        } else {
            // "Unsupported list syntax": the rest is not taken.
            break;
        }
    }
    Some(names.join(","))
}

pub(super) fn read(data: &str, rel: &str, out: &mut Found) {
    let mut section = None;
    let mut fields = Fields::new();
    let mut input = lines(data);
    while let Some((line, raw)) = input.next() {
        if raw.starts_with(['#', ';']) {
            continue;
        }
        if raw.starts_with('[') {
            if let Some(global) = section {
                emit(&fields, global, rel, out);
            }
            fields.clear();
            section = raw
                .strip_prefix('[')
                .and_then(|v| v.strip_suffix(']'))
                .filter(|v| !v.trim().is_empty())
                .map(|v| v.trim().eq_ignore_ascii_case("global"));
            if section.is_none() {
                out.partly_read = true;
            }
            continue;
        }
        let Some((key, value)) = raw.split_once('=') else {
            continue;
        };
        let mut value = value.trim().to_owned();
        while value.ends_with('\\') {
            value.pop();
            let Some((_, next)) = input.next() else {
                out.partly_read = true;
                value.clear();
                break;
            };
            value.push_str(next);
        }
        if key.trim().eq_ignore_ascii_case("include") {
            out.partly_read = true;
        }
        if let Some(param) = section.and_then(|global| parameter(key, global)) {
            out.partly_read |= value.is_empty();
            let mut value = value.trim().to_owned();
            if param.ends_with("Algorithms") && !value.is_empty() {
                let before = fields.get(param).map(|(_, before)| before.as_str());
                match list(param, before, &value) {
                    Some(names) => value = names,
                    None => {
                        out.partly_read = true;
                        fields.remove(param);
                        continue;
                    }
                }
            }
            if let Some((line, _)) = fields.insert(param, (line, value)) {
                out.off_lines.push((line, line));
            }
        }
    }
    if let Some(global) = section {
        emit(&fields, global, rel, out);
    }
}

#[cfg(test)]
mod tests {
    use crate::model::{Family, Inventory};
    use crate::readers::network::{at, scan};

    fn note(line: &str, name: &str) -> Option<String> {
        let found = scan("smb.conf", &format!("[global]\n{line}\n"));
        found
            .assets
            .iter()
            .find_map(|asset| asset.properties.get(name).cloned())
    }

    fn rules(text: &str) -> Vec<&'static str> {
        let mut inv = Inventory::new(9);
        inv.absorb(scan("smb.conf", text));
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut rules: Vec<_> = inv.findings.iter().map(|finding| finding.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        rules
    }

    /// smb.conf(5): `yes` stands for `ntlmv1-permitted` and `no` for
    /// `ntlmv2-only`. LM and NTLMv1 are made with single DES.
    #[test]
    fn a_way_to_log_on_is_named_with_what_it_is_made_of() {
        for (value, logon, des) in [
            (
                "yes",
                Some("NTLMv1 (DES and MD4) and NTLMv2 (HMAC-MD5)"),
                true,
            ),
            (
                "ntlmv1-permitted",
                Some("NTLMv1 (DES and MD4) and NTLMv2 (HMAC-MD5)"),
                true,
            ),
            ("no", Some("NTLMv2 (HMAC-MD5)"), false),
            ("ntlmv2-only", Some("NTLMv2 (HMAC-MD5)"), false),
            (
                "mschapv2-and-ntlmv2-only",
                Some("NTLMv2 (HMAC-MD5), and NTLMv1 (DES and MD4) for MS-CHAPv2"),
                true,
            ),
            ("disabled", None, false),
            ("FILLER", None, false),
        ] {
            let text = format!("[global]\nntlm auth = {value}\n");
            let found = scan("smb.conf", &text);
            assert_eq!(
                note(&format!("ntlm auth = {value}"), "smb.logon").as_deref(),
                logon,
                "{value}"
            );
            assert_eq!(at(&found, 2, Family::Des), des, "{value}");
            assert_eq!(rules(&text).contains(&"weak/des"), des, "{value}");
        }
        for name in ["lanman auth", "client lanman auth"] {
            for (value, on) in [("yes", true), ("1", true), ("no", false), ("0", false)] {
                let found = scan("smb.conf", &format!("[global]\n{name} = {value}\n"));
                assert_eq!(at(&found, 2, Family::Des), on, "{name} = {value}");
            }
        }
    }

    /// smb.conf(5), `server smb encrypt`: off for all, off for a share.
    #[test]
    fn encryption_that_is_switched_off_for_all_is_a_finding() {
        for (text, off) in [
            ("[global]\nserver smb encrypt = off\n", true),
            ("[global]\nsmb encrypt = No\n", true),
            ("[global]\nclient smb encrypt = off\n", true),
            (
                "[global]\nserver smb encrypt = required\nserver smb encrypt = off\n",
                true,
            ),
            (
                "[global]\nserver smb encrypt = off\nsmb encrypt = required\n",
                false,
            ),
            ("[global]\n# server smb encrypt = off\n", false),
            ("[global]\nserver smb encrypt = if_required\n", false),
            ("[share]\nserver smb encrypt = off\n", false),
        ] {
            assert_eq!(rules(text).contains(&"weak/no-encryption"), off, "{text}");
        }
        let both = "[global]\nserver smb encrypt = off\nsmb3 encryption algorithms = AES-128-GCM\n";
        let found = scan("smb.conf", both);
        assert!(!at(&found, 3, Family::Aes));
        assert!(found.not_understood.is_none() && !found.partly_read);
    }

    #[test]
    fn a_list_with_signs_changes_the_list_that_is_there() {
        let sizes = |lines: &str| {
            let found = scan("smb.conf", &format!("[global]\n{lines}\n"));
            assert!(found.not_understood.is_none(), "{lines}");
            let mut names: Vec<String> = found
                .assets
                .iter()
                .filter(|asset| asset.spec().is_some())
                .map(|asset| asset.name.clone())
                .collect();
            names.sort();
            names.join(" ")
        };
        let name = "smb3 encryption algorithms =";
        for (lines, want) in [
            (
                format!("{name} -AES-128-CCM"),
                "AES-128-GCM AES-256-CCM AES-256-GCM",
            ),
            (
                format!("{name} -AES-128-GCM -AES-128-CCM"),
                "AES-256-CCM AES-256-GCM",
            ),
            (format!("{name} AES-128-GCM"), "AES-128-GCM"),
            (
                format!("{name} AES-128-GCM\n{name} +AES-256-GCM"),
                "AES-128-GCM AES-256-GCM",
            ),
            // One that begins with a name is the whole list.
            (
                format!("{name} AES-128-GCM, AES-128-CCM, -AES-128-CCM"),
                "AES-128-CCM AES-128-GCM",
            ),
            (
                format!("{name} -AES-128-GCM -AES-128-CCM -AES-256-GCM -AES-256-CCM"),
                "",
            ),
            (format!("; {name} -AES-128-CCM"), ""),
            (
                "server smb3 signing algorithms = -AES-128-CMAC".to_string(),
                "HMAC-SHA-256",
            ),
        ] {
            assert_eq!(sizes(&lines), want, "{lines}");
        }
    }

    /// The dialects up to NT1 are SMB 1, and a password in the clear is one.
    #[test]
    fn smb_1_and_a_password_in_the_clear_are_findings() {
        for (line, why) in [
            ("server min protocol = NT1", Some("SMB 1 is enabled")),
            ("min protocol = LANMAN2", Some("SMB 1 is enabled")),
            ("client min protocol = CORE", Some("SMB 1 is enabled")),
            (
                "server max protocol = NT1",
                Some("SMB 1 is the highest version that is allowed"),
            ),
            ("server min protocol = SMB2_02", None),
            ("client max protocol = SMB3", None),
        ] {
            assert_eq!(note(line, "protocol.weakVersion").as_deref(), why, "{line}");
            let found = rules(&format!("[global]\n{line}\n")).contains(&"weak/protocol-version");
            assert_eq!(found, why.is_some(), "{line}");
        }
        assert!(rules("[global]\nclient plaintext auth = yes\n").contains(&"weak/no-encryption"));
        assert!(rules("[global]\nclient plaintext auth = no\n").is_empty());
    }
}
