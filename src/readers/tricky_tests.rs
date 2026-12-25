//! What is easy to get wrong, tried on every kind of settings file: settings
//! that are commented out, a file that ends in the middle, and the same file
//! in another form.

use std::collections::BTreeSet;

use super::tests::scan;
use super::told_tests::SETTINGS;
use crate::model::{Asset, AssetKind, Found};

/// The signs that begin a comment in the files of [`SETTINGS`], each by the
/// manual of the program. `<!--` and `/*` stand around the whole text.
const COMMENTS: &[(&str, &[&str])] = &[
    ("nginx.conf", &["#"]),
    ("httpd.conf", &["#"]),
    ("haproxy.cfg", &["#"]),
    ("openssl.cnf", &["#"]),
    ("lighttpd.conf", &["#"]),
    ("main.cf", &["#"]),
    ("a.ovpn", &["#", ";"]),
    ("tunnel.conf", &["#", ";"]),
    ("java.security", &["#", "!"]),
    ("envoy.yaml", &["#"]),
    ("CURRENT.pol", &["#"]),
    ("gnutls.config", &["#", ";"]),
    ("nss.config", &["#"]),
    (".gitconfig", &["#", ";"]),
    ("sshd_config", &["#"]),
    ("ipsec.conf", &["#"]),
    ("swanctl.conf", &["#"]),
    ("krb5.conf", &["#", ";"]),
    ("wg0.conf", &["#"]),
    ("wg0.nmconnection", &["#"]),
    ("wg0.netdev", &["#", ";"]),
    ("network", &["#"]),
    ("running-config", &["!"]),
    ("junos.conf", &["#"]),
    ("fortigate.conf", &["#"]),
    ("mikrotik.rsc", &["#"]),
    ("paloalto.set", &["#"]),
    ("snmpd.conf", &["#"]),
    ("wpa_supplicant.conf", &["#"]),
    ("wireless", &["#"]),
    ("stunnel.conf", &["#", ";"]),
    ("a.reg", &[";"]),
    ("server.properties", &["#", "!"]),
    ("elasticsearch.yml", &["#"]),
    ("cassandra.yaml", &["#"]),
    ("node.yml", &["#"]),
    ("ring.yaml", &["#"]),
    ("mongod.conf", &["#"]),
    ("rabbitmq.conf", &["#"]),
    ("qm.mqsc", &["*"]),
    ("filebeat.yml", &["#"]),
    ("grafana.ini", &["#", ";"]),
    ("zabbix_agentd.conf", &["#"]),
    ("kibana.yml", &["#"]),
    ("pgbouncer.ini", &["#", ";"]),
    ("turnserver.conf", &["#"]),
    ("ocserv.conf", &["#"]),
    ("fluent.conf", &["#"]),
    ("pjsip.conf", &[";"]),
    ("asterisk/http.conf", &[";"]),
    ("sssd.conf", &["#", ";"]),
    ("rsyslog.conf", &["#", "/*"]),
    ("appsettings.json", &["//", "/*"]),
    ("application.properties", &["#", "!"]),
    ("server.xml", &["<!--"]),
    ("ingress.yaml", &["#"]),
    ("gateway.yaml", &["#"]),
    ("main.tf", &["#", "//", "/*"]),
    ("vault.hcl", &["#", "//", "/*"]),
    ("login.defs", &["#"]),
    ("postgresql.conf", &["#"]),
    ("sequoia.config", &["#"]),
    ("template.yaml", &["#"]),
    ("slapd.conf", &["#"]),
    ("smb.conf", &["#", ";"]),
    ("sqlnet.ora", &["#"]),
    ("app.properties", &["#", "!"]),
    ("web.config", &["<!--"]),
    ("gpg.conf", &["#"]),
    ("application.yml", &["#"]),
    ("site.yml", &["#"]),
    ("old.pol", &["#"]),
    ("ipsec-tools.conf", &["#"]),
    ("setkey.conf", &["#"]),
    ("mosquitto.conf", &["#"]),
    ("crypttab", &["#"]),
    ("snmp.conf", &["#"]),
    ("racoon.conf", &["#"]),
    ("hostapd.conf", &["#"]),
    ("site.nmconnection", &["#"]),
    ("config.xml", &["<!--"]),
    ("bigip.conf", &["#"]),
    ("export.rsc", &["#"]),
    ("pa.conf", &["#"]),
    ("ABC_D00_host", &["#"]),
    ("common-password", &["#"]),
    ("chrony.keys", &["#"]),
    ("xrdp.ini", &["#", ";"]),
    (".curlrc", &["#"]),
    (".wgetrc", &["#"]),
    ("vsftpd.conf", &["#"]),
    ("nrpe.cfg", &["#"]),
    ("proftpd.conf", &["#"]),
    ("sip.conf", &[";"]),
    ("a.test.zone", &[";"]),
];

fn read(name: &str, text: &str) -> Found {
    scan(name, text.as_bytes().to_vec())
}

/// The algorithms of a file with their lines, and with `protocols` the
/// settings of protocols too.
fn entries(found: &Found, protocols: bool) -> BTreeSet<(String, u32)> {
    let wanted = |kind: &AssetKind| match kind {
        AssetKind::Algorithm(_) => true,
        AssetKind::Protocol(_) => protocols,
        _ => false,
    };
    let assets = found.assets.iter().filter(|asset| wanted(&asset.kind));
    assets
        .flat_map(|asset| {
            let places = asset.occurrences.iter();
            places.map(|place| (asset.name.clone(), place.line.unwrap_or(0)))
        })
        .collect()
}

/// A text with a sign in front of each line, at its start or behind its
/// indentation.
fn commented(text: &str, mark: &str) -> Vec<String> {
    let each = |change: &dyn Fn(&str) -> String| -> String {
        text.lines().map(|line| change(line) + "\n").collect()
    };
    match mark {
        "<!--" => vec![format!("<!--\n{text}-->\n")],
        "/*" => vec![format!("/*\n{text}*/\n")],
        _ => vec![
            each(&|line| format!("{mark}{line}")),
            each(&|line| format!("{mark} {line}")),
            each(&|line| {
                let words = line.trim_start();
                let blank = &line[..line.len() - words.len()];
                format!("{blank}{mark}{words}")
            }),
        ],
    }
}

/// Whether an entry only says that a file leaves something to its default:
/// it names no old version, no suite and no algorithm.
fn names_nothing(asset: &Asset) -> bool {
    match &asset.kind {
        AssetKind::Protocol(protocol) => {
            !asset.properties.contains_key("protocol.weakVersion")
                && protocol.cipher_suites.is_empty()
                && protocol.related.is_empty()
        }
        _ => false,
    }
}

#[test]
fn settings_that_are_commented_out_are_not_in_use() {
    let mut wrong = Vec::new();
    for (name, text) in SETTINGS {
        let marks = COMMENTS.iter().find(|(file, _)| file == name);
        let (_, marks) = marks.unwrap_or_else(|| panic!("{name}: which sign begins a comment?"));
        for text in marks.iter().flat_map(|mark| commented(text, mark)) {
            let mut found = read(name, &text);
            found.assets.retain(|asset| !names_nothing(asset));
            let entries = entries(&found, true);
            let said = found.partly_read || found.not_understood.is_some();
            if said || !entries.is_empty() {
                wrong.push(format!("{name}: {entries:?}, said: {said}\n{text}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What stood in front of the cut is read as in the whole file, or the file
/// is said to be not read as a whole.
#[test]
fn a_file_that_ends_in_the_middle_is_read_to_there_or_said_to_be_cut() {
    let mut wrong = Vec::new();
    for (name, text) in SETTINGS {
        let whole = entries(&read(name, text), false);
        let mut end = 0;
        for (number, line) in (1u32..).zip(text.split_inclusive('\n')) {
            end += line.len();
            let found = read(name, &text[..end]);
            let here = entries(&found, false);
            let said = found.partly_read || found.not_understood.is_some();
            let missing = whole
                .iter()
                .any(|entry| entry.1 <= number && !here.contains(entry));
            if !here.is_subset(&whole) || (missing && !said) {
                wrong.push(format!("{name}, line {number}: {here:?} of {whole:?}"));
            }
        }
        // In the middle of a word nothing breaks either.
        for end in (0..text.len()).filter(|end| text.is_char_boundary(*end)) {
            let _ = read(name, &text[..end]);
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn the_same_file_in_another_form_gives_the_same_answer() {
    let mut wrong = Vec::new();
    for (name, text) in SETTINGS {
        let whole = entries(&read(name, text), true);
        let wide = |order: fn(u16) -> [u8; 2], mark: [u8; 2]| {
            let units = text.encode_utf16().flat_map(order);
            mark.into_iter().chain(units).collect::<Vec<u8>>()
        };
        for (what, bytes) in [
            ("line ends of Windows", text.replace('\n', "\r\n").into()),
            ("a mark at the front", format!("\u{feff}{text}").into()),
            ("no end of the last line", text.trim_end().into()),
            ("blank lines behind it", format!("{text}\n  \n\n").into()),
            ("blanks at the end", text.replace('\n', "  \n").into()),
            ("UTF-16", wide(u16::to_le_bytes, [0xFF, 0xFE])),
            (
                "UTF-16, big end first",
                wide(u16::to_be_bytes, [0xFE, 0xFF]),
            ),
        ] {
            let here = entries(&scan(name, bytes), true);
            if here != whole {
                wrong.push(format!("{name}, {what}: {here:?} instead of {whole:?}"));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}
