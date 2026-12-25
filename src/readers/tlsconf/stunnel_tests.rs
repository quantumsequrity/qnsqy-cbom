//! The versions of stunnel: each expected answer is worked out from
//! `options.c` and `ctx.c` of stunnel by hand.

use super::tests::{protocols, scan};
use crate::model::Found;

const SERVICE: &str = "[a]\naccept = 443\nconnect = 80\n";

/// The findings for old versions: the rule, the entry and its line.
fn weak(found: Found) -> Vec<String> {
    let mut inv = crate::model::Inventory::new(1000);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    let mut out: Vec<String> = inv
        .findings
        .iter()
        .filter(|f| f.rule == "weak/protocol-version")
        .map(|f| {
            let asset = inv.assets().find(|a| a.bom_ref == f.asset).unwrap();
            let version = asset.name.split(" settings").next().unwrap();
            format!("{version}:{}", asset.occurrences[0].line.unwrap())
        })
        .collect();
    out.sort();
    out
}

/// Each entry with its version, its line and the versions of its block.
fn told(text: &str) -> Vec<String> {
    protocols(&scan("stunnel.conf", text))
        .iter()
        .map(|a| {
            assert_eq!(a.properties["tls.product"], "stunnel");
            format!(
                "{}:{} [{}]",
                a.name.split(" settings").next().unwrap(),
                a.occurrences[0].line.unwrap(),
                a.properties["tls.versions"]
            )
        })
        .collect()
}

/// A property of the first entry, empty when it is not there.
fn property(text: &str, name: &str) -> String {
    let found = scan("stunnel.conf", text);
    let all = protocols(&found);
    all[0].properties.get(name).cloned().unwrap_or_default()
}

fn service(lines: &str) -> String {
    format!("{SERVICE}{lines}")
}

/// The versions of the one service with these lines, from line 4 on.
#[track_caller]
fn versions(lines: &str, wanted: &str, weak_ones: &[&str]) {
    let text = service(lines);
    assert_eq!(property(&text, "tls.versions"), wanted, "{lines}");
    assert_eq!(weak(scan("stunnel.conf", &text)), weak_ones, "{lines}");
}

#[test]
fn options_turn_versions_off() {
    let old = "sslVersion = all\noptions = NO_SSLv2\noptions = NO_SSLv3\n";
    versions(
        old,
        "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3",
        &["TLS 1.0:4", "TLS 1.1:4"],
    );
    versions(
        &format!("{old}options = NO_TLSv1\n"),
        "TLS 1.1, TLS 1.2, TLS 1.3",
        &["TLS 1.1:4"],
    );
    let clean = format!("{old}options = NO_TLSv1\noptions = NO_TLSv1_1\n");
    versions(&clean, "TLS 1.2, TLS 1.3", &[]);
    assert_eq!(
        told(&service(&clean)),
        [
            "TLS 1.2:4 [TLS 1.2, TLS 1.3]",
            "TLS 1.3:4 [TLS 1.2, TLS 1.3]"
        ]
    );
    // Capital letters, blanks and tabs make no difference.
    versions(
        "\tSSLVERSION\t=\tALL\n  Options=no_tlsv1\n OPTIONS  =\tNO_TLSV1_1 \n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    // The options alone, and those that name several versions.
    versions(
        "options = NO_TLSv1\noptions = NO_TLSv1_1\n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    versions(
        "sslVersion = all\noptions = NO_DTLSv1\noptions = NO_TLSv1_1\n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    versions(
        "sslVersionMin = TLSv1\noptions = NO_TLSv1\noptions = NO_TLSv1_3\n",
        "TLS 1.1, TLS 1.2",
        &["TLS 1.1:4"],
    );
    versions(
        "options = NO_TLSv1\nsslVersionMax = TLSv1.1\n",
        "TLS 1.1",
        &["TLS 1.1:4"],
    );
}

#[test]
fn options_in_a_comment_turn_nothing_off() {
    for sign in ["#", ";", "  ; "] {
        versions(
            &format!("sslVersion = all\n{sign}options = NO_TLSv1\n{sign}options = -NO_SSLv3\n"),
            "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3",
            &["TLS 1.0:4", "TLS 1.1:4"],
        );
    }
}

#[test]
fn a_dash_takes_an_option_back_wherever_it_stands() {
    for lines in [
        "sslVersionMin = TLSv1.1\noptions = NO_TLSv1_1\noptions = -NO_TLSv1_1\n",
        "sslVersionMin = TLSv1.1\noptions = -NO_TLSv1_1\noptions = NO_TLSv1_1\n",
    ] {
        versions(lines, "TLS 1.1, TLS 1.2, TLS 1.3", &["TLS 1.1:4"]);
    }
    assert_eq!(
        property(
            &service("options = -NO_TLSv1\nsslVersion = all\noptions = NO_TLSv1\n"),
            "tls.setting.notInEffect"
        ),
        "line 6 (options): line 4 turns TLS 1.0 on, and that counts wherever it stands"
    );
}

#[test]
fn ssl_3_is_off_unless_a_dash_turns_it_on() {
    versions(
        "sslVersionMin = SSLv3\nsslVersionMax = TLSv1\n",
        "TLS 1.0",
        &["TLS 1.0:4"],
    );
    versions(
        "sslVersionMin = SSLv3\nsslVersionMax = TLSv1\noptions = -NO_SSLv3\n",
        "SSL 3.0, TLS 1.0",
        &["SSL 3.0:4", "TLS 1.0:4"],
    );
    let all = "sslVersion = all\noptions = -NO_SSLv3\noptions = NO_TLSv1\noptions = NO_TLSv1_1\n";
    versions(all, "SSL 3.0, TLS 1.2, TLS 1.3", &["SSL 3.0:4"]);
    assert_eq!(
        property(&service(all), "tls.versions.note"),
        "\"all\" is read as TLS 1.0 and later: what it stands for depends on the TLS library; \
         line 5 turns on SSL 3.0, which stunnel turns off by itself: it is on where the TLS \
         library still has it"
    );
    // Alone it says nothing of the other versions.
    versions("options = -NO_SSLv3\n", "SSL 3.0", &["SSL 3.0:4"]);
    assert_eq!(
        property(&service("options = -NO_SSLv3\n"), "tls.versions.note"),
        "line 4 turns on SSL 3.0, which stunnel turns off by itself: it is on where the TLS \
         library still has it, and where stunnel has no lowest version of its own (some have TLS \
         1.0)"
    );
    // Below the lowest version it does nothing.
    versions(
        "sslVersionMin = TLSv1.2\noptions = -NO_SSLv3\n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    // SSL 2.0 is there only in a program without a lowest version.
    versions(
        "sslVersion = all\noptions = -NO_SSLv2\noptions = NO_TLSv1\noptions = NO_TLSv1_1\n",
        "SSL 2.0, TLS 1.2, TLS 1.3",
        &["SSL 2.0:4"],
    );
    versions(
        "sslVersionMin = TLSv1.2\noptions = -NO_SSLv2\n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    // SSL 3.0 alone is a method of its own in an old OpenSSL.
    versions("sslVersion = SSLv3\n", "SSL 3.0", &["SSL 3.0:4"]);
    assert!(
        property(&service("sslVersion = SSLv3\n"), "tls.versions.note")
            .starts_with("line 4 asks for SSL 3.0 alone: stunnel speaks it when it was built with")
    );
    versions("sslVersion = SSLv3\noptions = NO_SSLv3\n", "none", &[]);
}

#[test]
fn the_last_line_for_a_limit_counts() {
    versions(
        "sslVersionMin = TLSv1\nsslVersion = TLSv1.2\n",
        "TLS 1.2",
        &[],
    );
    assert_eq!(
        property(
            &service("sslVersionMin = TLSv1\nsslVersion = TLSv1.2\n"),
            "tls.setting.notInEffect"
        ),
        "line 4 (lowest version): line 5 sets it again, and the last one counts"
    );
    // `sslVersion` sets both limits, and the line after it changes one.
    versions(
        "sslVersion = TLSv1\nsslVersionMax = TLSv1.2\n",
        "TLS 1.0, TLS 1.1, TLS 1.2",
        &["TLS 1.0:4", "TLS 1.1:4"],
    );
    versions(
        "sslVersion = all\nsslVersionMin = TLSv1.2\n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    versions(
        "sslVersionMin = TLSv1.2\nsslVersion = all\n",
        "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3",
        &["TLS 1.0:4", "TLS 1.1:4"],
    );
    versions(
        "sslVersionMin = TLSv1.2\nsslVersionMax = TLSv1.2\nsslVersionMax = all\n",
        "TLS 1.2, TLS 1.3",
        &[],
    );
    versions(
        "sslVersion = TLSv1.2\nsslVersionMin = all\n",
        "TLS 1.0, TLS 1.1, TLS 1.2",
        &["TLS 1.0:4", "TLS 1.1:4"],
    );
    versions("sslVersion = TLSv1\nsslVersion = TLSv1.3\n", "TLS 1.3", &[]);
}

#[test]
fn a_service_begins_with_what_stands_above_the_first_one() {
    let text = "sslVersion = all\noptions = NO_TLSv1\n[a]\naccept = 1\n[b]\naccept = 2\n\
                options = NO_TLSv1_1\n[c]\naccept = 3\noptions = -NO_TLSv1\nsslVersionMax = TLSv1.1\n";
    assert_eq!(
        told(text),
        [
            "TLS 1.1:1 [TLS 1.1, TLS 1.2, TLS 1.3]",
            "TLS 1.2:1 [TLS 1.1, TLS 1.2, TLS 1.3]",
            "TLS 1.3:1 [TLS 1.1, TLS 1.2, TLS 1.3]",
            "TLS 1.0:10 [TLS 1.0, TLS 1.1]",
            "TLS 1.1:10 [TLS 1.0, TLS 1.1]",
            "TLS 1.2:7 [TLS 1.2, TLS 1.3]",
            "TLS 1.3:7 [TLS 1.2, TLS 1.3]",
        ]
    );
    // The first service has only a cipher list of its own.
    let text = "sslVersion = TLSv1\n[a]\naccept = 1\nciphers = AES128-SHA\n";
    assert_eq!(told(text), ["TLS 1.0:4 [TLS 1.0]"]);
    assert_eq!(
        property(text, "tls.versions.note"),
        "this service takes over line 1, above the first service"
    );
    // What every service replaces is in use nowhere.
    let text = "sslVersion = TLSv1\n[a]\naccept = 1\nsslVersion = TLSv1.2\n  [b, \"x\"]\n\
                accept = 2\nsslVersion = TLSv1.3\n";
    assert_eq!(
        told(text),
        [
            "TLS:1 [stated with each service of the file]",
            "TLS 1.2:4 [TLS 1.2]",
            "TLS 1.3:7 [TLS 1.3]"
        ]
    );
    assert_eq!(
        property(text, "tls.setting.notInEffect"),
        "line 1 (versions): every service of the file sets them itself"
    );
    assert!(weak(scan("stunnel.conf", text)).is_empty());
    // Two services with one name are two services.
    let text = "[a]\naccept = 1\nsslVersion = TLSv1\n[a]\naccept = 2\nsslVersion = TLSv1.2\n";
    assert_eq!(told(text), ["TLS 1.0:3 [TLS 1.0]", "TLS 1.2:6 [TLS 1.2]"]);
}

#[test]
fn settings_that_allow_nothing_say_so() {
    for (lines, note) in [
        (
            "sslVersionMin = TLSv1.2\nsslVersionMax = TLSv1\n",
            "the lowest version is above the highest one, and stunnel does not start",
        ),
        (
            "sslVersion = TLSv1\noptions = NO_TLSv1\n",
            "the options turn off every version that the other lines allow, or that stunnel has",
        ),
        (
            "options = NO_SSL_MASK\n",
            "the options turn off every version that the other lines allow, or that stunnel has",
        ),
    ] {
        versions(lines, "none", &[]);
        assert_eq!(property(&service(lines), "tls.versions.note"), note);
    }
}

#[test]
fn what_stunnel_does_not_know_is_said() {
    for (lines, void, wanted) in [
        (
            "sslVersionMin = TLSv1.1\noptions = NO_TLSv1.1\n",
            "line 5 (options): stunnel has no option \"NO_TLSv1.1\", and does not start with it",
            "TLS 1.1, TLS 1.2, TLS 1.3",
        ),
        (
            "sslVersionMin = TLSv1.1\noptions = 0x10000000\n",
            "line 5 (options): stunnel has no option \"0x10000000\", and does not start with it",
            "TLS 1.1, TLS 1.2, TLS 1.3",
        ),
        (
            "sslVersionMin = TLSv1.1\noptions = NO_TLSv1_1 NO_TLSv1\n",
            "line 5 (options): stunnel has no option \"NO_TLSv1_1 NO_TLSv1\", and does not start \
             with it",
            "TLS 1.1, TLS 1.2, TLS 1.3",
        ),
        (
            "sslVersionMin = TLSv1.1\noptions",
            "line 5 (options): there is no equal sign, and stunnel does not start",
            "TLS 1.1, TLS 1.2, TLS 1.3",
        ),
        (
            "sslVersionMin = TLSv1.1\nsslVersion = TLS",
            "line 5 (versions): \"TLS\" is no version for stunnel here, and it does not start with \
             it",
            "TLS 1.1, TLS 1.2, TLS 1.3",
        ),
    ] {
        versions(lines, wanted, &["TLS 1.1:4"]);
        assert_eq!(property(&service(lines), "tls.setting.notInEffect"), void);
    }
    // An option of another kind changes nothing and is no mistake.
    let text = service("sslVersion = TLSv1.2\noptions = NO_TICKET\noptions = -NO_COMPRESSION\n");
    assert_eq!(told(&text), ["TLS 1.2:4 [TLS 1.2]"]);
    assert_eq!(property(&text, "tls.setting.notInEffect"), "");
}

#[test]
fn options_that_repeat_the_default_leave_the_versions_open() {
    // The cipher list of such a file is read as well.
    let text = service("options = NO_SSLv2\noptions = NO_SSLv3\nciphers = DES-CBC3-SHA\n");
    assert_eq!(
        told(&text),
        [
            "TLS:4 [left to stunnel and the TLS library: the file does not say which version of \
          TLS is the lowest]"
        ]
    );
    let found = scan("stunnel.conf", &text);
    assert!(found.assets.iter().any(|a| a.name.starts_with("3DES")));
    // The same name in the file of another program is none of stunnel.
    assert!(scan("app.conf", "options = NO_TLSv1\n").assets.is_empty());
}

#[test]
fn a_command_for_openssl_counts_after_the_settings_of_stunnel() {
    // `conf_init` of `ctx.c` comes last, wherever the line stands.
    for lines in [
        "sslVersion = all\nconfig = MinProtocol:TLSv1.2\n",
        "config = minprotocol:TLSv1.2\nsslVersion = all\n",
        "sslVersionMin = TLSv1\nconfig = Protocol:-TLSv1, -TLSv1.1\n",
        "options = -NO_TLSv1\nconfig = Protocol:-ALL,TLSv1.2,+TLSv1.3\n",
        "config = MinProtocol:TLSv1\nconfig = MinProtocol:TLSv1.2\n",
    ] {
        versions(lines, "TLS 1.2, TLS 1.3", &[]);
    }
    // It can also allow more.
    versions(
        "sslVersion = TLSv1.2\nconfig = MinProtocol:TLSv1.1\n",
        "TLS 1.1, TLS 1.2",
        &["TLS 1.1:4"],
    );
    versions(
        "sslVersionMin = TLSv1.2\nconfig = MinProtocol:SSLv3\nconfig = Protocol:ALL,-TLSv1\n",
        "SSL 3.0, TLS 1.1, TLS 1.2, TLS 1.3",
        &["SSL 3.0:4", "TLS 1.1:4"],
    );
    let text = service("sslVersionMin = TLSv1.2\nconfig = MinProtocol:TLSv1.3\n");
    assert_eq!(told(&text), ["TLS 1.3:4 [TLS 1.3]"]);
    assert_eq!(
        property(&text, "tls.setting.notInEffect"),
        "line 4 (lowest version): a line \"config\" sets it again, and counts after it"
    );
    assert_eq!(
        property(&text, "tls.versions.note"),
        "line 5 (config) is for OpenSSL, and counts after the settings of stunnel"
    );
    // In a comment it does nothing, and what OpenSSL does not take is said.
    versions(
        "sslVersionMin = TLSv1.1\n;config = MinProtocol:TLSv1.2\n",
        "TLS 1.1, TLS 1.2, TLS 1.3",
        &["TLS 1.1:4"],
    );
    for bad in [
        "MinProtocol",
        "MinProtocol:",
        "MinProtocol:tlsv1.2",
        "Protocol:-TLSv1_1",
        "Protocol:,-TLSv1.1",
    ] {
        let text = service(&format!("sslVersionMin = TLSv1.2\nconfig = {bad}\n"));
        assert_eq!(property(&text, "tls.versions"), "TLS 1.2, TLS 1.3", "{bad}");
        assert_eq!(
            property(&text, "tls.setting.notInEffect"),
            format!("line 5 (config): OpenSSL does not take \"{bad}\", and stunnel does not start")
        );
    }
}

#[test]
fn the_first_command_of_a_service_replaces_those_above() {
    let text =
        "config = MinProtocol:TLSv1.2\nsslVersion = all\n[a]\naccept = 1\nconnect = 2\n[b]\n\
                accept = 3\nconnect = 4\nconfig = MaxProtocol:TLSv1.2\n";
    assert_eq!(
        told(text),
        [
            "TLS 1.2:1 [TLS 1.2, TLS 1.3]",
            "TLS 1.3:1 [TLS 1.2, TLS 1.3]",
            "TLS 1.0:9 [TLS 1.0, TLS 1.1, TLS 1.2]",
            "TLS 1.1:9 [TLS 1.0, TLS 1.1, TLS 1.2]",
            "TLS 1.2:9 [TLS 1.0, TLS 1.1, TLS 1.2]",
        ]
    );
}

#[test]
fn a_command_that_is_not_read_is_said() {
    let text = service("sslVersion = TLSv1.2\nconfig = CipherString:DES-CBC3-SHA\n");
    let found = scan("stunnel.conf", &text);
    assert!(found.partly_read);
    assert_eq!(
        property(&text, "tls.versions.note"),
        "line 5 hands CipherString to OpenSSL, and that is not read"
    );
    // A service that has nothing else is not passed over.
    let text = format!("{text}[b]\naccept = 1\nconnect = 2\nconfig = Groups:P-256\n");
    assert!(told(&text)
        .iter()
        .any(|entry| entry.starts_with("TLS:9 [left to")));
    // Commands of another kind are none of cryptography.
    let text = service("sslVersion = TLSv1.2\nconfig = VerifyMode:Peer\n");
    assert!(!scan("stunnel.conf", &text).partly_read);
}

#[test]
fn quotes_are_a_part_of_the_value() {
    let text = service("sslVersionMin = TLSv1.1\noptions = \"NO_TLSv1_1\"\n");
    assert_eq!(told(&text).len(), 3);
    assert_eq!(
        property(&text, "tls.setting.notInEffect"),
        "line 5 (options): stunnel has no option \"\"NO_TLSv1_1\"\", and does not start with it"
    );
    let text = service("sslVersion = \"TLSv1.2\"\n");
    assert_eq!(told(&text), ["TLS 1.2:4 [TLS 1.2]"]);
    assert_eq!(
        property(&text, "tls.setting.notInEffect"),
        "line 4 (versions): \"\"TLSv1.2\"\" is no version for stunnel here, and it does not start \
         with it"
    );
}

#[test]
fn fips_mode_has_no_ssl_3_alone() {
    let lines = "[a]\naccept = 1\nconnect = 2\nsslVersion = SSLv3\n";
    let text = format!("fips = no\nFIPS = Yes\n{lines}");
    assert_eq!(property(&text, "tls.versions"), "none");
    assert_eq!(
        property(&text, "tls.versions.note"),
        "line 6 asks for SSL 3.0 alone, and with \"fips = yes\" in line 2 stunnel does not start \
         with it, or has it off"
    );
    for before in [
        ";fips = yes\n",
        "fips = no\n",
        "fips = yes\nfips = no\n",
        "",
    ] {
        let text = format!("{before}{lines}");
        assert_eq!(property(&text, "tls.versions"), "SSL 3.0", "{before}");
    }
    let text = format!("fips = yes\n{}", lines.replace("SSLv3", "TLSv1.2"));
    assert_eq!(told(&text), ["TLS 1.2:5 [TLS 1.2]"]);
}
