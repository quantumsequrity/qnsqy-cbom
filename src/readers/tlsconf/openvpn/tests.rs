//! Tunnels of OpenVPN, each with its exact answer.

use crate::model::{Asset, AssetKind, Basis, Finding, Found, Severity};
use crate::readers::tests::scan as scan_bytes;

fn scan(name: &str, text: &str) -> Found {
    scan_bytes(name, text.as_bytes().to_vec())
}

/// The entry for the settings, which is the only one.
fn tunnel(found: &Found) -> &Asset {
    let mut all = found
        .assets
        .iter()
        .filter(|asset| matches!(asset.kind, AssetKind::Protocol(_)));
    let first = all.next().expect("an entry for the settings");
    assert!(all.next().is_none(), "{:?}", found.assets);
    first
}

fn property<'a>(found: &'a Found, name: &str) -> Option<&'a str> {
    tunnel(found).properties.get(name).map(String::as_str)
}

/// The algorithms, each with its line, by line.
fn uses(found: &Found) -> Vec<(u32, &str)> {
    let mut all: Vec<(u32, &str)> = found
        .assets
        .iter()
        .filter(|asset| matches!(asset.kind, AssetKind::Algorithm(_)))
        .flat_map(|asset| {
            let places = asset.occurrences.iter();
            places.map(|place| (place.line.unwrap_or(0), asset.name.as_str()))
        })
        .collect();
    all.sort_unstable();
    all
}

fn findings(found: Found) -> Vec<Finding> {
    let mut inv = crate::model::Inventory::new(100);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    inv.findings
}

fn rules(found: Found) -> Vec<&'static str> {
    findings(found).iter().map(|f| f.rule).collect()
}

fn severity_of(found: Found, rule: &str) -> Option<Severity> {
    let all = findings(found);
    all.iter().find(|f| f.rule == rule).map(|f| f.severity)
}

const OPEN: &str = "weak/no-integrity";
const STATIC: &str = "OpenVPN tunnel with one static key, server.conf";
const TLS: &str = "TLS settings: OpenVPN, server.conf";

#[test]
fn ncp_disable_leaves_only_the_cipher() {
    for (text, cipher, line, void) in [
        (
            "cipher BF-CBC\nncp-disable\ndata-ciphers AES-256-GCM\n",
            "BF-CBC",
            (1, "Blowfish-CBC"),
            "line 3 (data-ciphers): ncp-disable in line 2 switches the negotiation off",
        ),
        (
            "ncp-ciphers AES-256-GCM:AES-128-GCM\nncp-disable ; old\ncipher AES-128-CBC\n",
            "AES-128-CBC",
            (3, "AES-128-CBC"),
            "line 1 (data-ciphers): ncp-disable in line 2 switches the negotiation off",
        ),
        (
            "data-ciphers AES-256-GCM\ndata-ciphers-fallback AES-256-CBC\n--ncp-disable\n",
            "AES-256-CBC",
            (2, "AES-256-CBC"),
            "line 1 (data-ciphers): ncp-disable in line 3 switches the negotiation off",
        ),
    ] {
        let found = scan("server.conf", text);
        assert_eq!(tunnel(&found).name, TLS, "{text}");
        assert_eq!(property(&found, "openvpn.dataCiphers"), Some(cipher));
        assert_eq!(uses(&found), [line], "{text}");
        assert_eq!(property(&found, "tls.setting.notInEffect"), Some(void));
    }
    // The default of 2.4; 2.5 wants the cipher to be named.
    let found = scan("a.ovpn", "client\nncp-disable\ndata-ciphers AES-256-GCM\n");
    assert_eq!(uses(&found), [(2, "Blowfish-CBC")]);
    assert_eq!(
        property(&found, "openvpn.dataCiphers"),
        Some("not set, and the default of OpenVPN is BF-CBC")
    );
}

#[test]
fn a_negotiation_that_is_not_switched_off_keeps_its_list() {
    for line in [
        "#ncp-disable",
        "; ncp-disable",
        "push \"ncp-disable\"",
        "<ca>\nncp-disable\n</ca>",
    ] {
        let text = format!("cipher BF-CBC\ndata-ciphers AES-256-GCM\n{line}\n");
        let found = scan("server.conf", &text);
        assert_eq!(
            property(&found, "openvpn.dataCiphers"),
            Some("BF-CBC:AES-256-GCM"),
            "{line}"
        );
        assert_eq!(property(&found, "tls.setting.notInEffect"), None, "{line}");
    }
}

#[test]
fn auth_none_is_a_weakness_where_the_cipher_does_not_protect_the_data() {
    for (text, cipher) in [
        ("cipher AES-256-CBC\nauth none\n", "AES-256-CBC"),
        (
            "cipher AES-256-CBC\nauth SHA256\nauth none\n",
            "AES-256-CBC",
        ),
        (
            "data-ciphers AES-256-GCM:?aes-128-cbc\nauth none\n",
            "AES-128-CBC",
        ),
        ("cipher none\nauth none\n", "a tunnel without a cipher"),
        ("dev tun\nsecret s.key\nauth none\n", "BF-CBC"),
    ] {
        let found = scan("server.conf", text);
        let why = format!("auth is none, and {cipher} does not protect the data itself");
        assert_eq!(
            property(&found, "protocol.noIntegrity"),
            Some(why.as_str()),
            "{text}"
        );
        assert_eq!(property(&found, "openvpn.auth"), Some("none"));
        assert!(rules(found).contains(&OPEN), "{text}");
    }
    for text in [
        "cipher AES-256-GCM\nauth none\n",
        "data-ciphers AES-256-GCM:CHACHA20-POLY1305\nauth none\n",
        "cipher AES-256-CBC\n#auth none\n",
        "cipher AES-256-CBC\n;auth none\n",
        "cipher AES-256-CBC\nauth none\nauth SHA256\n",
        "cipher BF-CBC\ncipher AES-256-GCM\nauth none\n",
        "cipher AES-256-GCM\ndata-ciphers AES-128-CBC\nncp-disable\nauth none\n",
    ] {
        let found = scan("server.conf", text);
        assert_eq!(property(&found, "protocol.noIntegrity"), None, "{text}");
        assert!(!rules(found).contains(&OPEN), "{text}");
    }
}

/// Releases before 2.5 accept BF-CBC where a file names no cipher.
#[test]
fn auth_none_without_a_cipher_is_a_weakness_of_old_releases() {
    for text in [
        "client\ndev tun\nremote vpn.example.test 1194\nauth none\n",
        "dev tun\nauth NONE\n",
        "client\ndev tun\n;cipher AES-256-GCM\nauth SHA256\nauth none\n",
    ] {
        let found = scan("client.ovpn", text);
        let why = property(&found, "protocol.noIntegrity").unwrap_or_default();
        assert_eq!(
            why,
            "auth is none, and BF-CBC, which releases before 2.5 accept where no cipher is set, \
             does not protect the data itself",
            "{text}"
        );
        assert_eq!(severity_of(found, OPEN), Some(Severity::Medium), "{text}");
    }
    let named = scan("client.ovpn", "client\ndev tun\ncipher BF-CBC\nauth none\n");
    assert_eq!(severity_of(named, OPEN), Some(Severity::High));
    for text in [
        // The list of its own, since 2.7, has only ciphers that protect the
        // data themselves.
        "client\ndev tun\ndata-ciphers DEFAULT\nauth none\n",
        "client\ndev tun\ndata-ciphers AES-256-GCM\nauth none\n",
        "client\ndev tun\nauth SHA256\n",
        "client\ndev tun\nauth none\nauth SHA256\n",
        "client\ndev tun\n#auth none\n",
        "client\ndev tun\n",
    ] {
        assert!(!rules(scan("client.ovpn", text)).contains(&OPEN), "{text}");
    }
}

#[test]
fn the_advice_for_a_tunnel_is_not_the_one_for_ssh() {
    let mut inv = crate::model::Inventory::new(100);
    inv.absorb(scan("server.conf", "cipher AES-256-CBC\nauth none\n"));
    inv.finish();
    crate::assess::assess(&mut inv);
    let finding = inv.findings.iter().find(|f| f.rule == OPEN).unwrap();
    assert!(finding.advice.contains("auth SHA256"));
    assert!(!format!("{finding:?}").contains("4253"));
}

#[test]
fn a_static_key_is_a_tunnel_without_tls() {
    for (text, at) in [
        ("secret static.key\ncipher AES-256-CBC\nauth SHA1\n", 1),
        (
            "allow-deprecated-insecure-static-crypto\nauth SHA1\ncipher AES-256-CBC\nsecret /etc/openvpn/static.key 0\n",
            4,
        ),
        (
            "cipher AES-256-CBC\nauth SHA1\nsecret \"C:\\\\Program Files\\\\a b.key\" 1 # both\n",
            3,
        ),
        (
            "cipher AES-256-CBC\n<secret>\n-----BEGIN OpenVPN Static key V1-----\n0000\nauth MD5\n-----END OpenVPN Static key V1-----\n</secret>\nauth SHA1\n",
            2,
        ),
        ("secret old.key\ncipher AES-256-CBC\nauth SHA1\nsecret static.key\n", 4),
    ] {
        let found = scan("server.conf", text);
        let entry = tunnel(&found);
        assert_eq!((entry.name.as_str(), entry.basis), (STATIC, Basis::Read));
        assert_eq!(entry.occurrences[0].line, Some(at), "{text}");
        assert_eq!(entry.properties["openvpn.mode"], "one static key for both sides");
        assert_eq!(entry.properties["openvpn.dataCiphers"], "AES-256-CBC");
        assert_eq!(entry.properties["openvpn.auth"], "SHA1");
        assert!(!entry.properties.keys().any(|name| name.starts_with("tls.")));
        // The path of the key is not needed to say it.
        assert!(!format!("{:?}", entry.properties).contains(".key"));
        // The key itself is told by the reader of keys.
        let mut names: Vec<&str> = uses(&found).iter().map(|(_, name)| *name).collect();
        names.retain(|name| !name.contains("PEM block"));
        assert!(names.contains(&"AES-256-CBC") && names.contains(&"HMAC-SHA-1"));
        assert_eq!(names.len(), 2, "{names:?}");
        // A key that is not whole is one that was not read.
        assert_eq!(found.partly_read, text.contains("0000"), "{text}");
        assert!(!rules(found).contains(&"review/key-exchange-by-default"));
    }
}

#[test]
fn a_static_key_without_a_cipher_is_blowfish() {
    let found = scan(
        "server.conf",
        "dev tun\nifconfig 10.0.0.1 10.0.0.2\nsecret /etc/openvpn/static.key\n",
    );
    assert_eq!(tunnel(&found).name, STATIC);
    assert_eq!(uses(&found), [(3, "Blowfish-CBC"), (3, "HMAC-SHA-1")]);
    assert_eq!(
        property(&found, "openvpn.dataCiphers"),
        Some("not set, and the default of OpenVPN is BF-CBC")
    );
    assert_eq!(
        property(&found, "openvpn.auth"),
        Some("not set, and the default of OpenVPN is SHA1")
    );
    assert!(rules(found).contains(&"weak/legacy-cipher"));
    // One that is not known is said, and not taken for the default.
    let found = scan("server.conf", "dev tun\nsecret a.key\ncipher FILLER\n");
    assert_eq!(uses(&found), [(2, "HMAC-SHA-1")]);
    assert_eq!(
        property(&found, "openvpn.dataCiphers.notRecognised"),
        Some("FILLER")
    );
    // The list is for tunnels that negotiate.
    let found = scan(
        "server.conf",
        "dev tun\ndata-ciphers AES-256-GCM\nsecret a.key\nauth SHA256\n",
    );
    assert_eq!(uses(&found), [(3, "Blowfish-CBC"), (4, "HMAC-SHA-256")]);
    assert_eq!(
        property(&found, "tls.setting.notInEffect"),
        Some("line 2 (data-ciphers): with one static key (line 3) no cipher is negotiated")
    );
}

#[test]
fn what_is_no_static_key_of_openvpn_stays_what_it_is() {
    // Switched off by a sign for a comment.
    for line in ["#secret a.key", "; secret a.key", "# secret a.key 1"] {
        let found = scan("server.conf", &format!("cipher AES-256-CBC\n{line}\n"));
        assert_eq!(tunnel(&found).name, TLS, "{line}");
        assert!(scan("server.conf", &format!("dev tun\n{line}\n"))
            .assets
            .is_empty());
    }
    // OpenVPN does not start with both.
    let found = scan(
        "server.conf",
        "tls-server\ncipher AES-256-CBC\nsecret a.key\n",
    );
    assert_eq!(tunnel(&found).name, TLS);
    assert_eq!(
        property(&found, "tls.setting.notInEffect"),
        Some("line 3 (secret): line 1 is for TLS, and OpenVPN does not start with both")
    );
    // A word of other programs.
    for text in [
        "secret filler\n",
        "secret = a.key\ndev tun\n",
        "key a {\n  algorithm hmac-sha256;\n  secret \"filler\";\n};\n",
        "dev tun\nsecret one two three\n",
    ] {
        let found = scan("other.conf", text);
        let any = found.assets.iter().any(|a| a.name.contains("OpenVPN"));
        assert!(!any, "{text}");
    }
}

#[test]
fn a_key_that_is_cut_off_is_said() {
    let found = scan(
        "server.conf",
        "dev tun\n<secret>\n-----BEGIN OpenVPN Static key V1-----\n0000\ncipher AES-256-CBC\n",
    );
    assert!(found.partly_read);
    assert_eq!(tunnel(&found).name, STATIC);
    assert_eq!(property(&found, "openvpn.dataCiphers"), None);
}

#[test]
fn connection_blocks_do_not_hide_what_stands_behind_them() {
    let found = scan(
        "server.conf",
        "dev tun\n<connection>\nremote a.example 1194\n</connection>\nsecret a.key\ncipher AES-256-CBC\nauth SHA256\n",
    );
    assert_eq!(tunnel(&found).name, STATIC);
    assert_eq!(uses(&found), [(6, "AES-256-CBC"), (7, "HMAC-SHA-256")]);
}

#[test]
fn a_document_tells_of_a_static_key() {
    let found = scan(
        "README.md",
        "```\ndev tun\nsecret static.key\ncipher AES-256-CBC\n```\n",
    );
    let entry = tunnel(&found);
    assert_eq!(entry.name, "OpenVPN tunnel with one static key, README.md");
    assert_eq!(entry.basis, Basis::Mentioned);
    assert_eq!(uses(&found), [(4, "AES-256-CBC")]);
}

#[test]
fn optional_ciphers_and_the_default_list_are_known() {
    let found = scan(
        "server.conf",
        "data-ciphers AES-256-GCM:?CHACHA20-POLY1305\n",
    );
    assert_eq!(uses(&found), [(1, "AES-256-GCM"), (1, "ChaCha20-Poly1305")]);
    assert_eq!(property(&found, "openvpn.dataCiphers.notRecognised"), None);
    for (text, ciphers) in [
        (
            "data-ciphers DEFAULT:AES-192-CBC\n",
            vec![(1, "AES-192-CBC")],
        ),
        ("data-ciphers DEFAULT\n", vec![]),
    ] {
        let found = scan("server.conf", text);
        assert_eq!(uses(&found), ciphers);
        assert_eq!(
            property(&found, "openvpn.ciphers"),
            Some("DEFAULT is the list that the installed version has")
        );
        assert_eq!(property(&found, "openvpn.dataCiphers.notRecognised"), None);
        assert!(!rules(found).contains(&"review/not-identified"));
    }
    let found = scan("server.conf", "data-ciphers AES-256-GCM:?FILLER\n");
    assert_eq!(
        property(&found, "openvpn.dataCiphers.notRecognised"),
        Some("?FILLER")
    );
}

#[test]
fn an_option_behind_setenv_opt_counts_like_any_other() {
    let found = scan(
        "server.conf",
        "dev tun\nsetenv opt ncp-disable\ncipher AES-128-CBC\nncp-ciphers AES-256-GCM\n",
    );
    assert_eq!(uses(&found), [(3, "AES-128-CBC")]);
    assert_eq!(
        property(&found, "tls.setting.notInEffect"),
        Some("line 4 (data-ciphers): ncp-disable in line 2 switches the negotiation off")
    );
    let found = scan("a.ovpn", "client\nsetenv opt cipher BF-CBC\n");
    assert_eq!(uses(&found), [(2, "Blowfish-CBC")]);
    assert!(rules(found).contains(&"weak/legacy-cipher"));
    // Of two lines the last one counts, with these words or without them.
    let found = scan(
        "a.ovpn",
        "client\nauth SHA1\n setenv\topt  auth\tSHA512\ncipher AES-256-CBC\n",
    );
    assert_eq!(uses(&found), [(3, "HMAC-SHA-512"), (4, "AES-256-CBC")]);
    // A comment, a variable of another name, and no option at all
    for line in [
        "#setenv opt ncp-disable",
        ";setenv opt ncp-disable",
        "setenv option ncp-disable",
        "setenv opt",
        "setenv FORWARD opt",
    ] {
        let text = format!("client\n{line}\ncipher AES-128-CBC\ndata-ciphers AES-256-GCM\n");
        let found = scan("a.ovpn", &text);
        assert_eq!(
            uses(&found),
            [(3, "AES-128-CBC"), (4, "AES-256-GCM")],
            "{line}"
        );
    }
}
