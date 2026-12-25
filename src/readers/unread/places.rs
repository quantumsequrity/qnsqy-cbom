//! Settings that only name a certificate or a key: `cert server.crt` of
//! OpenVPN and stunnel, `bind :443 ssl crt a.pem` of HAProxy, `certfile` of
//! Mosquitto, `cert_key` of Grafana, `https-certificate` of InfluxDB, the
//! `secretName` under `tls` of a Kubernetes Ingress, `certResolver` of
//! Traefik. The names are those of the manuals of these programs.
//!
//! They say that cryptography is used there, and not which. The word "key"
//! names many other things, so a name alone is not enough: its value has to be
//! a file with the ending of a certificate or a key. And whom a program trusts
//! (`ca.crt`, `ca-bundle.crt`) says nothing of its own cryptography.

use std::sync::LazyLock;

use super::{flat, holds, meets, setting, Regex, Wants, Word, SETTING, USE};

/// Names that stand for a certificate or a key when their value is the file
/// of one.
const WHOLE: &str = "cert crt certificate key pem dh pkcs12 pfx p12 keystore tlsauth tlscrypt \
     tlscryptv2 secret";
/// Ends of longer names of that kind: `server_cert`, `https-private-key`.
const ENDS: &str = "cert crt certfile certificate certificatefile certkey certkeyfile \
     certificatekey privatekey privatekeyfile keyfile pemfile keystore keystorefile certpath \
     certificatepath certchain certchainfile certificatechain sslkey tlskey serverkey clientkey \
     dhfile";
/// Ends of a name whose value is a folder with certificates.
const FOLDERS: &str = "certsdir certdir certificatesdir certificatedir";

/// Whether a text or a line may hold such a setting: a quick look.
pub(super) fn may_stand_in(data: &[u8]) -> bool {
    static WORDS: LazyLock<Option<Regex>> = LazyLock::new(|| {
        Regex::new(
            "(?i-u)cert|crt|\\.(?:pem|p12|pfx|jks|key)(?:[^a-z0-9]|$)|secretname\
             |insecure.?skip.?verify|transfer[a-z]*securitypolicy-|encryptionconfig",
        )
        .ok()
    });
    WORDS.as_ref().is_some_and(|words| words.is_match(data))
}

/// Whether a name says whom a program trusts.
fn trusts(name: &str) -> bool {
    name == "ca"
        || [
            "cacert", "cacrt", "cafile", "capath", "cabundle", "trust", "rootcert",
        ]
        .iter()
        .any(|word| name.contains(word))
}

/// Whether a value is the file of a certificate or a key by its ending.
fn is_file_of_one(value: &str) -> bool {
    let value = value.trim_matches(|c: char| matches!(c, '"' | '\'' | ',' | ';' | '`' | ')'));
    if value.len() > 300 || value.starts_with("http") || value.contains(['*', '|']) {
        return false;
    }
    let file = value.rsplit(['/', '\\']).next().unwrap_or(value);
    let Some((stem, ending)) = file.rsplit_once('.') else {
        return false;
    };
    let stem = stem.to_ascii_lowercase();
    let of_others = stem == "ca"
        || ["ca-", "ca_", "ca.", "cacert"]
            .iter()
            .any(|start| stem.starts_with(start))
        || ["trust", "root", "bundle"]
            .iter()
            .any(|word| stem.contains(word));
    if stem.is_empty() || of_others {
        return false;
    }
    // `settings.title.key` is the name of a text and not of a file.
    let of_a_key = ending.eq_ignore_ascii_case("key") && (file != value || !stem.contains('.'));
    of_a_key || holds("pem crt cer p12 pfx jks p8 keystore bcfks", ending)
}

/// Whether a name with this value names a certificate or a key. `above` are
/// the names it stands under.
fn given_by<'a>(mut above: impl Iterator<Item = &'a str>, name: &str, value: &str) -> bool {
    // Kubernetes and Traefik name the certificate by another name.
    if name == "secretname" {
        return !value.is_empty() && above.any(|name| name == "tls");
    }
    if matches!(name, "certresolver" | "certificatesresolvers") {
        return true;
    }
    if trusts(name) {
        return false;
    }
    let ends = |list: &str| list.split_ascii_whitespace().any(|end| name.ends_with(end));
    if (holds(WHOLE, name) || ends(ENDS)) && is_file_of_one(value) {
        return true;
    }
    ends(FOLDERS) && value.trim_matches(['"', '\'']).starts_with(['/', '~', '$'])
}

/// Whether a value is the name of a security policy of AWS Transfer. Each one
/// stands for a list of algorithms of SSH and TLS ("Security policies for AWS
/// Transfer Family servers" in its guide), which this tool does not hold.
fn is_policy(value: &str) -> bool {
    let value = value.trim_matches(['"', '\'']);
    [
        "TransferSecurityPolicy-",
        "TransferSFTPConnectorSecurityPolicy-",
    ]
    .iter()
    .any(|start| value.starts_with(start))
}

/// Whether a file says of itself that it sets how Kubernetes encrypts what it
/// stores. The usual form of it in YAML is read by a reader of its own.
fn is_encryption_of_kubernetes(name: &str, value: &str) -> bool {
    let value = value.trim_matches(['"', '\'']);
    name == "kind" && matches!(value, "EncryptionConfiguration" | "EncryptionConfig")
}

/// What one setting with its value names, if anything.
pub(super) fn given(under: &str, name: &str, value: &str) -> Option<&'static str> {
    let name = flat(name);
    if is_policy(value) || is_encryption_of_kubernetes(&name, value) {
        return Some(SETTING);
    }
    given_by(std::iter::once(flat(under).as_str()), &name, value).then_some(USE)
}

/// The same for the words of a line. A name stands in front of its value,
/// also in the middle of a line: `bind :443 ssl crt a.pem`.
pub(super) fn named<'a>(
    above: impl Iterator<Item = &'a str> + Clone,
    list: &[Word<'_>],
) -> Option<&'static str> {
    let mut place = false;
    for (index, word) in list.iter().enumerate() {
        // A path is no name of a setting.
        if word.text.contains(['/', '\\']) {
            continue;
        }
        let value = list.get(index + 1).map_or("", |value| value.text);
        let name = flat(word.text);
        if is_policy(word.text) || (index == 0 && is_encryption_of_kubernetes(&name, value)) {
            return Some(SETTING);
        }
        place = place
            || given_by(above.clone(), &name, value)
            || (index == 0
                && matches!(setting(&name), Some(Wants::Place))
                && is_file_of_one(value)
                && meets(value, Wants::Place));
    }
    place.then_some(USE)
}

#[cfg(test)]
mod tests {
    use super::super::{words, Look};
    use super::*;

    fn look(text: &str) -> Option<(u64, &'static str)> {
        let mut look = Look::default();
        if text.starts_with('{') {
            look.json(text);
        } else if text.starts_with('<') {
            look.xml(text);
        } else {
            look.lines(text);
        }
        look.result()
    }

    #[test]
    fn a_setting_that_names_a_certificate_or_a_key_counts() {
        for (text, line) in [
            ("port 1194\ndev tun\nca ca.crt\ncert server.crt\n", 4),
            ("client\nca ca.crt\nkey client.key # secret\n", 3),
            ("dev tun\ntls-crypt /etc/openvpn/tc.key\n", 2),
            ("dev tun\nsecret /etc/openvpn/static.key 1\n", 2),
            ("cert = /etc/stunnel/stunnel.pem\n[https]\n", 1),
            ("frontend a\n bind *:443 ssl crt /etc/haproxy/site.pem\n", 2),
            (
                "listener 8883\ncafile /m/ca.crt\ncertfile /m/server.crt\n",
                3,
            ),
            ("[server]\nPROTOCOL = https\nKEY_FILE = custom/key.pem\n", 3),
            ("[server]\ncert_key = /etc/grafana/grafana.key\n", 2),
            (
                "[http]\n  https-certificate = \"/etc/ssl/influxdb.pem\"\n",
                2,
            ),
            (
                "[http]\n  https-private-key = \"/etc/ssl/influxdb.pem\"\n",
                2,
            ),
            ("server:\n  tls:\n    cert: /etc/a.pem\n", 3),
            ("server:\n  tls:\n    enabled: true\n", 3),
            (
                "spec:\n  tls:\n  - hosts:\n    - a.example\n    secretName: a\n",
                5,
            ),
            ("http:\n  tls:\n    certResolver: le\n", 3),
            ("certificatesResolvers:\n  le:\n    acme:\n", 1),
            ("tls:\n  certificates:\n  - certFile: /etc/a.crt\n", 3),
            ("MINIO_CERTS_DIR=/etc/minio/certs\n", 1),
            (
                "listen {\n  certificate_file \"/etc/ircd/ssl.crt\";\n}\n",
                2,
            ),
            ("{\"http\": {\n\"certificate\": \"/etc/a.pem\"}}", 2),
            ("<a>\n<server cert=\"a.pem\"/></a>", 2),
        ] {
            assert_eq!(look(text), Some((line, USE)), "{text}");
        }
        for (text, line) in [
            ("a:\n  tls_config:\n    insecure_skip_verify: true\n", 3),
            (
                "resource \"aws_transfer_server\" \"a\" {\n  security_policy_name = \
                 \"TransferSecurityPolicy-2018-11\"\n}\n",
                2,
            ),
            (
                "A:\n  SecurityPolicyName: TransferSecurityPolicy-FIPS-2024-01\n",
                2,
            ),
            (
                "{\"SecurityPolicyName\":\n\"TransferSFTPConnectorSecurityPolicy-2024-03\"}",
                2,
            ),
            (
                "{\"apiVersion\": \"a/v1\",\n\"kind\": \"EncryptionConfiguration\"}",
                2,
            ),
            ("a: b\nkind: EncryptionConfiguration\n{{ a }}\n", 2),
        ] {
            assert_eq!(look(text), Some((line, SETTING)), "{text}");
        }
    }

    #[test]
    fn a_key_that_is_none_and_a_certificate_of_others_do_not_count() {
        for text in [
            "key = value\nprimary_key: id\nkey: a.b.key\n",
            "label_key = settings.title.key\n",
            "ssl_ca_file = /etc/pki/tls/certs/ca-bundle.crt\n",
            "ca ca.crt\nremote a 1194\n",
            "cert = /etc/ssl/certs/ca-certificates.crt\n",
            "gpgkey = https://a.example/a.key\n",
            "key: https://a.example/a.pem\n",
            "secretName: a\n",
            "secret: filler\nsecret filler.name.key\nsecret /run/secrets/a\n",
            "volumes:\n- secret:\n    secretName: a\n",
            "certificate = none\ncert =\nkey =\n",
            "certificates: 5\nconcert = hall\n",
            "crt = display\n",
            "*.pem\n*.key\nfiles/a.pem\n/etc/ssl/cert a.pem\n",
            "tls:\n  enabled: false\n",
            "insecure_skip_verify: false\n",
            "{\"key\": \"title.key.name\", \"cert\": true}",
            "",
        ] {
            assert_eq!(look(text), None, "{text}");
        }
    }

    #[test]
    fn the_quick_look_lets_through_what_the_other_one_finds() {
        for line in [
            "cert a.pem",
            "key client.key",
            "KEY=/a/b.pem",
            "tls-auth ta.key 1",
            "secret static.key",
            "certResolver: le",
            "secretName: a",
            "CERTS_DIR=/x",
        ] {
            assert!(may_stand_in(line.as_bytes()), "{line}");
            assert_eq!(
                named(std::iter::once("tls"), &words(line)),
                Some(USE),
                "{line}"
            );
        }
        assert!(!may_stand_in(b"key = value\nname: a.keys\n"));
    }
}
