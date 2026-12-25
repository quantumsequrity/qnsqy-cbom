//! Settings that switch TLS off, for each product that has such a switch.

use crate::model::{Asset, Found};
use crate::readers::network::scan;
use std::collections::BTreeSet;

fn property<'a>(asset: &'a Asset, name: &str) -> &'a str {
    asset.properties.get(name).map_or("", String::as_str)
}

/// The entries of a file for TLS, short: a version with its line, or the
/// setting that switches TLS off. `plain`: the file says that the server
/// speaks without encryption. `here`: only its own computer reaches it.
/// `part`: one block, or one of several uses.
fn told(name: &str, text: &str) -> Vec<String> {
    let found = scan(name, text);
    assert!(!found.partly_read, "{name}");
    let mut all = entries(&found);
    all.sort();
    all
}

fn entries(found: &Found) -> Vec<String> {
    found
        .assets
        .iter()
        .filter(|asset| property(asset, "kind") == "protocol-settings")
        // The file of PostgreSQL has another entry, for its passwords.
        .filter(|asset| !asset.name.starts_with("PostgreSQL password"))
        .map(|asset| {
            let line = asset.occurrences[0].line.unwrap();
            let off = property(asset, "tls.switchedOff");
            if off.is_empty() {
                let version = asset.name.split(" settings").next().unwrap();
                return format!("{version}@{line}");
            }
            claims_nothing(asset);
            assert!(asset.name.starts_with("TLS switched off: "));
            assert!(off.ends_with(&format!(", line {line}")), "{off}");
            let how = if !property(asset, "protocol.noEncryption").is_empty() {
                "plain"
            } else if !property(asset, "tls.switchedOff.server").is_empty() {
                "here"
            } else {
                "part"
            };
            format!("{how}: {off}")
        })
        .collect()
}

/// An entry for a setting without TLS claims nothing that is not in use.
fn claims_nothing(asset: &Asset) {
    for name in [
        "tls.versions",
        "tls.cipherList",
        "tls.groups",
        "tls.cipherSuites.source",
        "tls.keyExchange.default",
        "protocol.weakVersion",
    ] {
        assert_eq!(property(asset, name), "", "{name}");
    }
    assert!(asset.references().is_empty());
}

/// Whether the report names an algorithm.
fn names_an_algorithm(name: &str, text: &str) -> bool {
    scan(name, text)
        .assets
        .iter()
        .any(|asset| asset.spec().is_some())
}

#[test]
fn a_server_without_tls_is_told_once_and_nothing_of_its_tls_is_in_use() {
    for (name, text, expected) in [
        (
            "httpd.conf",
            "SSLEngine off\nSSLProtocol SSLv3\nSSLCipherSuite RC4-MD5\n",
            "plain: SSLEngine off, line 1",
        ),
        (
            "ssl.conf",
            "<IfModule mod_ssl.c>\n  SSLProtocol SSLv3\n  SSLEngine Off\n</IfModule>\n",
            "plain: SSLEngine off, line 3",
        ),
        (
            "nginx.conf",
            "http {\n  ssl off;\n  ssl_protocols SSLv3;\n  server {\n    listen 80;\n  }\n}\n",
            "plain: ssl off, line 2",
        ),
        (
            "postgresql.conf",
            "listen_addresses = '*'\nssl = off\nssl_min_protocol_version = 'TLSv1'\nssl_ciphers = 'RC4-MD5'\n",
            "plain: ssl = off, line 2",
        ),
        (
            "postgresql.conf",
            "ssl 'no'\nssl_ciphers 'RC4-MD5'\n",
            "plain: ssl = no, line 1",
        ),
        (
            "pgpool.conf",
            "ssl = f\nssl_ciphers = 'RC4-MD5'\nbackend_hostname0 = 'x'\n",
            "plain: ssl = f, line 1",
        ),
        (
            "dovecot.conf",
            "ssl = no\nssl_min_protocol = TLSv1\nservice imap-login {\n  inet_listener imaps {\n    ssl = yes\n  }\n}\n",
            "plain: ssl = no, line 1",
        ),
        (
            "lighttpd.conf",
            "ssl.engine = \"disable\"\nssl.cipher-list = \"RC4-MD5\"\n",
            "plain: ssl.engine = disable, line 1",
        ),
        (
            "main.cf",
            "smtpd_use_tls = yes\nsmtpd_tls_security_level = none\nsmtpd_tls_mandatory_protocols = SSLv3\n",
            "plain: smtpd_tls_security_level = none, line 2",
        ),
        (
            "my.cnf",
            "[client]\nport = 3306\n[mysqld]\nskip_ssl\ntls_version = TLSv1\n",
            "plain: skip-ssl, line 4",
        ),
        (
            "my.cnf",
            "[mysqld]\ntls_version = TLSv1\n[mariadb]\nloose-ssl=0\n",
            "plain: ssl = 0, line 4",
        ),
        (
            "redis.conf",
            "bind 0.0.0.0\ntls-port 0\ntls-protocols \"TLSv1\"\ntls-replication no\n",
            "plain: tls-port 0, line 2",
        ),
        (
            "vsftpd.conf",
            "ssl_enable=NO\nssl_sslv3=YES\nssl_ciphers=RC4-MD5\n",
            "plain: ssl_enable = no, line 1",
        ),
        (
            "proftpd.conf",
            "<IfModule mod_tls.c>\nTLSEngine off\nTLSProtocol SSLv3\nTLSCipherSuite RC4-MD5\n</IfModule>\n",
            "plain: TLSEngine off, line 2",
        ),
        (
            "mongod.conf",
            "net:\n  bindIp: 0.0.0.0\n  tls:\n    mode: disabled\n    disabledProtocols: TLS1_2\n",
            "plain: net.tls.mode: disabled, line 4",
        ),
        (
            "rabbitmq.conf",
            "listeners.tcp.default = 5672\nlisteners.ssl = none\nssl_options.versions.1 = tlsv1\n",
            "plain: listeners.ssl = none, line 2",
        ),
        (
            "elasticsearch.yml",
            "http.host: 0.0.0.0\nxpack.security.enabled: false\nxpack.security.http.ssl.supported_protocols: [TLSv1]\n",
            "plain: xpack.security.enabled: false, line 2",
        ),
        (
            "server.properties",
            "listeners=PLAINTEXT://:9092\nssl.enabled.protocols=TLSv1\nssl.cipher.suites=TLS_RSA_WITH_RC4_128_MD5\n",
            "plain: listeners without SSL, line 1",
        ),
    ] {
        assert_eq!(told(name, text), [expected], "{name}\n{text}");
        assert!(!names_an_algorithm(name, text), "{name}");
    }
}

#[test]
fn a_server_that_only_its_own_computer_reaches_gets_no_finding() {
    for (name, text, expected) in [
        (
            "postgresql.conf",
            "listen_addresses = 'localhost'\nssl = off\n",
            "here: ssl = off, line 2",
        ),
        (
            "postgresql.conf",
            "ssl = off\nlisten_addresses = ''\n",
            "here: ssl = off, line 1",
        ),
        (
            "my.cnf",
            "[mysqld]\nbind-address = 127.0.0.1\nssl = OFF\n",
            "here: ssl = off, line 3",
        ),
        (
            "my.cnf",
            "[mysqld]\nskip-networking\nbind-address = 0.0.0.0\nskip-ssl\n",
            "here: skip-ssl, line 4",
        ),
        (
            "main.cf",
            "inet_interfaces = loopback-only\nsmtpd_tls_security_level = none\n",
            "here: smtpd_tls_security_level = none, line 2",
        ),
        (
            "redis.conf",
            "bind 127.0.0.1 -::1\ntls-port 0\n",
            "here: tls-port 0, line 2",
        ),
        (
            "vsftpd.conf",
            "listen_address=127.0.0.1\nssl_enable=NO\n",
            "here: ssl_enable = no, line 2",
        ),
        (
            "mongod.conf",
            "net:\n  bindIp: localhost,/tmp/a.sock\n  tls:\n    mode: disabled\n",
            "here: net.tls.mode: disabled, line 4",
        ),
    ] {
        assert_eq!(told(name, text), [expected], "{name}\n{text}");
    }
    // The address of a client says nothing of the server.
    assert_eq!(
        told(
            "my.cnf",
            "[client]\nbind-address = 127.0.0.1\n[mysqld]\nskip-ssl\n"
        ),
        ["plain: skip-ssl, line 4"]
    );
    // What the server does by itself is said beside the finding.
    let found = scan("postgresql.conf", "ssl = off\n");
    let mut assets = found.assets.iter();
    let off = assets.find(|asset| !property(asset, "tls.switchedOff").is_empty());
    assert_eq!(
        property(off.unwrap(), "protocol.noEncryption"),
        "line 1 (ssl = off) switches TLS off, and nothing in this file switches it on. Without \
         listen_addresses, which is not set here, the server listens on this computer only"
    );
}

#[test]
fn a_switch_holds_for_its_block_only() {
    for (name, text, expected) in [
        (
            "httpd.conf",
            "SSLProtocol -all +TLSv1.2\n<VirtualHost *:443>\nSSLEngine on\nSSLProtocol -all +TLSv1.1\n</VirtualHost>\n\
             <VirtualHost *:80>\nSSLEngine off\nSSLProtocol SSLv3\n</VirtualHost>\n",
            vec!["TLS 1.1@4", "TLS 1.2@1", "part: SSLEngine off, line 7"],
        ),
        // The virtual host takes the versions of the server.
        (
            "httpd.conf",
            "SSLEngine off\nSSLProtocol -all +TLSv1.2\n<VirtualHost *:443>\nSSLEngine on\n</VirtualHost>\n",
            vec!["TLS 1.2@2"],
        ),
        // The connections of the proxy have a switch of their own.
        (
            "httpd.conf",
            "SSLEngine off\nSSLProxyEngine on\nSSLProxyProtocol -all +TLSv1.2\nSSLProtocol SSLv3\n",
            vec!["TLS 1.2@3", "plain: SSLEngine off, line 1"],
        ),
        (
            "httpd.conf",
            "SSLEngine on\nSSLProtocol -all +TLSv1.2\nSSLProxyEngine off\nSSLProxyProtocol SSLv3\n",
            vec!["TLS 1.2@2", "part: SSLProxyEngine off, line 3"],
        ),
        (
            "nginx.conf",
            "http {\n  server {\n    listen 80;\n    ssl off;\n    ssl_protocols SSLv3;\n  }\n  server {\n    listen 443 ssl;\n    ssl_protocols TLSv1.2;\n  }\n}\n",
            vec!["TLS 1.2@9", "part: ssl off, line 4"],
        ),
        // `listen ... ssl` stands above the old switch.
        (
            "nginx.conf",
            "http {\n  ssl off;\n  ssl_protocols TLSv1.2;\n  server {\n    listen 443 ssl;\n  }\n}\n",
            vec!["TLS 1.2@3"],
        ),
        (
            "lighttpd.conf",
            "ssl.engine = \"disable\"\nssl.openssl.ssl-conf-cmd = (\"MinProtocol\" => \"TLSv1.3\")\n\
             $SERVER[\"socket\"] == \":443\" {\n  ssl.engine = \"enable\"\n}\n",
            vec!["TLS 1.3@2"],
        ),
        (
            "main.cf",
            "smtpd_tls_security_level = may\nsmtpd_tls_protocols = TLSv1.2\nsmtp_tls_security_level = none\nsmtp_tls_protocols = SSLv3\n",
            vec!["TLS 1.2@2", "plain: smtp_tls_security_level = none, line 3"],
        ),
        // Some destinations have a policy of their own.
        (
            "main.cf",
            "smtp_tls_security_level = none\nsmtp_tls_policy_maps = hash:/etc/postfix/policy\nsmtp_tls_protocols = TLSv1.2\n",
            vec!["TLS 1.2@3"],
        ),
        (
            "my.cnf",
            "[client]\nssl-mode = DISABLED\ntls-version = TLSv1\n[mysqld]\ntls_version = TLSv1.2\n",
            vec!["TLS 1.2@5", "part: ssl-mode = disabled, line 2"],
        ),
        (
            "proftpd.conf",
            "<Global>\nTLSProtocol TLSv1.2\n</Global>\nTLSEngine off\n<VirtualHost 0.0.0.0>\nTLSEngine on\n</VirtualHost>\n\
             <VirtualHost 0.0.0.1>\nTLSEngine off\nTLSProtocol SSLv3\n</VirtualHost>\n",
            vec!["TLS 1.2@2", "part: TLSEngine off, line 9"],
        ),
        (
            "cassandra.yaml",
            "client_encryption_options:\n  enabled: true\n  protocol: TLSv1.2\nserver_encryption_options:\n  internode_encryption: none\n  protocol: TLSv1\n",
            vec!["Cassandra@3", "part: internode_encryption: none, line 5"],
        ),
    ] {
        assert_eq!(told(name, text), expected, "{name}\n{text}");
    }
}

#[test]
fn a_list_of_versions_for_lighttpd_is_read_to_its_end() {
    for (list, expected) in [
        ("-ALL, TLSv1.2", vec!["TLS 1.2@1"]),
        (
            "ALL, -SSLv3, -TLSv1, -TLSv1.1",
            vec!["TLS 1.2@1", "TLS 1.3@1"],
        ),
    ] {
        let text = format!(
            "ssl.openssl.ssl-conf-cmd = (\"Protocol\" => \"{list}\", \"Groups\" => \"X25519\")\n"
        );
        assert_eq!(told("lighttpd.conf", &text), expected, "{list}");
    }
}

#[test]
fn the_last_line_counts_and_a_setting_can_be_taken_back() {
    for (name, text, expected) in [
        (
            "httpd.conf",
            "SSLEngine off\nSSLEngine on\nSSLProtocol -all +TLSv1.2\n",
            "TLS 1.2@3",
        ),
        (
            "httpd.conf",
            "SSLEngine on\nSSLProtocol -all +TLSv1.2\nSSLEngine off\n",
            "plain: SSLEngine off, line 3",
        ),
        // Whether the condition holds is not known.
        (
            "httpd.conf",
            "SSLEngine off\n<IfDefine SSL>\nSSLEngine on\n</IfDefine>\nSSLProtocol -all +TLSv1.2\n",
            "TLS 1.2@5",
        ),
        (
            "postgresql.conf",
            "ssl = off\nssl_min_protocol_version = 'TLSv1.3'\nssl = on\n",
            "TLS 1.3@2",
        ),
        (
            "main.cf",
            "smtpd_tls_security_level = none\nsmtpd_tls_protocols = TLSv1.2\nsmtpd_tls_security_level =\n",
            "TLS 1.2@2",
        ),
        (
            "my.cnf",
            "[mysqld]\nskip-ssl\ntls_version = TLSv1.2\n[mysqld]\nssl\n",
            "TLS 1.2@3",
        ),
        (
            "my.cnf",
            "[mysqld]\nskip-ssl\ntls_version = TLSv1.2\nskip-ssl = 0\n",
            "TLS 1.2@3",
        ),
        // Only `0` turns the word round, as a server of MariaDB showed.
        (
            "my.cnf",
            "[mysqld]\ntls_version = TLSv1.2\nskip-ssl = FALSE\n",
            "plain: skip-ssl, line 3",
        ),
    ] {
        assert_eq!(told(name, text), [expected], "{name}\n{text}");
    }
}

/// A listener of Vault with these lines, each with its number behind the first.
fn listener(lines: &str) -> String {
    format!("listener \"tcp\" {{\n{lines}\n}}\n")
}

#[test]
fn a_listener_of_vault_has_tls_unless_it_is_disabled() {
    let set = "tls_min_version = \"tls12\"\ntls_cipher_suites = \"TLS_RSA_WITH_RC4_128_SHA\"";
    for yes in [
        "1",
        "true",
        "\"true\"",
        "\"1\"",
        "TRUE # false",
        "true // 0",
    ] {
        let text = listener(&format!(
            "address = \"0.0.0.0:8200\"\ntls_disable = {yes}\n{set}"
        ));
        let [told] = told("vault.hcl", &text).try_into().unwrap();
        assert!(told.starts_with("plain: tls_disable = "), "{yes}: {told}");
        assert!(told.ends_with(", line 3"), "{yes}: {told}");
        assert!(!names_an_algorithm("vault.hcl", &text), "{yes}");
    }
    // A template may be either.
    for no in ["0", "false", "\"false\"", "\"\"", "\"{{ tls_off }}\""] {
        let text = listener(&format!("tls_disable = {no}\n{set}"));
        assert_eq!(told("vault.hcl", &text), ["TLS 1.2@3", "TLS 1.3@3"], "{no}");
        assert!(names_an_algorithm("vault.hcl", &text), "{no}");
    }
    // The last line counts, and one in a comment does not.
    let text = listener(&format!("tls_disable = 1\ntls_disable = 0\n{set}"));
    assert_eq!(told("vault.hcl", &text), ["TLS 1.2@4", "TLS 1.3@4"]);
    let text = listener("tls_disable = 0\naddress = \":8200\"\ntls_disable = true");
    assert_eq!(
        told("vault.hcl", &text),
        ["plain: tls_disable = true, line 4"]
    );
    let text = listener(&format!("# tls_disable = 1\n/* tls_disable = 1\n*/\n{set}"));
    assert_eq!(told("vault.hcl", &text), ["TLS 1.2@5", "TLS 1.3@5"]);
    // The same word in another block says nothing.
    let text = "storage \"consul\" {\ntls_disable = true\ntls_min_version = \"tls12\"\n}\n";
    assert_eq!(told("vault.hcl", text), ["TLS 1.2@3", "TLS 1.3@3"]);
}

#[test]
fn the_address_of_a_listener_of_vault_says_who_reaches_it() {
    for (address, expected) in [
        ("address = \"0.0.0.0:8200\"", "plain"),
        ("address = \":8200\"", "plain"),
        ("address = \"[::]:8200\"", "plain"),
        ("address = \"10.0.0.1:8200\"", "plain"),
        ("address = \"{{ GetPrivateIP }}:8200\"", "plain"),
        (
            "address = \"127.0.0.1:8200\"\naddress = \"0.0.0.0:8200\"",
            "plain",
        ),
        ("address = \"127.0.0.1:8200\"", "here"),
        ("address = \"[::1]:8200\"", "here"),
        ("address = \"::1\"", "here"),
        ("address = \"localhost:8200\"", "here"),
        // Without a value it is `127.0.0.1:8200`.
        ("address = \"\"", "here"),
        ("ui = true", "here"),
        ("purpose = \"api\"\naddress = \"0.0.0.0:9200\"", "plain"),
    ] {
        let text = listener(&format!("tls_disable = 1\n{address}"));
        assert_eq!(
            told("vault.hcl", &text),
            [format!("{expected}: tls_disable = 1, line 2")],
            "{address}"
        );
    }
    let text = "listener \"unix\" {\n  address = \"/run/vault.sock\"\n  tls_disable = true\n}\n";
    assert_eq!(
        told("agent.hcl", text),
        ["here: tls_disable = true, line 3"]
    );
    let text = "listener {\n  type = \"unix\"\n  tls_disable = true\n}\nlistener {\n  type = \"tcp\"\n  tls_disable = true\n  address = \"0.0.0.0:80\"\n}\n";
    assert_eq!(
        told("agent.hcl", text),
        [
            "here: tls_disable = true, line 3",
            "plain: tls_disable = true, line 7"
        ]
    );
    // These connections of Boundary have TLS of their own.
    for purpose in ["\"cluster\"", "\"proxy\"", "[\"cluster\", \"proxy\"]"] {
        let text = listener(&format!(
            "tls_disable = true\npurpose = {purpose}\naddress = \"0.0.0.0:9201\""
        ));
        assert!(told("boundary.hcl", &text).is_empty(), "{purpose}");
    }
}

#[test]
fn each_listener_of_vault_stands_for_itself() {
    let on = listener("address = \"0.0.0.0:8200\"\ntls_min_version = \"tls13\"");
    let off = listener("address = \"0.0.0.0:8300\"\ntls_min_version = \"tls10\"\ntls_disable = 1");
    let expected = ["TLS 1.3@3", "plain: tls_disable = 1, line 8"];
    assert_eq!(told("vault.hcl", &format!("{on}{off}")), expected);
    let found = scan("vault.hcl", &format!("{on}{off}"));
    let entry = found.assets.iter().find(|a| a.name.contains("off"));
    let entry = entry.unwrap();
    assert_eq!(property(entry, "tls.product"), "Vault, OpenBao or Boundary");
    assert_eq!(
        property(entry, "tls.setting.notInEffect"),
        "line 7: line 8 switches TLS off"
    );
    // In a text of YAML, as the chart for Kubernetes has it.
    let inside = off.replace('\n', "\n    ");
    let text = format!("server:\n  config: |\n    {inside}\n");
    assert_eq!(
        told("values.yaml", &text),
        ["plain: tls_disable = 1, line 6"]
    );
    // In JSON: one listener, a list of them, and an object with its type.
    let text = "{\"listener\": {\"tcp\": {\n\"address\": \"0.0.0.0:8200\",\n\"tls_disable\": true,\n\"tls_min_version\": \"tls10\"}}}";
    assert_eq!(
        told("vault.json", text),
        ["plain: tls_disable: true, line 3"]
    );
    let text = "{\"listener\": [{\"tcp\": {\n\"tls_disable\": \"true\" }}, {\"tcp\": {\n\"address\": \"[::]:8200\", \"tls_disable\": 1 }},\n{\"type\": \"tcp\", \"tls_disable\": 1, \"address\": \":1\"},\n{\"tcp\": {\"tls_min_version\": \"tls13\"}}],\n\"b\": [{\"c\": 1}, {\"tcp\": {\"tls_disable\": 1}}],\n\"d\": {\"tcp\": {\"tls_disable\": 1}}}";
    assert_eq!(
        told("vault.json", text),
        [
            "TLS 1.3@5",
            "here: tls_disable: true, line 2",
            "plain: tls_disable: 1, line 3",
            "plain: tls_disable: 1, line 4"
        ]
    );
    // An example in a document is none that is in use.
    let text = format!("Without TLS:\n\n```\n{off}```\n");
    assert_eq!(told("README.md", &text), ["part: tls_disable = 1, line 7"]);
    // Nor is one in a program, whose text can begin right behind the mark.
    let text = format!("package a\nconst s = `{off}`\n");
    assert_eq!(told("a_test.go", &text), ["part: tls_disable = 1, line 5"]);
    // These blocks are none of Vault.
    for name in [
        "resource \"listener\" \"tcp\"",
        "listener \"tcp\" \"a\"",
        "tcp",
    ] {
        let text = off.replace("listener \"tcp\"", name);
        let versions = ["TLS 1.0@3", "TLS 1.1@3", "TLS 1.2@3", "TLS 1.3@3"];
        assert_eq!(told("a.hcl", &text), versions, "{name}");
    }
}

#[test]
fn a_document_shows_several_examples() {
    // One that is on is not taken away by one that is off.
    let both = "Switch it on:\n\n    SSLEngine on\n    SSLProtocol -all +TLSv1.2\n\nor off:\n\n    SSLEngine off\n";
    assert_eq!(told("README.md", both), ["TLS 1.2@4"]);
    let one = "Without TLS:\n\n    SSLEngine off\n    SSLProtocol -all +TLSv1.2\n";
    assert_eq!(told("README.md", one), ["part: SSLEngine off, line 3"]);
}

#[test]
fn a_file_without_a_switch_is_read_as_before() {
    for (name, text, expected) in [
        (
            "httpd.conf",
            "SSLProtocol -all +TLSv1.2\n",
            vec!["TLS 1.2@1"],
        ),
        (
            "dovecot.conf",
            "ssl_min_protocol = TLSv1.3\n",
            vec!["TLS 1.3@1"],
        ),
        // Whose switch `ssl = off` is, nothing says.
        ("app.conf", "ssl = off\n", vec![]),
        // The option of another program with the same name.
        ("fstab", "ssl off\n", vec![]),
    ] {
        assert_eq!(told(name, text), expected, "{name}");
    }
}

#[test]
fn settings_of_postgresql_need_no_equal_sign() {
    let text =
        "listen_addresses '*'\nssl on\nssl_min_protocol_version 'TLSv1.2'\nssl_ciphers 'RC4-MD5'\n";
    let found = scan("postgresql.conf", text);
    assert_eq!(entries(&found), ["TLS 1.2@3", "TLS 1.3@3"]);
    assert!(found
        .assets
        .iter()
        .all(|asset| !asset.name.contains("nginx")));
    assert!(found
        .assets
        .iter()
        .any(|asset| property(asset, "tls.product") == "PostgreSQL"));
    // The statements of nginx in a folder with that name stay its own.
    let found = scan(
        "postgresql/site.conf",
        "server {\n  ssl_protocols TLSv1.2;\n}\n",
    );
    assert_eq!(property(&found.assets[0], "tls.product"), "nginx");
}

#[test]
fn each_set_of_options_of_traefik_stands_for_itself() {
    let text = "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n      cipherSuites:\n        - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\n    old:\n      maxVersion: VersionTLS11\n";
    let found = scan("traefik.yml", text);
    assert_eq!(entries(&found), ["TLS 1.2@4", "TLS 1.3@4", "TLS 1.1@8"]);
    let old = found
        .assets
        .iter()
        .find(|asset| asset.name.starts_with("TLS 1.1"))
        .unwrap();
    assert_eq!(property(old, "tls.context"), "old, line 7");
    assert_eq!(
        property(old, "protocol.weakVersion"),
        "TLS 1.1 is the highest version allowed"
    );
    // A minimum of one set of options is none of another.
    let text = "tls:\n  options:\n    default:\n      minVersion: VersionTLS12\n    old:\n      minVersion: VersionTLS10\n      maxVersion: VersionTLS11\n";
    assert_eq!(
        entries(&scan("traefik.yml", text)),
        ["TLS 1.2@4", "TLS 1.3@4", "TLS 1.0@6", "TLS 1.1@6"]
    );
    // Up to TLS 1.3 says nothing.
    let text = "tls:\n  options:\n    default:\n      maxVersion: VersionTLS13\n";
    assert_eq!(entries(&scan("traefik.yml", text)), ["TLS@4"]);
}

/// The first lines of a gateway of Istio, and one server for each `tls` block.
/// The first block stands in line 11, and what is in it begins in line 12.
fn gateway(blocks: &[&str]) -> String {
    let mut text = "apiVersion: networking.istio.io/v1\nkind: Gateway\nmetadata:\n  name: a\nspec:\n  servers:\n".to_string();
    for block in blocks {
        text += "  - port:\n      number: 443\n      protocol: TLS\n    hosts: [\"a.example.org\"]\n    tls:\n";
        text += block;
    }
    text
}

/// What each entry for a server says: its versions, or the setting that passes
/// TLS on, with the place of its block.
fn of_istio(text: &str) -> Vec<String> {
    of_gateway("gateway.yaml", "Istio", text)
}

fn of_gateway(name: &str, product: &str, text: &str) -> Vec<String> {
    let found = scan(name, text);
    assert!(!found.partly_read);
    let settings = found.assets.iter();
    let settings = settings.filter(|asset| property(asset, "kind") == "protocol-settings");
    let mut all: Vec<String> = settings
        .map(|asset| {
            let context = property(asset, "tls.context");
            let passed_on = property(asset, "tls.passedOn");
            assert_eq!(property(asset, "tls.product"), product);
            if passed_on.is_empty() {
                return format!("{context}: {}", property(asset, "tls.versions"));
            }
            claims_nothing(asset);
            // It is no server without encryption either.
            for name in [
                "tls.switchedOff",
                "tls.switchedOff.server",
                "protocol.noEncryption",
            ] {
                assert_eq!(property(asset, name), "", "{name}");
            }
            assert_eq!(asset.name, format!("TLS passed on: {product}, {name}"));
            let unused = property(asset, "tls.setting.notInEffect");
            format!("{context}: {passed_on}; {unused}")
        })
        .collect();
    all.sort();
    all.dedup();
    all
}

const ALL_FROM_1_0: &str = "TLS 1.0, TLS 1.1, TLS 1.2, TLS 1.3";
const OLD_LISTS: &str = "      minProtocolVersion: TLSV1_0\n      cipherSuites: [DES-CBC3-SHA]\n";

/// `gateway.proto` and `gateway.go` of Istio.
#[test]
fn a_gateway_of_istio_that_passes_tls_on_has_no_version_of_its_own() {
    for mode in ["PASSTHROUGH", "AUTO_PASSTHROUGH"] {
        for written in [
            mode.to_string(),
            format!("\"{mode}\""),
            format!("{mode} # a.b"),
        ] {
            let text = gateway(&[&format!("      mode: {written}\n{OLD_LISTS}")]);
            assert_eq!(
                of_istio(&text),
                [format!(
                    "tls, line 11: mode: {mode}, line 12; line 13, line 14: the gateway passes TLS on"
                )],
                "{written}"
            );
            assert!(!names_an_algorithm("gateway.yaml", &text), "{written}");
        }
        let behind = gateway(&[&format!("{OLD_LISTS}      mode: {mode}\n")]);
        assert_eq!(
            of_istio(&behind),
            [format!(
                "tls, line 11: mode: {mode}, line 14; line 12, line 13: the gateway passes TLS on"
            )]
        );
    }
    for mode in ["SIMPLE", "MUTUAL", "ISTIO_MUTUAL", "OPTIONAL_MUTUAL"] {
        let text = gateway(&[&format!("      mode: {mode}\n{OLD_LISTS}")]);
        let wanted = format!("tls, line 11: {ALL_FROM_1_0}");
        assert_eq!(of_istio(&text), [wanted], "{mode}");
        assert!(names_an_algorithm("gateway.yaml", &text), "{mode}");
    }
    // Suites alone, without a version in the whole file.
    let suites = "      mode: PASSTHROUGH\n      cipherSuites:\n      - DES-CBC3-SHA\n";
    let text = gateway(&[suites]);
    assert_eq!(of_istio(&text).len(), 1);
    assert!(!names_an_algorithm("gateway.yaml", &text));
    let text = gateway(&[&suites.replace("PASSTHROUGH", "SIMPLE")]);
    assert!(names_an_algorithm("gateway.yaml", &text));
}

/// The first value of the list holds where none is set.
#[test]
fn a_server_of_istio_without_a_mode_passes_tls_on() {
    let wanted =
        "mode is not set, which means PASSTHROUGH; line 12, line 13: the gateway passes TLS on";
    let wanted = [format!("tls, line 11: {wanted}")];
    assert_eq!(of_istio(&gateway(&[OLD_LISTS])), wanted);
    for rest in [
        "      # mode: SIMPLE\n",
        "      mode:\n",
        "      mode: \"\"\n",
    ] {
        let text = gateway(&[&format!("{OLD_LISTS}{rest}")]);
        assert_eq!(of_istio(&text), wanted, "{rest}");
    }
    // As kubectl lists them.
    let list = "apiVersion: v1\nitems:\n- apiVersion: networking.istio.io/v1beta1\n  spec:\n    servers:\n    - tls:\n        minProtocolVersion: TLSV1_1\n";
    assert_eq!(
        of_istio(list),
        ["tls, line 6: mode is not set, which means PASSTHROUGH; line 7: the gateway passes TLS on"]
    );
}

/// The values of a chart, for one, do not say that they are of Istio.
#[test]
fn a_part_of_a_gateway_is_read_by_its_mode() {
    let told = |text: &str| of_gateway("values.yaml", "TLS settings", text);
    let versions = "servers:\n- tls:\n    minProtocolVersion: TLSV1_0\n";
    let used = [format!("tls, line 2: {ALL_FROM_1_0}")];
    // What holds without a mode is not known there.
    assert_eq!(told(versions), used);
    for mode in ["SIMPLE", "\"{{ .Values.mode }}\""] {
        assert_eq!(told(&format!("{versions}    mode: {mode}\n")), used);
    }
    for (mode, says) in [
        ("PASSTHROUGH", "PASSTHROUGH"),
        ("AUTO_PASSTHROUGH", "AUTO_PASSTHROUGH"),
        // The Gateway API of Kubernetes.
        ("Passthrough", "PASSTHROUGH"),
    ] {
        assert_eq!(
            told(&format!("{versions}    mode: {mode}\n")),
            [format!(
                "tls, line 2: mode: {says}, line 4; line 3: the gateway passes TLS on"
            )]
        );
    }
    // A word of this name counts in a `tls` block only.
    for text in [
        format!("mode: PASSTHROUGH\n{versions}"),
        format!("{versions}mode: PASSTHROUGH\n"),
        format!("{versions}  mode: PASSTHROUGH\n"),
        format!("{versions}  port:\n    mode: PASSTHROUGH\n"),
        "servers:\n-   tls:\n        minProtocolVersion: TLSV1_0\n    mode: PASSTHROUGH\n"
            .to_string(),
    ] {
        let line = if text.starts_with("mode") { 3 } else { 2 };
        assert_eq!(
            told(&text),
            [format!("tls, line {line}: {ALL_FROM_1_0}")],
            "{text}"
        );
    }
}

#[test]
fn each_server_of_istio_stands_for_itself() {
    let (off, on) = (
        "      mode: PASSTHROUGH\n      minProtocolVersion: TLSV1_0\n",
        "      mode: SIMPLE\n      minProtocolVersion: TLSV1_2\n",
    );
    let passed = |block: u32| {
        let (mode, version) = (block + 1, block + 2);
        format!("tls, line {block}: mode: PASSTHROUGH, line {mode}; line {version}: the gateway passes TLS on")
    };
    assert_eq!(
        of_istio(&gateway(&[off, on])),
        [passed(11), "tls, line 18: TLS 1.2, TLS 1.3".to_string()]
    );
    assert_eq!(
        of_istio(&gateway(&[on, off])),
        ["tls, line 11: TLS 1.2, TLS 1.3".to_string(), passed(18)]
    );
    // The last of two lines counts.
    let twice = |first: &str, last: &str| {
        gateway(&[&format!(
            "      mode: {first}\n      mode: {last}\n      minProtocolVersion: TLSV1_2\n"
        )])
    };
    assert_eq!(
        of_istio(&twice("PASSTHROUGH", "SIMPLE")),
        ["tls, line 11: TLS 1.2, TLS 1.3"]
    );
    assert_eq!(
        of_istio(&twice("SIMPLE", "PASSTHROUGH")),
        ["tls, line 11: mode: PASSTHROUGH, line 13; line 14: the gateway passes TLS on"]
    );
    // A word of the same name in another place says nothing of it.
    let other = gateway(&[on]) + "  other:\n    mode: PASSTHROUGH\nmode: PASSTHROUGH\n";
    assert_eq!(of_istio(&other), ["tls, line 11: TLS 1.2, TLS 1.3"]);
    // The settings of the whole mesh have no such word.
    let mesh = gateway(&[off])
        + "---\nkind: ConfigMap\ndata:\n  mesh: |-\n    meshMTLS:\n      minProtocolVersion: TLSV1_3\n";
    assert_eq!(
        of_istio(&mesh),
        ["meshMTLS, line 18: TLS 1.3".to_string(), passed(11)]
    );
}

#[test]
fn a_gateway_of_istio_is_read_in_json_too() {
    let text = r#"{"apiVersion":"networking.istio.io/v1","kind":"Gateway","spec":{"servers":[{"tls":{"mode":"PASSTHROUGH","minProtocolVersion":"TLSV1_0"}},{"tls":{"mode":"SIMPLE","minProtocolVersion":"TLSV1_2"}}]}}"#;
    let versions = |text: &str| {
        let found = scan("gateway.json", text);
        let told = |name: &str| -> Vec<String> {
            let all = found.assets.iter().map(|asset| property(asset, name));
            let mut all: Vec<String> = all.filter(|v| !v.is_empty()).map(String::from).collect();
            all.dedup();
            all
        };
        (told("tls.versions"), told("tls.passedOn"))
    };
    let one = |text: &str| vec![text.to_string()];
    assert_eq!(
        versions(text),
        (one("TLS 1.2, TLS 1.3"), one("mode: PASSTHROUGH, line 1"))
    );
    // A word outside of the block says nothing of it.
    let lines ="{\n  \"apiVersion\": \"networking.istio.io/v1\",\n  \"mode\": \"SIMPLE\",\n  \"spec\": {\n    \"servers\": [\n      {\n        \"tls\": {\n          \"minProtocolVersion\": \"TLSV1_0\"\n        }\n      }\n    ]\n  }\n}\n";
    assert_eq!(
        versions(lines),
        (vec![], one("mode is not set, which means PASSTHROUGH"))
    );
}

/// Other resources in one file with a gateway keep their own products.
#[test]
fn what_stands_beside_a_gateway_of_istio_is_not_its_own() {
    let text = gateway(&["      mode: PASSTHROUGH\n"])
        + "---\nkind: TLSOption\nspec:\n  minVersion: VersionTLS12\n  cipherSuites:\n  - TLS_RSA_WITH_3DES_EDE_CBC_SHA\n";
    let found = scan("all.yaml", &text);
    let products: BTreeSet<&str> = found
        .assets
        .iter()
        .map(|asset| property(asset, "tls.product"))
        .filter(|product| !product.is_empty())
        .collect();
    assert_eq!(products, BTreeSet::from(["Traefik"]));
    assert!(names_an_algorithm("all.yaml", &text));
    let text = gateway(&["      mode: PASSTHROUGH\n      minProtocolVersion: TLSV1_2\n"])
        + "---\nkind: EnvoyFilter\nspec:\n  tls_params:\n    tls_minimum_protocol_version: TLSv1_0\n";
    let found = scan("all.yaml", &text);
    let weak = found.assets.iter();
    let weak = weak.filter(|asset| !property(asset, "protocol.weakVersion").is_empty());
    let mut weak: Vec<&str> = weak.map(|asset| property(asset, "tls.product")).collect();
    weak.dedup();
    assert_eq!(weak, ["Envoy"]);
}

#[test]
fn many_blocks_and_switches_cost_little() {
    let start = crate::worktime::used();
    let deep = "<VirtualHost a>\nSSLEngine off\nSSLProtocol SSLv3\n".repeat(30_000);
    let flat = "<VirtualHost a>\nSSLEngine off\nSSLProtocol SSLv3\n</VirtualHost>\n".repeat(30_000);
    let braces = "server {\nssl off;\nssl_protocols SSLv3;\n".repeat(30_000);
    let sections = "[mysqld]\nskip-ssl\ntls_version = TLSv1\n".repeat(30_000);
    let hosts = "<VirtualHost a>\nTLSEngine off\nTLSProtocol SSLv3\n<IfDefine a>\n".repeat(30_000);
    let servers = "- tls:\n    minProtocolVersion: TLSV1_0\n".repeat(30_000);
    let servers = format!("servers:\n{servers}apiVersion: networking.istio.io/v1\n");
    for (name, text) in [
        (
            "gateway.yaml",
            servers.replace("tls:\n", "tls:\n    mode: PASSTHROUGH\n"),
        ),
        ("gateway.yaml", servers),
        ("httpd.conf", deep),
        ("httpd.conf", flat),
        ("nginx.conf", braces),
        ("my.cnf", sections),
        ("proftpd.conf", hosts),
    ] {
        scan(name, &text);
    }
    let used = crate::worktime::used() - start;
    assert!(used.as_secs() < 60, "{used:?}");
}

/// The work for a line does not grow with the number of blocks around it.
#[test]
fn blocks_inside_one_another_cost_little() {
    let apache = "<VirtualHost a>\nSSLEngine off\nSSLProtocol SSLv3\n";
    let nginx = "server {\nssl off;\nssl_protocols SSLv3;\n";
    let outer = "$HTTP[\"host\"] == \"a\" {\n".repeat(120_000);
    let inner =
        "$HTTP[\"host\"] == \"b\" {\nssl.openssl.ssl-conf-cmd += (\"Options\" => \"X\")\n}\n"
            .repeat(5_000);
    for (name, text) in [
        ("httpd.conf", apache.repeat(120_000)),
        ("nginx.conf", nginx.repeat(120_000)),
        (
            "dynamic.conf",
            "server {\nminVersion: VersionTLS10\n".repeat(120_000),
        ),
        ("lighttpd.conf", format!("{outer}{inner}")),
    ] {
        let start = crate::worktime::used();
        scan(name, &text);
        let used = crate::worktime::used() - start;
        assert!(used.as_secs() < 20, "{name}: {used:?}");
    }
}
