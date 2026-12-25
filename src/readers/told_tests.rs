//! Settings in a document or in program code are told of there. Whatever
//! reader finds them, none of them is said to be configured.

use super::tests::scan;
use crate::model::{Asset, AssetKind, Basis, Finding, Found, Inventory, Severity};

/// Settings of every reader of settings, with the name that such a file has.
/// All of them are old and weak, so that each would be a serious finding.
pub(super) const SETTINGS: &[(&str, &str)] = &[
    ("nginx.conf", "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers DES-CBC3-SHA;\n}\n"),
    ("httpd.conf", "SSLProtocol all -SSLv3\nSSLCipherSuite DES-CBC3-SHA\n"),
    ("haproxy.cfg", "global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\nfrontend a\n  bind :443 ssl crt /x ciphers DES-CBC3-SHA\n"),
    ("openssl.cnf", "[system_default_sect]\nMinProtocol = TLSv1\nCipherString = DES-CBC3-SHA\n"),
    ("lighttpd.conf", "ssl.engine = \"enable\"\nssl.openssl.ssl-conf-cmd = (\n  \"MinProtocol\" => \"TLSv1.0\",\n  \"CipherString\" => \"DES-CBC3-SHA\"\n)\n"),
    ("main.cf", "smtpd_tls_mandatory_protocols = TLSv1\nsmtpd_tls_security_level = may\n"),
    ("a.ovpn", "client\ntls-version-min 1.0\ncipher BF-CBC\nauth MD5\n"),
    ("tunnel.conf", "dev tun\ncipher BF-CBC\nauth MD5\nsecret static.key 1\n"),
    ("java.security", "jdk.tls.disabledAlgorithms=SSLv3, RC4, DES\n"),
    ("envoy.yaml", "tls_params:\n  tls_minimum_protocol_version: TLSv1_0\n  cipher_suites:\n  - DES-CBC3-SHA\n"),
    ("CURRENT.pol", "cipher = 3DES-CBC\nhash = MD5\nmin_rsa_size = 1024\nprotocol = TLS1.0\n"),
    ("gnutls.config", "[global]\noverride-mode = allowlist\n\n[overrides]\ntls-enabled-cipher = 3DES-CBC\nenabled-version = TLS1.0\n"),
    ("nss.config", "library=\nname=Policy\nNSS=flags=policyOnly,moduleDB\nconfig=\"disallow=ALL allow=RSA/ssl-key-exchange:HMAC-SHA1:tls-version-min=tls1.0:RSA-MIN=1024 enable=des-ede3-cbc/ssl\"\n"),
    (".gitconfig", "[http]\n\tsslCipherList = DES-CBC3-SHA\n[http \"https://a.example\"] sslVersion = sslv3\n"),
    ("sshd_config", "Ciphers 3des-cbc\nMACs hmac-md5\nKexAlgorithms diffie-hellman-group1-sha1\n"),
    ("ipsec.conf", "conn old\n    ike=3des-md5-modp1024\n    esp=3des-md5\n    keyexchange=ikev1\n"),
    ("swanctl.conf", "connections {\n a {\n  proposals = 3des-md5-modp1024\n  children {\n   b {\n    esp_proposals = 3des-md5\n   }\n  }\n }\n}\n"),
    ("krb5.conf", "[libdefaults]\n default_tkt_enctypes = des-cbc-md5\n"),
    ("wg0.conf", "[Interface]\nPrivateKey = QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\nListenPort = 51820\n\n[Peer]\nPublicKey = QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\nAllowedIPs = 10.0.0.0/24\n"),
    ("wg0.nmconnection", "[connection]\ntype=wireguard\n\n[wireguard]\nprivate-key=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\n\n[wireguard-peer.QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=]\nallowed-ips=10.0.0.0/24;\n"),
    ("wg0.netdev", "[NetDev]\nName=wg0\nKind=wireguard\n\n[WireGuard]\nPrivateKey=QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE=\n\n[WireGuardPeer]\nPublicKey=QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI=\n"),
    ("network", "config interface 'wg0'\n\toption proto 'wireguard'\n\toption private_key 'QUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUFBQUE='\n\nconfig wireguard_wg0\n\toption public_key 'QkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkJCQkI='\n"),
    ("running-config", "version 15.2\nhostname r1\nenable secret 5 $1$FILL$FILLER\nenable password FILLER\nusername a password 7 0123456789AB\ncrypto isakmp policy 10\n encr 3des\n hash md5\n group 2\ncrypto ipsec transform-set T esp-3des esp-md5-hmac\nip ssh version 1\nline vty 0 4\n password FILLER\nend\n"),
    ("junos.conf", "set security ike proposal FILLER encryption-algorithm 3des-cbc\nset security ike proposal FILLER dh-group group2\n"),
    ("fortigate.conf", "config vpn ipsec phase1-interface\n    edit \"a\"\n        set proposal des-md5\n        set dhgrp 2\n    next\nend\n"),
    ("mikrotik.rsc", "/ip ipsec proposal\nadd name=a auth-algorithms=md5 enc-algorithms=3des pfs-group=modp1024\n"),
    ("paloalto.set", "set network ike crypto-profiles ike-crypto-profiles a encryption 3des\nset network ike crypto-profiles ike-crypto-profiles a hash md5\n"),
    ("snmpd.conf", "createUser u MD5 \"fillerfiller\" DES\nrouser u\nrocommunity public\n"),
    ("wpa_supplicant.conf", "network={\n ssid=\"x\"\n key_mgmt=WPA-PSK\n proto=WPA\n pairwise=TKIP\n}\n"),
    ("wireless", "config wifi-device 'radio0'\n\toption type 'mac80211'\n\nconfig wifi-iface 'a'\n\toption device 'radio0'\n\toption encryption 'psk+tkip'\n"),
    ("stunnel.conf", "options = NO_TLSv1_1\n[a]\naccept = 443\nconnect = 80\nsslVersionMin = TLSv1\noptions = -NO_SSLv3\nciphers = DES-CBC3-SHA\n"),
    ("a.reg", "Windows Registry Editor Version 5.00\n\n[HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Control\\SecurityProviders\\SCHANNEL\\Protocols\\TLS 1.0\\Server]\n\"Enabled\"=dword:00000001\n"),
    ("server.properties", "listeners=SSL://:9093\nssl.enabled.protocols=TLSv1\nssl.cipher.suites=SSL_RSA_WITH_3DES_EDE_CBC_SHA\n"),
    ("elasticsearch.yml", "xpack.security.http.ssl:\n  enabled: true\n  supported_protocols:\n    - TLSv1\n  cipher_suites: [ \"SSL_RSA_WITH_3DES_EDE_CBC_SHA\",\n    \"SSL_RSA_WITH_RC4_128_MD5\" ]\nxpack.security.transport.ssl: {enabled: true, supported_protocols: [TLSv1.1]}\n"),
    ("cassandra.yaml", "server_encryption_options:\n    internode_encryption: all\n    protocol: TLSv1\n    cipher_suites: [SSL_RSA_WITH_3DES_EDE_CBC_SHA]\nclient_encryption_options:\n    enabled: true\n    cipher_suites:\n    - SSL_RSA_WITH_RC4_128_MD5\n"),
    ("node.yml", "cluster.name: a\nxpack.security.http.ssl:\n  enabled: true\n  supported_protocols: [TLSv1]\n  cipher_suites:\n    - SSL_RSA_WITH_3DES_EDE_CBC_SHA\n"),
    ("ring.yaml", "cluster_name: a\nclient_encryption_options:\n    enabled: true\n    protocol: TLSv1\n    cipher_suites: [SSL_RSA_WITH_RC4_128_MD5]\n"),
    ("mongod.conf", "net:\n  tls:\n    mode: requireTLS\nsetParameter:\n  opensslCipherConfig: DES-CBC3-SHA\n"),
    ("rabbitmq.conf", "listeners.ssl.default = 5671\nssl_options.versions.1 = tlsv1\nssl_options.ciphers.1 = DES-CBC3-SHA\n"),
    ("qm.mqsc", "DEFINE CHANNEL('FILLER') CHLTYPE(SVRCONN) +\nSSLCIPH(TRIPLE_DES_SHA_US)\n"),
    ("filebeat.yml", "output.elasticsearch:\n  ssl.enabled: true\n  ssl.supported_protocols: [TLSv1.0]\n  ssl.cipher_suites:\n    - ECDHE-RSA-3DES-CBC3-SHA\n    - RSA-RC4-128-SHA\n"),
    ("grafana.ini", "[server]\nprotocol = https\n\n[unified_alerting]\nha_redis_tls_enabled = true\nha_redis_tls_cipher_suites = TLS_RSA_WITH_RC4_128_SHA\nha_redis_tls_min_version = VersionTLS10\n"),
    ("zabbix_agentd.conf", "TLSConnect=cert\nTLSAccept=cert\nTLSCipherCert=DES-CBC3-SHA\n"),
    ("kibana.yml", "server.ssl.enabled: true\nserver.ssl.supportedProtocols: [\"TLSv1\"]\nserver.ssl.cipherSuites:\n  - DES-CBC3-SHA\n"),
    ("pgbouncer.ini", "[pgbouncer]\nclient_tls_sslmode = require\nclient_tls_protocols = tlsv1.0\nclient_tls_ciphers = DES-CBC3-SHA\n"),
    ("turnserver.conf", "tlsv1\ncipher-list=\"DES-CBC3-SHA\"\n"),
    ("ocserv.conf", "tls-priorities = \"NORMAL:+VERS-TLS1.0:+3DES-CBC\"\n"),
    ("fluent.conf", "<source>\n  <transport tls>\n    version TLSv1_1\n    ciphers DES-CBC3-SHA\n  </transport>\n</source>\n"),
    ("pjsip.conf", "[a]\ntype=transport\nprotocol=tls\nmethod=tlsv1\ncipher=DES-CBC3-SHA\n"),
    ("asterisk/http.conf", "[general]\nenabled=yes\ntlsenable=yes\ntlsdisablev1=no\ntlscipher=DES-CBC3-SHA\n"),
    ("sssd.conf", "[domain/a]\nldap_tls_cipher_suite = DES-CBC3-SHA\n"),
    ("rsyslog.conf", "module(load=\"imtcp\" StreamDriver.Name=\"gtls\"\n  gnutlsPriorityString=\"NONE:+VERS-TLS1.0:+3DES-CBC:+SHA1:+RSA\")\n"),
    ("appsettings.json", "{ \"Kestrel\": {\n  \"EndpointDefaults\": {\n    \"SslProtocols\": [ \"Tls\", \"Tls12\" ]\n  }\n} }\n"),
    ("application.properties", "server.ssl.enabled-protocols=TLSv1\nserver.ssl.ciphers=SSL_RSA_WITH_3DES_EDE_CBC_SHA\n"),
    ("server.xml", "<Server>\n<Connector port=\"8443\" SSLEnabled=\"true\" sslEnabledProtocols=\"TLSv1\" ciphers=\"SSL_RSA_WITH_3DES_EDE_CBC_SHA\"/>\n</Server>\n"),
    ("ingress.yaml", "apiVersion: networking.k8s.io/v1\nkind: Ingress\nmetadata:\n  annotations:\n    nginx.ingress.kubernetes.io/ssl-ciphers: DES-CBC3-SHA\n"),
    ("gateway.yaml", "apiVersion: networking.istio.io/v1\nkind: Gateway\nspec:\n  servers:\n  - tls:\n      mode: SIMPLE\n      minProtocolVersion: TLSV1_0\n      cipherSuites:\n      - DES-CBC3-SHA\n"),
    ("main.tf", "resource \"aws_lb_listener\" \"a\" {\n  ssl_policy = \"ELBSecurityPolicy-2015-05\"\n}\nresource \"tls_private_key\" \"a\" {\n  algorithm = \"RSA\"\n  rsa_bits = 1024\n}\n"),
    ("vault.hcl", "listener \"tcp\" {\n  address = \"0.0.0.0:8200\"\n  tls_min_version = \"tls10\"\n  tls_cipher_suites = \"TLS_RSA_WITH_RC4_128_SHA\"\n}\n"),
    ("login.defs", "ENCRYPT_METHOD MD5\n"),
    ("postgresql.conf", "password_encryption = off\nssl_min_protocol_version = 'TLSv1'\nssl_ciphers = 'DES-CBC3-SHA'\n"),
    ("sequoia.config", "[hash_algorithms]\nsha1 = \"always\"\nmd5 = 2035-01-01T00:00:00Z\n[asymmetric_algorithms]\nrsa1024 = \"always\"\n"),
    ("config.xml", "<domain>\n<server><ssl>\n<enabled>true</enabled>\n<minimum-tls-protocol-version>TLSv1.0</minimum-tls-protocol-version>\n<ciphersuite>SSL_RSA_WITH_RC4_128_MD5</ciphersuite>\n</ssl></server>\n</domain>\n"),
    ("template.yaml", "Resources:\n  Cdn:\n    Type: AWS::CloudFront::Distribution\n    Properties:\n      DistributionConfig:\n        Enabled: true\n        ViewerCertificate:\n          MinimumProtocolVersion: TLSv1\n"),
    ("slapd.conf", "TLSProtocolMin 3.1\nTLSCipherSuite DES-CBC3-SHA\npassword-hash {MD5}\n"),
    ("smb.conf", "[global]\n server min protocol = NT1\n smb encrypt = desired\n"),
    ("sqlnet.ora", "SQLNET.ENCRYPTION_TYPES_SERVER=(DES)\nSQLNET.CRYPTO_CHECKSUM_TYPES_SERVER=(MD5)\n"),
    ("app.properties", "url = jdbc:mysql://h/d?useSSL=false\n"),
    ("web.config", "<configuration><system.web><machineKey validation=\"MD5\" decryption=\"DES\"/></system.web></configuration>\n"),
    ("gpg.conf", "cipher-algo 3DES\ndigest-algo MD5\n"),
    ("application.yml", "server:\n  ssl:\n    enabled-protocols: TLSv1\n    ciphers: [SSL_RSA_WITH_3DES_EDE_CBC_SHA,\n      SSL_RSA_WITH_RC4_128_MD5]\n"),
    ("site.yml", "- hosts: all\n  tasks:\n  - openssl_csr:\n      path: /a.csr\n      digest: md5\n  - openssl_privatekey: path=/a.pem size=1024 type=DSA\n"),
    ("old.pol", "cipher = 3DES-CBC\nhash = MD5\nprotocol@TLS = TLS1.0\n"),
    ("ipsec-tools.conf", "flush;\nadd 192.0.2.1 192.0.2.2 esp 0x201\n\t-E des-cbc \"filler#;\"\n\t-A hmac-md5 \"filler\";\nadd 192.0.2.2 192.0.2.1 ah 0x202\n\t-A keyed-md5 \"filler\";\n"),
    ("setkey.conf", "add 192.0.2.1 192.0.2.2 esp 0x201 -E des-cbc \"filler\" -A hmac-md5 \"filler\";\n"),
    ("mosquitto.conf", "listener 8883\ntls_version tlsv1\nciphers DES-CBC3-SHA\n"),
    ("crypttab", "old /dev/sda5 none plain,cipher=des-cbc-plain,hash=md5\n"),
    ("snmp.conf", "defVersion 3\ndefSecurityLevel authPriv\ndefAuthType SHA-256\ndefPrivType AES\n"),
    ("racoon.conf", "remote anonymous {\nproposal {\n encryption_algorithm rijndael 128;\n dh_group modp1024;\n}\n}\n"),
    ("hostapd.conf", "wpa=2\nwpa_key_mgmt=SAE-EXT-KEY\nrsn_pairwise=GCMP-256\n"),
    ("site.nmconnection", "[wifi-security]\nkey-mgmt=wpa-psk\npairwise=ccmp;\n"),
    ("config.xml", "<pfsense>\n<system><webgui><protocol>http</protocol></webgui></system>\n</pfsense>\n"),
    ("bigip.conf", "ltm profile client-ssl FILLER {\n ciphers RC4-SHA\n}\n"),
    ("export.rsc", "/ip ipsec profile\nadd enc-algorithm=3des hash-algorithm=md5\n"),
    ("pa.conf", "set network ike gateway FILLER protocol version ikev1\n"),
    ("ABC_D00_host", "snc/enable = 1\nsnc/data_protection/use = 3\n"),
    ("common-password", "password required pam_unix.so sha512 rounds=1000\n"),
    ("chrony.keys", "1 MD5 FILLER\n2 SHA3-256 FILLER\n"),
    ("xrdp.ini", "[Globals]\ncrypt_level=high\nsecurity_layer=rdp\n"),
    (".curlrc", "tlsv1.0\ninsecure\nciphers DES-CBC3-SHA\n"),
    (".wgetrc", "secure_protocol = SSLv3\ncheck_certificate = off\n"),
    ("vsftpd.conf", "ssl_enable=YES\nssl_sslv3=YES\nssl_ciphers=DES-CBC3-SHA\n"),
    ("nrpe.cfg", "ssl_version=SSLv3\n"),
    ("proftpd.conf", "TLSEngine on\nTLSProtocol TLSv1\nTLSCipherSuite DES-CBC3-SHA\n"),
    ("sip.conf", "[general]\ntlsclientmethod=sslv3\ntlscipher=DES-CBC3-SHA\n"),
    ("a.test.zone", "b.a.test. IN DS 12345 5 1 ( abababababababababababababab\n  abababababab )\na.test. 0 IN NSEC3PARAM 1 0 100 AABBCCDD\n"),
];

/// The assets of a file, each with what is said about it.
pub(super) fn judged(found: Found) -> Vec<(Asset, Vec<Finding>)> {
    let mut inv = Inventory::new(100);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    let of = |asset: &Asset| {
        let own = inv.findings.iter().filter(|f| f.asset == asset.bom_ref);
        own.cloned().collect()
    };
    inv.assets().map(|a| (a.clone(), of(a))).collect()
}

fn told(name: &str, text: &str) -> usize {
    let assets = judged(scan(name, text.as_bytes().to_vec()));
    for (asset, findings) in &assets {
        // A key in an example is a key, whatever stands around it.
        if !matches!(asset.kind, AssetKind::Protocol(_) | AssetKind::Algorithm(_)) {
            continue;
        }
        assert_eq!(asset.basis, Basis::Mentioned, "{name}: {}", asset.name);
        assert!(!asset.name.contains(['`', '"', '\'']), "{}", asset.name);
        if matches!(asset.kind, AssetKind::Protocol(_)) {
            for finding in findings {
                assert!(finding.severity <= Severity::Medium, "{name}: {finding:?}");
                assert!(finding.message.contains("nothing says that it is in use"));
            }
        }
    }
    assets.len()
}

#[test]
fn no_setting_in_a_document_or_in_program_code_is_configured() {
    for (name, text) in SETTINGS {
        // In its own file it is a setting in force: the sample is a good one.
        let own = judged(scan(name, text.as_bytes().to_vec()));
        assert!(
            own.iter()
                .any(|(a, _)| matches!(a.kind, AssetKind::Protocol(_)) && a.basis == Basis::Read),
            "{name}"
        );
        // Among the documents of a package the same file is an example.
        let example = told(&format!("usr/share/doc/a/{name}"), text);
        assert_eq!(example, own.len(), "{name}");
        told(&format!("usr/share/doc/a/{name}.gz"), text);
        // In a string, and in a document.
        told(
            "a.py",
            &format!("import os\nSAMPLE = \"\"\"\n{text}\"\"\"\n"),
        );
        told("a.py", &format!("SAMPLE = '''{text}'''\n"));
        told("a_test.go", &format!("package a\n\nconst s = `{text}`\n"));
        told("a.js", &format!("export const s = `\n{text}`;\n"));
        told(
            "README.md",
            &format!("# Old\n\nNever do this:\n\n```\n{text}```\n"),
        );
        told("a.html", &format!("<pre>\n{text}</pre>\n"));
        told("a.7", &format!(".TH A 7\n.nf\n{text}.fi\n"));
        told("run", &format!("#!/bin/sh\ncat > x <<END\n{text}END\n"));
    }
}

#[test]
fn the_options_in_a_start_script_of_java_are_its_settings() {
    let options = "-Dhttps.protocols=TLSv1 -Dhttps.cipherSuites=SSL_RSA_WITH_RC4_128_MD5";
    for (name, text, basis) in [
        (
            "start.sh",
            format!("#!/bin/sh\nexec java {options} -jar a.jar\n"),
            Basis::Read,
        ),
        (
            "setenv.sh",
            format!("JAVA_OPTS=\"{options}\"\n"),
            Basis::Read,
        ),
        (
            "start.bat",
            format!("java {options} -jar a.jar\r\n"),
            Basis::Read,
        ),
        // An example that lies in a folder of documents.
        (
            "docs/start.sh",
            format!("#!/bin/sh\nexec java {options} -jar a.jar\n"),
            Basis::Mentioned,
        ),
    ] {
        let found = scan(name, text.into_bytes());
        let settings: Vec<_> = found
            .assets
            .iter()
            .filter(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .collect();
        assert!(!settings.is_empty(), "{name}");
        assert!(settings.iter().all(|a| a.basis == basis), "{name}");
    }
}

#[test]
fn a_system_that_lies_in_a_folder_of_documents_is_still_a_system() {
    for (name, basis) in [
        ("etc/ssh/sshd_config", Basis::Read),
        ("docs/image/etc/ssh/sshd_config", Basis::Read),
        ("etc/ssh/sshd_config.bak", Basis::Read),
        ("docs/sshd_config", Basis::Mentioned),
        ("etc/ssh/README.md", Basis::Mentioned),
        ("sshd_config.txt", Basis::Mentioned),
    ] {
        let found = scan(
            name,
            b"Ciphers 3des-cbc\nKexAlgorithms diffie-hellman-group1-sha1\n".to_vec(),
        );
        let settings = found
            .assets
            .iter()
            .find(|a| matches!(a.kind, AssetKind::Protocol(_)))
            .unwrap_or_else(|| panic!("{name}"));
        assert_eq!(settings.basis, basis, "{name}");
    }
}

#[test]
fn words_of_a_list_and_of_a_sentence_are_no_settings() {
    for (name, text) in [
        // Every keyword of a program, one on each line.
        (
            "words.go",
            "var k = []string{\n\t\"Ciphers\",\n\t\"MACs\",\n\t\"KexAlgorithms\",\n}\n",
        ),
        (
            "words.txt",
            "Ciphers\nMACs\nKexAlgorithms\nHostKeyAlgorithms\n",
        ),
        ("words.py", "names = '''\nCiphers\nMACs\n'''\n"),
        (
            "a.md",
            "Ciphers are listed below.\nMACs protect the data, and more.\n",
        ),
        (
            "a.py",
            "permitted_enctypes = get(ctx)\nike = connect(host)\nesp = None\n",
        ),
        (
            "b.py",
            "class A:\n    Ciphers = property(f)\n    keyexchange = a.b\n",
        ),
    ] {
        let found = scan(name, text.as_bytes().to_vec());
        let named: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(named.is_empty(), "{name}: {named:?}");
    }
}

/// Two readers know the configuration of a Go program: one by the name of its
/// type, one by the package that it comes from.
#[test]
fn the_configuration_of_a_go_program_is_told_once() {
    for (import, package) in [("", "tls"), ("ctls ", "ctls"), ("crypto ", "crypto")] {
        let text = format!(
            "package a\nimport {import}\"crypto/tls\"\nvar c = &{package}.Config{{\n    MinVersion: {package}.VersionTLS12,\n    MaxVersion: {package}.VersionTLS12,\n    CipherSuites: []uint16{{{package}.TLS_RSA_WITH_RC4_128_SHA}},\n}}\n"
        );
        let found = scan("a.go", text.into_bytes());
        let of = |name: &str| -> Vec<Option<u32>> {
            let all = found.assets.iter().filter(|a| a.name.starts_with(name));
            all.map(|a| a.occurrences[0].line).collect()
        };
        assert_eq!(of("TLS 1.2 settings: Go program"), [Some(4)], "{package}");
        assert_eq!(of("TLS ").len(), 1, "{package}");
        assert_eq!(of("RC4-128"), [Some(6)], "{package}");
    }
}

#[test]
fn the_configuration_of_a_go_program_keeps_its_weight() {
    let text = "package a\nvar c = tls.Config{\n    MinVersion: tls.VersionTLS10,\n}\n";
    for (name, severity) in [("a.go", Severity::High), ("a_text.py", Severity::Medium)] {
        let assets = judged(scan(name, text.as_bytes().to_vec()));
        let (old, findings) = assets
            .iter()
            .find(|(a, _)| a.name.starts_with("TLS 1.0 settings: Go program"))
            .unwrap();
        assert_eq!(old.basis, Basis::Mentioned);
        let worst = findings.iter().map(|f| f.severity).max().unwrap();
        assert_eq!(worst, severity, "{name}");
        assert!(findings.iter().all(|f| f.message.contains("not known")
            || f.message.contains("nothing says that it is in use")));
    }
}
