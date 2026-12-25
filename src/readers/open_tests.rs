//! What a setting weighs that does not encrypt, over all readers: as much as a
//! key of 40 bits, but where a standard defines it for integrity alone. And
//! what is said of a tunnel that only encrypts.

use super::{tests::scan, told_tests::judged};
use crate::model::{Finding, Severity};

/// The findings on what is not encrypted.
fn open(name: &str, text: &str) -> Vec<Finding> {
    judged(scan(name, text.as_bytes().to_vec()))
        .into_iter()
        .flat_map(|(_, findings)| findings)
        .filter(|finding| finding.rule == "weak/no-encryption")
        .collect()
}

#[test]
fn what_does_not_encrypt_weighs_as_much_as_a_key_of_40_bits() {
    let key = scan(
        "nginx.conf",
        b"server {\n listen 443 ssl;\n ssl_ciphers EXP-RC4-MD5;\n}\n".to_vec(),
    );
    let mut of_a_key = judged(key).into_iter().flat_map(|(_, findings)| findings);
    let short = of_a_key.find(|finding| finding.rule == "weak/key-size");
    assert_eq!(short.map(|f| f.severity), Some(Severity::Critical));
    for (name, text) in [
        (
            "nginx.conf",
            "server {\n listen 443 ssl;\n ssl_ciphers NULL-SHA256;\n}\n",
        ),
        (
            "nginx.conf",
            "server {\n listen 443 ssl;\n ssl_ciphers HIGH:eNULL;\n}\n",
        ),
        // One of the two suites is not made for integrity alone.
        (
            "nginx.conf",
            "server {\n listen 443 ssl;\n ssl_ciphers NULL-SHA256;\n \
             ssl_conf_command Ciphersuites TLS_SHA256_SHA256;\n}\n",
        ),
        ("a.ovpn", "client\ncipher none\nauth SHA256\n"),
        ("ipsec.conf", "conn a\n    ike=null-sha256-modp2048\n"),
        ("ipsec.conf", "conn a\n    esp=null\n"),
        ("snmpd.conf", "rocommunity FILLER\n"),
        ("snmpd.conf", "rouser FILLER noauth\n"),
        (
            "running-config",
            "crypto ipsec transform-set FILLER esp-null\n",
        ),
    ] {
        let found = open(name, text);
        assert!(!found.is_empty(), "{name}: {text}");
        for finding in found {
            assert_eq!(finding.severity, Severity::Critical, "{name}: {finding:?}");
        }
    }
}

/// Samba has two settings of this kind, and each has its own advice.
#[test]
fn the_advice_for_samba_names_the_setting_that_is_meant() {
    for (line, advice) in [
        ("server smb encrypt = off", "Set it to required"),
        (
            "client plaintext auth = yes",
            "Set client plaintext auth to no",
        ),
    ] {
        let found = open("smb.conf", &format!("[global]\n{line}\n"));
        assert_eq!(found.len(), 1, "{line}: {found:?}");
        assert_eq!(found[0].severity, Severity::Critical, "{line}");
        assert!(found[0].advice.starts_with(advice), "{line}: {found:?}");
    }
}

#[test]
fn what_a_standard_defines_for_integrity_alone_weighs_less_and_says_so() {
    for (name, text, standard) in [
        (
            "nginx.conf",
            "server {\n listen 443 ssl;\n \
             ssl_conf_command Ciphersuites TLS_AES_256_GCM_SHA384:TLS_SHA256_SHA256;\n}\n",
            "RFC 9150",
        ),
        ("ipsec.conf", "conn a\n    esp=null-sha256\n", "RFC 2410"),
        ("ipsec.conf", "conn a\n    esp=aes256gmac\n", "RFC 4543"),
        (
            "running-config",
            "crypto ipsec transform-set FILLER esp-null esp-sha256-hmac\n",
            "RFC 2410",
        ),
        (
            "running-config",
            "crypto ipsec transform-set FILLER esp-gmac 256\n",
            "RFC 4543",
        ),
        ("snmpd.conf", "rouser FILLER auth\n", "RFC 3411"),
        ("snmp.conf", "defSecurityLevel authNoPriv\n", "RFC 3411"),
        (
            "wpa_supplicant.conf",
            "network={\n key_mgmt=NONE\n eapol_flags=0\n macsec_policy=1\n \
             macsec_integ_only=1\n}\n",
            "IEEE 802.1AE",
        ),
    ] {
        let found = open(name, text);
        assert_eq!(found.len(), 1, "{name}: {found:?}");
        assert_eq!(found[0].severity, Severity::High, "{name}: {found:?}");
        let said = format!("{} {}", found[0].message, found[0].source);
        assert!(said.contains(standard), "{name}: {said}");
    }
}

/// The finding on data that nothing protects against changes.
fn unguarded(name: &str, text: &str) -> Vec<Finding> {
    judged(scan(name, text.as_bytes().to_vec()))
        .into_iter()
        .flat_map(|(_, findings)| findings)
        .filter(|finding| finding.rule == "weak/no-integrity")
        .collect()
}

fn swanctl(settings: &str) -> String {
    format!("connections {{\n a {{\n  children {{\n   b {{\n    {settings}\n   }}\n  }}\n }}\n}}\n")
}

fn fortigate(place: &str, settings: &str) -> String {
    format!(
        "#config-version=FGT60E-6.4.9-FW-build1966:opmode=0:vdom=0:user=filler\n\
         config vpn ipsec {place}\n edit \"a\"\n{settings}\n next\nend\n"
    )
}

fn palo_alto(kind: &str, cipher: &str, hash: &str) -> String {
    let profile = "set network ike crypto-profiles ipsec-crypto-profiles FILLER";
    let cipher = match cipher {
        "" => String::new(),
        cipher => format!("{profile} {kind} encryption {cipher}\n"),
    };
    format!("{cipher}{profile} {kind} authentication {hash}\n")
}

fn pfsense(protocol: &str, cipher: &str, more: &str) -> String {
    format!(
        "<?xml version=\"1.0\"?>\n<pfsense><ipsec><phase2><protocol>{protocol}</protocol>\n\
         <encryption-algorithm-option><name>{cipher}</name><keylen>256</keylen>\n\
         </encryption-algorithm-option>{more}</phase2></ipsec></pfsense>\n"
    )
}

const SETKEY_ESP: &str = "add 192.0.2.1 192.0.2.2 esp 0x201";

/// RFC 8221, section 4: "Encryption without authentication is not effective
/// and MUST NOT be used."
#[test]
fn a_tunnel_that_only_encrypts_is_a_finding_in_every_format() {
    let cisco = "running-config";
    for (name, text, cipher) in [
        (
            cisco,
            "crypto ipsec transform-set FILLER esp-aes 256\n".to_string(),
            "AES-256-CBC",
        ),
        (
            cisco,
            "crypto ipsec transform-set FILLER esp-3des comp-lzs\n".into(),
            "3DES-CBC",
        ),
        (
            cisco,
            "crypto ipsec ikev1 transform-set FILLER esp-aes-256 esp-none\n".into(),
            "AES-256-CBC",
        ),
        (
            cisco,
            "crypto ipsec ikev2 ipsec-proposal FILLER\n protocol esp integrity null\n \
             protocol esp encryption aes-256\n"
                .into(),
            "AES-256-CBC",
        ),
        (
            "racoon.conf",
            "sainfo anonymous {\n encryption_algorithm aes 256;\n \
             authentication_algorithm hmac_sha1, non_auth;\n}\n"
                .into(),
            "AES-256-CBC",
        ),
        (
            "setkey.conf",
            format!("{SETKEY_ESP} -E aes-cbc 0x66;\n"),
            "AES-CBC",
        ),
        (
            "ipsec.conf",
            "conn a\n  installpolicy=yes\n  esp=aes128-modp2048\n".into(),
            "AES-128-CBC",
        ),
        // The second of two proposals.
        (
            "swanctl.conf",
            swanctl("esp_proposals = aes256-sha256, aes128ctr-modp2048"),
            "AES-128-CTR",
        ),
        (
            "a.conf",
            fortigate(
                "phase2-interface",
                "  set proposal aes256-sha256 aes128-null",
            ),
            "AES-128-CBC",
        ),
        (
            "a.conf",
            fortigate(
                "manualkey-interface",
                "  set auth-alg null\n  set enc-alg aes128",
            ),
            "AES-128-CBC",
        ),
        (
            "a.set",
            palo_alto("esp", "aes-128-cbc", "none"),
            "AES-128-CBC",
        ),
        (
            "export.rsc",
            "/ip ipsec proposal\nadd name=a auth-algorithms=sha1,null \\\n    \
             enc-algorithms=aes-128-gcm,aes-128-cbc\n"
                .into(),
            "AES-128-CBC",
        ),
        // Its ciphers are those of the default.
        (
            "export.rsc",
            "/ip ipsec proposal\nset [ find default=yes ] auth-algorithms=null\n".into(),
            "AES-CBC",
        ),
        ("config.xml", pfsense("esp", "aes", ""), "AES-256-CBC"),
    ] {
        let found = unguarded(name, &text);
        assert_eq!(found.len(), 1, "{name}: {text}");
        let finding = &found[0];
        assert_eq!(finding.severity, Severity::High, "{text}");
        assert!(
            finding.message.contains(cipher),
            "{text}: {}",
            finding.message
        );
        assert!(finding.source.starts_with("RFC 8221, section 4"));
        assert!(finding.advice.contains("HMAC-SHA-256"));
    }
}

/// The three ways of RFC 8221 to have both, and what is not known.
#[test]
fn a_tunnel_that_authenticates_or_may_do_so_is_none() {
    let cisco = |words: &str| format!("crypto ipsec transform-set FILLER {words}\n");
    let racoon = |cipher: &str, hash: &str| {
        format!(
            "sainfo anonymous {{\n encryption_algorithm {cipher};\n \
             authentication_algorithm {hash};\n}}\n"
        )
    };
    let mikrotik = |cipher: &str| {
        format!("/ip ipsec proposal\nadd name=a auth-algorithms=null enc-algorithms={cipher}\n")
    };
    let hash = "<hash-algorithm-option>hmac_sha256</hash-algorithm-option>";
    for (name, text) in [
        ("running-config", cisco("esp-aes 256 esp-sha256-hmac")),
        ("running-config", cisco("ah-sha256-hmac esp-aes 256")),
        ("running-config", cisco("esp-gcm 256")),
        ("running-config", cisco("esp-null")),
        // A word that is not known can be the algorithm that is missing.
        ("running-config", cisco("esp-aes 256 esp-filler")),
        // What an ASA does without a word for it is not known.
        (
            "running-config",
            "crypto ipsec ikev1 transform-set FILLER esp-aes-256\n".into(),
        ),
        (
            "running-config",
            "crypto ipsec ikev2 ipsec-proposal FILLER\n protocol esp encryption aes-gcm-256\n \
             protocol esp integrity null\n"
                .into(),
        ),
        ("racoon.conf", racoon("aes 256", "hmac_sha1")),
        ("racoon.conf", racoon("aes_gcm_16 256", "non_auth")),
        (
            "setkey.conf",
            format!(
                "{SETKEY_ESP} -E aes-cbc 0x66;\n\
                 add 192.0.2.1 192.0.2.2 ah 0x301 -A hmac-sha256 0x66;\n"
            ),
        ),
        // Libreswan adds an algorithm, and the file does not say who reads it.
        ("ipsec.conf", "conn a\n  phase2alg=aes128\n".into()),
        ("ipsec.conf", "conn a\n  esp=aes128\n".into()),
        ("swanctl.conf", swanctl("esp_proposals = aes128-sha256")),
        (
            "swanctl.conf",
            swanctl("esp_proposals = aes128gcm16-modp2048"),
        ),
        ("swanctl.conf", swanctl("esp_proposals = chacha20poly1305")),
        ("swanctl.conf", swanctl("esp_proposals = aes128-filler")),
        (
            "a.conf",
            fortigate("phase2-interface", "  set proposal aes128gcm aes256-sha256"),
        ),
        (
            "a.conf",
            fortigate(
                "manualkey-interface",
                "  set auth-alg sha256\n  set enc-alg aes128",
            ),
        ),
        ("a.set", palo_alto("esp", "aes-256-gcm", "none")),
        ("a.set", palo_alto("esp", "aes-256-cbc", "sha256")),
        ("a.set", palo_alto("ah", "", "sha256")),
        ("export.rsc", mikrotik("aes-128-gcm")),
        ("config.xml", pfsense("esp", "aes", hash)),
        ("config.xml", pfsense("esp", "aes256gcm", "")),
        ("config.xml", pfsense("ah", "aes", hash)),
        (
            "juniper.conf",
            "set security ipsec proposal P protocol esp\n\
             set security ipsec proposal P encryption-algorithm aes-256-cbc\n"
                .into(),
        ),
    ] {
        let assets = scan(name, text.as_bytes().to_vec()).assets;
        assert!(!assets.is_empty(), "{name}: {text}");
        assert!(unguarded(name, &text).is_empty(), "{name}: {text}");
    }
    // Which of the two programs reads the file is not known: that is said.
    let found = scan("ipsec.conf", b"conn a\n  esp=aes128\n".to_vec());
    let said = |a: &crate::model::Asset| a.properties.get("ipsec.integrity").cloned();
    let said: Vec<String> = found.assets.iter().filter_map(said).collect();
    assert_eq!(said.len(), 1);
    assert!(said[0].contains("strongSwan uses it so, and Libreswan adds"));
}

#[test]
fn a_tunnel_with_ah_alone_does_not_encrypt_in_every_format() {
    for (name, text) in [
        ("a.set", palo_alto("ah", "", "sha256")),
        (
            "juniper.conf",
            "set security ipsec proposal P protocol ah\n\
             set security ipsec proposal P authentication-algorithm hmac-sha-256-128\n"
                .into(),
        ),
        // strongSwan reads `esp` only where there is no `ah`.
        (
            "ipsec.conf",
            "conn a\n  installpolicy=yes\n  ah=sha256\n  esp=aes128\n".into(),
        ),
    ] {
        let found = open(name, &text);
        assert_eq!(found.len(), 1, "{name}: {text}");
        assert_eq!(found[0].severity, Severity::High, "{text}");
        assert!(unguarded(name, &text).is_empty(), "{text}");
    }
    let of = |more: &str| {
        let text = format!("set security ipsec proposal P protocol {more}\n");
        let found = scan("juniper.conf", text.into_bytes());
        let mut all = found.assets.into_iter().map(|a| a.properties);
        all.find(|of| of.contains_key("ike.encryption")).unwrap()
    };
    assert!(!of("esp").contains_key("ike.field.notRecognised"));
    assert_eq!(of("bundle")["ipsec.protocol"], "AH and ESP");
    assert!(of("filler").contains_key("ike.field.notRecognised"));
}
