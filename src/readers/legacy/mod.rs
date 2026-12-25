//! Saved IKE, Oracle Net, Samba and time service settings, and small formats
//! that few programs write.
use super::{
    ipsec,
    network::{self, Setting, DEFAULT},
    Ctx,
};
use crate::{
    error::Result,
    fsio::FileView,
    model::{AlgorithmSpec, Family, Found, Mode, ProtocolType},
};

mod ike;
mod nss_modules;
mod ntp;
mod oracle;
mod samba;
pub(crate) mod sap;
pub(crate) mod sequoia;
pub(crate) mod stash;

pub(super) use oracle::named as of_oracle;

pub(super) const ABOUT: &str = "Junos set and braced IKE proposals, racoon.conf, sqlnet.ora, listener.ora, cman.ora, smb.conf, ntp.keys, ntpkeys, ntp/keys and chrony.keys, profiles of SAP, the policy files of Sequoia PGP, pkcs11.txt of NSS, and the stored password beside a key store (key.sth of IBM, cred_v2 of SAP)";

fn lines(data: &str) -> impl Iterator<Item = (u32, &str)> {
    data.lines()
        .enumerate()
        .map(|(i, s)| (u32::try_from(i + 1).unwrap_or(u32::MAX), s.trim()))
}

fn cipher(name: &str) -> Option<AlgorithmSpec> {
    let (base, mode) = if let Some(base) = name.strip_suffix("-cbc") {
        (base, Mode::Cbc)
    } else if let Some(base) = name.strip_suffix("-gcm") {
        (base, Mode::Gcm)
    } else if let Some(base) = name.strip_suffix("-ccm") {
        (base, Mode::Ccm)
    } else {
        return network::privacy(name);
    };
    let spec = network::privacy(base)?;
    (spec.family == Family::Aes || mode == Mode::Cbc).then(|| spec.mode(mode))
}

pub(super) fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let mut words: &[&str] = &[];
    if view.name().contains("sequoia")
        && matches!(view.ext(), "config" | "txt" | "toml")
        && crate::parse::looks_like_text(view.head())
    {
        let rel = view.rel().to_string();
        if let Some(data) = network::text(view, cx, sequoia::WORDS, out)? {
            sequoia::read(data, &rel, cx.now_unix, out);
        }
        return Ok(());
    }
    let reader: fn(&str, &str, &mut Found) = match view.name() {
        "pkcs11.txt" => nss_modules::read,
        _ if sap::is_profile(view.place()) && crate::parse::looks_like_text(view.head()) => {
            words = sap::words();
            sap::read
        }
        "racoon.conf" => ike::racoon,
        name if oracle::named(name) => oracle::read,
        "smb.conf" => samba::read,
        "ntp.keys" | "ntpkeys" | "chrony.keys" => ntp::read,
        "keys" if view.place() == "ntp/keys" || view.place().ends_with("/ntp/keys") => ntp::read,
        "juniper.conf" | "junos.conf" => ike::junos,
        _ if matches!(
            view.ext(),
            "conf" | "cfg" | "config" | "txt" | "junos" | "set" | ""
        ) && crate::parse::looks_like_text(view.head())
            && (view.size() <= 4 * 1024 * 1024
                || view.head().windows(8).any(|w| w == b"security")) =>
        {
            words = &["security ike "];
            ike::candidate
        }
        _ => return Ok(()),
    };
    let rel = view.rel().to_string();
    if let Some(data) = network::text(view, cx, words, out)? {
        reader(data, &rel, out);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use crate::model::Family;
    use crate::readers::network::{at, scan};

    #[test]
    fn comments_wrong_sections_and_inactive_configuration_are_not_algorithms() {
        for (file,raw) in [
            ("junos.conf","/* security { ike { proposal FILLER { dh-group group2; } } } */\nsecurity { inactive: ike { proposal FILLER { dh-group group14; } } }"),
            ("juniper.conf","set security ike proposal FILLER encryption-algorithm des-cbc\ndeactivate security ike proposal FILLER\n"),
            ("router.conf","system { ike { proposal FILLER { encryption-algorithm aes-256-cbc; } } }"),
            ("racoon.conf","proposal { hash_algorithm md5; }\n# sainfo anonymous { encryption_algorithm aes; }"),
            ("smb.conf","[FILLER]\nserver min protocol = NT1\n; smb encrypt = desired\nsmb encrypt=off\n"),
            ("sqlnet.ora","# SSL_VERSION = 1.0\n# SQLNET.CRYPTO_CHECKSUM_TYPES_SERVER=(MD5)\n"),
            ("ntp.keys","# 1 MD5 FILLER\n0 SHA1 FILLER\n2 MD5\nFILLER MD5 FILLER\n"),
            ("notes.txt","1 MD5 FILLER\nserver signing=mandatory\nSSL_VERSION=1.2\n"),
        ] {
            assert!(scan(file,raw).assets.is_empty(),"unexpected finding in {file}");
        }
    }

    /// What a reader understood and what is off is not called unread. What
    /// stands beside it is.
    #[test]
    fn settings_that_are_off_are_understood() {
        let junos = "set security ike proposal P encryption-algorithm des-cbc\n";
        let proposal = "/ip ipsec proposal\nadd name=a enc-algorithms=3des";
        for (file, text) in [
            ("juniper.conf", format!("{junos}deactivate security ike proposal P\n")),
            ("juniper.conf", format!("{junos}delete security ike\n")),
            ("juniper.conf", "security {\n inactive: ike {\n  proposal P {\n   encryption-algorithm des-cbc;\n  }\n }\n}\n".into()),
            ("juniper.conf", "security {\n ike {\n  inactive: proposal P {\n   encryption-algorithm des-cbc;\n  }\n }\n}\n".into()),
            ("export.rsc", format!("{proposal} disabled=yes\n")),
            ("export.rsc", format!("{proposal}\nremove [ find name=a ]\n")),
            ("export.rsc", "/ip ipsec proposal\nadd name=a \\\n enc-algorithms=3des \\\n disabled=yes\n".into()),
            ("export.rsc", "/interface ovpn-server server\nset enabled=no cipher=blowfish128 auth=md5\n".into()),
            ("config.xml", "<pfsense><system><ssh>\n<enabled>0</enabled>\n<ciphers>3des-cbc</ciphers>\n</ssh></system></pfsense>\n".into()),
            ("config.xml", "<pfsense><ipsec><phase1>\n<disabled/>\n<encryption><item><encryption-algorithm>\n<name>3des</name></encryption-algorithm>\n<hash-algorithm>md5</hash-algorithm></item></encryption></phase1></ipsec></pfsense>\n".into()),
            ("smb.conf", "[global]\n server smb encrypt = off\n smb3 encryption algorithms = AES-128-GCM\n".into()),
            ("smb.conf", "[global]\n client signing = disabled\n client smb3 signing algorithms = AES-128-CMAC\n".into()),
        ] {
            let found = scan(file, &text);
            assert!(found.not_understood.is_none() && !found.partly_read, "{file}: {text}");
            assert!(found.assets.iter().all(|a| a.spec().is_none()), "{file}: {text}");
        }
        // Another line that names cryptography, which nobody reads.
        for (file, text) in [
            ("juniper.conf", format!("{junos}deactivate security ike proposal P\nset filler encryption-algorithm des-cbc\n")),
            ("export.rsc", format!("{proposal} disabled=yes\n/filler\nset encryption-algorithm=des-cbc\n")),
        ] {
            let found = scan(file, &text);
            assert!(found.assets.is_empty(), "{file}: {text}");
            assert!(
                matches!(found.not_understood, Some(crate::model::Unread::Names { line, .. })
                        if line == u64::try_from(text.lines().count()).unwrap()),
                "{file}: {text}: {:?}",
                found.not_understood
            );
        }
        // On again, and never off.
        for text in [
            junos.to_string(),
            format!(
                "{junos}deactivate security ike proposal P\nactivate security ike proposal P\n"
            ),
        ] {
            assert!(at(&scan("juniper.conf", &text), 1, Family::Des), "{text}");
        }
    }

    /// The gateways of Palo Alto Networks in braces, alone in a file, and
    /// those of Junos, which are others.
    #[test]
    fn a_gateway_in_braces_is_read() {
        use crate::readers::device_checks::rule;
        let of =
            |inside: &str| format!("network {{ ike {{ gateway {{ gw1 {{ {inside} }} }} }} }}\n");
        for (text, weak) in [
            (of("protocol { version ikev1; }"), true),
            (of("protocol { version ikev2; }"), false),
            (of("disabled yes; protocol { version ikev1; }"), false),
            ("network {\n\tike {\n\t\tgateway {\n\t\t\tgw1 {\n\t\t\t\tprotocol {\n\t\t\t\t\tversion ikev1;\n\t\t\t\t}\n\t\t\t}\n\t\t}\n\t}\n}\n".into(), true),
            ("/* network { ike { gateway { gw1 { protocol { version ikev1; } } } } } */\n".into(), false),
            ("security { ike { gateway gw1 { ike-policy P; version v1-only; } } }\n".into(), false),
            ("set security ike gateway gw1 ike-policy P\n".into(), false),
        ] {
            let found = scan("pa_gw.conf", &text);
            let named = found.assets.iter().any(|a| a.name.contains("Palo Alto"));
            assert_eq!(named, text.contains("ikev") && !text.contains("disabled") && !text.contains("/*"), "{text}");
            assert_eq!(rule(found, "weak/protocol-version"), weak, "{text}");
        }
        assert!(
            scan(
                "pa_gw.conf",
                "network { ike { gateway { gw1 { protocol { version ikev1;"
            )
            .partly_read
        );
        let ssh = "deviceconfig { system { ssh { ciphers { mgmt { aes128-cbc; } } } } }\n";
        assert!(!scan("pa_ssh.conf", ssh).assets.is_empty());
    }

    /// Administrators of Palo Alto Networks in braces, alone in a file.
    #[test]
    fn an_administrator_in_braces_has_a_password_hash() {
        let hash = |id: &str| {
            format!(
                "${id}$FILLERSA${}",
                "a".repeat(if id == "1" { 22 } else { 43 })
            )
        };
        let of = |users: &str| {
            let found = scan(
                "pa.conf",
                &format!("mgt-config {{\n  users {{\n{users}  }}\n}}\n"),
            );
            let shown = format!("{:?}", found.assets);
            assert!(!shown.contains(&"a".repeat(22)), "a hash is shown");
            let mut schemes: Vec<String> = found
                .assets
                .iter()
                .filter_map(|a| a.properties.get("passwordHash.scheme").cloned())
                .collect();
            schemes.sort();
            schemes
        };
        let user =
            |name: &str, id: &str| format!("    {name} {{\n      phash {};\n    }}\n", hash(id));
        assert_eq!(of(&user("one", "1")), ["md5crypt"]);
        assert_eq!(
            of(&(user("one", "1") + &user("two", "5"))),
            ["md5crypt", "sha256crypt"]
        );
        assert!(of(&format!("/* {} */\n", user("one", "1"))).is_empty());
        assert!(
            of("    one {\n      permissions { role-based { superuser yes; } }\n    }\n")
                .is_empty()
        );
        assert!(scan("pa.conf", "mgt-config {\n users {\n one {\n phash ").partly_read);
        // Another program with such a word.
        assert!(scan("other.conf", "users { one { phash maybe; } }\n")
            .assets
            .is_empty());
    }

    #[test]
    fn rejected_oracle_list_reports_only_the_policy() {
        let f = scan("sqlnet.ora","# SSL_VERSION = 1.0\nSQLNET.CRYPTO_CHECKSUM_TYPES_SERVER=(MD5)\nSQLNET.CRYPTO_CHECKSUM_SERVER=REJECTED\n");
        assert_eq!(f.assets.len(), 1);
        assert!(f.assets.iter().all(|a| a.spec().is_none()));
        assert!(crate::readers::device_checks::note(
            &f,
            "oracle.policy",
            "rejected"
        ));
        assert!(f.not_understood.is_none());
    }

    #[test]
    fn keys_of_time_servers_name_their_algorithm() {
        let ntp = "1 M FILLER\n2 SHA1 FILLER\n3 AES128CMAC FILLER\n";
        let found = scan("ntp.keys", ntp);
        assert!(at(&found, 1, Family::Md5) && at(&found, 2, Family::Sha1));
        assert!(at(&found, 3, Family::Cmac));
        let chrony = "1 AES128 HEX:FILLER\n2 AES256 HEX:FILLER\n3 MD5 FILLER\n";
        let found = scan("chrony.keys", chrony);
        assert!(at(&found, 1, Family::Cmac) && at(&found, 2, Family::Cmac));
        assert!(at(&found, 3, Family::Md5));
        // Every hash of chrony.conf(5), `keyfile`, in capital and in small
        // letters, one that is commented out, and one that is cut off.
        let chrony = "1 SHA3-224 HEX:FILLER\n2 SHA3-256 HEX:FILLER\n3 sha3-384 HEX:FILLER\n4\tSHA3-512\tFILLER\n5 TIGER FILLER\n6 WHIRLPOOL FILLER\n# 7 SHA3-256 FILLER\n";
        let found = scan("chrony.keys", chrony);
        let mut names: Vec<(Option<u32>, &str)> = found
            .assets
            .iter()
            .filter(|a| a.spec().is_some())
            .flat_map(|a| a.occurrences.iter().map(|o| (o.line, a.name.as_str())))
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                (Some(1), "SHA3-224"),
                (Some(2), "SHA3-256"),
                (Some(3), "SHA3-384"),
                (Some(4), "SHA3-512"),
                (Some(5), "Unknown (Tiger)"),
                (Some(6), "Whirlpool"),
            ]
        );
        assert!(!found.partly_read);
        assert!(!found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("ntp.algorithm.notRecognised")));
        let cut = scan("chrony.keys", "1 SHA3-256 FILLER\n2 SHA3-512");
        assert!(at(&cut, 1, Family::Sha3) && cut.partly_read);
        assert!(!cut
            .assets
            .iter()
            .any(|a| a.name == "SHA3-512" || a.name == "MD5"));
        // A key without a type is one for MD5, and chrony has four signs for
        // a comment. ntpd wants the type.
        let short = "10 FILLER\n! 11 FILLER\n; 12 FILLER\n% 13 FILLER\n# 14 FILLER\n";
        let found = scan("chrony.keys", short);
        assert!(at(&found, 1, Family::Md5) && !found.partly_read);
        assert_eq!(
            found.assets.iter().filter(|a| a.spec().is_some()).count(),
            1
        );
        assert!(!format!("{:?}", found.assets).contains("FILLER"));
        // It refuses a line with four words, and takes the ones beside it.
        let long = "1 SHA3-256 FILLER\n2 MD5 FILLER more\n3 SHA1 FILLER # more\n";
        let found = scan("chrony.keys", long);
        assert!(at(&found, 1, Family::Sha3) && found.partly_read);
        assert!(!at(&found, 2, Family::Md5) && !at(&found, 3, Family::Sha1));
        let remarks = "#1 MD5 FILLER\n # Keys\n! x\n% y\n; z\n2 SHA1 FILLER\n";
        let found = scan("chrony.keys", remarks);
        assert!(at(&found, 6, Family::Sha1) && !found.partly_read);
        assert!(!at(&found, 1, Family::Md5));
        let of_ntpd = scan("ntp.keys", "3 SHA1 FILLER # more\n");
        assert!(at(&of_ntpd, 1, Family::Sha1) && !of_ntpd.partly_read);
        let found = scan("ntp.keys", "10 FILLER\n");
        assert!(found.assets.is_empty() && found.partly_read);
    }

    #[test]
    fn samba_with_a_priority_of_gnutls_and_with_signing_off() {
        let text = "[global]\ntls priority = NONE:+VERS-TLS1.0:+RSA:+ARCFOUR-128:+MD5:+COMP-NULL\n";
        assert!(at(&scan("smb.conf", text), 2, Family::Rc4));
        let off = |value: &str| {
            let text = format!("[global]\nserver signing = {value}\n");
            scan("smb.conf", &text)
                .assets
                .iter()
                .any(|asset| asset.properties.contains_key("protocol.noIntegrity"))
        };
        assert!(off("disabled") && !off("mandatory") && !off("auto"));
    }

    /// smb.conf(5): SMB 2 and later sign when the other side requires it, also
    /// where `server signing` is disabled. A client then does not offer it.
    #[test]
    fn signing_that_samba_switches_off() {
        use crate::model::Severity;
        for (setting, said, severity) in [
            (
                "server signing",
                "only when the client requires it",
                Severity::Medium,
            ),
            ("client signing", "does not offer", Severity::High),
        ] {
            let text = format!("[global]\n{setting} = disabled\n");
            let found = scan("smb.conf", &text);
            let judged = crate::readers::told_tests::judged(found);
            let mut all = judged.into_iter().flat_map(|(_, findings)| findings);
            let finding = all
                .find(|finding| finding.rule == "weak/no-integrity")
                .unwrap();
            assert!(finding.message.contains(said), "{finding:?}");
            assert_eq!(finding.severity, severity, "{setting}");
            assert!(finding.source.starts_with("smb.conf(5)"), "{finding:?}");
            assert!(!finding.advice.contains("MAC"), "{finding:?}");
        }
        let text =
            "[global]\nserver signing = disabled\nserver smb3 signing algorithms = AES-128-CMAC\n";
        assert!(at(&scan("smb.conf", text), 3, Family::Cmac));
    }

    #[test]
    fn unsupported_and_incomplete_input_is_visible() {
        let incomplete = scan(
            "racoon.conf",
            "remote anonymous { proposal { encryption_algorithm des;",
        );
        assert!(incomplete.partly_read && incomplete.assets.is_empty());
        let unknown = scan(
            "juniper.conf",
            "security { ike { proposal FILLER { dh-group group999; } } }",
        );
        assert!(unknown
            .assets
            .iter()
            .any(|a| a.properties.contains_key("ike.transform.notRecognised")));
        assert!(scan("sqlnet.ora", "SQLNET.ENCRYPTION_TYPES_SERVER=(AES256").partly_read);
        assert!(scan("ntp.keys", "1 MD5").partly_read);
    }

    #[test]
    fn junos_set_and_braced_ike_proposals_keep_source_lines() {
        let found = scan(
            "router.set",
            "set security ike proposal FILLER authentication-method pre-shared-keys\n\
            set security ike proposal FILLER dh-group group14\n\
            set security ike proposal FILLER authentication-algorithm sha-256\n\
            set security ike proposal FILLER encryption-algorithm aes-256-cbc\n",
        );
        assert!(at(&found, 2, Family::Dh));
        assert!(at(&found, 3, Family::Sha2));
        assert!(at(&found, 4, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.contains_key("ike.authentication")));
        let blocks = scan(
            "juniper.conf",
            "security { ike {\n proposal FILLER { encryption-algorithm 3des-cbc;\n\
            authentication-algorithm md5; dh-group group2; }\n} }\n",
        );
        assert!(at(&blocks, 2, Family::TripleDes));
        assert!(at(&blocks, 3, Family::Md5));
        assert!(at(&blocks, 3, Family::Dh));
    }

    #[test]
    fn oracle_negotiation_options_scope_algorithm_lists_to_each_endpoint() {
        let found = scan(
            "sqlnet.ora",
            "SQLNET.ENCRYPTION_SERVER=REQUIRED\n\
            SQLNET.ENCRYPTION_TYPES_SERVER = ( AES256,\n AES128 )\n\
            SQLNET.CRYPTO_CHECKSUM_TYPES_CLIENT=(SHA256, MD5)\n\
            SQLNET.ENCRYPTION_TYPES_CLIENT=(DES)\nSQLNET.ENCRYPTION_CLIENT=REJECTED\n\
            SSL_VERSION=1.2\nSSL_CIPHER_SUITES=(TLS_AES_256_GCM_SHA384)\n",
        );
        assert!(at(&found, 2, Family::Aes));
        assert!(at(&found, 3, Family::Aes));
        assert!(at(&found, 4, Family::Sha2));
        assert!(at(&found, 4, Family::Md5));
        assert!(!at(&found, 5, Family::Des));
        assert!(at(&found, 8, Family::Aes));
        assert!(found
            .assets
            .iter()
            .any(|a| a.properties.values().any(|v| v == "required")));
    }

    #[test]
    fn every_file_of_oracle_net_is_read_as_one_with_its_old_versions_and_ciphers() {
        let text = "SSL_VERSION = 3.0\nSSL_CIPHER_SUITES = (SSL_RSA_WITH_3DES_EDE_CBC_SHA,\n SSL_RSA_WITH_RC4_128_SHA)\n";
        for file in ["listener.ora", "cman.ora", "sqlnet.ora", "sqlnet.ora.bak"] {
            let found = scan(file, text);
            assert!(at(&found, 2, Family::TripleDes), "{file}");
            assert!(at(&found, 3, Family::Rc4), "{file}");
            assert!(
                found
                    .assets
                    .iter()
                    .all(|a| a.name != "TLS settings: Dovecot"
                        && !a.properties.contains_key("tls.product")),
                "{file}"
            );
            let tls = found.assets.iter().find(|a| a.name == "Oracle Net TLS");
            let tls = tls.map(|a| &a.properties);
            assert_eq!(tls.map(|p| p["tls.versions"].as_str()), Some("SSL 3.0"));
            assert_eq!(
                tls.map(|p| p["protocol.weakVersion"].as_str()),
                Some("SSL 3.0 is enabled")
            );
        }
        let several = |value: &str| {
            let found = scan("sqlnet.ora", &format!("SSL_VERSION = {value}\n"));
            let properties = found.assets[0].properties.clone();
            (
                properties.get("tls.versions").cloned(),
                properties.contains_key("protocol.weakVersion"),
                properties.contains_key("oracle.version.notRecognised"),
            )
        };
        assert_eq!(
            several("1.2 or 1.1"),
            (Some("TLS 1.1, TLS 1.2".into()), true, false)
        );
        assert_eq!(
            several("(TLSv1.2, TLSv1.3)"),
            (Some("TLS 1.2, TLS 1.3".into()), false, false)
        );
        assert_eq!(several("undetermined"), (None, false, false));
        assert_eq!(several("1.7"), (None, false, true));
        let old = scan(
            "sqlnet.ora",
            "SQLNET.ENCRYPTION_TYPES_SERVER = (DES40, RC4_40, 3DES168)\n",
        );
        assert!(at(&old, 1, Family::Des) && at(&old, 1, Family::Rc4));
        assert!(at(&old, 1, Family::TripleDes));
        assert!(old
            .assets
            .iter()
            .all(|a| !a.properties.contains_key("oracle.algorithms.notRecognised")));
    }

    #[test]
    fn samba_global_protocol_and_per_share_encryption_do_not_expose_names() {
        let found = scan(
            "smb.conf",
            "[global]\nserver min protocol = NT1\nclient max protocol=SMB3\n\
            server signing=mandatory\nsmb3 encryption algorithms = AES-128-GCM, AES-256-CCM\n\
            [FILLER]\nsmb encrypt = required\n",
        );
        assert!(at(&found, 5, Family::Aes));
        for expected in ["NT1", "SMB3", "mandatory", "required"] {
            assert!(found
                .assets
                .iter()
                .any(|a| a.properties.values().any(|v| v == expected)));
        }
    }

    #[test]
    fn racoon_ike_and_ipsec_have_distinct_proposal_grammars() {
        let found=scan("racoon.conf","remote anonymous { proposal {\n\
            encryption_algorithm aes 256;\nhash_algorithm sha1;\nauthentication_method pre_shared_key;\n\
            dh_group 14; } }\nsainfo anonymous {\nencryption_algorithm 3des, des;\n\
            authentication_algorithm hmac_sha256; pfs_group 2; }\n");
        assert!(at(&found, 2, Family::Aes));
        assert!(at(&found, 3, Family::Sha1));
        assert!(at(&found, 5, Family::Dh));
        assert!(at(&found, 7, Family::TripleDes));
        assert!(at(&found, 7, Family::Des));
        assert!(at(&found, 8, Family::Hmac));
        assert!(at(&found, 8, Family::Dh));
    }

    #[test]
    fn time_service_key_files_contribute_only_the_algorithm_column() {
        for name in ["ntp.keys", "ntpkeys", "chrony.keys"] {
            let found = scan(name, "1 MD5 FILLER\n2 SHA256 FILLER\n3 FILLER FILLER\n");
            assert!(at(&found, 1, Family::Md5));
            assert!(at(&found, 2, Family::Sha2));
            assert!(found
                .assets
                .iter()
                .any(|a| a.properties.contains_key("ntp.algorithm.notRecognised")));
        }
    }
}
