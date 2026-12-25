use super::*;
use crate::model::HashAlg;
use crate::readers::network::{at, scan};

fn property<'a>(found: &'a Found, name: &str) -> Vec<&'a str> {
    found
        .assets
        .iter()
        .filter_map(|a| a.properties.get(name))
        .map(String::as_str)
        .collect()
}

/// The entries for TLS: the name without the file.
fn versions(found: &Found) -> Vec<String> {
    found
        .assets
        .iter()
        .filter(|a| a.properties.contains_key("tls.product"))
        .map(|a| a.name.split(" settings: ").collect::<Vec<_>>().join(", "))
        .map(|name| name.split(", ").next().unwrap().to_string())
        .collect()
}

fn hmac(found: &Found, line: u32, hash: HashAlg) -> bool {
    found.assets.iter().any(|a| {
        a.spec()
            .is_some_and(|s| s.family == Family::Hmac && s.digest == Some(hash))
            && a.occurrences.iter().any(|o| o.line == Some(line))
    })
}

/// Whether a key exchange over a group of this size stands on the line.
fn group(found: &Found, line: u32, bits: u32) -> bool {
    found.assets.iter().any(|a| {
        a.spec()
            .is_some_and(|s| s.family == Family::Dh && s.key_bits == Some(bits))
            && a.occurrences.iter().any(|o| o.line == Some(line))
    })
}

/// The number of the line with this text, counted in the sample itself.
fn line(sample: &str, text: &str) -> u32 {
    let at = sample.lines().position(|line| line.contains(text));
    u32::try_from(at.unwrap_or_else(|| panic!("{text}")) + 1).unwrap()
}

fn rules(found: Found) -> Vec<&'static str> {
    let mut inv = crate::model::Inventory::new(100);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    let mut rules: Vec<_> = inv.findings.iter().map(|f| f.rule).collect();
    rules.sort_unstable();
    rules.dedup();
    rules
}

fn has(found: Found, expected: &[&str]) {
    let rules = rules(found);
    for rule in expected {
        assert!(rules.contains(rule), "{rule}: {rules:?}");
    }
}

const FORTIGATE: &str = r#"#config-version=FGT60E-6.4.9-FW-build1966:opmode=0:vdom=0:user=filler
config system global
    set admin-https-ssl-versions tlsv1-1 tlsv1-2
    set ssh-enc-algo aes256-ctr 3des-cbc
    set ssh-mac-algo hmac-md5
    set ssl-min-proto-version SSLv3
    set strong-crypto disable
end
config system admin
    edit "filler"
        set comment "a text with \"quotes\" and
config vpn ipsec phase1 {"
        set password ENC AK1fillerfillerfiller=
    next
end
config system snmp user
    edit "filler"
        set security-level auth-priv
        set auth-proto md5
        set auth-pwd ENC filler
        set priv-proto des
    next
    edit "filler-2"
        set status disable
        set auth-proto md5
    next
end
config vpn ipsec phase1-interface
    edit "filler"
        set ike-version 1
        set mode aggressive
        set proposal des-md5 3des-sha1
        set dhgrp 5 2
        set psksecret ENC filler
    next
    edit "filler-2"
        set ike-version 2
        set proposal aes256gcm-prfsha384 suite-b-gcm-128
        set dhgrp 20
        set addke1 36
    next
end
config vpn ipsec phase2-interface
    edit "filler"
        set phase1name "filler"
        set proposal aes128-null
        set pfs disable
        set dhgrp 1
    next
end
config vpn ssl settings
    set ssl-min-proto-ver tls1-0
    set algorithm low
end
config firewall vip
    edit "filler"
        set ssl-min-version ssl-3.0
        config ssl-cipher-suites
            edit 1
                set cipher TLS-RSA-WITH-RC4-128-MD5
            next
        end
    next
end
config router ospf
    config ospf-interface
        edit "filler"
            set authentication md5
        next
    end
end
config wireless-controller vap
    edit "filler"
        set security wpa-personal
        set encrypt TKIP
        set passphrase ENC filler
    next
end
"#;

#[test]
fn a_fortigate_gives_its_tunnels_versions_users_and_routing() {
    let found = scan("export.txt", FORTIGATE);
    let n = |text: &str| line(FORTIGATE, text);
    assert!(!found.partly_read);
    // The proposals, each with the group of its own line.
    assert!(
        at(&found, n("set proposal des-md5"), Family::Des)
            && at(&found, n("set proposal des-md5"), Family::TripleDes)
    );
    assert!(
        hmac(&found, n("set proposal des-md5"), HashAlg::Md5)
            && hmac(&found, n("set proposal des-md5"), HashAlg::Sha1)
    );
    assert!(group(&found, n("set dhgrp 5 2"), 1536) && group(&found, n("set dhgrp 5 2"), 1024));
    let proposals = property(&found, "ipsec.proposals");
    assert_eq!(
        proposals,
        [
            "des-md5 | 3des-sha1",
            "aes256gcm-prfsha384 | aes128gcm",
            "aes128"
        ]
    );
    assert!(at(&found, n("set dhgrp 20"), Family::Hybrid));
    assert_eq!(
        property(&found, "protocol.noIntegrity"),
        ["a proposal has null for the authentication, and AES-128-CBC does not protect the data itself"]
    );
    // A second phase with no key exchange of its own: its group is not in use.
    assert_eq!(property(&found, "ipsec.pfs"), ["off"]);
    assert!(!group(&found, n("set phase1name") + 3, 768));
    // SSH, SNMP and the password of an administrator.
    assert!(
        at(&found, n("set ssh-enc-algo"), Family::TripleDes)
            && hmac(&found, n("set ssh-mac-algo"), HashAlg::Md5)
    );
    assert!(
        hmac(&found, n("set auth-proto md5"), HashAlg::Md5)
            && at(&found, n("set priv-proto des"), Family::Des)
    );
    assert!(!hmac(&found, n("set status disable") + 1, HashAlg::Md5));
    assert_eq!(property(&found, "passwordHash.scheme"), ["fortios-sha1"]);
    // TLS in four places.
    let contexts = property(&found, "tls.context");
    for place in [
        "administration, line 2",
        "a connection of its own, line 2",
        "web VPN, line 51",
        "virtual server, line 56",
    ] {
        assert!(contexts.contains(&place), "{place}: {contexts:?}");
    }
    assert!(versions(&found).contains(&"SSL 3.0".to_string()));
    assert!(
        at(
            &found,
            n("set cipher TLS-RSA-WITH-RC4-128-MD5"),
            Family::Rc4
        ) && !at(&found, n("config firewall vip") + 1, Family::Rc4),
        "{:?}",
        found.assets
    );
    assert!(
        at(&found, n("set authentication md5"), Family::Md5)
            && at(&found, n("set encrypt TKIP"), Family::Rc4)
    );
    has(
        found,
        &[
            "weak/des",
            "weak/triple-des",
            "weak/key-size",
            "weak/broken-hash",
            "weak/protocol-version",
            "weak/rc4",
            "weak/password-hash",
            "weak/cipher-list-selector",
        ],
    );
}

#[test]
fn a_part_of_a_fortigate_is_read_by_its_own_words() {
    let part = "config vpn ipsec phase1-interface\n    edit \"x\"\n        set proposal 3des-md5\n    next\nend\n";
    for name in ["site.conf", "backup.cfg", "vpn"] {
        assert!(at(&scan(name, part), 3, Family::TripleDes), "{name}");
    }
    // An example in a document is none.
    for name in ["notes.md", "guide.txt", "a.py"] {
        assert!(scan(name, part).assets.is_empty(), "{name}");
    }
    // Other programs have commands with the same first word.
    let other = "config system users\nset proposal 3des-md5\nend\n";
    assert!(scan("a.cfg", other).assets.is_empty());
    let openwrt = "config system 'x'\n\toption hostname 'a {'\n\toption cipher 'des-md5'\n";
    let found = scan("etc/config/system", openwrt);
    assert!(found.assets.is_empty() && !found.partly_read);
    // What is not known is said, and a file that breaks off.
    let odd =
        "config vpn ipsec phase1\nedit x\nset proposal new256-hash9\nset dhgrp 99\nnext\nend\n";
    let found = scan("a.conf", odd);
    assert_eq!(
        property(&found, "ipsec.keywords.notRecognised"),
        ["dh99 hash9 new256"]
    );
    assert!(scan("a.conf", "config vpn ipsec phase1\nedit x\nset dhgrp 2\n").partly_read);
    // An option that was taken back, and a web VPN that is off.
    let off = "config vpn ssl settings\nset status disable\nset sslv3 enable\nend\nconfig vpn ipsec phase1\nedit x\nset proposal des-md5\nunset proposal\nnext\nend\n";
    let found = scan("a.conf", off);
    assert!(versions(&found).is_empty() && !at(&found, 7, Family::Des));
}

const PALO_ALTO: &str = r#"<?xml version="1.0"?>
<config version="9.1.0" urldb="paloaltonetworks">
<mgt-config><users><entry name="filler"><phash>$1$filler01$AAAAAAAAAAAAAAAAAAAAAA</phash></entry></users></mgt-config>
<devices><entry name="localhost.localdomain">
<network><ike><crypto-profiles>
<ike-crypto-profiles><entry name="filler">
<encryption><member>3des</member><member>aes-256-cbc</member></encryption>
<hash><member>md5</member></hash>
<dh-group><member>group2</member></dh-group>
</entry></ike-crypto-profiles>
<ipsec-crypto-profiles><entry name="filler"><esp>
<encryption><member>aes-128-gcm</member></encryption><authentication><member>sha1</member></authentication></esp>
<dh-group>no-pfs</dh-group></entry></ipsec-crypto-profiles></crypto-profiles>
<gateway><entry name="filler"><protocol>
<version>ikev1</version></protocol><authentication><pre-shared-key><key>filler</key></pre-shared-key></authentication></entry>
<entry name="filler-2"><protocol><version>ikev1</version></protocol><disabled>yes</disabled></entry></gateway>
</ike></network>
<deviceconfig><system><snmp-setting><access-setting><version><v3><users><entry name="filler">
<authpwd>filler</authpwd><privpwd>filler</privpwd></entry></users></v3></version></access-setting></snmp-setting></system></deviceconfig>
</entry></devices>
<shared><ssl-tls-service-profile><entry name="filler"><protocol-settings>
<min-version>tls1-0</min-version><max-version>tls1-2</max-version><enc-algo-3des>yes</enc-algo-3des><enc-algo-rc4>no</enc-algo-rc4>
</protocol-settings></entry></ssl-tls-service-profile></shared>
</config>
"#;

#[test]
fn palo_alto_is_read_in_its_three_forms() {
    let found = scan("running-config.xml", PALO_ALTO);
    assert!(!found.partly_read, "{:?}", found.assets);
    assert!(at(&found, 7, Family::TripleDes) && at(&found, 7, Family::Aes));
    assert!(hmac(&found, 8, HashAlg::Md5) && group(&found, 9, 1024));
    assert_eq!(
        property(&found, "ipsec.proposals"),
        ["3des aes256 md5", "aes128gcm sha1"]
    );
    assert_eq!(property(&found, "ipsec.pfs"), ["off"]);
    assert_eq!(versions(&found), ["TLS 1.0", "TLS 1.1", "TLS 1.2"]);
    assert!(at(&found, 22, Family::TripleDes) && !at(&found, 22, Family::Rc4));
    // The gateway that is off is not there.
    assert_eq!(
        property(&found, "protocol.weakVersion")
            .iter()
            .filter(|w| w.contains("IKEv1"))
            .count(),
        1
    );
    assert_eq!(property(&found, "snmp.versions"), ["3"]);
    assert_eq!(property(&found, "passwordHash.scheme"), ["md5crypt"]);
    has(
        found,
        &[
            "weak/triple-des",
            "weak/broken-hash",
            "weak/key-size",
            "weak/protocol-version",
        ],
    );

    let set = "set network ike crypto-profiles ike-crypto-profiles \"filler one\" encryption [ 3des des ]\nset network ike crypto-profiles ike-crypto-profiles \"filler one\" hash md5\nset network ike crypto-profiles ike-crypto-profiles \"filler one\" dh-group group1\nset shared ssl-tls-service-profile filler protocol-settings min-version tls1-1\nset deviceconfig system ssh ciphers mgmt aes256-gcm\n";
    let braces = "network {\n ike {\n  crypto-profiles {\n   ike-crypto-profiles {\n    filler {\n     encryption [ 3des des ];\n     hash md5;\n     dh-group group1;\n    }\n   }\n  }\n }\n}\n";
    for (name, text, line) in [("fw.set", set, 1), ("fw.conf", braces, 6)] {
        let found = scan(name, text);
        assert!(
            at(&found, line, Family::Des) && at(&found, line, Family::TripleDes),
            "{name}"
        );
        assert!(
            hmac(&found, line + 1, HashAlg::Md5) && group(&found, line + 2, 768),
            "{name}"
        );
        assert_eq!(
            property(&found, "ipsec.proposals"),
            ["3des des md5"],
            "{name}"
        );
    }
    let found = scan("fw.set", set);
    assert_eq!(
        versions(&found).first().map(String::as_str),
        Some("TLS 1.1")
    );
    assert!(at(&found, 5, Family::Aes));
}

const F5: &str = r#"#TMSH-VERSION: 13.1.0
auth user filler {
    encrypted-password "$6$fillerfi$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
}
ltm cipher rule /Common/filler {
    cipher RC4-SHA:AES128-SHA
    dh-groups P256:P384
}
ltm profile client-ssl /Common/filler {
    cert-key-chain {
        filler {
            passphrase $M$filler
        }
    }
    ciphers DEFAULT:RC4-SHA:DES-CBC3-SHA
    defaults-from /Common/clientssl
    options { dont-insert-empty-fragments no-tlsv1.3 no-sslv3 }
}
ltm profile client-ssl /Common/filler-2 {
    ciphers RC4-MD5
    mode disabled
}
ltm rule /Common/filler {
when HTTP_REQUEST {
    set x "}"
    if { [HTTP::uri] starts_with "/{" } { pool a }
}
}
net ipsec ike-peer /Common/filler {
    phase1-encrypt-algorithm 3des
    phase1-hash-algorithm md5
    phase1-perfect-forward-secrecy modp1024
    preshared-key-encrypted filler
    version { v1 }
}
net ipsec ipsec-policy /Common/filler {
    ike-phase2-auth-algorithm aes-gcm256
    ike-phase2-encrypt-algorithm aes-gcm256
    ike-phase2-perfect-forward-secrecy modp768
}
sys httpd {
    ssl-ciphersuite AES128-SHA
    ssl-protocol "all -SSLv2 -SSLv3 -TLSv1"
}
sys snmp {
    users {
        /Common/filler {
            auth-protocol md5
            privacy-protocol des
            security-level auth-privacy
            username filler
        }
    }
}
sys sshd {
    include "Ciphers aes128-cbc
MACs hmac-md5
KexAlgorithms -diffie-hellman-group1-sha1"
}
"#;

#[test]
fn a_big_ip_gives_its_profiles_and_passes_over_its_programs() {
    let found = scan("bigip.conf", F5);
    let n = |text: &str| line(F5, text);
    assert!(!found.partly_read);
    assert!(
        at(&found, n("ciphers DEFAULT:RC4-SHA"), Family::Rc4)
            && at(&found, n("ciphers DEFAULT:RC4-SHA"), Family::TripleDes)
            && !at(&found, n("client-ssl /Common/filler {"), Family::Rc4)
            && !at(&found, n("client-ssl /Common/filler {"), Family::TripleDes)
    );
    let versions = property(&found, "tls.versions");
    assert!(
        !versions.contains(&"TLS 1.0, TLS 1.1, TLS 1.2"),
        "{versions:?}"
    );
    assert!(property(&found, "tls.versions.off")
        .iter()
        .any(|s| s.contains("TLS 1.3") && s.contains("SSL 3.0")));
    // The pages for the administrator, with the words of Apache.
    assert!(
        versions.contains(&"TLS 1.1, TLS 1.2, TLS 1.3"),
        "{versions:?}"
    );
    assert!(
        at(&found, n("cipher RC4-SHA:AES128-SHA"), Family::Rc4)
            && !at(&found, n("ltm cipher rule"), Family::Rc4)
            && !at(&found, n("client-ssl /Common/filler-2"), Family::Rc4)
            && !at(&found, n("ciphers RC4-MD5"), Family::Rc4)
    );
    assert!(
        at(&found, n("phase1-encrypt"), Family::TripleDes)
            && hmac(&found, n("phase1-hash"), HashAlg::Md5)
    );
    assert!(group(&found, n("modp1024"), 1024) && group(&found, n("modp768"), 768));
    assert_eq!(
        property(&found, "ipsec.proposals"),
        ["3des md5", "aes256gcm"]
    );
    assert!(
        hmac(&found, n("auth-protocol md5"), HashAlg::Md5)
            && at(&found, n("privacy-protocol des"), Family::Des)
    );
    assert!(at(&found, n("include"), Family::Aes) && hmac(&found, n("MACs"), HashAlg::Md5));
    assert!(!group(&found, n("KexAlg"), 1024));
    assert_eq!(property(&found, "passwordHash.scheme"), ["sha512crypt"]);
    has(
        found,
        &[
            "weak/rc4",
            "weak/triple-des",
            "weak/key-size",
            "weak/broken-hash",
        ],
    );
    // What the options and the ciphers leave on. SSL 3.0 is not taken for on.
    let on = |settings: &str| {
        let found = scan(
            "bigip.conf",
            &format!("ltm profile client-ssl x {{\n{settings}\n}}\n"),
        );
        let versions = property(&found, "tls.versions").first().copied();
        (
            versions.map(str::to_string),
            !property(&found, "tls.sslv3").is_empty(),
        )
    };
    let some = |text: &str| Some(text.to_string());
    assert_eq!(
        on("options { no-tlsv1.3 }"),
        (some("TLS 1.0, TLS 1.1, TLS 1.2"), true)
    );
    assert_eq!(
        on("ciphers DEFAULT:!TLSv1:!TLSv1_1\noptions { no-ssl no-tlsv1.3 }"),
        (some("TLS 1.2"), false)
    );
    for unclear in [
        "ciphers TLSv1_2+ECDHE\noptions { no-tlsv1.3 no-sslv3 }",
        "ciphers DEFAULT",
    ] {
        let versions = on(unclear).0;
        assert!(
            versions
                .as_deref()
                .is_none_or(|v| !v.contains("TLS 1") && !v.contains("SSL")),
            "{unclear}: {versions:?}"
        );
    }
    assert_eq!(
        on("ciphers TLSv1_2+ECDHE\noptions { no-tlsv1.3 no-sslv3 }").0,
        some(super::f5::BY_CIPHERS)
    );
    // An object that does not end.
    assert!(
        scan(
            "bigip.conf",
            "ltm profile client-ssl x {\n    ciphers RC4-SHA\n"
        )
        .partly_read
    );
    assert!(scan("a.conf", "ltm pool x {\n    ciphers RC4-SHA\n}\n")
        .assets
        .is_empty());
}

const PFSENSE: &str = r#"<?xml version="1.0"?>
<pfsense>
<system><user><name>filler</name><bcrypt-hash>$2y$10$fillerfillerfillerfillerfillerfillerfillerfillerfille</bcrypt-hash></user></system>
<ipsec>
<phase1><ikeid>1</ikeid><iketype>ikev1</iketype><mode>aggressive</mode>
<encryption><item><encryption-algorithm><name>3des</name><keylen></keylen></encryption-algorithm>
<hash-algorithm>md5</hash-algorithm><dhgroup>2</dhgroup></item>
<item><encryption-algorithm><name>aes256gcm</name><keylen>128</keylen></encryption-algorithm>
<hash-algorithm>sha256</hash-algorithm><dhgroup>14</dhgroup></item></encryption>
<pre-shared-key>filler</pre-shared-key><descr><![CDATA[filler]]></descr></phase1>
<phase1><iketype>ikev1</iketype><disabled></disabled>
<encryption-algorithm><name>des</name></encryption-algorithm></phase1>
<phase1><iketype>ikev2</iketype><encryption-algorithm><name>blowfish</name><keylen>128</keylen></encryption-algorithm>
<hash-algorithm>sha1</hash-algorithm><dhgroup>5</dhgroup></phase1>
<phase2><protocol>esp</protocol><encryption-algorithm-option><name>aes</name><keylen>auto</keylen></encryption-algorithm-option>
<hash-algorithm-option>hmac_sha1</hash-algorithm-option><pfsgroup>0</pfsgroup></phase2>
</ipsec>
<openvpn><openvpn-server><crypto>BF-CBC</crypto><digest>SHA1</digest><dh_length>1024</dh_length><tls>filler</tls></openvpn-server>
<openvpn-client><disable></disable><crypto>DES-CBC</crypto></openvpn-client>
<openvpn-client><data_ciphers>AES-256-GCM,CHACHA20-POLY1305</data_ciphers><digest>none</digest></openvpn-client></openvpn>
</pfsense>
"#;

#[test]
fn pfsense_and_opnsense_are_read_with_their_older_forms() {
    let found = scan("config.xml", PFSENSE);
    assert!(!found.partly_read);
    assert!(at(&found, 6, Family::TripleDes) && hmac(&found, 7, HashAlg::Md5));
    assert!(group(&found, 7, 1024) && group(&found, 9, 2048) && at(&found, 8, Family::Aes));
    // The tunnel that is off, and its older form in one that is on.
    assert!(!at(&found, 12, Family::Des) && at(&found, 13, Family::Blowfish));
    assert!(group(&found, 14, 1536) && hmac(&found, 16, HashAlg::Sha1));
    assert_eq!(property(&found, "ipsec.pfs"), ["off"]);
    assert!(at(&found, 18, Family::Blowfish) && group(&found, 18, 1024));
    assert!(!at(&found, 19, Family::Des) && at(&found, 20, Family::ChaCha20));
    assert_eq!(property(&found, "passwordHash.scheme"), ["bcrypt"]);
    has(
        found,
        &[
            "weak/triple-des",
            "weak/broken-hash",
            "weak/key-size",
            "weak/protocol-version",
        ],
    );
    let opnsense = "<opnsense>\n<system><ssh><enabled>enabled</enabled><ciphers>3des-cbc,aes128-ctr</ciphers></ssh><webgui><ssl-ciphers>DES-CBC3-SHA</ssl-ciphers></webgui></system>\n<OPNsense><Swanctl><Connections>\n<Connection uuid=\"x\"><enabled>1</enabled><proposals>3des-md5-modp1024</proposals><version>0</version></Connection>\n<Connection uuid=\"y\"><enabled>0</enabled><proposals>des-md5</proposals></Connection></Connections></Swanctl></OPNsense>\n</opnsense>\n";
    let found = scan("config-backup.xml", opnsense);
    assert!(at(&found, 2, Family::TripleDes) && at(&found, 4, Family::TripleDes));
    assert!(group(&found, 4, 1024) && !at(&found, 5, Family::Des));
    // Another program with a tunnel of the same name.
    let other = "<config><ipsec><phase1><encryption-algorithm><name>des</name></encryption-algorithm></phase1></ipsec></config>";
    assert!(scan("config.xml", other).assets.is_empty());
    assert!(scan("config.xml", "<pfsense><ipsec><phase1>").partly_read);
    // AH guards the packets and does not encrypt them.
    let phase = |kind: &str| {
        format!("<pfsense><ipsec><phase2><protocol>{kind}</protocol><encryption-algorithm-option><name>aes</name><keylen>256</keylen></encryption-algorithm-option><hash-algorithm-option>hmac_sha256</hash-algorithm-option><pfsgroup>14</pfsgroup></phase2></ipsec></pfsense>")
    };
    let found = scan("config.xml", &phase("ah"));
    assert_eq!(
        property(&found, "protocol.integrityOnly"),
        ["RFC 4302, section 1"]
    );
    assert_eq!(rules(found), ["weak/no-encryption"]);
    let found = scan("config.xml", &phase("esp"));
    assert_eq!(rules(found), ["quantum/harvest-now-decrypt-later"]);
}

const MIKROTIK: &str = r#"# jan/02/2024 10:00:00 by RouterOS 6.49.10
# software id = FILL-ER00
/interface pptp-server server
set enabled=yes
/interface sstp-server server
set tls-version=only-1.2
/interface ovpn-server server
set auth=sha1,md5 cipher=blowfish128,aes256 certificate=filler enabled=yes
/interface wireless security-profiles
set [ find default=yes ] authentication-types=wpa-psk,wpa2-psk mode=dynamic-keys \
    unicast-ciphers=tkip,aes-ccm wpa-pre-shared-key="filler 3des des"
/ip ipsec profile
set [ find default=yes ] dh-group=modp1024 enc-algorithm=3des hash-algorithm=md5
add dh-group=ecp384 enc-algorithm=aes-256 hash-algorithm=sha512 name=filler
/ip ipsec peer
add address=192.0.2.1/32 exchange-mode=ike2 name=filler profile=filler
/ip ipsec proposal
set [ find default=yes ] auth-algorithms=md5 enc-algorithms=3des,des pfs-group=modp768
add auth-algorithms=null disabled=yes enc-algorithms=null name=filler
/ip service
set telnet disabled=yes
set www-ssl certificate=filler disabled=no tls-version=any
/ip ssh
set allow-none-crypto=yes host-key-size=1024
/routing ospf interface
add authentication=md5 authentication-key=filler interface=ether1
/snmp community
set [ find default=yes ] authentication-password=filler authentication-protocol=MD5 encryption-protocol=DES security=private
"#;

#[test]
fn an_export_of_routeros_gives_what_is_on() {
    let found = scan("export.txt", MIKROTIK);
    assert!(!found.partly_read);
    assert!(at(&found, 4, Family::Rc4));
    // The server for SSTP is not switched on.
    assert!(!property(&found, "tls.context")
        .iter()
        .any(|c| c.contains("SSTP")));
    assert!(at(&found, 8, Family::Blowfish) && hmac(&found, 8, HashAlg::Md5));
    assert!(at(&found, 10, Family::Rc4) && !at(&found, 10, Family::Des));
    assert!(at(&found, 13, Family::TripleDes) && group(&found, 13, 1024));
    assert!(at(&found, 14, Family::Ecdh) && at(&found, 18, Family::Des));
    assert!(group(&found, 18, 768) && hmac(&found, 18, HashAlg::Md5));
    assert_eq!(property(&found, "ipsec.proposals").len(), 3);
    assert_eq!(property(&found, "tls.context").len(), 4);
    assert!(at(&found, 24, Family::Rsa) && at(&found, 26, Family::Md5));
    assert!(hmac(&found, 28, HashAlg::Md5) && at(&found, 28, Family::Des));
    has(
        found,
        &[
            "weak/des",
            "weak/triple-des",
            "weak/broken-hash",
            "weak/key-size",
            "weak/no-encryption",
        ],
    );
    // The menu in front of the command, and a profile without encryption.
    let short = "/ip ipsec proposal add enc-algorithms=des name=\"a b\"\n/interface wireless security-profiles set [ find default=yes ] supplicant-identity=MikroTik unicast-ciphers=tkip\n";
    let found = scan("a.rsc", short);
    assert!(at(&found, 1, Family::Des) && !at(&found, 2, Family::Rc4));
    assert!(scan("a.rsc", "/ip ipsec proposal\nadd name=\"a b\n").partly_read);
    assert!(
        scan("notes.txt", "/ip ipsec proposal\nadd enc-algorithms=des\n")
            .assets
            .is_empty()
    );
}

/// The entries for protocols in the order of their lines, each with these
/// properties, and the rules that the file breaks.
fn said(name: &str, text: &str, names: &[&str]) -> (Vec<String>, Vec<&'static str>) {
    let found = scan(name, text);
    assert!(!found.partly_read, "{text}");
    let mut all: Vec<(Option<u32>, String)> = found
        .assets
        .iter()
        .flat_map(|asset| names.iter().map(move |name| (asset, *name)))
        .filter_map(|(asset, name)| {
            let line = asset.occurrences.first().and_then(|place| place.line);
            Some((line, format!("{name}={}", asset.properties.get(name)?)))
        })
        .collect();
    all.sort();
    all.dedup();
    (all.into_iter().map(|one| one.1).collect(), rules(found))
}

/// The algorithms with their lines.
fn algorithms(text: &str, name: &str) -> Vec<String> {
    let found = scan(name, text);
    let named = found.assets.iter().filter(|a| a.spec().is_some());
    let mut all: Vec<_> = named
        .flat_map(|a| {
            a.occurrences
                .iter()
                .map(move |o| (o.line.unwrap(), &a.name))
        })
        .map(|(line, name)| format!("{line}: {name}"))
        .collect();
    all.sort();
    all.dedup();
    all
}

fn fortigate(place: &str, lines: &[&str]) -> String {
    format!("config {place}\n    {}\nend\n", lines.join("\n    "))
}

#[test]
fn of_two_passwords_of_a_fortigate_the_last_one_counts() {
    let text = |lines: &[&str]| {
        let all = [&["edit a"], lines, &["next"]].concat();
        fortigate("system admin", &all)
    };
    let (old, new) = (
        "set password ENC AK1fillerfiller=",
        "set password ENC SH2fillerfiller=",
    );
    let scheme = ["passwordHash.scheme"];
    let (one, rules) = said("a.conf", &text(&[old, new]), &scheme);
    assert_eq!(one, ["passwordHash.scheme=fortios-sha256"]);
    assert_eq!(
        rules,
        ["review/password-hash"].map(|_| "weak/password-hash")
    );
    let found = scan("a.conf", &text(&[new, old]));
    assert_eq!(property(&found, "passwordHash.scheme"), ["fortios-sha1"]);
    // Commented out, and taken back.
    for lines in [["#", old].concat(), format!("{old}\n    unset password")] {
        assert!(
            scan("a.conf", &text(&[&lines])).assets.is_empty(),
            "{lines}"
        );
    }
    // The same administrator in a second table, and another one.
    let twice = text(&[old]) + &text(&[new]);
    assert_eq!(
        said("a.conf", &twice, &scheme).0,
        ["passwordHash.scheme=fortios-sha256"]
    );
    let two = text(&[old]) + &text(&[new]).replace("edit a", "edit b");
    assert_eq!(said("a.conf", &two, &scheme).0.len(), 2);
}

#[test]
fn a_later_setting_of_a_fortigate_takes_the_place_of_an_earlier_one() {
    let names = ["tls.versions", "tls.strength", "tls.permits.weak"];
    let global = |lines: &[&str]| fortigate("system global", lines);
    let old = "set admin-https-ssl-versions tlsv1-0 tlsv1-2";
    let new = "set admin-https-ssl-versions tlsv1-3";
    let (versions, rules) = said("a.conf", &global(&[old, new]), &names);
    assert_eq!(versions, ["tls.versions=TLS 1.3"]);
    assert!(!rules.contains(&"weak/protocol-version"));
    let (versions, rules) = said("a.conf", &global(&[new, old]), &names);
    assert_eq!(versions, ["tls.versions=TLS 1.0, TLS 1.2"]);
    assert!(rules.contains(&"weak/protocol-version"));
    // The same in two blocks, and in the virtual domain of another name.
    let blocks = global(&[old]) + &global(&[new]);
    assert_eq!(said("a.conf", &blocks, &names).0, ["tls.versions=TLS 1.3"]);

    let web = |lines: &[&str]| fortigate("vpn ssl settings", lines);
    let level = said(
        "a.conf",
        &web(&["set algorithm low", "set algorithm high"]),
        &names[1..],
    );
    assert_eq!(level.0, ["tls.strength=high"]);
    assert!(!level.1.contains(&"weak/cipher-list-selector"));
    let text = global(&["set dh-params 1024", "set dh-params 4096"]);
    assert_eq!(algorithms(&text, "a.conf"), ["3: FFDHE-4096"]);
    let text = global(&[
        "set strong-crypto disable",
        "set strong-crypto enable",
        "set admin-https-ssl-versions tlsv1-3",
    ]);
    assert_eq!(said("a.conf", &text, &names).0, ["tls.versions=TLS 1.3"]);
    let text = web(&[
        "set ciphersuite TLS-AES-128-GCM-SHA256",
        "set ciphersuite TLS-AES-256-GCM-SHA384",
    ]);
    let found = scan("a.conf", &text);
    assert_eq!(
        property(&found, "tls.cipherSuites13"),
        ["TLS_AES_256_GCM_SHA384"]
    );
}

#[test]
fn the_suites_of_a_virtual_server_all_count() {
    let text = "config firewall vip\nedit a\nset ssl-min-version tls-1.2\nconfig ssl-cipher-suites\nedit 1\nset cipher TLS-RSA-WITH-RC4-128-MD5\nset cipher TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256\nnext\nedit 2\nset cipher TLS-RSA-WITH-3DES-EDE-CBC-SHA\nnext\nedit 3\nset cipher TLS-RSA-WITH-DES-CBC-SHA\nnext\ndelete 3\nend\nnext\nend\nconfig system global\nset hostname a\nend\n";
    let found = scan("a.conf", text);
    assert!(!found.partly_read && at(&found, 10, Family::TripleDes));
    assert!(at(&found, 7, Family::Aes) && !at(&found, 6, Family::Rc4));
    assert!(!at(&found, 13, Family::Des));
    // Two servers do not share them, and `edit 0` is an entry of its own.
    let two = "config firewall vip\nedit 0\nset ssl-min-version tls-1.0\nnext\nedit 0\nset ssl-min-version tls-1.1\nnext\nend\nconfig system global\nset hostname a\nend\n";
    assert_eq!(property(&scan("a.conf", two), "tls.context").len(), 7);
}

#[test]
fn what_a_fortigate_bans_is_said() {
    let names = ["tls.cipherList.excluded", "tls.cipherSuites.source"];
    let source = "tls.cipherSuites.source=chosen by the firewall, without what this file excludes";
    let excluded = |words: &str| vec![format!("tls.cipherList.excluded={words}"), source.into()];
    for (place, lines, words) in [
        (
            "vpn ssl settings",
            vec!["set banned-cipher RSA SHA1"],
            "RSA | SHA1",
        ),
        (
            "vpn ssl settings",
            vec![
                "set banned-cipher RSA",
                "set banned-cipher 3DES",
                "set ssl-min-proto-ver tls1-2",
            ],
            "3DES",
        ),
        (
            "system global",
            vec!["set admin-https-ssl-banned-ciphers STATIC"],
            "STATIC",
        ),
        (
            "system global",
            vec![
                "set admin-https-ssl-versions tlsv1-2",
                "set ssl-static-key-ciphers disable",
            ],
            "static key exchange",
        ),
    ] {
        let mut answer = said("a.conf", &fortigate(place, &lines), &names).0;
        answer.sort();
        assert_eq!(answer, excluded(words), "{lines:?}");
    }
    // A word that is not known, and the default.
    let found = scan(
        "a.conf",
        &fortigate("vpn ssl settings", &["set banned-cipher RSA NEW9"]),
    );
    assert_eq!(property(&found, "tls.cipherSuites.notRecognised").len(), 1);
    let found = scan(
        "a.conf",
        &fortigate("system global", &["set ssl-static-key-ciphers enable"]),
    );
    assert!(property(&found, "tls.cipherList.excluded").is_empty());
    // Suites that the file names stay named.
    let text = fortigate(
        "vpn ssl settings",
        &[
            "set banned-cipher SHA1",
            "set ciphersuite TLS-AES-256-GCM-SHA384",
        ],
    );
    let found = scan("a.conf", &text);
    assert_eq!(property(&found, names[1]), ["named in this file"]);
    // Forward secrecy of a virtual server.
    for (value, answer) in [
        ("require", "required"),
        ("deny", "off"),
        ("allow", "not required"),
    ] {
        let set = format!("set ssl-pfs {value}");
        let text = fortigate(
            "firewall vip",
            &["edit a", "set ssl-min-version tls-1.2", &set, "next"],
        );
        let text = text + &fortigate("system global", &["set hostname a"]);
        assert_eq!(
            said("a.conf", &text, &["tls.forwardSecrecy"]).0,
            [format!("tls.forwardSecrecy={answer}")]
        );
    }
}

#[test]
fn routing_of_a_fortigate_is_read_as_it_stands_at_the_end() {
    let area = |lines: &[&str]| {
        let inside = lines.join("\n");
        format!("config system global\nset hostname a\nend\nconfig router ospf\nconfig area\nedit 0.0.0.0\n{inside}\nnext\nend\nend\n")
    };
    let (md5, none) = (
        "set authentication message-digest",
        "set authentication none",
    );
    assert!(scan("a.conf", &area(&[md5, none])).assets.is_empty());
    assert!(at(&scan("a.conf", &area(&[none, md5])), 8, Family::Md5));
    // In a virtual domain too.
    let vdom = format!("config vdom\nedit root\n{}next\nend\n", area(&[md5]));
    assert!(at(&scan("a.conf", &vdom), 9, Family::Md5));
}

#[test]
fn commands_that_change_a_list_of_a_fortigate_are_followed() {
    let versions = |lines: &[&str]| {
        let found = scan("a.conf", &fortigate("system global", lines));
        let versions = property(&found, "tls.versions").first().copied();
        (versions.unwrap_or("").to_string(), found.partly_read)
    };
    let set = "set admin-https-ssl-versions tlsv1-1 tlsv1-2";
    let is = |text: &str, partly| (text.to_string(), partly);
    assert_eq!(
        versions(&[set, "append admin-https-ssl-versions tlsv1-0"]),
        is("TLS 1.0, TLS 1.1, TLS 1.2", false)
    );
    assert_eq!(
        versions(&[set, "unselect admin-https-ssl-versions tlsv1-1"]),
        is("TLS 1.2", false)
    );
    assert_eq!(
        versions(&[set, "select admin-https-ssl-versions tlsv1-2"]),
        is("TLS 1.2", false)
    );
    assert_eq!(
        versions(&[set, "clear admin-https-ssl-versions"]),
        is("", false)
    );
    // What the list held before is not in the file.
    assert_eq!(
        versions(&["append admin-https-ssl-versions tlsv1-0"]),
        is("TLS 1.0", true)
    );
    assert!(versions(&["unselect admin-https-ssl-versions tlsv1-1"]).1);
    // Other lists are none of ours.
    let text = "config system global\nset hostname a\nend\nconfig firewall addrgrp\nedit a\nappend member b\nnext\nend\n";
    let found = scan("a.conf", text);
    assert!(!found.partly_read && found.assets.is_empty());
}

#[test]
fn an_entry_of_a_fortigate_that_is_taken_out_is_not_in_use() {
    let phase = |after: &str| {
        format!("config vpn ipsec phase1\nedit a\nset proposal des-md5\nset dhgrp 14\nnext\n{after}\nend\n")
    };
    assert!(at(&scan("a.conf", &phase("delete b")), 3, Family::Des));
    for after in ["delete a", "purge"] {
        assert!(scan("a.conf", &phase(after)).assets.is_empty(), "{after}");
    }
    let again = phase("purge\nedit a\nset proposal aes256-sha256\nset dhgrp 14\nnext");
    let found = scan("a.conf", &again);
    assert!(at(&found, 8, Family::Aes) && !at(&found, 3, Family::Des));
    assert!(scan("a.conf", &phase("clone a to b")).partly_read);
    // Two devices in one file are two.
    let one = "#config-version=FGT60E-6.4.9\nconfig vpn ipsec phase1\nedit a\nset proposal des-md5\nnext\nend\n";
    let both = one.to_string() + &one.replace("des-md5", "aes256-sha256");
    let found = scan("a.conf", &both);
    assert!(at(&found, 4, Family::Des) && at(&found, 10, Family::Aes));
    assert!(scan("a.conf", &phase("").replace("next\n\nend\n", "")).partly_read);
}

#[test]
fn commands_for_a_palo_alto_are_read_as_they_stand_at_the_end() {
    let hash = |id: &str| format!("${id}$fillerfi$AAAAAAAAAAAAAAAAAAAAAA");
    let user = |name: &str, id: &str| format!("set mgt-config users {name} phash {}\n", hash(id));
    let tls = |name: &str, setting: &str| {
        format!("set shared ssl-tls-service-profile {name} protocol-settings {setting}\n")
    };
    let version = tls("p", "min-version tls1-2");
    let schemes = |text: &str| said("a.set", text, &["passwordHash.scheme"]).0;
    // Another administrator stands between the two.
    let text = version.clone() + &user("a", "1") + &user("b", "5") + &user("a", "5");
    let found = scan("a.set", &text);
    assert_eq!(property(&found, "passwordHash.scheme"), ["sha256crypt"]);
    let text = version.clone() + &user("a", "1") + &user("b", "5");
    assert_eq!(schemes(&text).len(), 2);
    assert!(
        schemes(&(version.clone() + &user("a", "1") + "delete mgt-config users a\n")).is_empty()
    );

    // The administrators alone, without any other setting that is read
    assert_eq!(schemes(&user("a", "1")).len(), 1);
    assert_eq!(schemes(&(user("a", "1") + &user("a", "5"))).len(), 1);
    assert!(scan("a.set", "set mgt-config users a preferences x\n").is_empty());

    let text = tls("p", "min-version tls1-0")
        + &tls("q", "min-version tls1-2")
        + &tls("p", "min-version tls1-2")
        + &tls("p", "enc-algo-3des yes")
        + &tls("p", "enc-algo-3des no");
    let found = scan("a.set", &text);
    assert!(!versions(&found).contains(&"TLS 1.0".to_string()));
    assert!(!at(&found, 4, Family::TripleDes));
    assert_eq!(
        property(&found, "tls.algorithms.off").first(),
        Some(&"enc-algo-3des")
    );

    let gateway = |v: &str| format!("set network ike gateway g protocol version {v}\n");
    let text = version.clone() + &gateway("ikev1") + &gateway("ikev2");
    let found = scan("a.set", &text);
    assert!(property(&found, "protocol.weakVersion").is_empty());

    // A list grows, and one value of it can be taken out.
    let ike = "network ike crypto-profiles ike-crypto-profiles p";
    let list = format!("set {ike} encryption [ 3des des ]\nset {ike} encryption aes-256-cbc\n");
    let found = scan("a.set", &list);
    assert_eq!(property(&found, "ipsec.proposals"), ["3des des aes256"]);
    let found = scan("a.set", &(list + &format!("delete {ike} encryption des\n")));
    assert_eq!(property(&found, "ipsec.proposals"), ["3des aes256"]);
    // One group for the second phase.
    let ipsec = "set network ike crypto-profiles ipsec-crypto-profiles p";
    let text = format!(
        "{ipsec} esp encryption aes-256-gcm\n{ipsec} dh-group group2\n{ipsec} dh-group group14\n"
    );
    let found = scan("a.set", &text);
    assert!(group(&found, 3, 2048) && !group(&found, 2, 1024));
    // A command that changes where the next ones apply.
    let text = version + "edit network ike crypto-profiles\n";
    assert!(scan("a.set", &text).partly_read);
}

#[test]
fn commands_for_one_item_of_routeros_are_read_together() {
    let find = "set [ find default=yes ]";
    let text = format!("/ip ipsec proposal\n{find} auth-algorithms=md5 enc-algorithms=3des pfs-group=modp1024\n{find} auth-algorithms=sha256 enc-algorithms=aes-256-cbc \\\n    pfs-group=modp2048\n/ip ssh set strong-crypto=no\n/ip ssh set strong-crypto=yes\n");
    let found = scan("a.rsc", &text);
    assert_eq!(property(&found, "ipsec.proposals"), ["sha256 aes256"]);
    assert_eq!(property(&found, "ssh.strongCrypto"), ["on"]);
    assert!(group(&found, 3, 2048) && !group(&found, 2, 1024));
    assert!(!at(&found, 2, Family::TripleDes) && !hmac(&found, 2, HashAlg::Md5));
    // One setting stays from the first command, with its own line.
    let text =
        format!("/ip ipsec proposal\n{find} enc-algorithms=3des\n{find} pfs-group=modp2048\n");
    let found = scan("a.rsc", &text);
    assert!(at(&found, 2, Family::TripleDes) && group(&found, 3, 2048));

    let add =
        "/ip ipsec proposal\nadd name=\"a b\" enc-algorithms=des\nadd name=c enc-algorithms=3des\n";
    let left = |after: &str| {
        let found = scan("a.rsc", &format!("{add}{after}\n"));
        let kept = property(&found, "ipsec.proposals").join(" | ");
        (kept, found.partly_read)
    };
    let is = |text: &str, partly| (text.to_string(), partly);
    assert_eq!(left(""), is("des | 3des", false));
    assert_eq!(left("#remove c"), is("des | 3des", false));
    assert_eq!(left("remove [find name=\"a b\"]"), is("3des", false));
    assert_eq!(left("disable c"), is("des", false));
    assert_eq!(left("disable c\nenable c"), is("des | 3des", false));
    assert_eq!(
        left("set \"a b\",c enc-algorithms=aes-128-cbc"),
        is("aes128 | aes128", false)
    );
    assert_eq!(left("remove [find]"), is("", false));
    assert_eq!(left("remove [find comment=x]"), is("des | 3des", true));
    assert_eq!(left("remove 0"), is("des | 3des", true));
    assert_eq!(
        left("/ip firewall filter remove [find comment=x]"),
        is("des | 3des", false)
    );
    // A service and a server that are switched on or off further down.
    let on = |text: &str| property(&scan("a.rsc", text), "tls.context").len();
    let www = "/ip service\nset www-ssl disabled=no tls-version=only-1.2\n";
    assert_eq!(on(www), 1);
    assert_eq!(on(&format!("{www}disable www-ssl\n")), 0);
    let server = "/interface ovpn-server server\nset enabled=yes cipher=aes256 auth=sha256\n";
    assert_eq!(
        (on(server), on(&format!("{server}set enabled=no\n"))),
        (1, 0)
    );
    // Two devices in one file are two.
    let one = "# 2024-01-01 10:00:00 by RouterOS 7.13\n/ip ssh\nset strong-crypto=no\n";
    let found = scan("a.rsc", &(one.to_string() + &one.replace("=no", "=yes")));
    assert_eq!(property(&found, "ssh.strongCrypto").len(), 2);
}

#[test]
fn a_pfsense_tunnel_without_negotiation_uses_the_fallback_alone() {
    let one = |inside: &str| {
        let text = format!(
            "<pfsense>\n<openvpn><openvpn-server>\n{inside}\n</openvpn-server></openvpn></pfsense>"
        );
        scan("config.xml", &text)
    };
    let list = "<data_ciphers>AES-256-GCM</data_ciphers><data_ciphers_fallback>BF-CBC</data_ciphers_fallback>";
    for off in [
        "<ncp_enable>disabled</ncp_enable>",
        "<mode>p2p_shared_key</mode>",
    ] {
        let found = one(&format!("{off}{list}<digest>SHA256</digest>"));
        assert!(at(&found, 3, Family::Blowfish) && !at(&found, 3, Family::Aes));
        assert_eq!(
            property(&found, "tls.setting.notInEffect"),
            ["line 3 (data_ciphers): no cipher is negotiated"]
        );
        assert!(property(&found, "protocol.noIntegrity").is_empty());
    }
    for on in ["<ncp_enable>enabled</ncp_enable>", "", "<ncp_enable/>"] {
        let found = one(&format!("{on}{list}"));
        assert!(at(&found, 3, Family::Blowfish) && at(&found, 3, Family::Aes));
        assert!(property(&found, "tls.setting.notInEffect").is_empty());
    }
}

#[test]
fn a_pfsense_tunnel_without_a_digest_is_open_to_changes() {
    let one = |inside: &str| {
        let text = format!("<pfsense><openvpn><openvpn-server>{inside}<digest>none</digest></openvpn-server></openvpn></pfsense>");
        scan("config.xml", &text)
    };
    let found = one("<data_ciphers>AES-256-GCM</data_ciphers><data_ciphers_fallback>AES-256-CBC</data_ciphers_fallback>");
    assert_eq!(property(&found, "openvpn.digest"), ["none"]);
    assert_eq!(
        property(&found, "protocol.noIntegrity"),
        ["the digest is none, and AES-256-CBC does not protect the data itself"]
    );
    has(found, &["weak/no-integrity"]);
    for safe in [
        "<data_ciphers>AES-256-GCM,CHACHA20-POLY1305</data_ciphers>",
        "<data_ciphers>AES-256-CBC</data_ciphers><ncp_enable>disabled</ncp_enable><data_ciphers_fallback>AES-256-GCM</data_ciphers_fallback>",
        "<disable></disable><crypto>AES-256-CBC</crypto>",
    ] {
        assert!(!rules(one(safe)).contains(&"weak/no-integrity"), "{safe}");
    }
}

#[test]
fn a_mikrotik_tunnel_that_allows_null_is_said() {
    let one = |set: &str| {
        let text = format!("# jan/02/2024 10:00:00 by RouterOS 7.10\n/interface ovpn-server server\nset enabled=yes {set}\n");
        scan("export.rsc", &text)
    };
    let found = one("auth=sha256,null cipher=aes256-gcm,aes256-cbc");
    assert!(hmac(&found, 3, HashAlg::Sha256));
    assert_eq!(property(&found, "openvpn.digest"), ["null is allowed"]);
    assert_eq!(
        property(&found, "protocol.noIntegrity"),
        ["auth allows null, and aes256-cbc does not protect the data itself"]
    );
    has(found, &["weak/no-integrity"]);
    // Said, and no weakness: the cipher protects the data, or is not named.
    for set in ["auth=null cipher=aes256-gcm", "auth=sha1,null"] {
        let found = one(set);
        assert_eq!(property(&found, "openvpn.digest"), ["null is allowed"]);
        assert!(!rules(found).contains(&"weak/no-integrity"), "{set}");
    }
    let found = one("auth=sha256 cipher=aes256-cbc");
    assert!(property(&found, "openvpn.digest").is_empty());
    assert!(!rules(found).contains(&"weak/no-integrity"));
}
