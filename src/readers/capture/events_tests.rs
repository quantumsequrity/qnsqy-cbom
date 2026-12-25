//! Handshakes that were aborted, in a log of Zeek, and the events of
//! Suricata besides TLS.

use super::*;
use crate::model::{Inventory, Severity};
use crate::readers::tests::scan;

const HEAD: &str = "\"timestamp\":\"2026-01-01T00:00:00.000000+0000\",\"flow_id\":";

/// An event as Suricata writes it: the addresses are those of the packet.
fn event(flow: u32, kind: &str, from: (&str, u16), to: (&str, u16), said: &str) -> String {
    format!(
        "{{{HEAD}{flow},\"event_type\":\"{kind}\",\"src_ip\":\"{}\",\"src_port\":{},\
         \"dest_ip\":\"{}\",\"dest_port\":{},\"proto\":\"UDP\",\"{kind}\":{said}}}\n",
        from.0, from.1, to.0, to.1
    )
}

const CLIENT: (&str, u16) = ("192.0.2.9", 50_000);
const SERVER: (&str, u16) = ("192.0.2.1", 500);

/// The entries for protocols: name, what stands beside the place, line.
fn entries(found: &Found) -> Vec<(String, String, u32)> {
    let shown = format!("{:?}", found.assets);
    assert!(
        !shown.contains(CLIENT.0),
        "the address of a client: {shown}"
    );
    let mut list: Vec<(String, String, u32)> = found
        .assets
        .iter()
        .filter(|asset| matches!(asset.kind, AssetKind::Protocol(_)))
        .map(|asset| {
            crate::ingest::must_read_back(asset);
            let place = &asset.occurrences[0];
            (
                asset.name.clone(),
                place.context.clone().unwrap(),
                place.line.unwrap(),
            )
        })
        .collect();
    list.sort();
    list
}

fn algorithms(found: &Found) -> Vec<&str> {
    let mut names: Vec<&str> = found
        .assets
        .iter()
        .filter(|asset| matches!(asset.kind, AssetKind::Algorithm(_)))
        .map(|asset| asset.name.as_str())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// How many findings above "info" the finds give.
fn findings(found: Found) -> usize {
    let mut inv = Inventory::new(100);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    let above = |finding: &&crate::model::Finding| finding.severity > Severity::Info;
    inv.findings.iter().filter(above).count()
}

/// Lines of `ssl.log` as JSON and as columns: `established` is `true`,
/// `false`, or left out.
fn handshakes(rows: &[(&str, &str, Option<bool>)]) -> [(&'static str, String); 2] {
    let mut json = String::new();
    let mut columns = String::from(
        "#separator \\x09\n#unset_field\t-\n#path\tssl\n#fields\tid.orig_h\tid.resp_h\tid.resp_p\t\
         version\tcipher\testablished\n",
    );
    for (version, cipher, established) in rows {
        let said = established.map_or(String::new(), |e| format!(",\"established\":{e}"));
        json.push_str(&format!(
            "{{\"id.orig_h\":\"192.0.2.9\",\"id.resp_h\":\"192.0.2.1\",\"id.resp_p\":443,\
             \"version\":\"{version}\",\"cipher\":\"{cipher}\"{said}}}\n"
        ));
        let said = match established {
            Some(true) => "T",
            Some(false) => "F",
            None => "-",
        };
        columns.push_str(&format!(
            "192.0.2.9\t192.0.2.1\t443\t{version}\t{cipher}\t{said}\n"
        ));
    }
    [("ssl.json", json), ("ssl.log", columns)]
}

#[test]
fn an_aborted_handshake_is_no_agreement() {
    let suite = "TLS_RSA_WITH_RC4_128_MD5";
    for (name, text) in handshakes(&[("TLSv10", suite, Some(false)); 2]) {
        let found = scan(name, text.into_bytes());
        assert!(!found.partly_read, "{name}");
        let listed = entries(&found);
        assert_eq!(listed.len(), 1, "{name}: {listed:?}");
        assert_eq!(
            listed[0].0,
            "TLS 1.0 handshake that was aborted, in a log of Zeek: TLS_RSA_WITH_RC4_128_MD5"
        );
        assert_eq!(listed[0].1, "server 192.0.2.1, port 443: 2 handshakes");
        // Neither RC4 nor TLS 1.0 was used.
        assert!(algorithms(&found).is_empty(), "{name}");
        assert_eq!(found.assets[0].basis, Basis::Mentioned);
        assert!(!format!("{:?}", found.assets).contains("was agreed on in"));
        assert_eq!(findings(found), 0, "{name}");
    }
    // One beside a connection that was used, and one of which the log says
    // nothing: both are what they were before, and the second one says so.
    for used in [Some(true), None] {
        let rows = [("TLSv10", suite, used), ("SSLv3", suite, Some(false))];
        for (name, text) in handshakes(&rows) {
            let found = scan(name, text.into_bytes());
            let names: Vec<String> = entries(&found).into_iter().map(|e| e.0).collect();
            assert_eq!(
                names,
                [
                    "SSL 3.0 handshake that was aborted, in a log of Zeek: TLS_RSA_WITH_RC4_128_MD5",
                    "TLS 1.0, in a log of Zeek: TLS_RSA_WITH_RC4_128_MD5",
                ],
                "{name}"
            );
            assert!(algorithms(&found).contains(&"RC4-128"), "{name}");
            let unknown = format!("{:?}", found.assets).contains("whether the handshake came");
            assert_eq!(unknown, used.is_none(), "{name}");
            assert!(findings(found) > 0, "{name}");
        }
    }
}

const OLD_IKE: &str = r#"{"version_major":1,"version_minor":0,"init_spi":"8511617bfea2f172","resp_spi":"c0fc6bae013de0f5","message_id":0,"exchange_type":2,"alg_enc":"EncAesCbc","alg_enc_raw":7,"alg_hash":"HashSha2_256","alg_hash_raw":4,"alg_auth":"AuthPreSharedKey","alg_auth_raw":1,"alg_dh":"GroupModp2048Bit","alg_dh_raw":14,"sa_key_length":"Unknown","sa_key_length_raw":256,"payload":["VendorID","Transform","Proposal","SecurityAssociation"],"ikev1":{"doi":1}}"#;

#[test]
fn the_events_of_ike_say_what_the_server_chose() {
    // The example of the user guide of Suricata: the answer, and a later
    // message of the client that repeats what was chosen.
    let later = OLD_IKE.replace(
        r#"["VendorID","Transform","Proposal","SecurityAssociation"]"#,
        r#"["KeyExchange","Nonce"]"#,
    );
    let first = r#"{"version_major":1,"init_spi":"8511617bfea2f172","payload":["SecurityAssociation"],"ikev1":{"client":{"proposals":[{"alg_enc":"EncDesCbc","alg_enc_raw":1}]}}}"#;
    let text = event(1, "ike", CLIENT, SERVER, first)
        + &event(1, "ike", SERVER, CLIENT, OLD_IKE)
        + &event(1, "ike", CLIENT, SERVER, &later);
    let found = scan("eve.json", text.into_bytes());
    assert!(!found.partly_read);
    assert_eq!(
        entries(&found),
        [(
            "IKEv1, in a log of Suricata: AES-CBC with 256 bits, HMAC-SHA256, 2048-bit MODP Group"
                .to_string(),
            "server 192.0.2.1, port 500: 1 connection".to_string(),
            2
        )]
    );
    assert_eq!(
        found
            .assets
            .iter()
            .find_map(|asset| asset.properties.get("ike.authentication"))
            .map(String::as_str),
        Some("a pre-shared key")
    );
    // What a client only offered is not listed.
    assert!(!algorithms(&found).iter().any(|name| name.contains("DES")));
    // In a log that begins after the answer nobody knows who the server is.
    let found = scan(
        "eve.json",
        event(1, "ike", CLIENT, SERVER, &later).into_bytes(),
    );
    assert_eq!(
        entries(&found)[0].1,
        "1 connection; the log does not say which side is the server"
    );

    // Old algorithms by their names alone, and version 2.
    let names = r#"{"version_major":1,"init_spi":"01","alg_enc":"EncDesCbc","alg_auth":"AuthPreSharedKey","alg_dh":"GroupDefault768BitModp","alg_hash":"HashMd5","payload":["SecurityAssociation"]}"#;
    let new = r#"{"version_major":2,"init_spi":"02","role":"responder","alg_enc":"ENCR_AES_GCM_16","alg_auth":"NONE","alg_prf":"PRF_HMAC_SHA2_384","alg_dh":"Ecp384","alg_esn":"NoESN","payload":["SecurityAssociation"]}"#;
    let text = event(2, "ike", SERVER, CLIENT, names) + &event(3, "ike", SERVER, CLIENT, new);
    let found = scan("eve.json", text.into_bytes());
    assert!(!found.partly_read);
    let listed: Vec<String> = entries(&found).into_iter().map(|entry| entry.0).collect();
    assert_eq!(
        listed,
        [
            "IKEv1, in a log of Suricata: DES-CBC, HMAC-MD5, 768-bit MODP Group",
            "IKEv2, in a log of Suricata: ENCR_AES_GCM_16, PRF_HMAC_SHA2_384, 384-bit random ECP \
             group",
        ]
    );
    assert!(algorithms(&found)
        .iter()
        .any(|name| name.starts_with("DES")));
    // The values from before a choice are none.
    let none = r#"{"version_major":2,"init_spi":"02","role":"responder","alg_enc":"ENCR_NULL","alg_auth":"NONE","alg_prf":"PRF_NULL","alg_dh":"None"}"#;
    let found = scan(
        "eve.json",
        event(3, "ike", SERVER, CLIENT, none).into_bytes(),
    );
    assert!(found.assets.is_empty() && !found.partly_read);
}

#[test]
fn the_events_of_kerberos_name_the_encryption_of_a_ticket() {
    let kdc = ("192.0.2.1", 88);
    let answer = r#"{"msg_type":"KRB_TGS_REP","cname":"robin","realm":"EXAMPLE.TEST","sname":"ldap/dc01","encryption":"rc4-hmac","weak_encryption":true,"ticket_encryption":"aes256-cts-hmac-sha1-96","ticket_weak_encryption":false}"#;
    let error = r#"{"msg_type":"KRB_ERROR","failed_request":"KRB_AS_REQ","error_code":"KDC_ERR_PREAUTH_REQUIRED","cname":"robin","encryption":"<none>","weak_encryption":false}"#;
    let text = event(1, "krb5", kdc, CLIENT, error)
        + &event(1, "krb5", kdc, CLIENT, answer)
        + &event(1, "krb5", CLIENT, kdc, answer);
    let found = scan("eve.json", text.into_bytes());
    assert!(!found.partly_read);
    assert_eq!(
        entries(&found),
        [(
            "Kerberos, in a log of Suricata: the answer with rc4-hmac, the ticket with \
             aes256-cts-hmac-sha1-96"
                .to_string(),
            "server 192.0.2.1, port 88: 2 tickets".to_string(),
            2
        )]
    );
    assert_eq!(algorithms(&found), ["AES-256-CTS", "RC4-128"]);
    let shown = format!("{:?}", found.assets);
    for name in ["robin", "EXAMPLE.TEST", "dc01"] {
        assert!(!shown.contains(name), "{name}");
    }
    // The same in the log of Zeek.
    let line = r#"{"ts":1.5,"id.orig_h":"192.0.2.9","id.orig_p":50000,"id.resp_h":"192.0.2.1","id.resp_p":88,"request_type":"TGS","client":"robin","service":"ldap/dc01","success":true,"cipher":"rc4-hmac"}"#;
    let found = scan("kerberos.log", line.as_bytes().to_vec());
    assert_eq!(
        entries(&found)[0].0,
        "Kerberos, in a log of Zeek: the ticket with rc4-hmac"
    );
}

#[test]
fn the_events_of_ssh_and_quic_say_what_was_seen_and_what_was_not() {
    let ssh = |client: &str, server: &str| {
        format!(
            "{{\"client\":{{\"proto_version\":\"{client}\",\"software_version\":\"a\"}},\
             \"server\":{{\"proto_version\":\"{server}\",\"software_version\":\"OpenSSH_6.7\",\
             \"hassh\":{{\"hash\":\"a\",\"string\":\"diffie-hellman-group1-sha1;3des-cbc\"}}}}}}"
        )
    };
    let server = ("192.0.2.1", 22);
    let web = ("192.0.2.1", 443);
    let text = event(1, "ssh", CLIENT, server, &ssh("2.0", "2.0"))
        + &event(2, "ssh", CLIENT, server, &ssh("2.0", "1.99"))
        + &event(3, "ssh", CLIENT, server, &ssh("1.5", "1.5"))
        + &event(
            4,
            "quic",
            CLIENT,
            web,
            r#"{"version":"1","sni":"a.example"}"#,
        )
        + &event(4, "quic", web, CLIENT, r#"{"version":"1"}"#);
    let found = scan("eve.json", text.into_bytes());
    assert!(!found.partly_read);
    let listed = entries(&found);
    assert_eq!(
        listed,
        [
            (
                "QUIC, in a log of Suricata",
                "server 192.0.2.1, port 443: 1 connection",
                4
            ),
            (
                "SSH 1, in a log of Suricata",
                "server 192.0.2.1, port 22: 1 connection",
                3
            ),
            (
                "SSH 2.0, in a log of Suricata",
                "server 192.0.2.1, port 22: 1 connection",
                1
            ),
            // This one says that it takes version 1 too.
            (
                "SSH 2.0, in a log of Suricata",
                "server 192.0.2.1, port 22: 1 connection",
                2
            ),
        ]
        .map(|(name, place, line)| (name.to_string(), place.to_string(), line))
    );
    let shown = format!("{:?}", found.assets);
    assert!(shown.contains("what was agreed on, which this log does not state"));
    assert!(shown.contains("OpenSSH_6.7") && !shown.contains("a.example"));
    // What a server only offers was not agreed on.
    assert!(!shown.contains("3des") && !shown.contains("group1"));
}

#[test]
fn an_event_with_a_name_that_is_not_known_makes_the_log_read_in_part() {
    let good = event(
        1,
        "ssh",
        CLIENT,
        ("192.0.2.1", 22),
        "{\"client\":{\"proto_version\":\"2.0\"},\"server\":{\"proto_version\":\"2.0\"}}",
    );
    for (kind, said) in [
        (
            "ike",
            r#"{"version_major":1,"alg_enc":"EncDesCbc","alg_dh":"GroupModp768Bit"}"#,
        ),
        ("ike", r#"{"version_major":1,"alg_enc":"Unknown"}"#),
        (
            "ike",
            r#"{"version_major":2,"alg_enc":"IkeTransformEncType(99)","alg_prf":"PRF_HMAC_SHA1"}"#,
        ),
        ("krb5", r#"{"encryption":"rsaES-OAEP-ENV-OID"}"#),
        ("quic", r#"{"version":"Q046"}"#),
        ("ssh", "{\"client\":"),
    ] {
        let bad = event(2, kind, SERVER, CLIENT, said);
        let found = scan("eve.json", format!("{good}{bad}").into_bytes());
        assert!(found.partly_read, "{kind} {said}");
        assert_eq!(entries(&found).len(), 1, "{kind} {said}");
    }
    // Fields of a wrong kind, and none at all, are no crash and no find.
    for (kind, said) in [
        ("ike", "[]"),
        ("krb5", "3"),
        ("ssh", "null"),
        ("quic", "{}"),
    ] {
        let odd = event(2, kind, SERVER, CLIENT, said);
        assert!(
            scan("eve.json", odd.into_bytes()).assets.is_empty(),
            "{kind}"
        );
    }
}

/// A message of IKE version 1 with what Suricata remembers beside it:
/// `chosen` is the cipher of its flow, `listed` the ciphers that the side
/// which opened the flow names in this message.
fn old_message(spis: (&str, &str), chosen: Option<u16>, payload: &str, listed: &[u16]) -> String {
    let fields = |cipher: u16| {
        format!(
            "\"alg_enc\":\"Unknown\",\"alg_enc_raw\":{cipher},\"alg_hash\":\"HashSha\",\
             \"alg_hash_raw\":2,\"alg_dh\":\"GroupModp2048Bit\",\"alg_dh_raw\":14"
        )
    };
    let beside = chosen.map_or_else(String::new, |cipher| fields(cipher) + ",");
    let listed: Vec<String> = listed
        .iter()
        .map(|cipher| format!("{{{}}}", fields(*cipher)))
        .collect();
    let client = if listed.is_empty() {
        "{}".to_string()
    } else {
        format!("{{\"proposals\":[{}]}}", listed.join(","))
    };
    format!(
        "{{\"version_major\":1,\"init_spi\":\"{}\",\"resp_spi\":\"{}\",{beside}\
         \"payload\":[\"{payload}\"],\"ikev1\":{{\"client\":{client},\"server\":{{}}}}}}",
        spis.0, spis.1
    )
}

const PROPOSES: &str = "SecurityAssociation";
const NO_COOKIE: &str = "0000000000000000";
const DES: &str = "IKEv1, in a log of Suricata: DES-CBC, HMAC-SHA1, 2048-bit MODP Group";
const TRIPLE: &str = "IKEv1, in a log of Suricata: 3DES-CBC, HMAC-SHA1, 2048-bit MODP Group";
const SERVED: &str = "server 192.0.2.1, port 500: 1 connection";
const UNSAID: &str = "1 connection; the log does not say which side is the server";

/// The entries of a log that is read whole, without the address of a client.
fn entries_of(lines: &[String]) -> Vec<(String, String, u32)> {
    let found = scan("eve.json", lines.concat().into_bytes());
    assert!(!found.partly_read);
    entries(&found)
}

fn row(name: &str, place: &str, line: u32) -> (String, String, u32) {
    (name.to_string(), place.to_string(), line)
}

#[test]
fn the_client_of_ike_version_1_is_not_taken_for_the_server() {
    let to_server = |said: &str| event(1, "ike", CLIENT, SERVER, said);
    let to_client = |said: &str| event(1, "ike", SERVER, CLIENT, said);
    let first = to_server(&old_message(("0a", NO_COOKIE), None, PROPOSES, &[5, 1]));
    let answer = to_client(&old_message(("0a", "0b"), Some(5), PROPOSES, &[]));
    let later = to_server(&old_message(("0a", "0b"), Some(5), "KeyExchange", &[]));
    let usual = [first.clone(), answer.clone(), later.clone()];
    assert_eq!(entries_of(&usual), [row(TRIPLE, SERVED, 2)]);

    // The example of the user guide: both cookies, and a list of the client.
    let guide = to_server(&old_message(("0a", "0b"), Some(5), PROPOSES, &[5]));
    assert_eq!(entries_of(&[guide]), [row(TRIPLE, UNSAID, 1)]);
    // Without the cookie nobody can tell the first message from the second.
    let bare = r#"{"version_major":1,"init_spi":"0a","alg_enc":"EncDesCbc","payload":["SecurityAssociation"]}"#;
    assert_eq!(
        entries_of(&[to_server(bare)]),
        [row("IKEv1, in a log of Suricata: DES-CBC", UNSAID, 1)]
    );

    // A second exchange in the same flow: its first message has the choice of
    // the exchange before beside it, and its answer has another one.
    let again = to_server(&old_message(("0c", NO_COOKIE), Some(5), PROPOSES, &[1]));
    let refused = to_client(&old_message(("0c", "0d"), Some(5), "Notification", &[]));
    let other = to_client(&old_message(("0c", "0d"), Some(1), PROPOSES, &[]));
    let mut lines = usual.to_vec();
    lines.push(again.clone());
    assert_eq!(entries_of(&lines), [row(TRIPLE, SERVED, 2)]);
    lines.push(refused.clone());
    assert_eq!(entries_of(&lines), [row(TRIPLE, SERVED, 2)]);
    lines.push(other.clone());
    assert_eq!(
        entries_of(&lines),
        [row(TRIPLE, SERVED, 2), row(DES, SERVED, 6)]
    );
    // An answer that is sent twice counts once.
    lines.push(other.clone());
    assert_eq!(entries_of(&lines).len(), 2);

    // A log that begins with the second exchange: the choice beside it was
    // made, by whom is not said, and it counts once.
    assert_eq!(
        entries_of(&[again, refused, later, other]),
        [row(TRIPLE, UNSAID, 1), row(DES, SERVED, 4)]
    );
}

#[test]
fn an_exchange_that_the_server_opens_is_read_from_its_answer() {
    let to_server = |said: &str| event(1, "ike", CLIENT, SERVER, said);
    let to_client = |said: &str| event(1, "ike", SERVER, CLIENT, said);
    // Beside both messages stands what the server proposed first.
    let opens = to_client(&old_message(("0c", NO_COOKIE), Some(5), PROPOSES, &[]));
    let answer = to_server(&old_message(("0c", "0d"), Some(5), PROPOSES, &[1]));
    let later = to_client(&old_message(("0c", "0d"), Some(5), "KeyExchange", &[]));
    assert_eq!(entries_of(std::slice::from_ref(&opens)), []);
    assert_eq!(entries_of(&[opens, answer, later]), [row(DES, UNSAID, 2)]);
}

/// A message of the answering side of IKE version 2, as Suricata writes it.
fn new_message(spi: &str, exchange: u8, cipher: &str, payload: &str) -> String {
    format!(
        "{{\"version_major\":2,\"version_minor\":0,\"init_spi\":\"{spi}\",\"resp_spi\":\"0b\",\
         \"message_id\":0,\"exchange_type\":{exchange},\"role\":\"responder\",\
         \"alg_enc\":\"{cipher}\",\"alg_auth\":\"AUTH_HMAC_SHA2_256_128\",\
         \"alg_prf\":\"PRF_HMAC_SHA2_256\",\"alg_dh\":\"Modp2048\",\"alg_esn\":\"NoESN\",\
         \"payload\":[\"{payload}\"],\"ikev2\":{{\"errors\":0}}}}"
    )
}

#[test]
fn a_choice_of_ike_version_2_counts_for_its_own_exchange() {
    let name = |cipher: &str| {
        format!(
            "IKEv2, in a log of Suricata: {cipher}, PRF_HMAC_SHA2_256, AUTH_HMAC_SHA2_256_128, \
             2048-bit MODP Group"
        )
    };
    let (aes, triple) = (name("ENCR_AES_CBC"), name("ENCR_3DES"));
    let to_client = |said: &str| event(1, "ike", SERVER, CLIENT, said);
    let asked = r#"{"version_major":2,"init_spi":"0a","resp_spi":"0000000000000000","exchange_type":34,"role":"initiator","payload":["SecurityAssociation","KeyExchange"],"ikev2":{"errors":0}}"#;
    let mut lines = vec![
        event(1, "ike", CLIENT, SERVER, asked),
        to_client(&new_message("0a", 34, "ENCR_AES_CBC", PROPOSES)),
        to_client(&new_message(
            "0a",
            35,
            "ENCR_AES_CBC",
            "EncryptedAndAuthenticated",
        )),
        // The next exchange is refused, and the choice before stands there.
        to_client(&new_message("0c", 34, "ENCR_AES_CBC", "Notify")),
    ];
    assert_eq!(entries_of(&lines), [row(&aes, SERVED, 2)]);
    // Alone the refusal says nothing, and a later message does.
    assert_eq!(entries_of(&lines[3..]), []);
    assert_eq!(entries_of(&lines[2..3]), [row(&aes, SERVED, 1)]);
    // The keys were renewed by the server: the client answers from there on.
    let renewed = new_message("0e", 37, "ENCR_AES_CBC", "EncryptedAndAuthenticated");
    lines.push(event(1, "ike", CLIENT, SERVER, &renewed));
    assert_eq!(entries_of(&lines), [row(&aes, SERVED, 2)]);
    lines.push(to_client(&new_message("0c", 34, "ENCR_3DES", PROPOSES)));
    assert_eq!(
        entries_of(&lines),
        [row(&triple, SERVED, 6), row(&aes, SERVED, 2)]
    );
    // The server opens an exchange: beside the answer of the client stands
    // what the server proposed, and the choice is not in the log.
    let turned = new_message("0f", 34, "ENCR_DES", PROPOSES);
    lines.push(event(1, "ike", CLIENT, SERVER, &turned));
    let found = scan("eve.json", lines.concat().into_bytes());
    assert!(found.partly_read);
    assert_eq!(entries(&found).len(), 2);
}

#[test]
fn the_events_of_ike_up_to_version_6_of_suricata_are_read() {
    // `rust/src/ikev2/log.rs` of 4.1 to 6.0, with the names of ipsec-parser
    // 0.3 to 0.5.
    let said = |role: &str, chosen: &str| {
        format!(
            "{{\"version_major\":2,\"version_minor\":0,\"exchange_type\":34,\"message_id\":0,\
             \"init_spi\":\"0a\",\"resp_spi\":\"0b\",\"role\":\"{role}\",{chosen}\"errors\":0,\
             \"payload\":[\"SecurityAssociation\",\"KeyExchange\",\"Nonce\"],\"notify\":[]}}"
        )
    };
    let chosen = |prf: &str, integrity: &str, group: &str| {
        let chosen = format!(
            "\"alg_enc\":\"ENCR_3DES\",\"alg_auth\":\"{integrity}\",\"alg_prf\":\"{prf}\",\
             \"alg_dh\":\"{group}\",\"alg_esn\":\"NoESN\","
        );
        event(1, "ikev2", SERVER, CLIENT, &said("responder", &chosen))
    };
    let asked = event(1, "ikev2", CLIENT, SERVER, &said("initiator", ""));
    let answer = chosen("PRF_HMAC_SHA1", "AUTH_HMAC_SHA1_96", "1024-bit MODP Group");
    assert_eq!(
        entries_of(&[asked, answer]),
        [row(
            "IKEv2, in a log of Suricata: ENCR_3DES, PRF_HMAC_SHA1, AUTH_HMAC_SHA1_96, 1024-bit \
             MODP Group",
            SERVED,
            2
        )]
    );
    let other = chosen(
        "PRF_HMAC_MD5",
        "AUTH_HMAC_SHA1_128",
        "256-bit random ECP group",
    );
    assert_eq!(
        entries_of(&[other])[0].0,
        "IKEv2, in a log of Suricata: ENCR_3DES, PRF_HMAC_MD5, AUTH_HMAC_SHA1_160, 256-bit random \
         ECP group"
    );
    // Before a choice, and an event with a name or without a field that is
    // not known.
    let none = scan("eve.json", chosen("Null", "NONE", "None").into_bytes());
    assert!(none.assets.is_empty() && !none.partly_read);
    let known = chosen("PRF_HMAC_SHA1", "NONE", "None");
    for bad in [
        known.replace("PRF_HMAC_SHA1", "PRF_FROB"),
        known.replace("\"alg_prf\":\"PRF_HMAC_SHA1\",", ""),
    ] {
        assert_ne!(bad, known);
        let found = scan("eve.json", bad.into_bytes());
        assert!(found.assets.is_empty() && found.partly_read);
    }
}

#[test]
fn a_size_of_a_key_that_the_log_of_ike_does_not_state_is_said() {
    let note = |said: &str| {
        let line = event(1, "ike", SERVER, CLIENT, said);
        let found = scan("eve.json", line.into_bytes());
        assert_eq!(entries(&found).len(), 1, "{said}");
        found
            .assets
            .iter()
            .find_map(|asset| asset.properties.get("capture.notSeen").cloned())
    };
    let missing = Some("the size of the key of the cipher, which this log does not state");
    for (cipher, expected) in [
        ("ENCR_AES_CBC", missing),
        ("ENCR_AES_GCM_16", missing),
        ("ENCR_CAMELLIA_CBC", missing),
        ("ENCR_BLOWFISH", missing),
        ("ENCR_3DES", None),
        ("ENCR_CHACHA20_POLY1305", None),
        ("ENCR_NULL", None),
    ] {
        let said = new_message("0a", 34, cipher, PROPOSES);
        assert_eq!(note(&said).as_deref(), expected, "{cipher}");
    }
    assert_eq!(note(OLD_IKE), None);
    let bare = OLD_IKE.replace(r#""sa_key_length":"Unknown","sa_key_length_raw":256,"#, "");
    assert_eq!(note(&bare).as_deref(), missing);
    assert_eq!(
        note(&old_message(("0a", "0b"), Some(5), PROPOSES, &[])),
        None
    );
}

#[test]
fn a_line_that_is_cut_off_is_said_wherever_the_cut_is() {
    let good = event(1, "ike", SERVER, CLIENT, OLD_IKE);
    let next = event(2, "ike", SERVER, CLIENT, OLD_IKE);
    let next = next.trim_end();
    for cut in 1..next.len() {
        let text = format!("{good}{}", &next[..cut]);
        let found = scan("eve.json", text.into_bytes());
        assert!(found.partly_read, "{cut}");
        assert_eq!(entries(&found).len(), 1, "{cut}");
    }
}
