use super::*;
use crate::limits::Limits;

/// The client and the server of every connection here.
const CLIENT: ([u8; 4], u16) = ([10, 9, 8, 7], 50_123);
const SERVER: ([u8; 4], u16) = ([192, 0, 2, 1], 443);
/// A name that a client asks for.
const NAME: &[u8] = b"secret-name.interop.test";

fn scan(name: &str, bytes: Vec<u8>) -> Found {
    let limits = Limits::default();
    let mut view = FileView::from_bytes(name, bytes, &limits);
    let cx = Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    let (out, error) = crate::readers::read_file(&mut view, &cx);
    assert!(error.is_none());
    let shown = format!("{:?}", out.assets);
    assert!(
        !shown.contains("10.9.8.7"),
        "the address of a client: {shown}"
    );
    assert!(!shown.contains("secret-name"), "a name asked for: {shown}");
    for asset in &out.assets {
        crate::ingest::must_read_back(asset);
    }
    out
}

fn protocols(found: &Found) -> Vec<&Asset> {
    found
        .assets
        .iter()
        .filter(|asset| matches!(asset.kind, AssetKind::Protocol(_)))
        .collect()
}

/// The names of what was seen, without the words that all of them have.
fn names(found: &Found) -> Vec<String> {
    let mut names: Vec<String> = protocols(found)
        .iter()
        .map(|asset| asset.name.replace(", seen in a capture", ""))
        .collect();
    names.sort();
    names.dedup();
    names
}

fn note<'a>(found: &'a Found, name: &str) -> Option<&'a str> {
    protocols(found)
        .first()
        .and_then(|asset| asset.properties.get(name))
        .map(String::as_str)
}

// Packets.

fn sized(length_bytes: usize, body: &[u8]) -> Vec<u8> {
    let length = (body.len() as u64).to_be_bytes();
    [&length[8 - length_bytes..], body].concat()
}

fn ip(protocol: u8, from: [u8; 4], to: [u8; 4], body: &[u8]) -> Vec<u8> {
    let mut out = vec![0x45, 0];
    out.extend(u16::try_from(20 + body.len()).unwrap().to_be_bytes());
    out.extend([0, 1, 0x40, 0, 64, protocol, 0, 0]);
    out.extend(from);
    out.extend(to);
    out.extend(body);
    out
}

fn tcp_part(from: u16, to: u16, number: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend(from.to_be_bytes());
    out.extend(to.to_be_bytes());
    out.extend(number.to_be_bytes());
    out.extend([0, 0, 0, 0, 0x50, flags, 1, 0, 0, 0, 0, 0]);
    out.extend(data);
    out
}

/// A segment from the client or from the server.
fn segment(from_client: bool, number: u32, flags: u8, data: &[u8]) -> Vec<u8> {
    let (from, to) = if from_client {
        (CLIENT, SERVER)
    } else {
        (SERVER, CLIENT)
    };
    ip(
        6,
        from.0,
        to.0,
        &tcp_part(from.1, to.1, number, flags, data),
    )
}

fn datagram(from: ([u8; 4], u16), to: ([u8; 4], u16), data: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend(from.1.to_be_bytes());
    body.extend(to.1.to_be_bytes());
    body.extend(u16::try_from(8 + data.len()).unwrap().to_be_bytes());
    body.extend([0, 0]);
    body.extend(data);
    ip(17, from.0, to.0, &body)
}

fn ethernet(packet: &[u8]) -> Vec<u8> {
    [&[2u8; 12][..], &[8, 0], packet].concat()
}

fn capture_of(link: u32, packets: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0];
    out.extend(262_144u32.to_le_bytes());
    out.extend(link.to_le_bytes());
    for packet in packets {
        let length = u32::try_from(packet.len()).unwrap().to_le_bytes();
        out.extend([0; 8]);
        out.extend(length);
        out.extend(length);
        out.extend(packet);
    }
    out
}

fn on_ethernet(packets: &[Vec<u8>]) -> Vec<u8> {
    let framed: Vec<Vec<u8>> = packets.iter().map(|packet| ethernet(packet)).collect();
    capture_of(1, &framed)
}

/// A whole connection: what the client says, then what the server says.
fn connection(client: &[u8], server: &[u8]) -> Vec<Vec<u8>> {
    let mut packets = vec![
        segment(true, 999, SYN, &[]),
        segment(false, 4_999, SYN | ACK, &[]),
    ];
    for (from_client, start, data) in [(true, 1_000u32, client), (false, 5_000, server)] {
        for (index, part) in data.chunks(1_400).enumerate() {
            let number = start.wrapping_add(u32::try_from(index * 1_400).unwrap());
            packets.push(segment(from_client, number, ACK, part));
        }
    }
    packets
}

// Handshakes.

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &sized(3, body)].concat()
}

fn record(kind: u8, version: u16, body: &[u8]) -> Vec<u8> {
    [&[kind][..], &version.to_be_bytes(), &sized(2, body)].concat()
}

fn extension(kind: u16, body: &[u8]) -> Vec<u8> {
    [&kind.to_be_bytes()[..], &sized(2, body)].concat()
}

fn client_hello(version: u16, groups: &[u16], versions: &[u16]) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend([7; 32]);
    body.push(0);
    if version >= 0xfe00 {
        body.push(0);
    }
    body.extend(sized(2, &[0x13, 1, 0xc0, 0x2f]));
    body.extend([1, 0]);
    let list =
        |numbers: &[u16]| -> Vec<u8> { numbers.iter().flat_map(|n| n.to_be_bytes()).collect() };
    let mut extensions = extension(0, &sized(2, &[&[0][..], &sized(2, NAME)].concat()));
    extensions.extend(extension(10, &sized(2, &list(groups))));
    if !versions.is_empty() {
        extensions.extend(extension(43, &sized(1, &list(versions))));
    }
    body.extend(sized(2, &extensions));
    message(1, &body)
}

/// The first message of a client of TLS with one more extension.
fn with_extension(hello: &[u8], more: &[u8]) -> Vec<u8> {
    // The version, the random value, no session, two suites, no compression.
    let (front, extensions) = hello[4..].split_at(2 + 32 + 1 + 6 + 2);
    let extensions = sized(2, &[&extensions[2..], more].concat());
    message(1, &[front, &extensions].concat())
}

fn server_hello(version: u16, suite: u16, random: &[u8; 32], extensions: &[u8]) -> Vec<u8> {
    let mut body = version.to_be_bytes().to_vec();
    body.extend(random);
    body.push(0);
    body.extend(suite.to_be_bytes());
    body.push(0);
    if !extensions.is_empty() {
        body.extend(sized(2, extensions));
    }
    message(2, &body)
}

fn hello_13(random: &[u8; 32], group: u16) -> Vec<u8> {
    let share = [&group.to_be_bytes()[..], &sized(2, &[9; 32])].concat();
    let extensions = [extension(43, &[3, 4]), extension(51, &share)].concat();
    server_hello(0x0303, 0x1302, random, &extensions)
}

/// The answer by which a server of TLS 1.3 asks the client to start again
/// with a key for another group.
fn retry(version: u16, group: u16) -> Vec<u8> {
    let random: [u8; 32] = [
        0xcf, 0x21, 0xad, 0x74, 0xe5, 0x9a, 0x61, 0x11, 0xbe, 0x1d, 0x8c, 0x02, 0x1e, 0x65, 0xb8,
        0x91, 0xc2, 0xa2, 0x11, 0x16, 0x7a, 0xbb, 0x8c, 0x5e, 0x07, 0x9e, 0x09, 0xe2, 0xc8, 0xa8,
        0x33, 0x9c,
    ];
    let chosen = if version == 0x0303 { 0x0304 } else { 0xfefcu16 };
    let extensions = [
        extension(43, &chosen.to_be_bytes()),
        extension(51, &group.to_be_bytes()),
    ];
    let hello = server_hello(version, 0x1302, &random, &extensions.concat());
    if version == 0x0303 {
        record(22, version, &hello)
    } else {
        hello
    }
}

/// The key exchange of a server with a named curve.
fn curve(group: u16, scheme: Option<u16>) -> Vec<u8> {
    let mut body = vec![3];
    body.extend(group.to_be_bytes());
    body.extend(sized(1, &[4; 65]));
    if let Some(scheme) = scheme {
        body.extend(scheme.to_be_bytes());
    }
    body.extend(sized(2, &[5; 64]));
    message(12, &body)
}

/// ECDHE_RSA_WITH_AES_128_GCM_SHA256 on secp256r1, up to the answer of the
/// client.
fn flight() -> Vec<u8> {
    let messages = [
        server_hello(0x0303, 0xc02f, &[8; 32], &[]),
        message(11, &sized(3, &[])),
        curve(23, Some(0x0401)),
        message(14, &[]),
    ]
    .concat();
    record(22, 0x0303, &messages)
}

/// A side of TLS 1.2 goes over to encryption and finishes the handshake.
fn finished() -> Vec<u8> {
    [record(20, 0x0303, &[1]), record(22, 0x0303, &[0xaa; 40])].concat()
}

/// All that a server of TLS 1.2 says in a handshake that comes to its end.
fn tls_12() -> Vec<u8> {
    [flight(), finished()].concat()
}

fn hello() -> Vec<u8> {
    record(22, 0x0301, &client_hello(0x0303, &[29, 23], &[]))
}

const TLS_12: &str = "TLS 1.2: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, secp256r1";

#[test]
fn a_connection_says_what_was_agreed_on_and_with_which_server() {
    let found = scan("a.pcap", on_ethernet(&connection(&hello(), &tls_12())));
    assert_eq!(names(&found), [TLS_12]);
    assert!(!found.partly_read);
    let asset = protocols(&found)[0];
    let place = &asset.occurrences[0];
    assert_eq!(
        place.context.as_deref(),
        Some("server 192.0.2.1, port 443: 1 connection")
    );
    assert_eq!(place.offset, Some(24));
    assert_eq!(asset.properties[FOUND_BY], CAPTURE);
    assert_eq!(crate::plan::evidence(asset), "observed");
    assert_eq!(note(&found, "capture.notSeen"), None);
    assert_eq!(note(&found, "protocol.weakVersion"), None);
    // The parts of the suite, the curve, and the signature.
    let algorithms: Vec<&str> = found
        .assets
        .iter()
        .filter(|a| a.spec().is_some())
        .map(|a| a.name.as_str())
        .collect();
    for name in ["AES-128-GCM", "ECDHE-P-256", "RSA-PKCS1-1.5-SHA-256"] {
        assert!(algorithms.contains(&name), "{name}: {algorithms:?}");
    }
}

/// The key exchange of a server with a prime of 2048 bits.
fn prime(scheme: Option<u16>) -> Vec<u8> {
    let mut body = sized(2, &[0xff; 256]);
    body.extend(sized(2, &[2]));
    body.extend(sized(2, &[3; 256]));
    if let Some(scheme) = scheme {
        body.extend(scheme.to_be_bytes());
    }
    body.extend(sized(2, &[5; 256]));
    message(12, &body)
}

/// What a finished handshake with this suite and key exchange gives: all
/// algorithms, those in the list of the suite, and what the signatures rest
/// on by the finding.
fn signed(version: u16, suite: u16, exchange: Option<Vec<u8>>) -> [Vec<String>; 3] {
    let messages = [
        server_hello(version, suite, &[8; 32], &[]),
        message(11, &sized(3, &[])),
        exchange.unwrap_or_default(),
        message(14, &[]),
    ]
    .concat();
    algorithms_of(&[record(22, version, &messages), finished()].concat())
}

fn algorithms_of(server: &[u8]) -> [Vec<String>; 3] {
    let found = scan("a.pcap", on_ethernet(&connection(&hello(), server)));
    let mut all: Vec<String> = found
        .assets
        .iter()
        .filter(|a| a.spec().is_some())
        .map(|a| a.name.clone())
        .collect();
    all.sort();
    all.dedup();
    let AssetKind::Protocol(protocol) = &protocols(&found)[0].kind else {
        panic!("no protocol");
    };
    let listed = protocol.cipher_suites[0]
        .algorithms
        .iter()
        .map(|reference| {
            let asset = found.assets.iter().find(|a| a.bom_ref == *reference);
            asset.expect("an entry for each reference").name.clone()
        })
        .collect();
    let mut inv = crate::model::Inventory::new(10);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    let rest_on = inv
        .findings
        .iter()
        .filter_map(|f| f.message.strip_prefix("Signatures rest on "))
        .filter_map(|text| text.split(", which").next())
        .map(str::to_string)
        .collect();
    [all, listed, rest_on]
}

#[test]
fn a_signature_that_was_read_stands_alone() {
    // TLS_DHE_RSA_WITH_AES_256_GCM_SHA384 and
    // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256.
    let (dhe, ecdsa) = (0x009f, 0xc02b);
    for (suite, exchange, all, listed, rest_on) in [
        (
            dhe,
            prime(Some(0x0804)),
            vec!["AES-256-GCM", "FFDH-2048", "FFDHE", "RSA-PSS-SHA-256"],
            ["FFDHE", "AES-256-GCM"],
            vec!["RSA-PSS-SHA-256"],
        ),
        (
            dhe,
            prime(Some(0x0401)),
            vec!["AES-256-GCM", "FFDH-2048", "FFDHE", "RSA-PKCS1-1.5-SHA-256"],
            ["FFDHE", "AES-256-GCM"],
            vec!["RSA-PKCS1-1.5-SHA-256"],
        ),
        (
            ecdsa,
            curve(23, Some(0x0203)),
            vec!["AES-128-GCM", "ECDHE", "ECDHE-P-256", "ECDSA-SHA-1"],
            ["ECDHE", "AES-128-GCM"],
            vec!["ECDSA-SHA-1"],
        ),
        // A number that no registry has: the kind of signature is not known,
        // and the suite does not stand in for it.
        (
            dhe,
            prime(Some(0x7777)),
            vec![
                "AES-256-GCM",
                "FFDH-2048",
                "FFDHE",
                "Unknown (signature scheme 0x7777)",
            ],
            ["FFDHE", "AES-256-GCM"],
            vec![],
        ),
    ] {
        let got = signed(0x0303, suite, Some(exchange));
        assert_eq!(got[0], all);
        assert_eq!(got[1], listed);
        assert_eq!(got[2], rest_on);
    }
}

#[test]
fn without_a_signature_that_was_read_the_suite_says_its_kind() {
    // TLS 1.1 does not state the scheme:
    // TLS_DHE_RSA_WITH_AES_128_CBC_SHA.
    let [all, listed, rest_on] = signed(0x0302, 0x0033, Some(prime(None)));
    assert_eq!(
        all,
        [
            "AES-128-CBC",
            "FFDH-2048",
            "FFDHE",
            "HMAC-SHA-1",
            "RSA-PKCS1-1.5"
        ]
    );
    assert_eq!(
        listed,
        ["FFDHE", "RSA-PKCS1-1.5", "AES-128-CBC", "HMAC-SHA-1"]
    );
    assert_eq!(rest_on, ["RSA-PKCS1-1.5"]);
    // TLS 1.2 without the message of the key exchange.
    let [all, listed, rest_on] = signed(0x0303, 0x009f, None);
    assert_eq!(all, ["AES-256-GCM", "FFDHE", "RSA-PKCS1-1.5"]);
    assert_eq!(listed, ["FFDHE", "RSA-PKCS1-1.5", "AES-256-GCM"]);
    assert_eq!(rest_on, ["RSA-PKCS1-1.5"]);
    // A session that was taken up again.
    let again = server_hello(0x0303, 0xc02b, &[8; 32], &[]);
    let again = [record(22, 0x0303, &again), finished()].concat();
    let [all, listed, rest_on] = algorithms_of(&again);
    assert_eq!(all, ["AES-128-GCM", "ECDHE", "ECDSA"]);
    assert_eq!(listed, ["ECDHE", "ECDSA", "AES-128-GCM"]);
    assert_eq!(rest_on, ["ECDSA"]);
    // TLS_RSA_WITH_AES_128_GCM_SHA256: the key of the certificate encrypts.
    let [all, listed, rest_on] = signed(0x0303, 0x009c, None);
    assert_eq!(all, ["AES-128-GCM", "RSA", "RSA-PKCS1-1.5"]);
    assert_eq!(listed, ["RSA-PKCS1-1.5", "RSA", "AES-128-GCM"]);
    assert_eq!(rest_on, Vec::<String>::new());
}

#[test]
fn the_signature_and_the_key_of_a_certificate_stay_beside_the_one_that_was_read() {
    let certificate = crate::readers::x509::tests::certificate_with(&[]);
    let messages = [
        server_hello(0x0303, 0xc02b, &[8; 32], &[]),
        message(11, &sized(3, &sized(3, &certificate))),
        curve(23, Some(0x0203)),
        message(14, &[]),
    ]
    .concat();
    let server = [record(22, 0x0303, &messages), finished()].concat();
    let [all, listed, _] = algorithms_of(&server);
    // The issuer signed with ECDSA and SHA-384, the server with SHA-1.
    assert_eq!(
        all,
        [
            "AES-128-GCM",
            "EC-P-256",
            "ECDHE",
            "ECDHE-P-256",
            "ECDSA-SHA-1",
            "ECDSA-SHA-384"
        ]
    );
    assert_eq!(listed, ["ECDHE", "AES-128-GCM"]);
    let found = scan("a.pcap", on_ethernet(&connection(&hello(), &server)));
    let has = |name: &str| found.assets.iter().any(|a| a.name.contains(name));
    assert!(has("CN=x509.test") && has("public key"));
}

#[test]
fn the_order_and_the_size_of_the_packets_do_not_matter() {
    let (client, server) = (hello(), tls_12());
    let cut = |data: &[u8], from_client: bool, start: u32, size: usize| -> Vec<Vec<u8>> {
        data.chunks(size)
            .enumerate()
            .map(|(i, part)| {
                let at = start.wrapping_add(u32::try_from(i * size).unwrap());
                segment(from_client, at, ACK, part)
            })
            .collect()
    };
    // The numbers of the bytes go round in the middle of the answer.
    let start = u32::MAX - 40;
    for size in [1, 7, 60, 1_400] {
        let mut packets = vec![segment(false, start.wrapping_sub(1), SYN | ACK, &[])];
        packets.extend(cut(&client, true, 1_000, size));
        let answer = cut(&server, false, start, size);
        // Each pair changes places, and every packet comes twice.
        for pair in answer.chunks(2) {
            packets.extend(pair.iter().rev().cloned());
            packets.extend(pair.iter().cloned());
        }
        let found = scan("a.pcap", on_ethernet(&packets));
        assert_eq!(names(&found), [TLS_12], "{size}");
    }
    // One piece is missing for good: what came before it is said, and so is
    // that the rest is not there.
    let lost = |piece: usize| {
        let mut packets = cut(&client, true, 1_000, 1_400);
        let mut answer = cut(&server, false, start, 60);
        answer.remove(piece);
        packets.extend(answer);
        scan("a.pcap", on_ethernet(&packets))
    };
    let found = lost(2);
    assert_eq!(
        names(&found),
        ["TLS 1.2: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    );
    assert_eq!(
        note(&found, "capture.notSeen"),
        Some("how the server signed, of which the suite names only the kind of key; the end of the handshake")
    );
    assert_eq!(
        protocols(&lost(0))[0].name,
        "TLS 1.2 asked for in a capture, the answer could not be read"
    );
    let found = scan("b.pcap", {
        let mut packets = cut(&client, true, 1_000, 1_400);
        // Whole records, of which the last is lost.
        let first = record(22, 0x0303, &server_hello(0x0303, 0xc02f, &[8; 32], &[]));
        packets.push(segment(false, 5_000, ACK, &first));
        on_ethernet(&packets)
    });
    assert_eq!(
        names(&found),
        ["TLS 1.2: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    );
    assert_eq!(
        note(&found, "capture.notSeen"),
        Some("how the server signed, of which the suite names only the kind of key; the end of the handshake")
    );
}

/// Parts of what one side says, in the order in which they are seen.
fn parts(from_client: bool, start: u32, data: &[u8], seen: &[(usize, usize)]) -> Vec<Vec<u8>> {
    seen.iter()
        .map(|(from, to)| {
            let number = start.wrapping_add(u32::try_from(*from).unwrap());
            segment(from_client, number, ACK, &data[*from..*to])
        })
        .collect()
}

/// The hello of a client in order, and parts of the answer. Without a SYN.
fn answer_in_parts(start: u32, server: &[u8], seen: &[(usize, usize)]) -> Vec<Vec<u8>> {
    let mut packets = vec![segment(true, 1_000, ACK, &hello())];
    packets.extend(parts(false, start, server, seen));
    packets
}

const NOT_READ: &str = "TLS 1.2 asked for in a capture, the answer could not be read";

/// All that is said of a capture, without the places.
fn said(found: &Found) -> (Vec<String>, Vec<String>, bool) {
    let mut all: Vec<String> = found.assets.iter().map(|a| a.name.clone()).collect();
    all.sort();
    (names(found), all, found.partly_read)
}

#[test]
fn without_a_syn_a_segment_before_the_first_one_seen_belongs_in_front() {
    let server = tls_12();
    let end = server.len();
    for start in [5_000, u32::MAX - 40, u32::MAX - 14, 0] {
        let in_order = said(&scan(
            "a.pcap",
            on_ethernet(&answer_in_parts(start, &server, &[(0, end)])),
        ));
        assert_eq!(
            (&in_order.0[..], in_order.2),
            (&[TLS_12.to_string()][..], false)
        );
        for seen in [
            // As the audit had it.
            &[(15, end), (0, 15)][..],
            // All in reverse order.
            &[(60, end), (40, 60), (15, 40), (3, 15), (0, 3)],
            // With a gap that is closed later.
            &[(60, end), (0, 15), (15, 60)],
            &[(60, end), (0, 15), (30, 60), (15, 30)],
            // Parts that overlap, and one that reaches behind the rest.
            &[(60, end), (0, 20), (10, 70)],
            &[(20, 60), (0, end)],
            &[(20, 60), (0, 70), (70, end)],
            // Sent again: nothing is there twice.
            &[(15, end), (0, 15), (0, 15), (15, end), (5, 40)],
            &[(60, end), (0, 15), (0, 15), (0, 30), (15, 60), (0, 60)],
            // Holes before and behind.
            &[(40, 60), (80, end), (0, 40), (60, 80)],
        ] {
            let packets = answer_in_parts(start, &server, seen);
            let found = scan("a.pcap", on_ethernet(&packets));
            assert_eq!(said(&found), in_order, "{start} {seen:?}");
        }
    }
}

#[test]
fn without_a_syn_both_sides_are_put_in_order() {
    let (client, server) = (hello(), tls_12());
    let (asked, end) = (client.len(), server.len());
    let mut packets = parts(true, 1_000, &client, &[(30, asked), (0, 30)]);
    packets.extend(parts(false, 9, &server, &[(15, end), (0, 15)]));
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(names(&found), [TLS_12]);
    assert!(!found.partly_read);

    // SSH: the lists come before the line with the version.
    let one = ssh_side(
        "SSH-2.0-OpenSSH_9.6",
        [
            "curve25519-sha256",
            "ssh-ed25519",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
        ],
    );
    let swapped = [(21, one.len()), (0, 21)];
    let mut packets = parts(true, 1_000, &one, &swapped);
    packets.extend(parts(false, 5_000, &one, &swapped));
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(
        names(&found),
        ["SSH 2.0: curve25519-sha256, ssh-ed25519, aes128-ctr"]
    );
    assert!(!found.partly_read);
    // The line of the server is not there, and a part before it is alone.
    let mut packets = parts(true, 1_000, &one, &[(0, one.len())]);
    packets.extend(parts(false, 5_000, &one, &[(40, one.len()), (22, 30)]));
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(names(&found), ["SSH 2.0"]);
    assert!(found.partly_read);
}

#[test]
fn a_side_that_was_read_or_closed_is_read_again_with_what_comes_in_front() {
    let server = tls_12();
    let end = server.len();
    let last = 1_000 + u32::try_from(hello().len()).unwrap();
    let behind = 5_000 + u32::try_from(end).unwrap();
    // Each byte alone uses up the tries, and then both sides close.
    let single: Vec<(usize, usize)> = (15..end).map(|at| (at, at + 1)).collect();
    let mut packets = answer_in_parts(5_000, &server, &single);
    packets.push(segment(false, behind, FIN | ACK, &[]));
    packets.push(segment(true, last, FIN | ACK, &[]));
    packets.extend(parts(false, 5_000, &server, &[(0, 15)]));
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(names(&found), [TLS_12]);
    assert!(!found.partly_read);

    // It is known then, and nothing is kept.
    let mut traffic = Traffic::new("a.pcap".to_string());
    for packet in &packets {
        traffic.packet(0, 101, packet);
    }
    assert_eq!((traffic.held, traffic.talks.len()), (0, 1));

    // An alert that comes before the answer it follows is no refusal.
    let broken = [
        record(22, 0x0303, &server_hello(0x0303, 0xc02f, &[8; 32], &[])),
        alert(2, 80),
    ]
    .concat();
    let alert_at = broken.len() - 7;
    let seen = [(alert_at, broken.len()), (0, alert_at)];
    let found = scan(
        "a.pcap",
        on_ethernet(&answer_in_parts(5_000, &broken, &seen)),
    );
    assert_eq!(
        names(&found),
        ["TLS 1.2 handshake that was aborted: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"]
    );
    // One that stands alone is.
    let packets = answer_in_parts(5_000, &alert(2, 40), &[(0, 7)]);
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(
        names(&found),
        ["TLS 1.2 asked for in a capture, refused by the server (handshake_failure)"]
    );
    assert!(!found.partly_read);
}

#[test]
fn bytes_without_a_place_are_said_and_the_server_is_not_blamed_for_them() {
    let server = tls_12();
    let end = server.len();
    let first = record(22, 0x0303, &server_hello(0x0303, 0xc02f, &[8; 32], &[])).len();
    let run = |seen: &[(usize, usize)]| {
        let found = scan(
            "a.pcap",
            on_ethernet(&answer_in_parts(5_000, &server, seen)),
        );
        (names(&found), found.partly_read)
    };
    // A piece in the middle of the hello is lost.
    assert_eq!(
        run(&[(40, end), (0, 15)]),
        (vec![NOT_READ.to_string()], true)
    );
    // The hello is whole, and what follows it is lost: as in order.
    let hello_only = vec!["TLS 1.2: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256".to_string()];
    assert_eq!(
        run(&[(0, first), (first + 9, end)]),
        (hello_only.clone(), false)
    );
    assert_eq!(
        run(&[(first + 9, end), (0, first)]),
        (hello_only.clone(), false)
    );
    assert_eq!(
        run(&[(first + 9, end), (15, first), (0, 20)]),
        (hello_only, false)
    );
    // The beginning is not in the capture, and nothing lies about.
    assert_eq!(run(&[(15, end)]), (vec![NOT_READ.to_string()], false));

    // Data of an older connection far behind is not put in.
    let far = segment(false, 5_000u32.wrapping_sub(3_000_000), ACK, b"old");
    let mut packets = answer_in_parts(5_000, &server, &[(15, end)]);
    packets.push(far.clone());
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(
        (names(&found), found.partly_read),
        (vec![NOT_READ.to_string()], true)
    );
    packets.extend(parts(false, 5_000, &server, &[(0, 15)]));
    packets.push(far);
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(
        (names(&found), found.partly_read),
        (vec![TLS_12.to_string()], false)
    );

    // With a SYN it is the same, also where that comes late or twice.
    let syn = segment(false, 4_999, SYN | ACK, &[]);
    let with_syn = |at: &[usize], seen: &[(usize, usize)]| {
        let mut packets = answer_in_parts(5_000, &server, seen);
        for at in at {
            packets.insert(*at, syn.clone());
        }
        let found = scan("a.pcap", on_ethernet(&packets));
        (names(&found), found.partly_read)
    };
    for at in [&[1][..], &[2], &[3], &[1, 3]] {
        let seen = [(15, end), (0, 15)];
        assert_eq!(
            with_syn(at, &seen),
            (vec![TLS_12.to_string()], false),
            "{at:?}"
        );
    }
    assert_eq!(
        with_syn(&[1], &[(40, end), (0, 15)]),
        (vec![NOT_READ.to_string()], true)
    );
    assert_eq!(
        with_syn(&[1], &[(0, 15), (40, end)]),
        (vec![NOT_READ.to_string()], true)
    );
    // More pieces than are kept.
    let mut single: Vec<(usize, usize)> = (1..end).map(|at| (at, at + 1)).collect();
    single.reverse();
    single.push((0, 1));
    assert_eq!(with_syn(&[1], &single), (vec![NOT_READ.to_string()], true));
}

#[test]
fn segments_that_wait_and_overlap_are_joined() {
    let server = tls_12();
    let end = server.len();
    for start in [5_000, u32::MAX - 40] {
        for syn in [true, false] {
            for seen in [
                // Sent again and divided in another way.
                &[(0, 5), (50, end), (5, 60)][..],
                &[(0, 20), (50, 90), (80, end), (10, 70)],
                // Two with the same number: the longer one counts.
                &[(0, 20), (50, 60), (50, end), (20, 50)],
                &[(0, 20), (50, end), (50, 60), (20, 50)],
                // One that is known whole when its turn comes.
                &[(0, 20), (30, 40), (50, end), (20, 60)],
            ] {
                let mut packets = answer_in_parts(start, &server, seen);
                if syn {
                    let first = segment(false, start.wrapping_sub(1), SYN | ACK, &[]);
                    packets.insert(1, first);
                }
                let found = scan("a.pcap", on_ethernet(&packets));
                assert_eq!(
                    (names(&found), found.partly_read),
                    (vec![TLS_12.to_string()], false),
                    "{start} {syn} {seen:?}"
                );
            }
        }
    }
    // What came first stays where a copy says something else.
    let mut half = Half::default();
    half.take(100, b"abc", 0);
    half.take(105, b"fgh", 0);
    half.take(102, b"XdeYYYij", 0);
    assert_eq!(
        (&half.data[..], half.waiting.len()),
        (&b"abcdeYYYij"[..], 0)
    );
}

#[test]
fn the_syn_of_a_client_that_comes_twice_begins_no_other_connection() {
    let client = hello();
    let syn = segment(true, 999, SYN, &[]);
    let answer = segment(false, 4_999, SYN | ACK, &[]);
    let asks = segment(true, 1_000, ACK, &client);
    let answers = segment(false, 5_000, ACK, &tls_12());
    for order in [
        vec![&syn, &answer, &asks, &syn, &answers],
        vec![&answer, &asks, &syn, &answers],
        vec![&syn, &syn, &answer, &syn, &asks, &answers],
    ] {
        let packets: Vec<Vec<u8>> = order.into_iter().cloned().collect();
        let found = scan("a.pcap", on_ethernet(&packets));
        assert_eq!(names(&found), [TLS_12]);
        assert!(!found.partly_read);
    }
    // One with another number does.
    let packets = [
        syn,
        asks,
        segment(true, 70_000, SYN, &[]),
        segment(false, 4_999, SYN | ACK, &[]),
        segment(true, 70_001, ACK, &client),
        answers,
    ];
    let found = scan("a.pcap", on_ethernet(&packets));
    let mut all = names(&found);
    all.sort();
    assert_eq!(
        all,
        ["TLS 1.2 asked for in a capture, without an answer", TLS_12]
    );
}

#[test]
fn a_byte_that_keeps_a_connection_alive_does_not_hide_its_beginning() {
    let one = ssh_side(
        "SSH-2.0-x",
        [
            "curve25519-sha256",
            "ssh-ed25519",
            "aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "hmac-sha2-256",
        ],
    );
    for (client, server, name) in [
        (
            &one,
            &one,
            "SSH 2.0: curve25519-sha256, ssh-ed25519, aes128-ctr",
        ),
        (&hello(), &tls_12(), TLS_12),
    ] {
        let packets = [
            segment(true, 999, ACK, &[0]),
            segment(false, 4_999, ACK, &[0]),
            segment(true, 1_000, ACK, client),
            segment(false, 5_000, ACK, server),
        ];
        let found = scan("a.pcap", on_ethernet(&packets));
        assert_eq!(names(&found), [name]);
        assert!(!found.partly_read);
    }
}

#[test]
fn a_signature_that_was_not_read_is_said() {
    const UNREAD: &str = "how the server signed, of which the suite names only the kind of key";
    // The version, the suite, the message, and whether it is said.
    for (version, suite, exchange, is_said) in [
        (0x0303, 0x009f, None, true),
        // The message breaks off in the signature.
        (0x0303, 0xc02f, Some(curve(23, None)[..8].to_vec()), true),
        (0x0303, 0xc02f, Some(curve(23, Some(0x0804))), false),
        // TLS 1.1 has one form only, and these have no signature.
        (0x0302, 0x0033, Some(prime(None)), false),
        (0x0303, 0x009c, None, false),
        (0x0303, 0xc037, None, false),
        (0x0303, 0x00a6, None, false),
    ] {
        let messages = [
            server_hello(version, suite, &[8; 32], &[]),
            message(11, &sized(3, &[])),
            exchange.unwrap_or_default(),
        ]
        .concat();
        let server = record(22, version, &messages);
        let found = scan("a.pcap", on_ethernet(&connection(&hello(), &server)));
        let not_seen = note(&found, "capture.notSeen").unwrap_or_default();
        assert_eq!(not_seen.contains(UNREAD), is_said, "{suite:04x} {not_seen}");
    }
}

#[test]
fn a_packet_that_was_cut_is_put_in_front_up_to_where_it_was_cut() {
    let server = tls_12();
    let mut half = Half::default();
    half.take(5_060, &server[60..], 30);
    half.take(5_000, &server[..60], 0);
    assert_eq!(half.data, server);
    half.take(5_000, &server[..60], 0);
    assert_eq!((half.data.len(), half.joins), (server.len(), 1));

    // What is missing leaves a gap, which another copy can fill.
    let mut half = Half::default();
    half.take(5_060, &server[60..], 0);
    half.take(5_000, &server[..50], 10);
    assert_eq!((half.data.len(), half.before.len()), (server.len() - 60, 1));
    assert_eq!(half.held(), server.len() - 10);
    half.take(5_000, &server[..60], 0);
    assert_eq!((&half.data, half.before.len()), (&server, 0));
}

#[test]
fn what_lies_in_front_keeps_to_the_limits_and_is_counted() {
    let kept = |traffic: &Traffic| {
        let sum: usize = traffic
            .connections
            .values()
            .flat_map(|c| &c.halves)
            .map(Half::held)
            .sum();
        let each: usize = traffic.connections.values().map(|c| c.held).sum();
        assert_eq!((traffic.held, each), (sum, sum));
        sum
    };
    let mut traffic = Traffic::new("a.pcap".to_string());
    let mut send = |number: u32, data: &[u8]| {
        traffic.packet(0, 101, &segment(false, number, ACK, data));
        kept(&traffic)
    };
    assert_eq!(send(900_000, &[0; 10]), 10);
    // Two that overlap are counted as they are kept, and joined once.
    assert_eq!(send(899_000, &[0; 100]), 110);
    assert_eq!(send(899_050, &[0; 100]), 210);
    assert_eq!(send(899_000, &[0; 100]), 210);
    assert_eq!(send(899_100, &[0; 900]), 1_010);
    // Alone, with gaps between them.
    for at in 0..100 {
        send(100_000 + at * 10, &[0; 5]);
    }
    assert_eq!(send(5, &[0; 5]), 1_010 + MOST_WAITING * 5);

    // Never more of one side than is kept in order.
    let mut half = Half::default();
    half.take(2_000_000, &[0; 60_000], 0);
    for at in 1..30u32 {
        half.take(2_000_000 - at * 60_000, &[0; 60_000], 0);
    }
    assert_eq!(half.held(), MOST_OF_SIDE / 60_000 * 60_000);
    assert!(half.unplaced());
    // And not more often in front than that.
    let mut half = Half::default();
    for at in 0..500u32 {
        half.take(9_000 - at, &[0], 0);
    }
    assert_eq!((half.joins, half.held()), (MOST_WAITING, MOST_WAITING + 1));
}

/// The rules of the entries of protocols, each with the name of its entry.
fn judged(found: Found) -> Vec<(String, &'static str)> {
    let mut inventory = crate::model::Inventory::new(100);
    inventory.absorb(found);
    inventory.finish();
    crate::assess::assess(&mut inventory);
    let findings = inventory.findings.iter();
    let mut out: Vec<(String, &str)> = findings
        .filter(|f| f.asset.starts_with("crypto/protocol/"))
        .filter_map(|f| {
            let name = inventory
                .get(&f.asset)?
                .name
                .replace(", seen in a capture", "");
            Some((name, f.rule))
        })
        .collect();
    out.sort();
    out
}

#[test]
fn a_connection_that_encrypts_nothing_has_no_recording_to_decrypt() {
    let rsa = |suite: u16| {
        let answer = [server_hello(0x0303, suite, &[8; 32], &[]), message(14, &[])].concat();
        record(22, 0x0303, &answer)
    };
    let rules = |packets: &[Vec<u8>]| judged(scan("a.pcap", on_ethernet(packets)));
    let of = |name: &str, rules: &[&'static str]| -> Vec<(String, &'static str)> {
        rules.iter().map(|rule| (name.to_string(), *rule)).collect()
    };
    let null = of(
        "TLS 1.2: TLS_RSA_WITH_NULL_SHA",
        &["lifecycle/hash-function-ends", "weak/no-encryption"],
    );
    assert_eq!(rules(&connection(&hello(), &rsa(0x0002))), null);
    // A second connection encrypts. The key exchange is one entry for both,
    // and the finding stays for the one that has something to hide.
    let mut two = connection(&hello(), &rsa(0x0002));
    for mut packet in connection(&hello(), &rsa(0x002F)) {
        // Another port of the client, behind the header of 20 bytes.
        let of_client = packet.get(12..16) == Some(&CLIENT.0[..]);
        let at = if of_client { 20 } else { 22 };
        packet[at..at + 2].copy_from_slice(&[0xAB, 0xCD]);
        two.push(packet);
    }
    let mut both = of(
        "TLS 1.2: TLS_RSA_WITH_AES_128_CBC_SHA",
        &[
            "lifecycle/hash-function-ends",
            "quantum/harvest-now-decrypt-later",
        ],
    );
    both.extend(null);
    assert_eq!(rules(&two), both);

    // With ephemeral keys, and a certificate that signs them.
    let flight = [
        server_hello(0x0303, 0xC010, &[8; 32], &[]),
        curve(29, Some(0x0401)),
        message(14, &[]),
    ]
    .concat();
    let signed = rules(&connection(&hello(), &record(22, 0x0303, &flight)));
    let names: Vec<&str> = signed.iter().map(|(_, rule)| *rule).collect();
    assert_eq!(
        names,
        [
            "lifecycle/hash-function-ends",
            "quantum/signature",
            "weak/no-encryption"
        ]
    );
    // TLS 1.3 with a suite for integrity only (RFC 9150).
    let ask = record(22, 0x0301, &client_hello(0x0303, &[29], &[0x0304]));
    let mut whole = hello_13(&[8; 32], 29);
    let suite = whole
        .windows(2)
        .position(|two| two == [0x13, 0x02])
        .unwrap();
    whole[suite..suite + 2].copy_from_slice(&[0xC0, 0xB4]);
    let answer = [
        record(22, 0x0303, &whole),
        record(20, 0x0303, &[1]),
        record(23, 0x0303, &[0; 50]),
    ]
    .concat();
    assert_eq!(
        rules(&connection(&ask, &answer)),
        of(
            "TLS 1.3: TLS_SHA256_SHA256, x25519",
            &["weak/no-encryption"]
        )
    );
}

#[test]
fn tls_13_names_its_group_and_a_post_quantum_offer_that_was_not_taken() {
    let ask = |groups: &[u16]| record(22, 0x0301, &client_hello(0x0303, groups, &[0x0304, 0x0303]));
    let answer = |group| {
        [
            record(22, 0x0303, &hello_13(&[8; 32], group)),
            record(20, 0x0303, &[1]),
            record(23, 0x0303, &[0; 50]),
        ]
        .concat()
    };
    let hybrid = scan(
        "a.pcap",
        on_ethernet(&connection(&ask(&[4588, 29]), &answer(4588))),
    );
    assert_eq!(
        names(&hybrid),
        ["TLS 1.3: TLS_AES_256_GCM_SHA384, X25519MLKEM768"]
    );
    assert_eq!(note(&hybrid, "capture.postQuantumNotTaken"), None);
    assert!(note(&hybrid, "capture.notSeen")
        .unwrap()
        .contains("TLS 1.3 encrypts"));

    let not_taken = scan(
        "a.pcap",
        on_ethernet(&connection(&ask(&[4588, 29]), &answer(29))),
    );
    assert_eq!(
        names(&not_taken),
        ["TLS 1.3: TLS_AES_256_GCM_SHA384, x25519"]
    );
    assert!(note(&not_taken, "capture.postQuantumNotTaken").is_some());
    let not_offered = scan("a.pcap", on_ethernet(&connection(&ask(&[29]), &answer(29))));
    assert_eq!(note(&not_offered, "capture.postQuantumNotTaken"), None);

    // The server first asks for another group, then answers.
    let twice = [retry(0x0303, 24), record(20, 0x0303, &[1]), answer(24)].concat();
    let found = scan("a.pcap", on_ethernet(&connection(&ask(&[29, 24]), &twice)));
    assert_eq!(
        names(&found),
        ["TLS 1.3: TLS_AES_256_GCM_SHA384, secp384r1"]
    );
}

#[test]
fn old_versions_and_weak_suites_are_findings() {
    let judged = |server: Vec<u8>| -> (Vec<String>, Vec<&'static str>) {
        let found = scan("a.pcap", on_ethernet(&connection(&hello(), &server)));
        let names = names(&found);
        let mut inv = crate::model::Inventory::new(10);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        let mut rules: Vec<&str> = inv.findings.iter().map(|f| f.rule).collect();
        rules.sort_unstable();
        rules.dedup();
        (names, rules)
    };
    // SSL 3.0 with an export suite: an RSA key of 512 bits for one
    // connection.
    let mut body = sized(2, &[0xff; 64]);
    body.extend(sized(2, &[1, 0, 1]));
    body.extend(sized(2, &[5; 64]));
    let export = [
        server_hello(0x0300, 0x0003, &[8; 32], &[]),
        message(11, &sized(3, &[])),
        message(12, &body),
        message(14, &[]),
    ]
    .concat();
    let (names, rules) = judged(record(22, 0x0300, &export));
    assert_eq!(names, ["SSL 3.0: TLS_RSA_EXPORT_WITH_RC4_40_MD5, 512 bits"]);
    for rule in [
        "weak/protocol-version",
        "weak/export-cipher",
        "weak/rc4",
        "weak/key-size",
    ] {
        assert!(rules.contains(&rule), "{rule}: {rules:?}");
    }
    // A Diffie-Hellman exchange with a small prime.
    let mut body = sized(2, &[&[0u8, 0x80][..], &[1; 127]].concat());
    body.extend(sized(2, &[2]));
    body.extend(sized(2, &[3; 128]));
    body.extend(0x0201u16.to_be_bytes());
    body.extend(sized(2, &[5; 256]));
    let small = [
        server_hello(0x0303, 0x0016, &[8; 32], &[]),
        message(12, &body),
        message(14, &[]),
    ]
    .concat();
    let (names, rules) = judged(record(22, 0x0303, &small));
    assert_eq!(
        names,
        ["TLS 1.2: TLS_DHE_RSA_WITH_3DES_EDE_CBC_SHA, 1024 bits"]
    );
    for rule in ["weak/key-size", "weak/triple-des", "weak/sha1-signature"] {
        assert!(rules.contains(&rule), "{rule}: {rules:?}");
    }
    // The hello of a server of SSL 2.0, without a certificate.
    let mut old = vec![4, 0, 1, 0, 2, 0, 0, 0, 3, 0, 16];
    old.extend([1, 0, 0x80]);
    old.extend([6; 16]);
    let mut framed = (0x8000 | u16::try_from(old.len()).unwrap())
        .to_be_bytes()
        .to_vec();
    framed.extend(old);
    let (names, rules) = judged(framed);
    assert_eq!(names, ["SSL 2.0"]);
    assert!(rules.contains(&"weak/protocol-version"), "{rules:?}");
}

#[test]
fn a_handshake_can_begin_late_break_off_or_stay_without_an_answer() {
    // Mail in clear text comes first.
    let client = [&b"EHLO a\r\nSTARTTLS\r\n"[..], &hello()].concat();
    let server = [&b"220 mail\r\n250 STARTTLS\r\n220 go\r\n"[..], &tls_12()].concat();
    let found = scan("a.pcap", on_ethernet(&connection(&client, &server)));
    assert_eq!(names(&found), [TLS_12]);

    // The server breaks it off after its choice: nothing was agreed on.
    let refused = [
        record(22, 0x0302, &server_hello(0x0302, 0xc013, &[8; 32], &[])),
        record(21, 0x0302, &[2, 80]),
    ]
    .concat();
    let found = scan("a.pcap", on_ethernet(&connection(&hello(), &refused)));
    assert_eq!(
        names(&found),
        ["TLS 1.1 handshake that was aborted: TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA"]
    );
    assert_eq!(note(&found, "capture.notSeen"), Some(ABORTED));

    // A session taken up again: neither certificate nor key exchange.
    let resumed = [
        record(22, 0x0303, &server_hello(0x0303, 0xc02f, &[8; 32], &[])),
        record(20, 0x0303, &[1]),
    ]
    .concat();
    let found = scan("a.pcap", on_ethernet(&connection(&hello(), &resumed)));
    assert!(note(&found, "capture.resumed").is_some());

    let found = scan("a.pcap", on_ethernet(&connection(&hello(), &[])));
    assert_eq!(
        protocols(&found)[0].name,
        "TLS 1.2 asked for in a capture, without an answer"
    );
    assert_eq!(protocols(&found)[0].basis, Basis::Mentioned);

    // Nothing of the kind.
    let found = scan(
        "a.pcap",
        on_ethernet(&connection(
            b"GET / HTTP/1.1\r\n\r\n",
            b"HTTP/1.1 200 OK\r\n\r\n",
        )),
    );
    assert!(found.assets.is_empty() && !found.partly_read);
}

const ABORTED: &str = "a connection: the handshake was aborted, so nothing was agreed on";
const NO_END: &str = "the end of the handshake";
const SEALED: &str = "the certificate and the signature, which TLS 1.3 encrypts";

/// A connection step by step: the two sides speak in turn, and close it.
struct Steps {
    packets: Vec<Vec<u8>>,
    /// The number of the next byte of the client and of the server
    next: [u32; 2],
}

impl Steps {
    fn new() -> Self {
        Self {
            packets: connection(&[], &[]),
            next: [1_000, 5_000],
        }
    }

    fn send(mut self, from_client: bool, flags: u8, data: &[u8]) -> Self {
        let next = self.next[usize::from(!from_client)];
        self.packets.push(segment(from_client, next, flags, data));
        self.lost(from_client, data.len())
    }

    /// Bytes that were sent and are not in the capture.
    fn lost(mut self, from_client: bool, length: usize) -> Self {
        self.next[usize::from(!from_client)] += u32::try_from(length).unwrap();
        self
    }

    fn client(self, data: &[u8]) -> Self {
        self.send(true, ACK, data)
    }

    fn server(self, data: &[u8]) -> Self {
        self.send(false, ACK, data)
    }

    fn found(&self) -> Found {
        scan("a.pcap", on_ethernet(&self.packets))
    }
}

/// An alert in clear text.
fn alert(level: u8, what: u8) -> Vec<u8> {
    record(21, 0x0303, &[level, what])
}

/// What a client of TLS 1.2 says after the flight of the server.
fn exchange() -> Vec<u8> {
    [record(22, 0x0303, &message(16, &[1; 130])), finished()].concat()
}

fn ask_13() -> Vec<u8> {
    record(
        22,
        0x0301,
        &client_hello(0x0303, &[29, 24], &[0x0304, 0x0303]),
    )
}

/// The answer of TLS 1.3, and the encrypted rest of what the server says.
fn answer_13() -> Vec<u8> {
    [
        record(22, 0x0303, &hello_13(&[8; 32], 29)),
        record(20, 0x0303, &[1]),
        record(23, 0x0303, &[0; 900]),
    ]
    .concat()
}

/// What a client of TLS 1.3 says at last, of so many bytes.
fn last_13(length: usize) -> Vec<u8> {
    [
        record(20, 0x0303, &[1]),
        record(23, 0x0303, &vec![0; length]),
    ]
    .concat()
}

/// What a client of TLS 1.3 says that sends data before the server answers.
fn early_13() -> Vec<u8> {
    let ask = with_extension(&client_hello(0x0303, &[29], &[0x0304]), &extension(42, &[]));
    [record(22, 0x0301, &ask), last_13(300)].concat()
}

#[test]
fn a_handshake_that_one_side_broke_off_agrees_on_nothing() {
    let choice = record(22, 0x0303, &server_hello(0x0303, 0x0005, &[8; 32], &[]));
    let start = |answer: &[u8]| Steps::new().client(&hello()).server(answer);
    let start_13 = |answer: &[u8]| Steps::new().client(&ask_13()).server(answer);
    let again = [retry(0x0303, 24), record(20, 0x0303, &[1])].concat();
    let second = [record(20, 0x0303, &[1]), ask_13()].concat();
    let (reset, close) = (RST | ACK, FIN | ACK);
    let rc4 = "TLS 1.2 handshake that was aborted: TLS_RSA_WITH_RC4_128_SHA";
    let gcm = "TLS 1.2 handshake that was aborted: TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
    let new = "TLS 1.3 handshake that was aborted: TLS_AES_256_GCM_SHA384";
    let cases = [
        // After the choice of the server alone.
        (1, start(&choice).client(&alert(2, 40)), rc4),
        (2, start(&choice).send(true, reset, &[]), rc4),
        (3, start(&choice).send(true, RST, b"no cipher"), rc4),
        (4, start(&choice).send(true, close, &[]), rc4),
        (5, start(&choice).server(&alert(2, 40)), rc4),
        (6, start(&choice).send(false, reset, &[]), rc4),
        // After all that the server says.
        (7, start(&flight()).client(&alert(2, 42)), gcm),
        (8, start(&flight()).send(true, close, &alert(2, 48)), gcm),
        (9, start(&flight()).client(&alert(1, 0)), gcm),
        (10, start(&flight()).send(true, reset, &[]), gcm),
        (11, start(&flight()).send(true, close, &[]), gcm),
        // The server does not take what the client sent.
        (
            12,
            start(&flight()).client(&exchange()).server(&alert(2, 51)),
            gcm,
        ),
        (
            13,
            start(&flight()).client(&exchange()).send(false, close, &[]),
            gcm,
        ),
        // A session is to be taken up again, and the client does not.
        (
            14,
            start(&[choice.clone(), finished()].concat()).send(true, reset, &[]),
            rc4,
        ),
        // TLS 1.3: in clear text, and by an encrypted alert, which is too
        // short for a Finished.
        (15, start_13(&answer_13()).client(&alert(2, 47)), new),
        (16, start_13(&answer_13()).send(true, reset, &[]), new),
        (
            17,
            start_13(&answer_13()).send(true, close, &last_13(19)),
            new,
        ),
        // Three alerts are longer than a Finished, and none of them is one.
        (
            23,
            start_13(&answer_13())
                .client(&last_13(19).repeat(3))
                .send(true, close, &[]),
            new,
        ),
        // The server asked for a new start, and nothing came of it.
        (18, start_13(&again).server(&alert(2, 40)), new),
        (19, start_13(&again).client(&alert(2, 47)), new),
        (
            20,
            start_13(&again).client(&second).server(&alert(2, 40)),
            new,
        ),
        (21, start_13(&again).send(true, reset, &[]), new),
        (
            22,
            start_13(&again).client(&second).send(false, close, &[]),
            new,
        ),
    ];
    for (number, steps, name) in cases {
        let found = steps.found();
        assert_eq!(names(&found), [name], "{number}");
        // The entry stands alone, without an algorithm.
        assert_eq!(found.assets.len(), 1, "{number}: {:?}", found.assets);
        let asset = protocols(&found)[0];
        assert_eq!(asset.basis, Basis::Mentioned, "{number}");
        assert_eq!(
            asset.occurrences[0].context.as_deref(),
            Some("server 192.0.2.1, port 443: 1 handshake"),
            "{number}"
        );
        assert_eq!(note(&found, "capture.notSeen"), Some(ABORTED), "{number}");
        assert!(!found.partly_read, "{number}");
    }
}

#[test]
fn a_handshake_that_came_to_its_end_is_an_agreement() {
    let start = |answer: &[u8]| Steps::new().client(&hello()).server(answer);
    let whole = |answer: &[u8]| start(answer).client(&exchange()).server(&finished());
    let data = record(23, 0x0303, &[0; 60]);
    let (reset, close) = (RST | ACK, FIN | ACK);
    let warned = [alert(1, 112), flight()].concat();
    let no_certificate = [alert(1, 41), exchange()].concat();
    let cases = [
        (1, whole(&flight())),
        (2, whole(&flight()).client(&data).send(true, reset, &[])),
        (
            3,
            whole(&flight())
                .server(&data)
                .send(false, close, &[])
                .send(true, close, &[]),
        ),
        // An alert after the end is encrypted.
        (
            4,
            whole(&flight())
                .client(&record(21, 0x0303, &[0xaa; 26]))
                .send(true, close, &[]),
        ),
        // Warnings: the name is not known, the client has no certificate.
        (5, whole(&warned)),
        (
            6,
            start(&flight()).client(&no_certificate).server(&finished()),
        ),
        // The last word of the server is not in the capture, and the client
        // sends its data.
        (
            7,
            start(&flight())
                .client(&exchange())
                .lost(false, finished().len())
                .client(&data)
                .send(true, close, &[]),
        ),
        // The packets of one side alone.
        (8, Steps::new().server(&tls_12())),
        // The packet that closes the connection comes before the last data.
        (9, {
            let mut steps = start(&flight()).client(&exchange()).send(true, close, &[]);
            let last = steps.packets.len() - 1;
            steps.packets.swap(last - 1, last);
            steps.server(&finished())
        }),
    ];
    for (number, steps) in cases {
        let found = steps.found();
        assert_eq!(names(&found), [TLS_12], "{number}");
        assert_eq!(note(&found, "capture.notSeen"), None, "{number}");
        assert_eq!(protocols(&found)[0].basis, Basis::Read, "{number}");
        assert!(found.assets.len() > 3, "{number}: {:?}", found.assets);
    }

    let start = |answer: &[u8]| Steps::new().client(&ask_13()).server(answer);
    let again = [retry(0x0303, 24), record(20, 0x0303, &[1])].concat();
    let second = [record(20, 0x0303, &[1]), ask_13()].concat();
    for (number, steps) in [
        (10, start(&answer_13()).client(&last_13(53))),
        (
            11,
            start(&answer_13())
                .client(&last_13(69))
                .send(true, close, &[]),
        ),
        (
            12,
            start(&again)
                .client(&second)
                .server(&answer_13())
                .client(&record(23, 0x0303, &[0; 53]))
                .send(true, reset, &[]),
        ),
    ] {
        let found = steps.found();
        assert_eq!(
            names(&found),
            ["TLS 1.3: TLS_AES_256_GCM_SHA384, x25519"],
            "{number}"
        );
        assert_eq!(note(&found, "capture.notSeen"), Some(SEALED), "{number}");
    }
}

#[test]
fn a_handshake_whose_end_is_not_in_the_capture_says_so() {
    let start = |answer: &[u8]| Steps::new().client(&hello()).server(answer);
    let reset = RST | ACK;
    for (number, steps) in [
        (1, start(&flight())),
        (2, start(&flight()).client(&exchange())),
        // What the client said before it broke off is missing: perhaps it had
        // finished.
        (
            3,
            start(&flight())
                .lost(true, exchange().len())
                .send(true, reset, &[]),
        ),
        // The end got lost, and so much data follows that nobody waits for it.
        (
            4,
            (0..9).fold(start(&flight()).lost(true, 9), |steps, _| {
                steps.lost(false, 9).server(&[0x17; 60_000])
            }),
        ),
    ] {
        let found = steps.found();
        assert_eq!(names(&found), [TLS_12], "{number}");
        assert_eq!(note(&found, "capture.notSeen"), Some(NO_END), "{number}");
    }
    // A session taken up again: the client has the last word.
    let choice = record(22, 0x0303, &server_hello(0x0303, 0xc02f, &[8; 32], &[]));
    let resumed = [choice, finished()].concat();
    let before = "the key exchange, which came before";
    let found = start(&resumed).found();
    assert_eq!(
        note(&found, "capture.notSeen"),
        Some(format!("{before}; {NO_END}").as_str())
    );
    let found = start(&resumed).client(&finished()).found();
    assert_eq!(note(&found, "capture.notSeen"), Some(before));
    assert!(note(&found, "capture.resumed").is_some());

    // A client of TLS 1.3 that sends data before the answer encrypts it as
    // well. What it says after the answer looks the same.
    let early = early_13();
    let close = FIN | ACK;
    for (number, steps) in [
        (5, Steps::new().client(&ask_13()).server(&answer_13())),
        (6, Steps::new().client(&early).server(&answer_13())),
        (
            7,
            Steps::new()
                .client(&early)
                .server(&answer_13())
                .client(&last_13(69))
                .send(true, close, &[]),
        ),
    ] {
        let found = steps.found();
        assert_eq!(
            names(&found),
            ["TLS 1.3: TLS_AES_256_GCM_SHA384, x25519"],
            "{number}"
        );
        assert_eq!(
            note(&found, "capture.notSeen"),
            Some(format!("{SEALED}; {NO_END}").as_str()),
            "{number}"
        );
    }
    // An older server answers it, and such a client has to give up (RFC 8446,
    // appendix D.3). What it sent early is no sign that it went on.
    let older = Steps::new().client(&early).server(&flight());
    assert_eq!(note(&older.found(), "capture.notSeen"), Some(NO_END));
    let gave_up = older.client(&alert(2, 70)).found();
    assert_eq!(note(&gave_up, "capture.notSeen"), Some(ABORTED));
}

#[test]
fn a_handshake_of_ssl_2_is_judged_by_how_it_ends() {
    // A length with the highest bit set, and the message (draft of SSL 2.0,
    // sections 4.1 and 5).
    let framed = |body: &[u8]| {
        let length = 0x8000 | u16::try_from(body.len()).unwrap();
        [&length.to_be_bytes()[..], body].concat()
    };
    let ask = [&[1, 0, 2, 0, 3, 0, 0, 0, 16, 1, 0, 0x80][..], &[7; 16]].concat();
    let choice = [
        &[4, 0, 1, 0, 2, 0, 0, 0, 3, 0, 16, 1, 0, 0x80][..],
        &[6; 16],
    ]
    .concat();
    let secret = [&[2, 1, 0, 0x80, 0, 0, 0, 128, 0, 0][..], &[5; 128]].concat();
    let secret = framed(&secret);
    let error = framed(&[0, 0, 1]);
    let sealed = framed(&[0xa5; 33]);
    let start = || Steps::new().client(&framed(&ask)).server(&framed(&choice));
    let aborted = "SSL 2.0 handshake that was aborted";
    let cipher = "the cipher, which the client chooses after the part that is read here";
    let open = format!("{cipher}; {NO_END}");
    for (number, steps, name, not_seen) in [
        (
            1,
            start().client(&secret).server(&sealed),
            "SSL 2.0",
            cipher,
        ),
        (2, start(), "SSL 2.0", open.as_str()),
        (3, start().client(&secret), "SSL 2.0", open.as_str()),
        // An error in clear text, of the client and of the server.
        (4, start().client(&error), aborted, ABORTED),
        (5, start().client(&secret).server(&error), aborted, ABORTED),
        (6, start().send(true, FIN | ACK, &[]), aborted, ABORTED),
    ] {
        let found = steps.found();
        assert_eq!(names(&found), [name], "{number}");
        assert_eq!(note(&found, "capture.notSeen"), Some(not_seen), "{number}");
        let basis = protocols(&found)[0].basis;
        assert_eq!(basis == Basis::Read, name != aborted, "{number}");
    }
}

#[test]
fn a_connection_that_is_over_is_not_kept() {
    // The bytes that are held after the packets, and what was seen by then.
    let held = |steps: &Steps| {
        let mut traffic = Traffic::new("a.pcap".to_string());
        for packet in &steps.packets {
            traffic.packet(0, 101, packet);
        }
        (traffic.held, traffic.talks.len())
    };
    let close = FIN | ACK;
    let start = |ask: &[u8]| Steps::new().client(ask).server(&answer_13());
    // As long as it goes on, its end can still come.
    let (bytes, seen) = held(&start(&ask_13()));
    assert!(bytes > 900 && seen == 0, "{bytes} {seen}");
    let one_closed = start(&early_13()).send(false, close, &[]);
    assert!(held(&one_closed).0 > 900);
    for (number, steps, seen) in [
        (1, start(&ask_13()).client(&last_13(53)), 1),
        // Where the handshake ended stays open, and nothing more comes.
        (2, one_closed.send(true, close, &[]), 1),
        // The packets of the server alone.
        (
            3,
            Steps::new().server(&answer_13()).send(false, close, &[]),
            1,
        ),
        // A page without encryption.
        (
            4,
            Steps::new()
                .client(b"GET / HTTP/1.1\r\n\r\n")
                .send(false, close, b"HTTP/1.1 200 OK\r\n\r\n")
                .send(true, close, &[]),
            0,
        ),
    ] {
        assert_eq!(held(&steps), (0, seen), "{number}");
    }
}

#[test]
fn a_server_that_agrees_on_nothing_is_said_by_what_it_answers() {
    let ask = || Steps::new().client(&hello());
    let refused = "a connection: the server refused it, so nothing was agreed on";
    let unknown = "the answer of the server, and so what was agreed on";
    let again = "the next answer of the server, and so what was agreed on";
    let mail = [&b"220 mail\r\n220 go\r\n"[..], &alert(2, 40)].concat();
    let retried = [retry(0x0303, 24), record(20, 0x0303, &[1])].concat();
    let second = [record(20, 0x0303, &[1]), ask_13()].concat();
    for (steps, what, not_seen) in [
        (
            ask().server(&alert(2, 40)),
            "TLS 1.2 asked for in a capture, refused by the server (handshake_failure)",
            refused,
        ),
        (
            ask().send(false, FIN | ACK, &record(21, 0x0301, &[2, 70])),
            "TLS 1.2 asked for in a capture, refused by the server (protocol_version)",
            refused,
        ),
        (
            ask().server(&alert(2, 99)),
            "TLS 1.2 asked for in a capture, refused by the server (alert 99)",
            refused,
        ),
        (
            Steps::new()
                .client(&[&b"STARTTLS\r\n"[..], &hello()].concat())
                .server(&mail),
            "TLS 1.2 asked for in a capture, refused by the server (handshake_failure)",
            refused,
        ),
        // A warning refuses nothing, and a web page is no answer.
        (
            ask().server(&alert(1, 112)),
            "TLS 1.2 asked for in a capture, the answer could not be read",
            unknown,
        ),
        (
            ask().server(b"HTTP/1.1 400 Bad Request\r\n\r\n"),
            "TLS 1.2 asked for in a capture, the answer could not be read",
            unknown,
        ),
        (
            ask().send(false, RST | ACK, &[]),
            "TLS 1.2 asked for in a capture, without an answer",
            unknown,
        ),
        // A new start was asked for, and the capture ends.
        (
            Steps::new().client(&ask_13()).server(&retried),
            "TLS 1.3 asked for in a capture, the server asked the client to start again",
            again,
        ),
        (
            Steps::new()
                .client(&ask_13())
                .server(&retried)
                .client(&second),
            "TLS 1.3 asked for in a capture, the server asked the client to start again",
            again,
        ),
    ] {
        let found = steps.found();
        assert_eq!(found.assets.len(), 1, "{what}: {:?}", found.assets);
        let asset = protocols(&found)[0];
        assert_eq!(asset.name, what);
        assert_eq!(asset.basis, Basis::Mentioned, "{what}");
        assert_eq!(note(&found, "capture.notSeen"), Some(not_seen), "{what}");
    }
}

fn ssh_side(line: &str, lists: [&str; 6]) -> Vec<u8> {
    let mut body = vec![4, 20];
    body.extend([3; 16]);
    for list in lists {
        body.extend(sized(4, list.as_bytes()));
    }
    body.extend(sized(4, b"none"));
    body.extend(sized(4, b"none"));
    body.extend([0; 17]);
    [format!("{line}\r\n").as_bytes(), &sized(4, &body)].concat()
}

#[test]
fn ssh_agrees_on_the_first_name_of_the_client_that_the_server_has() {
    let client = ssh_side(
        "SSH-2.0-OpenSSH_9.6",
        [
            "ext-info-c,sntrup761x25519-sha512@openssh.com,curve25519-sha256",
            "ssh-ed25519,rsa-sha2-256",
            "chacha20-poly1305@openssh.com,aes128-ctr",
            "aes128-ctr",
            "hmac-sha2-256",
            "umac-64@openssh.com,hmac-sha1",
        ],
    );
    let server = [
        &b"Welcome to this system.\r\n"[..],
        &ssh_side(
            "SSH-2.0-OpenSSH_7.4 a remark",
            [
                "curve25519-sha256,diffie-hellman-group1-sha1",
                "rsa-sha2-256",
                "aes128-ctr,chacha20-poly1305@openssh.com",
                "aes128-ctr",
                "hmac-sha2-256",
                "hmac-sha1",
            ],
        ),
    ]
    .concat();
    let found = scan("a.pcap", on_ethernet(&connection(&client, &server)));
    assert_eq!(
        names(&found),
        ["SSH 2.0: curve25519-sha256, rsa-sha2-256, chacha20-poly1305@openssh.com"]
    );
    assert_eq!(note(&found, "ssh.software"), Some("OpenSSH_7.4"));
    // To the server the cipher authenticates by itself.
    assert_eq!(note(&found, "ssh.macs"), Some("hmac-sha1"));
    assert_eq!(
        note(&found, "ssh.ciphers"),
        Some("aes128-ctr, chacha20-poly1305@openssh.com")
    );

    let old = scan(
        "a.pcap",
        on_ethernet(&connection(b"SSH-1.5-PuTTY\n", b"SSH-1.5-Cisco-1.25\n")),
    );
    assert_eq!(names(&old), ["SSH 1"]);
    assert!(note(&old, "protocol.weakVersion").is_some());
    // A server that has both versions speaks the one of its client.
    for (client, wanted) in [("1.5", "SSH 1"), ("2.0", "SSH 2.0")] {
        let client = format!("SSH-{client}-PuTTY\n");
        let both = connection(client.as_bytes(), b"SSH-1.99-OpenSSH_3.1p1\n");
        assert_eq!(names(&scan("a.pcap", on_ethernet(&both))), [wanted]);
    }

    // One side alone does not say what was agreed on.
    let half = scan("a.pcap", on_ethernet(&connection(&client, &[])));
    assert_eq!(names(&half), ["SSH 2.0"]);
    assert!(note(&half, "capture.notSeen").is_some());
}

/// The entries for SSH: the name, what stands beside the place, the place
/// (the line in a log, the first packet in a capture), and what the finding on
/// the version says.
fn shells(found: Found) -> Vec<(String, String, u64, Vec<String>)> {
    let mut inventory = crate::model::Inventory::new(100);
    inventory.absorb(found);
    inventory.finish();
    crate::assess::assess(&mut inventory);
    let mut list = Vec::new();
    for asset in inventory.assets() {
        if !matches!(asset.kind, AssetKind::Protocol(_)) {
            continue;
        }
        crate::ingest::must_read_back(asset);
        let said = inventory
            .findings
            .iter()
            .filter(|f| f.asset == asset.bom_ref && f.rule == "weak/protocol-version")
            .map(|f| {
                assert_eq!(f.severity, crate::model::Severity::High);
                f.message.clone()
            })
            .collect();
        let place = &asset.occurrences[0];
        let at = place.line.map(u64::from).or(place.offset);
        let context = place.context.clone().unwrap();
        list.push((asset.name.clone(), context, at.unwrap(), said));
    }
    list.sort();
    list
}

const OLD_TOO: &str = "The server says that it also takes SSH protocol 1 (version 1.99).";

/// What [`shells`] has to say.
fn shell(name: &str, count: &str, at: u64, said: &[&str]) -> (String, String, u64, Vec<String>) {
    (
        name.to_string(),
        format!("server 192.0.2.1, port {count}"),
        at,
        said.iter().map(ToString::to_string).collect(),
    )
}

#[test]
fn a_server_of_ssh_that_takes_version_1_too_is_a_finding() {
    let lists = [
        "curve25519-sha256",
        "ssh-ed25519",
        "aes128-ctr",
        "aes128-ctr",
        "hmac-sha2-256",
        "hmac-sha2-256",
    ];
    let line = |version: &str| format!("SSH-{version}-OpenSSH_3.9\r\n").into_bytes();
    let whole = |version: &str| ssh_side(&format!("SSH-{version}-OpenSSH_3.9"), lists);
    let agreed = "SSH 2.0, seen in a capture: curve25519-sha256, ssh-ed25519, aes128-ctr";
    let (plain, one) = ("SSH 2.0, seen in a capture", "SSH 1, seen in a capture");
    let spoken: &[&str] = &["SSH protocol 1 was spoken in this capture."];
    let (other, no_lists) = (
        Some("the other side, and so what was agreed on"),
        Some("the lists of algorithms, and so what was agreed on"),
    );
    for (client, server, name, said, not_seen) in [
        // The normal case.
        (whole("2.0"), whole("2.0"), agreed, &[][..], None),
        (line("2.0"), line("2.0"), plain, &[], no_lists),
        (vec![], line("2.0"), plain, &[], other),
        // The server has both versions, and the client speaks version 2.
        (whole("2.0"), whole("1.99"), agreed, &[OLD_TOO], None),
        (whole("1.99"), whole("1.99"), agreed, &[OLD_TOO], None),
        (line("2.0"), line("1.99"), plain, &[OLD_TOO], no_lists),
        (vec![], line("1.99"), plain, &[OLD_TOO], other),
        (vec![], whole("1.99"), plain, &[OLD_TOO], other),
        // What a client names says nothing about the server.
        (whole("1.99"), whole("2.0"), agreed, &[], None),
        (line("1.99"), vec![], plain, &[], other),
        // Version 1 was spoken.
        (line("1.5"), line("1.99"), one, spoken, None),
        (line("1.5"), line("1.5"), one, spoken, None),
        (vec![], line("1.5"), one, spoken, None),
        // The line of the server is cut off, and nothing is known of it.
        (line("2.0"), b"SSH-1.9".to_vec(), plain, &[], other),
    ] {
        let found = scan("a.pcap", on_ethernet(&connection(&client, &server)));
        let what = format!(
            "{} / {}",
            client.escape_ascii().to_string().get(..8).unwrap_or(""),
            server.escape_ascii().to_string().get(..8).unwrap_or("")
        );
        assert!(!found.partly_read, "{what}");
        assert_eq!(note(&found, "capture.notSeen"), not_seen, "{what}");
        assert_eq!(
            shells(found),
            [shell(name, "443: 1 connection", 24, said)],
            "{what}"
        );
    }
    // Cut off half way, or with a version that is none, and nothing else: that
    // is said.
    for server in ["SSH-1.9", "SSH-1.99-Open", "SSH-", "SSH-7.0-a\r\n"] {
        let found = scan("a.pcap", on_ethernet(&connection(&[], server.as_bytes())));
        assert!(found.assets.is_empty() && found.partly_read, "{server}");
    }
}

#[test]
fn a_log_says_which_server_of_ssh_takes_version_1_too() {
    // Suricata. The version of a side can be missing, or be none.
    let suricata = |sides: &[(&str, &str)]| -> Found {
        let mut text = String::new();
        for (client, server) in sides {
            let side = |who: &str, version: &str| match version {
                "" => format!("\"{who}\":{{\"software_version\":\"a\"}}"),
                "3" => format!("\"{who}\":{{\"proto_version\":3}}"),
                _ => format!("\"{who}\":{{\"proto_version\":\"{version}\"}}"),
            };
            text.push_str(&format!(
                "{{\"timestamp\":\"2026-01-01T00:00:00.000000+0000\",\"flow_id\":1,\
                 \"event_type\":\"ssh\",\"src_ip\":\"10.9.8.7\",\"src_port\":50123,\
                 \"dest_ip\":\"192.0.2.1\",\"dest_port\":22,\"proto\":\"TCP\",\
                 \"ssh\":{{{},{}}}}}\n",
                side("client", client),
                side("server", server)
            ));
        }
        scan("eve.json", text.into_bytes())
    };
    let (two, one) = (
        "SSH 2.0, in a log of Suricata",
        "SSH 1, in a log of Suricata",
    );
    let spoken: &[&str] = &["SSH protocol 1 was spoken in this log."];
    for (client, server, name, said) in [
        ("2.0", "2.0", two, &[][..]),
        ("2.0", "1.99", two, &[OLD_TOO]),
        ("1.99", "1.99", two, &[OLD_TOO]),
        ("", "1.99", two, &[OLD_TOO]),
        ("3", "1.99", two, &[OLD_TOO]),
        ("x", "1.99", two, &[OLD_TOO]),
        ("1.99", "2.0", two, &[]),
        ("1.99", "", two, &[]),
        ("1.5", "1.99", one, spoken),
        ("1.5", "1.5", one, spoken),
    ] {
        let found = suricata(&[(client, server)]);
        assert!(!found.partly_read, "{client} / {server}");
        assert_eq!(
            shells(found),
            [shell(name, "22: 1 connection", 1, said)],
            "{client} / {server}"
        );
    }
    // A version that is none leaves the log read in part.
    let odd = suricata(&[("x", "")]);
    assert!(odd.assets.is_empty() && odd.partly_read);
    // The same server several times: what it said each time is kept apart.
    let found = suricata(&[("2.0", "2.0"), ("2.0", "1.99"), ("1.99", "1.99")]);
    assert_eq!(
        shells(found),
        [
            shell(two, "22: 1 connection", 1, &[]),
            shell(two, "22: 2 connections", 2, &[OLD_TOO]),
        ]
    );

    // Zeek.
    let fields = [
        "id.resp_h",
        "id.resp_p",
        "version",
        "client",
        "server",
        "kex_alg",
        "host_key_alg",
        "cipher_alg",
        "mac_alg",
    ];
    let (two, one) = ("SSH 2.0, in a log of Zeek", "SSH 1, in a log of Zeek");
    let all = "SSH 2.0, in a log of Zeek: curve25519-sha256, ssh-ed25519, aes128-ctr";
    let (new, both, old) = ("SSH-2.0-a", "SSH-1.99-OpenSSH_4.0", "SSH-1.5-b");
    for (version, client, server, lists, name, said) in [
        ("2", new, new, true, all, &[][..]),
        ("2", new, both, true, all, &[OLD_TOO]),
        ("2", new, both, false, two, &[OLD_TOO]),
        ("2", both, new, true, all, &[]),
        ("2", "-", "-", true, all, &[]),
        // Without the line of the client Zeek writes no version.
        ("-", "-", both, false, two, &[OLD_TOO]),
        ("-", "-", new, false, two, &[]),
        // Zeek 3 wrote the first digit of the client.
        ("1", both, both, true, all, &[OLD_TOO]),
        ("1", both, both, false, two, &[OLD_TOO]),
        ("1", both, new, true, all, &[]),
        ("1", old, both, false, one, spoken),
        ("1", old, old, false, one, spoken),
        ("1", both, old, false, one, spoken),
    ] {
        let [kex, key, cipher, mac] = if lists {
            [
                "curve25519-sha256",
                "ssh-ed25519",
                "aes128-ctr",
                "hmac-sha1",
            ]
        } else {
            ["-"; 4]
        };
        let row = [
            "192.0.2.1",
            "22",
            version,
            client,
            server,
            kex,
            key,
            cipher,
            mac,
        ];
        for (path, text) in zeek("ssh", &fields, &[&row, &row]) {
            let first = if path == "ssh.json" { 1 } else { 9 };
            let found = scan(&path, text.into_bytes());
            let what = format!("{path}: {version}, {client}, {server}");
            assert!(!found.partly_read, "{what}");
            assert_eq!(
                shells(found),
                [shell(name, "22: 2 connections", first, said)],
                "{what}"
            );
        }
    }
    // Two sides without a version in common agree on nothing, and a line that
    // names no version leaves the log read in part.
    for (client, server, partly) in [(new, old, false), ("-", "SSH-", true)] {
        let row = ["192.0.2.1", "22", "-", client, server, "-", "-", "-", "-"];
        for (path, text) in zeek("ssh", &fields, &[&row]) {
            let found = scan(&path, text.into_bytes());
            let empty = found.assets.is_empty();
            assert_eq!(
                (empty, found.partly_read),
                (true, partly),
                "{path} {server}"
            );
        }
    }
}

#[test]
fn a_connection_of_ssh_without_protection_is_a_finding() {
    let rules = |cipher: &str, mac: &str| -> Vec<&'static str> {
        let lists = ["curve25519-sha256", "ssh-ed25519", cipher, cipher, mac, mac];
        let client = ssh_side("SSH-2.0-A", lists);
        let server = ssh_side("SSH-2.0-B", lists);
        let found = scan("a.pcap", on_ethernet(&connection(&client, &server)));
        assert!(!found.assets.iter().any(|a| a.name.contains("Unknown")));
        let mut inventory = crate::model::Inventory::new(100);
        inventory.absorb(found);
        inventory.finish();
        crate::assess::assess(&mut inventory);
        let protocols = inventory.findings.iter();
        let protocols = protocols.filter(|f| f.asset.starts_with("crypto/protocol/"));
        protocols.map(|f| f.rule).collect()
    };
    // Nothing is confidential, so no key exchange keeps it so.
    let open = rules("none", "hmac-sha2-256");
    assert!(open.contains(&"weak/no-encryption"), "{open:?}");
    assert!(!open.contains(&"weak/no-integrity"), "{open:?}");
    for rule in ["quantum/harvest-now-decrypt-later", "review/not-identified"] {
        assert!(!open.contains(&rule), "{open:?}");
    }
    let loose = rules("aes256-ctr", "none");
    assert!(loose.contains(&"weak/no-integrity"), "{loose:?}");
    assert!(!loose.contains(&"weak/no-encryption"), "{loose:?}");
    assert!(loose.contains(&"quantum/harvest-now-decrypt-later"));
    assert!(rules("none", "none").contains(&"weak/no-integrity"));
    // These ciphers protect the data against changes themselves.
    for cipher in ["aes256-gcm@openssh.com", "chacha20-poly1305@openssh.com"] {
        let fine = rules(cipher, "none");
        assert!(
            !fine.iter().any(|rule| rule.starts_with("weak/no-")),
            "{fine:?}"
        );
    }
}

/// The answer to a proposal of IKE version 2.
fn ike_2(transforms: &[(u8, u16, Option<u16>)]) -> Vec<u8> {
    let mut list = Vec::new();
    for (index, (kind, number, bits)) in transforms.iter().enumerate() {
        let mut body = vec![*kind, 0];
        body.extend(number.to_be_bytes());
        if let Some(bits) = bits {
            body.extend([0x80, 14]);
            body.extend(bits.to_be_bytes());
        }
        list.extend([if index + 1 == transforms.len() { 0 } else { 3 }, 0]);
        list.extend(u16::try_from(4 + body.len()).unwrap().to_be_bytes());
        list.extend(body);
    }
    let count = u8::try_from(transforms.len()).unwrap();
    let mut proposal = vec![0, 0];
    proposal.extend(u16::try_from(8 + list.len()).unwrap().to_be_bytes());
    proposal.extend([1, 1, 0, count]);
    proposal.extend(list);
    ike(0x20, 34, 0x20, 33, &proposal)
}

fn ike(version: u8, exchange: u8, flags: u8, payload: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![1; 16];
    out.extend([payload, version, exchange, flags, 0, 0, 0, 0]);
    out.extend(u32::try_from(32 + body.len()).unwrap().to_be_bytes());
    out.extend([0, 0]);
    out.extend(u16::try_from(4 + body.len()).unwrap().to_be_bytes());
    out.extend(body);
    out
}

/// The names of the ciphers in GCM and CCM among the algorithms.
fn authenticated(found: &Found) -> Vec<&str> {
    let mut out: Vec<&str> = found
        .assets
        .iter()
        .filter(|asset| matches!(asset.kind, AssetKind::Algorithm(_)))
        .map(|asset| asset.name.as_str())
        .filter(|name| name.contains("CCM") || name.contains("GCM"))
        .collect();
    out.sort_unstable();
    out.dedup();
    out
}

#[test]
fn a_short_tag_of_a_cipher_is_kept() {
    for (number, bits, name) in [
        (14, 128, "AES-128-CCM-64"),
        (15, 128, "AES-128-CCM-96"),
        (16, 128, "AES-128-CCM"),
        (18, 256, "AES-256-GCM-64"),
        (19, 256, "AES-256-GCM-96"),
        (20, 256, "AES-256-GCM"),
        (25, 192, "CAMELLIA-192-CCM-64"),
        (27, 192, "CAMELLIA-192-CCM"),
    ] {
        let answer = ike_2(&[(1, number, Some(bits)), (2, 7, None), (4, 31, None)]);
        let packet = datagram((SERVER.0, 500), (CLIENT.0, 500), &answer);
        let found = scan("a.pcap", on_ethernet(&[packet]));
        assert_eq!(authenticated(&found), [name]);
    }
    for (suite, name) in [
        (0xC0AE, "AES-128-CCM-64"),
        (0xC0AC, "AES-128-CCM"),
        (0xC0A1, "AES-256-CCM-64"),
    ] {
        let messages = [
            server_hello(0x0303, suite, &[8; 32], &[]),
            message(11, &sized(3, &[])),
            curve(23, Some(0x0403)),
            message(14, &[]),
        ]
        .concat();
        let server = [record(22, 0x0303, &messages), finished()].concat();
        let packets = connection(&hello(), &server);
        let found = scan("a.pcap", on_ethernet(&packets));
        assert_eq!(authenticated(&found), [name], "{suite:x}");
    }
    for (suite, name) in [(0x1305, "AES-128-CCM-64"), (0x1304, "AES-128-CCM")] {
        let share = [&29u16.to_be_bytes()[..], &sized(2, &[9; 32])].concat();
        let extensions = [extension(43, &[3, 4]), extension(51, &share)].concat();
        let server = [
            record(
                22,
                0x0303,
                &server_hello(0x0303, suite, &[8; 32], &extensions),
            ),
            record(20, 0x0303, &[1]),
            record(23, 0x0303, &[0; 900]),
        ]
        .concat();
        let found = scan("a.pcap", on_ethernet(&connection(&ask_13(), &server)));
        assert_eq!(authenticated(&found), [name], "{suite:x}");
    }
}

#[test]
fn a_vpn_gateway_says_what_it_chose() {
    let gateway = (SERVER.0, 500);
    let peer = (CLIENT.0, 500);
    let chosen = |datagram_from_gateway: Vec<u8>, port: u16| {
        let packet = datagram((gateway.0, port), (peer.0, port), &datagram_from_gateway);
        scan("a.pcap", on_ethernet(&[packet]))
    };
    let new = ike_2(&[
        (1, 20, Some(256)),
        (2, 7, None),
        (4, 31, None),
        (6, 36, None),
    ]);
    let found = chosen(new.clone(), 500);
    assert_eq!(
        names(&found),
        ["IKEv2: ENCR_AES_GCM_16 with 256 bits, PRF_HMAC_SHA2_512, Curve25519, ml-kem-768"]
    );
    let AssetKind::Protocol(protocol) = &protocols(&found)[0].kind else {
        panic!("a protocol");
    };
    let parts = protocol.ikev2.as_ref().unwrap();
    assert_eq!(parts.encr[0].key_length, Some(256));
    assert_eq!(parts.ke.len(), 2);
    // Behind an address translation: port 4500, with four zeros in front.
    let behind = chosen([&[0; 4][..], &new].concat(), 4500);
    assert_eq!(names(&behind), names(&found));
    // The question of the other side is not an answer.
    let mut question = new.clone();
    question[8..16].fill(0);
    question[19] = 8;
    assert!(chosen(question, 500).assets.is_empty());

    // No encryption at all.
    let null = chosen(ike_2(&[(1, 11, None), (3, 12, None), (4, 14, None)]), 500);
    assert!(note(&null, "protocol.noEncryption").is_some());
    // It is known what it stands for, and no key exchange keeps anything
    // confidential.
    assert_eq!(
        names(&null),
        ["IKEv2: ENCR_NULL, AUTH_HMAC_SHA2_256_128, 2048-bit MODP Group"]
    );
    let AssetKind::Protocol(protocol) = &protocols(&null)[0].kind else {
        panic!("a protocol");
    };
    let cipher = &protocol.ikev2.as_ref().unwrap().encr[0];
    assert_eq!(
        (cipher.name.as_str(), &cipher.algorithm),
        ("ENCR_NULL", &None)
    );
    let rules: Vec<&str> = judged(null).into_iter().map(|(_, rule)| rule).collect();
    assert_eq!(rules, ["weak/no-encryption"]);
    // One that encrypts keeps the finding, and one that is not known both.
    let rules = |number: u16| -> Vec<&'static str> {
        let list = [(1, number, None), (3, 12, None), (4, 14, None)];
        let found = judged(chosen(ike_2(&list), 500));
        found.into_iter().map(|(_, rule)| rule).collect()
    };
    let harvest = "quantum/harvest-now-decrypt-later";
    assert_eq!(rules(12), [harvest]);
    assert_eq!(rules(900), [harvest, "review/not-identified"]);

    // Version 1: Triple DES, MD5, a pre-shared key and group 2.
    let mut transform = vec![1, 1, 0, 0];
    for (kind, value) in [(1u16, 5u16), (2, 1), (3, 1), (4, 2)] {
        transform.extend((kind | 0x8000).to_be_bytes());
        transform.extend(value.to_be_bytes());
    }
    // How long it lasts, in the long form.
    transform.extend([0, 12, 0, 4, 0, 1, 0x51, 0x80]);
    let mut body = vec![0, 0, 0, 1, 0, 0, 0, 1];
    body.extend([0, 0]);
    body.extend(
        u16::try_from(8 + 4 + transform.len())
            .unwrap()
            .to_be_bytes(),
    );
    body.extend([1, 1, 0, 1, 0, 0]);
    body.extend(u16::try_from(4 + transform.len()).unwrap().to_be_bytes());
    body.extend(transform);
    let old = chosen(ike(0x10, 2, 0, 1, &body), 500);
    let name = &names(&old)[0];
    assert!(name.starts_with("IKEv1: 3DES-CBC, HMAC-MD5, "), "{name}");
    assert_eq!(note(&old, "ike.authentication"), Some("a pre-shared key"));
    assert_eq!(
        note(&old, "protocol.weakVersion"),
        Some("IKEv1 was agreed on in this capture")
    );
}

#[test]
fn traffic_that_is_known_by_its_form_only_says_what_is_not_seen() {
    let (client, server) = (CLIENT, (SERVER.0, 51_820));
    let mut answer = vec![2, 0, 0, 0];
    answer.resize(92, 9);
    let found = scan("a.pcap", on_ethernet(&[datagram(server, client, &answer)]));
    assert_eq!(names(&found), ["WireGuard"]);
    assert_eq!(found.assets.len(), 4);

    let mut quic = vec![0xc3, 0, 0, 0, 1, 8];
    quic.resize(1_200, 7);
    let to = (SERVER.0, 443);
    let found = scan("a.pcap", on_ethernet(&[datagram(client, to, &quic)]));
    assert_eq!(names(&found), ["QUIC"]);
    assert!(note(&found, "capture.notSeen").is_some());

    let packets: Vec<Vec<u8>> = [50, 50, 51]
        .iter()
        .map(|protocol| ethernet(&ip(*protocol, CLIENT.0, SERVER.0, &[7; 60])))
        .collect();
    let found = scan("a.pcap", capture_of(1, &packets));
    assert_eq!(names(&found), ["IPsec traffic (AH)", "IPsec traffic (ESP)"]);
    let words = format!("{:?}", found.assets);
    assert!(words.contains("2 packets") && words.contains("1 packet"));
}

/// One datagram of DTLS with a part of a handshake message.
fn dtls(kind: u8, number: u16, whole: &[u8], from: usize, to: usize) -> Vec<u8> {
    let part = &whole[from..to];
    let mut body = vec![kind];
    body.extend(&sized(3, whole)[..3]);
    body.extend(number.to_be_bytes());
    body.extend(&u32::try_from(from).unwrap().to_be_bytes()[1..]);
    body.extend(sized(3, part));
    let mut out = vec![22, 0xfe, 0xfd, 0, 0, 0, 0, 0, 0, 0, 1];
    out.extend(sized(2, &body));
    out
}

#[test]
fn dtls_is_put_together_from_its_datagrams() {
    let server = (SERVER.0, 4_433);
    let strip = |message: Vec<u8>| message[4..].to_vec();
    let ask = strip(client_hello(0xfefd, &[29], &[]));
    let hello = strip(server_hello(0xfefd, 0xc030, &[8; 32], &[]));
    let certificate = strip(message(11, &sized(3, &sized(3, &[0x30; 900]))));
    let exchange = strip(curve(29, Some(0x0804)));
    let packets = vec![
        datagram(CLIENT, server, &dtls(1, 0, &ask, 0, ask.len())),
        datagram(server, CLIENT, &dtls(3, 0, &[1, 2, 3, 4], 0, 4)),
        datagram(server, CLIENT, &dtls(2, 1, &hello, 0, hello.len())),
        datagram(server, CLIENT, &dtls(11, 2, &certificate, 0, 500)),
        datagram(
            server,
            CLIENT,
            &dtls(11, 2, &certificate, 500, certificate.len()),
        ),
        datagram(server, CLIENT, &dtls(12, 3, &exchange, 0, exchange.len())),
        datagram(server, CLIENT, &dtls(14, 4, &[], 0, 0)),
    ];
    let found = scan("a.pcap", on_ethernet(&packets));
    assert_eq!(
        names(&found),
        ["DTLS 1.2: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, x25519"]
    );
    // The filler in the place of a certificate is none.
    assert!(found.partly_read);
    let found = scan("a.pcap", on_ethernet(&packets[..3]));
    assert_eq!(
        note(&found, "capture.notSeen"),
        Some("how the server signed, of which the suite names only the kind of key; the end of the handshake")
    );
}

/// A record of DTLS 1.2 that holds no message of a handshake in clear text.
fn dtls_record(kind: u8, epoch: u8, body: &[u8]) -> Vec<u8> {
    let head = [kind, 0xfe, 0xfd, 0, epoch, 0, 0, 0, 0, 0, 9];
    [&head[..], &sized(2, body)].concat()
}

/// An encrypted record of DTLS 1.3 with a number of two bytes and its length.
fn sealed(length: usize) -> Vec<u8> {
    [&[0x2e, 1, 2][..], &sized(2, &vec![0; length])].concat()
}

#[test]
fn a_handshake_of_dtls_is_judged_by_how_it_ends() {
    let server = (SERVER.0, 4_433);
    let whole = |kind: u8, number: u16, message: &[u8]| {
        dtls(kind, number, &message[4..], 0, message.len() - 4)
    };
    // The client asks first, and then the two sides speak in turn.
    let said = |ask: &[u8], steps: &[(bool, Vec<u8>)]| {
        let mut packets = vec![datagram(CLIENT, server, &whole(1, 0, ask))];
        packets.extend(steps.iter().map(|(from_client, data)| {
            if *from_client {
                datagram(CLIENT, server, data)
            } else {
                datagram(server, CLIENT, data)
            }
        }));
        let found = scan("a.pcap", on_ethernet(&packets));
        assert!(!found.partly_read);
        let not_seen = note(&found, "capture.notSeen").map(str::to_string);
        (names(&found).join(", "), not_seen, found.assets.len())
    };
    let (client, server) = (true, false);
    let ask = client_hello(0xfefd, &[29, 23], &[]);
    let hello = server_hello(0xfefd, 0xc030, &[8; 32], &[]);
    let flight = [
        whole(2, 1, &hello),
        whole(12, 2, &curve(29, Some(0x0804))),
        whole(14, 3, &message(14, &[])),
    ]
    .concat();
    let changed = [dtls_record(20, 0, &[1]), dtls_record(22, 1, &[0; 40])].concat();
    let refusal = dtls_record(21, 0, &[2, 40]);
    let again = "the next answer of the server, and so what was agreed on";
    let refused = "a connection: the server refused it, so nothing was agreed on";
    let agreed = "DTLS 1.2: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, x25519";
    let aborted = "DTLS 1.2 handshake that was aborted: TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
    let good = [(server, flight.clone()), (client, changed.clone())];
    let mut finished = good.to_vec();
    finished.push((server, changed.clone()));
    for (number, steps, name, not_seen) in [
        (1, finished, agreed, None),
        (2, good.to_vec(), agreed, Some(NO_END)),
        (
            3,
            vec![(server, flight.clone()), (client, refusal.clone())],
            aborted,
            Some(ABORTED),
        ),
        (
            4,
            vec![(server, [flight, refusal.clone()].concat())],
            aborted,
            Some(ABORTED),
        ),
        (
            5,
            vec![(server, refusal.clone())],
            "DTLS 1.2 asked for in a capture, refused by the server (handshake_failure)",
            Some(refused),
        ),
        // The server only wants to see that the client is there.
        (
            6,
            vec![(server, whole(3, 0, &message(3, &[0xfe, 0xfd, 1, 9])))],
            "DTLS 1.2 asked for in a capture, the server asked the client to start again",
            Some(again),
        ),
    ] {
        let (names, seen, count) = said(&ask, &steps);
        assert_eq!(names, name, "{number}");
        assert_eq!(seen.as_deref(), not_seen, "{number}");
        assert_eq!(count > 1, name == agreed, "{number}");
    }

    // DTLS 1.3 asks for a new start in the same way as TLS 1.3 (RFC 9147,
    // section 5.1), and encrypts what follows the answer.
    let ask = client_hello(0xfefd, &[29, 23], &[0xfefc]);
    let second = whole(1, 1, &ask);
    let retry = whole(2, 0, &retry(0xfefd, 23));
    let share = [&23u16.to_be_bytes()[..], &sized(2, &[9; 65])].concat();
    let extensions = [extension(43, &[0xfe, 0xfc]), extension(51, &share)].concat();
    let answer = |number: u16| {
        let hello = server_hello(0xfefd, 0x1302, &[8; 32], &extensions);
        [whole(2, number, &hello), sealed(900)].concat()
    };
    let agreed = "DTLS 1.3: TLS_AES_256_GCM_SHA384, secp256r1";
    let open = format!("{SEALED}; {NO_END}");
    let without_length = [&[0x2a, 1, 2][..], &[0; 53]].concat();
    for (number, steps, name, not_seen) in [
        (
            7,
            vec![(server, retry.clone())],
            "DTLS 1.3 asked for in a capture, the server asked the client to start again",
            again,
        ),
        (
            8,
            vec![
                (server, retry.clone()),
                (client, second.clone()),
                (server, refusal),
            ],
            "DTLS 1.3 handshake that was aborted: TLS_AES_256_GCM_SHA384",
            ABORTED,
        ),
        (
            9,
            vec![
                (server, retry),
                (client, second),
                (server, answer(1)),
                (client, sealed(53)),
            ],
            agreed,
            SEALED,
        ),
        (
            10,
            vec![(server, answer(0)), (client, without_length)],
            agreed,
            SEALED,
        ),
        (11, vec![(server, answer(0))], agreed, open.as_str()),
        // Three alerts in one datagram are no Finished.
        (
            12,
            vec![(server, answer(0)), (client, sealed(19).repeat(3))],
            agreed,
            open.as_str(),
        ),
    ] {
        let (names, seen, count) = said(&ask, &steps);
        assert_eq!(names, name, "{number}");
        assert_eq!(seen.as_deref(), Some(not_seen), "{number}");
        assert_eq!(count > 1, name == agreed, "{number}");
    }
}

#[test]
fn every_kind_of_network_around_the_packets_is_read() {
    let packets = connection(&hello(), &tls_12());
    let around =
        |front: &[u8]| -> Vec<Vec<u8>> { packets.iter().map(|p| [front, p].concat()).collect() };
    let addresses = [2u8; 12];
    let vlan = [&addresses[..], &[0x81, 0, 0, 5, 8, 0]].concat();
    let two_tags = [&addresses[..], &[0x88, 0xa8, 0, 5, 0x81, 0, 0, 6, 8, 0]].concat();
    let labels = [&addresses[..], &[0x88, 0x47, 0, 1, 0, 64, 0, 2, 1, 64]].concat();
    let dial_in = [&addresses[..], &[0x88, 0x64, 0x11, 0, 0, 1, 0, 80, 0, 0x21]].concat();
    let any = [&[0u8; 14][..], &[8, 0]].concat();
    let any_2 = [&[8u8, 0][..], &[0; 18]].concat();
    for (link, front) in [
        (1u32, vlan),
        (1, two_tags),
        (1, labels),
        (1, dial_in),
        (0, vec![2, 0, 0, 0]),
        (101, vec![]),
        (228, vec![]),
        (113, any),
        (276, any_2),
        (9, vec![0xff, 3, 0, 0x21]),
    ] {
        let found = scan("a.pcap", capture_of(link, &around(&front)));
        assert_eq!(names(&found), [TLS_12], "{link} {front:?}");
    }
    // Wi-Fi with its own frames is not taken apart, and that is said.
    let found = scan("a.pcap", capture_of(105, &packets));
    assert!(found.assets.is_empty() && found.partly_read);

    // IPv6, with options in front of the segment.
    let six: Vec<Vec<u8>> = packets
        .iter()
        .map(|packet| {
            let body = [&[6u8, 0, 1, 4, 0, 0, 0, 0][..], &packet[20..]].concat();
            let from_client = packet[12] == 10;
            let mut out = vec![0x60, 0, 0, 0];
            out.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
            out.extend([0, 64]);
            let (client, server) = ([0xfd; 16], [0x20; 16]);
            let (from, to) = if from_client {
                (client, server)
            } else {
                (server, client)
            };
            out.extend(from);
            out.extend(to);
            out.extend(body);
            out
        })
        .collect();
    let found = scan("a.pcap", capture_of(101, &six));
    assert_eq!(names(&found), [TLS_12]);
    assert!(format!("{:?}", found.assets).contains("server 2020:2020:"));
}

#[test]
fn a_connection_inside_a_tunnel_is_read_and_a_closed_tunnel_is_said() {
    let packets = connection(&hello(), &tls_12());
    let plain = scan("a.pcap", on_ethernet(&packets));
    assert!(!plain.partly_read && names(&plain).len() == 1);
    let (a, b) = ([192, 0, 2, 7], [192, 0, 2, 8]);
    let in_udp = |port: u16, head: &[u8], frame: Vec<u8>| {
        datagram((a, 40_000), (b, port), &[head, &frame].concat())
    };
    let gre = |head: &[u8], inner: &[u8]| ip(47, a, b, &[head, inner].concat());
    let vxlan = |p: &[u8]| in_udp(4789, &[8, 0, 0, 0, 0, 0, 9, 0], ethernet(p));
    type Wrap<'a> = &'a dyn Fn(&[u8]) -> Vec<u8>;
    let open: [(&str, Wrap<'_>); 12] = [
        ("VXLAN", &vxlan),
        ("VXLAN of Linux", &|p| {
            in_udp(8472, &[8, 0, 0, 0, 0, 0, 9, 0], ethernet(p))
        }),
        ("Geneve", &|p| {
            in_udp(6081, &[0, 0, 0x65, 0x58, 0, 0, 9, 0], ethernet(p))
        }),
        ("Geneve with options, and IP", &|p| {
            let head = [1, 0, 8, 0, 0, 0, 9, 0, 1, 2, 3, 0];
            in_udp(6081, &head, p.to_vec())
        }),
        ("GRE", &|p| gre(&[0, 0, 8, 0], p)),
        ("GRE with everything", &|p| {
            let head = [0xb0, 0, 8, 0, 1, 1, 0, 0, 2, 2, 2, 2, 3, 3, 3, 3];
            gre(&head, p)
        }),
        ("GRE with a frame", &|p| {
            gre(&[0, 0, 0x65, 0x58], &ethernet(p))
        }),
        ("PPTP", &|p| {
            let head = [0x30, 0x81, 0x88, 0x0b, 0, 9, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1];
            gre(&head, &[&[0xff, 3, 0, 0x21][..], p].concat())
        }),
        ("PPTP, with one byte for the protocol", &|p| {
            let head = [0x30, 1, 0x88, 0x0b, 0, 9, 0, 1, 0, 0, 0, 1];
            gre(&head, &[&[0x21][..], p].concat())
        }),
        ("IP in IP", &|p| ip(4, a, b, p)),
        ("AH", &|p| {
            let head = [&[4, 4, 0, 0][..], &[0; 20]].concat();
            ip(51, a, b, &[&head, p].concat())
        }),
        ("VXLAN in GRE in IP", &|p| {
            ip(4, a, b, &gre(&[0, 0, 8, 0], &vxlan(p)))
        }),
    ];
    for (what, wrap) in open {
        let wrapped: Vec<Vec<u8>> = packets.iter().map(|p| wrap(p)).collect();
        let found = scan("a.pcap", on_ethernet(&wrapped));
        assert!(!found.partly_read, "{what}");
        for name in names(&plain) {
            assert!(names(&found).contains(&name), "{what}: {:?}", names(&found));
        }
        let kept = |found: &Found| {
            let all = found.assets.iter();
            all.filter(|a| !matches!(a.kind, AssetKind::Protocol(_)))
                .count()
        };
        assert_eq!(kept(&found), kept(&plain), "{what}");
        for cut in 0..60 {
            let short: Vec<Vec<u8>> = wrapped
                .iter()
                .map(|p| p[..cut.min(p.len())].to_vec())
                .collect();
            scan("a.pcap", on_ethernet(&short));
        }
    }
    let closed: [(&str, Wrap<'_>); 7] = [
        ("ERSPAN", &|p| {
            gre(
                &[0x10, 0, 0x88, 0xbe, 0, 0, 0, 1, 0x10, 0, 0, 0, 0, 0, 0, 0],
                p,
            )
        }),
        ("PPTP, encrypted", &|p| {
            let head = [0x30, 1, 0x88, 0x0b, 0, 9, 0, 1, 0, 0, 0, 1, 0, 0xfd];
            gre(&head, p)
        }),
        ("GRE with routes", &|p| gre(&[0x40, 0, 8, 0], p)),
        ("VXLAN in another form", &|p| {
            in_udp(4789, &[0x0c, 0, 0, 1, 0, 0, 9, 0], p.to_vec())
        }),
        ("Geneve that is cut", &|_| {
            in_udp(6081, &[0x3f, 0, 8, 0, 0, 0, 9, 0], vec![1; 9])
        }),
        ("L2TP", &|p| ip(115, a, b, p)),
        ("too many in one another", &|p| {
            (0..5).fold(p.to_vec(), |inner, _| ip(4, a, b, &inner))
        }),
    ];
    for (what, wrap) in closed {
        let wrapped: Vec<Vec<u8>> = packets.iter().map(|p| wrap(p)).collect();
        let found = scan("a.pcap", on_ethernet(&wrapped));
        assert!(found.partly_read && names(&found).is_empty(), "{what}");
    }
    // A frame of MACsec, and the second part of a divided packet.
    let macsec = [&[2u8; 12][..], &[0x88, 0xe5], &[0; 60]].concat();
    assert!(scan("a.pcap", capture_of(1, &[macsec])).partly_read);
    let mut part = segment(true, 1, ACK, &[0; 40]);
    part[7] = 9;
    assert!(scan("a.pcap", on_ethernet(&[part])).partly_read);
    // What has nothing to say is no gap.
    let arp = [&[2u8; 12][..], &[8, 6], &[0; 46]].concat();
    assert!(!scan("a.pcap", capture_of(1, &[arp])).partly_read);
}

fn block(kind: u32, body: &[u8]) -> Vec<u8> {
    let mut body = body.to_vec();
    while !body.len().is_multiple_of(4) {
        body.push(0);
    }
    let length = u32::try_from(body.len() + 12).unwrap().to_be_bytes();
    [&kind.to_be_bytes()[..], &length, &body, &length].concat()
}

#[test]
fn the_newer_form_is_read_and_its_session_secrets_are_a_finding() {
    let mut file = block(
        0x0a0d_0d0a,
        &[&[0x1a, 0x2b, 0x3c, 0x4d, 0, 1, 0, 0][..], &[0xff; 8]].concat(),
    );
    // Two interfaces: raw packets, and Ethernet.
    file.extend(block(1, &[0, 101, 0, 0, 0, 4, 0, 0]));
    file.extend(block(1, &[0, 1, 0, 0, 0, 4, 0, 0]));
    let log = b"CLIENT_RANDOM 0011 do-not-show-this\n";
    let mut secrets = 0x544c_534bu32.to_be_bytes().to_vec();
    secrets.extend(sized(4, log));
    file.extend(block(10, &secrets));
    for (index, packet) in connection(&hello(), &tls_12()).iter().enumerate() {
        // The packets come from the two interfaces in turn.
        let interface = u32::try_from(index % 2).unwrap();
        let packet = if interface == 0 {
            packet.clone()
        } else {
            ethernet(packet)
        };
        let length = u32::try_from(packet.len()).unwrap().to_be_bytes();
        let mut body = interface.to_be_bytes().to_vec();
        body.extend([0; 8]);
        body.extend(length);
        body.extend(length);
        body.extend(packet);
        file.extend(block(6, &body));
    }
    let found = scan("a.pcapng", file.clone());
    assert_eq!(names(&found), [TLS_12]);
    assert!(!found.partly_read);
    let secret = found
        .assets
        .iter()
        .find(|asset| asset.name == "TLS session secrets")
        .unwrap();
    assert_eq!(secret.properties["protection"], "none");
    assert!(!format!("{found:?}").contains("do-not-show-this"));
    // Cut in the middle: what was there is said, and that it was cut.
    file.truncate(file.len() - 30);
    assert!(scan("a.pcapng", file).partly_read);
}

#[test]
fn broken_and_hostile_captures_end_soon() {
    let whole = on_ethernet(&connection(&hello(), &tls_12()));
    for cut in [23, 24, 30, 41, 100, whole.len() - 1] {
        let found = scan("a.pcap", whole[..cut].to_vec());
        assert_eq!(found.partly_read, cut != 24, "{cut}");
    }
    // A packet that says it is larger than anything.
    let mut wrong = whole.clone();
    wrong[32..36].fill(0xff);
    assert!(scan("a.pcap", wrong).partly_read);
    // Only the front of each packet was kept.
    let short: Vec<Vec<u8>> = connection(&hello(), &tls_12())
        .iter()
        .map(|packet| {
            let mut framed = ethernet(packet);
            framed.truncate(96);
            framed
        })
        .collect();
    let found = scan("a.pcap", capture_of(1, &short));
    assert!(protocols(&found)
        .iter()
        .all(|a| a.properties.contains_key("capture.notSeen")));

    let timed = |name: &str, bytes: Vec<u8>| -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes, &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_800_000_000,
        };
        let mut out = Found::new();
        let start = crate::worktime::used();
        read(&mut view, &cx, &mut out).unwrap();
        let took = crate::worktime::used() - start;
        assert!(took.as_secs() < 30, "{name}: {took:?}");
        out
    };
    // Two sides that send one byte each in turn.
    let (client, server) = (hello(), vec![0x16; 60_000]);
    let mut turns = Vec::new();
    for at in 0..60_000u32 {
        let i = at as usize;
        let one = [client.get(i).copied().unwrap_or(0x16)];
        turns.push(ethernet(&segment(true, 1_000 + at, ACK, &one)));
        turns.push(ethernet(&segment(false, 5_000 + at, ACK, &server[i..=i])));
    }
    timed("turns", capture_of(1, &turns));
    // Many connections, each with another agreement.
    let mut many = Vec::new();
    for n in 0..60_000u32 {
        let [_, high, a, b] = n.to_be_bytes();
        let suite = u16::from_be_bytes([a, b]);
        let from = ([10, high, a, b], 50_000);
        let data = record(22, 0x0303, &server_hello(0x0303, suite, &[8; 32], &[]));
        let part = tcp_part(SERVER.1, from.1, 1, ACK, &data);
        many.push(ethernet(&ip(6, SERVER.0, from.0, &part)));
    }
    let found = timed("many", capture_of(1, &many));
    assert!(found.partly_read && protocols(&found).len() <= MOST_TALKS);
    // Segments that all wait for one that never comes.
    let waiting: Vec<Vec<u8>> = (0..50_000u32)
        .map(|n| ethernet(&segment(false, 5_001 + n * 7, ACK, &[0x16; 600])))
        .collect();
    timed("waiting", capture_of(1, &waiting));
}

#[test]
fn a_key_log_is_a_secret_and_a_text_that_names_one_is_not() {
    let random = "ab".repeat(32);
    let secret = "cd".repeat(48);
    let log = format!(
        "# SSL/TLS secrets log file\n\nCLIENT_RANDOM {random} {secret}\r\n\
         EXPORTER_SECRET {random} {secret}\n"
    );
    let found = scan("keys.log", log.into_bytes());
    assert_eq!(found.assets.len(), 1);
    let asset = &found.assets[0];
    assert_eq!(asset.name, "TLS session secrets");
    assert_eq!(asset.properties["protection"], "none");
    assert_eq!(asset.properties["keylog.secrets"], "2");
    assert!(!format!("{found:?}").contains("cdcd"));
    for text in [
        "CLIENT_RANDOM <32 bytes> <48 bytes>\n".to_string(),
        format!("the line CLIENT_RANDOM {random} {secret}\n"),
        format!("CLIENT_RANDOM {random}\n"),
        format!("RSA {random}\n"),
    ] {
        assert!(scan("notes.txt", text.into_bytes())
            .assets
            .iter()
            .all(|asset| asset.name != "TLS session secrets"));
    }
}

/// The same log in its two forms.
fn zeek(path: &str, fields: &[&str], rows: &[&[&str]]) -> [(String, String); 2] {
    let mut columns = format!(
        "#separator \\x09\n#set_separator\t,\n#empty_field\t(empty)\n#unset_field\t-\n#path\t{path}\n\
         #open\t2026-01-01-00-00-00\n#fields\t{}\n#types\t{}\n",
        fields.join("\t"),
        "string\t".repeat(fields.len()).trim_end()
    );
    let mut json = String::new();
    for row in rows {
        columns.push_str(&format!("{}\n", row.join("\t")));
        let cells: Vec<String> = fields
            .iter()
            .zip(*row)
            .filter(|(_, value)| **value != "-")
            .map(|(name, value)| match *value {
                "T" => format!("\"{name}\":true"),
                "F" => format!("\"{name}\":false"),
                number if name.ends_with("_p") => format!("\"{name}\":{number}"),
                text => format!("\"{name}\":\"{text}\""),
            })
            .collect();
        json.push_str(&format!("{{{}}}\n", cells.join(",")));
    }
    columns.push_str("#close\t2026-01-01-01-00-00\n");
    [
        (format!("{path}.log"), columns),
        (format!("{path}.json"), json),
    ]
}

#[test]
fn repair_formats_zeek_reports_a_separate_mac_only_where_used() {
    let fields = [
        "id.resp_h",
        "id.resp_p",
        "version",
        "cipher_alg",
        "mac_alg",
        "kex_alg",
        "host_key_alg",
    ];
    for (cipher, mac) in [
        ("aes256-gcm@openssh.com", false),
        ("chacha20-poly1305@openssh.com", false),
        ("aes256-ctr", true),
    ] {
        let row = [
            "192.0.2.1",
            "22",
            "2",
            cipher,
            "hmac-md5",
            "curve25519-sha256",
            "ssh-rsa",
        ];
        for (name, text) in zeek("ssh", &fields, &[&row]) {
            let found = scan(&name, text.into_bytes());
            assert!(!protocols(&found).is_empty());
            assert_eq!(
                found.assets.iter().any(|a| a.name == "HMAC-MD5"),
                mac,
                "{cipher}"
            );
        }
    }
}

#[test]
fn the_logs_of_zeek_say_what_was_agreed_on() {
    let fields = [
        "ts",
        "id.orig_h",
        "id.orig_p",
        "id.resp_h",
        "id.resp_p",
        "version",
        "cipher",
        "curve",
        "server_name",
        "resumed",
    ];
    let new = [
        "1.5",
        "10.9.8.7",
        "50000",
        "192.0.2.1",
        "443",
        "TLSv13",
        "TLS_AES_128_GCM_SHA256",
        "X25519MLKEM768",
        "secret-name.interop.test",
        "F",
    ];
    let old = [
        "1.6",
        "10.9.8.7",
        "50001",
        "192.0.2.2",
        "8443",
        "TLSv10",
        "TLS_RSA_WITH_RC4_128_SHA",
        "-",
        "-",
        "F",
    ];
    let nothing = [
        "1.7",
        "10.9.8.7",
        "50002",
        "192.0.2.3",
        "443",
        "-",
        "-",
        "-",
        "-",
        "F",
    ];
    for (name, text) in zeek("ssl", &fields, &[&new, &old, &new, &nothing]) {
        let found = scan(&name, text.clone().into_bytes());
        assert!(!found.partly_read, "{name}");
        let mut seen: Vec<(&str, &str)> = protocols(&found)
            .iter()
            .map(|a| {
                (
                    a.name.as_str(),
                    a.occurrences[0].context.as_deref().unwrap(),
                )
            })
            .collect();
        seen.sort_unstable();
        assert_eq!(
            seen,
            [
                (
                    "TLS 1.0, in a log of Zeek: TLS_RSA_WITH_RC4_128_SHA",
                    "server 192.0.2.2, port 8443: 1 connection"
                ),
                (
                    "TLS 1.3, in a log of Zeek: TLS_AES_128_GCM_SHA256, X25519MLKEM768",
                    "server 192.0.2.1, port 443: 2 connections"
                ),
            ],
            "{name}"
        );
        for asset in protocols(&found) {
            assert_eq!(asset.basis, Basis::Reported);
            assert_eq!(asset.properties[FOUND_BY], ZEEK_LOG);
            assert_eq!(crate::plan::evidence(asset), "observed");
            let line = usize::try_from(asset.occurrences[0].line.unwrap()).unwrap();
            assert!(text.lines().nth(line - 1).unwrap().contains("192.0.2."));
        }
    }

    let fields = [
        "id.resp_h",
        "id.resp_p",
        "version",
        "client",
        "server",
        "cipher_alg",
        "mac_alg",
        "kex_alg",
        "host_key_alg",
    ];
    let two = [
        "192.0.2.1",
        "22",
        "2",
        "SSH-2.0-a",
        "SSH-2.0-OpenSSH_7.4 x",
        "3des-cbc",
        "hmac-md5",
        "diffie-hellman-group1-sha1",
        "ssh-rsa",
    ];
    let one = [
        "192.0.2.1",
        "22",
        "1",
        "SSH-1.5-a",
        "SSH-1.99-b",
        "-",
        "-",
        "-",
        "-",
    ];
    for (name, text) in zeek("ssh", &fields, &[&two, &one]) {
        let found = scan(&name, text.into_bytes());
        assert_eq!(
            protocols(&found)
                .iter()
                .map(|a| a.name.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from([
                "SSH 1, in a log of Zeek",
                "SSH 2.0, in a log of Zeek: diffie-hellman-group1-sha1, ssh-rsa, 3des-cbc",
            ]),
            "{name}"
        );
        assert!(format!("{:?}", found.assets).contains("OpenSSH_7.4"));
    }

    let fields = [
        "fingerprint",
        "certificate.key_alg",
        "certificate.sig_alg",
        "certificate.key_type",
        "certificate.key_length",
        "certificate.curve",
    ];
    let weak = [
        "aa",
        "rsaEncryption",
        "sha1WithRSAEncryption",
        "rsa",
        "1024",
        "-",
    ];
    let curve = [
        "bb",
        "id-ecPublicKey",
        "ecdsa-with-SHA256",
        "ecdsa",
        "256",
        "prime256v1",
    ];
    for (name, text) in zeek("x509", &fields, &[&weak, &weak, &curve]) {
        let found = scan(&name, text.into_bytes());
        let mut names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            [
                "ECDSA-P-256",
                "ECDSA-SHA-256",
                "RSA-1024",
                "RSA-PKCS1-1.5-SHA-1"
            ],
            "{name}"
        );
        assert!(format!("{:?}", found.assets).contains("2 certificates"));
    }
    // A log with a line that is none.
    let broken = "{\"id.resp_h\":\"192.0.2.1\",\"id.resp_p\":443,\"version\":\"TLSv12\"\n";
    assert!(scan("ssl.json", broken.as_bytes().to_vec()).partly_read);
}

/// Two scans are compared by the identifiers of their entries, so what these
/// rest on stays as it is written here.
#[test]
fn what_the_identifier_of_a_connection_rests_on_stays_the_same() {
    let name = |text: &str| Some(text.to_string());
    let tls = Talk::Tls {
        datagrams: false,
        version: 0x0303,
        suite: Some(0xc02f),
        group: Some(29),
        modulus: None,
        scheme: Some(0x0804),
        resumed: false,
        whole: true,
    };
    let choice = ike::Choice {
        old: true,
        encryption: Some((7, Some(256))),
        prf: Some(4),
        integrity: None,
        group: Some(14),
        more_groups: vec![35, 36],
        authentication: Some(1),
    };
    for (talk, want) in [
        (tls, "tls|version=771|suite=49199|group=29|scheme=2052"),
        (
            Talk::Tls {
                datagrams: true,
                version: 0xfefd,
                suite: None,
                group: None,
                modulus: Some(1024),
                scheme: None,
                resumed: true,
                whole: false,
            },
            "tls|datagrams|version=65277|modulus=1024|resumed|not whole",
        ),
        (
            Talk::TlsAsked {
                datagrams: false,
                version: 0x0304,
                answer: Some(Answer::Refused(40)),
            },
            "tls asked|version=772|refused=40",
        ),
        (
            Talk::TlsAborted {
                datagrams: false,
                version: 0x0301,
                suite: Some(5),
            },
            "tls aborted|version=769|suite=5",
        ),
        (
            Talk::Ssh {
                agreed: [
                    name("curve25519-sha256"),
                    name("ssh-ed25519"),
                    name("aes256-ctr"),
                    None,
                    None,
                    name("hmac-sha2-256"),
                ],
                old_too: false,
            },
            "ssh|kex=17:curve25519-sha256|host key=11:ssh-ed25519|cipher to server=10:aes256-ctr|\
             mac to client=13:hmac-sha2-256",
        ),
        (
            Talk::SshOther {
                version: "1.5".to_string(),
                one_side: true,
                old_too: true,
            },
            "ssh other|version=3:1.5|one side|old too",
        ),
        (
            Talk::Ike(choice),
            "ike|old|encryption=7|bits=256|prf=4|group=14|another group=35|another group=36|\
             authentication=1",
        ),
        (Talk::WireGuard, "wireguard"),
        (Talk::Quic(1), "quic|version=1"),
        (Talk::Esp, "esp"),
        (Talk::Ah, "ah"),
        (
            Talk::Ticket {
                answer: None,
                ticket: Some(23),
            },
            "ticket|ticket=23",
        ),
    ] {
        assert_eq!(talk.key(), want.replace('|', "\0"), "{talk:?}");
    }
}

/// Different connections have different identifiers: with one for two, what
/// the second says would be lost.
#[test]
fn different_connections_have_different_identifiers() {
    let numbers = [None, Some(1u16), Some(2)];
    let names = [None, Some("a"), Some("a\0mac to server=1:a"), Some("1:a")];
    let mut all: BTreeSet<Talk> = BTreeSet::from([Talk::WireGuard, Talk::Esp, Talk::Ah]);
    for flags in 0..8u8 {
        let flag = |bit: u8| flags & bit != 0;
        for a in numbers {
            for b in numbers {
                for c in numbers {
                    all.insert(Talk::Tls {
                        datagrams: flag(1),
                        version: 1,
                        suite: a,
                        group: b,
                        modulus: a.map(u32::from),
                        scheme: c,
                        resumed: flag(2),
                        whole: flag(4),
                    });
                    all.insert(Talk::Ike(ike::Choice {
                        old: flag(1),
                        encryption: a.map(|cipher| (cipher, b)),
                        prf: c,
                        integrity: b.filter(|_| flag(2)),
                        group: c.filter(|_| flag(4)),
                        more_groups: a.into_iter().chain(c).collect(),
                        authentication: b,
                    }));
                }
                all.insert(Talk::Ticket {
                    answer: a,
                    ticket: b,
                });
            }
            for answer in [
                None,
                Some(Answer::Unread),
                Some(Answer::Again),
                Some(Answer::Refused(0)),
                Some(Answer::Refused(1)),
            ] {
                all.insert(Talk::TlsAsked {
                    datagrams: flag(1),
                    version: a.unwrap_or(0),
                    answer,
                });
            }
            all.insert(Talk::TlsAborted {
                datagrams: flag(1),
                version: 1,
                suite: a,
            });
            all.insert(Talk::Quic(u32::from(a.unwrap_or(0))));
        }
        for first in names {
            for second in names {
                let of = |name: Option<&str>| name.map(str::to_string);
                all.insert(Talk::Ssh {
                    agreed: [
                        of(first),
                        None,
                        of(second),
                        of(first).filter(|_| flag(2)),
                        of(second).filter(|_| flag(4)),
                        None,
                    ],
                    old_too: flag(1),
                });
            }
            all.insert(Talk::SshOther {
                version: first.unwrap_or("").to_string(),
                one_side: flag(1),
                old_too: flag(2),
            });
        }
    }
    let keys: BTreeSet<String> = all.iter().map(Talk::key).collect();
    assert!(all.len() > 500, "{}", all.len());
    assert_eq!(keys.len(), all.len());
}
