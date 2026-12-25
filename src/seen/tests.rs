use super::*;
use crate::model::{AlgorithmSpec, LibraryAsset, Occurrence, ProtocolAsset, Related, Relation};

/// An inventory of files, put together as a scan does it.
fn scanned(files: &[(&str, &[u8])]) -> Inventory {
    let limits = crate::limits::Limits::default();
    let cx = crate::readers::Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    let mut inv = Inventory::new(100);
    for (name, content) in files {
        let mut view = crate::fsio::FileView::from_bytes(name, content.to_vec(), &limits);
        let (found, error) = crate::readers::read_file(&mut view, &cx);
        assert!(error.is_none(), "{error:?}");
        inv.absorb(found);
    }
    joined(inv)
}

fn joined(mut inv: Inventory) -> Inventory {
    inv.finish();
    crate::link::link(&mut inv);
    crate::hybrids::add_parts(&mut inv);
    complete(&mut inv);
    crate::assess::assess(&mut inv);
    inv
}

/// The inventory of the CBOM that is written for this one.
fn written_and_read(inv: &Inventory) -> Inventory {
    let options = crate::output::cyclonedx::CdxOptions {
        spec: crate::output::cyclonedx::SpecVersion::V1_7,
        serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
        timestamp: "2026-12-22T00:00:00Z".to_string(),
        tool_sha256: None,
        findings_as_vulnerabilities: true,
    };
    let document = crate::output::cyclonedx::document(inv, &options);
    crate::ingest::read(document, "own.cdx.json", 1_800_000_000, 100)
        .unwrap()
        .inventory
}

/// A file of the samples in the documentation.
fn sample(name: &str) -> Vec<u8> {
    std::fs::read(format!(
        "{}/docs/samples/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

fn thing<'a>(seen: &'a Seen, kind: &str, name: &str) -> &'a Thing {
    seen.things
        .iter()
        .find(|thing| thing.kind == kind && thing.name == name)
        .unwrap_or_else(|| panic!("no {kind} {name} in {:#?}", seen.things))
}

fn has(seen: &Seen, kind: &str, name: &str) -> bool {
    seen.things
        .iter()
        .any(|thing| thing.kind == kind && thing.name == name)
}

const ALLOWED_AND_SEEN: &str = "Allowed by the settings for TLS, and seen in the network capture.";
const ALLOWED_NOT_SEEN: &str = "Allowed by the settings for TLS, not seen in the network capture.";

#[test]
fn what_settings_allow_is_held_against_a_capture() {
    let nginx = sample("server/etc/nginx/nginx.conf");
    let capture = sample("shop.pcap");
    let inv = scanned(&[("nginx.conf", &nginx), ("shop.pcap", &capture)]);
    let found = seen(&inv);
    for (kind, name, says) in [
        ("protocol version", "TLS 1.0", ALLOWED_AND_SEEN),
        ("protocol version", "TLS 1.2", ALLOWED_NOT_SEEN),
        ("protocol version", "TLS 1.3", ALLOWED_AND_SEEN),
        ("algorithm", "X25519MLKEM768", ALLOWED_AND_SEEN),
        ("algorithm", "x25519", ALLOWED_NOT_SEEN),
        ("algorithm", "3DES-168-CBC", ALLOWED_AND_SEEN),
    ] {
        assert_eq!(thing(&found, kind, name).follows, [says], "{name}");
    }
    assert_eq!(
        thing(&found, "protocol version", "TLS 1.0").seen,
        BTreeSet::from([SeenIn::Settings, SeenIn::Network])
    );
    // A signature is encrypted in TLS 1.3, and it is not said of one that it
    // was not seen.
    for thing in &found.things {
        if thing.name.contains("PKCS1") {
            assert!(thing.follows.is_empty(), "{thing:?}");
        }
    }
    // Every entry leads to its thing.
    let names: Vec<&str> = found
        .of("crypto/algorithm/x25519")
        .map(|thing| thing.name.as_str())
        .collect();
    assert_eq!(names, ["x25519"]);
}

#[test]
fn settings_alone_and_a_capture_alone_say_nothing_of_the_other() {
    let nginx = sample("server/etc/nginx/nginx.conf");
    let capture = sample("shop.pcap");
    for inv in [
        scanned(&[("nginx.conf", &nginx)]),
        scanned(&[("shop.pcap", &capture)]),
    ] {
        let found = seen(&inv);
        assert!(found.things.is_empty(), "{:#?}", found.things);
    }
}

#[test]
fn a_default_can_allow_what_no_setting_names() {
    let capture = sample("shop.pcap");
    let only_new = b"server {\n  listen 443 ssl;\n  ssl_protocols TLSv1.3;\n}\n";
    let found = seen(&scanned(&[
        ("a/nginx.conf", only_new),
        ("shop.pcap", &capture),
    ]));
    assert_eq!(
        thing(&found, "protocol version", "TLS 1.0").follows,
        ["Seen in the network capture, and no settings for TLS in this scan allow it."]
    );
    // A second server names no versions: its default may be the one.
    let without = b"server {\n  listen 443 ssl;\n  ssl_ciphers AES128-SHA;\n}\n";
    let found = seen(&scanned(&[
        ("a/nginx.conf", only_new),
        ("b/nginx.conf", without),
        ("shop.pcap", &capture),
    ]));
    assert!(!has(&found, "protocol version", "TLS 1.0"));
}

#[test]
fn a_certificate_in_a_file_and_on_the_wire_is_in_use() {
    let pem = sample("server/etc/ssl/shop.pem");
    let capture = sample("shop.pcap");
    let found = seen(&scanned(&[("shop.pem", &pem), ("shop.pcap", &capture)]));
    let certificate = thing(&found, "certificate", "CN=shop.example");
    assert_eq!(
        certificate.seen,
        BTreeSet::from([SeenIn::Keys, SeenIn::Network])
    );
    assert_eq!(
        certificate.follows,
        ["It lies in a file of this scan, and a server sent it when the capture was made."]
    );
}

#[test]
fn an_algorithm_in_code_and_in_settings_is_one_thing() {
    let code = b"from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305\n\
                 c = ChaCha20Poly1305(key)\n";
    let settings = b"Ciphers chacha20-poly1305@openssh.com\nMACs hmac-sha2-256\n";
    let inv = scanned(&[("a.py", code), ("sshd_config", settings)]);
    let found = seen(&inv);
    let one = thing(&found, "algorithm", "ChaCha20-Poly1305");
    assert_eq!(one.seen, BTreeSet::from([SeenIn::Code, SeenIn::Settings]));
    assert_eq!(words(&one.seen), "program code, settings");
    // Both entries lead to it. Nothing follows from the two alone.
    assert_eq!(
        one.entries,
        [
            "crypto/algorithm/chacha20-poly1305",
            "crypto/code/chacha20-poly1305"
        ]
    );
    assert!(one.follows.is_empty());
    // What stands in one kind of place only has no line.
    assert!(!has(&found, "algorithm", "HMAC-SHA-256"));
}

fn library(inv: &mut Inventory, id: &str, name: &str, places: &[(&str, &str)]) {
    let mut asset = Asset::new(
        format!("crypto/library/{id}"),
        name.to_string(),
        AssetKind::Library(LibraryAsset {
            library: "OpenSSL".to_string(),
            version: None,
        }),
        Basis::Mentioned,
        Occurrence::at("unused"),
    )
    .with(program::FOUND_BY, program::PROGRAM);
    asset.occurrences = places
        .iter()
        .map(|(at, says)| Occurrence::at(at).context(*says))
        .collect();
    asset.occurrence_total = places.len() as u64;
    inv.insert(asset);
}

fn loaded(inv: &mut Inventory, program: &str, file: &str, processes: &str) {
    inv.insert(
        Asset::new(
            format!("crypto/library/loaded/{program}-{file}"),
            format!("{program} loaded {file}"),
            AssetKind::Library(LibraryAsset {
                library: "OpenSSL".to_string(),
                version: Some("3.5.4".to_string()),
            }),
            Basis::Read,
            Occurrence::at("/proc/*/maps").symbol("loaded"),
        )
        .with("running.program", program)
        .with("running.library", file)
        .with("running.processes", processes)
        .with("running.state", "loaded"),
    );
}

fn files(inv: &mut Inventory) {
    // The programs name the short file name, and the file has the long one.
    library(
        inv,
        "libcrypto.so.3",
        "OpenSSL (libcrypto.so.3)",
        &[
            ("usr/lib/libcrypto.so.3.5.4", "is this library"),
            ("usr/sbin/nginx", "is linked with it"),
        ],
    );
    library(
        inv,
        "libssl.so.1.1",
        "OpenSSL (libssl.so.1.1)",
        &[("opt/old", "is linked with it")],
    );
}

#[test]
fn a_library_is_joined_with_the_programs_that_have_loaded_it() {
    let mut inv = Inventory::new(100);
    files(&mut inv);
    loaded(&mut inv, "nginx", "libcrypto.so.3.5.4", "5");
    loaded(&mut inv, "sshd", "libcrypto.so.3.5.4", "1");
    loaded(&mut inv, "other", "libgnutls.so.30", "1");
    inv.scan
        .options
        .insert(RUNNING.to_string(), "true".to_string());
    let mut inv = joined(inv);
    let found = seen(&inv);
    let crypto = thing(&found, "library", "OpenSSL (libcrypto.so.3)");
    assert_eq!(
        crypto.seen,
        BTreeSet::from([SeenIn::Program, SeenIn::Running])
    );
    assert_eq!(
        crypto.follows,
        ["Running programs have loaded a file of this name: nginx (5 processes), sshd."]
    );
    assert_eq!(crypto.entries.len(), 3);
    assert_eq!(
        thing(&found, "library", "OpenSSL (libssl.so.1.1)").follows,
        ["No running program had loaded it when the scan looked."]
    );
    // One that no file of the scan names has a line of its own.
    assert_eq!(
        thing(&found, "library", "libgnutls.so.30").follows,
        ["Running programs have loaded a file of this name: other."]
    );
    // What could not be read is no proof.
    inv.scan
        .options
        .insert(RUNNING_UNREADABLE.to_string(), "7".to_string());
    assert_eq!(
        thing(&seen(&inv), "library", "OpenSSL (libssl.so.1.1)").follows,
        ["No running program that could be read had loaded it when the scan looked; 7 could not \
          be read."]
    );
}

#[test]
fn a_scan_that_did_not_look_at_running_programs_says_nothing_of_them() {
    let mut inv = Inventory::new(100);
    files(&mut inv);
    let found = seen(&joined(inv));
    assert!(found.things.is_empty(), "{:#?}", found.things);
}

/// An algorithm of compiled programs that a library holds.
fn held(used_by_a_program: bool, used_by_a_library: bool) -> Seen {
    let mut inv = Inventory::new(100);
    files(&mut inv);
    let spec = AlgorithmSpec::new(Family::Md5);
    let mut asset = Asset::algorithm(
        spec,
        Basis::Mentioned,
        Occurrence::at("usr/lib/libcrypto.so.3.5.4").symbol("MD5_Init"),
    )
    .with(program::FOUND_BY, program::PROGRAM);
    asset.bom_ref = "crypto/program/md5".to_string();
    asset.used_directly = used_by_a_program;
    inv.insert(asset);
    let mut link = |from: &str, kind| {
        inv.relate(Relation {
            from: from.to_string(),
            kind,
            to: "crypto/program/md5".to_string(),
        });
    };
    link("crypto/library/libcrypto.so.3", RelationKind::Implements);
    if used_by_a_library {
        link("crypto/library/libssl.so.1.1", RelationKind::Uses);
    }
    seen(&joined(inv))
}

#[test]
fn an_algorithm_that_only_a_library_holds_is_told_from_one_in_use() {
    let alone = held(false, false);
    assert_eq!(
        thing(&alone, "algorithm", "MD5").follows,
        ["Only in a library: nothing in this scan was seen to use it."]
    );
    for (program, library) in [(true, false), (false, true), (true, true)] {
        assert!(!has(&held(program, library), "algorithm", "MD5"));
    }
}

#[test]
fn an_entry_of_another_tool_has_no_kind_of_place() {
    let asset = Asset::new(
        "a".to_string(),
        "TLS".to_string(),
        AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Tls, Some("1.2")))),
        Basis::Reported,
        Occurrence::at("x"),
    );
    assert_eq!(kinds(&asset), BTreeSet::new());
    // A word that this tool does not write is not taken for one.
    let odd = asset.with(SEEN_IN, "nowhere, , <b>");
    assert_eq!(kinds(&odd), BTreeSet::new());
}

#[test]
fn an_older_cbom_without_the_list_is_told_by_its_other_marks() {
    let settings = |basis| {
        let mut protocol = ProtocolAsset::new(ProtocolType::Tls, Some("1.2"));
        protocol.related = vec![Related::new("keyExchange", "crypto/algorithm/x25519")];
        Asset::new(
            "a".to_string(),
            "TLS".to_string(),
            AssetKind::Protocol(Box::new(protocol)),
            basis,
            Occurrence::at("nginx.conf"),
        )
    };
    let one = |asset: &Asset| kinds(asset).into_iter().collect::<Vec<_>>();
    assert_eq!(one(&settings(Basis::Read)), [SeenIn::Settings]);
    assert_eq!(one(&settings(Basis::Mentioned)), [SeenIn::Text]);
    let capture = settings(Basis::Read).with(capture::FOUND_BY, capture::CAPTURE);
    assert_eq!(one(&capture), [SeenIn::Network]);
    // An algorithm does not say where it stands: nothing is made up.
    let algorithm = Asset::algorithm(
        AlgorithmSpec::new(Family::Md5),
        Basis::Read,
        Occurrence::at("x"),
    );
    assert_eq!(kinds(&algorithm), BTreeSet::new());
}

#[test]
fn the_kinds_of_places_come_back_from_the_cbom() {
    let nginx = sample("server/etc/nginx/nginx.conf");
    let capture = sample("shop.pcap");
    let inv = scanned(&[("nginx.conf", &nginx), ("shop.pcap", &capture)]);
    let mut again = written_and_read(&inv);
    crate::assess::assess(&mut again);
    assert_eq!(seen(&again), seen(&inv));
    // Also what follows from the running programs, and that some could not be
    // read.
    let mut inv = Inventory::new(100);
    files(&mut inv);
    loaded(&mut inv, "nginx", "libcrypto.so.3.5.4", "5");
    for (name, value) in [(RUNNING, "true"), (RUNNING_UNREADABLE, "7")] {
        inv.scan.options.insert(name.to_string(), value.to_string());
    }
    let inv = joined(inv);
    let mut again = written_and_read(&inv);
    crate::assess::assess(&mut again);
    let found = seen(&again);
    assert_eq!(found, seen(&inv));
    assert!(found.things[1].follows[0].ends_with("7 could not be read."));
}

#[test]
fn many_entries_take_no_time_that_is_felt() {
    let mut inv = Inventory::new(10);
    for number in 0..20_000 {
        library(
            &mut inv,
            &format!("lib{number}.so"),
            &format!("Library {number}"),
            &[("bin/a", "is linked with it"), ("lib/b", "is this library")],
        );
        loaded(
            &mut inv,
            &format!("p{number}"),
            &format!("lib{number}.so"),
            "2",
        );
    }
    inv.scan
        .options
        .insert(RUNNING.to_string(), "true".to_string());
    inv.finish();
    let before = crate::worktime::used();
    let found = seen(&inv);
    assert_eq!(found.things.len(), 20_000);
    let took = crate::worktime::used().saturating_sub(before);
    assert!(took < std::time::Duration::from_secs(10), "{took:?}");
}
