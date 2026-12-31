use super::output;
use super::*;
use crate::assess::assess;
use crate::model::{
    AlgorithmSpec, CertificateAsset, LibraryAsset, MaterialAsset, Occurrence, ProtocolAsset,
    ProtocolType, Related,
};
use serde_json::json;

fn algorithm(inv: &mut Inventory, spec: AlgorithmSpec, at: &str) -> String {
    let asset = Asset::algorithm(spec, Basis::Read, Occurrence::at(at).line(1));
    let reference = asset.bom_ref.clone();
    inv.insert(asset);
    reference
}

/// A key pair and a certificate for it, signed by the issuer with the name
/// given.
fn certificate(inv: &mut Inventory, name: &str, issuer: &str, ca: bool, until: &str) {
    let rsa = algorithm(
        inv,
        AlgorithmSpec::new(Family::Rsa).bits(2048),
        &format!("{name}.crt"),
    );
    let mut public = MaterialAsset::new(MaterialType::PublicKey);
    public.algorithm = Some(rsa.clone());
    inv.insert(Asset::new(
        format!("crypto/public-key/{name}"),
        format!("{name} public key"),
        AssetKind::Material(Box::new(public)),
        Basis::Read,
        Occurrence::at(&format!("{name}.crt")).line(1),
    ));
    let mut private = MaterialAsset::new(MaterialType::PrivateKey);
    private.algorithm = Some(rsa.clone());
    private.related = vec![Related::new(
        "publicKey",
        &format!("crypto/public-key/{name}"),
    )];
    inv.insert(Asset::new(
        format!("crypto/private-key/{name}"),
        format!("{name} private key"),
        AssetKind::Material(Box::new(private)),
        Basis::Read,
        Occurrence::at(&format!("{name}.key")).line(1),
    ));
    let body = CertificateAsset {
        subject: Some(format!("CN={name}")),
        issuer: Some(format!("CN={issuer}")),
        not_before: Some("2026-01-01T00:00:00Z".to_string()),
        not_after: Some(until.to_string()),
        signature_algorithm: Some(rsa),
        subject_public_key: Some(format!("crypto/public-key/{name}")),
        ..CertificateAsset::default()
    };
    inv.insert(
        Asset::new(
            format!("crypto/certificate/{name}"),
            format!("CN={name}"),
            AssetKind::Certificate(Box::new(body)),
            Basis::Read,
            Occurrence::at(&format!("{name}.crt")).line(1),
        )
        .with("x509.ca", ca.to_string())
        .with("x509.subjectNameSha256", format!("hash of {name}"))
        .with(ISSUER_NAME_SHA256, format!("hash of {issuer}")),
    );
}

fn library(inv: &mut Inventory, name: &str, version: Option<&str>) {
    inv.insert(
        Asset::new(
            format!("crypto/library/{name}-{}", version.unwrap_or("x")),
            format!("{name} {}", version.unwrap_or("")),
            AssetKind::Library(LibraryAsset {
                library: name.to_string(),
                version: version.map(str::to_string),
            }),
            Basis::Mentioned,
            Occurrence::at("bin/server"),
        )
        .with(program::FOUND_BY, program::PROGRAM),
    );
}

fn tls(inv: &mut Inventory, version: &str, group: AlgorithmSpec, at: &str) {
    let group = algorithm(inv, group, at);
    let mut protocol = ProtocolAsset::new(ProtocolType::Tls, Some(version));
    protocol.related = vec![Related::new("keyExchange", &group)];
    inv.insert(
        Asset::new(
            format!("crypto/protocol/tls/{version}-{at}"),
            format!("TLS {version} settings: nginx, {at}"),
            AssetKind::Protocol(Box::new(protocol)),
            Basis::Read,
            Occurrence::at(at).line(3),
        )
        .with("kind", "protocol-settings")
        .with("tls.context", "server, line 1"),
    );
}

fn plan(mut inv: Inventory) -> Plan {
    inv.finish();
    assess(&mut inv);
    build(&inv, "test.json", None, None)
}

fn step<'a>(plan: &'a Plan, name: &str) -> &'a Step {
    plan.steps
        .iter()
        .find(|step| step.name.contains(name))
        .unwrap_or_else(|| {
            panic!(
                "no step {name}: {:?}",
                plan.steps.iter().map(|s| &s.name).collect::<Vec<_>>()
            )
        })
}

#[test]
fn removed_software_neither_requires_nor_blocks_a_step_but_keys_still_count() {
    let mut inv = Inventory::new(10);
    let removed = Occurrence::at("low/app.py").context("removed by layer 2 of image 1");
    inv.insert(
        Asset::algorithm(
            crate::knowledge::names::parse("MD5").unwrap(),
            Basis::Read,
            removed.clone(),
        )
        .with(code::FOUND_BY, code::CALL),
    );
    for version in ["1.1.1k", "3.5.1"] {
        library(&mut inv, "OpenSSL", Some(version));
        inv.asset_mut(&format!("crypto/library/OpenSSL-{version}"))
            .unwrap()
            .occurrences[0] = removed.clone();
    }
    tls(
        &mut inv,
        "1.3",
        crate::knowledge::names::parse("X25519").unwrap(),
        "etc/nginx.conf",
    );
    let libs = libraries(&inv);
    assert!(libs.have.is_empty() && libs.lack.is_empty());
    let first = plan(inv);
    assert_eq!(first.steps.len(), 1);
    assert_eq!(first.steps[0].change, Change::Setting);
    assert_ne!(first.steps[0].state, State::Blocked);
    let mut inv = Inventory::new(10);
    certificate(&mut inv, "leaf", "root", false, "2030-01-01T00:00:00Z");
    inv.asset_mut("crypto/private-key/leaf")
        .unwrap()
        .occurrences[0] = removed;
    assert_eq!(step(&plan(inv), "leaf private key").change, Change::Key);
}

#[test]
fn a_future_certificate_only_calls_for_checking_the_date() {
    use crate::model::CertState;
    let mut inv = Inventory::new(10);
    for (name, state) in [
        ("future", CertState::PreActivation),
        ("expired", CertState::Deactivated),
    ] {
        let cert = CertificateAsset {
            subject: Some(name.into()),
            states: vec![(state, None)],
            ..Default::default()
        };
        inv.insert(Asset::new(
            format!("cert/{name}"),
            name.into(),
            AssetKind::Certificate(Box::new(cert)),
            Basis::Read,
            Occurrence::at("test.crt"),
        ));
    }
    let plan = plan(inv);
    assert_eq!(step(&plan, "future").stage, Stage::LookInto);
    assert_eq!(step(&plan, "expired").stage, Stage::Today);
    let rendered = output::json(&plan);
    let how = rendered["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == "future")
        .unwrap()["how"]
        .as_str()
        .unwrap();
    assert!(how.contains("date") && !how.contains("new key"));
}

#[test]
fn the_ssh_condition_distinguishes_availability_and_default() {
    let ssh = Asset::new(
        "ssh".into(),
        "SSH".into(),
        AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Ssh, None))),
        Basis::Read,
        Occurrence::at("config"),
    );
    let inv = Inventory::new(10);
    let software = Software::of(&inv, libraries(&inv));
    let now = now::with_new_algorithms(Change::Setting, &[&ssh], &[], &software);
    assert_eq!(now.state, State::NotVerified);
    assert!(now.missing[0].contains("OpenSSH"));
    let text = now.condition.unwrap();
    assert!(text.contains("9.9") && text.contains("default from 10.0"));
}

#[test]
fn an_issuer_comes_before_what_it_signed_and_a_key_names_what_rests_on_it() {
    let mut inv = Inventory::new(10);
    certificate(&mut inv, "root", "root", true, "2034-01-01T00:00:00Z");
    certificate(&mut inv, "middle", "root", true, "2034-01-01T00:00:00Z");
    certificate(&mut inv, "leaf", "middle", false, "2034-01-01T00:00:00Z");
    let plan = plan(inv);
    let (root, middle, leaf) = (
        step(&plan, "CN=root"),
        step(&plan, "CN=middle"),
        step(&plan, "CN=leaf"),
    );
    assert_eq!(root.stage, Stage::Anchors);
    assert_eq!(leaf.stage, Stage::Signatures);
    assert!(root.number < middle.number && middle.number < leaf.number);
    for (cert, issuer, label) in [(middle, root, "middle"), (leaf, middle, "leaf")] {
        let mut required = BTreeSet::from([issuer.number]);
        for key in &plan.steps {
            if key.change == Change::Key && key.name.contains(label) && key.number < cert.number {
                required.insert(key.number);
            }
        }
        assert_eq!(cert.after, required.into_iter().collect::<Vec<_>>());
    }
    assert!(leaf.after.contains(&step(&plan, "leaf private key").number));
    assert_eq!(root.change, Change::Anchor);
    assert_eq!(leaf.change, Change::Certificate);
    // The root vouches for the middle one, and by way of it for the leaf.
    assert_eq!(root.dependents.kinds["certificates"], 2);
    assert_eq!(leaf.dependents.total(), 0);
    // The key of the root: its own certificate and all below it.
    let key = step(&plan, "root private key");
    assert_eq!(key.dependents.kinds["certificates"], 3);
    assert_eq!(key.dependents.files, 4);
    assert_eq!(key.change, Change::Key);
    // Everything rests on RSA-2048.
    let rsa = &plan.impact[0];
    assert!(rsa.algorithm.starts_with("RSA"), "{}", rsa.algorithm);
    assert_eq!(rsa.dependents.kinds["certificates"], 3);
    assert_eq!(rsa.dependents.kinds["keys"], 6);
    assert_eq!(rsa.dependents.files, 6);
}

#[test]
fn a_library_without_post_quantum_algorithms_comes_first_and_blocks() {
    let x25519 = || crate::knowledge::names::parse("X25519").unwrap();
    let mut inv = Inventory::new(10);
    tls(&mut inv, "1.3", x25519(), "etc/nginx.conf");
    library(&mut inv, "OpenSSL", Some("3.0.7"));
    let old = plan(inv);
    let update = step(&old, "OpenSSL 3.0.7");
    let settings = step(&old, "TLS 1.3 settings");
    assert_eq!(update.stage, Stage::Secrecy);
    assert_eq!(update.reasons[0].0, LIBRARY_TOO_OLD);
    assert!(update.advice[0].contains("OpenSSL 3.5 or later"));
    assert_eq!(update.change, Change::Library);
    assert!(update.number < settings.number);
    assert!(settings.secrecy);
    assert!(settings.condition.as_ref().unwrap().contains("3.0.7"));
    // That it is the only library of the CBOM does not make it the one that
    // the program of these settings uses. Where a link says so, it blocks:
    // see the tests of `now`.
    assert_eq!(settings.state, State::NotVerified);

    // A version that has them blocks nothing, and is no step.
    let mut inv = Inventory::new(10);
    tls(&mut inv, "1.3", x25519(), "etc/nginx.conf");
    library(&mut inv, "OpenSSL", Some("3.5.1"));
    library(&mut inv, "OpenSSL", Some("3.0.7"));
    let new = plan(inv);
    assert!(!new.steps.iter().any(|s| s.name.contains("3.5.1")));
    let settings = step(&new, "TLS 1.3 settings");
    assert_eq!(settings.state, State::NotVerified);
    assert!(settings.condition.as_ref().unwrap().contains("3.5.1"));

    // A version that is not known, and a library that nothing is known about,
    // are not judged.
    let mut inv = Inventory::new(10);
    tls(&mut inv, "1.3", x25519(), "etc/nginx.conf");
    library(&mut inv, "OpenSSL", Some("3"));
    library(&mut inv, "LibreSSL", Some("3.9.2"));
    let open = plan(inv);
    assert_eq!(open.steps.len(), 1);
    assert_eq!(open.steps[0].state, State::NotVerified);

    // Without anything that needs them, an old library is no step.
    let mut inv = Inventory::new(10);
    library(&mut inv, "OpenSSL", Some("3.0.7"));
    assert!(plan(inv).steps.is_empty());
}

#[test]
fn the_settings_of_one_block_are_one_step() {
    let x25519 = || crate::knowledge::names::parse("X25519").unwrap();
    let mut inv = Inventory::new(10);
    tls(&mut inv, "1.2", x25519(), "etc/nginx.conf");
    tls(&mut inv, "1.3", x25519(), "etc/nginx.conf");
    tls(&mut inv, "1.3", x25519(), "etc/other.conf");
    let plan = plan(inv);
    assert_eq!(plan.steps.len(), 2);
    let both = step(&plan, "etc/nginx.conf");
    assert_eq!(
        both.name,
        "TLS 1.2, TLS 1.3 settings: nginx, etc/nginx.conf"
    );
    assert_eq!(both.assets.len(), 2);
    assert_eq!(both.places, ["etc/nginx.conf:3"]);
    assert_eq!(both.evidence, "configured");
}

#[test]
fn what_is_broken_today_waits_for_nothing() {
    let mut inv = Inventory::new(10);
    certificate(&mut inv, "root", "root", true, "2034-01-01T00:00:00Z");
    algorithm(
        &mut inv,
        AlgorithmSpec::new(Family::Dh).bits(1024),
        "dhparam.pem",
    );
    let plan = plan(inv);
    let weak = step(&plan, "1024");
    assert_eq!((weak.number, weak.stage), (1, Stage::Today));
    assert_eq!(weak.state, State::CanBeDone);
    assert!(weak.secrecy, "Diffie-Hellman agrees on keys");
    assert_eq!(weak.change, Change::Named);
}

/// A certificate that a quantum computer cannot forge is not counted among
/// those that are still valid when there may be one.
#[test]
fn a_post_quantum_certificate_is_not_counted_as_past_the_horizon() {
    let past = |signature: AlgorithmSpec| {
        let mut inv = Inventory::new(10);
        let reference = algorithm(&mut inv, signature, "a.crt");
        let mut public = MaterialAsset::new(MaterialType::PublicKey);
        public.algorithm = Some(reference.clone());
        inv.insert(Asset::new(
            "crypto/public-key/a".to_string(),
            "a public key".to_string(),
            AssetKind::Material(Box::new(public)),
            Basis::Read,
            Occurrence::at("a.crt").line(1),
        ));
        inv.insert(Asset::new(
            "crypto/certificate/a".to_string(),
            "CN=a".to_string(),
            AssetKind::Certificate(Box::new(CertificateAsset {
                subject: Some("CN=a".to_string()),
                issuer: Some("CN=a".to_string()),
                not_before: Some("2026-01-01T00:00:00Z".to_string()),
                not_after: Some("2045-01-01T00:00:00Z".to_string()),
                signature_algorithm: Some(reference),
                subject_public_key: Some("crypto/public-key/a".to_string()),
                ..CertificateAsset::default()
            })),
            Basis::Read,
            Occurrence::at("a.crt").line(1),
        ));
        inv.finish();
        assess(&mut inv);
        let scenario = Scenario {
            start: 2026,
            data_years: 5,
            migration_years: 5,
            horizon: 2035,
            horizon_chosen: true,
        };
        build(&inv, "x", None, Some(scenario)).certificates_past_horizon
    };
    assert_eq!(past(AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87")), 0);
    assert_eq!(past(AlgorithmSpec::new(Family::Rsa).bits(3072)), 1);
    assert_eq!(past(AlgorithmSpec::new(Family::Unknown)), 1);
}

#[test]
fn the_scenario_is_a_sum_and_says_so() {
    let scenario = |data, migration, horizon| Scenario {
        start: 2026,
        data_years: data,
        migration_years: migration,
        horizon,
        horizon_chosen: true,
    };
    for ((data, migration, horizon), (until, exposed, finished)) in [
        ((10, 5, 2035), (2041, 6, 2025)),
        ((3, 4, 2035), (2033, 0, 2032)),
        ((5, 4, 2035), (2035, 0, 2030)),
        ((5, 5, 2035), (2036, 1, 2030)),
        ((0, 0, 2030), (2026, 0, 2030)),
        ((200, 200, 2000), (2426, 426, 1800)),
    ] {
        let s = scenario(data, migration, horizon);
        assert_eq!(s.secret_until(), until);
        assert_eq!(s.years_exposed(), exposed);
        assert_eq!(s.finished_by(), finished);
    }
    let mut inv = Inventory::new(10);
    certificate(&mut inv, "long", "long", true, "2040-01-01T00:00:00Z");
    certificate(&mut inv, "short", "long", false, "2027-01-01T00:00:00Z");
    inv.finish();
    assess(&mut inv);
    let words = |s: Scenario| {
        let plan = build(&inv, "x", None, Some(s));
        assert_eq!(plan.certificates_past_horizon, 1);
        output::text(&plan)
    };
    let late = words(scenario(10, 5, 2035));
    assert!(late.contains("6 years too long"));
    assert!(late.contains("already exposed"));
    assert!(late.contains("1 certificate is still valid in 2035 or later"));
    assert!(late.contains("not a prediction"));
    assert!(!late.contains("IR 8547 no longer allows RSA"));
    let in_time = words(scenario(5, 5, 2035));
    assert!(in_time.contains("has to be finished by 2030"));
    let exact = words(scenario(4, 5, 2035));
    assert!(exact.contains("in the same year as the horizon"));
    assert!(!exact.contains("before 2035"));
    let mut own = scenario(3, 4, 2035);
    own.horizon_chosen = false;
    let holds = words(own);
    assert!(holds.contains("that is before 2035"));
    assert!(holds.contains("a date of policy, not a forecast"));
}

#[test]
fn the_coverage_is_read_from_the_document_and_never_made_up() {
    let property = |name: &str, value: &str| json!({ "name": name, "value": value });
    let document = json!({ "metadata": { "properties": [
        property("qnsqy-cbom:scan.filesExamined", "120"),
        property("qnsqy-cbom:scan.filesWithAssets", "7"),
        property("qnsqy-cbom:scan.partlyRead", "2"),
        property("qnsqy-cbom:scan.unreadable", "3"),
        property("qnsqy-cbom:scan.notOpened.7z", "1"),
        property("qnsqy-cbom:scan.notOpened.rar", "4"),
        property("qnsqy-cbom:scan.codeNotRead.Haskell", "9"),
        property("qnsqy-cbom:scan.limitReached", "files"),
        property("qnsqy-cbom:scan.specialFilesSkipped", "6"),
        property("other:scan.filesExamined", "5000"),
    ] } });
    let coverage = Coverage::of_document(&document).unwrap();
    assert_eq!((coverage.examined, coverage.not_opened), (120, 5));
    assert!(coverage.has_gaps());
    let words = output::coverage_words(Some(&coverage));
    for part in [
        "120 files looked at",
        "read only in part: 2",
        "not readable: 3",
        "archives that are not opened: 5",
        "program code in languages that are not read: 9",
        "limits reached: files",
        "pipes, sockets and devices, which are not opened: 6",
    ] {
        assert!(words.contains(part), "{part}: {words}");
    }
    let whole = json!({ "metadata": { "properties": [
        property("qnsqy-cbom:scan.filesExamined", "1"),
        property("qnsqy-cbom:scan.filesWithAssets", "1"),
    ] } });
    let coverage = Coverage::of_document(&whole).unwrap();
    assert!(!coverage.has_gaps());
    // So is what an option left out.
    let mut option = whole.clone();
    let list = option["metadata"]["properties"].as_array_mut().unwrap();
    list.push(property("qnsqy-cbom:scan.option.archives", "true"));
    list.push(property("qnsqy-cbom:scan.option.code", "false"));
    let option = Coverage::of_document(&option).unwrap();
    assert!(option.has_gaps());
    assert_eq!(
        output::coverage_words(Some(&option)),
        "1 file looked at, something found in 1. Left out because an option says so: program code \
         (--no-code)."
    );
    // One device alone is a gap: nobody looked into it.
    let mut device = whole.clone();
    let list = device["metadata"]["properties"].as_array_mut().unwrap();
    list.push(property("qnsqy-cbom:scan.specialFilesSkipped", "1"));
    assert!(Coverage::of_document(&device).unwrap().has_gaps());
    let words = output::coverage_words(Some(&coverage));
    assert!(words.starts_with("1 file looked at") && words.contains("no proof"));
    for none in [json!({}), json!({ "metadata": { "properties": [] } })] {
        assert_eq!(Coverage::of_document(&none), None);
    }
    assert!(output::coverage_words(None).contains("does not say how much"));
}

#[test]
fn names_from_a_document_cannot_break_the_output() {
    let mut inv = Inventory::new(10);
    let evil = "x\n\u{1b}[31m\u{202e}\r,\"=cmd()\"";
    inv.insert(
        Asset::new(
            "crypto/protocol/tls/evil".to_string(),
            evil.to_string(),
            AssetKind::Protocol(Box::new(ProtocolAsset::new(ProtocolType::Tls, Some("1.0")))),
            Basis::Read,
            Occurrence::at(evil).line(1),
        )
        .with("protocol.weakVersion", evil)
        .with("tls.context", evil),
    );
    let plan = plan(inv);
    assert_eq!(plan.steps.len(), 1);
    let text = output::text(&plan);
    assert!(!text.contains(['\u{1b}', '\u{202e}', '\r']), "{text}");
    assert!(!text.contains("x\n"));
    // One heading and one row, however many lines the name has.
    let csv = output::csv(&plan);
    let mut quoted = false;
    let rows = csv
        .chars()
        .filter(|c| {
            if *c == '"' {
                quoted = !quoted;
            }
            *c == '\n' && !quoted
        })
        .count();
    assert_eq!(rows, 2, "{csv}");
    let mut starts = plan.clone();
    starts.steps[0].name = "=1+1".to_string();
    assert!(output::csv(&starts).contains("\"'=1+1\""));
    assert_eq!(output::json(&plan)["steps"][0]["name"], evil);
}

#[test]
fn a_long_chain_ends_soon_and_says_at_least() {
    // Every certificate is signed by the one before it.
    let mut inv = Inventory::new(2);
    let many = 25_000;
    for n in 0..many {
        let issuer = if n == 0 { 0 } else { n - 1 };
        certificate(
            &mut inv,
            &format!("c{n}"),
            &format!("c{issuer}"),
            true,
            "2034-01-01T00:00:00Z",
        );
    }
    inv.finish();
    assess(&mut inv);
    let start = crate::worktime::used();
    let plan = build(&inv, "x", None, None);
    let took = crate::worktime::used() - start;
    assert!(took.as_secs() < 60, "{took:?}");
    // The first ones are counted in full, and where the limit is reached that
    // is said.
    let counted = plan.steps.iter().filter(|step| !step.dependents.cut);
    assert!(counted.count() > 100);
    assert!(plan.steps.iter().any(|step| step.dependents.cut));
    let last = plan.impact.first().unwrap();
    assert!(last.dependents.cut);
    assert!(output::text(&plan).contains("not counted: too much"));
}

#[test]
fn only_the_first_sentence_of_a_reason_is_shown() {
    let step = |message: &str| {
        let mut inv = Inventory::new(1);
        algorithm(
            &mut inv,
            AlgorithmSpec::new(Family::Dh).bits(1024),
            "dh.pem",
        );
        let mut plan = plan(inv);
        plan.steps[0].reasons = vec![("x", message.to_string())];
        output::text(&plan)
    };
    assert!(step("TLS 1.0 is on. Turn it off.").contains("why:   TLS 1.0 is on.\n"));
    assert!(step("By SP 800-131A Rev. 2 it is out").contains("Rev. 2 it is out\n"));
    assert!(step("No end here").contains("why:   No end here\n"));
}

#[test]
fn what_runs_and_what_could_run_have_their_own_words() {
    let library = |state: &str| {
        let kind = AssetKind::Library(LibraryAsset {
            library: "OpenSSL".to_string(),
            version: None,
        });
        let place = Occurrence::at("maps").line(1);
        Asset::new(
            "crypto/library/a".into(),
            "a".into(),
            kind,
            Basis::Read,
            place,
        )
        .with("running.state", state)
    };
    assert_eq!(evidence(&library("loaded")), "loaded");
    assert_eq!(evidence(&library("available")), "offered");
    assert!(library("available").is_offered() && !library("loaded").is_offered());
    // A key of a key service is changed in that service.
    let text = b"{\"KeyMetadata\":{\"KeyId\":\"filler\",\"KeySpec\":\"RSA_2048\",\"KeyUsage\":\"SIGN_VERIFY\",\"KeyManager\":\"CUSTOMER\"}}";
    let limits = crate::limits::Limits::default();
    let mut view = crate::fsio::FileView::from_bytes("keys.json", text.to_vec(), &limits);
    let cx = crate::readers::Ctx {
        limits: &limits,
        now_unix: 1_800_000_000,
    };
    let (found, _) = crate::readers::read_file(&mut view, &cx);
    let key = found
        .assets
        .iter()
        .find(|asset| asset.properties.contains_key("key.provider"))
        .expect("the key of the list");
    assert_eq!(change_of(key), Change::ServiceKey);
}

/// The hash of a signature that nobody relies on is said for the record. It is
/// no work, and no post-quantum algorithm either.
#[test]
fn what_is_said_for_the_record_is_no_step() {
    for (said_by, steps) in [("signature", 0), ("identifiers", 1)] {
        let mut inv = Inventory::new(10);
        let mut spec = AlgorithmSpec::new(Family::Rsa).bits(2048);
        spec.rsa_scheme = Some(crate::model::RsaScheme::Pkcs1v15Signature);
        spec.digest = Some(crate::model::HashAlg::Sha1);
        let signature = algorithm(&mut inv, spec, "root.crt");
        certificate(&mut inv, "root", "root", true, "2028-01-01T00:00:00Z");
        let body = CertificateAsset {
            subject: Some("CN=old root".to_string()),
            issuer: Some("CN=old root".to_string()),
            signature_algorithm: Some(signature),
            ..CertificateAsset::default()
        };
        inv.insert(
            Asset::new(
                "crypto/certificate/old-root".to_string(),
                "CN=old root".to_string(),
                AssetKind::Certificate(Box::new(body)),
                Basis::Read,
                Occurrence::at("old-root.crt").line(1),
            )
            .with("x509.ca", "true".to_string())
            .with("x509.selfIssued", "true".to_string())
            .with("x509.selfSigned", "true".to_string())
            .with("x509.selfSignedBy", said_by.to_string()),
        );
        let made = plan(inv);
        let today = made.steps.iter().filter(|step| {
            step.stage == Stage::Today && step.assets.iter().any(|id| id.ends_with("old-root"))
        });
        assert_eq!(today.count(), steps, "{said_by}");
        assert_eq!(made.post_quantum, 0, "{said_by}");
    }
}

#[test]
fn the_end_of_a_hash_function_is_a_stage_of_its_own() {
    let mut inv = Inventory::new(10);
    for name in ["HMAC-SHA-1", "PBKDF2-SHA-1", "SHA-224", "HMAC-SHA-256"] {
        let spec = crate::knowledge::names::parse(name).unwrap();
        inv.insert(Asset::algorithm(
            spec,
            Basis::Read,
            Occurrence::at("app.conf"),
        ));
    }
    let made = plan(inv);
    let steps: Vec<(&str, Stage)> = made
        .steps
        .iter()
        .map(|step| (step.name.as_str(), step.stage))
        .collect();
    assert_eq!(steps.len(), 3, "{steps:?}");
    assert!(steps.iter().all(|(_, stage)| *stage == Stage::Hashes));
    assert_eq!(Stage::Hashes.id(), "hash-functions");
    assert!(Stage::Hashes.title().contains("2030"));
}

/// Nobody relies on the signature of a root certificate on itself. Over SHA-1
/// it is said for the record, and the year of the key gives the place.
#[test]
fn a_root_certificate_over_sha1_has_the_place_of_its_key() {
    let mut inv = Inventory::new(10);
    for (name, key, signature) in [
        ("old", "RSA-2048", "RSA-PKCS1-1.5-SHA-1-2048"),
        ("new", "EC-P-256", "ECDSA-P-256-SHA-256"),
    ] {
        let mut read = |name: &str| {
            let spec = crate::knowledge::names::parse(name).unwrap();
            algorithm(&mut inv, spec, "roots.pem")
        };
        let body = CertificateAsset {
            subject: Some(format!("CN={name}")),
            issuer: Some(format!("CN={name}")),
            signature_algorithm: Some(read(signature)),
            subject_public_key: Some(read(key)),
            ..CertificateAsset::default()
        };
        inv.insert(
            Asset::new(
                format!("crypto/certificate/{name}"),
                format!("CN={name}"),
                AssetKind::Certificate(Box::new(body)),
                Basis::Read,
                Occurrence::at("roots.pem").line(1),
            )
            .with("x509.ca", "true".to_string())
            .with("x509.selfIssued", "true".to_string())
            .with("x509.selfSigned", "true".to_string())
            .with("x509.selfSignedBy", "signature".to_string()),
        );
    }
    let made = plan(inv);
    let (old, new) = (step(&made, "CN=old"), step(&made, "CN=new"));
    assert_eq!((old.stage, new.stage), (Stage::Anchors, Stage::Anchors));
    assert!(new.number < old.number);
}

/// Within a stage the year in which NIST ends an algorithm decides, and what
/// it disallows today goes before every year.
#[test]
fn what_nist_ends_first_comes_first_in_its_stage() {
    let mut inv = Inventory::new(20);
    for (name, places) in [
        ("RSA-PSS-SHA-256-3072", 5),
        ("ECDSA-P-384", 4),
        ("ECDSA-sect409k1", 3),
        ("ECDSA-P-256", 2),
        ("Ed25519", 1),
        ("ECDH-P-384", 4),
        ("ECDH-sect409k1", 3),
        ("x25519", 2),
        ("ECDH-P-256", 2),
        ("FFDH-SRP", 1),
    ] {
        let spec = crate::knowledge::names::parse(name).unwrap();
        for at in 0..places {
            algorithm(&mut inv, spec.clone(), &format!("{at}"));
        }
    }
    let made = plan(inv);
    let steps: Vec<(&str, Stage)> = made
        .steps
        .iter()
        .map(|step| (step.name.as_str(), step.stage))
        .collect();
    assert_eq!(
        steps,
        [
            // Not allowed today, where X25519 on its own belongs too, after
            // 2027, and after 2032: of these the one that is deprecated today,
            // then the others as before.
            ("x25519", Stage::Secrecy),
            ("FFDH-SRP", Stage::Secrecy),
            ("ECDH-P-256", Stage::Secrecy),
            ("ECDH-sect409k1", Stage::Secrecy),
            ("ECDH-P-384", Stage::Secrecy),
            ("ECDSA-P-256", Stage::Signatures),
            ("Ed25519", Stage::Signatures),
            ("ECDSA-sect409k1", Stage::Signatures),
            ("RSA-PSS-SHA-256-3072", Stage::Signatures),
            ("ECDSA-P-384", Stage::Signatures),
        ]
    );
}

#[test]
fn what_nist_deprecates_today_comes_first_in_its_stage() {
    let mut inv = Inventory::new(10);
    for (name, at) in [
        // More places than the curve has.
        ("ECDSA-P-384", "a"),
        ("ECDSA-P-384", "b"),
        ("ECDSA-P-256", "c"),
        ("FFDHE-modp3072", "d"),
        ("FFDHE-modp3072", "e"),
        ("ECDH-P-256", "f"),
        ("MD5", "g"),
    ] {
        algorithm(&mut inv, crate::knowledge::names::parse(name).unwrap(), at);
    }
    let made = plan(inv);
    let steps: Vec<(&str, Stage)> = made
        .steps
        .iter()
        .map(|step| (step.name.as_str(), step.stage))
        .collect();
    assert_eq!(
        steps,
        [
            ("MD5", Stage::Today),
            ("ECDH-P-256", Stage::Secrecy),
            ("FFDHE-modp3072", Stage::Secrecy),
            ("ECDSA-P-256", Stage::Signatures),
            ("ECDSA-P-384", Stage::Signatures),
        ]
    );
}

/// What has no year in the table of NIST stands where it belongs: X25519 and
/// X448 on their own first, what can be a curve that ends first or is to be
/// left as early after those that are known to end, and a size or a group that
/// was not read with RSA, which ends last.
#[test]
fn what_has_no_year_has_its_place_too() {
    let mut inv = Inventory::new(20);
    for (name, places) in [
        ("FFDHE-modp4096", 5),
        ("ECDHE-P-384", 5),
        ("DHE", 4),
        ("ECDHE", 3),
        ("ECDHE-secp256k1", 2),
        ("ECDHE-P-256", 1),
        ("x448", 1),
        ("RSA", 5),
        ("ECDSA-P-384-SHA-384", 5),
        ("ECDSA-secp256k1-SHA-256", 3),
        ("ECDSA-P-256-SHA-256", 1),
    ] {
        let spec = crate::knowledge::names::parse(name).unwrap();
        for at in 0..places {
            algorithm(&mut inv, spec.clone(), &format!("{at}"));
        }
    }
    let made = plan(inv);
    let of = |stage: Stage| -> Vec<&str> {
        made.steps
            .iter()
            .filter(|step| step.stage == stage)
            .map(|step| step.name.as_str())
            .collect()
    };
    assert_eq!(
        of(Stage::Secrecy),
        [
            "x448",
            "ECDHE-P-256",
            "ECDHE",
            "ECDHE-secp256k1",
            "ECDHE-P-384",
            "FFDHE-modp4096",
            "FFDHE",
        ]
    );
    let signatures = of(Stage::Signatures);
    let at = |name: &str| signatures.iter().position(|step| *step == name);
    assert!(at("ECDSA-P-256-SHA-256") < at("ECDSA-P-384-SHA-384"));
    assert!(at("ECDSA-secp256k1-SHA-256") < at("ECDSA-P-384-SHA-384"));
    assert!(at("ECDSA-P-256-SHA-256") < at("RSA"), "{signatures:?}");
}

/// What is weak today does not wait for a year: there the worst comes first,
/// whatever NIST says of the others.
#[test]
fn what_is_weak_today_goes_by_how_bad_it_is() {
    let mut inv = Inventory::new(10);
    for name in ["DSA-2048", "HMAC-SHA-1", "RC4", "MD5"] {
        let spec = crate::knowledge::names::parse(name).unwrap();
        algorithm(&mut inv, spec, name);
    }
    let made = plan(inv);
    let today: Vec<Severity> = made
        .steps
        .iter()
        .filter(|step| step.stage == Stage::Today)
        .map(|step| step.severity)
        .collect();
    assert!(today.len() > 1, "{today:?}");
    assert!(today.windows(2).all(|two| two[0] >= two[1]), "{today:?}");
}
