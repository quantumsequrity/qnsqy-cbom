use super::*;
use crate::assess::assess;
use crate::model::{AlgorithmSpec, Basis, Family, LibraryAsset, MaterialAsset, MaterialType};
use crate::model::{CertificateAsset, ProtocolAsset, Related};
use crate::plan::{build, libraries, output, pages, Plan, Step};
use crate::readers::program;

/// Settings for TLS with a classical key exchange, of the program given.
fn settings(inv: &mut Inventory, product: &str, at: &str) {
    let mut asset = Asset::algorithm(
        crate::knowledge::names::parse("X25519").unwrap(),
        Basis::Read,
        Occurrence::at(at).line(2),
    );
    let group = asset.bom_ref.clone();
    asset.used_directly = false;
    inv.insert(asset);
    let mut protocol = ProtocolAsset::new(ProtocolType::Tls, Some("1.3"));
    protocol.related = vec![Related::new("keyExchange", &group)];
    inv.insert(
        Asset::new(
            format!("crypto/protocol/tls/{at}"),
            format!("TLS 1.3 settings: {at}"),
            AssetKind::Protocol(Box::new(protocol)),
            Basis::Read,
            Occurrence::at(at).line(3),
        )
        .with("kind", "protocol-settings")
        .with("tls.product", product),
    );
}

/// An entry for a library, with its places and what is said of each.
fn library(
    inv: &mut Inventory,
    id: &str,
    name: &str,
    version: Option<&str>,
    places: &[(&str, &str)],
) {
    let mut asset = Asset::new(
        format!("crypto/library/{id}"),
        format!("{id} ({name})"),
        AssetKind::Library(LibraryAsset {
            library: name.to_string(),
            version: version.map(str::to_string),
        }),
        Basis::Mentioned,
        Occurrence::at("x"),
    )
    .with(program::FOUND_BY, program::PROGRAM);
    asset.occurrences = places
        .iter()
        .map(|(at, says)| Occurrence::at(at).context(*says))
        .collect();
    asset.occurrence_total = places.len() as u64;
    inv.insert(asset);
}

const LINKED: &str = "is linked with it (ELF, x86-64, 64 bits)";
const OWN: &str = "is this library (ELF, x86-64, 64 bits)";
const TEXT: &str = "is built in, by the text \"OpenSSL\" (ELF, x86-64, 64 bits)";

/// OpenSSL in a system: the program is linked with the short names, and the
/// version stands in the file of `libcrypto`.
fn openssl(inv: &mut Inventory, root: &str, program: &str, version: &str) {
    let crypto = format!("{root}usr/lib64/libcrypto.so.{version}");
    let ssl = format!("{root}usr/lib64/libssl.so.{version}");
    let program = format!("{root}{program}");
    library(
        inv,
        "libcrypto.so.3",
        "OpenSSL",
        Some("3"),
        &[(&program, LINKED), (&crypto, OWN), (&ssl, LINKED)],
    );
    library(
        inv,
        "libssl.so.3",
        "OpenSSL",
        Some("3"),
        &[(&program, LINKED), (&ssl, OWN)],
    );
    library(
        inv,
        &format!("openssl-{version}"),
        "OpenSSL",
        Some(version),
        &[(&crypto, TEXT)],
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
        .unwrap_or_else(|| panic!("no step {name}: {:#?}", plan.steps))
}

#[test]
fn a_program_that_is_linked_with_a_new_library_can_do_it() {
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.5.4");
    let plan = plan(inv);
    let step = step(&plan, "TLS 1.3");
    assert_eq!(step.state, State::CanBeDone);
    assert_eq!(
        step.condition.as_deref().unwrap(),
        "usr/sbin/nginx is linked with OpenSSL 3.5.4, which has ML-KEM, ML-DSA and SLH-DSA."
    );
    assert!(step.needs.is_empty() && step.missing.is_empty());
}

#[test]
fn a_program_that_is_linked_with_an_old_library_cannot_and_the_version_is_named() {
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.0.7");
    let plan = plan(inv);
    let step = step(&plan, "TLS 1.3");
    assert_eq!(step.state, State::Blocked);
    assert_eq!(step.needs, ["OpenSSL 3.5"]);
    let text = output::text(&plan);
    assert!(
        text.contains(
            "state: cannot be done now, it needs at least OpenSSL 3.5. usr/sbin/nginx is linked \
             with OpenSSL 3.0.7, which has no post-quantum algorithms as its project delivers it."
        ),
        "{text}"
    );
}

#[test]
fn a_library_that_no_link_leads_to_is_no_answer() {
    // Another program, another system, an example, and a product whose file
    // this tool does not know.
    for (product, at, root, program) in [
        ("nginx", "etc/nginx/nginx.conf", "", "usr/bin/curl"),
        (
            "nginx",
            "one/etc/nginx/nginx.conf",
            "two/",
            "usr/sbin/nginx",
        ),
        (
            "nginx",
            "usr/share/doc/nginx/nginx.conf",
            "",
            "usr/sbin/nginx",
        ),
        ("nginx", "nginx.conf", "", "usr/sbin/nginx"),
        ("Dovecot", "etc/dovecot/ssl.conf", "", "usr/sbin/dovecot"),
    ] {
        for version in ["3.0.7", "3.5.4"] {
            let mut inv = Inventory::new(10);
            settings(&mut inv, product, at);
            openssl(&mut inv, root, program, version);
            let plan = plan(inv);
            let step = step(&plan, "TLS 1.3");
            assert_eq!(step.state, State::NotVerified, "{at} {program}");
            assert!(step.missing[0].contains("which library"), "{step:?}");
            // What the CBOM lists is said, without a link that is not there.
            let words = step.condition.as_deref().unwrap();
            assert!(words.contains(version), "{words}");
            assert!(words.contains("does not say which library"), "{words}");
        }
    }
}

#[test]
fn what_differs_or_is_not_known_is_not_decided() {
    // The file of the library is not in the CBOM: 3 alone is no version.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    library(
        &mut inv,
        "libssl.so.3",
        "OpenSSL",
        Some("3"),
        &[("usr/sbin/nginx", LINKED)],
    );
    let first = plan(inv);
    let one = step(&first, "TLS 1.3");
    assert_eq!(one.state, State::NotVerified);
    assert!(
        one.missing[0].starts_with("the version of OpenSSL that usr/sbin/nginx uses"),
        "{one:?}"
    );
    // Two libraries, one of them without a standing.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.5.4");
    library(
        &mut inv,
        "libgnutls.so.30",
        "GnuTLS",
        Some("30"),
        &[("usr/sbin/nginx", LINKED)],
    );
    let second = plan(inv);
    let two = step(&second, "TLS 1.3");
    assert_eq!(two.state, State::NotVerified);
    assert_eq!(
        two.missing,
        ["from which version GnuTLS has post-quantum algorithms"]
    );
    // The same file name in two folders, one old and one new.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.5.4");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.0.7");
    let third = plan(inv);
    assert_eq!(step(&third, "TLS 1.3").state, State::NotVerified);
}

#[test]
fn the_version_that_a_program_was_compiled_with_is_not_the_one_it_loads() {
    const HOLDS: &str = "holds the text \"OpenSSL 3.0.7\": is built in, or was only there when \
                         the program was compiled (ELF, x86-64, 64 bits)";
    let holds = |inv: &mut Inventory| {
        let nginx = [("usr/sbin/nginx", HOLDS)];
        library(inv, "openssl-3.0.7", "OpenSSL", Some("3.0.7"), &nginx);
    };
    // The library itself tells its version.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.5.4");
    holds(&mut inv);
    let first = plan(inv);
    assert_eq!(step(&first, "TLS 1.3").state, State::CanBeDone);
    let old = step(&first, "openssl-3.0.7");
    assert!(!old.dependents.kinds.contains_key("programs"));
    assert!(old.dependents.not_counted[0].ends_with("compiled with: 1"));
    // The text alone answers nothing.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    holds(&mut inv);
    assert_eq!(step(&plan(inv), "TLS 1.3").state, State::NotVerified);
}

#[test]
fn the_number_of_a_distributor_is_not_taken_for_a_new_version() {
    // libcrypto.so.10 is a file of OpenSSL 1.0.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    library(
        &mut inv,
        "libcrypto.so.10",
        "OpenSSL",
        Some("10"),
        &[("usr/sbin/nginx", LINKED)],
    );
    let software = Software::of(&inv, libraries(&inv));
    assert!(software.all.have.is_empty(), "10 is no version of OpenSSL");
    let plan = plan(inv);
    let step = step(&plan, "TLS 1.3");
    assert_eq!(step.state, State::NotVerified);
    // The number that the project gave is one: 1.1 is older than 3.5.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    library(
        &mut inv,
        "libssl.so.1.1",
        "OpenSSL",
        Some("1.1"),
        &[("usr/sbin/nginx", LINKED)],
    );
    let old = super::super::build(
        &{
            inv.finish();
            assess(&mut inv);
            inv
        },
        "x",
        None,
        None,
    );
    let settings = old.steps.iter().find(|s| s.change == Change::Setting);
    assert_eq!(settings.unwrap().state, State::Blocked);
    let library = old.steps.iter().find(|s| s.change == Change::Library);
    let library = library.unwrap();
    assert_eq!(library.state, State::CanBeDone);
    assert!(library
        .condition
        .as_ref()
        .unwrap()
        .contains("compiled again"));
}

#[test]
fn a_certificate_waits_for_the_program_that_reads_it() {
    let with = |version: &str| {
        let mut inv = Inventory::new(10);
        settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
        openssl(&mut inv, "", "usr/sbin/nginx", version);
        let rsa = Asset::algorithm(
            AlgorithmSpec::new(Family::Rsa).bits(2048),
            Basis::Read,
            Occurrence::at("etc/ssl/a.pem"),
        );
        let reference = rsa.bom_ref.clone();
        inv.insert(rsa);
        let mut public = MaterialAsset::new(MaterialType::PublicKey);
        public.algorithm = Some(reference.clone());
        inv.insert(Asset::new(
            "crypto/public-key/a".to_string(),
            "public key".to_string(),
            AssetKind::Material(Box::new(public)),
            Basis::Read,
            Occurrence::at("etc/ssl/a.pem"),
        ));
        inv.insert(Asset::new(
            "crypto/certificate/a".to_string(),
            "CN=a".to_string(),
            AssetKind::Certificate(Box::new(CertificateAsset {
                subject: Some("CN=a".to_string()),
                signature_algorithm: Some(reference),
                subject_public_key: Some("crypto/public-key/a".to_string()),
                not_after: Some("2034-01-01T00:00:00Z".to_string()),
                ..CertificateAsset::default()
            })),
            Basis::Read,
            Occurrence::at("etc/ssl/a.pem"),
        ));
        let named = inv.asset_mut("crypto/protocol/tls/etc/nginx/nginx.conf");
        if let AssetKind::Protocol(protocol) = &mut named.unwrap().kind {
            protocol
                .related
                .push(Related::new("certificate", "crypto/certificate/a"));
        }
        plan(inv)
    };
    let old = with("3.0.7");
    let certificate = step(&old, "CN=a");
    assert_eq!(certificate.state, State::Blocked);
    assert_eq!(certificate.needs, ["OpenSSL 3.5"]);
    assert_eq!(certificate.dependents.kinds["settings"], 1);
    // A new library is not enough: the issuer and the others decide.
    let new = with("3.5.4");
    let certificate = step(&new, "CN=a");
    assert_eq!(certificate.state, State::NotVerified);
    assert!(certificate.missing[0].contains("issuer"));
}

#[test]
fn a_library_names_the_programs_that_use_it_and_what_is_not_counted() {
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.0.7");
    let before = plan(inv);
    let library = step(&before, "openssl-3.0.7");
    let touched = &library.dependents;
    assert_eq!(touched.kinds["programs"], 1);
    assert_eq!(touched.first["programs"], ["usr/sbin/nginx"]);
    assert_eq!(touched.kinds["libraries"], 1);
    assert_eq!(touched.first["libraries"], ["usr/lib64/libssl.so.3.0.7"]);
    assert_eq!(touched.files, 3);
    assert!(touched
        .not_counted
        .iter()
        .any(|text| text.contains("did not look at running programs")));

    // With the running programs of the same computer.
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/nginx.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.0.7");
    inv.insert(
        Asset::new(
            "crypto/library/loaded/a".to_string(),
            "nginx loaded libcrypto.so.3.0.7 (5 processes)".to_string(),
            AssetKind::Library(LibraryAsset {
                library: "OpenSSL".to_string(),
                version: Some("3.0.7".to_string()),
            }),
            Basis::Read,
            Occurrence::at("/proc/*/maps"),
        )
        .with("running.program", "nginx")
        .with("running.library", "libcrypto.so.3.0.7")
        .with("running.processes", "5")
        .with("running.state", "loaded"),
    );
    let options = &mut inv.scan.options;
    options.insert(seen::RUNNING.to_string(), "true".to_string());
    options.insert(seen::RUNNING_UNREADABLE.to_string(), "3".to_string());
    let after = plan(inv);
    let library = step(&after, "openssl-3.0.7");
    assert_eq!(
        library.dependents.first["running programs"],
        ["nginx (5 processes)"]
    );
    assert!(library
        .dependents
        .not_counted
        .contains(&"running programs that could not be read: 3".to_string()));
    // The program and its file are not counted as two.
    assert_eq!(library.dependents.total(), 2);
    assert!(output::text(&after)
        .contains("2 things, together with it in 3 files, and 1 running program"));
}

#[test]
fn what_is_weak_today_does_not_wait_and_two_open_answers_are_one() {
    let inv = Inventory::new(10);
    let software = Software::of(&inv, libraries(&inv));
    let new = with_new_algorithms(Change::Connection, &[], &[], &software);
    let today = without_new_algorithms(Change::Connection, Stage::Today, &[]);
    let both = today_and_new(today, &new);
    assert_eq!(both.state, State::NotVerified);
    assert_eq!(both.missing.len(), 2);
    let words = both.words();
    assert_eq!(words.matches("not known").count(), 1, "{words}");
    // A setting is changed today, and what is open is the other part.
    let today = without_new_algorithms(Change::Setting, Stage::Today, &[]);
    let both = today_and_new(today, &new);
    assert_eq!(both.state, State::CanBeDone);
    assert!(both.missing.is_empty());
    let words = both.words();
    assert!(
        words.starts_with("can be done now. For the post-quantum part: not known whether"),
        "{words}"
    );
}

#[test]
fn every_form_for_people_says_the_same_and_none_takes_markup_from_a_file() {
    let mut inv = Inventory::new(10);
    settings(&mut inv, "nginx", "etc/nginx/<b>a|b.conf");
    openssl(&mut inv, "", "usr/sbin/nginx", "3.0.7");
    let plan = plan(inv);
    let text = output::text(&plan);
    let markdown = pages::markdown(&plan);
    let html = pages::html(&plan);
    for step in &plan.steps {
        for (_, lines) in output::lines(&plan, step) {
            for line in lines {
                assert!(text.contains(&crate::error::terminal(&line).to_string()));
                assert!(
                    markdown.contains(&crate::output::tables::markdown_text(&line)),
                    "{line}\n{markdown}"
                );
                assert!(html.contains(&crate::output::html::esc(&line)), "{line}");
            }
        }
    }
    assert!(html.starts_with("<!doctype html>") && html.trim_end().ends_with("</html>"));
    assert!(html.contains("default-src 'none'; style-src 'unsafe-inline'"));
    assert!(html.contains("&lt;b&gt;a|b.conf") && !html.contains("<b>a|b"));
    assert!(markdown.contains(r"\<b\>a\|b.conf"));
    for page in [&text, &markdown, &html] {
        assert!(!page.contains('\u{2014}'));
    }
    // The forms for programs hold the answer and what it needs.
    let json = output::json(&plan);
    let settings = json["steps"]
        .as_array()
        .unwrap()
        .iter()
        .find(|step| step["change"] == "setting")
        .unwrap();
    assert_eq!(settings["needs"][0], "OpenSSL 3.5");
    assert_eq!(settings["state"], "blocked");
    assert!(settings["restsOnIt"]["notCounted"][0].is_string());
    assert!(output::csv(&plan).contains("\"OpenSSL 3.5\""));
}
