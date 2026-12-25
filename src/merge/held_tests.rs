use super::*;
use crate::merge::{extended, merge, MergeOptions};
use crate::validate::{self, Schema};

const BC: &str = "pkg:maven/org.bouncycastle/bcprov-jdk18on@1.78";
const NPM: &str = "pkg:npm/%40noble/hashes@1.4.0";

fn options() -> MergeOptions {
    MergeOptions {
        timestamp: "2026-02-02T00:00:00Z".to_string(),
        drop_signature: false,
    }
}

fn library(id: &str, name: &str, purl: &str) -> Value {
    json!({
        "type": "library", "bom-ref": id, "name": name, "purl": purl,
        "properties": [
            { "name": "qnsqy-cbom:managed", "value": "true" },
            { "name": "qnsqy-cbom:library", "value": name },
            { "name": "qnsqy-cbom:package.name", "value": name }
        ],
        "evidence": { "occurrences": [{ "location": "pom.xml", "line": 12 }] }
    })
}

/// A CBOM with two libraries that package files name, one of them with an
/// algorithm and a finding, and a program that uses the other one.
fn cbom() -> Value {
    json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "components": [
            library("crypto/library/bc", "Bouncy Castle", BC),
            library("crypto/library/noble", "noble-hashes", NPM),
            {
                "type": "cryptographic-asset", "bom-ref": "crypto/algorithm/md5", "name": "MD5",
                "cryptoProperties": {
                    "assetType": "algorithm",
                    "algorithmProperties": { "primitive": "hash" }
                },
                "properties": [{ "name": "qnsqy-cbom:managed", "value": "true" }]
            }
        ],
        "dependencies": [
            { "ref": "crypto/library/bc", "provides": ["crypto/algorithm/md5"] },
            { "ref": "crypto/algorithm/md5", "dependsOn": ["crypto/library/noble"] }
        ],
        "vulnerabilities": [{
            "id": "library/old", "source": { "name": "qnsqy-cbom" },
            "affects": [{ "ref": "crypto/library/bc" }]
        }]
    })
}

fn parts() -> CryptoParts {
    CryptoParts::from_document(&cbom(), "test").unwrap()
}

/// An SBOM that has the one library as Maven writes it, and the other one
/// inside another component.
fn sbom() -> Value {
    json!({
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79",
        "metadata": { "component": { "type": "application", "bom-ref": "app", "name": "app" } },
        "components": [
            {
                "type": "library", "bom-ref": "theirs-bc", "group": "org.bouncycastle",
                "name": "bcprov-jdk18on", "version": "1.78", "purl": format!("{BC}?type=jar"),
                "licenses": [{ "license": { "name": "Bouncy Castle Licence" } }]
            },
            {
                "type": "library", "bom-ref": "wallet", "name": "wallet", "version": "2.0.0",
                "purl": "pkg:npm/wallet@2.0.0",
                "components": [{
                    "type": "library", "bom-ref": "theirs-noble", "name": "hashes",
                    "version": "1.4.0", "purl": "pkg:npm/@noble/hashes@1.4.0",
                    "properties": [{ "name": "cdx:npm:package:path", "value": "node_modules/x" }],
                    "evidence": { "identity": [{ "field": "purl", "confidence": 1 }] }
                }]
            }
        ],
        "dependencies": [
            { "ref": "app", "dependsOn": ["theirs-bc", "wallet"] },
            { "ref": "theirs-bc", "dependsOn": [] }
        ]
    })
}

fn joined(sbom: Value) -> Value {
    merge(sbom, &parts(), &options(), "sbom.json").unwrap()
}

fn links_of<'a>(doc: &'a Value, from: &str) -> Vec<&'a Value> {
    let list = doc["dependencies"].as_array().unwrap();
    list.iter().filter(|entry| entry["ref"] == from).collect()
}

#[test]
fn a_library_that_the_sbom_has_is_not_listed_twice() {
    let merged = joined(sbom());
    let components = merged["components"].as_array().unwrap();
    let names: Vec<_> = components.iter().map(|c| c["name"].as_str()).collect();
    assert_eq!(names, [Some("bcprov-jdk18on"), Some("wallet"), Some("MD5")]);
    assert_eq!(extended(&merged), 2);

    // Everything that the SBOM says of it stands, and what the scan knows.
    let theirs = &components[0];
    for (name, value) in sbom()["components"][0].as_object().unwrap() {
        assert_eq!(&theirs[name], value, "{name}");
    }
    assert!(parts::is_own_library(theirs));
    assert!(!parts::is_added(theirs));
    assert_eq!(parts::property(theirs, EXTENDED), Some(WITH_EVIDENCE));
    assert_eq!(theirs["evidence"]["occurrences"][0]["line"], 12);
    // Its own properties and evidence come first and stay.
    let inside = &components[1]["components"][0];
    assert_eq!(inside["properties"][0]["name"], "cdx:npm:package:path");
    assert_eq!(inside["evidence"]["identity"][0]["field"], "purl");
    assert_eq!(parts::property(inside, EXTENDED), Some(WITH_PLACES));

    // Links and findings point at the components of the SBOM. How the program
    // depends on them, the SBOM has said.
    assert_eq!(
        links_of(&merged, "app"),
        [&json!({ "ref": "app", "dependsOn": ["theirs-bc", "wallet"] })]
    );
    assert_eq!(
        links_of(&merged, "theirs-bc"),
        [&json!({ "ref": "theirs-bc", "dependsOn": [], "provides": ["crypto/algorithm/md5"] })]
    );
    assert_eq!(
        links_of(&merged, "crypto/algorithm/md5"),
        [&json!({ "ref": "crypto/algorithm/md5", "dependsOn": ["theirs-noble"] })]
    );
    assert_eq!(
        merged["vulnerabilities"][0]["affects"][0]["ref"],
        "theirs-bc"
    );
    assert!(!merged.to_string().contains("crypto/library/"));
    assert!(validate::errors(&merged, Schema::CycloneDx16)
        .unwrap()
        .is_empty());

    // Who reads the merged document finds the libraries again.
    let again = CryptoParts::from_document(&merged, "test").unwrap();
    assert_eq!(again.components.len(), 3);
}

#[test]
fn merging_again_changes_nothing_and_without_the_library_it_is_as_before() {
    let once = joined(sbom());
    let mut twice = joined(once.clone());
    twice["version"] = once["version"].clone();
    assert_eq!(twice, once);

    // The next scan does not find the libraries any more.
    let mut later = cbom();
    later["components"].as_array_mut().unwrap().drain(..2);
    later["dependencies"] = json!([]);
    later["vulnerabilities"] = json!([]);
    let later = CryptoParts::from_document(&later, "test").unwrap();
    let merged = merge(once, &later, &options(), "sbom.json").unwrap();
    assert_eq!(merged["components"][0], sbom()["components"][0]);
    assert_eq!(merged["components"][1], sbom()["components"][1]);
    assert_eq!(merged["components"].as_array().unwrap().len(), 3);
    assert_eq!(merged["vulnerabilities"], json!([]));
    assert_eq!(
        links_of(&merged, "theirs-bc"),
        [&json!({ "ref": "theirs-bc", "dependsOn": [], "provides": [] })]
    );
    assert_eq!(extended(&merged), 0);
}

#[test]
fn what_is_another_package_or_must_not_change_stays_beside_it() {
    let change = |name: &str, value: Value| {
        let mut sbom = sbom();
        sbom["components"][0][name] = value;
        sbom
    };
    for (why, sbom) in [
        (
            "another version",
            change(
                "purl",
                json!("pkg:maven/org.bouncycastle/bcprov-jdk18on@1.77"),
            ),
        ),
        (
            "no version",
            change("purl", json!("pkg:maven/org.bouncycastle/bcprov-jdk18on")),
        ),
        (
            "the source code",
            change("purl", json!(format!("{BC}?classifier=sources&type=jar"))),
        ),
        (
            "from elsewhere",
            change("purl", json!(format!("{BC}?repository_url=repo.example"))),
        ),
        ("not a library", change("type", json!("file"))),
        (
            "an asset of its own",
            change(
                "properties",
                json!([{ "name": "qnsqy-cbom:managed", "value": "true" }]),
            ),
        ),
        (
            "signed",
            change(
                "signature",
                json!({ "algorithm": "ES256", "value": "AAAA" }),
            ),
        ),
    ] {
        let before = sbom["components"][0].clone();
        let merged = joined(sbom);
        let components = merged["components"].as_array().unwrap();
        assert_eq!(components[0], before, "{why}");
        assert_eq!(components.len(), 4, "{why}");
        assert_eq!(extended(&merged), 1, "{why}");
    }
}

#[test]
fn package_urls_are_compared_by_the_package() {
    let same = |a: &str, b: &str| package_of(a).is_some() && package_of(a) == package_of(b);
    for (a, b) in [
        ("pkg:npm/%40scope/a@1.0.0", "pkg:npm/@scope/a@1.0.0"),
        ("pkg:pypi/PyNaCl@1.5.0", "pkg:pypi/pynacl@1.5.0"),
        ("pkg:pypi/argon2_cffi@23.1.0", "pkg:pypi/argon2-cffi@23.1.0"),
        ("pkg:pypi/a._-b@1.0", "pkg:pypi/a-b@1.0"),
        ("pkg:pypi/A--b__c@1.0", "pkg:pypi/a.b.c@1.0"),
        (
            "pkg:golang/github.com/ProtonMail/go-crypto@v1.0.0?type=module",
            "pkg:golang/github.com/protonmail/go-crypto@v1.0.0",
        ),
        (
            "pkg:golang/golang.org/x/crypto@v0.17.0?goos=linux&goarch=amd64&type=module",
            "pkg:golang/golang.org/x/crypto@v0.17.0",
        ),
        ("pkg:maven/g/a@1%2B2?type=jar", "pkg:maven/g/a@1+2"),
        (
            "pkg://nuget/NSec.Cryptography@24.4.0",
            "pkg:nuget/nsec.cryptography@24.4.0",
        ),
    ] {
        assert!(same(a, b), "{a} {b}");
    }
    for (a, b) in [
        ("pkg:npm/a@1.0.0", "pkg:npm/a@1.0.1"),
        ("pkg:npm/a@1.0.0", "pkg:npm/A@1.0.0"),
        ("pkg:npm/a@1.0.0", "pkg:cargo/a@1.0.0"),
        ("pkg:maven/g/a@1", "pkg:maven/g/a@1?classifier=tests"),
        ("pkg:golang/g/a@1", "pkg:golang/g/a@1#cmd"),
        ("pkg:pypi/a@1.0", "pkg:pypi/a@1-0"),
        ("pkg:pypi/ab@1.0", "pkg:pypi/a-b@1.0"),
        ("pkg:npm/a_b@1.0.0", "pkg:npm/a-b@1.0.0"),
    ] {
        assert!(!same(a, b), "{a} {b}");
    }
    // Broken escapes and other addresses end without harm.
    for odd in [
        "pkg:",
        "pkg:npm/%",
        "pkg:npm/%4",
        "pkg:npm/%zz@1",
        "pkg:npm/é%é@1",
    ] {
        assert!(package_of(odd).is_some(), "{odd}");
    }
    assert_eq!(package_of("https://example.org/a@1"), None);
    assert_eq!(package_of(""), None);
}

fn spdx_sbom() -> Value {
    json!({
        "spdxVersion": "SPDX-2.3", "dataLicense": "CC0-1.0", "SPDXID": "SPDXRef-DOCUMENT",
        "name": "app", "documentNamespace": "https://example.org/app-1",
        "creationInfo": { "created": "2025-06-01T10:00:00Z", "creators": ["Tool: some-generator-1.0"] },
        "packages": [
            { "SPDXID": "SPDXRef-app", "name": "app", "downloadLocation": "NOASSERTION" },
            {
                "SPDXID": "SPDXRef-bc", "name": "bcprov-jdk18on", "versionInfo": "1.78",
                "downloadLocation": "NOASSERTION",
                "externalRefs": [
                    { "referenceCategory": "SECURITY", "referenceType": "cpe23Type",
                      "referenceLocator": "cpe:2.3:a:bouncycastle:bc:1.78:*:*:*:*:*:*:*" },
                    { "referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl",
                      "referenceLocator": format!("{BC}?type=jar") }
                ]
            }
        ],
        "relationships": [
            { "spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
              "relatedSpdxElement": "SPDXRef-app" },
            { "spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON",
              "relatedSpdxElement": "SPDXRef-bc" }
        ]
    })
}

#[test]
fn a_package_of_spdx_gets_what_is_known_of_it_as_annotations() {
    let merged = joined(spdx_sbom());
    let packages = merged["packages"].as_array().unwrap();
    // The program, their library, the other library and the algorithm.
    assert_eq!(packages.len(), 4);
    assert_eq!(extended(&merged), 1);
    let theirs = &packages[1];
    for (name, value) in spdx_sbom()["packages"][1].as_object().unwrap() {
        assert_eq!(&theirs[name], value, "{name}");
    }
    let part = part_in(&theirs["annotations"][0]).unwrap();
    assert_eq!(part["name"], "Bouncy Castle");
    assert_eq!(parts::property(&part, EXTENDED), Some(PROPERTIES));
    assert!(!parts::is_added(&part));
    let implements = |r: &&Value| r["comment"] == "implements";
    let links = merged["relationships"].as_array().unwrap();
    let provided: Vec<_> = links.iter().filter(implements).collect();
    assert_eq!(provided.len(), 1);
    assert_eq!(provided[0]["spdxElementId"], "SPDXRef-bc");
    assert!(validate::errors(&merged, Schema::Spdx23)
        .unwrap()
        .is_empty());

    assert_eq!(joined(merged.clone()), merged);

    let mut later = cbom();
    later["components"].as_array_mut().unwrap().drain(..2);
    later["dependencies"] = json!([]);
    let later = CryptoParts::from_document(&later, "test").unwrap();
    let after = merge(merged, &later, &options(), "sbom.json").unwrap();
    assert_eq!(after["packages"][1], spdx_sbom()["packages"][1]);
    assert_eq!(after["packages"].as_array().unwrap().len(), 3);
    let links = after["relationships"].as_array().unwrap();
    assert_eq!(links.iter().filter(implements).count(), 0);
}
