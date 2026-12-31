//! The program as a user runs it: commands, files and exit codes.
//!
//! The files scanned here are written by the tests from filler bytes. None
//! is a real key.

#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::{Command, Output};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_qnsqy-cbom"))
        .args(args)
        .env_remove("SOURCE_DATE_EPOCH")
        .output()
        .expect("the program starts")
}

fn code(output: &Output) -> i32 {
    output.status.code().expect("an exit code")
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn json(path: &Path) -> Value {
    serde_json::from_slice(&fs::read(path).unwrap()).unwrap()
}

/// A folder with a weak setting, a clear symmetric key and an RSA key in a
/// JSON Web Key.
fn tree(root: &Path) {
    fs::create_dir_all(root.join("etc")).unwrap();
    fs::write(
        root.join("etc/nginx.conf"),
        "server {\n    ssl_protocols TLSv1 TLSv1.3;\n    ssl_ecdh_curve X25519;\n}\n",
    )
    .unwrap();
    // A symmetric key of filler bytes in a JSON Web Key.
    fs::write(
        root.join("key.jwk"),
        format!(
            "{{\"kty\":\"oct\",\"alg\":\"HS256\",\"k\":\"{}\"}}\n",
            secret()
        ),
    )
    .unwrap();
    // An OpenSSH public key line: the algorithm name and 32 filler bytes.
    let mut blob = Vec::new();
    for part in [&b"ssh-ed25519"[..], &[0x41u8; 32]] {
        blob.extend_from_slice(&u32::try_from(part.len()).unwrap().to_be_bytes());
        blob.extend_from_slice(part);
    }
    fs::write(
        root.join("id.pub"),
        format!("ssh-ed25519 {} filler\n", STANDARD.encode(&blob)),
    )
    .unwrap();
}

/// The secret of the test tree, as it stands in the file. No output may
/// hold it.
fn secret() -> String {
    URL_SAFE_NO_PAD.encode([0x5Au8; 32])
}

const TIME: &str = "2026-01-01T00:00:00Z";

#[test]
fn a_scan_writes_a_cbom_that_meets_its_schema_and_holds_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let out = dir.path().join("out.cbom.json");
    let result = run(&[
        "scan",
        root.to_str().unwrap(),
        "--output",
        out.to_str().unwrap(),
        "--timestamp",
        TIME,
    ]);
    assert_eq!(code(&result), 0, "{}", text(&result.stderr));
    let doc = json(&out);
    assert_eq!(doc["bomFormat"], "CycloneDX");
    assert_eq!(doc["specVersion"], "1.7");
    assert_eq!(doc["metadata"]["timestamp"], TIME);
    let names: Vec<&str> = doc["components"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert!(
        names.contains(&"TLS 1.0 settings: nginx, nginx.conf"),
        "{names:?}"
    );
    assert!(names.contains(&"256-bit secret key"));
    assert!(names.contains(&"Ed25519 public key"));
    // Places are relative to the folder scanned.
    let whole = fs::read_to_string(&out).unwrap();
    assert!(whole.contains("\"location\": \"etc/nginx.conf\""));
    assert!(!whole.contains(&secret()), "the key is in the output");
    let checked = run(&["validate", out.to_str().unwrap()]);
    assert_eq!(code(&checked), 0, "{}", text(&checked.stdout));
    assert!(text(&checked.stdout).contains("valid CycloneDX 1.7"));
    // The same scan again gives the same bytes.
    let again = dir.path().join("again.cbom.json");
    run(&[
        "scan",
        root.to_str().unwrap(),
        "--output",
        again.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    assert_eq!(fs::read(&out).unwrap(), fs::read(&again).unwrap());
}

#[test]
fn exit_codes_tell_findings_usage_and_refusals_apart() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let root_text = root.to_str().unwrap();
    // A finding at or above the threshold: 1.
    let failing = run(&["scan", root_text, "--fail-on", "high", "--quiet"]);
    assert_eq!(code(&failing), 1);
    assert!(text(&failing.stdout).contains("Broken or weak today"));
    // Nothing reaches "critical": 0.
    assert_eq!(
        code(&run(&[
            "scan",
            root_text,
            "--fail-on",
            "critical",
            "--quiet"
        ])),
        0
    );
    // Wrong usage: 2.
    assert_eq!(code(&run(&["scan"])), 2);
    assert_eq!(code(&run(&["scan", root_text, "--fail-on", "loud"])), 2);
    assert_eq!(code(&run(&["scan", root_text, "--format", "yaml"])), 2);
    // A path that does not exist, and an output that would be replaced: 5.
    assert_eq!(
        code(&run(&[
            "scan",
            dir.path().join("missing").to_str().unwrap()
        ])),
        5
    );
    let out = dir.path().join("out.json");
    fs::write(&out, "keep me").unwrap();
    let refused = run(&["scan", root_text, "--output", out.to_str().unwrap()]);
    assert_eq!(code(&refused), 5);
    assert_eq!(fs::read_to_string(&out).unwrap(), "keep me");
    assert_eq!(
        code(&run(&[
            "scan",
            root_text,
            "--output",
            out.to_str().unwrap(),
            "--force",
            "--quiet"
        ])),
        0
    );
    // A document that does not meet its schema: 4.
    let bad = dir.path().join("bad.json");
    fs::write(
        &bad,
        "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.6\",\"version\":\"one\"}",
    )
    .unwrap();
    assert_eq!(code(&run(&["validate", bad.to_str().unwrap()])), 4);
    // Something was left out: 3, and only with `--strict`. A finding at or
    // above the threshold comes first.
    assert_eq!(code(&run(&["scan", root_text, "--strict", "--quiet"])), 0);
    fs::write(root.join("old.7z"), b"7z\xBC\xAF\x27\x1Cfiller").unwrap();
    assert_eq!(code(&run(&["scan", root_text, "--quiet"])), 0);
    let strict = ["scan", root_text, "--strict", "--quiet", "--fail-on"];
    assert_eq!(code(&run(&strict[..4])), 3);
    assert_eq!(code(&run(&[&strict[..], &["critical"][..]].concat())), 3);
    assert_eq!(code(&run(&[&strict[..], &["high"][..]].concat())), 1);
    assert_eq!(code(&run(&["--version"])), 0);
    let rules = run(&["rules"]);
    assert_eq!(code(&rules), 0);
    let rules = text(&rules.stdout);
    for part in ["cnsa-2.0", "cnsa-1.0", "the older list"] {
        assert!(rules.contains(part), "{part}: {rules}");
    }
}

#[test]
fn every_output_format_is_written_and_the_machine_readable_ones_validate() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let result = run(&[
        "scan",
        root.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
        "--vulnerabilities",
        "--output",
        &p("a.cdx.json"),
        "--write",
        &format!("cyclonedx-1.6={}", p("a16.json")),
        "--write",
        &format!("spdx={}", p("a.spdx.json")),
        "--write",
        &format!("spdx-3.0.1={}", p("a.spdx-3.0.1.jsonld")),
        "--write",
        &format!("sarif={}", p("a.sarif")),
        "--write",
        &format!("markdown={}", p("a.md")),
        "--write",
        &format!("csv={}", p("a.csv")),
        "--write",
        &format!("text={}", p("a.txt")),
    ]);
    assert_eq!(code(&result), 0, "{}", text(&result.stderr));
    for (file, kind) in [
        ("a.cdx.json", "CycloneDX 1.7"),
        ("a16.json", "CycloneDX 1.6"),
        ("a.spdx.json", "SPDX 2.3"),
        ("a.spdx-3.0.1.jsonld", "SPDX 3.0.1"),
        ("a.sarif", "SARIF 2.1.0"),
    ] {
        let checked = run(&["validate", &p(file)]);
        assert_eq!(code(&checked), 0, "{file}: {}", text(&checked.stdout));
        assert!(text(&checked.stdout).contains(kind), "{file}");
    }
    assert!(json(Path::new(&p("a.cdx.json")))["vulnerabilities"].is_array());
    assert!(fs::read_to_string(p("a.md"))
        .unwrap()
        .starts_with("# Cryptography inventory"));
    assert!(fs::read_to_string(p("a.csv"))
        .unwrap()
        .starts_with("\"kind\",\"name\",\"basis\""));
    assert!(fs::read_to_string(p("a.txt"))
        .unwrap()
        .contains("Assets found"));
    for file in [
        "a.cdx.json",
        "a.spdx.json",
        "a.spdx-3.0.1.jsonld",
        "a.sarif",
        "a.md",
        "a.csv",
        "a.txt",
    ] {
        assert!(
            !fs::read_to_string(p(file)).unwrap().contains(&secret()),
            "{file} holds the key"
        );
    }
}

#[test]
fn spdx3_scan_and_assess_write_valid_graphs_and_leave_spdx_at_2_3() {
    let dir = tempfile::tempdir().unwrap();
    let p = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    fs::write(p("filler.py"), "import hashlib\nhashlib.md5(b'filler')\n").unwrap();
    let scan = run(&[
        "scan",
        &p("filler.py"),
        "--timestamp",
        TIME,
        "--quiet",
        "--format",
        "spdx-3.0.1",
        "--output",
        &p("scan.jsonld"),
        "--write",
        &format!("cyclonedx={}", p("input.cdx.json")),
    ]);
    assert_eq!(code(&scan), 0, "{}", text(&scan.stderr));
    let assess = run(&[
        "assess",
        &p("input.cdx.json"),
        "--timestamp",
        TIME,
        "--quiet",
        "--format",
        "spdx-3.0.1",
        "--output",
        &p("assess.jsonld"),
        "--write",
        &format!("spdx={}", p("old.json")),
    ]);
    assert_eq!(code(&assess), 0, "{}", text(&assess.stderr));
    assert_eq!(json(Path::new(&p("old.json")))["spdxVersion"], "SPDX-2.3");
    for file in ["scan.jsonld", "assess.jsonld"] {
        assert_eq!(
            code(&run(&["validate", &p(file), "--schema", "spdx-3.0.1"])),
            0
        );
        let doc = json(Path::new(&p(file)));
        assert!(doc["@graph"]
            .as_array()
            .unwrap()
            .iter()
            .any(|e| e["type"] == "software_Package"));
        assert!(doc.to_string().contains("qnsqy-cbom:finding"));
    }
}

#[test]
fn an_sbom_gets_the_assets_and_stays_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let sbom = dir.path().join("sbom.json");
    let original = "{\"bomFormat\":\"CycloneDX\",\"specVersion\":\"1.5\",\"version\":1,\
        \"metadata\":{\"component\":{\"type\":\"application\",\"bom-ref\":\"app\",\"name\":\"app\"}},\
        \"components\":[{\"type\":\"library\",\"bom-ref\":\"lib\",\"name\":\"lib\",\"version\":\"1.0\"}]}";
    fs::write(&sbom, original).unwrap();
    let one = dir.path().join("one.json");
    let result = run(&[
        "scan",
        root.to_str().unwrap(),
        "--sbom",
        sbom.to_str().unwrap(),
        "--output",
        one.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    assert_eq!(code(&result), 0, "{}", text(&result.stderr));
    assert_eq!(fs::read_to_string(&sbom).unwrap(), original);
    let merged = json(&one);
    // Raised from 1.5 to the first version that describes cryptographic assets.
    assert_eq!(merged["specVersion"], "1.6");
    assert_eq!(merged["version"], 2);
    assert_eq!(merged["components"][0]["name"], "lib");
    assert!(merged["components"].as_array().unwrap().len() > 4);
    let depends = merged["dependencies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|d| d["ref"] == "app")
        .unwrap();
    assert!(!depends["dependsOn"].as_array().unwrap().is_empty());
    assert_eq!(code(&run(&["validate", one.to_str().unwrap()])), 0);
    // The stored CBOM merges to the same assets with the merge command.
    let cbom = dir.path().join("c.json");
    run(&[
        "scan",
        root.to_str().unwrap(),
        "--format",
        "cyclonedx-1.6",
        "--output",
        cbom.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    let two = dir.path().join("two.json");
    let merge = run(&[
        "merge",
        sbom.to_str().unwrap(),
        cbom.to_str().unwrap(),
        "--output",
        two.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    assert_eq!(code(&merge), 0, "{}", text(&merge.stderr));
    assert_eq!(fs::read(&one).unwrap(), fs::read(&two).unwrap());
    // A signed SBOM is refused.
    let signed = dir.path().join("signed.json");
    fs::write(
        &signed,
        original.replacen(
            "\"version\":1,",
            "\"version\":1,\"signature\":{\"algorithm\":\"ES256\",\"value\":\"AAAA\"},",
            1,
        ),
    )
    .unwrap();
    let refused = run(&["merge", signed.to_str().unwrap(), cbom.to_str().unwrap()]);
    assert_eq!(code(&refused), 5);
    assert!(text(&refused.stderr).contains("--drop-signature"));
}

#[test]
fn a_baseline_counts_only_what_is_new_and_a_policy_adds_findings() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let root_text = root.to_str().unwrap();
    let base = dir.path().join("base.json");
    run(&[
        "scan",
        root_text,
        "--output",
        base.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    // Nothing new: the findings that were there do not fail the run.
    let same = run(&[
        "scan",
        root_text,
        "--baseline",
        base.to_str().unwrap(),
        "--fail-on",
        "low",
        "--timestamp",
        TIME,
    ]);
    assert_eq!(code(&same), 0, "{}", text(&same.stdout));
    assert!(text(&same.stdout).contains("Findings: 0 new"));
    // A new weak setting does.
    fs::write(root.join("etc/old.conf"), "ssl_protocols SSLv3;\n").unwrap();
    let changed = run(&[
        "scan",
        root_text,
        "--baseline",
        base.to_str().unwrap(),
        "--fail-on",
        "high",
        "--timestamp",
        TIME,
    ]);
    assert_eq!(code(&changed), 1);
    assert!(text(&changed.stdout).contains("New findings"));
    let next = dir.path().join("next.json");
    run(&[
        "scan",
        root_text,
        "--output",
        next.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    let compared = run(&[
        "diff",
        base.to_str().unwrap(),
        next.to_str().unwrap(),
        "--format",
        "json",
    ]);
    assert_eq!(code(&compared), 0);
    let report: Value = serde_json::from_slice(&compared.stdout).unwrap();
    assert_eq!(report["assets"]["gone"].as_array().unwrap().len(), 0);
    assert!(report["findings"]["new"]
        .as_array()
        .unwrap()
        .iter()
        .any(|f| f["rule"] == "weak/protocol-version"));
    // A policy adds its own findings, under its own rule.
    let with_policy = dir.path().join("policy.json");
    let judged = run(&[
        "scan",
        root_text,
        "--policy",
        "cnsa-2.0",
        "--output",
        with_policy.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    assert_eq!(code(&judged), 0, "{}", text(&judged.stderr));
    assert!(fs::read_to_string(&with_policy)
        .unwrap()
        .contains("policy/cnsa-2.0 [high] Not allowed by the policy CNSA 2.0"));
    // Both built-in lists in one run, each with its own findings.
    let with_both = dir.path().join("both.json");
    let judged = run(&[
        "scan",
        root_text,
        "--policy",
        "cnsa-1.0",
        "--policy",
        "cnsa-2.0",
        "--output",
        with_both.to_str().unwrap(),
        "--timestamp",
        TIME,
        "--quiet",
    ]);
    assert_eq!(code(&judged), 0, "{}", text(&judged.stderr));
    let both = fs::read_to_string(&with_both).unwrap();
    for part in [
        "policy/cnsa-1.0 [high] Not allowed by the policy CNSA 1.0 (the older list)",
        "policy/cnsa-2.0 [high] Not allowed by the policy CNSA 2.0",
        "\"cnsa-1.0,cnsa-2.0\"",
    ] {
        assert!(both.contains(part), "{part}");
    }
    // A name that is not built in: the answer says which are.
    let wrong = run(&["scan", root_text, "--policy", "no-such-policy"]);
    assert_eq!(code(&wrong), 5);
    let said = text(&wrong.stderr);
    for part in ["no-such-policy", "cnsa-2.0", "cnsa-1.0"] {
        assert!(said.contains(part), "{part}: {said}");
    }
}

#[test]
fn a_plan_is_made_from_a_cbom_in_three_forms() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let cbom = dir.path().join("a.cbom.json");
    let (root, cbom) = (root.to_str().unwrap(), cbom.to_str().unwrap());
    assert_eq!(code(&run(&["scan", root, "-q", "-o", cbom])), 0);

    let shown = run(&["plan", cbom]);
    assert_eq!(code(&shown), 0, "{}", text(&shown.stderr));
    let shown = text(&shown.stdout);
    for part in [
        "Stage 1: Broken, weak or not protected today",
        "TLS 1.0",
        "a setting: change it in this file",
        "looked at, something found in",
        "No plan of this tool is a certification",
    ] {
        assert!(shown.contains(part), "{part}: {shown}");
    }
    assert!(!shown.contains(&secret()));

    // The form follows the name of the file.
    let (as_json, as_csv) = (dir.path().join("p.json"), dir.path().join("p.csv"));
    for path in [&as_json, &as_csv] {
        let made = run(&["plan", cbom, "-q", "-o", path.to_str().unwrap()]);
        assert_eq!(code(&made), 0, "{}", text(&made.stderr));
        // A file that exists is not replaced.
        let again = run(&["plan", cbom, "-q", "-o", path.to_str().unwrap()]);
        assert_eq!(code(&again), 5);
    }
    let plan = json(&as_json);
    assert_eq!(plan["format"], "qnsqy-cbom-plan");
    assert_eq!(plan["scenario"], Value::Null);
    let steps = plan["steps"].as_array().unwrap();
    assert!(!steps.is_empty());
    let rows = fs::read_to_string(&as_csv).unwrap();
    assert!(rows.starts_with("\"step\",\"stage\",\"severity\",\"name\","));

    // A scenario needs both numbers, and none of them can be anything.
    for wrong in [
        &["--data-years", "10"][..],
        &["--horizon", "2035"],
        &["--data-years", "10", "--migration-years", "-1"],
        &[
            "--data-years",
            "10",
            "--migration-years",
            "5",
            "--horizon",
            "9",
        ],
        &["--format", "sarif"],
    ] {
        let mut args = vec!["plan", cbom];
        args.extend(wrong);
        assert_eq!(code(&run(&args)), 2, "{wrong:?}");
    }
    let with = run(&[
        "plan",
        cbom,
        "--timestamp",
        "2026-06-01T00:00:00Z",
        "--data-years",
        "10",
        "--migration-years",
        "5",
    ]);
    assert!(text(&with.stdout).contains("9 years too long"));

    // The input is not a CBOM.
    let other = dir.path().join("other.json");
    fs::write(&other, "{}").unwrap();
    assert_eq!(code(&run(&["plan", other.to_str().unwrap()])), 5);
}

/// The servers without any post-quantum key exchange come before the one that
/// offers a hybrid already, and among them X25519 on its own comes first: NIST
/// does not allow it for new keys today.
#[test]
fn a_plan_begins_with_the_servers_that_have_no_hybrid() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("servers");
    for (server, offers) in [
        ("a", "curve25519-sha256"),
        ("b", "diffie-hellman-group16-sha512,ecdh-sha2-nistp384"),
        ("c", "mlkem768x25519-sha256,ecdh-sha2-nistp256"),
        ("d", "mlkem768x25519-sha256,curve25519-sha256"),
        ("e", "ecdh-sha2-nistp256"),
    ] {
        let folder = root.join(server).join("etc/ssh");
        fs::create_dir_all(&folder).unwrap();
        let line = format!("KexAlgorithms {offers}\n");
        fs::write(folder.join("sshd_config"), line).unwrap();
    }
    fs::write(
        root.join("main.go"),
        "package main\n\nimport \"crypto/tls\"\n\nfunc settings() *tls.Config {\n\treturn \
         &tls.Config{\n\t\tMinVersion:       tls.VersionTLS12,\n\t\tCurvePreferences: \
         []tls.CurveID{tls.X25519, tls.CurveP256},\n\t}\n}\n",
    )
    .unwrap();
    let cbom = dir.path().join("servers.cbom.json");
    let plan = dir.path().join("plan.json");
    let (root, cbom) = (root.to_str().unwrap(), cbom.to_str().unwrap());
    assert_eq!(code(&run(&["scan", root, "-q", "-o", cbom])), 0);
    let made = run(&["plan", cbom, "-q", "-o", plan.to_str().unwrap()]);
    assert_eq!(code(&made), 0, "{}", text(&made.stderr));
    let order: Vec<String> = json(&plan)["steps"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|step| step["stage"] == "secrecy")
        .map(|step| {
            let place = step["places"][0].as_str().unwrap();
            place.split(['/', ':']).next().unwrap().to_string()
        })
        .collect();
    assert_eq!(order, ["main.go", "a", "e", "b", "d", "c"]);
}

/// A command that reads a CBOM says so when it gets the folder itself, and
/// shows the command that makes one.
#[test]
fn a_folder_in_place_of_a_cbom_gets_the_way_to_one() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let root = root.to_str().unwrap();
    for args in [
        &["plan", root][..],
        &["assess", root],
        &["validate", root],
        &["merge", "--join", root, root],
        &["diff", root, root],
        &["scan", root, "--baseline", root],
    ] {
        let answer = run(args);
        assert_eq!(code(&answer), 5, "{args:?}");
        let said = text(&answer.stderr);
        assert!(said.contains("is a folder"), "{args:?}: {said}");
        let way = format!("qnsqy-cbom scan {root} --output cbom.json");
        assert!(said.contains(&way), "{args:?}: {said}");
    }
    // The same for a file that somebody wants to have looked at.
    let settings = dir.path().join("tree/etc/nginx.conf");
    let settings = settings.to_str().unwrap();
    for command in ["plan", "assess", "validate"] {
        let answer = run(&[command, settings]);
        assert_eq!(code(&answer), 5, "{command}");
        let said = text(&answer.stderr);
        let way = format!("qnsqy-cbom scan {settings} --output cbom.json");
        assert!(said.contains(&way), "{command}: {said}");
    }
    // A list that is broken is no such file.
    let broken = dir.path().join("broken.json");
    fs::write(&broken, "{\"bomFormat\": ").unwrap();
    let said = text(&run(&["plan", broken.to_str().unwrap()]).stderr);
    assert!(said.contains("not valid JSON"), "{said}");
    assert!(!said.contains("qnsqy-cbom scan"), "{said}");
    // A name with spaces stands in quotes, and one that a shell could read as
    // something else is not repeated.
    for (name, in_quotes) in [("my shop (2)", true), ("a $HOME b", false)] {
        let folder = dir.path().join(name);
        fs::create_dir(&folder).unwrap();
        let folder = folder.to_str().unwrap();
        let said = text(&run(&["plan", folder]).stderr);
        let way = if in_quotes {
            format!("qnsqy-cbom scan \"{folder}\" --output cbom.json")
        } else {
            "qnsqy-cbom scan FOLDER --output cbom.json".to_string()
        };
        assert!(said.contains(&way), "{said}");
    }
}

/// Where an SBOM belongs, nobody is sent to scan one. A list in another form
/// is told from a file that somebody wants to have looked at, and so is a CBOM
/// that Windows PowerShell wrote with `>`.
#[test]
fn a_list_that_cannot_be_read_is_told_from_a_file_to_scan() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let utf_16 = |text: &str| -> Vec<u8> {
        let units = std::iter::once(0xfeff).chain(text.encode_utf16());
        units.flat_map(u16::to_le_bytes).collect()
    };
    let list = "{\"bomFormat\": \"CycloneDX\", \"specVersion\": \"1.6\", \"version\": 1}\r\n";
    let xml = "<?xml version=\"1.0\"?>\n<bom xmlns=\"http://cyclonedx.org/schema/bom/1.6\"/>\n";
    let registry = "Windows Registry Editor Version 5.00\r\n";
    let file = |name: &str, content: &[u8]| {
        let path = dir.path().join(name);
        fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_string()
    };
    let arrow = file("arrow.json", &utf_16(list));
    let marked = file("marked.json", format!("\u{feff}{list}").as_bytes());
    let xml = file("bom.xml", xml.as_bytes());
    let tags = file("sbom.spdx", b"SPDXVersion: SPDX-2.3\nSPDXID: a\n");
    let server = file("server.xml", b"<Server port=\"8005\"/>\n");
    let registry = file("tls.reg", &utf_16(registry));
    let cbom = file("cbom.json", list.as_bytes());
    let root = root.to_str().unwrap();

    let sbom = "has to be a file in JSON: CycloneDX 1.4 to 1.7, or SPDX 2.2 or 2.3";
    let form = "CycloneDX and SPDX are read in JSON only";
    let mark = "begins with a byte order mark";
    for (args, way) in [
        (&["merge", root, &cbom][..], sbom),
        (&["merge", &xml, &cbom], sbom),
        (&["merge", "--link", &tags, &cbom], sbom),
        (&["scan", root, "--sbom", root], sbom),
        (&["scan", root, "--sbom", &server], sbom),
        (&["scan", root, "--sbom", &marked], mark),
        (&["plan", &xml], form),
        (&["validate", &tags], form),
        (&["merge", "--join", &xml, &cbom], form),
        (&["plan", &arrow], mark),
        (&["validate", &marked], mark),
        (&["scan", root, "--baseline", &arrow], mark),
    ] {
        let answer = run(args);
        assert_eq!(code(&answer), 5, "{args:?}");
        let said = text(&answer.stderr);
        assert!(said.contains(way), "{args:?}: {said}");
        assert!(!said.contains("qnsqy-cbom scan"), "{args:?}: {said}");
    }
    for settings in [&server, &registry] {
        let said = text(&run(&["plan", settings]).stderr);
        let way = format!("qnsqy-cbom scan {settings} --output cbom.json");
        assert!(said.contains(&way), "{said}");
    }
}

#[test]
fn an_output_does_not_hide_a_namesake_or_replace_an_input() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    tree(root);
    let path = root.join("nginx.conf");
    fs::write(&path, "old report").unwrap();
    let report = path.to_str().unwrap();
    let result = run(&[
        "scan",
        root.to_str().unwrap(),
        "--output",
        report,
        "--format",
        "text",
        "--force",
        "--strict",
    ]);
    assert!(text(&result.stdout).is_empty());
    let saved = fs::read_to_string(&path).unwrap();
    assert!(saved.contains("etc/nginx.conf"));
    assert!(!saved.contains("left out by ignore patterns"));
    let bytes = fs::read(&path).unwrap();
    let result = run(&["scan", report, "--output", report, "--force"]);
    assert_ne!(code(&result), 0);
    assert!(fs::read(&path).unwrap() == bytes);
    let result = run(&[
        "scan",
        root.to_str().unwrap(),
        "--output",
        report,
        "--write",
        &format!("text={report}"),
        "--force",
    ]);
    assert_ne!(code(&result), 0);
    assert!(fs::read(&path).unwrap() == bytes);
}

/// The commands that write a result, with what they need before `--output`.
/// `older` is the CBOM of a part of the folder.
fn commands_that_write(root: &str, older: &str, report: &str) -> Vec<Vec<String>> {
    [
        &["scan", root, "--quiet"][..],
        &["assess", report, "--quiet"],
        &["plan", report],
        &["diff", older, report],
        &["merge", "--join", older, report],
    ]
    .iter()
    .map(|words| words.iter().map(|word| (*word).to_string()).collect())
    .collect()
}

/// A project without cryptography is a state to write down like any other: the
/// next scan says what came. A list of somebody else, and one that is broken,
/// stay refused.
#[test]
fn an_empty_list_of_this_tool_is_a_baseline_and_a_foreign_one_is_not() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (tree, empty, later) = (path("tree"), path("empty.json"), path("later.json"));
    fs::create_dir(&tree).unwrap();
    fs::write(dir.path().join("tree/note.txt"), "hello\n").unwrap();
    assert_eq!(code(&run(&["scan", &tree, "-q", "-o", &empty])), 0);
    assert_eq!(json(Path::new(&empty))["components"], serde_json::json!([]));
    let against = |baseline: &str| {
        let words = ["scan", &tree, "--baseline", baseline, "--fail-on", "low"];
        run(&[&words[..], &["-o", &later, "--force"]].concat())
    };
    let same = against(&empty);
    assert_eq!(code(&same), 0, "{}", text(&same.stderr));
    let compared = run(&["diff", &empty, &later]);
    assert_eq!(code(&compared), 0, "{}", text(&compared.stderr));
    // Then a key exchange comes in.
    let config = "KexAlgorithms ecdh-sha2-nistp256\n";
    fs::write(dir.path().join("tree/sshd_config"), config).unwrap();
    let came = against(&empty);
    assert_eq!(code(&came), 1, "{}", text(&came.stderr));
    assert!(
        text(&came.stderr).contains("0 gone"),
        "{}",
        text(&came.stderr)
    );
    let compared = run(&["diff", &empty, &later, "--fail-on", "low"]);
    assert_eq!(code(&compared), 1, "{}", text(&compared.stderr));
    let foreign = r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#;
    for (name, content) in [
        ("foreign.json", foreign),
        ("broken.json", "{\"bomFormat\":\"CycloneDX\""),
        ("nothing.json", ""),
    ] {
        let other = path(name);
        fs::write(&other, content).unwrap();
        for output in [against(&other), run(&["diff", &other, &later])] {
            assert_eq!(code(&output), 5, "{name}: {}", text(&output.stderr));
        }
    }
}

/// What is said of Ed25519 with the dates of 30 December 2026.
const DATES_OF_TODAY: &str = "NIST: deprecated since 30 December 2026, disallowed after 2027";

/// Give a CBOM about Ed25519 the dates and the severity of version 1.2.0.
fn as_version_1_2_0_wrote_it(path: &str) {
    let written = fs::read_to_string(path).unwrap();
    assert!(written.contains(DATES_OF_TODAY), "{written}");
    let written = written
        .replace(
            DATES_OF_TODAY,
            "NIST IR 8547: deprecated after 2030, disallowed after 2035",
        )
        .replace("[high]", "[medium]")
        .replace(
            "deprecated since 2026-12-30; disallowed after 2027",
            "deprecated after 2030; disallowed after 2035",
        );
    let mut document: Value = serde_json::from_str(&written).unwrap();
    for component in document["components"].as_array_mut().unwrap() {
        if let Some(list) = component["properties"].as_array_mut() {
            list.retain(|one| one["name"] != "qnsqy-cbom:nist-transition");
        }
    }
    fs::write(path, document.to_string()).unwrap();
}

#[test]
fn a_cbom_with_replaced_dates_of_nist_is_judged_again_for_what_is_made_from_it() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let tree = dir.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("sshd_config"), "HostKeyAlgorithms ssh-ed25519\n").unwrap();
    let (new, old, sbom) = (path("new.json"), path("old.json"), path("sbom.json"));
    let scan = |to: &str| {
        let words = ["scan", tree.to_str().unwrap(), "--vulnerabilities", "-q"];
        assert_eq!(code(&run(&[&words[..], &["-o", to]].concat())), 0);
    };
    scan(&new);
    scan(&old);
    as_version_1_2_0_wrote_it(&old);
    fs::write(
        &sbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#,
    )
    .unwrap();
    let before = fs::read(&old).unwrap();
    for words in [
        vec!["assess", &old, "-f", "cyclonedx"],
        vec!["merge", &sbom, &old],
        vec!["merge", "--join", &old, &new],
        vec!["merge", "--join", &new, &old],
    ] {
        let result = run(&words);
        assert_eq!(code(&result), 0, "{words:?}: {}", text(&result.stderr));
        let shown = text(&result.stdout);
        // The sums in it can have the digits of a year by chance.
        assert!(!shown.contains("after 2035"), "{words:?}: {shown}");
        assert!(!shown.contains("after 2030"), "{words:?}: {shown}");
        assert!(shown.contains(DATES_OF_TODAY), "{words:?}: {shown}");
        assert!(shown.contains("\"qnsqy-cbom:nist-ir-8547\""), "{words:?}");
        assert!(!shown.contains("quantum/signature [medium]"), "{words:?}");
        let note = text(&result.stderr).contains("were made again");
        assert_eq!(note, words[0] == "merge", "{words:?}");
    }
    // Nothing is said, and nothing done, where the dates are those of today.
    let result = run(&["merge", &sbom, &new]);
    assert!(!text(&result.stderr).contains("made again"));
    assert_eq!(fs::read(&old).unwrap(), before);
}

#[test]
fn what_nist_changed_is_nothing_new_beside_an_older_cbom() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let tree = dir.path().join("tree");
    fs::create_dir(&tree).unwrap();
    fs::write(tree.join("sshd_config"), "HostKeyAlgorithms ssh-ed25519\n").unwrap();
    let (root, new, old) = (path("tree"), path("new.json"), path("old.json"));
    assert_eq!(code(&run(&["scan", &root, "-q", "-o", &new])), 0);
    assert_eq!(code(&run(&["scan", &root, "-q", "-o", &old])), 0);
    as_version_1_2_0_wrote_it(&old);
    let before = fs::read(&old).unwrap();
    let scan = ["scan", &root, "--baseline", &old, "--fail-on", "low"];
    // The files are the same: a pipeline that passed goes on to pass.
    for words in [
        &scan[..],
        &["diff", &old, &new, "--fail-on", "low"],
        &["diff", &new, &old, "--fail-on", "low"],
    ] {
        let result = run(words);
        let shown = text(&result.stdout);
        assert_eq!(code(&result), 0, "{words:?}: {shown}");
        assert!(shown.contains("Findings: 0 new, 0 gone"), "{shown}");
        assert!(shown.contains("0 new, 0 gone, 0 changed"), "{shown}");
        let said = text(&result.stderr);
        assert_eq!(said.matches("were made again").count(), 1, "{said}");
        assert!(said.contains("old.json was judged by what NIST said before"));
    }
    let quiet = run(&[&scan[..], &["-q"]].concat());
    assert_eq!((code(&quiet), text(&quiet.stderr)), (0, String::new()));
    assert_eq!(fs::read(&old).unwrap(), before);
    // Two older ones are compared as they are, and nothing is said.
    let both = run(&["diff", &old, &old]);
    assert!(text(&both.stdout).contains("Findings: 0 new, 0 gone"));
    assert!(both.stderr.is_empty(), "{}", text(&both.stderr));
    // What is new in the files is new, and alone.
    fs::write(tree.join("nginx.conf"), "ssl_protocols SSLv3;\n").unwrap();
    let changed = run(&scan);
    assert_eq!(code(&changed), 1);
    let shown = text(&changed.stdout);
    assert!(shown.contains("New findings"), "{shown}");
    let compared = shown.split("Compared with the baseline").nth(1).unwrap();
    assert!(!compared.contains("Ed25519"), "{compared}");
}

#[test]
fn an_older_cbom_without_a_date_is_judged_again_too() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    // DSA had no date to come before either, but it was less severe.
    for (name, line, raised) in [
        ("dsa", "HostKeyAlgorithms ssh-dss\n", true),
        ("aes", "Ciphers aes256-ctr\n", false),
    ] {
        let tree = dir.path().join(name);
        fs::create_dir(&tree).unwrap();
        fs::write(tree.join("sshd_config"), line).unwrap();
        let (root, new, old) = (path(name), path("new.json"), path("old.json"));
        for to in [&new, &old] {
            assert_eq!(code(&run(&["scan", &root, "-q", "--force", "-o", to])), 0);
        }
        let mut document = json(Path::new(&old));
        let version = &mut document["metadata"]["tools"]["components"][0]["version"];
        assert_eq!(*version, env!("CARGO_PKG_VERSION"));
        // Whatever became of the version: nothing says that a version made it
        // which knows the dates of today.
        for made_by in [
            Some("1.2.0"),
            Some("1.2"),
            Some("1.2.0-rc1"),
            Some("next"),
            None,
        ] {
            let tool = &mut document["metadata"]["tools"]["components"][0];
            tool.as_object_mut().unwrap().remove("version");
            if let Some(version) = made_by {
                tool["version"] = Value::from(version);
            }
            let written = document.to_string();
            assert_eq!(written.contains("weak/dsa [high]"), raised, "{written}");
            assert!(!written.contains("nist-"), "{written}");
            fs::write(
                &old,
                written.replace("weak/dsa [high]", "weak/dsa [medium]"),
            )
            .unwrap();
            for words in [
                &["scan", &root, "--baseline", &old, "--fail-on", "low"][..],
                &["diff", &old, &new, "--fail-on", "low"],
                &["merge", "--join", &old, &new],
            ] {
                let result = run(words);
                let (shown, said) = (text(&result.stdout), text(&result.stderr));
                let what = format!("{words:?}, version {made_by:?}");
                assert_eq!(code(&result), 0, "{what}: {shown}");
                assert!(!shown.contains("weak/dsa [medium]"), "{what}: {shown}");
                if words[0] != "merge" {
                    assert!(shown.contains("Findings: 0 new, 0 gone"), "{what}: {shown}");
                }
                assert_eq!(said.contains("were made again"), raised, "{what}: {said}");
            }
        }
    }
}

/// The parameters of a key on the curves 1, 3, 8 and 9 of WTLS, by their
/// object identifiers (2.23.43.1.4.1 and so on).
#[test]
fn a_curve_that_only_wtls_names_is_judged_from_an_older_cbom_as_from_its_file() {
    let dir = tempfile::tempdir().unwrap();
    let path = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let sbom = path("sbom.json");
    fs::write(
        &sbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[]}"#,
    )
    .unwrap();
    for (curve, number) in [
        ("wtls1", "BgVnKwEEAQ=="),
        ("wtls3", "BgVnKwEEAw=="),
        ("wtls8", "BgVnKwEECA=="),
        ("wtls9", "BgVnKwEECQ=="),
    ] {
        let tree = dir.path().join(curve);
        fs::create_dir(&tree).unwrap();
        fs::write(
            tree.join("a.pem"),
            format!("-----BEGIN EC PARAMETERS-----\n{number}\n-----END EC PARAMETERS-----\n"),
        )
        .unwrap();
        for form in ["cyclonedx-1.6", "cyclonedx-1.7"] {
            let (root, new, old) = (path(curve), path("new.json"), path("old.json"));
            let words = ["scan", &root, "-q", "--force", "-f", form, "-o", &new];
            assert_eq!(code(&run(&words)), 0);
            let mut document = json(Path::new(&new));
            let found = document["components"][0]["properties"].clone();
            assert!(found.to_string().contains("weak/curve [high]"), "{found}");
            document["metadata"]["tools"]["components"][0]["version"] = Value::from("1.2.0");
            fs::write(&old, document.to_string()).unwrap();
            let words = ["scan", &root, "--baseline", &old, "--fail-on", "low"];
            let compared = run(&words);
            let shown = text(&compared.stdout);
            assert_eq!(code(&compared), 0, "{curve}, {form}: {shown}");
            assert!(shown.contains("Findings: 0 new, 0 gone"), "{shown}");
            assert!(!text(&compared.stderr).contains("were made again"));
            // What is made from the older list says of the key what the scan says.
            for words in [
                &["assess", &old, "-f", form][..],
                &["merge", &sbom, &old],
                &["merge", "--join", &old, &new],
            ] {
                let result = run(words);
                assert_eq!(code(&result), 0, "{words:?}: {}", text(&result.stderr));
                let made: Value = serde_json::from_slice(&result.stdout).unwrap();
                let made = made["components"].as_array().unwrap().iter();
                let made = made
                    .filter(|one| one["name"] == document["components"][0]["name"])
                    .map(Value::to_string)
                    .collect::<String>();
                for one in found.as_array().unwrap() {
                    let name = one["name"].as_str().unwrap();
                    if name.ends_with(":finding") || name.contains(":fips") {
                        assert!(made.contains(&one.to_string()), "{words:?}: {one} {made}");
                    }
                }
            }
        }
    }
}

#[test]
fn a_dash_is_standard_output_for_every_command() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let here = dir.path().join("here");
    fs::create_dir(&here).unwrap();
    let report = dir.path().join("report.json");
    let report = report.to_str().unwrap();
    let older = dir.path().join("older.json");
    let older = older.to_str().unwrap();
    let root = root.to_str().unwrap();
    let part = Path::new(root).join("etc");
    let part = part.to_str().unwrap();
    assert_eq!(code(&run(&["scan", part, "-q", "-o", older])), 0);
    assert_eq!(code(&run(&["scan", root, "-q", "-o", report])), 0);
    for words in commands_that_write(root, older, report) {
        for more in [&["-o", "-"][..], &["-o", "-", "--force"], &[]] {
            let result = Command::new(env!("CARGO_BIN_EXE_qnsqy-cbom"))
                .args(&words)
                .args(more)
                .current_dir(&here)
                .output()
                .unwrap();
            let shown = text(&result.stdout);
            assert!(
                shown.len() > 100,
                "{words:?} {more:?}: {}",
                text(&result.stderr)
            );
            assert!(shown.ends_with('\n') && !shown.ends_with("\n\n"));
            assert_eq!(fs::read_dir(&here).unwrap().count(), 0, "{words:?}");
        }
    }
    // Two results on standard output would be one text that nobody can read.
    let result = run(&["scan", root, "-q", "-o", "-", "--write", "csv=-"]);
    assert_ne!(code(&result), 0);
    assert!(result.stdout.is_empty());
    // One beside a file is fine.
    let other = dir.path().join("other.json");
    let result = run(&[
        "scan",
        root,
        "-q",
        "-o",
        other.to_str().unwrap(),
        "--write",
        "csv=-",
    ]);
    assert_eq!(code(&result), 0, "{}", text(&result.stderr));
    assert!(text(&result.stdout).starts_with("\"kind\""));
    assert!(json(&other)["components"].is_array());
}

#[cfg(unix)]
#[test]
fn only_a_normal_file_is_replaced_by_every_command() {
    use std::os::unix::fs::{symlink, FileTypeExt};
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let at = |name: &str| dir.path().join(name);
    let named = |name: &str| at(name).to_str().unwrap().to_string();
    let report = named("report.json");
    let older = named("older.json");
    let root = root.to_str().unwrap();
    assert_eq!(code(&run(&["scan", root, "-q", "-o", &report])), 0);
    assert!(Command::new("mkfifo")
        .arg(at("pipe"))
        .status()
        .unwrap()
        .success());
    fs::create_dir(at("folder")).unwrap();
    let part = format!("{root}/etc");
    assert_eq!(code(&run(&["scan", &part, "-q", "-o", &older])), 0);
    symlink(at("nowhere"), at("dangling")).unwrap();
    symlink("/dev/null", at("null")).unwrap();
    symlink(at("real"), at("link")).unwrap();
    for words in commands_that_write(root, &older, &report) {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let write = |more: &[&str]| run(&[&words[..], more].concat());
        // A device is written into, and stays what it is.
        for device in ["/dev/null", &named("null")] {
            let result = write(&["-o", device, "--force"]);
            assert_eq!(code(&result), 0, "{words:?}: {}", text(&result.stderr));
            assert!(result.stdout.is_empty());
        }
        assert!(fs::metadata("/dev/null")
            .unwrap()
            .file_type()
            .is_char_device());
        assert!(fs::symlink_metadata(at("null")).unwrap().is_symlink());
        // So is a pipe, by its own name.
        let reader = {
            let pipe = at("pipe");
            std::thread::spawn(move || fs::read(pipe).unwrap())
        };
        assert_eq!(code(&write(&["-o", &named("pipe"), "--force"])), 0);
        assert!(reader.join().unwrap().len() > 100, "{words:?}");
        assert!(fs::symlink_metadata(at("pipe"))
            .unwrap()
            .file_type()
            .is_fifo());
        // A link is followed: the file behind it is replaced, never the link.
        fs::write(at("real"), "keep me").unwrap();
        assert_ne!(code(&write(&["-o", &named("link")])), 0);
        assert_eq!(fs::read(at("real")).unwrap(), b"keep me");
        assert_eq!(code(&write(&["-o", &named("link"), "--force"])), 0);
        assert!(fs::symlink_metadata(at("link")).unwrap().is_symlink());
        assert!(fs::read(at("real")).unwrap() != b"keep me");
        // What cannot take a result is refused, with the reason.
        for (name, why) in [("folder", "is a folder"), ("dangling", "does not exist")] {
            let result = write(&["-o", &named(name), "--force"]);
            assert_eq!(code(&result), 5, "{words:?} {name}");
            assert!(
                text(&result.stderr).contains(why),
                "{}",
                text(&result.stderr)
            );
        }
        assert!(at("folder").is_dir() && !at("nowhere").exists());
    }
    // `--write` goes the same way.
    fs::write(at("real"), "keep me").unwrap();
    let csv = format!("csv={}", named("link"));
    let write = |more: &[&str]| {
        run(&[
            &["scan", root, "-q", "-o", "/dev/null", "--write", &csv],
            more,
        ]
        .concat())
    };
    assert_ne!(code(&write(&[])), 0);
    assert_eq!(fs::read(at("real")).unwrap(), b"keep me");
    assert_eq!(code(&write(&["--force"])), 0);
    assert!(text(&fs::read(at("real")).unwrap()).starts_with("\"kind\""));
    assert!(fs::symlink_metadata(at("link")).unwrap().is_symlink());
}

#[cfg(unix)]
#[test]
fn an_input_is_not_replaced_under_another_name() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let named = |name: &str| dir.path().join(name).to_str().unwrap().to_string();
    let (older, report) = (named("older.json"), named("report.json"));
    let (policy, functions) = (named("policy.json"), named("functions.json"));
    let sbom = named("sbom.json");
    let root = root.to_str().unwrap();
    let part = format!("{root}/etc");
    let one = format!("{root}/etc/nginx.conf");
    assert_eq!(code(&run(&["scan", root, "-q", "-o", &report])), 0);
    assert_eq!(code(&run(&["scan", &part, "-q", "-o", &older])), 0);
    fs::write(&policy, r#"{"id":"p","title":"Test","allow":[]}"#).unwrap();
    fs::write(
        &functions,
        r#"{"functions":[{"name":"f","algorithm":"AES-256-GCM"}]}"#,
    )
    .unwrap();
    fs::write(
        &sbom,
        r#"{"bomFormat":"CycloneDX","specVersion":"1.7","version":1,"components":[]}"#,
    )
    .unwrap();
    let cases: Vec<(Vec<&str>, &str)> = vec![
        (vec!["scan", &one, "-q"], &one),
        (vec!["scan", root, "-q", "--baseline", &older], &older),
        (vec!["scan", root, "-q", "--sbom", &sbom], &sbom),
        (vec!["scan", root, "-q", "--policy", &policy], &policy),
        (
            vec!["scan", root, "-q", "--functions", &functions],
            &functions,
        ),
        (vec!["assess", &report, "-q"], &report),
        (vec!["plan", &report], &report),
        (vec!["diff", &older, &report], &report),
        (vec!["merge", &sbom, &report], &report),
        (vec!["merge", &sbom, &report], &sbom),
        (vec!["merge", "--join", &older, &report], &older),
    ];
    let (second, through, copy) = (named("second.json"), named("link.json"), named("copy.json"));
    for (words, input) in &cases {
        let _ = fs::remove_file(&second);
        let _ = fs::remove_file(&through);
        fs::hard_link(input, &second).unwrap();
        std::os::unix::fs::symlink(&second, &through).unwrap();
        let before = fs::read(input).unwrap();
        for output in [&second, &through] {
            let result = run(&[&words[..], &["-o", output, "--force"]].concat());
            let says = text(&result.stderr);
            assert_eq!(code(&result), 5, "{words:?}: {says}");
            let why = format!("an output would replace an input: {input}");
            assert!(says.contains(&why), "{words:?}: {says}");
        }
        // Still one file with two names.
        fs::write(&second, "x").unwrap();
        assert_eq!(fs::read(input).unwrap(), b"x");
        fs::write(&second, &before).unwrap();
        // A copy is another file, and is replaced.
        fs::write(&copy, &before).unwrap();
        let result = run(&[&words[..], &["-o", &copy, "--force"]].concat());
        assert_eq!(code(&result), 0, "{words:?}: {}", text(&result.stderr));
        assert!(fs::read(&copy).unwrap() != before, "{words:?}");
    }
    // `--write` goes the same way.
    let _ = fs::remove_file(&second);
    fs::hard_link(&older, &second).unwrap();
    let write = format!("jsonl={second}");
    let words = ["scan", root, "-q", "--baseline", &older, "-o", "/dev/null"];
    let result = run(&[&words[..], &["--write", &write, "--force"]].concat());
    assert_eq!(code(&result), 5, "{}", text(&result.stderr));
}

#[cfg(unix)]
#[test]
fn a_result_that_cannot_be_written_leaves_no_file_of_the_others() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let named = |name: &str| out.join(name).to_str().unwrap().to_string();
    let (main, more) = (named("main.json"), format!("csv={}", named("more.csv")));
    let report = named("report.json");
    let root = root.to_str().unwrap();
    let count = || fs::read_dir(&out).unwrap().count();
    assert_eq!(code(&run(&["scan", root, "-q", "-o", &report])), 0);
    if Path::new("/dev/full").exists() {
        for words in [["scan", root], ["assess", &report]] {
            let write = |main: &str, more: &[&str]| {
                run(&[&words[..], &["-o", main, "--force", "--write"], more].concat())
            };
            // The device comes last, in the middle or first.
            for result in [
                write(&main, &["html=/dev/full"]),
                write(&main, &["html=/dev/full", "--write", &more]),
                write("/dev/full", &[&more]),
            ] {
                let says = text(&result.stderr);
                assert_eq!(code(&result), 5, "{says}");
                assert!(says.contains("/dev/full: "), "{says}");
                assert!(!says.contains("wrote "), "{says}");
                assert_eq!(count(), 1, "{words:?}");
            }
            // An older file stays as it is.
            fs::write(&main, "keep me").unwrap();
            assert_eq!(code(&write(&main, &["html=/dev/full"])), 5);
            assert_eq!(fs::read(&main).unwrap(), b"keep me");
            fs::remove_file(&main).unwrap();
        }
    }
    // Where all of them can be written, all are, and each is named.
    let result = run(&[
        "scan",
        root,
        "-o",
        &main,
        "--write",
        "html=/dev/null",
        "--write",
        &more,
    ]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 0, "{says}");
    for name in ["/dev/null", &main, &named("more.csv")] {
        assert_eq!(
            says.matches(&format!("wrote {name}\n")).count(),
            1,
            "{says}"
        );
    }
    assert_eq!(count(), 3);
}

#[test]
fn an_organisation_and_a_file_keep_their_names() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    fs::create_dir(&root).unwrap();
    fs::write(root.join("SSHD_Config"), "Ciphers aes256-ctr\n").unwrap();
    let out = dir.path().join("out.json");
    let args = [
        "scan",
        root.to_str().unwrap(),
        "-q",
        "-o",
        out.to_str().unwrap(),
        "--author-organization",
        "Example Org <security@example.org>",
    ];
    assert_eq!(code(&run(&args)), 0);
    let made = json(&out);
    let who = &made["metadata"]["manufacturer"];
    assert_eq!(who["name"], "Example Org");
    assert_eq!(who["contact"][0]["email"], "security@example.org");
    let names: Vec<&str> = made["components"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|c| c["name"].as_str())
        .collect();
    assert!(names.contains(&"SSH settings: SSHD_Config"), "{names:?}");
}

/// A scan ends at the most entries that it may keep. The result is still a
/// valid document, whatever had to be left out, and it says that it is not
/// whole.
#[test]
fn a_scan_that_reaches_the_most_entries_is_valid_and_says_so() {
    let samples = concat!(env!("CARGO_MANIFEST_DIR"), "/docs/samples");
    let of = |more: &[&str]| {
        let mut args = vec!["scan", samples, "--timestamp", TIME];
        args.extend(more);
        run(&args)
    };
    for most in ["1", "2", "3", "5", "9", "20"] {
        for format in [
            "cyclonedx-1.7",
            "cyclonedx-1.6",
            "spdx-2.3",
            "spdx-3.0.1",
            "sarif",
        ] {
            let out = of(&["--format", format, "--max-entries", most]);
            assert_eq!(code(&out), 0, "{most} {format}: {}", text(&out.stderr));
            assert!(text(&out.stdout).contains("max-entries"), "{most} {format}");
        }
        let found = of(&["--format", "csv", "--max-entries", most]);
        let lines = text(&found.stdout)
            .lines()
            .filter(|l| l.contains("crypto/"))
            .count();
        // The two halves of a hybrid come on top.
        assert!(
            lines <= most.parse::<usize>().unwrap() + 2,
            "{most}: {lines}"
        );
    }
    assert_eq!(code(&of(&["--strict", "--max-entries", "5"])), 3);
    for wrong in ["0", "-1", "a"] {
        assert_eq!(code(&of(&["--max-entries", wrong])), 2, "{wrong}");
    }
    let state = run(&["doctor", "--format", "json"]);
    let state: Value = serde_json::from_slice(&state.stdout).unwrap();
    assert_eq!(state["limits"]["entries"], 100_000);
    assert_eq!(state["limits"]["archiveLargeBytes"], 512 << 20);
}

#[test]
fn a_time_limit_changes_nothing_while_it_is_not_reached() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let of = |more: &[&str]| {
        let mut args = vec!["scan", root.to_str().unwrap(), "--timestamp", TIME];
        args.extend(["--format", "cyclonedx", "--strict"]);
        args.extend(more);
        run(&args)
    };
    let without = of(&[]);
    let with = of(&["--max-seconds", "3600"]);
    assert_eq!(code(&with), 0, "{}", text(&with.stderr));
    assert_eq!(with.stdout, without.stdout);
    for wrong in ["0", "-1", "a", "604801"] {
        assert_eq!(code(&of(&["--max-seconds", wrong])), 2, "{wrong}");
    }
}

/// Whether the folder takes a name in other letters for the same file, as it
/// is on Windows, and on most disks of a Mac.
fn letters_do_not_matter(folder: &Path) -> bool {
    let probe = folder.join("probe.txt");
    fs::write(&probe, "x").unwrap();
    let same = folder.join("PROBE.TXT").exists();
    fs::remove_file(&probe).unwrap();
    same
}

fn files_examined(report: &Path) -> String {
    let report = json(report);
    let all = report["metadata"]["properties"].as_array().unwrap().clone();
    let one = all
        .iter()
        .find(|p| p["name"] == "qnsqy-cbom:scan.filesExamined");
    one.unwrap()["value"].as_str().unwrap().to_string()
}

#[test]
fn an_output_typed_in_other_letters_does_not_replace_the_input() {
    let dir = tempfile::tempdir().unwrap();
    let same = letters_do_not_matter(dir.path());
    let settings = "server {\n    ssl_protocols TLSv1 TLSv1.2;\n}\n";
    let input = dir.path().join("nginx.conf");
    fs::write(&input, settings).unwrap();
    let typed = dir.path().join("NGINX.CONF");
    let (input, typed) = (input.to_str().unwrap(), typed.to_str().unwrap());
    let words = ["scan", input, "-q", "-f", "jsonl", "-o", typed, "--force"];
    let result = run(&words);
    let says = text(&result.stderr);
    assert_eq!(fs::read_to_string(input).unwrap(), settings, "{says}");
    assert_eq!(code(&result), if same { 5 } else { 0 }, "{says}");
    let refused = says.contains("an output would replace an input");
    assert_eq!(refused, same, "{says}");
}

#[test]
fn two_results_whose_names_differ_only_in_their_letters_are_two_files_or_refused() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let out = dir.path().join("out");
    fs::create_dir(&out).unwrap();
    let same = letters_do_not_matter(&out);
    let (one, two) = (out.join("report.json"), out.join("REPORT.JSON"));
    let write = format!("jsonl={}", two.display());
    let (root, one) = (root.to_str().unwrap(), one.to_str().unwrap());
    let result = run(&["scan", root, "-q", "-o", one, "--write", &write, "--force"]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), if same { 5 } else { 0 }, "{says}");
    let there = fs::read_dir(&out).unwrap().count();
    assert_eq!(there, if same { 0 } else { 2 }, "{says}");
}

#[test]
fn an_older_result_is_not_scanned_under_a_name_typed_in_other_letters() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let same = letters_do_not_matter(&root);
    let (older, typed) = (root.join("report.json"), root.join("REPORT.JSON"));
    let scan = |to: &Path| {
        let words = [root.to_str().unwrap(), "-q", "-o", to.to_str().unwrap()];
        let result = run(&[&["scan", "--force"][..], &words].concat());
        assert_eq!(code(&result), 0, "{}", text(&result.stderr));
        files_examined(to)
    };
    assert_eq!(scan(&older), "3");
    assert_eq!(scan(&older), "3");
    assert_eq!(scan(&typed), if same { "3" } else { "4" });
}

/// A path as Windows shows it: there it is the way to write it on the command
/// line. Elsewhere, and in an ignore file, the pattern means what it has always
/// meant, and the right way is said.
#[test]
fn a_path_with_backslashes_as_a_pattern_works_or_is_said() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let report = dir.path().join("report.json");
    let (root, to) = (root.to_str().unwrap(), report.to_str().unwrap());
    let words = "write etc/nginx.conf";
    let result = run(&["scan", root, "-o", to, "--ignore", r"etc\nginx.conf"]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 0, "{says}");
    assert_eq!(says.contains(words), !cfg!(windows), "{says}");
    let left = if cfg!(windows) { "2" } else { "3" };
    assert_eq!(files_examined(&report), left);
    // In the file it is the same on every system.
    std::fs::write(Path::new(root).join(".cbomignore"), "etc\\nginx.conf\n").unwrap();
    let result = run(&["scan", root, "-o", to, "--force"]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 0, "{says}");
    assert!(says.contains(words), "{says}");
    let result = run(&["scan", root, "-o", to, "--force", "--quiet"]);
    assert_eq!(text(&result.stderr), "");
}

/// `NUL` is where Windows throws a result away, as `/dev/null` is elsewhere.
#[cfg(windows)]
#[test]
fn a_result_can_be_thrown_away_on_windows() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let root = root.to_str().unwrap();
    for words in [
        &["-o", "NUL"][..],
        &["-o", "nul", "--force"],
        &["-o", r"\\.\NUL"],
        &["--write", "jsonl=NUL"],
    ] {
        let result = run(&[&["scan", root, "-q"][..], words].concat());
        assert_eq!(code(&result), 0, "{words:?}: {}", text(&result.stderr));
    }
    // It is no file and no folder to scan.
    let result = run(&["scan", "NUL"]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 5, "{says}");
    assert!(
        says.contains("NUL is neither a file nor a folder"),
        "{says}"
    );
}

/// A file that a cloud store keeps, and not this computer, would be fetched by
/// reading it. `attrib +O` gives a file the mark that says so.
#[cfg(windows)]
#[test]
fn a_file_that_only_a_cloud_store_holds_is_not_read_and_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let away = root.join("etc").join("nginx.conf");
    let marked = Command::new("attrib").arg("+O").arg(&away).status();
    assert!(marked.unwrap().success());
    let report = dir.path().join("report.txt");
    let (root, to) = (root.to_str().unwrap(), report.to_str().unwrap());
    let result = run(&["scan", root, "-q", "-f", "text", "-o", to]);
    assert_eq!(code(&result), 0, "{}", text(&result.stderr));
    let report = fs::read_to_string(&report).unwrap();
    assert!(report.contains("etc/nginx.conf"), "{report}");
    assert!(report.contains("not on this computer"), "{report}");
    assert!(!report.contains("TLS 1.0"), "{report}");
    // Named itself, it is an error.
    let result = run(&["scan", away.to_str().unwrap()]);
    let says = format!("{}{}", text(&result.stderr), text(&result.stdout));
    assert!(says.contains("not on this computer"), "{says}");
}

/// The files of git at the top of a folder, and a document that is named, are
/// not fetched either.
#[cfg(windows)]
#[test]
fn what_git_says_and_a_named_document_are_not_fetched() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    fs::create_dir(root.join(".git")).unwrap();
    fs::write(root.join(".git").join("HEAD"), "ref: refs/heads/main\n").unwrap();
    let config = root.join(".git").join("config");
    fs::write(
        &config,
        "[remote \"origin\"]\n\turl = https://git.example/filler.git\n",
    )
    .unwrap();
    let list = dir.path().join("list.json");
    let (tree, to) = (root.to_str().unwrap(), list.to_str().unwrap());
    let scan = || {
        let result = run(&["scan", tree, "-q", "--force", "-o", to]);
        assert_eq!(code(&result), 0, "{}", text(&result.stderr));
        fs::read_to_string(&list).unwrap()
    };
    assert!(scan().contains("git.example/filler"));
    let mark = |path: &Path| {
        let marked = Command::new("attrib").arg("+O").arg(path).status();
        assert!(marked.unwrap().success());
    };
    mark(&config);
    assert!(!scan().contains("git.example/filler"));
    mark(&list);
    let result = run(&["validate", to]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 5, "{says}");
    assert!(says.contains("not on this computer"), "{says}");
}

/// The list of a folder can be elsewhere too: to list it would fetch it.
#[cfg(windows)]
#[test]
fn a_folder_that_only_a_cloud_store_holds_is_not_listed_and_is_named() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path().join("tree");
    tree(&root);
    let away = root.join("etc");
    let marked = Command::new("attrib")
        .args(["+O", "/D"])
        .arg(&away)
        .status();
    assert!(marked.unwrap().success());
    let report = dir.path().join("report.json");
    let (root, to) = (root.to_str().unwrap(), report.to_str().unwrap());
    let result = run(&["scan", root, "-q", "--strict", "-o", to]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 3, "{says}");
    let report = fs::read_to_string(&report).unwrap();
    assert!(report.contains("not on this computer"), "{report}");
    assert!(!report.contains("etc/nginx.conf"), "{report}");
    let result = run(&["scan", away.to_str().unwrap()]);
    let says = text(&result.stderr);
    assert_eq!(code(&result), 5, "{says}");
    assert!(says.contains("not on this computer"), "{says}");
}
