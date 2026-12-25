//! A placeholder between the markers of a PEM block is no key that could not
//! be read. A document and program code say nothing with it; a file that is
//! meant to hold a key has none.

use super::tests::scan;
use crate::model::{Found, Inventory, Severity};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;

/// The labels of every reader of PEM blocks.
const LABELS: [&str; 15] = [
    "PUBLIC KEY",
    "PRIVATE KEY",
    "ENCRYPTED PRIVATE KEY",
    "RSA PRIVATE KEY",
    "RSA PUBLIC KEY",
    "EC PRIVATE KEY",
    "CERTIFICATE",
    "CERTIFICATE REQUEST",
    "X509 CRL",
    "DH PARAMETERS",
    "PKCS7",
    "OPENSSH PRIVATE KEY",
    "PGP PUBLIC KEY BLOCK",
    "PGP MESSAGE",
    "AGE ENCRYPTED FILE",
];

const PLACEHOLDERS: [&str; 12] = [
    "...",
    "[...]",
    "<your key>",
    "{{ .Values.tls.key }}",
    "${TLS_KEY}",
    "xxxx",
    "MII...",
    "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj...",
    "YOUR_KEY_HERE",
    "# paste the key here",
    "\u{2026}",
    "",
];

fn block(label: &str, body: &str) -> String {
    format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
}

/// The names of what a file gives, and the findings with their severity.
fn said(found: Found) -> (Vec<String>, Vec<(&'static str, Severity)>) {
    let names = found.assets.iter().map(|a| a.name.clone()).collect();
    let mut inv = Inventory::new(100);
    inv.absorb(found);
    inv.finish();
    crate::assess::assess(&mut inv);
    let findings = inv.findings.iter().map(|f| (f.rule, f.severity)).collect();
    (names, findings)
}

fn of(name: &str, text: &str) -> (Vec<String>, Vec<(&'static str, Severity)>) {
    said(scan(name, text.as_bytes().to_vec()))
}

#[test]
fn a_placeholder_in_a_document_or_in_program_code_is_nothing() {
    for label in LABELS {
        for body in PLACEHOLDERS {
            let text = block(label, body);
            for (name, text) in [
                (
                    "notes.md",
                    format!("# Keys\n\nA key looks so:\n\n```\n{text}```\n"),
                ),
                ("README", format!("The key:\n\n{text}")),
                ("notes.txt", format!("The key:\n\n{text}")),
                (
                    "docs/setup.yaml",
                    format!("key: |\n{}", text.replace("-----B", "  -----B")),
                ),
                (
                    "code.py",
                    format!("def f():\n    \"\"\"Reads\n{text}\n    \"\"\"\n"),
                ),
                ("key.js", format!("const key = `{}`;\n", text.trim_end())),
                ("make.sh", format!("#!/bin/sh\ncat > k <<EOF\n{text}EOF\n")),
                (
                    "Key.java",
                    format!("/**\n * {}\n */\n", text.trim_end().replace('\n', "\n * ")),
                ),
            ] {
                let (names, _) = of(name, &text);
                assert!(names.is_empty(), "{name}, {label}, {body}: {names:?}");
            }
        }
    }
}

#[test]
fn a_placeholder_in_a_file_that_is_meant_to_hold_a_key_is_said() {
    let low = vec![("review/placeholder", Severity::Low)];
    for label in LABELS {
        for body in PLACEHOLDERS {
            let text = block(label, body);
            let secret = format!(
                "apiVersion: v1\nkind: Secret\ntype: kubernetes.io/tls\nstringData:\n  tls.key: |\n    {}\n",
                text.trim_end().replace('\n', "\n    ")
            );
            for (name, text) in [
                ("server.pem", text.clone()),
                // Its name says so wherever it stands.
                ("docs/examples/tls.key", text.clone()),
                ("secret.yaml", secret),
                (".env", format!("TLS_KEY=\"{}\"\n", text.trim_end())),
            ] {
                let (names, findings) = of(name, &text);
                assert_eq!(
                    names,
                    [format!("Placeholder for {label}")],
                    "{name}, {label}, {body}"
                );
                assert_eq!(findings, low, "{name}, {label}, {body}");
            }
        }
    }
}

#[test]
fn a_placeholder_in_the_base64_value_of_a_secret_is_said() {
    for body in ["{{ .Values.tls.key }}", "<your key>", "..."] {
        let value = STANDARD.encode(block("PRIVATE KEY", body));
        let text = format!("apiVersion: v1\nkind: Secret\ndata:\n  tls.key: {value}\n");
        let (names, findings) = of("secret.yaml", &text);
        assert_eq!(names, ["Placeholder for PRIVATE KEY"], "{body}");
        assert_eq!(findings, [("review/placeholder", Severity::Low)]);
        // The same in a document.
        let (names, _) = of("secret.md", &format!("```\n{text}```\n"));
        assert!(names.is_empty(), "{body}: {names:?}");
    }
}

#[test]
fn a_block_that_is_damaged_cut_off_or_not_known_is_still_one_that_was_not_read() {
    let line = "vQ7a".repeat(16);
    for body in [
        // Cut off, and nothing says that something was left out.
        "MIIEvQIB".to_string(),
        "MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSj".to_string(),
        format!("MIIE{line}"),
        // Damaged.
        format!("{line}\n%&!\n{line}"),
        "MCowBQYDK2VwAyEA????".to_string(),
        // Dots in what is a large part of a key.
        format!("{line}\n{line}\n...\n{line}\n{line}"),
        // The first line of a short key holds all that is secret in it.
        "MHcCAQEEIAABBCCDDEEFFGGHHIIJJKKLLMMNNOOPPQQRRSSTTUUoAoG...".to_string(),
    ] {
        for name in ["server.key", "notes.md", "a.py"] {
            let found = scan(name, block("PRIVATE KEY", &body).into_bytes());
            assert!(
                found
                    .assets
                    .iter()
                    .any(|a| a.properties.get("read").is_some_and(|v| v == "false")),
                "{name}, {body}"
            );
            let (_, findings) = said(found);
            assert!(
                findings
                    .iter()
                    .any(|(rule, severity)| *rule == "review/not-identified"
                        && *severity == Severity::High),
                "{name}, {body}: {findings:?}"
            );
        }
    }
    // A block without its end, and one with a line that is no text.
    for text in [
        b"-----BEGIN PRIVATE KEY-----\n...\n".to_vec(),
        b"-----BEGIN PRIVATE KEY-----\n\xff\xfe\x80\n-----END PRIVATE KEY-----\n".to_vec(),
        b"-----BEGIN PRIVATE KEY-----\n...\n\xff\xfe\n-----END PRIVATE KEY-----\n".to_vec(),
    ] {
        let (_, findings) = said(scan("server.key", text));
        assert_eq!(findings, [("review/not-identified", Severity::High)]);
    }
}

#[test]
fn a_key_with_dots_beside_it_is_a_key() {
    // A public key on Ed25519 (RFC 8410) with filler for its bytes.
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend([0x55; 32]);
    let key = STANDARD.encode(&der);
    for body in [
        format!("{key}\n..."),
        format!("...\n{key}"),
        format!("[{key}]"),
    ] {
        for name in ["notes.md", "server.pem"] {
            let (names, findings) = of(name, &block("PUBLIC KEY", &body));
            assert!(
                names.iter().any(|n| n == "Ed25519 public key"),
                "{name}, {body}: {names:?}"
            );
            assert!(findings
                .iter()
                .all(|(rule, _)| !rule.starts_with("review/")));
        }
    }
}

#[test]
fn an_example_of_an_encrypted_key_and_one_of_a_page_are_placeholders_too() {
    let old = "Proc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,0011223344556677\n\n";
    for body in ["...", "MIIE...", "<your key>"] {
        let text = block("RSA PRIVATE KEY", &format!("{old}{body}"));
        let (names, _) = of("notes.md", &text);
        assert!(names.is_empty(), "{body}: {names:?}");
        let (names, _) = of("server.key", &text);
        assert_eq!(names, ["Placeholder for RSA PRIVATE KEY"], "{body}");
    }
    // A page with a tag for each line end: the start of a key and dots.
    let page = "<p>-----BEGIN PRIVATE KEY-----<br>MIIEvQIBADANBgkqhkiG9w0BAQEFAASC<br>...<br>\
                -----END PRIVATE KEY-----</p>\n";
    let (names, _) = of("key.html", page);
    assert!(names.is_empty(), "{names:?}");
    // Without the dots it is a block that was not read.
    let (_, findings) = of("key.html", &page.replace("...<br>", ""));
    assert_eq!(findings, [("review/not-identified", Severity::High)]);
    // Strings of a program: the first line of a key, then dots.
    let code = "String KEY = \"-----BEGIN PRIVATE KEY-----\\n\" +\n    \
                \"MIIEvQIBADANBgkqhkiG9w0BAQEFAASC\\n\" +\n    \"...\\n\" +\n    \
                \"-----END PRIVATE KEY-----\\n\";\n";
    let (names, _) = of("Key.java", code);
    assert!(names.is_empty(), "{names:?}");
    let (_, findings) = of("Key.java", &code.replace("\"...\\n\" +", ""));
    assert_eq!(findings, [("review/not-identified", Severity::High)]);
}
