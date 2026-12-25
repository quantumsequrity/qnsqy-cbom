use super::*;
use crate::model::{Inventory, Severity};
use crate::output::cyclonedx::{self, CdxOptions, SpecVersion};
use crate::output::{sarif, text};
use crate::scan::{scan, ScanOptions};
use base64::Engine as _;
use std::time::Duration;

pub(super) const NOW: i64 = 1_798_000_000;

/// The finds in a text, as `algorithm@line`.
pub(super) fn finds(language: Language, text: &str) -> Vec<String> {
    let data = text.as_bytes();
    let mut code = Code::new(language, data, split(language, data));
    code.look();
    code.finds
        .iter()
        .map(|find| format!("{}@{}", find.spec.name(), find.line))
        .collect()
}

/// A scan of a folder with these files.
pub(super) fn scanned<T: AsRef<[u8]>>(files: &[(&str, T)], options: &ScanOptions) -> Inventory {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in files {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    scan(&[dir.path().to_path_buf()], options).unwrap()
}

/// The calls that a scan finds in one file, as `algorithm@line`.
pub(super) fn found(name: &str, text: &str) -> Vec<String> {
    found_in(name, text.as_bytes())
}

/// The same for the bytes of a file.
pub(super) fn found_in(name: &str, data: &[u8]) -> Vec<String> {
    let inv = scanned(&[(name, data)], &ScanOptions::at(NOW));
    let mut all: Vec<String> = inv
        .assets()
        .flat_map(|asset| {
            let places = asset.occurrences.iter();
            places.map(|place| format!("{}@{}", asset.name, place.line.unwrap_or(0)))
        })
        .collect();
    all.sort();
    all
}

/// The CBOM of an inventory.
fn document(inv: &Inventory, version: SpecVersion) -> serde_json::Value {
    let options = CdxOptions {
        spec: version,
        serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
        timestamp: "2026-12-22T00:00:00Z".to_string(),
        tool_sha256: None,
        findings_as_vulnerabilities: true,
    };
    cyclonedx::document(inv, &options)
}

/// The findings about an entry, by rule and severity.
pub(super) fn judged(inv: &Inventory, name: &str) -> Vec<(&'static str, Severity)> {
    inv.findings
        .iter()
        .filter(|finding| finding.asset_name == name)
        .map(|finding| (finding.rule, finding.severity))
        .collect()
}

const OLD_JAVA: &str = "class A {\n  void f(String name) throws Exception {\n    \
     Cipher.getInstance(\"DES/ECB/PKCS5Padding\");\n    MessageDigest.getInstance(\"MD5\");\n    \
     MessageDigest.getInstance(\"SHA-1\");\n    MessageDigest.getInstance(name);\n    \
     Signature.getInstance(\"MD5withRSA\");\n  }\n}\n";

#[test]
fn comments_and_texts_give_nothing_and_a_call_in_them_neither() {
    for (language, text) in [
        (Language::C, "/* MD5_Init(&c); */\n// SHA1(a, b, c);\nchar *a = \"MD4(x, y, z)\";\n#define X MD5_Init(&c)\n"),
        (Language::Java, "/** Cipher.getInstance(\"DES\") */ String s = \"Cipher.getInstance(\\\"DES\\\")\";"),
        (Language::Python, "import hashlib\n# hashlib.md5()\n'''hashlib.md5()'''\nx = \"hashlib.md5()\"\n"),
        (Language::Go, "import \"crypto/md5\"\n// md5.New()\nvar a = `md5.New()`\n"),
        (Language::Rust, "/* /* */ Md5::new() */ let a = r#\"Md5::new()\"#; // Md5::new()\n"),
        (Language::JavaScript, "// createHash('md5')\nlet a = `createHash('md5')`, b = /createHash('md5')/;"),
        (Language::CSharp, "/// MD5.Create()\nvar a = @\"MD5.Create()\"\" MD5.Create()\";"),
        (Language::Basic, "' MD5.Create()\nREM MD5.Create()\nx = \"MD5.Create()\"\n"),
        (Language::Php, "md5('x') <?php # md5('x')\n$a = \"md5('x')\"; /* md5('x') */ ?> md5('x')"),
        (Language::Perl, "use Digest::MD5;\n# md5_hex('x')\n$a = \"md5_hex('x')\";\n=pod\n\nmd5_hex('x')\n\n=cut\n"),
        (Language::Ruby, "# Digest::MD5.new\n=begin\nDigest::MD5.new\n=end\na = 'Digest::MD5.new'\n"),
        (Language::Pascal, "{ MD5_Init(c) } (* MD5_Init(c) *) // MD5_Init(c)\nx := 'MD5_Init(c)';"),
        (Language::Cobol, "      * CALL \"MD5_Init\"\n           DISPLAY 'CALL \"MD5_Init\"'.\n"),
        (Language::Sql, "-- md5('x')\n/* md5('x') */ SELECT 'md5(''x'')', \"md5(x)\" FROM t;"),
        (Language::Shell, "# md5sum x\necho 'openssl md5 x' \"openssl md5 x\"\n"),
        (Language::PowerShell, "# Get-FileHash x -Algorithm MD5\n<# Get-FileHash x -Algorithm MD5 #>\n$a = 'Get-FileHash x -Algorithm MD5'\n"),
    ] {
        assert_eq!(finds(language, text), Vec::<String>::new(), "{language:?}");
    }
}

#[test]
fn a_function_of_the_program_with_a_known_name_is_not_one_of_a_library() {
    assert!(finds(
        Language::C,
        "static int SHA1(char *a) { return 1; }\nint main(void) { return SHA1(\"x\"); }"
    )
    .is_empty());
    assert!(finds(
        Language::Python,
        "def md5(x):\n    return x\n\nmd5(1)\nself.md5(2)\n"
    )
    .is_empty());
    assert!(finds(
        Language::JavaScript,
        "function createHash(a) { return a; }\ncreateHash('md5');"
    )
    .is_empty());
    // A declaration of a function of a library is none of these.
    assert_eq!(
        finds(
            Language::C,
            "int MD5_Init(MD5_CTX *c);\nvoid f(MD5_CTX *c) { MD5_Init(c); }"
        ),
        ["MD5@2"]
    );
}

#[test]
fn a_name_from_a_variable_is_settled_by_the_file_or_said_to_be_open() {
    let java = |text: &str| finds(Language::Java, text);
    assert_eq!(
        java("String a = \"DES\"; Cipher.getInstance(a);"),
        ["DES@1"]
    );
    // Two values: which one it is, is not known.
    for text in [
        "String a = \"DES\"; a = \"AES\"; Cipher.getInstance(a);",
        "Cipher f(String a) { return Cipher.getInstance(a); }",
        "Cipher.getInstance(old ? \"DES\" : \"AES\");",
        "Cipher.getInstance(NAMES[2]);",
        "Cipher.getInstance(Settings.get(\"DES\"));",
    ] {
        assert_eq!(java(text), ["Unknown (chosen at run time)@1"], "{text}");
    }
    // A name put together from texts, and one of which the family stands.
    assert_eq!(
        java("Cipher.getInstance(\"DES/\" + \"ECB/NoPadding\");"),
        ["DES-ECB@1"]
    );
    assert_eq!(
        java("Cipher.getInstance(\"Blowfish/\" + mode);"),
        ["Blowfish@1"]
    );
    // A class under another name that the file gives it.
    for text in [
        "using H = System.Security.Cryptography.MD5CryptoServiceProvider;\nvar a = new H();",
        "using H = System.Security.Cryptography.MD5;\nvar a = H.Create();",
    ] {
        assert_eq!(finds(Language::CSharp, text), ["MD5@2"], "{text}");
    }
    // An algorithm this tool does not know is said by its name.
    assert_eq!(
        java("Cipher.getInstance(\"Foo/CBC\");"),
        ["Unknown (Foo/CBC)@1"]
    );
}

#[test]
fn a_secret_where_a_name_belongs_is_not_shown() {
    // Filler that looks like a key and like a password.
    let key = base64::engine::general_purpose::STANDARD.encode((b'A'..=b'h').collect::<Vec<u8>>());
    for secret in [key.as_str(), "p4ssw0rd!2024 x", "0123456789abcdef0123"] {
        let source = format!(
            "crypto.createHash('{secret}');\ncrypto.createHmac('md5', '{secret}');\n\
             crypto.createCipheriv('des-cbc', '{secret}', '{secret}');\n"
        );
        let inv = scanned(&[("a.js", &source)], &ScanOptions::at(NOW));
        let cbom = document(&inv, SpecVersion::V1_6).to_string();
        for output in [cbom, text::report(&inv), sarif::document(&inv).to_string()] {
            assert!(!output.contains(secret), "{secret} is shown");
        }
        assert_eq!(inv.assets().filter(|asset| is_call(asset)).count(), 3);
    }
}

#[test]
fn the_judgement_says_what_a_call_does_not_show() {
    let inv = scanned(&[("A.java", OLD_JAVA)], &ScanOptions::at(NOW));
    assert_eq!(
        judged(&inv, "MD5"),
        [("weak/broken-hash", Severity::Medium)]
    );
    assert_eq!(
        judged(&inv, "SHA-1"),
        [
            ("weak/sha1-call", Severity::Low),
            // SHA-1 ends with 2030 wherever it is used.
            ("lifecycle/hash-function-ends", Severity::Low),
        ]
    );
    // The hash of a signature keeps its severity.
    assert!(judged(&inv, "RSA-PKCS1-1.5-MD5").contains(&("weak/broken-hash", Severity::Critical)));
    assert!(judged(&inv, "DES-ECB").contains(&("weak/des", Severity::Critical)));
    let of = |rule: &str| {
        inv.findings
            .iter()
            .find(|finding| finding.rule == rule)
            .unwrap()
    };
    assert!(of("weak/broken-hash")
        .message
        .contains("ever runs is not known"));
    let md5 = inv
        .findings
        .iter()
        .find(|finding| finding.asset_name == "MD5")
        .unwrap();
    assert!(md5.message.contains("does not show what the hash is for"));
    assert_eq!(md5.location.as_ref().unwrap().line, Some(4));
    let open = of("review/not-identified");
    assert!(open.message.contains("takes its algorithm from a variable"));
    // The same MD5 in a setting or a file keeps the judgement it had.
    assert!(inv.findings.iter().all(|finding| inv
        .get(&finding.asset)
        .is_some_and(|asset| asset.basis == Basis::Mentioned)));
}

#[test]
fn every_report_says_what_was_read_and_nothing_where_there_is_no_code() {
    let with = scanned(&[("A.java", OLD_JAVA)], &ScanOptions::at(NOW));
    let without = scanned(&[("a.txt", "MD5_Init(&c);\n")], &ScanOptions::at(NOW));
    let mut off = ScanOptions::at(NOW);
    off.limits.code = false;
    let off = scanned(&[("A.java", OLD_JAVA)], &off);
    let reports = |inv: &Inventory| {
        [
            text::report(inv),
            crate::output::html::report(inv, ""),
            crate::output::tables::markdown(inv),
            sarif::document(inv).to_string(),
            document(inv, SpecVersion::V1_6).to_string(),
        ]
    };
    for report in reports(&with) {
        assert!(report.contains("Program code: 1 file was read"), "{report}");
    }
    for inv in [&without, &off] {
        assert_eq!(inv.assets().count(), 0);
        for report in reports(inv) {
            assert!(!report.contains("Program code"), "{report}");
            assert!(!report.contains("scan.codeFiles"), "{report}");
        }
    }
    assert_eq!(off.scan.options["code"], "false");
    assert!(!with.scan.options.contains_key("code"));
}

#[test]
fn every_file_whose_calls_are_read_counts_as_program_code() {
    // The number of files with code, those read in part, and the calls.
    let read = |name: &str, text: &str| {
        let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
        let mut calls: Vec<String> = inv
            .assets()
            .flat_map(|a| a.occurrences.iter().map(move |o| (a, o.line.unwrap_or(0))))
            .map(|(asset, line)| format!("{}@{line}", asset.name))
            .collect();
        calls.sort();
        let says = "Program code: 1 file was read, by its calls";
        let counted = inv.scan.code_files == 1;
        assert_eq!(text::report(&inv).contains(says), counted, "{name}");
        let cyclonedx = document(&inv, SpecVersion::V1_6).to_string();
        assert_eq!(cyclonedx.contains("scan.codeFiles"), counted, "{name}");
        (inv.scan.code_files, inv.scan.partly_read, calls.join(" "))
    };
    let ruby = "<p>x</p>\n<% Digest::MD5.hexdigest('a') %>\n";
    let elixir = "<p>x</p>\n<%= :crypto.hash(:md5, a) %>\n";
    let java = "<p>x</p>\n<% MessageDigest.getInstance(\"MD5\"); %>\n";
    let browser = "<p>x</p>\n<script>crypto.createHash('md5')</script>\n";
    let step = "jobs:\n  a:\n    steps:\n      - run: openssl dgst -md5 a\n";
    for (name, text, calls) in [
        ("a.erb", ruby, "MD5@2"),
        ("a.html.erb", ruby, "MD5@2"),
        ("A.ERB", ruby, "MD5@2"),
        ("a.rhtml", ruby, "MD5@2"),
        (
            "a.ejs",
            "<p>x</p>\n<% crypto.createHash('md5') %>\n",
            "MD5@2",
        ),
        (
            "A.Ejs",
            "<p>x</p>\n<% crypto.createHash('md5') %>\n",
            "MD5@2",
        ),
        ("a.html.eex", elixir, "MD5@2"),
        ("a.EEX", elixir, "MD5@2"),
        ("a.heex", elixir, "MD5@2"),
        ("a.leex", elixir, "MD5@2"),
        // Cut off half way: the code goes on to the end of the file.
        ("a.erb", "<p>x</p>\n<% Digest::MD5.hexdigest('a')", "MD5@2"),
        // The code calls nothing that is known, or is the one of the browser.
        ("a.erb", "<p><%= @name %></p>\n", ""),
        ("a.erb", browser, "MD5@2"),
        // As before.
        ("a.jsp", java, "MD5@2"),
        ("a.JSP", java, "MD5@2"),
        ("a.jsp", "<p>x</p>\n", ""),
        ("a.html", browser, "MD5@2"),
        ("a.vue", browser, "MD5@2"),
        ("a.c", "", ""),
        // Commands between settings.
        ("a.yml", step, "MD5@4"),
        (
            "a.service",
            "[Service]\nExecStart=/usr/bin/openssl dgst -md5 a\n",
            "MD5@2",
        ),
        ("a.crontab", "0 0 * * * root openssl dgst -md5 a\n", "MD5@1"),
        ("Dockerfile", "FROM a\nRUN openssl dgst -md5 a\n", "MD5@2"),
        ("Makefile", "a:\n\topenssl dgst -md5 a\n", "MD5@2"),
    ] {
        assert_eq!(
            read(name, text),
            (1, 0, calls.to_string()),
            "{name}: {text}"
        );
    }
    // Nothing in them is code.
    for (name, text) in [
        ("a.erb", "<p>Digest::MD5.hexdigest('a')</p>\n"),
        ("a.erb", "<%# Digest::MD5.hexdigest('a') %>\n<%% a %>\n"),
        ("a.ejs", "<p>x</p>\n"),
        ("a.eex", "<p>x</p>\n"),
        ("a.erb", ""),
        ("a.html", "<p>x</p>\n"),
        ("a.rhtml", "<p>x</p>\n"),
        ("a.yml", "a: 1\n"),
        ("a.service", "[Unit]\nDescription=a\n"),
        ("a.crontab", "# openssl dgst -md5 a\n"),
    ] {
        assert_eq!(read(name, text), (0, 0, String::new()), "{name}: {text}");
    }
}

#[test]
fn a_template_of_settings_counts_as_code_and_keeps_its_settings() {
    // What the template sets and this tool does not understand is still told.
    let text = "port = <%= @port %>\ncipher_to_use = \"RC4-SHA\"\n";
    let inv = scanned(&[("some.conf.erb", text)], &ScanOptions::at(NOW));
    let plain = scanned(&[("some.conf", text)], &ScanOptions::at(NOW));
    assert_eq!((inv.scan.code_files, plain.scan.code_files), (1, 0));
    for (inv, name) in [(&inv, "some.conf.erb"), (&plain, "some.conf")] {
        assert_eq!(inv.scan.not_understood, 1, "{name}");
        let told = format!("{name}:2: a cipher suite");
        assert!(text::report(inv).contains(&told), "{name}");
    }
}

#[test]
fn a_template_in_an_old_encoding_is_read_as_text_once() {
    for (name, rest) in [("a.erb", "<%= @a %>"), ("a.jsp", "<%= a %>")] {
        let text = [b"<p>\xe4</p>\n", rest.as_bytes()].concat();
        let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
        assert_eq!(
            (inv.scan.code_files, inv.scan.partly_read),
            (1, 0),
            "{name}"
        );
    }
}

#[test]
fn an_algorithm_in_a_file_and_in_a_call_is_counted_once() {
    let mut inv = Inventory::new(10);
    let spec = names::parse("RSA-2048").unwrap();
    let mut found = Found::default();
    found.add(Asset::algorithm(
        spec.clone(),
        Basis::Read,
        Occurrence::at("a.key"),
    ));
    inv.absorb(found);
    assert_eq!(text::counts(&inv).algorithms, 1);
    let find = Find {
        spec,
        function: None,
        line: 3,
        symbol: "RSA.Create".into(),
        step: false,
        rounds: None,
        note: None,
        hash_is_open: false,
        constant: None,
    };
    let mut found = Found::default();
    found.add(asset("a.cs", find));
    inv.absorb(found);
    assert_eq!(inv.assets().count(), 2);
    assert_eq!(text::counts(&inv).algorithms, 1);
    assert_eq!(text::quantum_counts(&inv).values().sum::<usize>(), 1);
}

#[test]
fn a_document_reads_back_to_the_same_judgement() {
    let inv = scanned(&[("A.java", OLD_JAVA)], &ScanOptions::at(NOW));
    for version in [SpecVersion::V1_6, SpecVersion::V1_7] {
        let cbom = document(&inv, version);
        let back = crate::ingest::read(cbom, "own.cdx.json", NOW, 100).unwrap();
        let mut back = back.inventory;
        crate::assess::assess(&mut back);
        let said = |inv: &Inventory| -> Vec<(String, &'static str, Severity, String)> {
            inv.findings
                .iter()
                .map(|f| (f.asset.clone(), f.rule, f.severity, f.message.clone()))
                .collect()
        };
        assert_eq!(said(&inv), said(&back));
    }
    for asset in inv.assets() {
        crate::ingest::must_read_back(asset);
    }
}

/// `umac64_set_key` can only be UMAC. `balloon` and `hmac_update` are short
/// names of nettle too, but anything can have them.
#[test]
fn a_short_name_of_nettle_counts_where_it_can_be_nothing_else() {
    let code = "#include <nettle/umac.h>\nvoid f(void) {\n    umac64_set_key(&u, key);\n    siv_cmac_aes128_set_key(&s, key);\n    poly1305_aes_set_key(&p, key);\n    sm4_set_encrypt_key(&c, key);\n    balloon(&b, 3);\n    hmac_update(&h, 4, in);\n    pss_encode_mgf1(m, 2047);\n}\n";
    assert_eq!(
        found("a.c", code),
        ["AES-128-SIV@4", "Poly1305-AES@5", "SM4@6", "UMAC-64@3"]
    );
}

/// A file without one of the quick words is not read further. A call that none
/// of them stands in would be missed without a word about it.
#[test]
fn every_call_of_the_tables_passes_the_quick_look() {
    // The short names of nettle count in C only, where its headers give them.
    let mut of_c = Names::new(Language::C).known;
    let short: Vec<String> = of_c
        .iter()
        .filter_map(|name| name.strip_prefix("nettle_"))
        .map(str::to_string)
        .collect();
    let quick = QUICK.get(&Language::C).unwrap();
    let mut missed: Vec<String> = short
        .iter()
        .filter(|name| !quick.is_match(name.as_bytes()))
        .map(|name| format!("C {name}"))
        .collect();
    of_c.retain(|name| !short.contains(name));
    for language in Language::ALL {
        let rows = calls::of(language).iter().flat_map(|rows| rows.iter());
        // Each call as it stands in a file, with the import that it needs.
        let mut names: Vec<String> = rows
            .map(|(call, _, _)| match language {
                Language::Go => format!("import \"{call}"),
                _ => call.trim_start_matches("*.").to_string(),
            })
            .collect();
        if language.calls_c() || language == Language::Cobol {
            names.extend(
                of_c.iter()
                    .chain(&constants_of_c())
                    .map(|name| match language {
                        Language::Go => format!("C.{name}"),
                        Language::Perl => format!("Net::SSLeay::{name}"),
                        _ => name.clone(),
                    }),
            );
        }
        let of_tables: Vec<&str> = match language {
            Language::CSharp | Language::Basic | Language::PowerShell => calls::DOTNET_CLASSES
                .iter()
                .map(|(name, _)| *name)
                .collect(),
            Language::Ruby => calls::RUBY_HASHES.iter().map(|(name, _)| *name).collect(),
            Language::Rust => rust_tables::crates().collect(),
            Language::Shell => calls::COMMANDS.to_vec(),
            _ => Vec::new(),
        };
        names.extend(of_tables.into_iter().map(str::to_string));
        match language {
            Language::CSharp | Language::Basic | Language::PowerShell => {
                names.extend(dotnet_tables::written());
            }
            Language::Python => names.extend(
                [
                    "cryptography",
                    "Crypto",
                    "Cryptodome",
                    "hashlib",
                    "hmac",
                    "ssl",
                    "nacl",
                    "bcrypt",
                    "argon2",
                    "passlib",
                    "paramiko",
                    "OpenSSL",
                ]
                .map(|package| format!("import {package}\n")),
            ),
            _ => {}
        }
        if language == Language::Pascal {
            names.extend(pascal::names_of_calls());
        }
        let quick = QUICK.get(&language).unwrap();
        missed.extend(
            names
                .iter()
                .filter(|name| !quick.is_match(name.as_bytes()))
                .map(|name| format!("{language:?} {name}")),
        );
    }
    missed.sort();
    missed.dedup();
    assert!(missed.is_empty(), "{} calls: {missed:#?}", missed.len());
}

/// The constants of C libraries, and the beginnings of those that are read by
/// their words.
fn constants_of_c() -> Vec<String> {
    functions::named_constants()
        .chain(CONSTANTS)
        .map(str::to_string)
        .collect()
}

#[test]
fn broken_and_hostile_code_ends_soon() {
    let many = 60_000;
    let cases: Vec<(Language, String)> = vec![
        (Language::C, "MD5(".repeat(many)),
        (
            Language::C,
            format!("{}{}", "MD5(".repeat(many), ")".repeat(many)),
        ),
        (Language::C, "/*".repeat(many)),
        (Language::C, "MD5_Init(\"".repeat(many)),
        (Language::Java, "Cipher.getInstance(\"${".repeat(many)),
        (Language::Java, "\"${\"${".repeat(many)),
        (Language::Java, "a.".repeat(many)),
        (Language::Python, "def f(".repeat(many)),
        (
            Language::Python,
            format!(
                "import hmac\n{}{}",
                "hmac.new(1,2,".repeat(many),
                ")".repeat(many)
            ),
        ),
        (Language::Python, "from a import (".repeat(many)),
        (Language::JavaScript, "`${".repeat(many)),
        (Language::JavaScript, "createHash(/".repeat(many)),
        (Language::Ruby, "<<A ".repeat(many)),
        (Language::Ruby, "%w(".repeat(many)),
        (Language::Ruby, "OpenSSL::Digest.new ".repeat(many)),
        (Language::Perl, "q{".repeat(many)),
        (Language::Perl, "Digest::MD5->new s/".repeat(many)),
        (Language::Php, "<?php ".repeat(many)),
        (Language::Php, "define('md5', ".repeat(many)),
        (Language::Rust, "Hmac::<".repeat(many)),
        (Language::Rust, "type X = Hmac<".repeat(many)),
        (
            Language::CSharp,
            "new MD5CryptoServiceProvider { Mode = ".repeat(many / 4),
        ),
        (Language::Basic, "Dim a As New ".repeat(many)),
        (Language::Pascal, "function MD5_Init(".repeat(many)),
        (Language::Cobol, "CALL \"MD5_Init\" ".repeat(many)),
        (Language::Sql, "md5(''".repeat(many)),
        (Language::Shell, "env openssl md5 ".repeat(many)),
        (Language::Shell, "$(openssl \"".repeat(many)),
        (Language::Shell, "xargs -0 -0 -0 -0 md5sum ".repeat(many)),
        (Language::PowerShell, "\"$(".repeat(many)),
        (Language::PowerShell, "[MD5]::Create ".repeat(many)),
        (Language::Go, "import (\"crypto/md5\" ".repeat(many)),
        // The readers with a memory of the whole file.
        (Language::Cobol, "CALL \"CSNBENC\" USING ".repeat(many)),
        (
            Language::Cobol,
            format!(
                "01 R.\n{}{}",
                "05 F PIC X(8).\nMOVE \"CBC\" TO F.\n".repeat(many / 8),
                "CALL \"CSNBENC\" USING A B C D E F G H I R J K.\n".repeat(many / 8)
            ),
        ),
        (Language::Cobol, "MOVE A TO B IF ELSE ".repeat(many)),
        (Language::C, "CSNBENC(memcpy(a, \"CBC\", ".repeat(many)),
        (
            Language::C,
            "CCCrypt(kCCEncrypt, kCCAlgorithmDES, ".repeat(many),
        ),
        (Language::C, "gcry_sexp_build(\"(genkey (rsa\"".repeat(many)),
        (Language::Sql, "x := dbms_crypto.hash(x, x); ".repeat(many)),
        (Language::Sql, "dbms_crypto.encrypt_des + ".repeat(many)),
        (
            Language::Sql,
            "create symmetric key a with algorithm = ".repeat(many),
        ),
        (
            Language::Sql,
            "create certificate a with subject ".repeat(many),
        ),
        (Language::Sql, "crypt(a, gen_salt(".repeat(many)),
        (Language::Sql, "key password(1) ".repeat(many)),
        (Language::Sql, "aes_encrypt(a, encrypt(".repeat(many)),
        (Language::Sql, "identified via a or ".repeat(many)),
        (Language::Sql, "set old_passwords = 1, ".repeat(many)),
        (
            Language::Sql,
            "set statement old_passwords = 1, ".repeat(many),
        ),
        (
            Language::Java,
            format!(
                "org.bouncycastle {}{}",
                "new CBCBlockCipher(".repeat(many),
                ")".repeat(many)
            ),
        ),
        (
            Language::Java,
            format!("org.bouncycastle {}", "a = new HMac(a); ".repeat(many)),
        ),
        (
            Language::JavaScript,
            format!("'crypto-js' {}", "AES.encrypt(".repeat(many)),
        ),
        (Language::Pascal, "x := TDCP_des.Create(".repeat(many)),
        (Language::Pascal, "x.Init(x.KeySize := ks128, ".repeat(many)),
        (Language::Pascal, "x: TDCP_des; y(TDCP_md5, ".repeat(many)),
        (Language::Pascal, "x.HashId := 'native.".repeat(many)),
        (Language::Perl, "Crypt::CBC->new(-cipher => ".repeat(many)),
        (Language::Go, "func (a b) New(".repeat(many)),
    ];
    for (language, text) in cases {
        let start = crate::worktime::used();
        let shown: String = text.chars().take(20).collect();
        let found = finds(language, &text);
        assert!(found.len() <= MOST_FINDS, "{language:?} {shown}");
        let took = crate::worktime::used() - start;
        assert!(
            took < Duration::from_secs(20),
            "{language:?} {shown}: {took:?}"
        );
    }
    // What a limit cut short is said to be read in part only.
    let calls = "MD5_Init(&c);\n".repeat(MOST_FINDS + 1);
    let inv = scanned(
        &[("a.c", &format!("void f(void) {{ {calls} }}"))],
        &ScanOptions::at(NOW),
    );
    assert!(inv.scan.is_incomplete());
    // Any bytes at all.
    let noise: Vec<u8> = (0..200_000u32)
        .map(|n| u8::try_from((n.wrapping_mul(2_654_435_761) >> 13) & 0xff).unwrap())
        .collect();
    for language in Language::ALL {
        let mut code = Code::new(language, &noise, split(language, &noise));
        code.look();
    }
}

#[test]
fn the_language_is_told_by_the_name_or_the_first_line() {
    for (ending, language) in [
        ("c", Language::C),
        ("kt", Language::Java),
        ("pas", Language::Pascal),
        ("cbl", Language::Cobol),
        ("ps1", Language::PowerShell),
    ] {
        assert_eq!(Language::of_ending(ending), Some(language));
    }
    assert_eq!(Language::of_ending("txt"), None);
    for (line, language) in [
        ("#!/bin/sh\n", Some(Language::Shell)),
        ("#!/usr/bin/env python3\n", Some(Language::Python)),
        ("#!/usr/bin/env -S perl -w\n", Some(Language::Perl)),
        ("#!/usr/bin/python2.7", Some(Language::Python)),
        ("#!/bin/unknown\n", None),
        ("no script", None),
    ] {
        assert_eq!(Language::of_first_line(line.as_bytes()), language, "{line}");
    }
}

#[test]
fn the_old_interface_of_windows_is_read_by_name_and_by_number() {
    let calls = finds(
        Language::C,
        "void f(ALG_ID pick) {
CryptCreateHash(p, CALG_SHA, 0, 0, &h);
CryptDeriveKey(p, CALG_RC4, h, 0x00280000 | CRYPT_EXPORTABLE, &k);
CryptGenKey(p, CALG_AES_256, 0, &k);
CryptCreateHash(p, pick, 0, 0, &h);
CryptCreateHash(p, (ALG_ID)0x8003, 0, 0, &h);
CryptDeriveKey(p, CALG_RC2, h, 128 << 16, &k);
CryptHashCertificate(p, CALG_MD2, 0, a, b, c, &d);
s.HashAlgorithm.pszObjId = szOID_RSA_MD5;
if (strcmp(o, szOID_RSA_MD4) == 0) return szOID_COMMON_NAME;
}",
    );
    assert_eq!(
        calls,
        [
            "SHA-1@2",
            "RC4-40@3",
            "AES-256@4",
            "Unknown (chosen at run time)@5",
            "MD5@6",
            "RC2-128@7",
            "MD2@8",
            "MD5@9",
        ]
    );
    let calls = finds(
        Language::CSharp,
        "class A { private const uint CALG_MD5 = 0x00008003;
static uint ALG = 0x8004;
[DllImport(\"advapi32.dll\")] static extern bool CryptCreateHash(IntPtr p, uint Algid, IntPtr k, uint f, ref IntPtr h);
void F(uint pick) {
CryptCreateHash(p, CALG_MD5, IntPtr.Zero, 0, ref h);
CryptDeriveKey(p, 0x6603, h, 0, ref k);
CryptCreateHash(p, ALG, IntPtr.Zero, 0, ref h);
CryptCreateHash(p, pick, IntPtr.Zero, 0, ref h);
}}",
    );
    assert_eq!(
        calls,
        [
            "MD5@5",
            "3DES@6",
            "SHA-1@7",
            "Unknown (chosen at run time)@8"
        ]
    );
    let calls = finds(
        Language::Basic,
        "Private Declare Function CryptDeriveKey Lib \"advapi32.dll\" (ByVal p As Long, ByVal Algid As Long) As Long
Private Const CALG_RC4 = &H6801
Private Const CALG_MD5 = ((ALG_CLASS_HASH Or ALG_TYPE_ANY) Or ALG_SID_MD5)
Sub F()
If CryptCreateHash(p, CALG_MD5, 0&, 0&, h) = 0 Then Exit Sub
CryptDeriveKey p, CALG_RC4, h, &H800000, k
CryptDeriveKey p, &H6602&, h, 0, k
r = CryptCreateHash(p, 32772, 0&, 0&, h)
End Sub",
    );
    assert_eq!(calls, ["MD5@5", "RC4-128@6", "RC2@7", "SHA-1@8"]);
    let calls = finds(
        Language::Pascal,
        "unit U;
const MINE = $8003;
begin
CryptCreateHash(p, MINE, 0, 0, @h);
CryptDeriveKey(p, $6801, h, 40 shl 16, @k);
end;",
    );
    assert_eq!(calls, ["MD5@4", "RC4-40@5"]);
}

#[test]
fn a_key_pair_of_windows_is_what_the_type_of_its_provider_says() {
    let of = |provider: &str, call: &str| {
        finds(
            Language::C,
            &format!("void f() {{ CryptAcquireContextA(&p, 0, 0, {provider}, 0);\n{call};\n}}"),
        )
    };
    for (provider, call, want) in [
        (
            "PROV_RSA_FULL",
            "CryptGenKey(p, AT_KEYEXCHANGE, 0x02000000, &k)",
            "RSA-512@2",
        ),
        (
            "1",
            "CryptGenKey(p, AT_SIGNATURE, RSA1024BIT_KEY | 1, &k)",
            "RSA-1024@2",
        ),
        (
            "PROV_RSA_AES",
            "CryptGenKey(p, 1, 2048 << 16, &k)",
            "RSA-2048@2",
        ),
        ("PROV_DSS", "CryptGenKey(p, AT_SIGNATURE, 0, &k)", "DSA@2"),
        (
            "PROV_DSS_DH",
            "CryptGenKey(p, AT_KEYEXCHANGE, 0, &k)",
            "FFDH@2",
        ),
        // It has no key pair of this kind, or its type is open.
        (
            "PROV_DSS",
            "CryptGenKey(p, AT_KEYEXCHANGE, 0, &k)",
            "Unknown (chosen at run time)@2",
        ),
        (
            "type",
            "CryptGenKey(p, AT_SIGNATURE, 0, &k)",
            "Unknown (chosen at run time)@2",
        ),
        (
            "PROV_FORTEZZA",
            "CryptGenKey(p, 2, 0, &k)",
            "Unknown (chosen at run time)@2",
        ),
    ] {
        assert_eq!(of(provider, call), [want], "{provider} {call}");
    }
    // The provider is chosen behind another statement.
    let behind = "void f() { a = 1;\nCryptAcquireContext(&p, 0, 0, PROV_RSA_FULL, 0);\nCryptGenKey(p, 1, 0, &k); }";
    assert_eq!(finds(Language::C, behind), ["RSA@3"]);
    // Two sizes, or a number that is none.
    let odd = of("1", "CryptGenKey(p, 1, 0x02000000 | 0x04000000, &k)");
    assert_eq!(odd, ["RSA@2"]);
    assert_eq!(of("1", "CryptGenKey(p, 1, 0x00010001, &k)"), ["RSA@2"]);
}
