//! Tests of the calls in RPG, PL/I, REXX, the assembler of the mainframe and
//! Swift, and of what is said about languages that are not read.

use super::tests::{finds, scanned, NOW};
use super::*;
use crate::output::cyclonedx::{self, CdxOptions, SpecVersion};
use crate::output::{html, sarif, spdx, tables, text};
use crate::scan::ScanOptions;
use std::time::Duration;

const OPEN: &str = "Unknown (chosen at run time)";
const BY_LENGTH: &str = "Unknown (DES or 3DES in CBC mode by the length of the key)";

/// A line of RPG in columns: the kind of the line, and what stands in which
/// column, counted from 1.
fn columns(form: char, parts: &[(usize, &str)]) -> String {
    let mut line = format!("     {form}");
    for (column, text) in parts {
        while line.len() < column - 1 {
            line.push(' ');
        }
        line.push_str(text);
    }
    line.push('\n');
    line
}

#[test]
fn rpg_calls_by_prototype_name_and_list() {
    // The older language: the operation in column 28.
    let old = [
        "      * CALL 'QC3CALHA' in a comment\n".to_string(),
        columns('C', &[(28, "CALL "), (33, "'QC3GENSK'")]),
        columns('C', &[(28, "PARM 23"), (43, "TYPE")]),
        columns('C', &[(28, "PARM 16"), (43, "SIZE")]),
    ]
    .concat();
    assert_eq!(finds(Language::Rpg, &old), ["RC2@2"]);
    // A list of parameters with a name.
    let list = [
        columns('C', &[(12, "KEYS"), (26, "PLIST")]),
        columns('C', &[(26, "PARM"), (50, "KIND")]),
        columns('C', &[(26, "PARM"), (50, "SIZE")]),
        columns('C', &[(26, "Z-ADD"), (36, "20"), (50, "KIND")]),
        columns('C', &[(26, "CALL"), (36, "'QC3GENSK'"), (50, "KEYS")]),
    ]
    .concat();
    assert_eq!(finds(Language::Rpg, &list), ["DES@5"]);
    // A long name on a line of its own, and the prototype behind it.
    let long = [
        columns('D', &[(8, "Qc3CalculateHash_of_this_program...")]),
        columns('D', &[(24, "PR"), (44, "ExtProc('Qc3CalculateHash')")]),
        columns('D', &[(8, "Kind"), (24, "DS")]),
        columns('D', &[(9, "Number"), (40, "10I 0 Inz(1)")]),
        columns(
            'C',
            &[(26, "CallP"), (36, "Qc3CalculateHash_of_this_program(")],
        ),
        columns('C', &[(36, "Text:Len:'DATA0100':Kind:'ALGD0500')")]),
    ]
    .concat();
    assert_eq!(finds(Language::Rpg, &long), ["MD5@5"]);
    // The names that `/copy QC3CCI` brings in, a value over one more name, and
    // a text over two lines, as in the example of IBM's manual.
    let example = [
        columns(
            'D',
            &[
                (7, "CrtAlgCtx"),
                (24, "pr"),
                (44, "extproc('Qc3CreateAlgorithmContext')"),
            ],
        ),
        columns('D', &[(7, "keyType"), (24, "s"), (33, "    10i 0")]),
        columns('C', &[(26, "eval"), (36, "keyType = 22")]),
        columns('C', &[(26, "eval"), (36, "QC3D0200 = *loval")]),
        columns('C', &[(26, "eval"), (36, "QC3BCA = keyType")]),
        columns('C', &[(26, "eval"), (36, "QC3BL = 16")]),
        columns('C', &[(26, "eval"), (36, "QC3MODE = '1'")]),
        columns('C', &[(26, "callp"), (36, "Print('Error occurred -")]),
        columns('C', &[(36, "        writing')")]),
        columns(
            'C',
            &[(26, "callp"), (36, "CrtAlgCtx( QC3D0200 :'ALGD0200'")],
        ),
        columns('C', &[(36, "           :AESctx :QUSEC)")]),
    ]
    .concat();
    assert_eq!(finds(Language::Rpg, &example), ["AES-CBC@10"]);
    // No prototype in the file: it comes with `/copy`.
    let copied = "**free\n/copy qsysinc/qrpglesrc,qc3cci\ndcl-ds a; kind int(10) inz(2); end-ds;\n\
                  Qc3CalculateHash(text : len : 'DATA0100' : a : 'ALGD0500' : '0');\n";
    assert_eq!(finds(Language::Rpg, copied), ["SHA-1@4"]);
}

#[test]
fn rpg_structures_and_values_are_followed_and_nothing_is_guessed() {
    let program = |body: &str| {
        format!(
            "**free\ndcl-ds base qualified template; kind int(10) inz(22); len int(10); mode char(1) \
             inz('1'); end-ds;\n{body}\nQc3EncryptData(t : l : 'DATA0100' : alg : 'ALGD0200' : k);\n"
        )
    };
    let of = |body: &str| finds(Language::Rpg, &program(body));
    assert_eq!(of("dcl-ds alg likeds(base) inz(*likeds);"), ["AES-CBC@4"]);
    // Without its values the other structure says nothing.
    let unknown = "Unknown (DES or 3DES or AES or RC2 by the algorithm description)@4";
    assert_eq!(of("dcl-ds alg likeds(base);"), [unknown]);
    assert_eq!(
        of("dcl-ds alg likeds(base); alg.kind = 20; alg.mode = '0';").len(),
        1
    );
    // One of two values.
    let one_of_two = "dcl-ds alg likeds(base);\nif old; alg.kind = 20; else; alg.kind = 22; endif;";
    assert_eq!(
        finds(Language::Rpg, &program(one_of_two)),
        [unknown.replace("@4", "@5")]
    );
    // A parameter with the name of a variable is not that variable.
    let hidden =
        "**free\ndcl-s rules char(8) inz('MD5');\ndcl-proc sum;\ndcl-pi *n; rules char(8); \
                  end-pi;\nCSNBOWH(rc : rs : l : d : 1 : rules : n : t);\nend-proc;\n";
    assert_eq!(finds(Language::Rpg, hidden), [format!("{OPEN}@5")]);
    // `x'16'` is no text and no number.
    let bits =
        "dcl-ds alg qualified; kind char(4) inz(x'00000016'); len int(10); mode char(1); end-ds;";
    assert_eq!(of(bits), [unknown]);
}

#[test]
fn pli_rules_come_from_declarations_and_assignments() {
    let rules = |lines: &str| {
        finds(
            Language::Pli,
            &format!("{lines}\n CALL CSNBOWH(RC, RS, EL, ED, N, R, L, T);\n"),
        )
    };
    assert_eq!(rules(" DCL R CHAR(16) INIT('MD5     ONLY');"), ["MD5@2"]);
    assert_eq!(
        rules(" DCL R(2) CHAR(8) INIT('RPMD-160', 'ONLY');"),
        ["RIPEMD-160@2"]
    );
    assert_eq!(rules(" R = 'SHA-1   ' || 'ONLY    ';"), ["SHA-1@2"]);
    assert_eq!(rules(" SUBSTR(R, 1, 8) = 'MD5';"), ["MD5@2"]);
    assert_eq!(rules(" DCL A CHAR(8) VALUE('MD5'); R = A;"), ["MD5@2"]);
    // What is not settled is said, and nothing is guessed.
    for open in [
        " R = NAME(2);",
        " R = 'MD5'; R ||= X;",
        " IF A THEN R = 'MD5'; ELSE R = 'SHA-1';",
        " DCL R CHAR(8) INIT((8)'X');",
        " DCL R BIT(8) INIT('01'B);",
        "",
    ] {
        assert_eq!(rules(open), [format!("{OPEN}@2")], "{open}");
    }
    // A name of its own for a service, and numbers of lines.
    let renamed = " DCL CIPHER ENTRY EXTERNAL('CSNBENC') OPTIONS(ASM);\n CALL CIPHER(RC, RS);\n";
    assert_eq!(finds(Language::Pli, renamed).len(), 1);
    let numbered = format!(
        "{:<72}00010000\n{:<72}00020000\n",
        " CALL CSNBOWH(RC, RS, EL, ED, N,", " 'MD5', L, T);"
    );
    assert_eq!(finds(Language::Pli, &numbered), ["MD5@1"]);
    // A comment, a text and a procedure of the same name are no calls.
    let none =
        " /* CALL CSNBENC(A); */ DCL S CHAR(9) INIT('CALL CSNBENC(A);'); PUT LIST(CSNBENC);\n";
    assert!(finds(Language::Pli, none).is_empty());
}

#[test]
fn rexx_commands_to_a_service() {
    let of = |text: &str| finds(Language::Rexx, text);
    let hash = "'rc rs xl xd one rules len text'";
    assert_eq!(
        of(&format!(
            "rules = 'MD5     '\naddress linkpgm 'CSNBOWH' {hash}\n"
        )),
        ["MD5@2"]
    );
    // The environment is chosen first, the command stands by itself.
    assert_eq!(
        of("rules='SHA-1'\naddress linkpgm\nif x then 'CSNBOWH rc rs xl xd one rules'\n"),
        ["SHA-1@3"]
    );
    // The name of the service in a variable.
    assert_eq!(
        of(&format!(
            "service = 'CSNBOWH'\nrules = 'MD5'\naddress linkpgm service {hash}\n"
        )),
        ["MD5@3"]
    );
    // Bits, a function, a value from outside: not known.
    for open in [
        "rules = 'D4C4F5'x",
        "rules = strip(kind)",
        "rules = 'MD5'\nparse upper arg rules",
        "",
    ] {
        let found = of(&format!("{open}\naddress linkpgm 'CSNBOWH' {hash}\n"));
        let line = open.lines().count().max(1) + 1;
        assert_eq!(found, [format!("{OPEN}@{line}")], "{open}");
    }
    // A message is no command, and neither is a comment in a comment.
    assert!(of("say 'CSNBOWH failed'\n/* /* */ 'CSNBOWH rc rs' */\nx = 'CSNBOWH rc'\n").is_empty());
}

#[test]
fn assembler_calls_and_the_data_they_use() {
    let hash = "         CALL  CSNBOWH,(RC,RS,EL,ED,N,RULES,L,T),VL\n";
    let of = |data: &str| finds(Language::Assembler, &format!("{hash}{data}"));
    assert_eq!(of("RULES    DC    CL8'MD5'\n"), ["MD5@1"]);
    assert_eq!(of("RULES    DC    CL16'SHA-1   ONLY'\n"), ["SHA-1@1"]);
    assert_eq!(
        of("RULES    DC    CL8'RPMD-160'\n         DC    CL8'ONLY'\n"),
        ["RIPEMD-160@1"]
    );
    assert_eq!(
        of("RULES    DS    0CL16\nRULE1    DC    CL8'MD5'\nRULE2    DC    CL8'ONLY'\nX        DC    CL8'SHA-1'\n"),
        ["MD5@1"]
    );
    // Not settled: no value, bits, a value from two places.
    for open in [
        "RULES    DS    CL8\n",
        "RULES    DC    XL8'D4C4F5'\n",
        "",
        "         MVC   RULES,=CL8'MD5'\nNEXT     MVC   RULES,=CL8'SHA-1'\nRULES    DS    CL8\n",
        "         MVC   RULES(8),0(5)\nRULES    DC    CL8'MD5'\n",
    ] {
        assert_eq!(of(open), [format!("{OPEN}@1")], "{open}");
    }
    let by_length = "         LINK  EPLOC=NAME,PARAM=(RC,RS,EL,ED,K,L,T,IV,N,RULES)\n\
                     NAME     DC    CL8'CSNBENC'\nRULES    DC    CL8'CUSP'\n";
    assert_eq!(
        finds(Language::Assembler, by_length),
        [format!("{BY_LENGTH}@1")]
    );
    // The form with a list made before names no arguments.
    let listed = "         CALL  CSNBSYE,MF=(E,LIST)\n";
    assert_eq!(finds(Language::Assembler, listed).len(), 1);
    // `L'NAME` begins no text, and remarks are not read.
    let quotes =
        "         LA    1,L'RULES      CALL CSNBENC,(A)\n         B     X   it's V(CSNBENC)\n\
                  * CALL CSNBENC,(A)\n.* CALL CSNBENC,(A)\n         WTO   'CALL CSNBENC,(A)'\n";
    assert!(finds(Language::Assembler, quotes).is_empty());
}

#[test]
fn swift_types_are_calls_only_where_they_are_used() {
    let of = |text: &str| finds(Language::Swift, text);
    assert_eq!(
        of("let a = SHA256()\nlet b = Insecure\n    .MD5.hash(data: d)\n"),
        ["SHA-256@1", "MD5@3"]
    );
    assert_eq!(
        of("let a = SecureEnclave.P256.Signing.PrivateKey()\n"),
        ["ECDSA-P-256@1"]
    );
    assert_eq!(of("let m = HMAC<H>(key: key)\n"), ["HMAC@1"]);
    assert!(of(
        "let a: SHA256.Digest\nfunc f(_ h: HMAC<SHA256>.MAC) -> SHA256Digest {}\n\
         let t = #\"Insecure.MD5.hash(data: d)\"#\nlet u = \"\"\"\nSHA256.hash(data: d)\n\"\"\"\n"
    )
    .is_empty());
    // A type of the file with such a name is not the one of the library.
    assert!(of("struct SHA256 { }\nlet a = SHA256()\n").is_empty());
}

#[test]
fn files_with_endings_of_several_languages_are_told_by_their_text() {
    let mainframe = b"CARD     CSECT\n         USING *,15\n";
    let other = b"\t.text\n\t.globl main\nmain:\n\tret\n";
    let arm = b"        AREA |.text|, CODE\nstart   PROC\n        ENDP\n";
    let is = |ending: &str, head: &[u8]| Language::of_ending_and_text(ending, head);
    assert_eq!(is("asm", mainframe), Some(Language::Assembler));
    assert_eq!(
        is("asm", b"         CALL  CSNBENC,(RC,RS),VL\n"),
        Some(Language::Assembler)
    );
    assert_eq!(is("s", other), None);
    assert_eq!(is("s", arm), None);
    assert_eq!(is("cmd", b"/* a program */\n"), Some(Language::Rexx));
    assert_eq!(is("cmd", b"@echo off\n"), None);
}

/// Every report of a scan.
fn reports(inv: &crate::model::Inventory) -> Vec<(&'static str, String)> {
    let options = CdxOptions {
        spec: SpecVersion::V1_6,
        serial: "urn:uuid:00000000-0000-4000-8000-000000000000".to_string(),
        timestamp: "2026-12-22T00:00:00Z".to_string(),
        tool_sha256: None,
        findings_as_vulnerabilities: true,
    };
    let parts =
        crate::output::parts::CryptoParts::from_inventory(inv, SpecVersion::V1_6, None, false);
    vec![
        ("text", text::report(inv)),
        ("html", html::report(inv, "")),
        ("markdown", tables::markdown(inv)),
        ("sarif", sarif::document(inv).to_string()),
        (
            "spdx",
            spdx::document(&parts, &options.timestamp, "https://example.org/a").to_string(),
        ),
        ("cyclonedx", cyclonedx::document(inv, &options).to_string()),
        ("csv", tables::csv(inv)),
    ]
}

#[test]
fn a_language_that_is_not_read_is_named_in_every_report() {
    let files = [
        ("a.applescript", "beep\n"),
        ("b.applescript", "beep 2\n"),
        ("c.f90", "program c\nend program\n"),
        ("d.swift", "let a = 1\n"),
    ];
    let inv = scanned(&files, &ScanOptions::at(NOW));
    assert_eq!(inv.scan.code_not_read["AppleScript"], 2);
    assert_eq!(inv.scan.code_not_read["Fortran"], 1);
    assert_eq!(inv.scan.code_files, 1);
    // Nearly every project has such a file: by itself it does not make the
    // scan incomplete.
    assert!(!inv.scan.is_incomplete());
    let sentence =
        "3 files of program code in languages this tool does not read: AppleScript 2, Fortran 1";
    for (format, report) in reports(&inv) {
        match format {
            "cyclonedx" => {
                assert!(report.contains("scan.codeNotRead.AppleScript"), "{report}");
                assert!(report.contains("scan.codeNotRead.Fortran"), "{report}");
            }
            "sarif" => {
                assert!(
                    report.contains("\"programCodeNotRead\":{\"AppleScript\":2,\"Fortran\":1}"),
                    "{report}"
                );
                assert!(report.contains(sentence), "{report}");
                assert!(report.contains("\"executionSuccessful\":true"), "{report}");
                assert!(report.contains("\"level\":\"note\""), "{report}");
            }
            "csv" => {
                assert!(
                    report.contains("program code in AppleScript, a language"),
                    "{report}"
                );
                assert!(
                    report.contains("program code in Fortran, a language"),
                    "{report}"
                );
            }
            _ => assert!(report.contains(sentence), "{format}: {report}"),
        }
    }
    // The words never stand by themselves.
    let body = text::report(&inv);
    assert!(body.contains(&format!("No findings. Not covered: {sentence}.")));
    assert!(!body.contains("Every file that was found could be read"));
    assert!(body.contains("No cryptography was seen in them."), "{body}");
    // Without the reading of program code nothing is said about it.
    let mut off = ScanOptions::at(NOW);
    off.limits.code = false;
    let inv = scanned(&files, &off);
    assert!(inv.scan.code_not_read.is_empty());
    assert!(!text::report(&inv).contains("program code in"));
}

#[test]
fn a_file_in_a_language_that_is_not_read_counts_when_it_names_cryptography() {
    // Nothing of it in the file: the scan is not incomplete for that.
    let inv = scanned(
        &[("run.bat", "@echo off\r\ncd /d %~dp0\r\n")],
        &ScanOptions::at(NOW),
    );
    assert_eq!(inv.scan.code_not_read["Windows batch"], 1);
    assert!(!inv.scan.is_incomplete());
    // It names an algorithm: that is listed with its line, in every report.
    let inv = scanned(
        &[
            ("run.bat", "@echo off\r\nopenssl enc -des3 -in a -out b\r\n"),
            ("a.nim", "echo 1\n"),
        ],
        &ScanOptions::at(NOW),
    );
    assert!(inv.scan.is_incomplete() && inv.findings.is_empty());
    for (format, report) in reports(&inv) {
        assert!(
            report.contains("cryptography in a form that this tool does not read"),
            "{format}: {report}"
        );
        assert!(report.contains("run.bat"), "{format}");
        assert!(report.contains("Nim"), "{format}");
    }
    let body = text::report(&inv);
    assert!(body.contains("run.bat:2: an algorithm"), "{body}");
    assert!(
        body.contains("No findings in what this tool read."),
        "{body}"
    );
    assert!(
        body.contains("Not covered: 2 files of program code in languages"),
        "{body}"
    );
}

#[test]
fn a_program_that_could_not_be_read_stands_beside_no_findings() {
    let mut small = ScanOptions::at(NOW);
    small.limits.max_file_bytes = 100;
    let long = format!("int main(void) {{ return 0; }} {}", " ".repeat(200));
    let inv = scanned(&[("a.c", &long)], &small);
    assert_eq!(inv.scan.partly_read, 1);
    assert!(inv.scan.is_incomplete());
    let body = text::report(&inv);
    assert!(
        body.contains("No findings. Not covered: 1 file read only in part."),
        "{body}"
    );
    // A program in EBCDIC, as it lies on a mainframe: it is read like the same
    // program in ASCII, and not said to be read in part when it calls nothing.
    let ebcdic = |lines: &[&str]| -> Vec<u8> {
        let text: String = lines.iter().map(|line| format!("{line:80}")).collect();
        text.bytes()
            .map(|c| match c {
                b'A'..=b'I' => 0xC1 + (c - b'A'),
                b'J'..=b'R' => 0xD1 + (c - b'J'),
                b'S'..=b'Z' => 0xE2 + (c - b'S'),
                b'0'..=b'9' => 0xF0 + (c - b'0'),
                b'.' => 0x4B,
                b'\'' => 0x7D,
                b'-' => 0x60,
                _ => 0x40,
            })
            .collect()
    };
    let program = |call: &'static str| {
        [
            "       IDENTIFICATION DIVISION.",
            "       PROGRAM-ID. CARD.",
            "       PROCEDURE DIVISION.",
            call,
            "           STOP RUN.",
        ]
    };
    for (call, assets) in [
        ("           CALL 'CSNBENC' USING RC RS.", 1),
        ("           DISPLAY 'NOTHING'.", 0),
    ] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("card.cbl"), ebcdic(&program(call))).unwrap();
        let inv = crate::scan::scan(&[dir.path().to_path_buf()], &ScanOptions::at(NOW)).unwrap();
        assert_eq!(inv.assets().count(), assets, "{call}");
        assert_eq!(
            (inv.scan.code_files, inv.scan.partly_read),
            (1, 0),
            "{call}"
        );
    }
    // One stray zero byte does not hide a program, a file of data is none.
    let inv = scanned(
        &[
            ("a.c", "void f(void) { MD5_Init(&c); }\n\0"),
            ("b.ts", &"\0\x01G\x02".repeat(100)),
        ],
        &ScanOptions::at(NOW),
    );
    assert_eq!(inv.assets().count(), 1);
    assert_eq!(inv.scan.code_files, 1);
    assert_eq!(inv.scan.partly_read, 0);
}

#[test]
fn a_long_call_of_something_else_does_not_cut_a_file_short() {
    let rows = "['a', new Action(f, { b: 1 })],\n".repeat(1_000);
    let steps = "f(a, { b: 1 });\n".repeat(1_000);
    for (what, text, assets, partly) in [
        (
            "a table of functions, with a digest in its last row",
            format!(
                "const c = require('crypto');\nconst all = new Map([\n{rows}['z', c.createHash('md5')],\n]);\n"
            ),
            1,
            0,
        ),
        (
            "a module that is one call as a whole",
            format!(
                "import {{ createHash }} from 'crypto';\ndescribe('all', () => {{\n{steps}createHash('md5');\n}});\n"
            ),
            1,
            0,
        ),
        (
            "a function of the file itself",
            format!(
                "const c = require('crypto');\nfunction add(all) {{}}\nadd([\n{rows}]);\nc.createHash('md5');\n"
            ),
            1,
            0,
        ),
        (
            "a digest whose own arguments are too long to be read",
            format!(
                "const c = require('crypto');\nc.scryptSync(p, s, 32, {{\n{}N: 1024 }});\n",
                "a: 1,\n".repeat(2_000)
            ),
            1,
            1,
        ),
    ] {
        let inv = scanned(&[("a.js", &text)], &ScanOptions::at(NOW));
        assert_eq!(
            (inv.assets().count(), inv.scan.partly_read),
            (assets, partly),
            "{what}"
        );
    }
}

#[test]
fn broken_and_hostile_programs_of_ibm_machines_end_soon() {
    let many = 60_000;
    let start_of_statement = "         ";
    let cases: Vec<(Language, String)> = vec![
        (
            Language::Rpg,
            format!("**free\n{}", "CSNBENC(".repeat(many)),
        ),
        (
            Language::Rpg,
            format!("**free\n{}", "dcl-ds a;".repeat(many)),
        ),
        (
            Language::Rpg,
            format!("**free\n{}", "a = CSNBENC(a);".repeat(many)),
        ),
        (
            Language::Rpg,
            columns('C', &[(26, "CALL"), (36, "'QC3CALHA'")]).repeat(many / 8),
        ),
        (
            Language::Rpg,
            format!(
                "{}{}",
                columns('C', &[(26, "CALL"), (36, "'QC3CALHA'")]),
                columns('C', &[(26, "PARM"), (50, "A")]).repeat(many / 8)
            ),
        ),
        (
            Language::Rpg,
            columns('C', &[(26, "PLIST"), (12, "A")]).repeat(many / 8),
        ),
        (
            Language::Rpg,
            format!(
                "**free\ndcl-ds a qualified; {} end-ds;\n{}",
                "b int(10) inz(1); ".repeat(many / 8),
                "dcl-ds c likeds(a);\n".repeat(many / 8)
            ),
        ),
        (Language::Pli, "CALL CSNBENC(".repeat(many)),
        (Language::Pli, "DCL (A, ".repeat(many)),
        (Language::Pli, "IF A THEN ".repeat(many)),
        (Language::Pli, "A, ".repeat(many)),
        (
            Language::Pli,
            format!(
                "{}{}",
                "R = 'CBC'; ".repeat(many / 8),
                "CALL CSNBENC(A, B, C, D, E, F, G, H, I, R);".repeat(many / 8)
            ),
        ),
        (Language::Pli, "1".repeat(many * 4)),
        (
            Language::Rexx,
            "address linkpgm 'CSNBENC a b' ".repeat(many),
        ),
        (Language::Rexx, "'CSNBENC' ,\n".repeat(many)),
        (Language::Rexx, "a = a || a\n".repeat(many)),
        (Language::Rexx, "if a then ".repeat(many)),
        (Language::Rexx, "/*".repeat(many)),
        (
            Language::Assembler,
            format!("{start_of_statement}CALL CSNBENC,(").repeat(many),
        ),
        (
            Language::Assembler,
            format!("{:<71}X\n", format!("{start_of_statement}CALL CSNBENC,(A,")).repeat(many / 8),
        ),
        (
            Language::Assembler,
            "A        DC    CL8'CBC'\n".repeat(many / 2),
        ),
        (
            Language::Assembler,
            format!(
                "A        DC    CL8'CBC'\n{}",
                format!("{start_of_statement}DC    CL8'CBC'\n").repeat(many / 2)
            ),
        ),
        (Language::Swift, "\"\\(SHA256(\"\\(".repeat(many)),
        (Language::Swift, "HMAC<".repeat(many)),
        (Language::Swift, "#\"".repeat(many)),
        (Language::Swift, "\"\"\"".repeat(many)),
    ];
    for (language, text) in cases {
        let start = crate::worktime::used();
        let shown: String = text.chars().take(24).collect();
        let found = finds(language, &text);
        assert!(found.len() <= MOST_FINDS, "{language:?} {shown}");
        assert!(
            crate::worktime::used() - start < Duration::from_secs(20),
            "{language:?} {shown}: {:?}",
            crate::worktime::used() - start
        );
    }
}
