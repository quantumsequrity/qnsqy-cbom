//! What is easy to get wrong in a program, tried in every language: a call in
//! a comment, in a text or in a part that is switched off does not run, and a
//! call beside a text that only looks like the start of a comment does.

use super::tests::{found, found_in};

/// A program with two calls, and the forms in which the first one is written.
struct Program {
    file: &'static str,
    /// What stands in front of the calls and behind them
    around: [&'static str; 2],
    /// The two calls, each with the algorithm that it gives
    calls: [(&'static str, &'static str); 2],
    /// What ends a statement
    end: &'static str,
    /// Forms in which the first call does not run: `@@` stands for the call
    off: &'static [&'static str],
    /// Forms in which it runs
    on: &'static [&'static str],
}

const PROGRAMS: &[Program] = &[
    Program {
        file: "a.c",
        around: [
            "#include <openssl/md5.h>\n#include <openssl/sha.h>\nvoid f(MD5_CTX *c, SHA_CTX *d) {\n",
            "}\n",
        ],
        calls: [("MD5_Init(c)", "MD5"), ("SHA1_Init(d)", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            "int x = 1; // @@;",
            "/* @@; */",
            "/*\n * @@;\n */",
            "/* // */ // @@;",
            "// goes on \\\n@@;",
            "#if 0\n@@;\n#endif",
            "#if 0\n@@;\n#else\n#endif",
            "#if 1\n#else\n@@;\n#endif",
            "#if 0\n#if 1\n#endif\n@@;\n#endif",
            "#  if 0 /* old */\n@@;\n#  endif",
            "#if defined(@@)\n#endif",
            "#error @@",
            // What stands in a macro is no call of its own.
            "#define INIT(c) @@",
            "#define INIT(c) \\\n  if (c) @@",
            r#"char *s = "@@;";"#,
            r#"char *s = "\" @@; \"";"#,
            "char *s = \"first \\\n@@; \\\nlast\";",
        ],
        on: &[
            r#"char *s = "//"; @@;"#,
            r#"char *s = "/*"; @@; s = "*/";"#,
            r#"char q = '"'; @@; q = '"';"#,
            r"char q = '\''; @@;",
            r#"char *s = "C:\\"; @@;"#,
            "/* one */ @@; /* two */",
            "//**/ x\n@@;",
            "#if 1\n@@;\n#endif",
            "#if 0\n#else\n@@;\n#endif",
            "#ifdef A\n#error Don't do this\n#endif\n@@;",
            "#if 0\nDon't\n#endif\n@@;",
            "#if 0\n/* open\n#endif */\n#endif\n@@;",
            "x = a /b; y = c / *p; @@;",
            "#define STR(x) #x\n#define CAT(a, b) a##b\n@@;",
        ],
    },
    Program {
        file: "a.cpp",
        around: ["#include <openssl/md5.h>\nvoid f(MD5_CTX *c, SHA_CTX *d) {\n", "}\n"],
        calls: [("MD5_Init(c)", "MD5"), ("SHA1_Init(d)", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            r#"auto s = R"(@@;)";"#,
            r#"auto s = R"x( )" @@; )x";"#,
            "auto s = R\"(\n@@;\n)\";",
            r#"auto s = u8"@@;";"#,
        ],
        on: &[
            r#"auto s = R"(")"; @@;"#,
            r#"auto s = R"(\)"; @@;"#,
            "int n = 1'000'000; @@;",
            "auto n = 0xFF'FFu; @@;",
            r#"auto s = LR"(//)"; @@;"#,
        ],
    },
    Program {
        file: "a.m",
        around: ["#import <CommonCrypto/CommonDigest.h>\nvoid f(void) {\n", "}\n"],
        calls: [("CC_MD5(a, b, c)", "MD5"), ("CC_SHA1(a, b, c)", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            r#"NSString *s = @"@@;";"#,
            "#pragma mark - @@;",
        ],
        on: &[
            r#"NSString *s = @"//"; @@;"#,
            "#pragma mark - Don't\n@@;",
        ],
    },
    Program {
        file: "B.java",
        around: [
            "import static java.security.MessageDigest.getInstance;\nclass B { void f() throws Exception {\n",
            "} }\n",
        ],
        calls: [
            (r#"getInstance("MD5")"#, "MD5"),
            (r#"getInstance("SHA-1")"#, "SHA-1"),
        ],
        end: ";",
        off: &["// @@;", "/* @@; */", r#"String s = "getInstance(\"MD5\");";"#],
        on: &[r#"String s = "//"; @@;"#, "/**/ @@;"],
    },
    Program {
        file: "A.java",
        around: [
            "import java.security.MessageDigest;\nclass A { void f() throws Exception {\n",
            "} }\n",
        ],
        calls: [
            (r#"MessageDigest.getInstance("MD5")"#, "MD5"),
            (r#"MessageDigest.getInstance("SHA-1")"#, "SHA-1"),
        ],
        end: ";",
        off: &[
            "// @@;",
            "int x = 1; // @@;",
            "/* @@; */",
            "/**\n * @@;\n */",
            r#"String s = "MessageDigest.getInstance(\"MD5\");";"#,
            "String s = \"\"\"\n    @@;\n    \"\"\";",
            "String s = \"\"\"\n    \\\"\"\" @@;\n    \"\"\";",
        ],
        on: &[
            r#"String s = "//"; @@;"#,
            r#"String s = "/*"; @@;"#,
            r#"char q = '"'; @@;"#,
            r"char q = '\''; @@;",
            r#"String s = "C:\\"; @@;"#,
            "/**/ @@;",
            "String s = \"\"\"\n    \"a\" //\n    \"\"\"; @@;",
        ],
    },
    Program {
        file: "a.kt",
        around: ["import java.security.MessageDigest\nfun f() {\n", "}\n"],
        calls: [
            (r#"MessageDigest.getInstance("MD5")"#, "MD5"),
            (r#"MessageDigest.getInstance("SHA-1")"#, "SHA-1"),
        ],
        end: "",
        off: &[
            "// @@",
            "/* /* x */ @@ */",
            r#"val s = """@@""""#,
            "val s = \"\"\"\n@@\n\"\"\"",
            r#"val s = "\${@@}""#,
        ],
        on: &[
            r#"val s = """\"""; @@"#,
            r#"val q = '"'; @@"#,
            r#"val s = "${"//"}"; @@"#,
            r#"val s = "${@@}""#,
        ],
    },
    Program {
        file: "a.scala",
        around: ["import java.security.MessageDigest\nobject A {\n", "}\n"],
        calls: [
            (r#"MessageDigest.getInstance("MD5")"#, "MD5"),
            (r#"MessageDigest.getInstance("SHA-1")"#, "SHA-1"),
        ],
        end: "",
        off: &["// @@", "/* /* x */ @@ */", "val s = \"\"\"\n@@\n\"\"\""],
        on: &[
            r#"val q = '"'; @@"#,
            r#"val s = """\"""; @@"#,
            "val s = 'sym; @@",
            r#"val s = s"${@@}""#,
        ],
    },
    Program {
        file: "a.groovy",
        around: ["import java.security.MessageDigest\n", ""],
        calls: [
            (r#"MessageDigest.getInstance("MD5")"#, "MD5"),
            (r#"MessageDigest.getInstance("SHA-1")"#, "SHA-1"),
        ],
        end: "",
        off: &[
            "// @@",
            "/* @@ */",
            "def s = '@@'",
            "def s = '''\n@@\n'''",
            "def s = \"\"\"\n@@\n\"\"\"",
            "def s = /@@/",
            "def s = $/@@/$",
            r#"def s = "\${@@}""#,
            "def s = '${@@}'",
        ],
        on: &[
            "def s = 'a//b'; @@",
            r#"def s = /[a]"/; @@"#,
            r#"def s = "${@@}""#,
        ],
    },
    Program {
        file: "a.jsp",
        around: ["<%@ page import=\"java.security.MessageDigest\" %>\n", ""],
        calls: [
            (r#"<% MessageDigest.getInstance("MD5"); %>"#, "MD5"),
            (r#"<% MessageDigest.getInstance("SHA-1"); %>"#, "SHA-1"),
        ],
        end: "",
        off: &[
            "<%-- @@ --%>",
            r#"<p>MessageDigest.getInstance("MD5");</p>"#,
            r#"<% // MessageDigest.getInstance("MD5"); %>"#,
        ],
        on: &["<!-- @@ -->", "<p>Don't</p>@@", "<a href=\"http://x\">y</a> @@"],
    },
    Program {
        file: "a.py",
        around: ["import hashlib\n", ""],
        calls: [
            ("hashlib.md5(b'x')", "MD5"),
            ("hashlib.sha1(b'x')", "SHA-1"),
        ],
        end: "",
        off: &[
            "# @@",
            "x = 1  # @@",
            "\"\"\"\n@@\n\"\"\"",
            "'''\n@@\n'''",
            r#"x = "@@""#,
            r#"x = r"""@@""""#,
            "x = (\"a\"\n     \"@@\")",
            "x = \"a \\\n@@\"",
            r#"x = f"{{@@}}""#,
        ],
        on: &[
            r##"x = "#"; @@"##,
            r#"x = '"""'; @@"#,
            r#"x = "'''"; @@"#,
            r"x = 'it\'s'; @@",
            r"x = r'\''; @@",
            r#"x = r"\\"; @@"#,
            r#"x = """a"b"""; @@"#,
            r#"x = f"{@@}""#,
        ],
    },
    Program {
        file: "a.go",
        around: [
            "package a\nimport (\n\t\"crypto/md5\"\n\t\"crypto/sha1\"\n)\nfunc f() {\n",
            "}\n",
        ],
        calls: [("md5.New()", "MD5"), ("sha1.New()", "SHA-1")],
        end: "",
        off: &[
            "// @@",
            "/* @@ */",
            "/*\n@@\n*/",
            "s := `@@`",
            "s := `\n@@\n`",
            r#"s := "@@""#,
        ],
        on: &[
            r"s := `\`; @@",
            r#"s := "//"; @@"#,
            r#"r := '"'; @@"#,
            "r := '`'; @@",
            r"r := '\''; @@",
            "s := \"`\"; @@",
        ],
    },
    Program {
        file: "a.rs",
        around: ["use md5::{Digest, Md5};\nuse sha1::Sha1;\nfn f() {\n", "}\n"],
        calls: [("Md5::new()", "MD5"), ("Sha1::new()", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            "/// @@;",
            "/* /* x */ @@; */",
            r#"let s = "@@;";"#,
            r#"let s = r"@@;";"#,
            r##"let s = r#"" @@;"#;"##,
            "let s = \"a \\\n @@;\";",
            r#"#[doc = "@@;"] struct B;"#,
        ],
        on: &[
            "fn g<'a>(x: &'a str) {} @@;",
            r#"let q = '"'; @@;"#,
            r"let q = '\''; @@;",
            r#"let s = r"\"; @@;"#,
            r##"let s = r#"""#; @@;"##,
            "'outer: loop { break 'outer; } @@;",
            r#"let b = b'"'; @@;"#,
            r#"let s = "//"; @@;"#,
        ],
    },
    Program {
        file: "a.js",
        around: ["const crypto = require('crypto');\n", ""],
        calls: [
            ("crypto.createHash('md5')", "MD5"),
            ("crypto.createHash('sha1')", "SHA-1"),
        ],
        end: ";",
        off: &[
            "// @@;",
            "/* @@; */",
            "/**\n * @@;\n */",
            "let s = `@@;`;",
            "let s = `\n@@;\n`;",
            r#"let s = "@@;";"#,
            "<!-- @@;",
            "let r = /@@/;",
            r#"let r = /"/; // @@;"#,
            r"let s = `\${@@}`;",
            "let s = `a` /* `${@@}` */;",
        ],
        on: &[
            r#"let s = "//"; @@;"#,
            "let r = /[/*]/; @@;",
            r#"let r = /[/]"/; @@;"#,
            "let r = /'/; @@;",
            r#"let x = a / b; let y = "/"; @@;"#,
            "let s = `a${`b`}c`; @@;",
            "let s = `${@@}`;",
            "let s = `${x ? \"`\" : '}'}${@@}`;",
            "let s = `${`${@@}`}`;",
            "const f = x => /\"/; @@;",
            "return_ = 1 / 2 / 3; @@;",
            r"let s = `\``; @@;",
            r#"if (x) /"/.test(y); @@;"#,
            r#"x = y++ / 2; s = '/'; @@;"#,
        ],
    },
    Program {
        file: "a.jsx",
        around: ["const crypto = require('crypto');\n", ""],
        calls: [
            ("crypto.createHash('md5')", "MD5"),
            ("crypto.createHash('sha1')", "SHA-1"),
        ],
        end: ";",
        off: &["const a = <p>{/* @@; */}</p>;", "// @@;"],
        on: &[
            "const a = <p>Don't</p>;\n@@;",
            r#"const a = <a href="http://x">y</a>; @@;"#,
            "const a = <p>{/* x */}</p>; @@;",
            "const a = <p>{@@}</p>;",
        ],
    },
    Program {
        file: "a.ts",
        around: ["import * as crypto from 'crypto';\n", ""],
        calls: [
            ("crypto.createHash('md5')", "MD5"),
            ("crypto.createHash('sha1')", "SHA-1"),
        ],
        end: ";",
        off: &["// @@;", "/** @@; */", "type A = `@@`;"],
        on: &[
            "const a = <string>b; @@;",
            "type T = 'a' | \"b\"; @@;",
            "let a: Array<Array<number>> = []; let r = /\"/; @@;",
            "let a = b!; let c = d! / 2; @@;",
        ],
    },
    Program {
        file: "a.vue",
        around: [
            "<template>\n<p>Don't</p>\n<!-- crypto.createHash('md4'); -->\n</template>\n<script>\nconst crypto = require('crypto');\n",
            "</script>\n<style>\n/* it's */\n</style>\n",
        ],
        calls: [
            ("crypto.createHash('md5')", "MD5"),
            ("crypto.createHash('sha1')", "SHA-1"),
        ],
        end: ";",
        off: &["// @@;", "/* @@; */", "let s = \"@@;\";"],
        on: &["let s = \"//\"; @@;"],
    },
    Program {
        file: "a.svelte",
        around: [
            "<script>\nimport crypto from 'crypto';\n",
            "</script>\n<p>Don't</p>\n<!-- crypto.createHash('md4'); -->\n",
        ],
        calls: [
            ("crypto.createHash('md5')", "MD5"),
            ("crypto.createHash('sha1')", "SHA-1"),
        ],
        end: ";",
        off: &["// @@;", "/* @@; */"],
        on: &["let s = \"//\"; @@;"],
    },
    Program {
        file: "a.aspx",
        around: [
            "<%@ Page Language=\"C#\" %>\n<%@ Import Namespace=\"System.Security.Cryptography\" %>\n",
            "",
        ],
        calls: [("<% MD5.Create(); %>", "MD5"), ("<% SHA1.Create(); %>", "SHA-1")],
        end: "",
        off: &["<%-- @@ --%>", "<p>MD5.Create();</p>", "<% // MD5.Create(); %>"],
        on: &["<!-- @@ -->", "<p>Don't</p>@@", "<a href=\"http://x\">y</a> @@"],
    },
    Program {
        file: "a.cshtml",
        around: ["@using System.Security.Cryptography\n", ""],
        calls: [("@{ MD5.Create(); }", "MD5"), ("@{ SHA1.Create(); }", "SHA-1")],
        end: "",
        off: &["@* @@ *@", "<p>MD5.Create();</p>", "@{ // MD5.Create();\n}"],
        on: &["<p>Don't</p>@@", "<!-- @@ -->", "<a href=\"http://x\">y</a> @@"],
    },
    Program {
        file: "a.asp",
        around: ["", ""],
        calls: [
            ("<% CryptCreateHash p, CALG_MD5, 0, 0, h %>", "MD5"),
            ("<% CryptCreateHash p, CALG_SHA1, 0, 0, h %>", "SHA-1"),
        ],
        end: "",
        off: &[
            "<p>CryptCreateHash p, CALG_MD5, 0, 0, h</p>",
            "<% ' CryptCreateHash p, CALG_MD5, 0, 0, h %>",
        ],
        on: &["<!-- @@ -->", "<p>Don't</p>@@"],
    },
    Program {
        file: "a.vbs",
        around: ["", ""],
        calls: [
            ("CryptCreateHash p, CALG_MD5, 0, 0, h", "MD5"),
            ("CryptCreateHash p, CALG_SHA1, 0, 0, h", "SHA-1"),
        ],
        end: "",
        off: &["' @@", "REM @@", "s = \"@@\""],
        on: &["s = \"'\" : @@", "s = \"C:\\\" : @@"],
    },
    Program {
        file: "a.kts",
        around: ["import java.security.MessageDigest\n", ""],
        calls: [
            (r#"MessageDigest.getInstance("MD5")"#, "MD5"),
            (r#"MessageDigest.getInstance("SHA-1")"#, "SHA-1"),
        ],
        end: "",
        off: &["// @@", "/* /* x */ @@ */"],
        on: &["val q = '\"'; @@"],
    },
    Program {
        file: "a.rpgle",
        around: [
            "**free\ndcl-ds one qualified; kind int(10) inz(20); length int(10) inz(8); mode char(1) inz('0'); end-ds;\ndcl-ds two qualified; kind int(10) inz(21); length int(10) inz(8); mode char(1) inz('0'); end-ds;\n",
            "",
        ],
        calls: [
            ("Qc3EncryptData(t : l : 'DATA0100' : one : 'ALGD0200' : k : 'KEYD0200' : '0' : ' ' : o)", "DES-ECB"),
            ("Qc3EncryptData(t : l : 'DATA0100' : two : 'ALGD0200' : k : 'KEYD0200' : '0' : ' ' : o)", "3DES-ECB"),
        ],
        end: ";",
        off: &["// @@;", "s = 'a'; // @@;"],
        on: &["s = '//'; @@;", "s = 'it''s'; @@;"],
    },
    Program {
        file: "a.cs",
        around: ["using System.Security.Cryptography;\nclass A { void F() {\n", "} }\n"],
        calls: [("MD5.Create()", "MD5"), ("SHA1.Create()", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            "/// <code>@@;</code>",
            "/* @@; */",
            "#if false\n@@;\n#endif",
            "#if true\n#else\n@@;\n#endif",
            r#"var s = "@@;";"#,
            r#"var s = @"@@;";"#,
            r#"var s = @"a"" @@; ""b";"#,
            "var s = \"\"\"\n@@;\n\"\"\";",
            "var s = \"\"\"\"\n\"\"\" @@;\n\"\"\"\";",
            r#"var s = $"{{@@}}";"#,
        ],
        on: &[
            r#"var s = @"C:\"; @@;"#,
            r#"var s = "C:\\"; @@;"#,
            r#"var q = '"'; @@;"#,
            r#"var s = $"{@@}";"#,
            r#"var s = $@"\{@@}";"#,
            "#region Don't touch\n@@;\n#endregion",
            "#if true\n@@;\n#endif",
        ],
    },
    Program {
        file: "a.vb",
        around: ["Imports System.Security.Cryptography\nModule A\nSub F()\n", "End Sub\nEnd Module\n"],
        calls: [("MD5.Create()", "MD5"), ("SHA1.Create()", "SHA-1")],
        end: "",
        off: &[
            "' @@",
            "REM @@",
            "Rem @@",
            "x = 1 ' @@",
            "x = 1 : REM @@",
            r#"Dim s = "@@""#,
            r#"Dim s = """ @@ """"#,
            "#If False Then\n@@\n#End If",
            "#If True Then\n#Else\n@@\n#End If",
        ],
        on: &[
            r#"Dim s = "'" : @@"#,
            r#"Dim s = "C:\" : @@"#,
            r#"Dim s = """" : @@"#,
            r#"Dim c = "'"c : @@"#,
            "Dim Remark = 1 : @@",
            r#"Dim s = $"{@@}""#,
            "#Region \"Don't\"\n@@\n#End Region",
        ],
    },
    Program {
        file: "a.bas",
        around: ["Sub F()\n", "End Sub\n"],
        calls: [
            ("CryptCreateHash p, CALG_MD5, 0, 0, h", "MD5"),
            ("CryptCreateHash p, CALG_SHA1, 0, 0, h", "SHA-1"),
        ],
        end: "",
        off: &["' @@", "' goes on _\n@@", "Rem goes on _\n@@", r#"s = "@@""#],
        on: &[r#"s = "' _"#, r#"s = "'": @@"#],
    },
    Program {
        file: "a.php",
        around: ["<?php\n", ""],
        calls: [("hash('md5', $x)", "MD5"), ("hash('sha1', $x)", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            "# @@;",
            "/* @@; */",
            "/**\n * @@;\n */",
            "$s = <<<EOT\n@@;\nEOT;",
            "$s = <<<'EOT'\n@@;\nEOT;",
            "$s = <<<EOT\n  @@;\n  EOT;",
            "?>\n@@;\n<?php",
            r#"$s = "@@;";"#,
        ],
        on: &[
            "// x ?><?php @@;",
            "$s = '//'; @@;",
            r"$s = 'C:\\'; @@;",
            "#[Pure]\n@@;",
            r##"$s = "#"; @@;"##,
            "?><!-- <?php @@; ?> --><?php",
            "$s = <<<EOT\n  it's\n  EOT; @@;",
            "?><p>Don't</p><?php @@;",
        ],
    },
    Program {
        file: "a.pl",
        around: ["use Digest::MD5;\nuse Digest::SHA;\n", ""],
        calls: [("Digest::MD5->new", "MD5"), ("Digest::SHA->new(1)", "SHA-1")],
        end: ";",
        off: &[
            "# @@;",
            "my $x = 1; # @@;",
            "=pod\n\n@@;\n\n=cut",
            "=head1 X\n\n@@;\n\n=cut",
            "my $s = '@@;';",
            "my $s = q{@@;};",
            "my $s = q{ {a} @@; };",
            "my $s = <<'EOT';\n@@;\nEOT",
            "my $s = <<\"EOT\";\n@@;\nEOT",
            "print <<EOT . \"x\";\n@@;\nEOT",
            "my $s = <<~EOT;\n  @@;\n  EOT",
            "my @s = qw(@@);",
        ],
        on: &[
            "my $n = $#list; @@;",
            "$x =~ s#a#b#; @@;",
            r##"my $s = "#"; @@;"##,
            r"my $s = 'it\'s'; @@;",
            r#"$x =~ m/"/; @@;"#,
            "$x =~ tr/'//d; @@;",
            r#"my $y = $h{'a'} / 2; my $z = "/"; @@;"#,
            r##"my $b = "x" =~ /[#"]/; @@;"##,
            "$x{q} = 1; @@;",
            "$x->{s} = 1; @@;",
            "%h = (y => 1, q => 2); @@;",
            "my $s = \"@{[ @@ ]}\";",
            "sub s_ { 1 } my $z = s_ / 2; @@;",
            "print <<A, <<B;\nx\nA\nit's\nB\n@@;",
        ],
    },
    Program {
        file: "a.rb",
        around: ["require 'digest'\n", ""],
        calls: [("Digest::MD5.new", "MD5"), ("Digest::SHA1.new", "SHA-1")],
        end: "",
        off: &[
            "# @@",
            "x = 1 # @@",
            "=begin\n@@\n=end",
            r#"s = "@@""#,
            "s = '#{@@}'",
            r##"s = "\#{@@}""##,
            "s = %q(#{@@})",
            "puts <<-'A'\n#{@@}\nA",
            "s = %q(@@)",
            "s = %w[@@]",
            "s = %w(#{@@})",
            "s = <<~EOT\n  @@\nEOT",
            "s = <<-'EOT'\n  @@\n  EOT",
        ],
        on: &[
            r##"s = "#"; @@"##,
            r##"s = "#{@@}""##,
            "c = ?#; @@",
            r#"c = ?"; @@"#,
            r#"r = /"/; @@"#,
            r#"r = %r{"}; @@"#,
            r"s = 'it\'s'; @@",
            r#"x = y / 2; s = "/"; @@"#,
            r##"s = :"#"; @@"##,
            "s = <<~A + <<~B\n  x\nA\n  #\nB\n@@",
        ],
    },
    Program {
        file: "a.pas",
        around: [
            "unit a;\ninterface\nimplementation\nprocedure f;\nbegin\n",
            "end;\nend.\n",
        ],
        calls: [("MD5_Init(c)", "MD5"), ("SHA1_Init(d)", "SHA-1")],
        end: ";",
        off: &[
            "{ @@; }",
            "{\n@@;\n}",
            "(* @@; *)",
            "// @@;",
            "x := '@@;';",
            "x := 'it''s @@;';",
        ],
        on: &[
            "x := '{'; @@;",
            "x := 'it''s'; @@;",
            "x := '//'; @@;",
            "(*)*) @@;",
            "x := #39; @@;",
            r"x := 'C:\'; @@;",
        ],
    },
    Program {
        file: "a.cbl",
        around: [
            "       IDENTIFICATION DIVISION.\n       PROGRAM-ID. A.\n       PROCEDURE DIVISION.\n",
            "           STOP RUN.\n",
        ],
        calls: [
            ("           CALL \"MD5_Init\" USING C.", "MD5"),
            ("           CALL \"SHA1_Init\" USING D.", "SHA-1"),
        ],
        end: "",
        off: &[
            "      *@@",
            "      /@@",
            "      * @@",
            "           DISPLAY 'X'. *> @@",
            "           DISPLAY '@@'.",
        ],
        on: &[
            "           DISPLAY \"*>\".\n@@",
            "           DISPLAY 'IT''S'.\n@@",
            "           DISPLAY \"IT'S\".\n@@",
        ],
    },
    Program {
        file: "a.sql",
        around: ["", ""],
        calls: [
            ("SELECT HASHBYTES('MD5', x) FROM t", "MD5"),
            ("SELECT HASHBYTES('SHA1', x) FROM t", "SHA-1"),
        ],
        end: ";",
        off: &[
            "-- @@;",
            "/* @@; */",
            "/*\n@@;\n*/",
            "/* /* x */ @@; */",
            "SELECT 1; -- @@;",
            "SELECT 'HASHBYTES(''MD5'', x)';",
        ],
        on: &[
            "SELECT '--'; @@;",
            "SELECT '/*'; @@; SELECT '*/';",
            "SELECT 'it''s'; @@;",
            r#"SELECT "--"; @@;"#,
            r"SELECT 'C:\'; @@;",
            "SELECT [it's]; @@;",
        ],
    },
    Program {
        file: "a.sh",
        around: ["#!/bin/sh\n", ""],
        calls: [("openssl dgst -md5 x", "MD5"), ("openssl dgst -sha1 x", "SHA-1")],
        end: "",
        off: &[
            "# @@",
            "x=1 # @@",
            "echo '@@'",
            r#"echo "@@""#,
            ": <<'EOF'\n@@\nEOF",
            "cat <<EOF\n@@\nEOF",
            "cat <<-EOF\n\t@@\n\tEOF",
            r#"echo "\$(@@)""#,
            "echo '$(@@)'",
            "cat <<'EOF'\n$(@@)\nEOF",
        ],
        on: &[
            r##"echo "#"; @@"##,
            "echo a#b; @@",
            r"echo \#; @@",
            "x=${y#z}; @@",
            "x=${#y}; @@",
            r"echo 'it'\''s'; @@",
            r#"echo "it's"; @@"#,
            "x=$(@@)",
            "x=`@@`",
            r#"echo "$(@@)""#,
            "true && @@",
            "if true; then @@; fi",
            "cat <<EOF; @@\nx\nEOF",
            "cat <<EOF\n$(@@)\nEOF",
            "sh <<EOF\n@@\nEOF",
            "cat <<A <<B\nx\nA\nit's\nB\n@@",
            "x=${y:-\"#\"}; @@",
            "case x in a) @@;; esac",
        ],
    },
    Program {
        file: "a.ps1",
        around: ["", ""],
        calls: [
            ("Get-FileHash x -Algorithm MD5", "MD5"),
            ("Get-FileHash x -Algorithm SHA1", "SHA-1"),
        ],
        end: "",
        off: &[
            "# @@",
            "$x = 1 # @@",
            "<# @@ #>",
            "<#\n@@\n#>",
            "$s = '@@'",
            r#"$s = "@@""#,
            "$s = @'\n@@\n'@",
            "$s = @\"\n@@\n\"@",
            "$s = \"`$(@@)\"",
            "$s = '$(@@)'",
        ],
        on: &[
            "$s = '#'; @@",
            "$s = \"`\"#\"; @@",
            r"$s = 'C:\'; @@",
            "echo a#b; @@",
            "$s = 'it''s'; @@",
            r#"$s = "$(@@)""#,
            "$s = @'\nit's\n'@; @@",
        ],
    },
    Program {
        file: "a.pli",
        around: [
            " A: PROC OPTIONS(MAIN);\n   DCL ONE CHAR(8) INIT('MD5     ');\n   DCL TWO CHAR(8) INIT('SHA-1   ');\n",
            " END A;\n",
        ],
        calls: [
            ("   CALL CSNBOWH(RC, RS, EL, ED, N, ONE, L, T, CL, CH, HL, H)", "MD5"),
            ("   CALL CSNBOWH(RC, RS, EL, ED, N, TWO, L, T, CL, CH, HL, H)", "SHA-1"),
        ],
        end: ";",
        off: &["   /* @@; */", "   /*\n@@;\n   */", "   S = '@@;';"],
        on: &[
            "   S = '/*'; @@;",
            "   S = 'IT''S'; @@;",
            "   S = \"'\"; @@;",
        ],
    },
    Program {
        file: "a.rexx",
        around: ["/* rexx */\none = 'MD5     '\ntwo = 'SHA-1   '\n", ""],
        calls: [
            ("address linkpgm \"CSNBOWH rc rs xl xd n one l t cl ch hl h\"", "MD5"),
            ("address linkpgm \"CSNBOWH rc rs xl xd n two l t cl ch hl h\"", "SHA-1"),
        ],
        end: "",
        off: &["/* @@ */", "/* /* x */ @@ */", "/*\n@@\n*/", "say '@@'"],
        on: &[
            "say '/*'; @@",
            "say \"it's\"; @@",
            "say \"a\"\"b\"; @@",
            "/* x */ @@",
        ],
    },
    Program {
        file: "a.hlasm",
        around: [
            "A        CSECT\n",
            "         BR    14\nONE      DC    CL8'MD5'\nTWO      DC    CL8'SHA-1'\n         END   A\n",
        ],
        calls: [
            ("         CALL  CSNBOWH,(RC,RS,EL,ED,N,ONE,L,T,CL,CH,HL,H)", "MD5"),
            ("         CALL  CSNBOWH,(RC,RS,EL,ED,N,TWO,L,T,CL,CH,HL,H)", "SHA-1"),
        ],
        end: "",
        off: &[
            "*@@",
            "* @@",
            ".* @@",
            "         LA    1,0 CALL CSNBOWH,(A,ONE)",
            "TEXT     DC    C'CALL  CSNBOWH,(RC,RS,EL,ED,N,ONE)'",
        ],
        on: &["*\n@@", "L        EQU   L'ONE\n@@"],
    },
    Program {
        file: "a.swift",
        around: ["import CryptoKit\n", ""],
        calls: [
            ("Insecure.MD5.hash(data: x)", "MD5"),
            ("Insecure.SHA1.hash(data: x)", "SHA-1"),
        ],
        end: "",
        off: &[
            "// @@",
            "/* @@ */",
            "/* /* x */ @@ */",
            r#"let s = "@@""#,
            "let s = \"\"\"\n@@\n\"\"\"",
            r##"let s = #"" @@"#"##,
            "#if false\n@@\n#endif",
            r#"let s = "\\(@@)""#,
            r##"let s = #"\(@@)"#"##,
        ],
        on: &[
            r#"let s = "//"; @@"#,
            r##"let s = #"\"#; @@"##,
            r#"let s = "\(@@)""#,
            r##"let s = #"\#(@@)"#"##,
            "#if true\n@@\n#endif",
        ],
    },
    Program {
        file: "a.lua",
        around: ["local openssl = require \"openssl.digest\"\n", ""],
        calls: [
            ("openssl.new(\"md5\")", "MD5"),
            ("openssl.new(\"sha1\")", "SHA-1"),
        ],
        end: "",
        off: &[
            "-- @@",
            "x = 1 -- @@",
            "--[[ @@ ]]",
            "--[==[\n@@ ]]\n]==]",
            "local s = [[ @@ ]]",
            "local s = [=[ ]] @@ ]=]",
            "local s = '@@'",
        ],
        on: &[
            "local s = \"--\"; @@",
            "---[[ x\n@@\n--]]",
            r"local s = 'it\'s'; @@",
            "local s = \"[[\"; @@",
            r"local s = [[\]]; @@",
            "--[ x\n@@",
        ],
    },
    Program {
        file: "a.tcl",
        around: ["package require md5\npackage require sha1\n", ""],
        calls: [("md5::md5 $x", "MD5"), ("sha1::sha1 $x", "SHA-1")],
        end: "",
        off: &[
            "# @@",
            "set a 1 ;# @@",
            "# goes on \\\n@@",
            "puts \"@@\"",
            "puts {@@}",
            r#"puts "\[@@]""#,
        ],
        on: &[
            "puts \"#\"; @@",
            "set a [@@]",
            "puts \"[@@]\"",
            "set a #; @@",
            "if 1 {\n@@\n}",
            "puts \\\"; @@",
        ],
    },
    Program {
        file: "a.dart",
        around: ["import 'package:crypto/crypto.dart';\nvoid f() {\n", "}\n"],
        calls: [("md5.convert(x)", "MD5"), ("sha1.convert(x)", "SHA-1")],
        end: ";",
        off: &[
            "// @@;",
            "/// @@;",
            "/* /* x */ @@; */",
            "var s = '@@;';",
            "var s = '''\n@@;\n''';",
            "var s = r'${@@}';",
            r"var s = '\${@@}';",
        ],
        on: &[
            "var s = '//'; @@;",
            r"var s = r'\'; @@;",
            "var s = '${@@}';",
            "var s = \"it's\"; @@;",
            r"var s = 'it\'s'; @@;",
        ],
    },
    Program {
        file: "a.erl",
        around: ["-module(a).\n", ""],
        calls: [
            ("f(D) -> crypto:hash(md5, D).", "MD5"),
            ("g(D) -> crypto:hash(sha, D).", "SHA-1"),
        ],
        end: "",
        off: &[
            "% @@",
            "%% @@",
            "h(D) -> 1. % @@",
            "h(D) -> \"@@\".",
            "h(D) -> '@@'.",
        ],
        on: &[
            "h() -> $%. @@",
            "h() -> $\". @@",
            r#"h() -> $\". @@"#,
            "h() -> \"%\". @@",
            "h() -> 'a%b'. @@",
        ],
    },
    Program {
        file: "a.ex",
        around: ["defmodule A do\n", "end\n"],
        calls: [
            (":crypto.hash(:md5, d)", "MD5"),
            (":crypto.hash(:sha, d)", "SHA-1"),
        ],
        end: "",
        off: &[
            "# @@",
            "@doc \"\"\"\n@@\n\"\"\"",
            "x = \"@@\"",
            "x = ~S(@@)",
            "x = ~s|@@|",
            "x = '@@'",
            r##"x = "\#{@@}""##,
            "x = ~S\"\"\"\n#{@@}\n\"\"\"",
        ],
        on: &[
            "x = \"#\"; @@",
            "x = \"#{@@}\"",
            "x = ?#; @@",
            "x = ?\"; @@",
            "x = ~r/\"/; @@",
            "x = ~r/#/; @@",
        ],
    },
    Program {
        file: "a.R",
        around: ["library(openssl)\n", ""],
        calls: [("md5(x)", "MD5"), ("sha1(x)", "SHA-1")],
        end: "",
        off: &[
            "# @@",
            "y <- 1 # @@",
            "s <- \"@@\"",
            "s <- '@@'",
            r#"s <- r"(" @@)""#,
        ],
        on: &[
            "s <- \"#\"; @@",
            r"s <- 'it\'s'; @@",
            "`a#b` <- 1; @@",
            r#"s <- r"(\)"; @@"#,
        ],
    },
    Program {
        file: "a.jl",
        around: ["using MD5, SHA\n", ""],
        calls: [("md5(x)", "MD5"), ("sha1(x)", "SHA-1")],
        end: "",
        off: &[
            "# @@",
            "#= #= x =# @@ =#",
            "s = \"@@\"",
            "s = \"\"\"\n@@\n\"\"\"",
            "s = raw\"$(@@)\"",
            r#"s = "\$(@@)""#,
        ],
        on: &[
            "s = \"#\"; @@",
            "s = \"$(@@)\"",
            "c = '\"'; @@",
            "c = '#'; @@",
            "y = x'; @@",
            "y = x' * y'; @@",
            r#"r = r"\""; @@"#,
        ],
    },
    Program {
        file: "a.hs",
        around: ["import Crypto.Hash\n", ""],
        calls: [
            ("a x = hashWith MD5 x", "MD5"),
            ("b x = hashWith SHA1 x", "SHA-1"),
        ],
        end: "",
        off: &[
            "-- @@",
            "--- @@",
            "{- @@ -}",
            "{- {- x -} @@ -}",
            "s = \"@@\"",
        ],
        on: &[
            "x --> y = 1\n@@",
            "s = \"--\"\n@@",
            "s = \"{-\"\n@@",
            "c = '\"'\n@@",
            "f' = 1\n@@",
            "s = \"a\\\n    \\b\"\n@@",
        ],
    },
    Program {
        file: "a.adb",
        around: ["with GNAT.MD5;\nwith GNAT.SHA1;\nprocedure A is\nbegin\n", "end A;\n"],
        calls: [
            ("Put (GNAT.MD5.Digest (X))", "MD5"),
            ("Put (GNAT.SHA1.Digest (X))", "SHA-1"),
        ],
        end: ";",
        off: &["-- @@;", "N := 1; -- @@;", "Put (\"@@;\");"],
        on: &[
            "Put (\"--\"); @@;",
            "C := '\"'; @@;",
            "C := '''; @@;",
            "X := T'(Y); @@;",
            "Put (\"a\"\"b\"); @@;",
            "L := X'Length; @@;",
        ],
    },
    Program {
        file: "a.abap",
        around: ["REPORT z.\n", ""],
        calls: [
            ("cl_abap_message_digest=>get_instance( 'MD5' ).", "MD5"),
            ("cl_abap_message_digest=>get_instance( 'SHA1' ).", "SHA-1"),
        ],
        end: "",
        off: &[
            "* @@",
            "*@@",
            "WRITE 1. \" @@",
            "WRITE `@@`.",
            "WRITE 'cl_abap_message_digest=>get_instance( ''MD5'' ).'.",
        ],
        on: &[
            "WRITE '\"'. @@",
            "WRITE 'it''s'. @@",
            "WRITE '*'. @@",
            "WRITE `it's`. @@",
            "WRITE |\"|. @@",
        ],
    },
];

/// The whole program with the first call in this form, and the entries that
/// are right: without the first call where it does not run.
fn write(program: &Program, form: &str, runs: bool) -> (String, Vec<String>) {
    let [(call, first), (other, second)] = program.calls;
    let [before, behind] = program.around;
    let end = program.end;
    let start = format!("{before}{form}\n");
    let line_of = |text: &str| text.matches('\n').count() + 1;
    let mut right = vec![format!("{second}@{}", line_of(&start))];
    if let (true, Some((front, _))) = (runs, form.split_once("@@")) {
        right.push(format!(
            "{first}@{}",
            line_of(before) + front.matches('\n').count()
        ));
    }
    right.sort();
    let text = format!("{}{other}{end}\n{behind}", start.replace("@@", call));
    (text, right)
}

/// Each form of each program with what is right for it.
fn all() -> Vec<(&'static str, String, Vec<String>)> {
    let mut all = Vec::new();
    for program in PROGRAMS {
        let plain = format!("@@{}", program.end);
        let on = program.on.iter().copied().chain([plain.as_str()]);
        let on = on
            .filter(|form| form.contains("@@"))
            .map(|form| (form, true));
        for (form, runs) in on.chain(program.off.iter().map(|form| (*form, false))) {
            let (text, right) = write(program, form, runs);
            all.push((program.file, text, right));
        }
    }
    all
}

fn compare(cases: impl Iterator<Item = (&'static str, String, Vec<String>)>) {
    let mut wrong = Vec::new();
    for (file, text, right) in cases {
        let given = found(file, &text);
        if given != right {
            wrong.push(format!("== {file}: {given:?}, right is {right:?}\n{text}"));
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

#[test]
fn only_a_call_that_runs_is_found_in_every_language() {
    compare(all().into_iter());
}

#[test]
fn the_ends_of_the_lines_change_nothing() {
    compare(
        all()
            .into_iter()
            .map(|(file, text, right)| (file, text.replace('\n', "\r\n"), right)),
    );
}

/// A file that ends within a comment or a text. Whether a quote or a comment
/// that never ends was meant as one is not known, so the call behind it may be
/// named, at its own line: nothing else is, and nothing breaks.
#[test]
fn a_program_that_ends_in_the_middle_of_a_comment_or_a_text_gives_at_most_that_call() {
    let mut wrong = Vec::new();
    for program in PROGRAMS {
        let (call, name) = program.calls[0];
        let before = program.around[0];
        for form in program.off {
            let Some((front, _)) = form.split_once("@@") else {
                continue;
            };
            let text = format!("{before}{front}{call}");
            let line = before.matches('\n').count() + front.matches('\n').count() + 1;
            let allowed = format!("{name}@{line}");
            let given = found(program.file, &text);
            if given.iter().any(|entry| *entry != allowed) || given.len() > 1 {
                wrong.push(format!("== {}: {given:?}\n{text}", program.file));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}

/// A program that ends behind any of its lines: what stood in front is found
/// as before, and nothing else.
#[test]
fn a_program_that_ends_behind_a_line_is_read_to_there() {
    let mut cases = Vec::new();
    for program in PROGRAMS {
        let (text, right) = write(program, &format!("@@{}", program.end), true);
        let lines_of_the_calls = 2 + program.around[0].matches('\n').count();
        let mut end = 0;
        for (number, line) in (1..).zip(text.split_inclusive('\n')) {
            end += line.len();
            // The tables of the mainframe stand behind the calls.
            if number > lines_of_the_calls || program.file == "a.hlasm" {
                break;
            }
            let here = right.iter().filter(|entry| {
                let at = entry
                    .rsplit_once('@')
                    .and_then(|(_, line)| line.parse().ok());
                at.is_some_and(|at: usize| at <= number)
            });
            cases.push((
                program.file,
                text[..end].to_string(),
                here.cloned().collect(),
            ));
        }
    }
    compare(cases.into_iter());
}

/// The same program with a byte order mark, without its last line end, with
/// tabs, and in UTF-16, as PowerShell and the tools of SQL Server write it.
#[test]
fn the_form_of_the_file_changes_nothing() {
    let mut wrong = Vec::new();
    for program in PROGRAMS {
        let (text, right) = write(program, &format!("@@{}", program.end), true);
        let units = |big: bool| -> Vec<u8> {
            let bytes = |unit: u16| {
                if big {
                    unit.to_be_bytes()
                } else {
                    unit.to_le_bytes()
                }
            };
            let marked = std::iter::once(0xFEFF).chain(text.encode_utf16());
            marked.flat_map(bytes).collect()
        };
        for (form, data) in [
            (
                "a byte order mark",
                [b"\xEF\xBB\xBF", text.as_bytes()].concat(),
            ),
            ("no last line end", text.trim_end().as_bytes().to_vec()),
            (
                "blanks at the ends",
                text.replace('\n', "  \n").into_bytes(),
            ),
            ("UTF-16, small end first", units(false)),
            ("UTF-16, big end first", units(true)),
        ] {
            let given = found_in(program.file, &data);
            if given != right {
                wrong.push(format!(
                    "{} with {form}: {given:?}, right is {right:?}",
                    program.file
                ));
            }
        }
    }
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong.join("\n")
    );
}
