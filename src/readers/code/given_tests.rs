//! What a function gives back, and what stands in a named field.

use super::tests::found;

const OPEN: &str = "Unknown (chosen at run time)@1";

/// Each program with what is found in it.
fn all(cases: &[(&str, &str, &[&str])]) {
    let mut wrong = Vec::new();
    for (file, text, want) in cases {
        let got = found(file, text);
        if got != *want {
            wrong.push(format!("{file}: {text}\n  want {want:?}\n  got  {got:?}"));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

#[test]
fn what_a_function_of_c_sharp_gives_back() {
    let text = |own: &str, call: &str| {
        format!("using System.Security.Cryptography; class A {{ {own} void F(bool x) {{ SymmetricAlgorithm.Create({call}); }} }}")
    };
    for (own, call, want) in [
        ("static string Alg() => \"DES\";", "Alg()", "DES@1"),
        ("static string Alg() => \"DES\";", "A.Alg()", "DES@1"),
        ("static string Alg() => (\"DES\");", "this.Alg()", "DES@1"),
        ("static string Alg() { return \"DES\"; }", "Alg()", "DES@1"),
        (
            "static string Alg() { Log(); return \"DES\"; }",
            "Alg()",
            "DES@1",
        ),
        ("string Alg => \"DES\";", "Alg", "DES@1"),
        ("string Alg { get => \"DES\"; }", "Alg", "DES@1"),
        (
            "string Alg { get { return \"DES\"; } }",
            "this.Alg",
            "DES@1",
        ),
        // One from the other
        (
            "string B() => \"DES\"; string Alg() => B();",
            "Alg()",
            "DES@1",
        ),
        // Two values, one that is not known, and a circle
        (
            "string Alg(bool x) => x ? \"DES\" : \"AES\";",
            "Alg(x)",
            OPEN,
        ),
        (
            "string Alg(bool x) { if (x) { return \"DES\"; } return \"AES\"; }",
            "Alg(x)",
            OPEN,
        ),
        ("string Alg() => Read();", "Alg()", OPEN),
        ("string Alg() => Alg();", "Alg()", OPEN),
        ("string Alg() => B(); string B() => Alg();", "Alg()", OPEN),
        // Two functions of the name, a comment, one without a body
        (
            "string Alg() => \"DES\"; string Alg(int n) => \"AES\";",
            "Alg()",
            OPEN,
        ),
        (
            "// string Alg() => \"DES\";\n",
            "Alg()",
            "Unknown (chosen at run time)@2",
        ),
        ("abstract string Alg();", "Alg()", OPEN),
        // It can be set, it belongs to another object, or is not called
        (
            "string Alg { get { return \"DES\"; } set { } }",
            "Alg",
            OPEN,
        ),
        ("static string Alg() => \"DES\";", "other.Alg()", OPEN),
        ("static string Alg() => \"DES\";", "Alg", OPEN),
        // Cut off
        ("static string Alg() =>", "Alg()", OPEN),
    ] {
        assert_eq!(found("a.cs", &text(own, call)), [want], "{own} {call}");
    }
    // An argument of the name hides the function.
    let hidden = "using System.Security.Cryptography; class A { string Alg() => \"DES\"; void F(Func<string> Alg) { SymmetricAlgorithm.Create(Alg()); } }";
    assert_eq!(found("a.cs", hidden), [OPEN]);
}

#[test]
fn what_a_function_of_the_languages_of_java_gives_back() {
    let run = "Cipher.getInstance(alg())";
    let kotlin = |own: &str, call: &str| {
        format!("import javax.crypto.Cipher\n{own}\nfun f(b: Boolean) {{ Cipher.getInstance({call}) }}\n")
    };
    for (own, call, want) in [
        ("fun alg() = \"DES/ECB/NoPadding\"", "alg()", "DES-ECB@3"),
        ("fun alg(): String = \"RC4\"", "alg()", "RC4@3"),
        ("fun alg(): String { return \"RC4\" }", "alg()", "RC4@3"),
        ("val alg: String get() = \"RC4\"", "alg", "RC4@3"),
        (
            "fun alg(b: Boolean) = if (b) \"RC4\" else \"AES\"",
            "alg(b)",
            "Unknown (chosen at run time)@3",
        ),
        (
            "fun alg() = \"RC\" + read()",
            "alg()",
            "Unknown (chosen at run time)@3",
        ),
        // What a block without `return` ends with is no value in Kotlin.
        (
            "fun alg() { \"RC4\" }",
            "alg()",
            "Unknown (chosen at run time)@3",
        ),
    ] {
        assert_eq!(found("a.kt", &kotlin(own, call)), [want], "{own}");
    }
    all(&[
        ("a.kt", "import javax.crypto.Cipher\nfun alg() =\n    \"RC4\"\nfun f() { Cipher.getInstance(alg()) }\n", &["RC4@4"]),
        ("a.scala", "import javax.crypto.Cipher\nobject A {\n def alg = \"RC4\"\n def f() = Cipher.getInstance(alg)\n}\n", &["RC4@4"]),
        ("a.scala", "import javax.crypto.Cipher\nobject A {\n def alg(): String = {\n  val n = 1\n  \"RC4\"\n }\n def f() = Cipher.getInstance(alg())\n}\n", &["RC4@7"]),
        ("a.scala", "import javax.crypto.Cipher\nobject A {\n def alg(b: Boolean) = {\n  if (b) \"RC4\"\n  else \"AES\"\n }\n def f() = Cipher.getInstance(alg(true))\n}\n", &["Unknown (chosen at run time)@7"]),
    ]);
    let java = format!("import javax.crypto.Cipher; class A {{ static String alg() throws E {{ return \"DES\"; }} void f() {{ {run}; }} }}");
    assert_eq!(found("A.java", &java), ["DES@1"]);
    // A class below it says something else.
    let two = java.replace(
        "} }",
        "} } class B extends A { String alg() { return \"AES\"; } }",
    );
    assert_eq!(found("A.java", &two), [OPEN]);
}

#[test]
fn what_a_function_of_ruby_rust_and_swift_gives_back() {
    let ruby = |own: &str| format!("require 'openssl'\n{own}\nOpenSSL::Cipher.new(alg)\n");
    for (own, want) in [
        ("def alg\n 'rc4'\nend", "RC4@5"),
        ("def alg() 'rc4' end", "RC4@3"),
        ("def alg = 'rc4'", "RC4@3"),
        ("def self.alg\n x = 1\n return 'rc4'\nend", "RC4@6"),
        (
            "def alg\n if x\n  'rc4'\n else\n  'des'\n end\nend",
            "Unknown (chosen at run time)@9",
        ),
        (
            "def alg\n return 'des' if x\n 'rc4'\nend",
            "Unknown (chosen at run time)@6",
        ),
        (
            "def alg\n 'rc4' if x\nend",
            "Unknown (chosen at run time)@5",
        ),
        ("# def alg = 'rc4'", "Unknown (chosen at run time)@3"),
        (
            "def alg = 'rc4'\nalg = read()",
            "Unknown (chosen at run time)@4",
        ),
    ] {
        assert_eq!(found("a.rb", &ruby(own)), [want], "{own}");
    }
    let rust = |own: &str| {
        format!("use openssl::hash::MessageDigest; use openssl::sign::Signer;\n{own}\nfn f(k: K) {{ Signer::new(MessageDigest::from_name(alg()).unwrap(), &k); }}\n")
    };
    for (own, want) in [
        ("fn alg() -> &'static str { \"MD5\" }", "MD5@3"),
        ("fn alg() -> &'static str { let _x = 1; \"MD5\" }", "MD5@3"),
        ("fn alg() -> &'static str { return \"MD5\"; }", "MD5@3"),
        ("fn alg() { \"MD5\"; }", "Unknown (chosen at run time)@3"),
        (
            "fn alg(b: bool) -> &'static str { if b { \"MD5\" } else { \"SHA1\" } }",
            "Unknown (chosen at run time)@3",
        ),
    ] {
        assert_eq!(found("a.rs", &rust(own)), [want], "{own}");
    }
    let swift = |own: &str, call: &str| {
        format!("import CommonCrypto\n{own}\nfunc f() {{ CCCrypt(0, {call}, 0, k, 8, iv, d, 1, o, 1, &n) }}\n")
    };
    for (own, call, want) in [
        (
            "func alg() -> CCAlgorithm { CCAlgorithm(kCCAlgorithmDES) }",
            "alg()",
            "DES-CBC@3",
        ),
        (
            "func alg() -> Int { return kCCAlgorithmDES }",
            "CCAlgorithm(alg())",
            "DES-CBC@3",
        ),
        ("var alg: Int { kCCAlgorithmDES }", "alg", "DES-CBC@3"),
        (
            "var alg: Int { get { kCCAlgorithmDES } }",
            "alg",
            "DES-CBC@3",
        ),
        (
            "let use = (alg: kCCAlgorithmDES, size: 8)",
            "use.alg",
            "DES-CBC@3",
        ),
        (
            "let use: (alg: Int, size: Int) = (kCCAlgorithmDES, 8)",
            "use.alg",
            "DES-CBC@3",
        ),
        (
            "func alg(b: Bool) -> Int { b ? kCCAlgorithmDES : kCCAlgorithm3DES }",
            "alg(b: true)",
            "Unknown (chosen at run time)@3",
        ),
    ] {
        let got = found("a.swift", &swift(own, call));
        assert!(got.contains(&want.to_string()), "{own}: {got:?}");
        // The line of the one constant is not told as well.
        assert!(got.len() == 1 || own.contains('?'), "{own}: {got:?}");
    }
}

#[test]
fn what_an_arrow_function_gives_back() {
    let text = |own: &str, call: &str| {
        format!("const crypto = require('crypto');\n{own}\ncrypto.createHash({call});\n")
    };
    let open = "Unknown (chosen at run time)@3";
    for (file, own, call, want) in [
        ("a.js", "const alg = () => 'md5';", "alg()", "MD5@3"),
        ("a.js", "const alg = x => 'md5';", "alg(1)", "MD5@3"),
        (
            "a.js",
            "const alg = () => { return 'md5'; };",
            "alg()",
            "MD5@3",
        ),
        ("a.js", "function alg() { return 'md5'; }", "alg()", "MD5@3"),
        (
            "a.js",
            "const alg = function () { return 'md5'; };",
            "alg()",
            "MD5@3",
        ),
        (
            "a.ts",
            "export const alg = (): string => 'md5';",
            "alg()",
            "MD5@3",
        ),
        (
            "a.js",
            "const alg = () => 'md5'; module.exports = { alg };",
            "alg()",
            "MD5@3",
        ),
        ("a.js", "const alg = () => { 'md5'; };", "alg()", open),
        (
            "a.js",
            "const alg = (x) => x ? 'md5' : 'sha1';",
            "alg(1)",
            open,
        ),
        ("a.js", "const alg = async () => 'md5';", "alg()", open),
        (
            "a.js",
            "let alg = () => 'md5'; alg = () => 'sha1';",
            "alg()",
            open,
        ),
        ("a.js", "const alg = () => 'md5';", "o.alg()", open),
        ("a.js", "const alg = () => 'md5';", "alg", open),
        ("a.js", "// const alg = () => 'md5';", "alg()", open),
    ] {
        assert_eq!(found(file, &text(own, call)), [want], "{own} {call}");
    }
}

#[test]
fn the_named_parts_of_a_value() {
    let sharp = |own: &str, call: &str| {
        format!("using System.Security.Cryptography; class A {{ void F() {{ {own} HashAlgorithm.Create({call}); }} }}")
    };
    for (own, call, want) in [
        ("var use = (Alg: \"MD5\", Size: 5);", "use.Alg", "MD5@1"),
        ("var use = (Size: 5, Alg: \"MD5\");", "use.Alg", "MD5@1"),
        (
            "(string Alg, int Size) use = (\"MD5\", 5);",
            "use.Alg",
            "MD5@1",
        ),
        ("var use = (\"MD5\", 5);", "use.Item1", "MD5@1"),
        (
            "var use = (Alg: \"MD5\", Size: 5); use.Alg = Read();",
            "use.Alg",
            OPEN,
        ),
        (
            "var use = (Alg: \"MD5\", Size: 5); use = Read();",
            "use.Alg",
            OPEN,
        ),
        (
            "var use = (Alg: \"MD5\", Size: 5); Change(ref use);",
            "use.Alg",
            OPEN,
        ),
        ("var use = (Alg: Read(), Size: 5);", "use.Alg", OPEN),
        (
            "// var use = (Alg: \"MD5\", Size: 5);\n",
            "use.Alg",
            "Unknown (chosen at run time)@2",
        ),
    ] {
        assert_eq!(found("a.cs", &sharp(own, call)), [want], "{own}");
    }
    let python = |own: &str| {
        format!("import hashlib\nfrom collections import namedtuple\nfrom dataclasses import dataclass, field\n{own}\nhashlib.new(u.alg)\n")
    };
    let tuple = "Use = namedtuple('Use', ['size', 'alg'])\n";
    let class = "@dataclass(frozen=True)\nclass Conf:\n    'text'\n    size: int = 5\n    alg: str = 'md5'\n";
    for (own, line, want) in [
        (format!("{tuple}u = Use(5, 'md5')"), 6, "MD5"),
        (format!("{tuple}u = Use(alg='md5', size=5)"), 6, "MD5"),
        (
            "Use = namedtuple('Use', 'size alg')\nu = Use(5, 'md5')".to_string(),
            6,
            "MD5",
        ),
        (format!("{class}u = Conf()"), 10, "MD5"),
        (format!("{class}u = Conf(alg='sha1')"), 10, "SHA-1"),
        (format!("{class}u = Conf(3, 'sha1')"), 10, "SHA-1"),
        (
            class.replace("'md5'", "field(default='md5')") + "u = Conf()",
            10,
            "MD5",
        ),
        (format!("{class}u = Conf()\nu.alg = read()"), 11, ""),
        (format!("{class}u = Conf(**all)"), 10, ""),
        (format!("{class}u = Conf()\nu = other()"), 11, ""),
        (
            class.replace("class Conf", "class Conf(Base)") + "u = Conf()",
            10,
            "",
        ),
        (
            class.replace("@dataclass(frozen=True)\n", "") + "u = Conf()",
            9,
            "",
        ),
    ] {
        let want = if want.is_empty() {
            format!("Unknown (chosen at run time)@{line}")
        } else {
            format!("{want}@{line}")
        };
        assert_eq!(found("a.py", &python(&own)), [want], "{own}");
    }
}

#[test]
fn the_fields_of_a_structure_of_c() {
    let win = "#include <wincrypt.h>\n#include <openssl/evp.h>\n";
    for (text, want) in [
        ("static const struct x t[] = { { .alg = CALG_MD5 }, { .cipher = \"des-ede3\" } };", &["3DES@3", "MD5@3"][..]),
        ("struct x t[] = {\n { .n = 1, .alg = CALG_RC4,\n   .cipher =\n     \"rc2-cbc\" },\n};", &["RC2-CBC@6", "RC4@4"]),
        ("struct x a = { .hashAlgo = \"md5\" };", &["MD5@3"]),
        ("struct x t[] = { [0] = { .alg = (ALG_ID)CALG_MD5 } };", &["MD5@3"]),
        // The names of constants, texts of other fields, comments, cut off
        ("struct x t[] = { { .name = \"md5\", .id = CALG_MD5 }, { \"des\", CALG_DES } };", &[]),
        ("struct x a = { .name = \"aes\", .title = \"DES\", .des = 5, .mac = \"aa:bb\" };", &[]),
        ("struct x t[] = { /* { .alg = CALG_MD5 }, */ };\n// { .cipher = \"rc4\" }", &[]),
        ("struct x t[] = { { .alg = ", &[]),
        ("void f() { if (a.alg == CALG_MD5) { g(); } }", &[]),
        // One structure that a call takes a field of: told at the call
        ("struct x one = { .cipher = \"des-ede3\" };\nvoid f() { EVP_get_cipherbyname(one.cipher); }", &["3DES@4"]),
        ("struct x one = { .cipher = \"rc4\", .cipher = \"des-ede3\" };\nvoid f() { EVP_get_cipherbyname(one.cipher); }", &["3DES@4"]),
    ] {
        assert_eq!(found("a.c", &format!("{win}{text}\n")), want, "{text}");
    }
}

/// The fields of the kernel, in files that call nothing.
#[test]
fn a_table_alone_is_looked_at() {
    all(&[
        (
            "a.c",
            "static struct skcipher_alg algs[] = {{\n .base = { .cra_name = \"cbc(des)\", .cra_priority = 5 },\n}};\n",
            &["DES-CBC@2"],
        ),
        // A field of a field, as many drivers of Linux write it
        (
            "a.c",
            "static struct skcipher_alg a = {{\n .base.cra_name = \"cbc(des)\",\n .base.cra_driver_name = \"cbc-des-foo\",\n .base.cra_priority = 5,\n}};\n",
            &["DES-CBC@2"],
        ),
        (
            "a.c",
            "static struct ahash_alg a = {\n .halg.base = {\n .cra_name = \"md5\" },\n .alg.b.c.cra_name = \"sha1\" };\n",
            &["MD5@3", "SHA-1@4"],
        ),
        // The last value of one field counts, and two fields are two
        (
            "a.c",
            "struct x a = { .b.cipher = \"rc4\", .b.cipher = \"des-ede3\", .c.cipher = \"des\" };\n",
            &["3DES@1", "DES@1"],
        ),
        // A line for the preprocessor in front of a field
        (
            "a.c",
            "static struct crypto_alg a = {{\n .cra_priority = 5,\n#ifdef X\n .cra_name = \"cbc(des)\",\n#endif\n .cra_n = 1,\n}};\n",
            &["DES-CBC@4"],
        ),
        (
            "a.c",
            "static struct skcipher_alg a = {\n#if defined(X) && Y\n .base.cra_name = \"cbc(des)\",\n#else\n .base.cra_name = \"cbc(aes)\",\n#endif\n};\n",
            &["AES-CBC@5", "DES-CBC@3"],
        ),
        (
            "a.c",
            "static struct skcipher_alg a = {\n#ifdef X\n .base.cra_name = \"cbc(des)\"\n#endif\n};\n",
            &["DES-CBC@3"],
        ),
        ("a.c", "struct x a = {\n#define N 1\n .cipher.n = \"des\",\n#ifdef\n#endif\n};\n", &[]),
        ("a.c", "struct x a = { .b.count = \"des\", .cipher.count = \"des\" };\n", &[]),
        ("a.c", "struct x a = { .cipher \"des\", .b. = \"des\" };\n", &[]),
        ("a.c", "struct x a = { .cipher = \"des-ede3\" };\n", &["3DES@1"]),
        ("a.c", "struct x a = { .hash = \"sha\" \"256\", .n = 1 };\n", &[]),
        ("a.c", "struct x a = { .enclosure = \"des\" };\n", &[]),
    ]);
}

/// The value of a field that is changed, or that others can change, is open.
#[test]
fn a_field_that_can_have_another_value_is_open() {
    let sharp = |lines: &str| {
        format!("using System.Security.Cryptography; class A {{ void F() {{ var use = (Alg: \"MD5\", N: 5); {lines} HashAlgorithm.Create(use.Alg); }} }}")
    };
    for (lines, want) in [
        ("G(use); var (a, b) = (use.Alg, 1);", "MD5@1"),
        ("if (use.Alg == x) { }", "MD5@1"),
        ("(use.Alg, x) = (\"SHA1\", 3);", OPEN),
        ("G(ref use.Alg);", OPEN),
        ("G(out use.Alg);", OPEN),
        ("use.Alg += \"x\";", OPEN),
        ("use.Alg ??= \"x\";", OPEN),
        ("(use, y) = (z, 1);", OPEN),
    ] {
        assert_eq!(found("a.cs", &sharp(lines)), [want], "{lines}");
    }
    let python = |class: &str, lines: &str| {
        format!("import hashlib; from dataclasses import dataclass, field\n{class}\n    alg: str = 'md5'\n{lines}\nhashlib.new(use.alg)\n")
    };
    let data = "@dataclass\nclass Use:";
    let frozen = "@dataclass(frozen=True)\nclass Use:";
    let tuple = "class Use(typing.NamedTuple):";
    for (class, lines, md5) in [
        (data, "use = Use()", true),
        (data, "use = Use()\nprint(use.alg)", true),
        (data, "use = Use()\nchange(use)", false),
        (data, "use = Use()\nother = use", false),
        (data, "use = Use()\nsetattr(use, 'alg', 'sha1')", false),
        (
            data,
            "    def __post_init__(self):\n        self.alg = 'sha1'\nuse = Use()",
            false,
        ),
        (data, "use = Use()\nuse.alg, n = 'sha1', 1", false),
        (data, "use = Use()\nuse.alg += 'x'", false),
        (frozen, "use = Use()\nchange(use)", true),
        (tuple, "use = Use()\nchange(use)", true),
        (
            "@dataclass\nclass Use:\n    n: int = field(init=False)",
            "use = Use('sha1')",
            false,
        ),
        (
            "@dataclass(kw_only=True)\nclass Use:",
            "use = Use(alg='sha1')",
            false,
        ),
    ] {
        let text = python(class, lines);
        let line = text.lines().count();
        let want = if md5 {
            "MD5"
        } else {
            "Unknown (chosen at run time)"
        };
        assert_eq!(found("a.py", &text), [format!("{want}@{line}")], "{text}");
    }
    let ruby = |body: &str| {
        format!("require 'openssl'; def alg; 'md5'; {body} end\nOpenSSL::Digest.new(alg)\n")
    };
    assert_eq!(found("a.rb", &ruby("")), ["MD5@2"]);
    for body in ["rescue; 'sha1';", "ensure; 'sha1';"] {
        let open = "Unknown (chosen at run time)@2";
        assert_eq!(found("a.rb", &ruby(body)), [open], "{body}");
    }
    // The last of two values for one field, also where nothing calls it.
    for (text, want) in [
        (
            "struct x a = { .cipher = \"rc4\", .cipher = \"des-ede3\" };\n",
            &["3DES@1"][..],
        ),
        ("struct x a = { .cipher = \"rc4\", .cipher = NAME };\n", &[]),
    ] {
        assert_eq!(found("a.c", text), want, "{text}");
    }
}

/// Many names, functions and fields end in time.
#[test]
fn hostile_files_with_functions_and_fields_end_soon() {
    let start = crate::worktime::used();
    for (file, text) in [
        ("a.cs", "string Alg() => Alg(); X.Create(Alg()); "),
        ("a.js", "const a = () => { a(() => { createHash(a()); "),
        ("a.py", "u = Use(u.alg); hashlib.new(u.alg)\n"),
        ("a.c", "{ .alg = { .alg = CALG_MD5, "),
        ("a.rb", "def alg if alg def alg "),
    ] {
        let head = "using System.Security.Cryptography; hashlib crypto openssl wincrypt.h\n";
        found(file, &(head.to_string() + &text.repeat(5_000)));
    }
    let took = crate::worktime::used() - start;
    assert!(took < std::time::Duration::from_secs(20), "{took:?}");
}
