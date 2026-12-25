//! Types and functions of the program itself under the names of a library:
//! nothing is claimed of them, and the library beside them is still found.

use super::tests::{finds, found};
use super::Language;

#[test]
fn a_class_of_the_program_is_none_of_dotnet() {
    let own = "namespace My {\n  public class MD5 { public static MD5 Create() => null; }\n  class B { void F() { MD5.Create(); var h = new MD5(); } }\n}\n";
    assert!(found("a.cs", own).is_empty());
    let library = "using System.Security.Cryptography;\nclass B { void F() { MD5.Create(); } }\n";
    assert_eq!(found("a.cs", library), ["MD5@2"]);
    let whole =
        "class MD5 { }\nclass B { void F() { System.Security.Cryptography.MD5.Create(); } }\n";
    assert_eq!(found("a.cs", whole), ["MD5@2"]);
    // A class inside another one hides the library there only.
    let inside = "using System.Security.Cryptography;\nclass A { class MD5 { } void F() { MD5.Create(); } }\nclass B { void F() { MD5.Create(); } }\n";
    assert_eq!(found("a.cs", inside), ["MD5@3"]);
}

#[test]
fn a_type_of_the_program_is_none_of_cryptokit() {
    let own = "struct SHA256 { static func hash(data: Data) -> Int { 0 } }\nenum Insecure { struct MD5 { static func hash(data: Data) -> Int { 0 } } }\nSHA256.hash(data: d)\nInsecure.MD5.hash(data: d)\n";
    assert!(found("a.swift", own).is_empty());
    let hmac = "struct HMAC<H> { init(key: Data) { } }\nlet h = HMAC<SHA256>(key: k)\n";
    assert!(found("a.swift", hmac).is_empty());
    // An extension adds to the type of the library.
    let library = "import CryptoKit\nextension SHA256 { static func twice(_ d: Data) { } }\nSHA256.hash(data: d)\nInsecure.MD5.hash(data: d)\n";
    assert_eq!(found("a.swift", library), ["MD5@4", "SHA-256@3"]);
}

#[test]
fn a_function_in_a_namespace_is_none_of_php() {
    let own =
        "<?php\nnamespace My;\nfunction md5($x) { return $x; }\necho md5('a');\necho \\md5('b');\n";
    assert_eq!(found("a.php", own), ["MD5@5"]);
    let block = "<?php\nnamespace My {\nfunction md5($x) { return $x; }\necho md5('a');\n}\n";
    assert!(found("a.php", block).is_empty());
    // A method is called by its object, and without a namespace there is one
    // function of that name only.
    let method = "<?php\nnamespace My;\nclass A { function md5($x) { return md5($x); } }\n";
    assert_eq!(found("a.php", method), ["MD5@3"]);
    let global =
        "<?php\nif (!function_exists('md5')) { function md5($x) { return $x; } }\necho md5('a');\n";
    assert_eq!(found("a.php", global), ["MD5@3"]);
}

#[test]
fn a_function_that_a_file_of_c_declares_is_its_own() {
    let call = "void g(void) { int c; SHA1_Update(&c, \"a\", 1); }\n";
    for own in [
        "void SHA1_Update(void *c, const void *d, unsigned n);\n",
        "#include <stdio.h>\nstatic const char *SHA1_Update(void *c, const void *d, unsigned n);\n",
        "extern \"C\" {\nvoid SHA1_Update(void *c, const void *d, unsigned n);\n}\n",
        "namespace my {\nvoid SHA1_Update(void *c, const void *d, unsigned n);\n}\n",
    ] {
        let name = if own.contains("space") || own.contains("\"C\"") {
            "a.cpp"
        } else {
            "a.c"
        };
        assert!(found(name, &format!("{own}{call}")).is_empty(), "{own}");
    }
    // A call in a function and a function of a library that is declared by
    // hand are none of this.
    for library in [
        "#include <openssl/sha.h>\n",
        "extern int SHA1_Update(void *c, const void *d, unsigned n);\n",
        "int SHA1_Update(SHA_CTX *c, const void *d, size_t n);\n",
        "int SHA1_Update(const struct sha_state *, const void *, size_t);\n",
        "OPENSSL_EXPORT int SHA1_Update(void *c, const void *d, size_t n);\n",
        "int f(void) { int r = SHA1_Update(&c, \"a\", 1); return r; }\n",
    ] {
        let finds = found("a.c", &format!("{library}{call}"));
        assert!(
            finds.contains(&"SHA-1@2".to_string()),
            "{library}: {finds:?}"
        );
    }
    // Only one library has these.
    let text = "const void *EVP_sha1(void);\nvoid g(void) { take(EVP_sha1()); }\n";
    assert_eq!(found("a.c", text), ["SHA-1@2"]);
}

#[test]
fn cut_declarations_end() {
    for text in [
        "class",
        "class MD5",
        "class MD5 {",
        "namespace",
        "namespace {",
        "struct HMAC<",
        "function md5(",
        "void SHA1_Update(",
        "void SHA1_Update()",
        "extension",
        "enum Insecure { struct MD5",
    ] {
        for name in ["a.cs", "a.swift", "a.php", "a.c", "a.cpp"] {
            found(name, text);
            found(name, &format!("<?php {text}"));
            found(
                name,
                &format!("{text} MD5.Create(); md5('a'); HMAC<SHA256>(key: k)"),
            );
        }
    }
}

#[test]
fn another_name_for_a_function_or_a_constant_of_php_is_followed() {
    for (text, expected) in [
        ("<?php use function md5 as fingerprint;\n$a = fingerprint($x);", &["MD5@2"][..]),
        // Any letters, several in one line, over lines, with a sign in front.
        ("<?php USE FUNCTION \\md5 AS A1,\n  sha1 as b1;\n$a = a1($x); $b = B1($x);", &["MD5@3", "SHA-1@3"]),
        ("<?php use function openssl_encrypt as seal;\n$a = seal($x, 'des-ede3-cbc', $k, 0, $iv);", &["3DES-CBC@2"]),
        ("<?php use const OPENSSL_ALGO_MD5 as OLD_ALG;\nopenssl_sign($d, $s, $k, OLD_ALG);", &["MD5@2"]),
        // The program has a function of the old name in its namespace.
        ("<?php namespace Mine; use function md5 as php_md5;\nfunction md5($x) { return php_md5($x); }\n$a = md5($x);", &["MD5@2"]),
        // Each namespace has its own names.
        ("<?php namespace A; use function md5 as f;\nf($x);\nnamespace B;\nf($x);", &["MD5@2"]),
        ("<?php namespace A { use function md5 as f;\nf($x); }\nnamespace B { f($x); }", &["MD5@2"]),
        // No function of PHP
        ("<?php use function Mine\\md5 as f;\nf($x);", &[]),
        ("<?php use function Mine\\md5;\n$a = md5($x); $b = \\md5($x);", &["MD5@2"]),
        ("<?php use Mine\\{function md5 as f, const OPENSSL_ALGO_MD5 as C, Other};\nf($x);", &[]),
        // A method, a class and a trait with the name
        ("<?php use function md5 as f;\n$a->f($x); A::f($x); new f($x); class B { function f($x) {} }", &[]),
        ("<?php class A { use T { md5 as f; }\nfunction g() { f(1); } }", &[]),
        // In a comment, and cut off
        ("<?php // use function md5 as f;\n/* use function md5 as f; */ f($x);", &[]),
        ("<?php use function md5 as f", &[]),
        // A closure takes in a variable, and the normal case.
        ("<?php $f = function () use ($md5) { return md5($md5); };", &["MD5@1"]),
    ] {
        let found = finds(Language::Php, text);
        assert_eq!(found, expected, "{text}");
    }
}

#[test]
fn a_package_of_go_without_a_name_is_followed() {
    for (text, expected) in [
        ("package a\nimport . \"crypto/sha1\"\nvar a = Sum(x)\n", &["SHA-1@3"][..]),
        ("package a\nimport (\n\t\"fmt\"\n\t. \"crypto/md5\"\n)\nvar h = New()\n", &["MD5@6"]),
        ("package a\nimport (\n\t\"crypto/hmac\"\n\t. \"crypto/md5\"\n)\nvar h = hmac.New(New, k)\n", &["HMAC-MD5@6"]),
        ("package a\nimport . \"fmt\"\nimport \"crypto/sha1\"\nvar a = Sum(x)\nvar b = sha1.Sum(x)\n", &["SHA-1@5"]),
        ("package a\n// import . \"crypto/sha1\"\nimport \"crypto/md5\"\nvar a = Sum(x)\n", &[]),
        ("package a\nimport . \"crypto/sha1\"\nvar a = h.Sum(x)\n", &[]),
        // Go refuses a file in which two packages give one name. The answer is
        // the same each time all the same.
        ("package a\nimport . \"crypto/sha1\"\nimport . \"crypto/md5\"\nvar a = Sum(x)\n", &["MD5@4"]),
        // A method of the program, and one of an interface, are no calls.
        ("package a\nimport . \"crypto/sha1\"\nfunc (t T) Sum(x []byte) int { return 0 }\n", &[]),
        ("package a\nimport . \"crypto/sha1\"\nfunc (T) New() int {\n\treturn len(Sum(x))\n}\n", &["SHA-1@4"]),
        ("package a\nimport . \"crypto/sha1\"\ntype I interface {\n\tWrite(p []byte) int\n\tSum(b []byte) []byte\n}\nvar a = Sum(x)\n", &["SHA-1@7"]),
        ("package a\nimport . \"crypto/sha1\"\nvar a = f(func(i interface{ New() int }) int { return len(Sum(x)) })\n", &["SHA-1@3"]),
        ("package a\nimport . \"crypto/cipher\"\nimport \"crypto/aes\"\nfunc (t T) NewGCM(b Block) int { return 0 }\n", &[]),
    ] {
        assert_eq!(finds(Language::Go, text), expected, "{text}");
    }
}
