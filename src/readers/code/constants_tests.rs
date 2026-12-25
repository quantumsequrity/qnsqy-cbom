//! Values that a program makes into another type, and constants of libraries
//! that it puts into a name: what is reported at a call, what at the line of
//! the constant, and what not at all.

use std::time::{Duration, Instant};

use super::tests::{judged, scanned, NOW};
use super::ONLY_SET;
use crate::model::Severity;
use crate::scan::ScanOptions;

pub(super) const OPEN: &str = "Unknown (chosen at run time)";

/// What a scan finds in one file, as `algorithm@line`, with `set` behind a
/// constant that is said to be only put into a name.
pub(super) fn said(name: &str, text: &str) -> Vec<String> {
    let inv = scanned(&[(name, text)], &ScanOptions::at(NOW));
    let mut all: Vec<(u32, String, bool)> = inv
        .assets()
        .flat_map(|asset| {
            asset.occurrences.iter().map(|place| {
                let set = place.context.as_deref() == Some(ONLY_SET);
                (place.line.unwrap_or(0), asset.name.clone(), set)
            })
        })
        .collect();
    all.sort();
    all.into_iter()
        .map(|(line, name, set)| format!("{name}@{line}{}", if set { " set" } else { "" }))
        .collect()
}

/// Each file with what is said of it.
pub(super) fn all(cases: &[(&str, &str, &[&str])]) {
    let wrong: Vec<_> = cases
        .iter()
        .map(|(name, text, want)| (name, text, want, said(name, text)))
        .filter(|(_, _, want, have)| have != *want)
        .collect();
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// A function of C that calls CommonCrypto.
fn crypt(algorithm: &str, options: &str, length: &str) -> String {
    format!("void f(void) {{ CCCrypt(kCCEncrypt, {algorithm}, {options}, k, {length}, iv, d, n, o, n, m); }}\n")
}

#[test]
fn a_constant_is_reported_at_the_call_that_takes_its_name() {
    let with = |first: &str, algorithm: &str| {
        format!(
            "{first}\n{}",
            crypt(algorithm, "kCCOptionPKCS7Padding", "8")
        )
    };
    let of_c = with("static const CCAlgorithm kOld = kCCAlgorithmDES;", "kOld");
    let of_others = with("const CCAlgorithm kOld = kCCAlgorithmDES;", "kOld");
    let by_macro = with("#define OLD kCCAlgorithmDES", "OLD");
    all(&[
        ("a.c", &of_c, &["DES-CBC@2"]),
        ("a.m", &of_c, &["DES-CBC@2"]),
        ("a.c", &of_others, &["DES-CBC@2"]),
        ("a.h", &of_c, &["DES-CBC@2"]),
        ("a.c", &by_macro, &["DES-CBC@2"]),
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = CALG_MD5;\n CryptCreateHash(p, alg, 0, 0, &h);\n}\n",
            &["MD5@3"],
        ),
        // Two calls take it.
        (
            "a.c",
            "static const ALG_ID kA = CALG_MD5;\nvoid f(void) { CryptCreateHash(p, kA, 0, 0, &h); }\nvoid g(void) { CryptCreateHash(p, kA, 0, 0, &h); }\n",
            &["MD5@2", "MD5@3"],
        ),
        // The call stands above it.
        (
            "a.cpp",
            "class K {\n void f() { CryptCreateHash(p, kA, 0, 0, &h); }\n static const ALG_ID kA = CALG_MD5;\n};\n",
            &["MD5@2"],
        ),
        (
            "a.cs",
            "class A {\n const uint Old = CALG_MD5;\n void F() { CryptCreateHash(p, Old, IntPtr.Zero, 0, out h); }\n}\n",
            &["MD5@3"],
        ),
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_MD5;\n  CryptCreateHash(P, Alg, 0, 0, H);\nend;\n",
            &["MD5@5"],
        ),
        (
            "a.swift",
            "struct Old {\n static let mac = CCHmacAlgorithm(kCCHmacAlgMD5)\n func f() { CCHmac(Old.mac, key, 16, data, 3, &out) }\n}\n",
            &["HMAC-MD5@3"],
        ),
        (
            "a.swift",
            "func f() {\n let prf = CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA1)\n CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2), pw, 9, salt, 8, prf, 500, &out, 32)\n}\n",
            &["PBKDF2-SHA-1@3"],
        ),
    ]);
}

#[test]
fn a_name_with_its_class_or_module_in_front_is_followed() {
    let call =
        |algorithm: &str| format!("void f() {{ CryptCreateHash(p, {algorithm}, 0, 0, &h); }}\n");
    let member = "class One {\n static const ALG_ID kA = CALG_MD5;\n};\n";
    let behind_a_label = "class One {\npublic: static const ALG_ID kA = CALG_MD5;\n};\n";
    let in_a_module = "namespace one {\nconst ALG_ID kA = CALG_MD5;\n}\n";
    let without_a_name = "namespace {\nconst ALG_ID kA = CALG_MD5;\n}\n";
    let of_a_class = call("One::kA");
    all(&[
        ("a.cpp", &format!("{member}{of_a_class}"), &["MD5@4"]),
        ("a.cpp", &format!("{behind_a_label}{of_a_class}"), &["MD5@4"]),
        (
            "a.cpp",
            &format!("{member}{}", call("static_cast<ALG_ID>(One::kA)")),
            &["MD5@4"],
        ),
        (
            "a.cpp",
            &format!("{in_a_module}{}", call("one::kA")),
            &["MD5@4"],
        ),
        (
            "a.cpp",
            &format!("{without_a_name}{}", call("kA")),
            &["MD5@4"],
        ),
        (
            "a.cpp",
            "struct One {\n static constexpr int kA = GCRY_MD_MD5;\n};\nvoid f() { gcry_md_open(&h, One::kA, 0); }\n",
            &["MD5@4"],
        ),
        (
            "a.c",
            "void f(struct s *ctx) {\n ctx->alg = CALG_MD5;\n CryptCreateHash(p, ctx->alg, 0, 0, &h);\n}\n",
            &["MD5@3"],
        ),
        // Another class, and another object.
        (
            "a.cpp",
            &format!("{member}{}", call("Other::kA")),
            &["MD5@2 set", &format!("{OPEN}@4")],
        ),
        (
            "a.c",
            "void f(struct s *ctx, struct s *other) {\n ctx->alg = CALG_MD5;\n CryptCreateHash(p, other->alg, 0, 0, &h);\n}\n",
            &["MD5@2 set", &format!("{OPEN}@3")],
        ),
    ]);
}

#[test]
fn a_constant_that_only_this_file_knows_and_never_uses_is_not_reported() {
    all(&[
        ("a.c", "static const CCAlgorithm kA = kCCAlgorithmDES;\n", &[]),
        ("a.c", "const static ALG_ID kA = CALG_MD5;\n", &[]),
        (
            "a.c",
            "static const ALG_ID\n\tkA =\n\t\t(ALG_ID)\n\t\tCALG_MD5;\n",
            &[],
        ),
        (
            "a.c",
            "static const ALG_ID kA = CALG_MD5;\nvoid f(void) { /* CryptCreateHash(p, kA, 0, 0, &h); */ }\n",
            &[],
        ),
        ("a.c", "void f(void) { ALG_ID alg = CALG_MD5; }\n", &[]),
        ("a.cpp", "namespace {\nconst ALG_ID kA = CALG_MD5;\n}\n", &[]),
        (
            "a.swift",
            "private let old = CCAlgorithm(kCCAlgorithmDES)\nfileprivate let older = CCAlgorithm(kCCAlgorithmRC4)\n",
            &[],
        ),
        (
            "a.swift",
            "class A {\n private static let old = CCAlgorithm(kCCAlgorithmDES)\n func f() { let alg = CCAlgorithm(kCCAlgorithmRC4) }\n}\n",
            &[],
        ),
        (
            "a.cs",
            "class A {\n private const uint Old = CALG_MD5;\n void F() { uint alg = CALG_DES; }\n}\n",
            &[],
        ),
        // Commented out, and left out before the program is compiled.
        ("a.c", "// ALG_ID kA = CALG_MD5;\n/* ALG_ID kB = CALG_DES; */\n", &[]),
        ("a.c", "#if 0\nconst ALG_ID kA = CALG_MD5;\n#endif\n", &[]),
        // Compared, a label of a `switch`, an entry of a table of names.
        (
            "a.c",
            "int f(ALG_ID a) { switch (a) { case CALG_MD5: return 1; }\n return a == CALG_DES; }\n",
            &[],
        ),
        (
            "a.c",
            "static const struct s all[] = {\n { \"md5\", CALG_MD5 },\n { .name = \"des\", .id = CALG_DES },\n};\n",
            &[],
        ),
        (
            "a.swift",
            "func f(a: CCAlgorithm) -> Bool { return a == CCAlgorithm(kCCAlgorithmDES) }\n",
            &[],
        ),
    ]);
}

#[test]
fn a_constant_that_another_file_can_take_is_said_to_be_set() {
    all(&[
        ("a.c", "const CCAlgorithm kA = kCCAlgorithmDES;\n", &["DES@1 set"]),
        ("a.c", "ALG_ID kA = CALG_MD5;\n", &["MD5@1 set"]),
        // A header is a part of other files.
        ("a.h", "static const ALG_ID kA = CALG_MD5;\n", &["MD5@1 set"]),
        ("a.HPP", "static const ALG_ID kA = CALG_MD5;\n", &["MD5@1 set"]),
        // `extern const ALG_ID kA;` can stand in a header.
        ("a.cpp", "const ALG_ID kA = CALG_MD5;\n", &["MD5@1 set"]),
        (
            "a.cpp",
            "class K {\n static const ALG_ID kA = CALG_MD5;\n};\n",
            &["MD5@2 set"],
        ),
        ("a.swift", "let old = CCAlgorithm(kCCAlgorithmDES)\n", &["DES@1 set"]),
        (
            "a.cs",
            "class A {\n public const uint Old = CALG_MD5;\n}\n",
            &["MD5@2 set"],
        ),
        // The class goes on in another file.
        (
            "a.cs",
            "partial class A {\n private const uint Old = CALG_MD5;\n}\n",
            &["MD5@2 set"],
        ),
        // Given to an object, or given back.
        ("a.c", "void f(struct s *ctx) { ctx->alg = CALG_MD5; }\n", &["MD5@1 set"]),
        ("a.c", "ALG_ID f(void) { return CALG_MD5; }\n", &["MD5@1 set"]),
        (
            "a.c",
            "ALG_ID f(int new_one) { return new_one ? CALG_AES_256 : (ALG_ID)CALG_3DES; }\n",
            &["3DES@1 set", "AES-256@1 set"],
        ),
        (
            "a.swift",
            "func f() -> CCAlgorithm {\n switch kind {\n case .old: return CCAlgorithm(kCCAlgorithmDES)\n default: return .init(kCCAlgorithmAES)\n }\n}\n",
            &["DES@3 set", "AES@4 set"],
        ),
        // A function that the tool does not know gets the name.
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = CALG_MD5;\n our_own(alg);\n}\n",
            &["MD5@2 set"],
        ),
        // One that it does not know gets the constant itself.
        ("a.c", "void f(void) { our_own((ALG_ID)CALG_MD5); }\n", &["MD5@1"]),
        (
            "a.swift",
            "let all = Cryptor(algorithm: CCAlgorithm(kCCAlgorithmDES), size: 8)\n",
            &["DES@1"],
        ),
    ]);
}

#[test]
fn a_name_with_two_values_leaves_the_call_open() {
    all(&[
        (
            "a.c",
            "void f(int old) {\n ALG_ID alg = CALG_SHA_256;\n if (old) alg = CALG_MD5;\n CryptCreateHash(p, alg, 0, 0, &h);\n}\n",
            &["SHA-256@2 set", "MD5@3 set", &format!("{OPEN}@4")],
        ),
        (
            "a.c",
            "void f(int old) {\n ALG_ID alg = old ? CALG_MD5 : CALG_SHA_256;\n CryptCreateHash(p, alg, 0, 0, &h);\n}\n",
            &["MD5@2 set", "SHA-256@2 set", &format!("{OPEN}@3")],
        ),
        // The second value is commented out.
        (
            "a.c",
            "void f(int old) {\n ALG_ID alg = CALG_SHA_256;\n // alg = CALG_MD5;\n CryptCreateHash(p, alg, 0, 0, &h);\n}\n",
            &["SHA-256@4"],
        ),
    ]);
}

/// The word in front of a colon is a label, or a name with its type.
#[test]
fn a_label_in_front_of_a_value_is_not_the_name_that_gets_it() {
    all(&[
        (
            "a.pas",
            "procedure F;\nvar Alg: ALG_ID;\nbegin\n  Alg := CALG_SHA_256;\n  case Kind of\n    hkOld: Alg := CALG_MD5;\n  end;\n  CryptCreateHash(P, Alg, 0, 0, H);\nend;\n",
            &["SHA-256@4 set", "MD5@6 set", &format!("{OPEN}@8")],
        ),
        (
            "a.pas",
            "procedure F;\nbegin\n  var Alg: ALG_ID := CALG_MD5;\n  CryptCreateHash(P, Alg, 0, 0, H);\nend;\n",
            &["MD5@4"],
        ),
        (
            "a.js",
            "function f(kind) {\n let alg;\n switch (kind) { default: alg = 'md5'; }\n return crypto.createHash(alg);\n}\n",
            &["MD5@4"],
        ),
        (
            "a.js",
            "function f(kind) {\n let alg;\n switch (kind) { case Kind.Old: alg = 'md5'; }\n return crypto.createHash(alg);\n}\n",
            &["MD5@4"],
        ),
        (
            "a.swift",
            "func f() {\n var mac = CCHmacAlgorithm(kCCHmacAlgSHA256)\n switch kind {\n case .old: mac = CCHmacAlgorithm(kCCHmacAlgMD5)\n default: break\n }\n CCHmac(mac, key, 16, data, 3, &out)\n}\n",
            &["HMAC-SHA-256@2 set", "HMAC-MD5@4 set", "HMAC@7"],
        ),
        (
            "a.py",
            "import hashlib\nclass A:\n    def __init__(self):\n        self.alg: str = 'md5'\n    def f(self):\n        return hashlib.new(self.alg)\n",
            &["MD5@6"],
        ),
        (
            "a.ts",
            "import { createHash } from 'crypto';\nconst NAME: string = 'md5';\ncreateHash(NAME);\n",
            &["MD5@3"],
        ),
        (
            "a.kt",
            "import java.security.MessageDigest\nclass A {\n private val alg: String = \"MD5\"\n fun f() = MessageDigest.getInstance(alg)\n}\n",
            &["MD5@4"],
        ),
    ]);
}

#[test]
fn a_value_that_is_made_into_another_type_is_read() {
    let windows = |value: &str| {
        format!(
            "void f(void) {{\n ALG_ID alg = {value};\n CryptCreateHash(p, alg, 0, 0, &h);\n}}\n"
        )
    };
    for value in [
        "CALG_MD5",
        "(ALG_ID)CALG_MD5",
        "(ALG_ID) (CALG_MD5)",
        "(CALG_MD5)",
        "((unsigned int)CALG_MD5)",
        "ALG_ID(CALG_MD5)",
        "static_cast<ALG_ID>(CALG_MD5)",
        "static_cast<unsigned int>(\n  (ALG_ID)CALG_MD5\n )",
        "wincrypt::CALG_MD5",
    ] {
        let text = windows(value);
        let line = 3 + value.matches('\n').count();
        assert_eq!(said("a.cpp", &text), [format!("MD5@{line}")], "{text}");
        let given = format!("void f(void) {{ CryptCreateHash(p, {value}, 0, 0, &h); }}\n");
        assert_eq!(said("a.cpp", &given), ["MD5@1"], "{given}");
    }
    let swift = |value: &str| {
        format!("func f() {{\n let alg = {value}\n CCHmac(alg, key, 16, data, 3, &out)\n}}\n")
    };
    for value in [
        "CCHmacAlgorithm(kCCHmacAlgMD5)",
        "CCHmacAlgorithm.init(kCCHmacAlgMD5)",
        "UInt32(kCCHmacAlgMD5)",
        "CCHmacAlgorithm(UInt32(kCCHmacAlgMD5))",
        "CCHmacAlgorithm(truncatingIfNeeded: kCCHmacAlgMD5)",
        "numericCast(kCCHmacAlgMD5)",
        "kCCHmacAlgMD5",
    ] {
        assert_eq!(said("a.swift", &swift(value)), ["HMAC-MD5@3"], "{value}");
        let typed = swift(value).replace("let alg", "let alg: CCHmacAlgorithm");
        assert_eq!(said("a.swift", &typed), ["HMAC-MD5@3"], "{typed}");
    }
    let java = "class A {\n static final String NAME = (String) \"MD5\";\n void f() { MessageDigest.getInstance(NAME); }\n}\n";
    let go = "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nconst bits = int(1024)\nfunc f() { rsa.GenerateKey(rand.Reader, bits) }\nfunc g() { rsa.GenerateKey(rand.Reader, uint16(512)) }\n";
    let rust = |bits: &str| {
        format!("use rsa::RsaPrivateKey;\nconst BITS: usize = {bits};\nfn f() {{ RsaPrivateKey::new(&mut rng, BITS); }}\n")
    };
    all(&[
        ("a.c", "void f(void) {\n const char *n = (const char *)\"md5\";\n EVP_get_digestbyname(n);\n}\n", &["MD5@3"]),
        ("a.c", "void f(void) {\n int bits = (int)1024;\n RSA_generate_key_ex(r, bits, e, NULL);\n}\n", &["RSA-1024@3"]),
        ("a.c", "void f(void) { RSA_generate_key_ex(r, (int)1024, e, NULL); }\n", &["RSA-1024@1"]),
        ("A.java", java, &["MD5@3"]),
        ("a.go", go, &["RSA-1024@4", "RSA-512@5"]),
        ("a.rs", &rust("1024 as usize"), &["RSA-1024@3"]),
        ("a.rs", &rust("1024usize"), &["RSA-1024@3"]),
        ("a.rs", &rust("1_024_usize"), &["RSA-1024@3"]),
        ("a.rs", &rust("0x400usize"), &["RSA-1024@3"]),
        ("a.rs", &rust("1024"), &["RSA-1024@3"]),
        (
            "a.ts",
            "import { createHash } from 'crypto';\nconst NAME = 'md5' as const;\ncreateHash(NAME as string);\ncreateHash('sha1' as string);\n",
            &["MD5@3", "SHA-1@4"],
        ),
    ]);
}

#[test]
fn what_only_looks_like_a_type_in_front_is_none() {
    all(&[
        // A function of the program: what it gives back is not known.
        (
            "a.c",
            "void f(void) {\n ALG_ID alg = stronger(CALG_MD5);\n CryptCreateHash(p, alg, 0, 0, &h);\n}\n",
            &["MD5@2", &format!("{OPEN}@3")],
        ),
        // Two values that are joined.
        (
            "a.c",
            "void f(void) {\n int bits = (int)1024 * 2;\n RSA_generate_key_ex(r, bits, e, NULL);\n}\n",
            &["RSA@3"],
        ),
        (
            "a.go",
            "package a\nimport (\"crypto/rand\"; \"crypto/rsa\")\nfunc f(n int) { rsa.GenerateKey(rand.Reader, int(n)) }\n",
            &["RSA@3"],
        ),
    ]);
}

#[test]
fn the_length_of_a_key_of_common_crypto_follows_names() {
    let with = |first: &str, length: &str| {
        format!(
            "{first}\n{}",
            crypt("kCCAlgorithmAES", "kCCOptionPKCS7Padding", length)
        )
    };
    for (first, length, want) in [
        ("", "16", "AES-128-CBC@2"),
        ("", "kCCKeySizeAES192", "AES-192-CBC@2"),
        ("", "(size_t)32", "AES-256-CBC@2"),
        ("#define BYTES 16", "BYTES", "AES-128-CBC@2"),
        ("#define BYTES kCCKeySizeAES256", "BYTES", "AES-256-CBC@2"),
        (
            "static const size_t kBytes = 24;",
            "kBytes",
            "AES-192-CBC@2",
        ),
        (
            "static const size_t kBytes = kCCKeySizeAES128;",
            "kBytes",
            "AES-128-CBC@2",
        ),
        ("enum { BYTES = 32 };", "BYTES", "AES-256-CBC@2"),
        // Not known here, given twice, and no length of AES.
        ("extern const size_t kBytes;", "kBytes", "AES-CBC@2"),
        ("", "[key length]", "AES-CBC@2"),
        (
            "#ifdef OLD\n#define BYTES 16\n#else\n#define BYTES 32\n#endif",
            "BYTES",
            "AES-CBC@6",
        ),
    ] {
        assert_eq!(
            said("a.m", &with(first, length)),
            [want],
            "{first} {length}"
        );
    }
    let swift = "func f() {\n let size = size_t(kCCKeySizeAES128)\n CCCrypt(CCOperation(kCCEncrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), key, size, nil, data, 3, &out, 16, &done)\n}\n";
    assert_eq!(said("a.swift", swift), ["AES-128-CBC@3"]);
}

#[test]
fn the_mode_of_a_cipher_follows_names() {
    let with = |first: &str, options: &str| {
        format!("{first}\n{}", crypt("kCCAlgorithmAES", options, "16"))
    };
    for (first, options, want) in [
        ("", "kCCOptionPKCS7Padding", "AES-128-CBC@2"),
        ("", "0", "AES-128-CBC@2"),
        (
            "",
            "kCCOptionPKCS7Padding | kCCOptionECBMode",
            "AES-128-ECB@2",
        ),
        (
            "static const CCOptions kO = kCCOptionPKCS7Padding | kCCOptionECBMode;",
            "kO",
            "AES-128-ECB@2",
        ),
        (
            "static const CCOptions kO = kCCOptionECBMode|kCCOptionPKCS7Padding;",
            "kO",
            "AES-128-ECB@2",
        ),
        (
            "static const CCOptions kO = kCCOptionPKCS7Padding;",
            "kO",
            "AES-128-CBC@2",
        ),
        // What is added later is not followed.
        ("extern CCOptions options;", "options", "AES-128@2"),
    ] {
        assert_eq!(
            said("a.m", &with(first, options)),
            [want],
            "{first} {options}"
        );
    }
    all(&[
        (
            "a.m",
            "void f(int ecb) {\n CCOptions o = kCCOptionPKCS7Padding;\n if (ecb) o |= kCCOptionECBMode;\n CCCrypt(kCCEncrypt, kCCAlgorithmAES, o, k, 16, iv, d, n, x, n, m);\n}\n",
            &["AES-128@4"],
        ),
        (
            "a.c",
            "void f(void) {\n int mode = GCRY_CIPHER_MODE_ECB;\n gcry_cipher_open(&h, GCRY_CIPHER_AES256, mode, 0);\n}\n",
            &["AES-256-ECB@3"],
        ),
        (
            "a.c",
            "void f(int mode) {\n gcry_cipher_open(&h, GCRY_CIPHER_AES256, mode, 0);\n}\n",
            &["AES-256@2"],
        ),
    ]);
}

/// The words of a finding about a constant that is only put into a name, and
/// the opposite.
#[test]
fn a_finding_says_whether_there_is_a_call() {
    let told = |text: &str| {
        let inv = scanned(&[("a.c", text)], &ScanOptions::at(NOW));
        assert_eq!(
            judged(&inv, "MD5"),
            [("weak/broken-hash", Severity::Medium)],
            "{text}"
        );
        inv.findings[0].message.clone()
    };
    let set = told("ALG_ID kA = CALG_MD5;\n");
    assert!(
        set.ends_with(
            "Nothing there shows what the hash is for: for a signature or a password it is not \
             fit, as a check against accidents it does no harm. It is set in source code; whether \
             a call uses it is not known."
        ),
        "{set}"
    );
    let called = "void f(void) { CryptCreateHash(p, CALG_MD5, 0, 0, &h); }\n";
    // One place with a call is enough.
    for text in [
        called.to_string(),
        format!("{called}ALG_ID kA = CALG_MD5;\n"),
    ] {
        let message = told(&text);
        assert!(
            message.ends_with(
                "The call does not show what the hash is for: for a signature or a password it is \
                 not fit, as a check against accidents it does no harm. It is called in source \
                 code; whether the call ever runs is not known."
            ),
            "{message}"
        );
    }
}

#[test]
fn hostile_types_and_names_end_soon() {
    let deep = |open: &str, close: &str| {
        format!(
            "void f(void) {{ ALG_ID a = {}CALG_MD5{}; CryptCreateHash(p, a, 0, 0, &h); }}\n",
            open.repeat(20_000),
            close.repeat(20_000)
        )
    };
    let many: String = (0..5_000)
        .map(|n| format!("static const ALG_ID k{n} = k{};\n", n + 1))
        .collect();
    let options = format!(
        "static const CCOptions o = {}kCCOptionECBMode;\n{}",
        "kCCOptionPKCS7Padding | ".repeat(20_000),
        crypt("kCCAlgorithmAES", "o", "16")
    );
    let cut = "static const ALG_ID kA = (ALG_ID)(";
    let began = Instant::now();
    for text in [
        &deep("(", ")"),
        &deep("(ALG_ID)", ""),
        &deep("(ALG_ID)(", ")"),
        &deep("static_cast<ALG_ID>(", ")"),
        &deep("(", ""),
        &many,
        &options,
        cut,
        "ALG_ID a = static_cast<",
        "ALG_ID a = b as",
    ] {
        for name in ["a.cpp", "a.swift", "a.cs", "a.go", "a.rs", "a.ts", "A.java"] {
            said(name, text);
        }
    }
    assert!(
        began.elapsed() < Duration::from_secs(90),
        "{:?}",
        began.elapsed()
    );
}
