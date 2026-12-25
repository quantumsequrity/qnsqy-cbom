//! What a name means in the call that takes it, and what a program takes out
//! of a value.

use super::tests::{finds, found, judged, scanned, NOW};
use super::Language;
use crate::model::Severity;
use crate::scan::ScanOptions;

const NOTHING: [&str; 0] = [];

/// The versions of TLS that a scan finds in one file, as `version@line`.
fn versions(name: &str, text: &str) -> Vec<String> {
    found(name, text)
        .into_iter()
        .filter(|find| find.starts_with("TLS 1") || find.starts_with("SSL"))
        .collect()
}

#[test]
fn versions_that_are_taken_out_are_not_in_use() {
    let out = "ServicePointManager.SecurityProtocol &= ~(SecurityProtocolType.Ssl3 | SecurityProtocolType.Tls);";
    let sharp = format!("using System.Net;\nclass A {{ void F() {{\n{out}\n}} }}\n");
    assert_eq!(versions("a.cs", &sharp), NOTHING);
    for line in [
        "p.SslProtocols &= ~SslProtocols.Tls;",
        "p.SslProtocols = p.SslProtocols & ~(SslProtocols.Tls | SslProtocols.Tls11);",
        "p.SslProtocols &= ~(SslProtocols.Tls) & ~(SslProtocols.Tls11);",
        "if ((p.SslProtocols & (SslProtocols.Tls | SslProtocols.Tls11)) != 0) throw new E();",
        "var off = SslProtocols.Tls | SslProtocols.Tls11; p.SslProtocols &= ~off;",
    ] {
        let text = format!(
            "using System.Security.Authentication;\nclass A {{ void F(X p) {{\n{line}\n}} }}\n"
        );
        assert_eq!(versions("a.cs", &text), NOTHING, "{line}");
    }
    let basic = "Imports System.Net\nModule M\nSub F()\nServicePointManager.SecurityProtocol = \
                 ServicePointManager.SecurityProtocol And Not (SecurityProtocolType.Ssl3 Or \
                 SecurityProtocolType.Tls)\nEnd Sub\nEnd Module\n";
    assert_eq!(versions("a.vb", basic), NOTHING);
    let shell = "[Net.ServicePointManager]::SecurityProtocol = \
                 [Net.ServicePointManager]::SecurityProtocol -band -bnot \
                 ([Net.SecurityProtocolType]::Ssl3 -bor [Net.SecurityProtocolType]::Tls)\n";
    assert_eq!(versions("a.ps1", shell), NOTHING);
    let php = "<?php stream_socket_enable_crypto($s, true, STREAM_CRYPTO_METHOD_ANY_CLIENT & \
               ~(STREAM_CRYPTO_METHOD_SSLv3_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_0_CLIENT));\n";
    assert_eq!(versions("a.php", php), NOTHING);
}

#[test]
fn a_mask_in_php_and_c_leaves_the_other_versions() {
    let php = "<?php\nstream_context_create(['ssl' => ['crypto_method' => \
               (STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT | STREAM_CRYPTO_METHOD_TLSv1_2_CLIENT) & \
               ~STREAM_CRYPTO_METHOD_TLSv1_1_CLIENT]]);\n";
    assert_eq!(
        versions("a.php", php),
        ["TLS 1.2 settings: PHP program, a.php@2"]
    );
    let c = "#include <schannel.h>\nvoid f(void) {\n  SCHANNEL_CRED c;\n  c.grbitEnabledProtocols \
             = SP_PROT_TLS1_2_CLIENT;\n  c.grbitEnabledProtocols &= ~(SP_PROT_SSL3_CLIENT | \
             SP_PROT_TLS1_0_CLIENT);\n}\n";
    assert_eq!(versions("a.c", c), ["TLS 1.2 settings: C program, a.c@4"]);
}

#[test]
fn versions_that_are_put_in_stay() {
    for (line, expected) in [
        (
            "p.SslProtocols = SslProtocols.Tls | SslProtocols.Tls12;",
            vec!["TLS 1.0@3", "TLS 1.2@3"],
        ),
        ("p.SslProtocols |= SslProtocols.Tls11;", vec!["TLS 1.1@3"]),
        // One version in, one out.
        (
            "p.SslProtocols = (p.SslProtocols | SslProtocols.Tls12) & ~SslProtocols.Tls;",
            vec!["TLS 1.2@3"],
        ),
        // The name serves for more than taking out.
        (
            "var old = SslProtocols.Tls; q.SslProtocols &= ~old; p.SslProtocols = old;",
            vec!["TLS 1.0@3"],
        ),
    ] {
        let text = format!(
            "using System.Security.Authentication;\nclass A {{ void F(X p, X q) {{\n{line}\n}} }}\n"
        );
        assert_eq!(versions("a.cs", &text), expected, "{line}");
    }
}

#[test]
fn a_digest_with_rsa_in_its_name_is_only_the_hash() {
    for (language, text, expected) in [
        (
            Language::JavaScript,
            "const c = require('crypto'); c.createHash('RSA-SHA1');",
            vec!["SHA-1@1"],
        ),
        (
            Language::JavaScript,
            "const c = require('crypto'); c.createHash('RSA-MD5');",
            vec!["MD5@1"],
        ),
        (
            Language::JavaScript,
            "const c = require('crypto'); c.createHmac('RSA-SHA256', k);",
            vec!["HMAC-SHA-256@1"],
        ),
        (
            Language::Ruby,
            "require 'openssl'\nOpenSSL::Digest.new('RSA-SHA1')",
            vec!["SHA-1@2"],
        ),
        (
            Language::C,
            "void f(void) { EVP_get_digestbyname(\"RSA-SHA1\"); }",
            vec!["SHA-1@1"],
        ),
        (
            Language::C,
            "void f(void) { EVP_get_digestbyname(\"sha256WithRSAEncryption\"); }",
            vec!["SHA-256@1"],
        ),
        (
            Language::C,
            "void f(void) { HMAC(EVP_get_digestbyname(\"RSA-SHA512\"), k, 1, d, 2, o, p); }",
            vec!["HMAC-SHA-512@1"],
        ),
        (
            Language::Php,
            "<?php openssl_digest($d, 'RSA-SHA256');",
            vec!["SHA-256@1"],
        ),
        (
            Language::Php,
            "<?php openssl_pbkdf2($p, $s, 32, 1000, 'RSA-SHA256');",
            vec!["PBKDF2-SHA-256@1"],
        ),
        (
            Language::Python,
            "import hashlib\nhashlib.new('RSA-SHA1')\n",
            vec!["SHA-1@2"],
        ),
        (
            Language::Perl,
            "use Net::SSLeay;\nmy $m = Net::SSLeay::EVP_get_digestbyname('RSA-SHA1');\n",
            vec!["SHA-1@2"],
        ),
        (
            Language::Ruby,
            "require 'openssl'\nOpenSSL::HMAC.hexdigest('RSA-SHA1', k, d)",
            vec!["HMAC-SHA-1@2"],
        ),
        // In the call of a signature the name says the kind of the key too.
        (
            Language::JavaScript,
            "const c = require('crypto'); c.createSign('RSA-SHA256');",
            vec!["RSA-PKCS1-1.5-SHA-256@1"],
        ),
    ] {
        assert_eq!(finds(language, text), expected, "{text}");
    }
}

#[test]
fn rijndael_is_aes_with_a_block_of_128_bits_only() {
    let sharp = |line: &str| {
        finds(
            Language::CSharp,
            &format!(
                "using System.Security.Cryptography; class A {{ void F(int n) {{ {line} }} }}"
            ),
        )
    };
    let other = |bits: u32, mode: &str| {
        vec![format!(
            "Unknown (Rijndael with a block of {bits} bits{mode})@1"
        )]
    };
    assert_eq!(
        sharp("var r = new RijndaelManaged(); r.KeySize = 256; r.BlockSize = 256; r.Mode = CipherMode.CBC;"),
        other(256, ", CBC")
    );
    assert_eq!(
        sharp("var r = new RijndaelManaged { BlockSize = 192 };"),
        other(192, "")
    );
    assert_eq!(
        sharp("using (var r = Rijndael.Create()) { r.BlockSize = 192; }"),
        other(192, "")
    );
    assert_eq!(
        sharp("var r = SymmetricAlgorithm.Create(\"Rijndael\"); r.BlockSize = 256;"),
        other(256, "")
    );
    assert_eq!(
        sharp("var r = new RijndaelManaged(); r.BlockSize = n;"),
        ["Unknown (Rijndael with a block chosen at run time)@1"]
    );
    // The block of AES, said or not, and a class that has no other.
    for line in [
        "var r = new RijndaelManaged(); r.KeySize = 256; r.BlockSize = 128; r.Mode = CipherMode.CBC;",
        "var r = new RijndaelManaged(); r.KeySize = 256; r.Mode = CipherMode.CBC;",
        "var r = Aes.Create(); r.KeySize = 256; r.BlockSize = 256; r.Mode = CipherMode.CBC;",
    ] {
        assert_eq!(sharp(line), ["AES-256-CBC@1"], "{line}");
    }
    let basic = "Imports System.Security.Cryptography\nModule M\nSub F()\nDim r As New \
                 RijndaelManaged()\nr.BlockSize = 256\nEnd Sub\nEnd Module\n";
    assert_eq!(
        finds(Language::Basic, basic),
        ["Unknown (Rijndael with a block of 256 bits)@4"]
    );
    let shell =
        "$r = New-Object System.Security.Cryptography.RijndaelManaged\n$r.BlockSize = 256\n";
    assert_eq!(finds(Language::PowerShell, shell), other(256, ""));
}

#[test]
fn rijndael_of_bouncy_castle_has_its_block_in_the_brackets() {
    for (language, start) in [
        (Language::Java, "import org.bouncycastle.crypto.engines.*;"),
        (Language::CSharp, "using Org.BouncyCastle.Crypto.Engines;"),
    ] {
        for (call, expected) in [
            ("new RijndaelEngine()", "AES@1"),
            ("new RijndaelEngine(128)", "AES@1"),
            (
                "new RijndaelEngine(256)",
                "Unknown (Rijndael with a block of 256 bits)@1",
            ),
            (
                "new CBCBlockCipher(new RijndaelEngine(192))",
                "Unknown (Rijndael with a block of 192 bits, CBC)@1",
            ),
            (
                "new RijndaelEngine(size)",
                "Unknown (Rijndael with a block chosen at run time)@1",
            ),
        ] {
            let text = format!("{start} class A {{ void f(int size) {{ {call}; }} }}");
            assert_eq!(finds(language, &text), [expected], "{language:?} {call}");
        }
    }
    // The mode keeps its weakness.
    let inv = scanned(
        &[(
            "a.cs",
            "using System.Security.Cryptography; class A { void F() { var r = new \
             RijndaelManaged(); r.BlockSize = 256; r.Mode = CipherMode.ECB; } }",
        )],
        &ScanOptions::at(NOW),
    );
    let judged = judged(&inv, "Unknown (Rijndael with a block of 256 bits, ECB)");
    assert!(
        judged.iter().any(|(rule, _)| *rule == "weak/ecb"),
        "{judged:?}"
    );
    assert!(
        judged
            .iter()
            .any(|(rule, _)| *rule == "review/not-identified"),
        "{judged:?}"
    );
}

#[test]
fn the_last_argument_of_libsodium_says_which_argon2_it_is() {
    for (language, text, expected) in [
        (
            Language::C,
            "int f(void) { return crypto_pwhash(o, 32, p, n, s, 2, m, crypto_pwhash_ALG_ARGON2I13); }",
            "Argon2i@1",
        ),
        (
            Language::C,
            "int f(void) { return crypto_pwhash(o, 32, p, n, s, 2, m, crypto_pwhash_ALG_ARGON2ID13); }",
            "Argon2id@1",
        ),
        (
            Language::C,
            "int f(void) { return crypto_pwhash(o, 32, p, n, s, 2, m, crypto_pwhash_ALG_DEFAULT); }",
            "Argon2id@1",
        ),
        (
            Language::C,
            "int f(int kind) { return crypto_pwhash(o, 32, p, n, s, 2, m, kind); }",
            "Argon2@1",
        ),
        (
            Language::Php,
            "<?php sodium_crypto_pwhash(32, $p, $s, 2, 67108864, SODIUM_CRYPTO_PWHASH_ALG_ARGON2I13);",
            "Argon2i@1",
        ),
        (
            Language::Php,
            "<?php sodium_crypto_pwhash(32, $p, $s, 2, 67108864);",
            "Argon2id@1",
        ),
        (
            Language::JavaScript,
            "const s = require('sodium-native'); s.crypto_pwhash(o, p, q, 2, m, s.crypto_pwhash_ALG_ARGON2I13);",
            "Argon2i@1",
        ),
        (
            Language::JavaScript,
            "const s = require('sodium-native'); s.crypto_pwhash(o, p, q, 2, m, s.crypto_pwhash_ALG_ARGON2ID13);",
            "Argon2id@1",
        ),
    ] {
        assert_eq!(finds(language, text), [expected], "{text}");
    }
}

#[test]
fn a_signature_of_php_has_the_kind_of_key_that_the_file_shows() {
    let php = |text: &str| finds(Language::Php, &format!("<?php {text}"));
    for (text, expected) in [
        // The hash alone.
        ("openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);", "SHA-256@1"),
        ("openssl_sign($d, $s, $k);", "SHA-1@1"),
        ("openssl_verify($d, $s, $k, 'sha512');", "SHA-512@1"),
        ("openssl_sign($d, $s, $k, $how);", "Unknown (chosen at run time)@1"),
        // "for signature algorithms that do not accept a digest algorithm"
        ("openssl_sign($d, $s, $k, 0);", "Unknown (chosen at run time)@1"),
        ("$how = OPENSSL_ALGO_MD5; openssl_sign($d, $s, $k, $how);", "MD5@1"),
        // The file makes the key.
        (
            "$k = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => \
             'prime256v1']); openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);",
            "ECDSA-P-256-SHA-256@1",
        ),
        (
            "$c = array('private_key_type' => OPENSSL_KEYTYPE_RSA); $k = openssl_pkey_new($c); \
             openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);",
            "RSA-PKCS1-1.5-SHA-256@1",
        ),
        (
            "$k = openssl_pkey_new(); openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);",
            "RSA-PKCS1-1.5-SHA-256@1",
        ),
        // A padding is one of RSA, and so is a name with RSA in it.
        (
            "openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256, OPENSSL_PKCS1_PSS_PADDING);",
            "RSA-PSS-SHA-256@1",
        ),
        ("openssl_sign($d, $s, $k, 'RSA-SHA256');", "RSA-PKCS1-1.5-SHA-256@1"),
        // Two values, another function, a part of an object.
        (
            "$k = openssl_pkey_new(); $k = other(); openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);",
            "SHA-256@1",
        ),
        (
            "function a() { $k = openssl_pkey_new(); } function b($k) { openssl_sign($d, $s, $k, \
             OPENSSL_ALGO_SHA256); }",
            "SHA-256@1",
        ),
        // What another function gives, and a curve for a key whose type is
        // not said: "The default value is OPENSSL_KEYTYPE_RSA".
        (
            "$k = openssl_pkey_new(config()); openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);",
            "SHA-256@1",
        ),
        (
            "$k = openssl_pkey_new([...$more]); openssl_sign($d, $s, $k, OPENSSL_ALGO_SHA256);",
            "SHA-256@1",
        ),
        (
            "$k = openssl_pkey_new(['curve_name' => 'secp384r1']); openssl_sign($d, $s, $k, \
             OPENSSL_ALGO_SHA256);",
            "SHA-256@1",
        ),
        // The caller may give another key.
        (
            "function b($k) { if (!$k) { $k = openssl_pkey_new(); } openssl_sign($d, $s, $k, \
             OPENSSL_ALGO_SHA256); }",
            "SHA-256@1",
        ),
        ("openssl_sign($d, $s, $this->k, OPENSSL_ALGO_SHA256);", "SHA-256@1"),
        // By the names of PHP 8.
        (
            "openssl_sign(data: $d, signature: $s, private_key: $k, algorithm: OPENSSL_ALGO_SHA384);",
            "SHA-384@1",
        ),
    ] {
        assert_eq!(php(text), [expected], "{text}");
    }
}

#[test]
fn rsa_of_php_has_the_padding_that_the_call_shows_or_the_default() {
    let php = |text: &str| finds(Language::Php, &format!("<?php {text}"));
    let v15 = "RSA-PKCS1-1.5@1";
    for (text, expected) in [
        // "int $padding = OPENSSL_PKCS1_PADDING"
        ("openssl_public_encrypt($d, $e, $k);", v15),
        ("openssl_private_decrypt($d, $e, $k);", v15),
        ("openssl_private_encrypt($d, $e, $k);", v15),
        ("openssl_public_decrypt($d, $e, $k);", v15),
        ("openssl_public_encrypt($d, $e, $k,);", v15),
        ("OpenSSL_Public_Encrypt($d, $e, $k);", v15),
        ("\\openssl_public_encrypt($d, $e, $k);", v15),
        // Each padding.
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_PKCS1_PADDING);",
            v15,
        ),
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_SSLV23_PADDING);",
            v15,
        ),
        ("openssl_public_encrypt($d, $e, $k, 1);", v15),
        (
            "openssl_private_encrypt($d, $e, $k, OPENSSL_PKCS1_PADDING);",
            v15,
        ),
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_NO_PADDING);",
            "RSA-NoPadding@1",
        ),
        (
            "openssl_public_decrypt($d, $e, $k, \\OPENSSL_NO_PADDING);",
            "RSA-NoPadding@1",
        ),
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING);",
            "RSA-OAEP-SHA-1@1",
        ),
        (
            "openssl_private_decrypt($d, $e, $k, 4);",
            "RSA-OAEP-SHA-1@1",
        ),
        // The hash of OAEP, which counts for nothing else.
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING, 'sha256');",
            "RSA-OAEP-SHA-256@1",
        ),
        (
            "openssl_private_decrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING, null);",
            "RSA-OAEP-SHA-1@1",
        ),
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING, $hash);",
            "RSA-OAEP@1",
        ),
        (
            "openssl_public_encrypt($d, $e, $k, digest_algo: 'sha256');",
            v15,
        ),
        // By the names of PHP 8.
        (
            "openssl_public_encrypt($d, $e, $k, digest_algo: 'sha512', padding: \
             OPENSSL_PKCS1_OAEP_PADDING);",
            "RSA-OAEP-SHA-512@1",
        ),
        (
            "openssl_public_encrypt(padding: OPENSSL_NO_PADDING, data: $d, encrypted_data: $e, \
             public_key: $k);",
            "RSA-NoPadding@1",
        ),
        // A name with one value.
        (
            "$p = OPENSSL_PKCS1_OAEP_PADDING; openssl_public_encrypt($d, $e, $k, $p);",
            "RSA-OAEP-SHA-1@1",
        ),
        (
            "const PAD = OPENSSL_NO_PADDING; openssl_public_encrypt($d, $e, $k, PAD);",
            "RSA-NoPadding@1",
        ),
        (
            "class A { const PAD = OPENSSL_PKCS1_OAEP_PADDING; function f($d, $k) { \
             openssl_public_encrypt($d, $e, $k, self::PAD); } }",
            "RSA-OAEP-SHA-1@1",
        ),
        (
            "use const OPENSSL_PKCS1_OAEP_PADDING as PAD; openssl_public_encrypt($d, $e, $k, PAD);",
            "RSA-OAEP-SHA-1@1",
        ),
        (
            "define('PAD', OPENSSL_NO_PADDING); openssl_public_encrypt($d, $e, $k, PAD);",
            "RSA-NoPadding@1",
        ),
        // Another padding commented out, over several lines.
        (
            "openssl_public_encrypt($d, $e, $k /*, OPENSSL_NO_PADDING */);",
            v15,
        ),
        (
            "openssl_public_encrypt(\n  $d,\n  $e,\n  $k, // the key\n  \
             OPENSSL_PKCS1_OAEP_PADDING\n);",
            "RSA-OAEP-SHA-1@1",
        ),
        (
            "use function openssl_public_encrypt as seal; seal($d, $e, $k);",
            v15,
        ),
        // A padding that the function refuses.
        (
            "openssl_private_encrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING);",
            "RSA@1",
        ),
    ] {
        assert_eq!(php(text), [expected], "{text}");
    }
    for text in [
        "// openssl_public_encrypt($d, $e, $k);",
        // Cut off half way: no call, and no padding is guessed.
        "openssl_public_encrypt($d, $e, $k",
        "openssl_public_encrypt($d, $e, $k, OPENSSL_NO_",
        "$a = 'openssl_public_encrypt($d, $e, $k)';",
        "$box->openssl_public_encrypt($d, $e, $k);",
        "$box?->openssl_public_encrypt($d, $e, $k);",
        "Box::openssl_public_encrypt($d, $e, $k);",
        "$box->openssl_sign($d, $s, $k);",
        "class A { function openssl_public_encrypt($d, $e, $k) {} }",
        "namespace A; function openssl_public_encrypt($d, $e, $k) {} openssl_public_encrypt($d, $e, $k);",
    ] {
        assert_eq!(php(text), NOTHING, "{text}");
    }
}

#[test]
fn a_padding_of_php_that_is_not_shown_is_said() {
    let note = |text: &str| {
        let inv = scanned(&[("a.php", format!("<?php {text}"))], &ScanOptions::at(NOW));
        inv.assets()
            .flat_map(|asset| {
                let places = asset.occurrences.iter();
                places.map(|place| {
                    let note = place.context.clone().unwrap_or_default();
                    let note = note
                        .split(": call in")
                        .next()
                        .unwrap_or_default()
                        .to_string();
                    format!("{}: {note}", asset.name)
                })
            })
            .collect::<Vec<_>>()
    };
    for text in [
        "openssl_public_encrypt($d, $e, $k, $p);",
        "openssl_public_encrypt($d, $e, $k, padding());",
        "openssl_public_encrypt($d, $e, $k, $x ? OPENSSL_NO_PADDING : OPENSSL_PKCS1_PADDING);",
        "openssl_public_encrypt($d, $e, $k, ...$more);",
        "openssl_public_encrypt($d, ...$more, padding: $p);",
        "$p = OPENSSL_NO_PADDING; if ($x) { $p = OPENSSL_PKCS1_PADDING; } \
         openssl_public_encrypt($d, $e, $k, $p);",
        "$p = $x ? OPENSSL_NO_PADDING : OPENSSL_PKCS1_PADDING; \
         openssl_public_encrypt($d, $e, $k, $p);",
        "$p = OPENSSL_NO_PADDING; foreach ($all as $p) { openssl_public_encrypt($d, $e, $k, $p); }",
        "function f($d, $k, $p = OPENSSL_NO_PADDING) { openssl_public_encrypt($d, $e, $k, $p); }",
    ] {
        assert_eq!(
            note(text),
            ["RSA: the padding is chosen at run time"],
            "{text}"
        );
    }
    assert_eq!(
        note("openssl_public_encrypt($d, $e, $k, OPENSSL_PKCS1_OAEP_PADDING, $hash);"),
        ["RSA-OAEP: the hash is chosen at run time"]
    );
}

#[test]
fn rsa_of_php_is_judged_by_what_the_function_does() {
    let signs = &[("quantum/signature", Severity::Medium)][..];
    // The default padding of an encryption is that of PKCS #1 version 1.5.
    let padded = &[
        ("weak/rsa-encryption-padding", Severity::Medium),
        ("quantum/harvest-now-decrypt-later", Severity::High),
    ][..];
    // Without a padding neither of the two is a scheme.
    let bare = ("weak/rsa-without-padding", Severity::High);
    let bare_later = &[bare, ("quantum/harvest-now-decrypt-later", Severity::High)][..];
    let bare_signs = &[bare, ("quantum/signature", Severity::Medium)][..];
    for (text, name, expected) in [
        (
            "openssl_public_encrypt($d, $e, $k);",
            "RSA-PKCS1-1.5",
            padded,
        ),
        (
            "openssl_private_decrypt($d, $e, $k);",
            "RSA-PKCS1-1.5",
            padded,
        ),
        (
            "openssl_private_encrypt($d, $e, $k);",
            "RSA-PKCS1-1.5",
            signs,
        ),
        (
            "openssl_public_decrypt($d, $e, $k);",
            "RSA-PKCS1-1.5",
            signs,
        ),
        (
            "openssl_public_encrypt($d, $e, $k, OPENSSL_NO_PADDING);",
            "RSA-NoPadding",
            bare_later,
        ),
        (
            "openssl_private_encrypt($d, $e, $k, OPENSSL_NO_PADDING);",
            "RSA-NoPadding",
            bare_signs,
        ),
    ] {
        let inv = scanned(&[("a.php", format!("<?php {text}"))], &ScanOptions::at(NOW));
        assert_eq!(judged(&inv, name), expected, "{text}");
    }
}

#[test]
fn a_password_of_php_has_the_default_that_php_has() {
    let php = |text: &str| finds(Language::Php, &format!("<?php {text}"));
    for (text, expected) in [
        ("password_hash($p, PASSWORD_DEFAULT);", "bcrypt@1"),
        ("password_hash($p, null);", "bcrypt@1"),
        ("password_hash($p, PASSWORD_BCRYPT);", "bcrypt@1"),
        ("password_hash($p, PASSWORD_ARGON2I);", "Argon2i@1"),
        ("password_hash($p, PASSWORD_ARGON2ID);", "Argon2id@1"),
        ("password_hash($p, '2y');", "bcrypt@1"),
        (
            "$a = PASSWORD_ARGON2ID; password_hash($p, $a);",
            "Argon2id@1",
        ),
        ("password_hash($p, $a);", "Unknown (chosen at run time)@1"),
    ] {
        assert_eq!(php(text), [expected], "{text}");
    }
}

#[test]
fn a_hash_in_a_signature_and_alone_has_each_finding_at_its_own_places() {
    let signs = "#include <openssl/x509.h>\nvoid f(void) { X509_sign(x, k, EVP_sha1()); }\n";
    let alone = "void f(void) { EVP_DigestInit_ex(m, EVP_sha1(), NULL); }\n";
    let inventory = scanned(
        &[("a.c", signs), ("b.c", alone), ("c.c", alone)],
        &ScanOptions::at(NOW),
    );
    let at = |rule: &str| {
        let found = inventory
            .findings
            .iter()
            .find(|found| found.asset_name == "SHA-1" && found.rule == rule)
            .unwrap();
        let asset = inventory.get(&found.asset).unwrap();
        let about: Vec<_> = asset
            .occurrences
            .iter()
            .filter(|place| found.is_about(place))
            .map(crate::model::Occurrence::place)
            .collect();
        assert_eq!(found.location.as_ref().unwrap().place(), about[0], "{rule}");
        about
    };
    assert_eq!(at("weak/sha1-signature"), ["a.c:2"]);
    assert_eq!(at("review/not-identified"), ["a.c:2"]);
    assert_eq!(at("weak/sha1-call"), ["b.c:1", "c.c:1"]);
    assert_eq!(at("lifecycle/hash-function-ends"), ["b.c:1", "c.c:1"]);
}

#[test]
fn a_hash_in_a_signature_is_judged_as_one() {
    let of = |name: &str, text: &str, asset: &str| {
        judged(&scanned(&[(name, text)], &ScanOptions::at(NOW)), asset)
    };
    let not_known = ("review/not-identified", Severity::Medium);
    for (call, asset, weak) in [
        (
            "X509_sign(x, k, EVP_md5());",
            "MD5",
            Some(("weak/broken-hash", Severity::Critical)),
        ),
        (
            "X509_REQ_sign(x, k, EVP_sha1());",
            "SHA-1",
            Some(("weak/sha1-signature", Severity::High)),
        ),
        (
            "EVP_DigestSignInit(m, NULL, EVP_sha1(), NULL, k);",
            "SHA-1",
            Some(("weak/sha1-signature", Severity::High)),
        ),
        ("X509_sign(x, k, EVP_sha256());", "SHA-256", None),
        (
            "const EVP_MD *md = EVP_sha256(); X509_sign(x, k, md);",
            "SHA-256",
            None,
        ),
        // Each of the two may sign.
        (
            "X509_sign(x, k, old ? EVP_sha1() : EVP_sha256());",
            "SHA-1",
            Some(("weak/sha1-signature", Severity::High)),
        ),
        (
            "X509_sign(x, k, old ? EVP_sha1() : EVP_sha256());",
            "SHA-256",
            None,
        ),
    ] {
        let text = format!("#include <openssl/x509.h>\nvoid f(void) {{ {call} }}\n");
        let expected: Vec<_> = weak.into_iter().chain([not_known]).collect();
        assert_eq!(of("a.c", &text, asset), expected, "{call}");
    }
    let python = "from cryptography import x509\nfrom cryptography.hazmat.primitives import \
                  hashes\ncert = x509.CertificateBuilder().sign(key, hashes.SHA1())\n";
    assert_eq!(
        of("a.py", python, "SHA-1"),
        [("weak/sha1-signature", Severity::High), not_known]
    );
    // The same calls make an HMAC with a key for it, and a hash alone stays
    // one whose purpose is not known.
    for text in [
        "void f(void) { k = EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, 0, b, 3); EVP_DigestSignInit(m, \
         NULL, EVP_sha1(), NULL, k); }",
        "void f(void) { EVP_DigestInit_ex(m, EVP_sha1(), NULL); }",
    ] {
        assert_eq!(
            of("a.c", text, "SHA-1"),
            [
                ("weak/sha1-call", Severity::Low),
                ("lifecycle/hash-function-ends", Severity::Low),
            ],
            "{text}"
        );
    }
    // One in a signature, one with no known purpose: both are said, each
    // about its own places.
    let both = "void f(void) { X509_sign(x, k, EVP_md5()); }\nvoid g(void) { MD5(a, 1, b); }\n";
    let inv = scanned(&[("a.c", both)], &ScanOptions::at(NOW));
    let broken: Vec<_> = inv
        .findings
        .iter()
        .filter(|found| found.rule == "weak/broken-hash")
        .map(|found| (found.severity, found.location.as_ref().and_then(|p| p.line)))
        .collect();
    assert!(
        broken.contains(&(Severity::Critical, Some(1))),
        "{broken:?}"
    );
    assert!(
        broken
            .iter()
            .any(|(severity, _)| *severity == Severity::Medium),
        "{broken:?}"
    );
}

#[test]
fn a_checksum_is_no_unknown_algorithm() {
    for name in [
        "adler32", "crc32", "crc32b", "crc32c", "fnv132", "fnv1a32", "fnv164", "fnv1a64", "joaat",
        "murmur3a", "murmur3c", "murmur3f", "xxh32", "xxh64", "xxh3", "xxh128",
    ] {
        let text = format!("<?php hash('{name}', $x);");
        assert_eq!(finds(Language::Php, &text), NOTHING, "{name}");
    }
    assert_eq!(
        finds(
            Language::C,
            "void f(void) { gcry_md_open(&h, GCRY_MD_CRC32, 0); }"
        ),
        NOTHING
    );
    for (name, expected) in [
        ("tiger192,3", "Unknown (tiger192,3)@1"),
        ("haval128,3", "Unknown (haval128,3)@1"),
        ("whirlpool", "Whirlpool@1"),
        // Only the beginning is that of a checksum.
        ("crcx", "Unknown (crcx)@1"),
    ] {
        let text = format!("<?php hash('{name}', $x);");
        assert_eq!(finds(Language::Php, &text), [expected], "{name}");
    }
    // What is no name of a hash is not shown for its comma.
    for secret in ["s3cr3t,pass", "a,3,b", "Hunter2,99"] {
        let text = format!("<?php hash('{secret}', $x);");
        assert_eq!(
            finds(Language::Php, &text),
            ["Unknown (chosen at run time)@1"],
            "{secret}"
        );
    }
}

#[test]
fn the_constants_of_android_are_names_of_algorithms() {
    let java = |text: &str| {
        finds(
            Language::Java,
            &format!("import android.security.keystore.*; class A {{ void f() {{ {text} }} }}"),
        )
    };
    for (text, expected) in [
        (
            "KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, \"AndroidKeyStore\");",
            "AES@1",
        ),
        (
            "KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, \"AndroidKeyStore\");",
            "RSA@1",
        ),
        (
            "Mac.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256);",
            "HMAC-SHA-256@1",
        ),
        (
            "Cipher.getInstance(KeyProperties.KEY_ALGORITHM_AES + \"/\" + \
             KeyProperties.BLOCK_MODE_CBC + \"/\" + KeyProperties.ENCRYPTION_PADDING_PKCS7);",
            "AES-CBC@1",
        ),
        (
            "Cipher.getInstance(\"AES/\" + KeyProperties.BLOCK_MODE_GCM + \"/NoPadding\");",
            "AES-GCM@1",
        ),
        (
            "MessageDigest.getInstance(KeyProperties.DIGEST_MD5);",
            "MD5@1",
        ),
        // One of the program's own, and a variable beside a constant.
        (
            "MessageDigest.getInstance(MyProperties.DIGEST_OF_OURS);",
            "Unknown (chosen at run time)@1",
        ),
    ] {
        assert_eq!(java(text), [expected], "{text}");
    }
}

#[test]
fn sha_without_a_number_is_sha1_in_java_and_dotnet() {
    for (text, expected) in [
        ("MessageDigest.getInstance(\"SHA\");", "SHA-1@1"),
        ("Signature.getInstance(\"SHAwithDSA\");", "DSA-SHA-1@1"),
        ("Signature.getInstance(\"SHA/DSA\");", "DSA-SHA-1@1"),
        ("MessageDigest.getInstance(\"SHA-256\");", "SHA-256@1"),
    ] {
        assert_eq!(finds(Language::Java, text), [expected], "{text}");
    }
    let sharp = |text: &str| {
        finds(
            Language::CSharp,
            &format!(
                "using System.Security.Cryptography; class A {{ void F(string n) {{ {text} }} }}"
            ),
        )
    };
    assert_eq!(sharp("HashAlgorithm.Create(\"SHA\");"), ["SHA-1@1"]);
    assert_eq!(
        sharp("HashAlgorithm.Create(n);"),
        ["Unknown (chosen at run time)@1"]
    );
    assert_eq!(
        sharp("SymmetricAlgorithm.Create(n);"),
        ["Unknown (chosen at run time)@1"]
    );
    assert_eq!(sharp("HashAlgorithm.Create();"), NOTHING);
}

#[test]
fn a_hash_of_mbed_tls_has_the_size_that_its_mark_says() {
    let c = |text: &str| finds(Language::C, &format!("void f(int kind) {{ {text} }}"));
    for (text, expected) in [
        ("mbedtls_sha256(i, n, o, 0);", vec!["SHA-256@1"]),
        ("mbedtls_sha256(i, n, o, 1);", vec!["SHA-224@1"]),
        ("mbedtls_sha256_ret(i, n, o, 1);", vec!["SHA-224@1"]),
        ("mbedtls_sha512(i, n, o, 0);", vec!["SHA-512@1"]),
        ("mbedtls_sha512(i, n, o, 1);", vec!["SHA-384@1"]),
        (
            "mbedtls_sha256(i, n, o, kind);",
            vec!["Unknown (SHA-256 or SHA-224)@1"],
        ),
        // What goes on says no more than what began.
        (
            "mbedtls_sha256_starts(&c, 1); mbedtls_sha256_update(&c, i, n); \
             mbedtls_sha256_finish(&c, o);",
            vec!["SHA-224@1"],
        ),
        (
            "mbedtls_sha512_starts_ret(&c, 0); mbedtls_sha512_update_ret(&c, i, n);",
            vec!["SHA-512@1"],
        ),
        (
            "mbedtls_sha256_update(&c, i, n);",
            vec!["Unknown (SHA-256 or SHA-224)@1"],
        ),
        (
            "mbedtls_sha3(MBEDTLS_SHA3_256, i, n, o, 32);",
            vec!["SHA3-256@1"],
        ),
        (
            "mbedtls_sha3_starts(&c, MBEDTLS_SHA3_512); mbedtls_sha3_update(&c, i, n);",
            vec!["SHA3-512@1"],
        ),
        (
            "mbedtls_sha3(kind, i, n, o, 32);",
            vec!["Unknown (SHA-3, the size chosen in another place)@1"],
        ),
        ("mbedtls_sha1(i, n, o);", vec!["SHA-1@1"]),
        ("mbedtls_sha1_ret(i, n, o);", vec!["SHA-1@1"]),
        ("mbedtls_ripemd160_ret(i, n, o);", vec!["RIPEMD-160@1"]),
        ("mbedtls_md5_starts_ret(&c);", vec!["MD5@1"]),
        // Neither starts nor makes a hash.
        ("mbedtls_sha256_init(&c); mbedtls_sha256_free(&c);", vec![]),
    ] {
        assert_eq!(c(text), expected, "{text}");
    }
}

#[test]
fn keys_and_signatures_of_the_python_package_rsa() {
    let python = |text: &str| finds(Language::Python, &format!("import rsa\n{text}\n"));
    assert_eq!(python("(pub, priv) = rsa.newkeys(512)"), ["RSA-512@2"]);
    assert_eq!(python("rsa.newkeys(bits)"), ["RSA@2"]);
    assert_eq!(
        python("rsa.sign(b'x', priv, 'SHA-1')"),
        ["RSA-PKCS1-1.5-SHA-1@2"]
    );
    // Another library with the same last name, and a module of the program.
    assert_eq!(
        finds(
            Language::Python,
            "from cryptography.hazmat.primitives.asymmetric import rsa\nk = \
             rsa.generate_private_key(65537, 2048)\n"
        ),
        ["RSA-2048@2"]
    );
    assert_eq!(python("rsa.encrypt(1, 2)"), NOTHING);
}

#[test]
fn the_key_of_openssl_enc_comes_from_its_digest() {
    let shell = |text: &str| finds(Language::Shell, text);
    assert_eq!(
        shell("openssl enc -aes-256-cbc -md md5 -in a -out b\n"),
        ["MD5@1", "AES-256-CBC@1"]
    );
    assert_eq!(
        shell("openssl enc -aes-256-cbc -pbkdf2 -md sha256 -in a -out b\n"),
        ["PBKDF2-SHA-256@1", "AES-256-CBC@1"]
    );
    assert_eq!(
        shell("openssl enc -aes-256-cbc -in a -out b\n"),
        ["AES-256-CBC@1"]
    );
}

#[test]
fn two_algorithms_in_one_name_and_an_hmac_by_a_flag() {
    let c = |text: &str| finds(Language::C, &format!("void f(void) {{ {text} }}"));
    assert_eq!(
        c("EVP_EncryptInit_ex(c, EVP_aes_128_cbc_hmac_sha1(), 0, k, i);"),
        ["AES-128-CBC-HMAC-SHA-1@1"]
    );
    assert_eq!(
        c("EVP_EncryptInit_ex(c, EVP_aes_256_cbc_hmac_sha256(), 0, k, i);"),
        ["AES-256-CBC-HMAC-SHA-256@1"]
    );
    assert_eq!(
        c("gcry_md_open(&m, GCRY_MD_SHA1, GCRY_MD_FLAG_HMAC);"),
        ["HMAC-SHA-1@1"]
    );
    assert_eq!(c("gcry_md_open(&m, GCRY_MD_SHA1, 0);"), ["SHA-1@1"]);
}

#[test]
fn a_key_of_blowfish_may_have_32_bits() {
    let java = |text: &str| finds(Language::Java, text);
    assert_eq!(
        java("KeyGenerator b = KeyGenerator.getInstance(\"Blowfish\"); b.init(32);"),
        ["Blowfish-32@1"]
    );
    // Too few for any key of the others.
    assert_eq!(
        java("KeyGenerator b = KeyGenerator.getInstance(\"RC4\"); b.init(32);"),
        ["RC4@1"]
    );
}

#[test]
fn hostile_calls_of_these_kinds_end_soon() {
    let many = 40_000;
    for (language, text) in [
        (
            Language::Php,
            format!("<?php {}", "openssl_sign($a, $b, $k, $k); ".repeat(many)),
        ),
        (
            Language::Php,
            format!(
                "<?php {}",
                "$k = openssl_pkey_new($k); openssl_sign($a, $b, $k); ".repeat(many / 2)
            ),
        ),
        (
            Language::Php,
            format!("<?php {}", "openssl_sign(1, 2, openssl_sign(".repeat(many)),
        ),
        (Language::C, "X509_sign(x, k, X509_sign(".repeat(many)),
        (Language::C, "mbedtls_sha256_update(&c, ".repeat(many)),
        (
            Language::C,
            "crypto_pwhash(1, 2, 3, 4, 5, 6, 7, ".repeat(many),
        ),
        (
            Language::Java,
            format!(
                "getInstance({}",
                "KeyProperties.KEY_ALGORITHM_AES + ".repeat(many)
            ),
        ),
        (Language::CSharp, "p &= ~(SslProtocols.Tls | ".repeat(many)),
        (
            Language::CSharp,
            "p &= ~off; off = SslProtocols.Tls; ".repeat(many),
        ),
        (
            Language::CSharp,
            "var r = new RijndaelManaged(); r.BlockSize = 256; ".repeat(many / 4),
        ),
        (
            Language::Basic,
            "p = p And Not (SslProtocols.Tls Or ".repeat(many),
        ),
        (
            Language::PowerShell,
            "$p = $p -band -bnot ([Net.SecurityProtocolType]::Tls -bor ".repeat(many),
        ),
    ] {
        let start = crate::worktime::used();
        let shown: String = text.chars().take(40).collect();
        let _ = finds(language, &text);
        let took = crate::worktime::used() - start;
        assert!(
            took < std::time::Duration::from_secs(20),
            "{language:?} {shown}: {took:?}"
        );
    }
}
