//! Tests of the reader of programs in Rust: the crates, and the names that a
//! file gives to what it takes in from them.

use super::rust_tables;
use super::split::split;
use super::tests::{finds, found, scanned};
use super::{Code, Language};
use crate::knowledge::names::parse;
use crate::scan::ScanOptions;

const AT_RUN_TIME: &str = "Unknown (chosen at run time)";

/// The algorithms of a program, sorted, each once.
fn names(text: &str) -> Vec<String> {
    let mut found: Vec<String> = finds(Language::Rust, text)
        .into_iter()
        .map(|find| {
            find.rsplit_once('@')
                .map_or(find.clone(), |f| f.0.to_string())
        })
        .collect();
    found.sort();
    found.dedup();
    found
}

#[test]
fn a_crate_that_is_looked_for_by_its_name_is_one_of_the_tables() {
    // A file with none of the crates of the tables is not gone over for them.
    for name in [
        "boring",
        "native_tls",
        "openssl",
        "reqwest",
        "secp256k1",
        "snow",
        "tokio_native_tls",
    ] {
        assert!(rust_tables::is_crate(name), "{name}");
    }
}

/// Each program with the algorithms that it names.
fn each(programs: &[(&str, &[&str])]) {
    let mut wrong = Vec::new();
    for (text, expected) in programs {
        let mut expected: Vec<String> = expected.iter().map(ToString::to_string).collect();
        expected.sort();
        let read = names(text);
        if read != expected {
            wrong.push(format!(
                "{text}\n  read     {read:?}\n  expected {expected:?}"
            ));
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The same with the call, the function and what is said beside it.
fn details(text: &str) -> Vec<String> {
    let data = text.as_bytes();
    let mut code = Code::new(Language::Rust, data, split(Language::Rust, data));
    code.look();
    code.finds
        .iter()
        .map(|find| {
            let mut said = format!("{} {}", find.symbol, find.spec.name());
            if let Some(function) = find.function {
                said.push_str(&format!(" {}", function.as_str()));
            }
            if let Some(note) = &find.note {
                said.push_str(&format!(" ({note})"));
            }
            if find.hash_is_open {
                said.push_str(" (hash open)");
            }
            said
        })
        .collect()
}

#[test]
fn rust_reads_ring() {
    each(&[
        (
            "use ring::aead;\npub fn f(k: &[u8]) -> aead::UnboundKey {\n    aead::UnboundKey::new(&aead::AES_256_GCM, k).unwrap()\n}",
            &["AES-256-GCM"],
        ),
        (
            "use ring::aead::{UnboundKey, CHACHA20_POLY1305};\nfn f(k: &[u8]) { UnboundKey::new(&CHACHA20_POLY1305, k); }",
            &["ChaCha20-Poly1305"],
        ),
        (
            "use ring::signature;\nfn f(p: &[u8]) { signature::UnparsedPublicKey::new(&signature::ED25519, p); }",
            &["Ed25519"],
        ),
        (
            "use ring::signature;\nfn f(p: &[u8]) { signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, p);\n signature::UnparsedPublicKey::new(&signature::ECDSA_P256_SHA256_ASN1, p); }",
            &["ECDSA-P-256-SHA-256", "RSA-PKCS1-1.5-SHA-256"],
        ),
        (
            "use ring::{agreement, rand};\nfn f() { agreement::EphemeralPrivateKey::generate(&agreement::X25519, &rand::SystemRandom::new()); }",
            &["x25519"],
        ),
        (
            "use ring::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY};\nfn f() { Context::new(&SHA1_FOR_LEGACY_USE_ONLY); }",
            &["SHA-1"],
        ),
        // A full path, and `extern crate` under another name.
        (
            "fn f(d: &[u8]) { ring::digest::digest(&ring::digest::SHA384, d); }",
            &["SHA-384"],
        ),
        (
            "extern crate ring as r;\nfn f(d: &[u8]) { r::digest::digest(&r::digest::SHA512_256, d); }",
            &["SHA-512/256"],
        ),
        (
            "use ring::signature::*;\nfn f(p: &[u8]) { EcdsaKeyPair::from_pkcs8(&ECDSA_P384_SHA384_ASN1_SIGNING, p); }",
            &["ECDSA-P-384-SHA-384"],
        ),
        (
            "use ring::signature::Ed25519KeyPair;\nfn f(p: &[u8]) { Ed25519KeyPair::from_pkcs8(p); }",
            &["Ed25519"],
        ),
    ]);
    assert_eq!(
        details("use ring::{hmac, pbkdf2, hkdf};\nfn f(k: &[u8]) {\n pbkdf2::derive(pbkdf2::PBKDF2_HMAC_SHA256, NonZeroU32::new(600_000).unwrap(), b\"salt\", k, &mut o);\n hkdf::Salt::new(hkdf::HKDF_SHA384, b\"salt\");\n hmac::Key::new(hmac::HMAC_SHA512, k);\n}"),
        [
            "pbkdf2::derive PBKDF2-SHA-256 keyderive (600000 iterations)",
            "hkdf::Salt::new HKDF-SHA-384 keyderive",
            "hmac::Key::new HMAC-SHA-512 tag",
        ]
    );
}

#[test]
fn rust_follows_the_names_of_a_file() {
    each(&[
        // Another name, and names in groups inside groups.
        (
            "use {ring::digest::{self as d, SHA256 as Sum}, std::io::{self, Read}};\nfn f(x: &[u8]) { d::digest(&Sum, x); }",
            &["SHA-256"],
        ),
        // A constant and a variable of the file.
        (
            "use ring::digest;\nconst ALG: &digest::Algorithm = &digest::SHA256;\nfn f(x: &[u8]) { digest::digest(ALG, x); }",
            &["SHA-256"],
        ),
        (
            "use ring::digest;\nfn f(x: &[u8]) { let alg = &digest::SHA512; digest::digest(alg, x); }",
            &["SHA-512"],
        ),
        // One of two: each counts where it stands.
        (
            "use ring::digest;\nfn f(x: &[u8], old: bool) { let alg = if old { &digest::SHA1_FOR_LEGACY_USE_ONLY } else { &digest::SHA256 }; digest::digest(alg, x); }",
            &["SHA-1", "SHA-256"],
        ),
        // Another name for a type, also with a parameter of its own.
        (
            "use hmac::{Hmac, Mac};\nuse sha2::Sha256;\ntype HmacSha256 = Hmac<Sha256>;\nfn f(k: &[u8]) { HmacSha256::new_from_slice(k); }",
            &["HMAC-SHA-256"],
        ),
        (
            "use hmac::{Hmac, Mac};\ntype Code<D> = Hmac<D>;\nfn f(k: &[u8]) { Code::<sha2::Sha384>::new_from_slice(k); }",
            &["HMAC-SHA-384"],
        ),
        // The type of a variable, and a path of a trait.
        (
            "use hmac::{Hmac, Mac};\nuse sha2::Sha512;\nfn f(k: &[u8]) { let mac: Hmac<Sha512> = Mac::new_from_slice(k).unwrap(); }",
            &["HMAC-SHA-512"],
        ),
        (
            "use hmac::{Hmac, Mac};\nuse sha2::Sha512;\nfn f(k: &[u8]) { let mac = <Hmac<Sha512> as Mac>::new_from_slice(k); }",
            &["HMAC-SHA-512"],
        ),
        (
            "use sha2::{Digest, Sha256};\nfn f(l: Vec<Vec<u8>>) { l.iter().map(Sha256::digest); }",
            &["SHA-256"],
        ),
        // A module of the file sees what its own lines take in.
        (
            "mod a { use sha2::{Digest, Sha224}; fn f(x: &[u8]) { Sha224::digest(x); } }\nmod b { fn f(x: &[u8]) { Sha224::digest(x); } }",
            &["SHA-224"],
        ),
        (
            "use sha2::{Digest, Sha256};\n#[cfg(test)]\nmod tests { use super::*; fn f(x: &[u8]) { Sha256::digest(x); } }",
            &["SHA-256"],
        ),
    ]);
}

#[test]
fn rust_does_not_take_the_names_of_the_program_for_those_of_a_library() {
    for text in [
        // Nothing says where the name is from.
        "fn f(x: &[u8]) { Sha256::digest(x); Md5::new(); digest::digest(&SHA256, x); }",
        // Types, functions and modules of the program.
        "struct Sha256; impl Sha256 { fn new() -> Self { Sha256 } }\nfn f() { Sha256::new(); }",
        "mod sha2 { pub struct Sha256; }\nuse sha2::Sha256;\nfn f() { Sha256::new(); }",
        "use crate::hashes::Sha256;\nfn f() { Sha256::new(); }",
        "use super::ring::digest;\nfn f(x: &[u8]) { digest::digest(&digest::SHA256, x); }",
        "use my_crypto::sha2::Sha256;\nfn f() { Sha256::new(); }",
        "mod ring { pub mod digest {} }\nfn f(x: &[u8]) { ring::digest::digest(&ring::digest::SHA256, x); }",
        "enum Kind { Md5, Sha1 }\nuse md5::Digest;\nfn f() { Kind::Md5; }",
        // A type inside a block hides the one of the library.
        "use sha2::Sha256;\nfn f() { struct Sha256; Sha256::new(); }",
        // Only taken in, only named, only asked.
        "use sha2::{Digest, Sha256};\nfn f(h: Sha256) -> Sha256 { h }",
        "use sha2::{Digest, Sha256};\nfn f() -> usize { <Sha256 as Digest>::output_size() }",
        "use ring::digest;\nfn f() -> usize { digest::SHA256.output_len() }",
        // Only compared.
        "use ring::digest;\nfn f(a: &digest::Algorithm) -> bool { a == &digest::SHA256 }",
        "use ring::signature;\nfn f(a: K) -> u8 { match a { signature::ED25519 => 1, _ => 2 } }",
        "use openssl::pkey::Id;\nfn f(a: Id) -> u8 { match a { Id::RSA | Id::DSA => 1, _ => 2 } }",
        "use openssl::pkey::Id;\nfn f(k: K) { assert_eq!(k.id(), Id::ED25519); }",
        // A text and a comment.
        "// use sha2::Sha256; Sha256::new()\nconst A: &str = \"sha2::Sha256::new()\";",
        "use md5;\nstringify!(md5::compute(x));",
    ] {
        assert_eq!(names(text), Vec::<String>::new(), "{text}");
    }
}

/// Whole programs whose types and modules only have the names of known ones:
/// a scan finds nothing in them.
#[test]
fn rust_finds_nothing_in_programs_with_names_of_their_own() {
    for text in [
        // A type without a body, and its own `new`.
        "pub struct Sha1;\nimpl Sha1 { pub fn new() -> Self { Sha1 } }\nfn b() { let x = Sha1::new(); }\n",
        // A type with fields.
        "struct Sha1 { n: u32 }\nimpl Sha1 {\n    fn new() -> Sha1 { Sha1 { n: 0 } }\n}\nfn main() {\n    let h = Sha1::new();\n}\n",
        // Taken in from a module of the program.
        "use crate::hash::Sha1;\nfn main() { let h = Sha1::new(); }\n",
        // Types, an `enum` and a `trait`, and no crate at all.
        "enum Md5 { A }\ntrait Digest { fn new() -> u8; }\nstruct Sha256;\nstruct Aes256;\nfn main() { let h = Sha256::new(); let c = Aes256::new(&k); }\n",
        // A module, a comment with a program in it, a text and a macro.
        "mod md5 { pub fn compute(x: &[u8]) -> u8 { x[0] } }\npub struct Sha1;\nimpl Sha1 { pub fn new() -> Self { Sha1 } }\n/// ```\n/// md5::compute(b\"\");\n/// ```\nfn b() {\n    md5::compute(b\"x\");\n    Sha1::new();\n    let s = r#\"Sha1::new(); md5::compute(b\"\")\"#;\n}\nmacro_rules! m { ($x:ident) => { $x::new() } }\n",
        // A module that stands in a file of its own.
        "mod md5;\nfn f(x: &[u8]) { md5::compute(x); }\n",
        "mod sha2;\nuse sha2::Sha256;\nfn f() { Sha256::new(); }\n",
        "mod hash;\nuse hash::{Sha1, Md5 as Sum};\nfn f() { Sha1::new(); Sum::new(); }\n",
        // Every name of a module of the program, and names handed on.
        "use crate::hash::*;\nfn f() { Sha1::new(); Sha256::digest(b\"x\"); }\n",
        "pub use self::hash::Aes256;\nfn f(k: &[u8]) { Aes256::new(k); }\n",
        "use super::Aes256;\nfn f(k: &[u8]) { Aes256::new(k); }\n",
        // The type stands below its use, or in a block.
        "fn f() { Sha256::new(); }\nstruct Sha256;\n",
        "fn f() { struct Aes256; Aes256::new(); }\n",
        "union Sha1 { a: u32, b: f32 }\nfn f() { Sha1::new(); }\n",
        "type Sha256 = [u8; 32];\nfn f() { Sha256::default(); }\n",
        // Given by the one who calls.
        "fn f<Sha256: Hash>() { Sha256::new(); }\n",
        // Nothing says where the name is from.
        "fn f(k: &[u8]) { Aes256::new(k); Sha1::new(); }\n",
        // Modules of the program with the names of crates.
        "use crate::secp256k1::Key;\nfn f(k: Key) { k.sign_ecdsa(b\"m\"); }\n",
        "mod secp256k1;\nfn f(k: secp256k1::Key) { k.sign_ecdsa(b\"m\"); }\n",
        "use crate::reqwest::Client;\nfn f() { Client::builder().danger_accept_invalid_certs(true); }\n",
        "use crate::snow::Builder;\nconst P: &str = \"Noise_XX_25519_ChaChaPoly_BLAKE2s\";\n",
        // The same with the names of the post-quantum crates.
        "use crate::ml_dsa::MlDsa65;\nfn f() { MlDsa65::generate(); }\n",
        "use crate::ml_dsa;\nfn f() { ml_dsa::MlDsa65::generate(); }\n",
        "use crate::ml_dsa::*;\nfn f() { MlDsa65::generate(); }\n",
        "use crate::{a, ml_kem::{self, MlKem768}};\nfn f() { MlKem768::generate(); }\n",
        "use crate::{a, ml_kem::*};\nfn f() { MlKem768::generate(); }\n",
        "mod ml_kem;\nuse ml_kem::MlKem768;\nfn f() { MlKem768::generate(); }\n",
        "mod ml_kem;\nuse ml_kem::*;\nfn f() { MlKem768::generate(); }\n",
        "use super::pqcrypto_mlkem::mlkem768;\nfn f() { mlkem768::keypair(); }\n",
        "use crate::aws_lc_rs::kx_group;\nfn f() { g(kx_group::MLKEM768); }\n",
        "use crate::aws_lc_rs::kx_group::MLKEM768;\nfn f() { g(MLKEM768); }\n",
    ] {
        assert_eq!(found("a.rs", text), Vec::<String>::new(), "{text}");
    }
}

/// A module of the program can have the name of a post-quantum crate, and the
/// crate itself can stand beside it.
#[test]
fn rust_tells_a_module_of_the_program_from_a_crate_with_its_name() {
    for text in [
        "use {crate::a::Level, ml_kem::MlKem768};\nfn f() { MlKem768::generate(); }\n",
        "use crate::ml_kem::Level;\nuse ml_kem::MlKem768;\nfn f() { MlKem768::generate(); }\n",
        "use ml_kem::{self, MlKem768};\nfn f() { MlKem768::generate(); }\n",
        "mod ml_kem {\n    use ml_kem::MlKem768;\n    fn f() { MlKem768::generate(); }\n}\n",
        "mod ml_kem;\nuse ::ml_kem::MlKem768;\nfn f() { MlKem768::generate(); }\n",
        "use pqcrypto_mlkem::mlkem768;\nfn f() { mlkem768::keypair(); }\n",
        "use rustls::crypto::aws_lc_rs::kx_group;\nfn f() { g(kx_group::MLKEM768); }\n",
    ] {
        assert_eq!(names(text), ["ML-KEM-768"], "{text}");
    }
}

/// A type of the program beside a crate: only the crate counts.
#[test]
fn rust_tells_a_type_of_the_program_from_one_of_a_crate_beside_it() {
    for (text, expected) in [
        (
            "use sha2::Sha256;\nstruct Sha1;\nfn f() {\n Sha1::new();\n Sha256::new();\n}\n",
            "SHA-256@5",
        ),
        (
            "use ring::digest;\nstruct Sha256;\nfn f(x: &[u8]) {\n Sha256::new();\n digest::digest(&digest::SHA384, x);\n}\n",
            "SHA-384@5",
        ),
        (
            "use crate::hash::Sha1;\nfn f() {\n Sha1::new();\n sha1::Sha1::new();\n}\n",
            "SHA-1@4",
        ),
        // A name that the file writes itself goes before one from a star.
        (
            "use md5::*;\nstruct Sha1;\nfn f(x: &[u8]) {\n Sha1::new();\n compute(x);\n}\n",
            "MD5@5",
        ),
    ] {
        assert_eq!(found("a.rs", text), [expected], "{text}");
    }
}

/// Functions of libraries for C: by the module that hands them on, and not
/// where an `enum` or a module of the program has the name.
#[test]
fn rust_tells_functions_of_c_from_entries_of_an_enum() {
    for text in [
        "enum Key {\n X25519(LcPtr<EVP_PKEY>),\n HMAC(u8) }\n",
        "enum Key { X25519(u8), MD5(u8) }\nuse Key::*;\nfn f(k: Key) { match k { X25519(a) => a, MD5(b) => b } }\n",
        "use crate::Key;\nfn f(k: Key) -> Key { match k { Key::X25519(a) => Key::HMAC(a), k => k } }\n",
        "use crate::Key::X25519;\nfn f(k: u8) { X25519(k); }\n",
        "use openssl_sys::*;\nenum Key {\n X25519(LcPtr<EVP_PKEY>),\n HMAC(u8) }\n",
        "use other::Kind::{HMAC, RC4};\nfn f(k: u8) { HMAC(k); RC4(k); }\n",
        "fn f(k: u8) { X25519(k); MD5(k); HKDF(k); }\n",
        "use crate::cipher::AES_encrypt;\nfn f(k: u8) { AES_encrypt(k); crate::hash::MD5_Init(k); }\n",
        "mod cipher;\nfn f(k: u8) { cipher::AES_encrypt(k); }\n",
        "fn MD5_Init(k: u8) {}\nfn f(k: u8) { MD5_Init(k); }\n",
    ] {
        assert_eq!(found("a.rs", text), Vec::<String>::new(), "{text}");
    }
    for (text, expected) in [
        (
            "use openssl_sys as ffi;\nfn f() { unsafe { ffi::EVP_des_ede3_cbc() }; }\n",
            "3DES-CBC",
        ),
        (
            "use openssl_sys::EVP_md5;\nfn f() { unsafe { EVP_md5() }; }\n",
            "MD5",
        ),
        (
            "use openssl_sys::*;\nfn f() { unsafe { EVP_md5() }; }\n",
            "MD5",
        ),
        (
            "use crate::aws_lc::{EVP_sha384, EVP_MD};\nfn f() { unsafe { EVP_sha384() }; }\n",
            "SHA-384",
        ),
        (
            "mod ffi;\nfn f(k: *const u8) { unsafe { ffi::X25519(o, k, p) }; }\n",
            "x25519",
        ),
        (
            "use libsodium_sys::*;\nfn f() { unsafe { crypto_secretbox_easy(c, m, l, n, k) }; }\n",
            "Unknown (XSalsa20-Poly1305)",
        ),
    ] {
        assert_eq!(names(text), [expected], "{text}");
    }
}

/// What the first reading of real programs did not find.
#[test]
fn rust_reads_what_real_programs_showed() {
    each(&[
        (
            "use rsa::{Generate, PrivateKey};\nfn f() { PrivateKey::generate(); }",
            &["RSA-3072"],
        ),
        (
            "use rsa::{PrivateKey, PublicKey};\nfn f() { PrivateKey::new(&mut rng, 1025); }",
            &["RSA-1025"],
        ),
        (
            "use p256::{PublicKey, SecretKey};\nfn f(d: &[u8]) { SecretKey::from_pkcs8_der(d); PublicKey::from_sec1_bytes(d); }",
            &["EC-P-256"],
        ),
        (
            "fn f(d: &[u8]) { k256::PublicKey::from_sec1_bytes(d); aws_lc_rs::rsa::PublicKey::from_der(d); }",
            &["EC-secp256k1", "RSA"],
        ),
        (
            "use ed25519_compact::x25519;\nfn f(d: &[u8]) { x25519::PublicKey::from_slice(d); }",
            &["x25519"],
        ),
        (
            "use openssl::{aes::AesKey, kdf, md::Md};\nfn f(k: &[u8]) { AesKey::new_encrypt(k); kdf::hkdf(Md::sha384(), k, None, None, m, None, &mut o); }",
            &["AES", "HKDF-SHA-384"],
        ),
        ("use md5::*;\nfn f(x: &[u8]) { compute(x); }", &["MD5"]),
    ]);
}

#[test]
fn rust_says_what_is_chosen_at_run_time() {
    each(&[
        (
            "use ring::digest;\nfn f(a: &'static digest::Algorithm, x: &[u8]) { digest::digest(a, x); }",
            &[AT_RUN_TIME],
        ),
        (
            "use ring::aead;\nfn f(s: &S, k: &[u8]) { aead::UnboundKey::new(s.algorithm, k); }",
            &[AT_RUN_TIME],
        ),
        // The code says which one it is, only this tool has no name for it.
        (
            "use ring::aead;\nfn f(k: &[u8]) { aead::UnboundKey::new(&aead::NEW_CIPHER, k); }",
            &["Unknown (NEW-CIPHER)"],
        ),
    ]);
    assert_eq!(
        details(
            "use hmac::{Hmac, Mac};\nfn f<D: Digest>(k: &[u8]) { Hmac::<D>::new_from_slice(k); }"
        ),
        ["Hmac::new_from_slice HMAC tag (hash open)"]
    );
    assert_eq!(
        details("use ring::hmac;\nfn f(a: hmac::Algorithm, k: &[u8]) { hmac::Key::new(a, k); }"),
        ["hmac::Key::new HMAC tag (hash open)"]
    );
}

#[test]
fn rust_reads_aws_lc() {
    each(&[
        (
            "use aws_lc_rs::digest;\nfn f(d: &[u8]) { digest::digest(&digest::SHA3_256, d); }",
            &["SHA3-256"],
        ),
        (
            "use aws_lc_rs::cipher::{UnboundCipherKey, AES_128};\nfn f(k: &[u8]) { UnboundCipherKey::new(&AES_128, k); }",
            &["AES-128"],
        ),
        (
            "use aws_lc_rs::{agreement, cmac};\nfn f(k: &[u8]) { agreement::PrivateKey::generate(&agreement::ECDH_P521); cmac::Key::new(cmac::AES_256, k); }",
            &["CMAC-AES-256", "ECDH-P-521"],
        ),
        (
            "use aws_lc_rs::rsa::{KeySize, PrivateDecryptingKey};\nfn f() { PrivateDecryptingKey::generate(KeySize::Rsa4096); }",
            &["RSA-4096"],
        ),
        (
            "use aws_lc_rs::aead::{RandomizedNonceKey, AES_256_GCM_SIV};\nfn f(k: &[u8]) { RandomizedNonceKey::new(&AES_256_GCM_SIV, k); }",
            &["Unknown (AES-256-GCM-SIV)"],
        ),
        (
            "use aws_lc_rs::signature::{EcdsaKeyPair, ECDSA_P256K1_SHA256_ASN1_SIGNING};\nfn f() { EcdsaKeyPair::generate(&ECDSA_P256K1_SHA256_ASN1_SIGNING); }",
            &["ECDSA-secp256k1-SHA-256"],
        ),
    ]);
}

#[test]
fn rust_reads_hashes_and_codes() {
    each(&[
        ("use md5::{Digest, Md5};\nfn f() { Md5::new(); }", &["MD5"]),
        ("fn f(x: &[u8]) { md5::compute(x); }", &["MD5"]),
        ("use sha1::Sha1;\nfn f(x: &[u8]) { Sha1::digest(x); }", &["SHA-1"]),
        (
            "use sha3::{Sha3_256, Keccak256};\nfn f() { Sha3_256::new(); Keccak256::new(); }",
            &["SHA3-256", "Unknown (Keccak-256)"],
        ),
        (
            "use blake2::{Blake2b512, Blake2b, digest::consts::U32};\ntype Short = Blake2b<U32>;\nfn f() { Blake2b512::new(); Short::new(); }",
            &["BLAKE2b-256", "BLAKE2b-512"],
        ),
        (
            "fn f(x: &[u8], k: &[u8; 32]) { blake3::hash(x); }\n",
            &["BLAKE3"],
        ),
        (
            "use cmac::{Cmac, Mac};\nuse aes::Aes128;\nfn f(k: &[u8]) { Cmac::<Aes128>::new_from_slice(k); }",
            &["CMAC-AES-128"],
        ),
        (
            "use hmac::{Hmac, Mac};\nuse ripemd::Ripemd160;\nfn f(k: &[u8]) { Hmac::<Ripemd160>::new_from_slice(k); }",
            &["HMAC-RIPEMD-160"],
        ),
    ]);
}

#[test]
fn rust_reads_ciphers_and_their_modes() {
    each(&[
        (
            "use aes_gcm::{aead::{Aead, KeyInit}, Aes256Gcm, Key, Nonce};\nfn f(k: &[u8]) { Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(k)); }",
            &["AES-256-GCM"],
        ),
        (
            "use aes_gcm::{aes::Aes192, AesGcm};\nuse typenum::U12;\nfn f(k: &K) { AesGcm::<Aes192, U12>::new(k); }",
            &["AES-192-GCM"],
        ),
        (
            "type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;\nfn f(k: &K, i: &I) { Aes128CbcEnc::new(k, i); }",
            &["AES-128-CBC"],
        ),
        (
            "use des::TdesEde3;\nfn f(k: &K, i: &I) { cbc::Decryptor::<TdesEde3>::new(k, i); }",
            &["3DES-CBC"],
        ),
        (
            "use aes::Aes256;\nuse ctr::Ctr64BE;\nfn f(k: &K, i: &I) { Ctr64BE::<Aes256>::new(k, i); }",
            &["AES-256-CTR"],
        ),
        (
            "use block_modes::{BlockMode, Cbc, block_padding::Pkcs7};\nuse aes::Aes128;\ntype C = Cbc<Aes128, Pkcs7>;\nfn f(k: &[u8]) { C::new_from_slices(k, k); }",
            &["AES-128-CBC"],
        ),
        (
            "use chacha20poly1305::XChaCha20Poly1305;\nfn f(k: &K) { XChaCha20Poly1305::new(k); }",
            &["XChaCha20-Poly1305"],
        ),
        (
            "use des::Des;\nuse rc4::Rc4;\nuse blowfish::Blowfish;\nfn f(k: &K) { Des::new(k); Rc4::new(k); let b: Blowfish = KeyInit::new(k); Blowfish::new_from_slice(k); }",
            &["Blowfish", "DES", "RC4"],
        ),
        (
            "use ccm::{Ccm, consts::{U10, U13}};\nuse aes::Aes256;\ntype A = Ccm<Aes256, U10, U13>;\nfn f(k: &K) { A::new(k); }",
            &["AES-256-CCM"],
        ),
    ]);
    assert_eq!(
        details("use aes_gcm::Aes256Gcm;\nfn f() { Aes256Gcm::generate_key(&mut OsRng); }"),
        ["Aes256Gcm::generate_key AES-256-GCM keygen"]
    );
}

#[test]
fn rust_reads_the_work_of_password_functions() {
    let one = |text: &str| details(text).join("; ");
    for (text, expected) in [
        (
            "use pbkdf2::pbkdf2_hmac;\nuse sha2::Sha256;\nconst ROUNDS: u32 = 100_000;\nfn f() { pbkdf2_hmac::<Sha256>(p, s, ROUNDS, &mut k); }",
            "pbkdf2_hmac PBKDF2-SHA-256 keyderive (100000 iterations)",
        ),
        (
            "use pbkdf2::pbkdf2;\nuse hmac::Hmac;\nfn f() { pbkdf2::<Hmac<sha1::Sha1>>(p, s, 1000, &mut k); }",
            "pbkdf2 PBKDF2-SHA-1 keyderive (1000 iterations)",
        ),
        (
            "fn f(p: &str) { bcrypt::hash(p, 6); }",
            "hash bcrypt digest (cost 6)",
        ),
        (
            "use bcrypt::{hash, DEFAULT_COST};\nfn f(p: &str) { hash(p, DEFAULT_COST); }",
            "hash bcrypt digest (cost 12)",
        ),
        (
            "use argon2::{Algorithm, Argon2, Params, Version};\nfn f() { let p = Params::new(19_456, 2, 1, None).unwrap(); Argon2::new(Algorithm::Argon2id, Version::V0x13, p); }",
            "Argon2::new Argon2id keyderive (memory in KiB 19456, passes 2, lanes 1)",
        ),
        (
            "use argon2::Argon2;\nfn f() { Argon2::default(); }",
            "Argon2::default Argon2id keyderive",
        ),
        (
            "fn f() { let params = scrypt::Params::new(15, 8, 1, 32).unwrap(); scrypt::scrypt(p, s, &params, &mut k); }",
            "scrypt scrypt keyderive (log2 N 15, r 8, p 1)",
        ),
        (
            "use hkdf::Hkdf;\nuse sha2::Sha256;\nfn f() { let h = Hkdf::<Sha256>::new(None, k); }",
            "Hkdf::new HKDF-SHA-256 keyderive",
        ),
    ] {
        assert_eq!(one(text), expected, "{text}");
    }
}

#[test]
fn rust_reads_public_keys() {
    each(&[
        (
            "use rsa::RsaPrivateKey;\nfn f() { RsaPrivateKey::new(&mut rng, 1024); }",
            &["RSA-1024"],
        ),
        (
            "use rsa::{RsaPrivateKey, RsaPublicKey, Pkcs1v15Encrypt};\nfn f() { let bits = 2048; RsaPrivateKey::new(&mut rng, bits); key.encrypt(&mut rng, Pkcs1v15Encrypt, m); }",
            &["RSA-2048", "RSA-PKCS1-1.5"],
        ),
        // Both ways of writing it: versions 0.9 and 0.10.
        (
            "use rsa::Oaep;\nfn f() { k.encrypt(&mut r, Oaep::new::<sha2::Sha256>(), m); }",
            &["RSA-OAEP-SHA-256"],
        ),
        (
            "use rsa::Oaep;\nfn f() { k.encrypt(&mut r, Oaep::<sha2::Sha256>::new(), m); }",
            &["RSA-OAEP-SHA-256"],
        ),
        (
            "use rsa::pkcs1v15::SigningKey;\nuse rsa::sha2::Sha256;\nfn f() { SigningKey::<Sha256>::new(k); }",
            &["RSA-PKCS1-1.5-SHA-256"],
        ),
        (
            "use p256::ecdsa::{SigningKey, VerifyingKey};\nfn f() { SigningKey::random(&mut OsRng); }",
            &["ECDSA-P-256"],
        ),
        (
            "use p384::ecdh::EphemeralSecret;\nfn f() { EphemeralSecret::random(&mut OsRng); }",
            &["ECDH-P-384"],
        ),
        (
            "use k256::ecdsa::SigningKey;\nfn f() { SigningKey::from_bytes(k); }",
            &["ECDSA-secp256k1"],
        ),
        (
            "use ecdsa::SigningKey;\nuse p521::NistP521;\nfn f() { SigningKey::<NistP521>::from_bytes(k); }",
            &["ECDSA-P-521"],
        ),
        (
            "use ed25519_dalek::{SigningKey, VerifyingKey};\nfn f() { SigningKey::generate(&mut OsRng); VerifyingKey::from_bytes(b); }",
            &["Ed25519"],
        ),
        (
            "use x25519_dalek::{EphemeralSecret, PublicKey};\nfn f() { let s = EphemeralSecret::random_from_rng(OsRng); let p = PublicKey::from(&s); }",
            &["x25519"],
        ),
        (
            "use secp256k1::Secp256k1;\nfn f() { let s = Secp256k1::new(); s.sign_ecdsa(&m, &k); }",
            &["ECDSA-secp256k1"],
        ),
    ]);
    assert_eq!(
        details("use ed25519_dalek::SigningKey;\nfn f() { SigningKey::generate(&mut OsRng);\n SigningKey::from_bytes(b); }"),
        [
            "SigningKey::generate Ed25519 keygen",
            "SigningKey::from_bytes Ed25519 sign",
        ]
    );
}

#[test]
fn rust_reads_openssl() {
    each(&[
        (
            "use openssl::hash::{hash, MessageDigest};\nfn f(x: &[u8]) { hash(MessageDigest::md5(), x); }",
            &["MD5"],
        ),
        (
            "use openssl::symm::{encrypt, Cipher};\nfn f() { encrypt(Cipher::des_ede3_cbc(), k, None, d); }",
            &["3DES-CBC"],
        ),
        (
            "use openssl::symm::Cipher;\nfn f() { let c = Cipher::aes_128_ecb(); }",
            &["AES-128-ECB"],
        ),
        (
            "use openssl::rsa::Rsa;\nfn f() { Rsa::generate(1024); }",
            &["RSA-1024"],
        ),
        (
            "use openssl::pkey::PKey;\nfn f() { PKey::generate_ed25519(); }",
            &["Ed25519"],
        ),
        (
            "use boring::hash::{hash, MessageDigest};\nfn f(x: &[u8]) { hash(MessageDigest::sha256(), x); }",
            &["SHA-256"],
        ),
        (
            "use openssl::hash::MessageDigest;\nfn f(n: &str) { openssl::hash::hash(MessageDigest::from_name(n).unwrap(), x); }",
            &[AT_RUN_TIME],
        ),
    ]);
    assert_eq!(
        details("use openssl::{hash::MessageDigest, pkcs5::pbkdf2_hmac};\nfn f() { pbkdf2_hmac(p, s, 10_000, MessageDigest::sha512(), &mut k); }"),
        ["pkcs5::pbkdf2_hmac PBKDF2-SHA-512 keyderive (10000 iterations)"]
    );
    // A call with such a name may well be one of the program itself that
    // compares a checksum: what the hash is for is not known.
    for call in [
        "verify_file(path, MessageDigest::md5())",
        "sign_off(MessageDigest::md5())",
        "self.verify(path, MessageDigest::md5())",
    ] {
        assert_eq!(
            details(&format!(
                "use openssl::hash::MessageDigest;\nfn f(&self) {{ {call}; }}"
            )),
            ["MessageDigest::md5 MD5 digest"],
            "{call}"
        );
    }
    // The curve is what the functions for C say about it.
    let in_c = finds(
        Language::C,
        "void f(void) { EC_KEY_new_by_curve_name(NID_X9_62_prime256v1); }",
    );
    let in_rust = finds(
        Language::Rust,
        "use openssl::{ec::EcGroup, nid::Nid}; fn f() { EcGroup::from_curve_name(Nid::X9_62_PRIME256V1); }",
    );
    assert_eq!(in_c, in_rust);
    assert_eq!(in_rust.len(), 1);
}

#[test]
fn rust_reads_the_other_crates() {
    each(&[
        (
            "use sodiumoxide::crypto::secretbox;\nfn f() { let k = secretbox::gen_key(); secretbox::seal(m, &n, &k); }",
            &["Unknown (XSalsa20-Poly1305)"],
        ),
        (
            "use sodiumoxide::crypto::{sign, pwhash::argon2id13};\nfn f() { sign::gen_keypair(); argon2id13::pwhash(p, o, m); }",
            &["Argon2id", "Ed25519"],
        ),
        (
            "use sodiumoxide::crypto::box_;\nfn f() { box_::seal(m, &n, &p, &s); }",
            &["Unknown (XSalsa20-Poly1305)", "x25519"],
        ),
        (
            "use snow::Builder;\nstatic P: &str = \"Noise_XXpsk3_25519_ChaChaPoly_BLAKE2s\";",
            &["BLAKE2s-256", "ChaCha20-Poly1305", "x25519"],
        ),
        // A text with other words, and a program without the crate.
        (
            "use snow::Builder;\nstatic P: &str = \"Noise_of_the_big_city\";",
            &[],
        ),
        ("static P: &str = \"Noise_XX_25519_AESGCM_SHA256\";", &[]),
        (
            "use rcgen::{KeyPair, PKCS_ED25519};\nfn f() { KeyPair::generate_for(&PKCS_ED25519); }",
            &["Ed25519"],
        ),
        (
            "use josekit::jws::{JwsHeader, RS256};\nfn f() { RS256.signer_from_pem(k); }",
            &["RSA-PKCS1-1.5-SHA-256"],
        ),
    ]);
}

#[test]
fn rust_tells_connections() {
    let left = |text: &str| found("a.rs", text);
    assert_eq!(
        left("use rustls::ClientConfig;\nfn f() { ClientConfig::builder().with_root_certificates(r).with_no_client_auth(); }\n"),
        ["TLS@2"]
    );
    // The versions are said: `tls` reads them.
    let said = left("use rustls::ClientConfig;\nfn f() { ClientConfig::builder_with_protocol_versions(&[&rustls::version::TLS13]).with_no_client_auth(); }\n");
    assert!(!said.contains(&"TLS@2".to_string()), "{said:?}");
    assert_eq!(
        left("fn f() { reqwest::Client::builder()\n .danger_accept_invalid_certs(true); }\n"),
        ["TLS, the check of the other end switched off@2"]
    );
    assert_eq!(
        left("fn f() { reqwest::Client::builder()\n .danger_accept_invalid_certs(false); }\n"),
        Vec::<String>::new()
    );
    // A server that asks for no certificate checks none.
    assert_eq!(
        left("use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};\nfn f() { let mut b = SslConnector::builder(SslMethod::tls()).unwrap();\n b.set_verify(SslVerifyMode::NONE); }\n"),
        ["TLS, the check of the other end switched off@3", "TLS@2"]
    );
}

#[test]
fn the_hash_that_a_call_of_openssl_signs_with_is_one_in_a_signature() {
    let head = "use openssl::{hash::MessageDigest, md::Md, md_ctx::MdCtx, pkey::PKey};\nuse openssl::sign::{Signer, Verifier};\nuse openssl::x509::{X509Builder, X509ReqBuilder};\n";
    for (call, expected) in [
        (
            "Signer::new(MessageDigest::md5(), &k)",
            "sign::Signer::new MD5 sign",
        ),
        (
            "Signer::new(\n  MessageDigest::sha1(),\n  &k,\n )",
            "sign::Signer::new SHA-1 sign",
        ),
        (
            "Verifier::new(MessageDigest::sha256(), &k)",
            "sign::Verifier::new SHA-256 verify",
        ),
        (
            "let h = MessageDigest::md5(); Signer::new(h, &k)",
            "sign::Signer::new MD5 sign",
        ),
        (
            "Signer::new(pick(), &k)",
            "sign::Signer::new Unknown (chosen at run time) sign",
        ),
        (
            "let mut b = X509Builder::new()?; b.sign(&k, MessageDigest::md5())",
            "sign MD5 sign",
        ),
        (
            "let mut b = X509ReqBuilder::new()?; b.sign(&k, MessageDigest::sha1())",
            "sign SHA-1 sign",
        ),
        (
            "X509Builder::sign(&mut b, &k, MessageDigest::sha1())",
            "x509::X509Builder::sign SHA-1 sign",
        ),
        (
            "let mut b = openssl::x509::X509::builder()?; b.sign(&k, MessageDigest::md5())",
            "sign MD5 sign",
        ),
        (
            "let mut b = openssl::x509::X509Req::builder().unwrap(); b.sign(&k, MessageDigest::sha1())",
            "sign SHA-1 sign",
        ),
        (
            "Signer::new(MessageDigest::from_name(\"md5\").unwrap(), &k)",
            "sign::Signer::new MD5 sign",
        ),
        (
            "Signer::new(MessageDigest::from_name(\"SHA1\")?, &k)",
            "sign::Signer::new SHA-1 sign",
        ),
        (
            "Signer::new(MessageDigest::from_nid(openssl::nid::Nid::SHA1).expect(\"x\"), &k)",
            "sign::Signer::new SHA-1 sign",
        ),
        (
            "Signer::new(MessageDigest::from_name(name).unwrap(), &k)",
            "sign::Signer::new Unknown (chosen at run time) sign",
        ),
        (
            "Signer::new(MessageDigest::from_nid(nid).unwrap(), &k)",
            "sign::Signer::new Unknown (chosen at run time) sign",
        ),
        (
            "let mut c = MdCtx::new()?; c.digest_sign_init(Some(Md::sha1()), &k)",
            "digest_sign_init SHA-1 sign",
        ),
        (
            "c.digest_verify_init(Some(Md::md5()), &k)",
            "digest_verify_init MD5 verify",
        ),
        (
            "c.set_signature_md(Md::sha1())",
            "set_signature_md SHA-1 sign",
        ),
    ] {
        assert_eq!(
            details(&format!("{head}fn f(k: K) {{ {call}; }}")),
            [expected],
            "{call}"
        );
    }
    assert_eq!(
        details(&format!("{head}fn f(k: K, old: bool) {{ Signer::new(if old {{ MessageDigest::md5() }} else {{ MessageDigest::sha256() }}, &k); }}")),
        ["sign::Signer::new MD5 sign", "sign::Signer::new SHA-256 sign"]
    );
    // Nothing is called, or no hash is given.
    for call in [
        "// Signer::new(MessageDigest::md5(), &k)\n",
        "/* Signer::new(MessageDigest::md5(), &k) */",
        "let s = \"Signer::new(MessageDigest::md5(), &k)\"",
        "Signer::new_without_digest(&k)",
        "Signer::new(MessageDigest::null(), &k)",
        "c.digest_sign_init(None, &k)",
    ] {
        assert!(
            details(&format!("{head}fn f(k: K) {{ {call}; }}")).is_empty(),
            "{call}"
        );
    }
    // The same object makes an HMAC where the key is one for it.
    assert_eq!(
        details(&format!(
            "{head}fn f() {{ let k = PKey::hmac(b); Signer::new(MessageDigest::md5(), &k); }}"
        )),
        ["pkey::PKey::hmac HMAC tag", "MessageDigest::md5 MD5 digest"]
    );
    // A method of the program with this name.
    for call in [
        "self.sign(&k, MessageDigest::md5())",
        "let o = Own::new(); o.sign(&k, MessageDigest::md5())",
    ] {
        assert_eq!(
            details(&format!("{head}struct Own;\nfn f(k: K) {{ {call}; }}")),
            ["MessageDigest::md5 MD5 digest"],
            "{call}"
        );
    }
    // Cut off in the call: what it does is not known, and the hash is said.
    assert_eq!(
        details(&format!(
            "{head}fn f(k: K) {{ Signer::new(MessageDigest::md5(), &"
        )),
        ["MessageDigest::md5 MD5 digest"]
    );
}

/// Every name of the tables is one that this tool reads, or one of a few that
/// it has no family for: they are said by their name.
#[test]
fn rust_tables_hold_names_that_are_read() {
    let without_a_family = [
        "AES-128-GCM-SIV",
        "AES-256-GCM-SIV",
        "ANSI X9.63 KDF",
        "BelT hash",
        "ChaCha12",
        "ChaCha8",
        "Concat KDF",
        "Groestl",
        "KT128",
        "KMAC",
        "KT256",
        "KangarooTwelve",
        "Keccak-",
        "Salsa20/",
        "Schnorr-",
        "Skein",
        "Streebog-",
        "Tiger",
        "XSalsa20",
        "cSHAKE",
    ];
    let mut wrong = Vec::new();
    for (path, entry) in rust_tables::all() {
        for part in entry.algorithm.split('|') {
            let part = part.replace("{curve}", entry.curve.unwrap_or("P-256"));
            for inner in ["SHA-256", "AES-128", "P-256", "HMAC-SHA-256"] {
                let fits = match inner {
                    "SHA-256" => {
                        ["HMAC-", "HKDF-", "PSS-", "OAEP-", "v1_5-", "HMAC-{"]
                            .iter()
                            .any(|start| part.contains(&format!("{start}{{}}")))
                            || !part.contains('{')
                    }
                    "AES-128" => part.starts_with("{}-") || part == "{}",
                    "P-256" => part.starts_with("EC") && part.contains("{}"),
                    _ => part.starts_with("PBKDF2-{}"),
                };
                if !fits {
                    continue;
                }
                let name = part.replace("{}", inner);
                for name in name.split('+') {
                    let known = parse(name).is_some()
                        || without_a_family.iter().any(|start| name.starts_with(start));
                    if !known {
                        wrong.push(format!("{path}: {name}"));
                    }
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// Broken and hostile programs end, and soon.
#[test]
fn rust_ends_on_broken_programs() {
    let long = |start: &str, piece: &str, count: usize| format!("{start}{}", piece.repeat(count));
    for text in [
        "use".to_string(),
        "use ring::{".to_string(),
        "use ring::digest::{self, SHA256 as".to_string(),
        "type A = A; fn f() { A::new(); }".to_string(),
        "type A = B; type B = A; fn f() { A::<B>::new(); sha2::Sha256::new(); }".to_string(),
        "const A: B = A; fn f() { ring::digest::digest(A, x); }".to_string(),
        long("", "use ring::{", 60_000),
        long("use sha2::Sha256; fn f() ", "{ Sha256::new(", 60_000),
        long("use hmac::Hmac; fn f() { ", "Hmac::<", 60_000),
        long("use hmac::Hmac; type X = ", "Hmac<", 60_000),
        long("", "let a = a; ", 60_000),
        long("", "mod a { use super::*; ", 40_000),
        long("use ring::digest::*; ", "use a::*; ", 40_000),
        long("", "fn f<A>(a: A) { a::b(a); ", 30_000),
        long("use sha2::Sha256; fn f() { ", "Sha256::new(); ", 60_000),
        long("fn f() { ", "|a| b => c, ", 60_000),
        long("use snow; ", "\"Noise_XX_25519_AESGCM_SHA256\" ", 30_000),
        long("use ring::digest; ", "digest::digest(a, ", 40_000),
        long("", "impl A { type B = B; const C: u8 = C; ", 30_000),
        long("fn f() { ring::digest::digest(", "&", 60_000),
        long("", "mod a { use b::*; } EVP_md5(); ", 40_000),
        long("", "use b_sys::*; { EVP_md5(); ", 40_000),
        long(
            "use reqwest; ",
            "a.set_verify(SslVerifyMode::NONE); ",
            40_000,
        ),
        long("use secp256k1; ", "a.sign_ecdsa(b); ", 60_000),
    ] {
        let before = crate::worktime::used();
        let _ = finds(Language::Rust, &text);
        let took = crate::worktime::used().saturating_sub(before);
        assert!(
            took < std::time::Duration::from_secs(20),
            "{took:?}: {}",
            text.get(..60).unwrap_or(&text)
        );
    }
}

/// What a report says stands at the line, and holds no text of the program.
#[test]
fn rust_puts_no_key_into_a_report() {
    let key = "A".repeat(32);
    let text = format!(
        "use ring::hmac;\nconst KEY: &[u8] = b\"{key}\";\nfn f() {{ hmac::Key::new(hmac::HMAC_SHA256, KEY); }}\n"
    );
    let inventory = scanned(&[("a.rs", &text)], &ScanOptions::at(1_800_000_000));
    let all = format!("{:?}", inventory.assets().collect::<Vec<_>>());
    assert!(all.contains("HMAC-SHA-256"));
    assert!(!all.contains(&key));
}
