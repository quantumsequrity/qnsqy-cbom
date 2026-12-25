//! Post-quantum libraries in programs of every language.

use super::postquantum;
use super::split::split;
use super::tests::finds;
use super::{Code, Language};
use crate::model::Family;

/// The algorithms of a program, sorted, each once.
fn names(language: Language, text: &str) -> Vec<String> {
    let mut found: Vec<String> = finds(language, text)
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

/// Each line alone, below the same beginning, with what it says.
fn each(language: Language, start: &str, lines: &[(&str, &[&str])], end: &str) {
    for (line, expected) in lines {
        let mut expected: Vec<String> = expected.iter().map(ToString::to_string).collect();
        expected.sort();
        assert_eq!(
            names(language, &format!("{start}{line}{end}")),
            expected,
            "{line}"
        );
    }
}

const AT_RUN_TIME: &str = "Unknown (chosen at run time)";
/// The registered name says both parts of X-Wing.
const X_WING: &str = "ML-KEM-768-X25519";

#[test]
fn liboqs_in_c_and_cpp() {
    each(
        Language::C,
        "#include <oqs/oqs.h>\nint f(void) {\n",
        &[
            (
                "OQS_KEM *kem = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);",
                &["ML-KEM-768"],
            ),
            (
                "OQS_SIG *sig = OQS_SIG_new(OQS_SIG_alg_ml_dsa_65);",
                &["ML-DSA-65"],
            ),
            ("k = OQS_KEM_new(\"Kyber768\");", &["Kyber768"]),
            (
                "k = OQS_KEM_new((char *)OQS_KEM_alg_ml_kem_768);",
                &["ML-KEM-768"],
            ),
            (
                "k = OQS_KEM_new(OQS_KEM_alg_identifier(i));",
                &[AT_RUN_TIME],
            ),
            ("k = OQS_KEM_new(getenv(\"KEM\"));", &[AT_RUN_TIME]),
            (
                "k = OQS_KEM_new(OQS_KEM_alg_frodokem_976_aes);",
                &["FrodoKEM-976-AES"],
            ),
            (
                "k = OQS_KEM_new(OQS_KEM_alg_classic_mceliece_460896f);",
                &["Classic-McEliece-460896f"],
            ),
            ("OQS_KEM_ml_kem_1024_keypair(pk, sk);", &["ML-KEM-1024"]),
            ("OQS_KEM_hqc_1_encaps(ct, ss, pk);", &["HQC-1"]),
            ("OQS_SIG_falcon_512_sign(s, &l, m, n, sk);", &["Falcon-512"]),
            (
                "s = OQS_SIG_STFL_new(OQS_SIG_STFL_alg_xmss_sha256_h10);",
                &["XMSS-SHA2_10_256"],
            ),
            (
                "s = OQS_SIG_new(OQS_SIG_alg_slh_dsa_pure_sha2_128s);",
                &["SLH-DSA-SHA2-128s"],
            ),
            // A scheme that is no standard and has no name of ours.
            (
                "s = OQS_SIG_new(OQS_SIG_alg_mayo_1);",
                &["Unknown (mayo_1)"],
            ),
            ("k = OQS_KEM_new(name);", &[AT_RUN_TIME]),
            (
                "const char *alg = OQS_KEM_alg_ml_kem_512; k = OQS_KEM_new(alg);",
                &["ML-KEM-512"],
            ),
            (
                "alg = OQS_KEM_alg_ml_kem_512; if (a) alg = argv[1]; k = OQS_KEM_new(alg);",
                &[AT_RUN_TIME],
            ),
            (
                "\n#define KEM OQS_KEM_alg_kyber_768\nk = OQS_KEM_new(KEM);",
                &["Kyber768"],
            ),
            ("\n#define KEM(a) OQS_KEM_new(OQS_KEM_alg_kyber_768)\n", &[]),
            ("if (alg == OQS_KEM_alg_ml_kem_512) g();", &[]),
            // Questions, sizes, other people's functions
            (
                "if (OQS_KEM_alg_is_enabled(OQS_KEM_alg_ml_kem_768)) g();",
                &[],
            ),
            ("puts(OQS_KEM_alg_ml_kem_768);", &[]),
            ("uint8_t a[OQS_KEM_ml_kem_768_length_public_key];", &[]),
            ("/* OQS_KEM_new(OQS_KEM_alg_ml_kem_768) */", &[]),
            ("puts(\"OQS_KEM_new(OQS_KEM_alg_ml_kem_768)\");", &[]),
            ("MY_OQS_KEM_new(\"ML-KEM-768\");", &[]),
        ],
        "\n}\n",
    );
    each(
        Language::C,
        "#include <oqs_cpp.h>\nint main() {\n  std::string kem_name = \"ML-KEM-512\";\n",
        &[
            (
                "oqs::KeyEncapsulation client{\"ML-KEM-1024\"};",
                &["ML-KEM-1024"],
            ),
            ("oqs::Signature signer(\"ML-DSA-44\");", &["ML-DSA-44"]),
            ("oqs::KeyEncapsulation client{kem_name};", &["ML-KEM-512"]),
            ("mine::Signature signer(\"ML-DSA-44\");", &[]),
            ("Signature signer(\"ML-DSA-44\");", &[]),
        ],
        "\n}\n",
    );
}

#[test]
fn other_libraries_of_c() {
    each(
        Language::C,
        "#include <openssl/mlkem.h>\nint f(void) {\n",
        &[
            // BoringSSL
            ("MLKEM768_generate_key(pub, seed, &priv);", &["ML-KEM-768"]),
            ("MLKEM1024_encap(ct, ss, &pub);", &["ML-KEM-1024"]),
            ("MLDSA65_sign(sig, &priv, m, n, NULL, 0);", &["ML-DSA-65"]),
            (
                "SLHDSA_SHA2_128S_sign(sig, priv, m, n, NULL, 0);",
                &["SLH-DSA-SHA2-128s"],
            ),
            (
                "SLHDSA_SHAKE_256F_verify(sig, l, pub, m, n, NULL, 0);",
                &["SLH-DSA-SHAKE-256f"],
            ),
            (
                "SLHDSA_SHA2_128S_prehash_sign(sig, priv, h, n, nid, NULL, 0);",
                &["HashSLH-DSA-SHA2-128s"],
            ),
            // AWS-LC
            (
                "EVP_PKEY_CTX_kem_set_params(ctx, NID_MLKEM768);",
                &["ML-KEM-768"],
            ),
            (
                "EVP_PKEY_CTX_pqdsa_set_params(ctx, NID_MLDSA44);",
                &["ML-DSA-44"],
            ),
            (
                "EVP_PKEY_kem_new_raw_public_key(NID_MLKEM512, in, len);",
                &["ML-KEM-512"],
            ),
            ("if (nid == NID_MLKEM768) g();", &[]),
            // OpenSSL
            (
                "EVP_PKEY_new_raw_public_key_ex(NULL, \"ML-DSA-87\", NULL, b, n);",
                &["ML-DSA-87"],
            ),
            (
                "EVP_PKEY_new_raw_private_key_ex(NULL, name, NULL, b, n);",
                &[AT_RUN_TIME],
            ),
            // wolfSSL
            (
                "wc_MlKemKey_Init(&key, WC_ML_KEM_768, NULL, INVALID_DEVID);",
                &["ML-KEM-768"],
            ),
            (
                "wc_KyberKey_Init(KYBER1024, &old, NULL, INVALID_DEVID);",
                &["Kyber1024"],
            ),
            ("wc_dilithium_set_level(&d, WC_ML_DSA_65);", &["ML-DSA-65"]),
            // The number alone does not say which of the two is built.
            (
                "wc_dilithium_set_level(&e, 5);",
                &["Unknown (Dilithium5 or ML-DSA-87)"],
            ),
            ("wc_falcon_set_level(&g, 1);", &["Falcon-512"]),
            (
                "wc_sphincs_set_level_and_optim(&h, 3, SMALL_VARIANT);",
                &["SPHINCS+-SHAKE-192s"],
            ),
            ("wc_falcon_set_level(&g, 7);", &[]),
            // PQClean
            (
                "PQCLEAN_MLKEM768_CLEAN_crypto_kem_keypair(pk, sk);",
                &["ML-KEM-768"],
            ),
            (
                "PQCLEAN_FALCONPADDED512_AVX2_crypto_sign_signature(a, b, c, d, e);",
                &["Falcon-padded-512"],
            ),
            // libsodium
            ("crypto_kem_xwing_keypair(pk, sk);", &[X_WING]),
            ("n = crypto_kem_xwing_publickeybytes();", &[]),
            // Its own functions of these names
            ("mlkem768_table(x); MLKEM768(x); mldsa_init(y);", &[]),
            ("crypto_kem_keypair(pk, sk);", &[]),
        ],
        "\n}\n",
    );
    // The same name in two libraries: the header says whose it is.
    for (header, expected) in [
        ("mlkem_native/mlkem_native.h", "ML-KEM"),
        ("sodium.h", X_WING),
    ] {
        assert_eq!(
            names(
                Language::C,
                &format!(
                    "#include <{header}>\nint f(void) {{ return crypto_kem_enc(c, s, p); }}\n"
                )
            ),
            [expected]
        );
    }
    let native = "#include \"mldsa_native_all.h\"\nint f(void) { return mldsa65_signature(s, l, m, n, c, 0, k) | mlkem512_enc_derand(c, s, p, r); }\n";
    assert_eq!(names(Language::C, native), ["ML-DSA-65", "ML-KEM-512"]);
    // Calls behind each other, and a definition without a type outside a
    // function.
    let more = "#include <openssl/mlkem.h>\nMLKEM768_decap(a) { }\nint f(void) {\n  \
        MLKEM768_generate_key(p, s, &k);\n  MLKEM1024_encap(c, s, &p);\n  \
        wc_falcon_set_level(&g, 1);\n  if (a) { b(); }\n  MLDSA65_sign(s, &k, m, n, NULL, 0);\n}\n";
    assert_eq!(
        names(Language::C, more),
        ["Falcon-512", "ML-DSA-65", "ML-KEM-1024", "ML-KEM-768"]
    );
    // A file that has the function itself does not use the library's.
    let own =
        "int MLKEM768_encap(uint8_t *a) { return 0; }\nint f(void) { return MLKEM768_encap(b); }\n";
    assert_eq!(names(Language::C, own), Vec::<String>::new());
}

#[test]
fn packages_of_go() {
    let start =
        "package a\n\nimport (\n\t\"crypto/hpke\"\n\t\"crypto/mldsa\"\n\t\"crypto/mlkem\"\n\n\
        \t\"filippo.io/mlkem768\"\n\
        \tch \"github.com/cloudflare/circl/hpke\"\n\
        \t\"github.com/cloudflare/circl/kem/frodo/frodo640shake\"\n\
        \t\"github.com/cloudflare/circl/kem/hybrid\"\n\
        \t\"github.com/cloudflare/circl/kem/kyber/kyber768\"\n\
        \t\"github.com/cloudflare/circl/kem/schemes\"\n\
        \t\"github.com/cloudflare/circl/kem/xwing\"\n\
        \tdilithium3 \"github.com/cloudflare/circl/sign/dilithium/mode3\"\n\
        \t\"github.com/cloudflare/circl/sign/eddilithium2\"\n\
        \t\"github.com/cloudflare/circl/sign/mldsa/mldsa65\"\n\
        \t\"github.com/cloudflare/circl/sign/slhdsa\"\n\
        \t\"github.com/open-quantum-safe/liboqs-go/oqs\"\n\
        \t\"example.org/mine/kyber512\"\n)\n\nfunc f() {\n";
    each(
        Language::Go,
        start,
        &[
            ("", &[]),
            ("mlkem.GenerateKey768()", &["ML-KEM-768"]),
            ("mldsa.GenerateKey(mldsa.MLDSA65())", &["ML-DSA-65"]),
            ("hpke.MLKEM1024()", &["ML-KEM-1024"]),
            ("mlkem768.Encapsulate(key)", &["ML-KEM-768"]),
            ("frodo640shake.GenerateKeyPair(nil)", &["FrodoKEM-640-SHAKE"]),
            ("kyber768.GenerateKeyPair(nil)", &["Kyber768"]),
            ("schemes.ByName(\"ML-KEM-1024\")", &["ML-KEM-1024"]),
            ("xwing.GenerateKeyPair(nil)", &[X_WING]),
            ("dilithium3.GenerateKey(nil)", &["Dilithium3"]),
            ("mldsa65.SignTo(k, m, nil, false, s)", &["ML-DSA-65"]),
            (
                "slhdsa.GenerateKey(nil, slhdsa.SHA2_128s)",
                &["SLH-DSA-SHA2-128s"],
            ),
            ("x := ch.KEM_XWING", &[X_WING]),
            // The parts of a suite of HPKE
            (
                "hpke.NewSender(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), nil)",
                &["HKDF-SHA-256", "AES-256-GCM"],
            ),
            (
                "s := ch.NewSuite(ch.KEM_P384_HKDF_SHA384, ch.KDF_HKDF_SHA384, ch.AEAD_ChaCha20Poly1305)",
                &["ECDHE-P-384", "HKDF-SHA-384", "ChaCha20-Poly1305"],
            ),
            ("hpke.MLKEM768X25519()", &[X_WING]),
            ("hpke.ExportOnly()", &[]),
            (
                "kemName := \"ML-KEM-512\"\n\tclient := oqs.KeyEncapsulation{}\n\tclient.Init(kemName, nil)",
                &["ML-KEM-512"],
            ),
            (
                "var signer oqs.Signature\n\tsigner.Init(\"Falcon-512\", nil)",
                &["Falcon-512"],
            ),
            // Another object with the method of that name, another package
            ("client.Init(\"ML-KEM-512\", nil)", &[]),
            ("kyber512.GenerateKeyPair(nil)", &[]),
            ("other.ByName(\"ML-KEM-1024\")", &[]),
            ("n := kyber768.PublicKeySize", &[]),
        ],
        "\n}\n",
    );
    // Hybrids with both of their parts.
    for (call, parts) in [
        ("hpke.MLKEM768X25519()", ["ML-KEM-768", "X25519"]),
        ("hpke.MLKEM1024P384()", ["ML-KEM-1024", "P-384"]),
        ("hybrid.Kyber768X25519()", ["Kyber768", "X25519"]),
        ("hybrid.Kyber1024X448()", ["Kyber1024", "X448"]),
        ("hybrid.X25519MLKEM768()", ["ML-KEM-768", "X25519"]),
        ("eddilithium2.GenerateKey(nil)", ["Dilithium2", "Ed25519"]),
    ] {
        has_both(Language::Go, &format!("{start}{call}\n}}\n"), parts);
    }
}

/// One hybrid in a program, whose name says both of its parts.
fn has_both(language: Language, text: &str, parts: [&str; 2]) {
    let data = text.as_bytes();
    let mut code = Code::new(language, data, split(language, data));
    code.look();
    let short = |name: &str| name.replace(['-', '_'], "").to_ascii_uppercase();
    let hybrids: Vec<String> = code
        .finds
        .iter()
        .filter(|find| find.spec.family == Family::Hybrid)
        .map(|find| short(&find.spec.name()))
        .collect();
    assert_eq!(hybrids.len(), 1, "{text}");
    for part in parts {
        assert!(hybrids[0].contains(&short(part)), "{part} in {hybrids:?}");
    }
}

#[test]
fn libraries_of_java() {
    each(
        Language::Java,
        "import javax.crypto.KEM;\nimport org.bouncycastle.jcajce.spec.*;\nclass A {\n  void f() {\n",
        &[
            ("KEM.getInstance(\"ML-KEM\");", &["ML-KEM"]),
            (
                "KeyPairGenerator.getInstance(\"ML-KEM-768\");",
                &["ML-KEM-768"],
            ),
            (
                "g.initialize(NamedParameterSpec.ML_KEM_1024);",
                &["ML-KEM-1024"],
            ),
            // Nothing takes this name in.
            ("g.initialize(ML_KEM_1024);", &[]),
            ("g.initialize(KyberParameterSpec.kyber768);", &["Kyber768"]),
            (
                "g.initialize(MLDSAParameterSpec.ml_dsa_87);",
                &["ML-DSA-87"],
            ),
            (
                "g.initialize(SLHDSAParameterSpec.slh_dsa_sha2_128s);",
                &["SLH-DSA-SHA2-128s"],
            ),
            (
                "k = SLHDSAParameters.shake_256f;",
                &["SLH-DSA-SHAKE-256f"],
            ),
            (
                "g.initialize(FrodoKEMParameterSpec.frodokem976shake);",
                &["FrodoKEM-976-SHAKE"],
            ),
            (
                "g.initialize(CMCEParameterSpec.mceliece460896f);",
                &["Classic-McEliece-460896f"],
            ),
            (
                "p = CMCEParameters.mceliece8192128r3;",
                &["Classic-McEliece-8192128"],
            ),
            (
                "g.initialize(SPHINCSPlusParameterSpec.sha2_128f);",
                &["SPHINCS+-SHA2-128f"],
            ),
            ("p = MLKEMParameters.ml_kem_512;", &["ML-KEM-512"]),
            ("new XWingKeyPairGenerator();", &[X_WING]),
            ("new XWingKEMExtractor(key);", &[X_WING]),
            ("new KyberKEMGenerator(random);", &["Kyber"]),
            ("new DilithiumSigner();", &["Dilithium"]),
            // The curves of the same class are no matter of this part.
            ("p = Mine.ml_kem_512;", &[]),
            ("ml_kem_512();", &[]),
            ("p = KyberParameterSpec.fromName(name);", &[]),
            ("String s = \"new DilithiumSigner()\";", &[]),
            ("DilithiumSigner s;", &[]),
        ],
        "\n  }\n}\n",
    );
    // A class of one's own is not that of the library.
    let own = "class DilithiumSigner { }\nclass A { void f() { new DilithiumSigner(); } }\n";
    assert_eq!(names(Language::Java, own), Vec::<String>::new());
    let no_library = "class A { void f() { new FalconSigner(); } }\n";
    assert_eq!(names(Language::Java, no_library), Vec::<String>::new());
    each(
        Language::Java,
        "import org.openquantumsafe.*;\nclass B {\n  void f() {\n    String kem_name = \"ML-KEM-512\";\n",
        &[
            (
                "KeyEncapsulation client = new KeyEncapsulation(kem_name);",
                &["ML-KEM-512"],
            ),
            (
                "Signature signer = new Signature(\"Dilithium3\");",
                &["Dilithium3"],
            ),
            ("Signature signer = other;", &[]),
        ],
        "\n  }\n}\n",
    );
    let other = "class B { void f() { new Signature(\"ML-DSA-44\"); } }\n";
    assert_eq!(names(Language::Java, other), Vec::<String>::new());
}

#[test]
fn wrappers_of_liboqs() {
    each(
        Language::Python,
        "import oqs\nkemalg = \"ML-KEM-512\"\n",
        &[
            (
                "with oqs.KeyEncapsulation(kemalg) as client: pass",
                &["ML-KEM-512"],
            ),
            (
                "s = oqs.Signature(\"SPHINCS+-SHA2-128f-simple\")",
                &["SPHINCS+-SHA2-128f"],
            ),
            (
                "s = oqs.StatefulSignature(\"XMSS-SHA2_10_256\")",
                &["XMSS-SHA2_10_256"],
            ),
            ("s = oqs.Signature(alg_name=\"ML-DSA-44\")", &["ML-DSA-44"]),
            ("s = oqs.Signature(name)", &[AT_RUN_TIME]),
            ("s = other.Signature(\"ML-DSA-44\")", &[]),
            ("# oqs.Signature(\"ML-DSA-44\")", &[]),
            ("print(oqs.get_enabled_kem_mechanisms())", &[]),
        ],
        "\n",
    );
    assert_eq!(
        names(
            Language::Python,
            "from oqs import Signature as S\nS(\"ML-DSA-44\")\n"
        ),
        ["ML-DSA-44"]
    );
    assert_eq!(
        names(Language::Python, "oqs.Signature(\"ML-DSA-44\")\n"),
        Vec::<String>::new()
    );
    each(
        Language::CSharp,
        "using OpenQuantumSafe;\nclass A { void F() {\n",
        &[
            (
                "using (KEM client = new KEM(\"ML-KEM-512\")) {}",
                &["ML-KEM-512"],
            ),
            ("var s = new Sig(\"ML-DSA-44\");", &["ML-DSA-44"]),
            ("var s = new Signature(\"ML-DSA-44\");", &[]),
        ],
        "\n} }\n",
    );
    let other = "class A { void F() { var s = new Sig(\"ML-DSA-44\"); } }\n";
    assert_eq!(names(Language::CSharp, other), Vec::<String>::new());
}

#[test]
fn crates_of_rust() {
    for (text, expected) in [
        (
            "use aws_lc_rs::kem::{DecapsulationKey, ML_KEM_768};\nfn f() { DecapsulationKey::generate(&ML_KEM_768); }",
            vec!["ML-KEM-768"],
        ),
        (
            "fn f() { aws_lc_rs::signature::PqdsaKeyPair::generate(&aws_lc_rs::signature::ML_DSA_44_SIGNING); }",
            vec!["ML-DSA-44"],
        ),
        (
            "use ml_dsa::{MlDsa65, SigningKey};\nfn f() { SigningKey::<MlDsa65>::generate(); }",
            vec!["ML-DSA-65"],
        ),
        (
            "use ml_kem::{kem::Kem as _, MlKem768};\nfn f() { MlKem768::generate_keypair(); }",
            vec!["ML-KEM-768"],
        ),
        (
            "use slh_dsa::Shake128f;\nfn f() { slh_dsa::SigningKey::<Shake128f>::new(&mut r); }",
            vec!["SLH-DSA-SHAKE-128f"],
        ),
        (
            "use x_wing::XWingKem;\nfn f() { XWingKem::generate_keypair(); }",
            vec![X_WING],
        ),
        (
            "use frodo_kem::FrodoKem640Shake;\nfn f() { FrodoKem640Shake::generate_keypair(); }",
            vec!["FrodoKEM-640-SHAKE"],
        ),
        (
            "use oqs::{kem, sig};\nfn f() { kem::Kem::new(kem::Algorithm::MlKem512); sig::Sig::new(sig::Algorithm::SphincsSha2128fSimple); }",
            vec!["ML-KEM-512", "SPHINCS+-SHA2-128f"],
        ),
        (
            "use oqs::kem::{Algorithm, Kem};\nfn f(a: Algorithm) { Kem::new(a); }",
            vec![AT_RUN_TIME],
        ),
        (
            "use oqs::kem::{Algorithm, Kem};\nfn f() { let a = Algorithm::MlKem768; Kem::new(a); }",
            vec!["ML-KEM-768"],
        ),
        ("use a::Kem;\nfn f() { Kem::new(a); }", vec![]),
        (
            "use pqcrypto_mlkem::mlkem1024;\nfn f() { let (p, s) = mlkem1024::keypair(); }",
            vec!["ML-KEM-1024"],
        ),
        (
            "use pqcrypto_kyber::kyber512::*;\nfn f() { let (p, s) = keypair(); let (a, b) = encapsulate(&p); }",
            vec!["Kyber512"],
        ),
        (
            "use pqcrypto::sign::falconpadded512;\nfn f() { falconpadded512::detached_sign(m, &k); }",
            vec!["Falcon-padded-512"],
        ),
        // Only taken in
        ("use ml_kem::MlKem768;\nfn f() {}", vec![]),
        // Another crate, a type of the file itself, a comment, a text
        ("use mine::MlKem768;\nfn f() { MlKem768::generate(); }", vec![]),
        (
            "use ml_kem::Kem;\nstruct MlKem768;\nfn f() { MlKem768::generate(); }",
            vec![],
        ),
        (
            "use ml_kem::Kem;\n// MlKem768::generate()\nfn f() { g(\"MlKem768::generate()\"); }",
            vec![],
        ),
        ("fn f() { let (p, s) = keypair(); }", vec![]),
        ("use mine::mlkem768;\nfn f() { mlkem768::keypair(); }", vec![]),
        ("use mine::Algorithm;\nfn f(a: Algorithm) { g(Algorithm::MlKem512); }", vec![]),
    ] {
        assert_eq!(names(Language::Rust, text), expected, "{text}");
    }
}

/// A name that a program in Rust gives itself, or takes in from a module with
/// another name, is not the one of a library that the file uses too.
#[test]
fn names_of_a_rust_program_itself() {
    let mut wrong = Vec::new();
    for text in [
        "use aws_lc_rs::digest;\npub const MLKEM768: u16 = 36;\npub fn g(x: Option<u16>) -> bool { x == Some(MLKEM768) }",
        "use aws_lc_rs::kem;\nconst ML_KEM_768: u16 = 36;\nfn g(x: u16) -> bool { x == ML_KEM_768 }",
        "use aws_lc_rs::kem;\nstatic ML_KEM_768: &'static str = \"a\";\nfn g() { h(ML_KEM_768) }",
        "use aws_lc_rs::kem;\nstatic mut ML_KEM_768: u16 = 1;\nfn g() { h(ML_KEM_768) }",
        // No name of aws-lc-rs, whose names have a line between the parts
        "use aws_lc_rs::digest;\nfn g(x: u16) -> bool { x == MLKEM768 }",
        "use aws_lc_rs::digest;\nfn g(x: u16) -> bool { x == ike::MLKEM768 }",
        "use ml_kem::Kem;\nenum Level { MlKem512, #[default] MlKem768 }\nfn f(l: Level) { g(l == Level::MlKem768) }",
        "use ml_kem::Kem;\nenum Level { MlKem768 }\nimpl Level { fn f(&self) { g(Self::MlKem768) } }",
        "use ml_kem::Kem;\nenum Level { MlKem768 }\nuse Level::*;\nfn f() { g(MlKem768) }",
        "use ml_kem::Kem;\nuse crate::level::MlKem768;\nfn f() { MlKem768::generate(); }",
        "use ml_kem::Kem;\nuse crate::{a::{Level, MlKem768}, b};\nfn f() { MlKem768::generate(); }",
        "use ml_kem::Kem;\nuse crate::Level as MlKem768;\nfn f() { MlKem768::generate(); }",
        "use ml_kem::Kem;\nuse mine::Level;\nfn f() { g(Level::MlKem768) }",
        "use ml_kem::Kem;\nfn f() { g(crate::level::MlKem768) }",
        "use oqs::kem::Kem;\nenum Algorithm { MlKem512 }\nfn f() { g(Algorithm::MlKem512) }",
        "use oqs::kem::Kem;\nuse crate::Algorithm;\nfn f() { g(Algorithm::MlKem512) }",
        "use pqcrypto::kem;\nmod mlkem768 { pub fn keypair() {} }\nfn f() { mlkem768::keypair(); }",
        "use pqcrypto::kem;\nfn f(mlkem768: Mine) { mlkem768.encapsulate(&p); }",
    ] {
        let found = names(Language::Rust, text);
        if !found.is_empty() {
            wrong.push(format!("{text}: {found:?}"));
        }
    }
    // The library's own name beside one of the program
    for (text, expected) in [
        (
            "use ml_kem::MlKem768;\nenum Level { MlKem768 }\nfn f(l: Level) { match l { Level::MlKem768 => MlKem768::generate(), } }",
            "ML-KEM-768",
        ),
        (
            "struct MlKem768(u8);\nfn f() { ml_kem::MlKem768::generate(); }",
            "ML-KEM-768",
        ),
        (
            "use oqs::kem;\nfn kem() { let kem = kem::Kem::new(kem::Algorithm::MlKem512); }",
            "ML-KEM-512",
        ),
        (
            "use oqs::*;\nenum Algorithm { A }\nfn f() { kem::Kem::new(kem::Algorithm::MlKem512); }",
            "ML-KEM-512",
        ),
        (
            "use pqcrypto_mlkem::mlkem768;\nfn encapsulate(p: &P) { mlkem768::encapsulate(p); }",
            "ML-KEM-768",
        ),
        (
            "use aws_lc_rs::unstable::signature::MLDSA_65_SIGNING;\nfn f() { g(&MLDSA_65_SIGNING); }",
            "ML-DSA-65",
        ),
        // `use` of the captured kind takes nothing in.
        (
            "use ml_kem::MlKem768;\nfn f<'a>() -> impl Sized + use<'a> { MlKem768::generate() }",
            "ML-KEM-768",
        ),
    ] {
        let found = names(Language::Rust, text);
        if found != [expected] {
            wrong.push(format!("{text}: {found:?}, not {expected}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The groups that rustls has from aws-lc-rs.
#[test]
fn groups_of_rustls() {
    let start = "use rustls::crypto::aws_lc_rs::{self, kx_group};\n";
    for (line, expected) in [
        ("fn f() { vec![kx_group::MLKEM1024]; }", "ML-KEM-1024"),
        (
            "fn f() { vec![aws_lc_rs::kx_group::MLKEM768]; }",
            "ML-KEM-768",
        ),
    ] {
        let text = format!("{start}{line}");
        assert_eq!(names(Language::Rust, &text), [expected], "{text}");
    }
    for (group, parts) in [
        ("X25519MLKEM768", ["ML-KEM-768", "X25519"]),
        ("SECP256R1MLKEM768", ["ML-KEM-768", "P-256"]),
        ("SECP384R1MLKEM1024", ["ML-KEM-1024", "P-384"]),
    ] {
        let text = format!("{start}fn f() {{ vec![kx_group::{group}]; }}");
        has_both(Language::Rust, &text, parts);
        let text = format!(
            "use rustls::crypto::aws_lc_rs::kx_group::{{{group}, X25519}};\nfn f() {{ vec![{group}]; }}"
        );
        has_both(Language::Rust, &text, parts);
        let text = format!("{start}const {group}: u16 = 1;\nfn f() {{ g({group}); }}");
        assert_eq!(names(Language::Rust, &text), Vec::<String>::new(), "{text}");
    }
    let text = format!("{start}fn f() {{ vec![kx_group::X25519]; }}");
    assert_eq!(names(Language::Rust, &text), Vec::<String>::new());
}

#[test]
fn the_noble_package() {
    let start = "import { ml_kem768 } from '@noble/post-quantum/ml-kem.js';\n\
        import { ml_dsa65 } from '@noble/post-quantum/ml-dsa.js';\n\
        import { slh_dsa_sha2_128f as slh } from '@noble/post-quantum/slh-dsa.js';\n\
        import { falcon512 } from '@noble/post-quantum/falcon.js';\n\
        import * as both from '@noble/post-quantum/hybrid.js';\n\
        import { sha512 } from '@noble/hashes/sha2.js';\n\
        import { ml_kem1024 } from './mine.js';\n";
    each(
        Language::JavaScript,
        start,
        &[
            ("const keys = ml_kem768.keygen();", &["ML-KEM-768"]),
            ("ml_dsa65.sign(message, key);", &["ML-DSA-65"]),
            ("slh.keygen();", &["SLH-DSA-SHA2-128f"]),
            // Round 3, not the draft of the standard
            ("falcon512.verify(s, m, k);", &["Falcon-512"]),
            ("both.ml_kem768_x25519.encapsulate(p);", &[X_WING]),
            (
                "const h = ml_dsa65.prehash(sha512);",
                &["HashML-DSA-65-WITH-SHA-512"],
            ),
            ("ml_kem1024.keygen();", &[]),
            ("console.log(ml_kem768.lengths);", &[]),
            ("const a = `ml_kem768.keygen()`; // ml_kem768.keygen()", &[]),
        ],
        "\n",
    );
    for (name, parts) in [
        ("ml_kem768_p256", ["ML-KEM-768", "P-256"]),
        ("ml_kem1024_p384", ["ML-KEM-1024", "P-384"]),
        ("KitchenSink_ml_kem768_x25519", ["ML-KEM-768", "X25519"]),
        ("QSF_ml_kem768_p256", ["ML-KEM-768", "P-256"]),
        ("QSF_ml_kem1024_p384", ["ML-KEM-1024", "P-384"]),
    ] {
        has_both(
            Language::JavaScript,
            &format!("{start}both.{name}.keygen();\n"),
            parts,
        );
    }
}

#[test]
fn what_is_cut_or_hostile_ends() {
    let long = |start: &str, line: &str, times: usize| format!("{start}{}", line.repeat(times));
    for (language, text) in [
        (Language::C, "OQS_KEM_new(".to_string()),
        (
            Language::C,
            "x = OQS_KEM_new(OQS_KEM_alg_ml_kem_".to_string(),
        ),
        (Language::C, "oqs::KeyEncapsulation a{".to_string()),
        (
            Language::C,
            "PQCLEAN_ PQCLEAN_A_ PQCLEAN_A_crypto_kem_(".to_string(),
        ),
        (
            Language::Rust,
            "use pqcrypto_kyber::kyber512::*".to_string(),
        ),
        (Language::Rust, "use oqs; Algorithm::".to_string()),
        (
            Language::Java,
            "import org.bouncycastle.a; new ".to_string(),
        ),
        (
            Language::Go,
            "import \"github.com/open-quantum-safe/liboqs-go/oqs\"\n= oqs.Signature".to_string(),
        ),
        (Language::C, long("", "OQS_KEM_new((", 60_000)),
        (Language::C, long("", "NID_MLKEM768,", 60_000)),
        (Language::C, long("", "a = NID_MLKEM768;", 60_000)),
        (
            Language::C,
            long("", "OQS_KEM_new(OQS_KEM_alg_ml_kem_768 + ", 60_000),
        ),
        (Language::C, long("f(", "OQS_KEM_alg_ml_kem_768 ", 60_000)),
        (
            Language::Rust,
            long("use ml_kem::*;", "MlKem768::<", 60_000),
        ),
        (Language::Rust, long("use pqcrypto::a;", "keypair(", 60_000)),
        (Language::Rust, long("use oqs::a;", "use a{", 200_000)),
        (Language::Rust, long("use oqs::a;", "enum a{b,", 200_000)),
        (
            Language::Rust,
            long("use oqs::a;", "enum enum a{ #[a] ", 100_000),
        ),
        (Language::Rust, long("use oqs::a;", "a::", 200_000)),
        (Language::Rust, long("", "use oqs ", 60_000)),
        (
            Language::Rust,
            long("use oqs::kem::Kem;\n", "let a = Kem::new(a", 30_000),
        ),
        (
            Language::Java,
            long(
                "import org.bouncycastle.a;",
                "new KyberKEMGenerator(",
                40_000,
            ),
        ),
        (
            Language::Go,
            long(
                "import \"github.com/open-quantum-safe/liboqs-go/oqs\"\n",
                "= & * oqs.Signature{",
                40_000,
            ),
        ),
        (
            Language::Python,
            long("import oqs\n", "oqs.Signature(", 40_000),
        ),
    ] {
        let start = crate::worktime::used();
        let _ = finds(language, &text);
        assert!(
            (crate::worktime::used() - start).as_secs() < 20,
            "{}",
            &text[..40.min(text.len())]
        );
    }
}

/// A constant that stands in a file many times is read at every place, each
/// beside the calls that take it.
#[test]
fn the_same_constant_in_many_places() {
    let text = "OQS_KEM *a = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n\
                OQS_KEM *b = OQS_KEM_new(OQS_KEM_alg_ml_kem_512);\n\
                OQS_KEM *c = OQS_KEM_new(OQS_KEM_alg_ml_kem_768);\n\
                int d = f(OQS_KEM_alg_ml_kem_768);\n\
                EVP_PKEY_CTX_kem_set_params(x, NID_MLKEM768);\n\
                OQS_KEM_new(NID_MLKEM768);\n\
                #define OURS OQS_KEM_alg_ml_kem_1024\n\
                OQS_KEM_new(OURS);\n\
                OQS_KEM_new(OQS_KEM_alg_ml_kem_1024);\n\
                OQS_KEM_new(OQS_KEM_alg_own_kem);\n\
                OQS_KEM_new(OQS_KEM_alg_own_kem);\n";
    assert_eq!(
        finds(Language::C, text),
        [
            "ML-KEM-768@1",
            "ML-KEM-512@2",
            "ML-KEM-768@3",
            "ML-KEM-768@5",
            "ML-KEM-1024@8",
            "ML-KEM-1024@9",
            "Unknown (own_kem)@10",
            "Unknown (own_kem)@11",
        ]
    );
}

#[test]
fn every_name_in_the_tables_is_read() {
    postquantum::check_tables();
}

#[test]
fn a_constant_of_java_that_is_taken_in_alone() {
    let start = "import static java.security.spec.NamedParameterSpec.ML_KEM_1024;\n";
    assert_eq!(names(Language::Java, start), Vec::<String>::new());
    assert_eq!(
        names(
            Language::Java,
            &format!("{start}class A {{ void f() {{ g.initialize(ML_KEM_1024); }} }}")
        ),
        ["ML-KEM-1024"]
    );
}

#[test]
fn openssl_raw_keys_and_curves_read_only_the_algorithm_argument() {
    use super::silence_calls::includes;
    use super::tests::found;
    includes(
        "api.c",
        r#"void f(void) {
EVP_PKEY_new_raw_private_key_ex(ctx, "X25519", NULL, buf, n);
EVP_PKEY_new_raw_public_key_ex(ctx, "ED25519", NULL, buf, n);
EVP_PKEY_new_raw_public_key(EVP_PKEY_ED448, NULL, buf, n);
EVP_PKEY_new_raw_private_key(EVP_PKEY_X448, NULL, buf, n);
EVP_PKEY_new_mac_key(EVP_PKEY_HMAC, NULL, buf, n);
EC_KEY_new_by_curve_name_ex(ctx, NULL, NID_X9_62_prime256v1);
EC_GROUP_new_by_curve_name_ex(ctx, NULL, NID_X9_62_prime192v1);
}"#,
        &[
            "x25519@2",
            "Ed25519@3",
            "Ed448@4",
            "x448@5",
            "HMAC@6",
            "EC-P-256@7",
            "EC-P-192@8",
        ],
    );
    let got = found(
        "api.c",
        r#"void f(void){
my_EVP_PKEY_new_raw_private_key_ex(ctx,"ED25519",q,buf,n);
EVP_PKEY_new_raw_private_key_ex(ctx,name,"SHA1",buf,n);
EC_KEY_new_by_curve_name_ex(NID_X9_62_prime256v1, NULL, which);
EVP_PKEY_new_raw_public_key_ex(ctx,
"#,
    );
    assert!(
        got.iter().all(|s| s.contains("chosen at run time")),
        "{got:?}"
    );
}
