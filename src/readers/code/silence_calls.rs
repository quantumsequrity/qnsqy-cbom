//! Calls in small programs, including names that belong to the program.

use super::tests::found;

pub(super) fn includes(file: &str, code: &str, want: &[&str]) {
    let got = found(file, code);
    for name in want {
        assert!(
            got.iter().any(|item| item == name),
            "{file}: missing {name}, got {got:?}"
        );
    }
}

#[test]
fn castle_signers_and_encryption_take_different_kinds_of_arguments() {
    includes(
        "A.java",
        r#"import org.bouncycastle.openpgp.operator.jcajce.*;
class A { void f() {
new JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.RSA_GENERAL, HashAlgorithmTags.SHA1);
new JceCMSContentEncryptorBuilder(CMSAlgorithm.DES_EDE3_CBC);
new DefaultSignatureAlgorithmIdentifierFinder().find("SHA1withRSA");
new JcePEMEncryptorBuilder("DES-EDE3-CBC");
new TimeStampRequestGenerator().generate(TSPAlgorithms.MD5, d);
} }"#,
        &[
            "RSA@3",
            "SHA-1@3",
            "3DES-CBC@4",
            "RSA-PKCS1-1.5-SHA-1@5",
            "3DES-CBC@6",
            "MD5@7",
        ],
    );
    includes("A.cs", "using Org.BouncyCastle.Bcpg;\nclass A { void F() { new PgpSignatureGenerator(PublicKeyAlgorithmTag.RsaGeneral, HashAlgorithmTag.Sha1); } }", &["RSA@2","SHA-1@2"]);
}

#[test]
fn castle_builders_require_the_right_receiver_and_constant_type() {
    includes(
        "A.java",
        r#"import org.bouncycastle.cms.*;
class A { void f() {
new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.PBE_SHA1_RC4_40);
new JceCMSContentEncryptorBuilder(CMSAlgorithm.RC2_CBC, 40);
new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1);
new JcaSimpleSignerInfoGeneratorBuilder().setProvider("BC").build("SHA1withRSA", k, c);
ECNamedCurveTable.getParameterSpec("prime192v1");
} }"#,
        &[
            "SHA-1@3",
            "RC4-40@3",
            "RC2-40-CBC@4",
            "SHA-1@5",
            "RSA-PKCS1-1.5-SHA-1@6",
            "EC-P-192@7",
        ],
    );
    let got = found(
        "A.java",
        r#"import org.bouncycastle.cms.*;
class A { void f() {
new Other().find("SHA1withRSA");
new JcePGPDataEncryptorBuilder(Other.CAST5);
new JcaPGPContentSignerBuilder(HashAlgorithmTags.SHA1, Other.MD5);
new JceCMSContentEncryptorBuilder(
"#,
    );
    assert!(
        got.iter().all(|s| s.contains("chosen at run time")),
        "{got:?}"
    );
    assert!(found(
        "A.java",
        r#"// org.bouncycastle
class A { void f() {new JcePEMEncryptorBuilder("DES-EDE3-CBC");} }"#
    )
    .is_empty());
}
