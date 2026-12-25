//! More classes of Bouncy Castle, beside the table in [`super::classes`]: the
//! modes for the ciphers of Ukraine and Russia, stream ciphers, MACs, key
//! derivations and key transport.
//!
//! The names and what each class does are from the comments in its source,
//! the folders below
//! <https://github.com/bcgit/bc-java/tree/main/core/src/main/java/org/bouncycastle/crypto>.
//! A class whose algorithm is only settled by its key (`XDHBasicAgreement`:
//! X25519 or X448) is not in the table.

use super::classes::Is;

use Is::{Around, Hash, One, Sized as Size, Stealing};

pub(super) const MORE: &[(&str, Is)] = &[
    // digests
    ("AsconHash256", One("Ascon-Hash256")),
    ("CSHAKEDigest", Size("cSHAKE")),
    ("ParallelHash", Size("ParallelHash")),
    ("TupleHash", Size("TupleHash")),
    // engines
    ("ARIAWrapEngine", One("ARIA-KW")),
    ("ARIAWrapPadEngine", One("ARIA-KWP")),
    ("AsconAEAD128", One("Ascon-AEAD128")),
    ("AsconEngine", One("Ascon")),
    ("CryptoProWrapEngine", One("GOST 28147-89")),
    ("GOST28147WrapEngine", One("GOST 28147-89")),
    // Kalyna
    ("DSTU7624Engine", One("DSTU 7624")),
    ("DSTU7624WrapEngine", One("DSTU 7624")),
    ("Grain128AEADEngine", One("Grain-128AEAD")),
    ("ISAPEngine", One("ISAP")),
    ("RSACoreEngine", One("RSA")),
    // C# only
    ("AesEngine_X86", One("AES")),
    ("AesX86Engine", One("AES")),
    ("NaccacheSternEngine", One("Naccache-Stern")),
    ("RFC3211WrapEngine", Around("{}")),
    ("VMPCKSA3Engine", One("VMPC")),
    ("XChaCha20Engine", One("XChaCha20")),
    // Serpent with the order of its bytes turned around
    ("TnepresEngine", One("Tnepres")),
    ("SM9Engine", One("SM9")),
    ("Zuc128Engine", One("ZUC-128")),
    ("Zuc256Engine", One("ZUC-256")),
    // modes
    ("G3413CBCBlockCipher", Around("{}-CBC")),
    ("G3413CFBBlockCipher", Around("{}-CFB")),
    ("G3413CTRBlockCipher", Around("{}-CTR")),
    ("G3413OFBBlockCipher", Around("{}-OFB")),
    ("GCFBBlockCipher", Around("{}-CFB")),
    ("KCCMBlockCipher", Around("{}-CCM")),
    ("KCTRBlockCipher", Around("{}-CTR")),
    ("KGCMBlockCipher", Around("{}-GCM")),
    ("KXTSBlockCipher", Around("{}-XTS")),
    ("OldCTSBlockCipher", Stealing),
    // macs
    ("Blake3Mac", One("BLAKE3")),
    ("BlockCipherMac", Around("{}-CBC-MAC")),
    ("DSTU7564Mac", One("DSTU 7564 MAC")),
    ("DSTU7624Mac", One("DSTU 7624 MAC")),
    // The cipher in it is in its GCM mode already.
    ("KGMac", Around("{}")),
    ("SkeinMac", One("Skein-MAC")),
    ("VMPCMac", One("VMPC-MAC")),
    ("Zuc128Mac", One("ZUC-128 MAC")),
    ("Zuc256Mac", One("ZUC-256 MAC")),
    // generators
    ("KDF1BytesGenerator", Hash("KDF1-{}", "")),
    ("KDF2BytesGenerator", Hash("KDF2-{}", "")),
    ("KDFCounterBytesGenerator", One("KDF of SP 800-108")),
    (
        "KDFDoublePipelineIterationBytesGenerator",
        One("KDF of SP 800-108"),
    ),
    ("KDFFeedbackBytesGenerator", One("KDF of SP 800-108")),
    ("OneStepKDFBytesGenerator", One("KDF of SP 800-56C")),
    ("CramerShoupKeyPairGenerator", One("Cramer-Shoup")),
    ("DSTU4145KeyPairGenerator", One("DSTU 4145")),
    ("ECCSIKeyPairGenerator", One("ECCSI")),
    ("NaccacheSternKeyPairGenerator", One("Naccache-Stern")),
    ("SM2KeyPairGenerator", One("SM2")),
    ("LMSKeyPairGenerator", One("LMS")),
    ("HSSKeyPairGenerator", One("HSS")),
    ("XMSSKeyPairGenerator", One("XMSS")),
    ("XMSSMTKeyPairGenerator", One("XMSSMT")),
    ("BLSKeyPairGenerator", One("BLS")),
    ("SM9EncMasterKeyPairGenerator", One("SM9")),
    ("SM9SigMasterKeyPairGenerator", One("SM9")),
    // agreement and kems
    ("DHUnifiedAgreement", One("DH")),
    ("ECDHCStagedAgreement", One("ECDH")),
    ("ECDHCUnifiedAgreement", One("ECDH")),
    ("ECMQVRawAgreement", One("ECMQV")),
    ("SM2KeyExchange", One("SM2")),
    ("SM9KeyExchange", One("SM9")),
    ("SM9KEMGenerator", One("SM9")),
    ("SM9KEMExtractor", One("SM9")),
    // RFC 7836, section 4.3
    ("ECVKOAgreement", One("VKO GOST R 34.10")),
    // C# only
    ("ECDHWithKdfBasicAgreement", One("ECDH")),
    ("ECDHCWithKdfBasicAgreement", One("ECDH")),
    ("ECMqvWithKdfBasicAgreement", One("ECMQV")),
    ("ECIESKEMGenerator", One("ECIES")),
    ("ECIESKEMExtractor", One("ECIES")),
    ("RSAKEMGenerator", One("RSA")),
    ("RSAKEMExtractor", One("RSA")),
    // signers
    ("ECCSISigner", One("ECCSI")),
    ("BLSSigner", One("BLS")),
    ("SM9Signer", One("SM9")),
];

#[cfg(test)]
mod tests {
    use super::super::classes::class;
    use super::super::tests::found;
    use super::*;
    use crate::knowledge::names;

    #[test]
    fn each_class_stands_in_one_table_and_is_read_or_said_to_be_unknown() {
        let mut unknown = Vec::new();
        for (name, is) in MORE {
            let (known, _) = class(name).unwrap();
            assert_eq!(known, *name, "stands in both tables");
            assert_eq!(MORE.iter().filter(|(n, _)| n == name).count(), 1, "{name}");
            let whole = match is {
                One(algorithm) => (*algorithm).to_string(),
                Size(name) => format!("{name}128"),
                Around(pattern) => pattern.replace("{}", "AES"),
                Hash(pattern, _) => pattern.replace("{}", "SHA-1"),
                Stealing | Is::Buffer | Is::Block | Is::Segment | Is::Rounds(..) => continue,
            };
            if names::parse(&whole).is_none_or(|spec| spec.family == crate::model::Family::Unknown)
                && !unknown.contains(&whole)
            {
                unknown.push(whole);
            }
        }
        assert_eq!(
            unknown,
            [
                "Ascon-Hash256",
                "cSHAKE128",
                "ParallelHash128",
                "TupleHash128",
                "Ascon-AEAD128",
                "Ascon",
                "DSTU 7624",
                "Grain-128AEAD",
                "ISAP",
                "Naccache-Stern",
                "VMPC",
                "Tnepres",
                "SM9",
                "ZUC-128",
                "ZUC-256",
                "AES-CBC-MAC",
                "DSTU 7564 MAC",
                "DSTU 7624 MAC",
                "Skein-MAC",
                "VMPC-MAC",
                "ZUC-128 MAC",
                "ZUC-256 MAC",
                "KDF1-SHA-1",
                "KDF2-SHA-1",
                "KDF of SP 800-108",
                "KDF of SP 800-56C",
                "Cramer-Shoup",
                "DSTU 4145",
                "ECCSI",
                "BLS",
                "ECMQV",
                "VKO GOST R 34.10",
            ]
        );
    }

    #[test]
    fn classes_in_a_program() {
        let of = |body: &str| {
            found(
                "A.java",
                &format!(
                    "import org.bouncycastle.crypto.*;\nclass A {{ void f() {{\n{body}\n}} }}\n"
                ),
            )
        };
        let mut wrong = Vec::new();
        for (body, want) in [
            (
                "c = new G3413CFBBlockCipher(new GOST3412_2015Engine(), 128);",
                vec!["Kuznyechik-CFB@3"],
            ),
            (
                "c = new KCCMBlockCipher(new AESEngine(), 1);",
                vec!["AES-CCM@3"],
            ),
            (
                "e = new DSTU7624Engine(128); m = new KGMac(new KGCMBlockCipher(e), 128);",
                // The engine has a variable of its own: it is named too.
                vec!["Unknown (DSTU 7624)@3", "Unknown (DSTU 7624-GCM)@3"],
            ),
            ("m = new Blake3Mac(new Blake3Digest());", vec!["BLAKE3@3"]),
            (
                "k = new RSAKEMGenerator(32, new KDF2BytesGenerator(new SHA1Digest()), r);",
                vec!["RSA@3", "Unknown (KDF2-SHA-1)@3"],
            ),
            // The number of rounds is an argument, and 20 without one.
            ("e = new ChaChaEngine();", vec!["ChaCha20@3"]),
            ("e = new ChaChaEngine(20);", vec!["ChaCha20@3"]),
            ("e = new ChaChaEngine(12);", vec!["Unknown (ChaCha12)@3"]),
            (
                "e = new ChaChaEngine(rounds);",
                vec!["Unknown (ChaCha, number of rounds not known)@3"],
            ),
            ("e = new Salsa20Engine();", vec!["Salsa20@3"]),
            ("e = new Salsa20Engine(12);", vec!["Unknown (Salsa20/12)@3"]),
            // Nothing says which of the two curves.
            ("a = new XDHBasicAgreement();", vec![]),
            // The name of a class alone makes nothing.
            ("KGCMBlockCipher c; // new Zuc256Mac(16)", vec![]),
        ] {
            let got = of(body);
            if got != want {
                wrong.push(format!("{body}\n  want {want:?}\n  got  {got:?}"));
            }
        }
        // The same names in a program that has nothing of the library.
        let other = found(
            "B.java",
            "class B { void f() { a = new BlockCipherMac(c); b = new SkeinMac(256); } }\n",
        );
        if !other.is_empty() {
            wrong.push(format!("without the library: {other:?}"));
        }
        assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    }
}
