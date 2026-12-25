//! Algorithm arguments of Bouncy Castle operators. Java 1.87 API (pg,
//! pkix, prov) and bc-csharp release-2.6.2 (openpgp, cms, bcpg).
use super::*;

#[derive(Clone, Copy)]
enum Slot {
    Key,
    Hash,
    Symmetric,
    Cms,
    Agreement,
    Wrap,
    Pbe,
    Literal,
    Curve,
}

// A number or a constant in the next position can have another meaning.
fn parameters(receiver: &str, method: &str) -> &'static [(usize, Slot)] {
    use Slot::*;
    match (receiver, method) {
        (
            "JcaPGPContentSignerBuilder" | "BcPGPContentSignerBuilder" | "PgpSignatureGenerator",
            "new",
        ) => &[(0, Key), (1, Hash)],
        (
            "JcePGPDataEncryptorBuilder"
            | "BcPGPDataEncryptorBuilder"
            | "PgpEncryptedDataGenerator",
            "new",
        ) => &[(0, Symmetric)],
        ("JceCMSContentEncryptorBuilder", "new") => &[(0, Cms)],
        ("CmsEnvelopedDataGenerator", "Generate") => &[(1, Cms)],
        ("JceKeyAgreeRecipientInfoGenerator", "new") => &[(0, Agreement), (3, Wrap)],
        ("JceOpenSSLPKCS8EncryptorBuilder" | "JcePKCSPBEOutputEncryptorBuilder", "new") => {
            &[(0, Pbe)]
        }
        ("JcaPGPDigestCalculatorProviderBuilder" | "JcaDigestCalculatorProviderBuilder", "get")
        | ("TimeStampRequestGenerator", "generate") => &[(0, Hash)],
        ("ECNamedCurveTable", "getParameterSpec" | "getByName") => &[(0, Curve)],
        ("PKCS10CertificationRequest" | "JcePEMEncryptorBuilder", "new")
        | ("X509V3CertificateGenerator" | "X509V1CertificateGenerator", "setSignatureAlgorithm")
        | ("JcaSimpleSignerInfoGeneratorBuilder", "build")
        | (
            "DefaultSignatureAlgorithmIdentifierFinder" | "DefaultDigestAlgorithmIdentifierFinder",
            "find",
        ) => &[(0, Literal)],
        _ => &[],
    }
}

fn constant(slot: Slot, class: &str, member: &str) -> &'static [&'static str] {
    use Slot::*;
    match (slot, class, member) {
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "RSA_GENERAL" | "RSA_SIGN")
        | (Key, "PublicKeyAlgorithmTag", "RsaGeneral" | "RsaSign") => &["RSA"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "DSA")
        | (Key, "PublicKeyAlgorithmTag", "Dsa") => &["DSA"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "ECDSA") => &["ECDSA"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA1")
        | (Hash, "HashAlgorithmTag", "Sha1")
        | (Hash, "CertificateID", "HASH_SHA1") => &["SHA-1"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "MD5")
        | (Hash, "HashAlgorithmTag", "MD5") => &["MD5"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA256")
        | (Hash, "HashAlgorithmTag", "Sha256") => &["SHA-256"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA384")
        | (Hash, "HashAlgorithmTag", "Sha384") => &["SHA-384"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA512")
        | (Hash, "HashAlgorithmTag", "Sha512") => &["SHA-512"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "CAST5")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Cast5") => &["CAST5"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "TRIPLE_DES")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "TripleDes") => &["3DES"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "AES_128")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Aes128") => &["AES-128"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "AES_256")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Aes256") => &["AES-256"],
        (Cms, "CMSAlgorithm", "DES_EDE3_CBC")
        | (Cms, "CmsEnvelopedDataGenerator", "DesEde3Cbc") => &["DES-EDE3-CBC"],
        (Cms, "CMSAlgorithm", "RC2_CBC") => &["RC2-CBC"],
        (Cms, "CMSAlgorithm", "AES128_CBC") => &["AES-128-CBC"],
        (Cms, "CMSAlgorithm", "AES256_CBC") => &["AES-256-CBC"],
        (Agreement, "CMSAlgorithm", "ECDH_SHA1KDF") => &["ECDH", "SHA-1"],
        (Wrap, "CMSAlgorithm", "AES128_WRAP") => &["AES-128-WRAP"],
        (Wrap, "CMSAlgorithm", "AES192_WRAP") => &["AES-192-WRAP"],
        (Wrap, "CMSAlgorithm", "AES256_WRAP") => &["AES-256-WRAP"],
        (Pbe, "PKCS8Generator", "PBE_SHA1_RC4_40") => &["SHA-1", "RC4-40"],
        (Pbe, "PKCSObjectIdentifiers", "pbeWithSHAAnd40BitRC2_CBC") => &["SHA-1", "RC2-40-CBC"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "RIPEMD160")
        | (Hash, "HashAlgorithmTag", "RipeMD160") => &["RIPEMD-160"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "MD2")
        | (Hash, "HashAlgorithmTag", "MD2") => &["MD2"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA224")
        | (Hash, "HashAlgorithmTag", "Sha224") => &["SHA-224"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA3_256")
        | (Hash, "HashAlgorithmTag", "Sha3_256") => &["SHA3-256"],
        (Hash, "HashAlgorithmTags" | "PGPUtil" | "TSPAlgorithms", "SHA3_512")
        | (Hash, "HashAlgorithmTag", "Sha3_512") => &["SHA3-512"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "IDEA")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Idea") => &["IDEA"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "BLOWFISH")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Blowfish") => &["Blowfish"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "DES")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Des") => &["DES"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "AES_192")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Aes192") => &["AES-192"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "TWOFISH")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Twofish") => &["Twofish"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "CAMELLIA_128")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Camellia128") => &["Camellia-128"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "CAMELLIA_192")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Camellia192") => &["Camellia-192"],
        (Symmetric, "SymmetricKeyAlgorithmTags" | "PGPEncryptedData", "CAMELLIA_256")
        | (Symmetric, "SymmetricKeyAlgorithmTag", "Camellia256") => &["Camellia-256"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "RSA_ENCRYPT")
        | (Key, "PublicKeyAlgorithmTag", "RsaEncrypt") => &["RSA"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "ELGAMAL_ENCRYPT")
        | (Key, "PublicKeyAlgorithmTag", "ElGamalEncrypt") => &["ElGamal"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "ECDH")
        | (Key, "PublicKeyAlgorithmTag", "ECDH") => &["ECDH"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "EDDSA_LEGACY")
        | (Key, "PublicKeyAlgorithmTag", "EdDsa_Legacy") => &["Ed25519"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "Ed25519")
        | (Key, "PublicKeyAlgorithmTag", "Ed25519") => &["Ed25519"],
        (Key, "PublicKeyAlgorithmTags" | "PGPPublicKey", "Ed448")
        | (Key, "PublicKeyAlgorithmTag", "Ed448") => &["Ed448"],
        (Cms, "CMSAlgorithm", "AES128_GCM") => &["AES-128-GCM"],
        (Cms, "CMSAlgorithm", "AES128_CCM") => &["AES-128-CCM"],
        (Cms, "CmsEnvelopedDataGenerator" | "CmsEnvelopedGenerator", "Aes128Cbc") => {
            &["AES-128-CBC"]
        }
        (Cms, "CMSAlgorithm", "CAMELLIA128_CBC") => &["Camellia-128-CBC"],
        (Pbe, "PKCS8Generator", "AES_128_CBC") => &["AES-128-CBC"],
        (Cms, "CMSAlgorithm", "AES192_CBC") => &["AES-192-CBC"],
        (Cms, "CMSAlgorithm", "AES192_GCM") => &["AES-192-GCM"],
        (Cms, "CMSAlgorithm", "AES192_CCM") => &["AES-192-CCM"],
        (Cms, "CmsEnvelopedDataGenerator" | "CmsEnvelopedGenerator", "Aes192Cbc") => {
            &["AES-192-CBC"]
        }
        (Cms, "CMSAlgorithm", "CAMELLIA192_CBC") => &["Camellia-192-CBC"],
        (Pbe, "PKCS8Generator", "AES_192_CBC") => &["AES-192-CBC"],
        (Cms, "CMSAlgorithm", "AES256_GCM") => &["AES-256-GCM"],
        (Cms, "CMSAlgorithm", "AES256_CCM") => &["AES-256-CCM"],
        (Cms, "CmsEnvelopedDataGenerator" | "CmsEnvelopedGenerator", "Aes256Cbc") => {
            &["AES-256-CBC"]
        }
        (Cms, "CMSAlgorithm", "CAMELLIA256_CBC") => &["Camellia-256-CBC"],
        (Pbe, "PKCS8Generator", "AES_256_CBC") => &["AES-256-CBC"],
        (Cms, "CMSAlgorithm", "DES_CBC") => &["DES-CBC"],
        (Key, "PublicKeyAlgorithmTag", "ECDsa") => &["ECDSA"],
        (Cms, "CMSAlgorithm", "SEED_CBC") => &["SEED-CBC"],
        (Cms, "CmsEnvelopedGenerator", "DesEde3Cbc") => &["DES-EDE3-CBC"],
        (Cms, "CmsEnvelopedDataGenerator" | "CmsEnvelopedGenerator", "RC2Cbc") => &["RC2-CBC"],
        (Agreement, "CMSAlgorithm", "ECDH_SHA224KDF" | "ECCDH_SHA224KDF") => &["ECDH", "SHA-224"],
        (Agreement, "CMSAlgorithm", "ECDH_SHA256KDF" | "ECCDH_SHA256KDF") => &["ECDH", "SHA-256"],
        (Agreement, "CMSAlgorithm", "ECDH_SHA384KDF" | "ECCDH_SHA384KDF") => &["ECDH", "SHA-384"],
        (Agreement, "CMSAlgorithm", "ECDH_SHA512KDF" | "ECCDH_SHA512KDF") => &["ECDH", "SHA-512"],
        (Agreement, "CMSAlgorithm", "ECCDH_SHA1KDF") => &["ECDH", "SHA-1"],
        (Pbe, "PKCS8Generator", "DES3_CBC") => &["DES-EDE3-CBC"],
        (Pbe, "PKCS8Generator", "PBE_SHA1_RC4_128")
        | (Pbe, "PKCSObjectIdentifiers", "pbeWithSHAAnd128BitRC4") => &["SHA-1", "RC4"],
        (Pbe, "PKCS8Generator", "PBE_SHA1_3DES")
        | (Pbe, "PKCSObjectIdentifiers", "pbeWithSHAAnd3_KeyTripleDES_CBC") => {
            &["SHA-1", "DES-EDE3-CBC"]
        }
        (Pbe, "PKCSObjectIdentifiers", "pbeWithSHAAnd40BitRC4") => &["SHA-1", "RC4-40"],
        (Pbe, "PKCS8Generator", "PBE_SHA1_RC2_40") => &["SHA-1", "RC2-40-CBC"],
        _ => &[],
    }
}

fn namespace(path: &[&str]) -> bool {
    path.len() == 1
        || matches!(
            path,
            ["org", "bouncycastle" | "spongycastle", ..]
                | ["Org", "BouncyCastle" | "SpongyCastle", ..]
        )
}

impl<'a> Code<'a> {
    // Follow only immediate constructor chains. A method on another
    // object with the same name says nothing about its algorithm.
    fn castle_receiver(&self, at: usize) -> Option<&'a str> {
        let mut call = at;
        for _ in 0..4 {
            let end = self.before(self.joined(call)?)?;
            if !self.is_sign(end, ")") {
                return None;
            }
            let method = self.before(self.opens(end)?)?;
            let name = self.word(method)?;
            if matches!(name, "setProvider" | "build") {
                call = method;
                continue;
            }
            let (path, start) = self.path(method);
            if namespace(&path)
                && self.before(start).is_some_and(|n| self.is_word(n, "new"))
                && !self.own.contains(&self.folded(name))
            {
                return Some(name);
            }
            break;
        }
        None
    }

    pub(super) fn castle_operator(&mut self, at: usize, parts: &[&str], creates: bool) -> bool {
        let Some((&name, prefix)) = parts.split_last() else {
            return false;
        };
        let (class, method) = if creates && namespace(parts) {
            (name, "new")
        } else if matches!(name, "getParameterSpec" | "getByName") && namespace(prefix) {
            let Some(&receiver) = prefix.last() else {
                return false;
            };
            (receiver, name)
        } else if matches!(
            name,
            "build" | "get" | "find" | "generate" | "Generate" | "setSignatureAlgorithm"
        ) {
            let Some(receiver) = self.castle_receiver(at) else {
                return false;
            };
            (receiver, name)
        } else {
            return false;
        };
        let slots = parameters(class, method);
        if slots.is_empty() || self.own.contains(&self.folded(class)) {
            return false;
        }
        let args = self.arguments(at);
        for &(offset, slot) in slots {
            let Some(range) = args.get(offset) else {
                continue;
            };
            if range.is_empty() {
                continue;
            }
            let symbol = if creates {
                class.to_owned()
            } else {
                format!("{class}.{method}")
            };
            if matches!(slot, Slot::Literal | Slot::Curve) {
                if let Value::Name(value) = self.value(range.clone(), 0) {
                    if let Some(spec) = names::parse(&value)
                        .filter(|s| !matches!(slot, Slot::Curve) || s.curve.is_some())
                    {
                        self.add(at, spec, None, symbol, false);
                        continue;
                    }
                }
            } else {
                let (path, from) = self.path(range.end - 1);
                if let [.., owner, member] = path.as_slice() {
                    if from == range.start
                        && path
                            .split_last()
                            .is_some_and(|(_, prefix)| namespace(prefix))
                        && !self.own.contains(&self.folded(owner))
                    {
                        let mut known = false;
                        for label in constant(slot, owner, member) {
                            if let Some(mut spec) = names::parse(label) {
                                if *label == "RC2-CBC" {
                                    if let Some(Value::Number(bits @ 1..=1024)) =
                                        args.get(1).map(|arg| self.value(arg.clone(), 0))
                                    {
                                        spec = spec.bits(bits);
                                    }
                                }
                                self.add(at, spec, None, symbol.clone(), false);
                                known = true;
                            }
                        }
                        if known {
                            continue;
                        }
                    }
                }
            }
            self.settle(at, Outcome::AtRunTime, None, symbol);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every constant gives the algorithms that its name says.
    #[test]
    fn constants_name_what_they_stand_for() {
        use Slot::*;
        for (slot, class, member, wanted) in [
            (Hash, "HashAlgorithmTags", "RIPEMD160", "RIPEMD-160"),
            (Hash, "HashAlgorithmTag", "Sha224", "SHA-224"),
            (Hash, "PGPUtil", "SHA3_256", "SHA3-256"),
            (Symmetric, "SymmetricKeyAlgorithmTags", "IDEA", "IDEA"),
            (Symmetric, "PGPEncryptedData", "BLOWFISH", "Blowfish"),
            (Symmetric, "SymmetricKeyAlgorithmTags", "DES", "DES"),
            (Symmetric, "SymmetricKeyAlgorithmTag", "Aes192", "AES-192"),
            (Symmetric, "PGPEncryptedData", "TWOFISH", "Twofish"),
            (
                Symmetric,
                "PGPEncryptedData",
                "CAMELLIA_256",
                "CAMELLIA-256",
            ),
            (Key, "PGPPublicKey", "RSA_ENCRYPT", "RSA"),
            (Key, "PublicKeyAlgorithmTags", "ELGAMAL_ENCRYPT", "ElGamal"),
            (Key, "PublicKeyAlgorithmTags", "ECDH", "ECDH"),
            (Key, "PublicKeyAlgorithmTag", "ECDsa", "ECDSA"),
            (Key, "PublicKeyAlgorithmTags", "EDDSA_LEGACY", "Ed25519"),
            (Cms, "CMSAlgorithm", "AES256_GCM", "AES-256-GCM"),
            (Cms, "CMSAlgorithm", "AES192_CBC", "AES-192-CBC"),
            (Cms, "CMSAlgorithm", "AES128_CCM", "AES-128-CCM"),
            (Cms, "CMSAlgorithm", "DES_CBC", "DES-CBC"),
            (Cms, "CmsEnvelopedGenerator", "Aes256Cbc", "AES-256-CBC"),
            (Cms, "CmsEnvelopedDataGenerator", "RC2Cbc", "RC2-CBC"),
            (Agreement, "CMSAlgorithm", "ECDH_SHA256KDF", "ECDH, SHA-256"),
            (Agreement, "CMSAlgorithm", "ECCDH_SHA1KDF", "ECDH, SHA-1"),
            (Pbe, "PKCS8Generator", "AES_256_CBC", "AES-256-CBC"),
            (Pbe, "PKCS8Generator", "PBE_SHA1_3DES", "SHA-1, 3DES-CBC"),
            (
                Pbe,
                "PKCSObjectIdentifiers",
                "pbeWithSHAAnd128BitRC4",
                "SHA-1, RC4",
            ),
        ] {
            let names: Vec<String> = constant(slot, class, member)
                .iter()
                .filter_map(|label| names::parse(label))
                .map(|spec| spec.name())
                .collect();
            assert_eq!(names.join(", "), wanted, "{class}.{member}");
        }
    }
}
