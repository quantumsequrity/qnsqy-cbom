//! More calls of Go, in the form of the tables of [`super::calls`]: what
//! `golang.org/x/crypto` exports beside the calls that stand there.
//!
//! Source: the packages of `golang.org/x/crypto` 0.52, read on 22 December
//! 2026. `ed25519` there is the one of the standard library under another
//! name, and `sha3.NewLegacyKeccak256` is "the legacy hash used by Ethereum".
//! The modes are those of `crypto/cipher`, the signatures those of
//! `crypto/x509` (`x509.go`), both of Go 1.27.5.

use super::calls::Row;
use super::{Code, Outcome};
use crate::knowledge::names;
use crate::model::{Class, Function};

const HASH: Option<Function> = Some(Function::Digest);
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);
const TAG: Option<Function> = Some(Function::Tag);
const ANY: Option<Function> = None;

#[rustfmt::skip]
pub(super) const MORE: &[Row] = &[
    ("golang.org/x/crypto/ed25519.GenerateKey", "Ed25519", KEYGEN),
    ("golang.org/x/crypto/ed25519.NewKeyFromSeed", "Ed25519", KEYGEN),
    ("golang.org/x/crypto/ed25519.Sign", "Ed25519", SIGN),
    ("golang.org/x/crypto/ed25519.Verify", "Ed25519", VERIFY),
    ("golang.org/x/crypto/sha3.NewLegacyKeccak256", "Keccak-256", HASH),
    ("golang.org/x/crypto/sha3.NewLegacyKeccak512", "Keccak-512", HASH),
    ("golang.org/x/crypto/sha3.NewShake128", "SHAKE128", HASH),
    ("golang.org/x/crypto/sha3.NewShake256", "SHAKE256", HASH),
    ("golang.org/x/crypto/sha3.NewCShake128", "cSHAKE128", HASH),
    ("golang.org/x/crypto/sha3.NewCShake256", "cSHAKE256", HASH),
    ("golang.org/x/crypto/sha3.ShakeSum128", "SHAKE128", HASH),
    ("golang.org/x/crypto/sha3.ShakeSum256", "SHAKE256", HASH),
    ("golang.org/x/crypto/sha3.Sum224", "SHA3-224", HASH),
    ("golang.org/x/crypto/sha3.Sum384", "SHA3-384", HASH),
    ("golang.org/x/crypto/blake2b.New", "BLAKE2b", HASH),
    ("golang.org/x/crypto/blake2b.NewXOF", "BLAKE2Xb", HASH),
    ("golang.org/x/crypto/blake2s.New128", "BLAKE2s-128", HASH),
    ("golang.org/x/crypto/blake2s.NewXOF", "BLAKE2Xs", HASH),
    ("golang.org/x/crypto/chacha20.NewUnauthenticatedCipher", "ChaCha20", ANY),
    // Its key is a `*[32]byte`.
    ("golang.org/x/crypto/salsa20.XORKeyStream", "Salsa20-256", ANY),
    ("golang.org/x/crypto/poly1305.New", "Poly1305", TAG),
    ("golang.org/x/crypto/poly1305.Sum", "Poly1305", TAG),
    ("golang.org/x/crypto/poly1305.Verify", "Poly1305", TAG),
    ("golang.org/x/crypto/tea.NewCipherWithRounds", "TEA", ANY),
    // "The auth package is essentially a wrapper for HMAC-SHA-512 [...]
    // truncated to 32 bytes."
    ("golang.org/x/crypto/nacl/sign.GenerateKey", "Ed25519", KEYGEN),
    ("golang.org/x/crypto/nacl/sign.Sign", "Ed25519", SIGN),
    ("golang.org/x/crypto/nacl/sign.Open", "Ed25519", VERIFY),
    ("golang.org/x/crypto/nacl/auth.Sum", "HMAC-SHA-512", TAG),
    ("golang.org/x/crypto/nacl/auth.Verify", "HMAC-SHA-512", TAG),
    ("golang.org/x/crypto/nacl/box.SealAnonymous", "X25519", ENCRYPT),
    ("golang.org/x/crypto/nacl/box.OpenAnonymous", "X25519", DECRYPT),
    ("golang.org/x/crypto/nacl/box.SealAfterPrecomputation", "XSalsa20-Poly1305", ENCRYPT),
    ("golang.org/x/crypto/nacl/box.OpenAfterPrecomputation", "XSalsa20-Poly1305", DECRYPT),
];

/// The modes of `crypto/cipher`, which take a block cipher.
const MODES: &[(&str, &str, Option<Function>)] = &[
    ("NewCBCDecrypter", "CBC", DECRYPT),
    ("NewCBCEncrypter", "CBC", ENCRYPT),
    ("NewCFBDecrypter", "CFB", DECRYPT),
    ("NewCFBEncrypter", "CFB", ENCRYPT),
    ("NewCTR", "CTR", ANY),
    ("NewGCM", "GCM", ANY),
    ("NewGCMWithNonceSize", "GCM", ANY),
    ("NewGCMWithRandomNonce", "GCM", ANY),
    ("NewGCMWithTagSize", "GCM", ANY),
    ("NewOFB", "OFB", ANY),
];

/// The algorithms of signatures in certificates, `x509.SignatureAlgorithm`.
const OF_X509: &[(&str, &str)] = &[
    ("MD2WithRSA", "RSASSA-PKCS1-v1_5-MD2"),
    ("MD5WithRSA", "RSASSA-PKCS1-v1_5-MD5"),
    ("SHA1WithRSA", "RSASSA-PKCS1-v1_5-SHA-1"),
    ("SHA256WithRSA", "RSASSA-PKCS1-v1_5-SHA-256"),
    ("SHA384WithRSA", "RSASSA-PKCS1-v1_5-SHA-384"),
    ("SHA512WithRSA", "RSASSA-PKCS1-v1_5-SHA-512"),
    ("DSAWithSHA1", "DSA-SHA-1"),
    ("DSAWithSHA256", "DSA-SHA-256"),
    ("ECDSAWithSHA1", "ECDSA-SHA-1"),
    ("ECDSAWithSHA256", "ECDSA-SHA-256"),
    ("ECDSAWithSHA384", "ECDSA-SHA-384"),
    ("ECDSAWithSHA512", "ECDSA-SHA-512"),
    ("SHA256WithRSAPSS", "RSASSA-PSS-SHA-256"),
    ("SHA384WithRSAPSS", "RSASSA-PSS-SHA-384"),
    ("SHA512WithRSAPSS", "RSASSA-PSS-SHA-512"),
    ("PureEd25519", "Ed25519"),
    ("MLDSA44", "ML-DSA-44"),
    ("MLDSA65", "ML-DSA-65"),
    ("MLDSA87", "ML-DSA-87"),
];

/// How far back the brace of an interface is looked for, in tokens.
const MOST_IN_AN_INTERFACE: usize = 400;

impl Code<'_> {
    /// What no table can hold: the mode around a block cipher that a variable
    /// holds, and the signature that a certificate is to get.
    pub(super) fn more_of_go(&mut self) {
        let has = |name: &[u8]| crate::parse::pem::find(self.data, name).is_some();
        if !has(b"crypto/cipher") && !has(b"crypto/x509") {
            return;
        }
        if self.other_bracket.is_empty() {
            self.match_brackets();
            self.collect();
        }
        for at in 0..self.tokens.len() {
            if self.stopped {
                break;
            }
            let Some(word) = self.word(at) else { continue };
            if self.is_sign(at + 1, "(") {
                if let Some(mode) = MODES.iter().find(|(name, _, _)| *name == word) {
                    self.mode_of_go(at, *mode);
                }
            } else if let Some(row) = OF_X509.iter().find(|(name, _)| *name == word) {
                self.signature_of_go(at, *row);
            }
        }
        self.settle_steps();
    }

    /// Whether a name is one that the program gives to a method of its own:
    /// `func (t T) Sum(x []byte) int`, or `Sum(b []byte) []byte` in an
    /// interface. With `import . "crypto/sha1"` such a name is not the one of
    /// the package.
    pub(super) fn is_method_of_go(&self, at: usize) -> bool {
        let of_a_type = self
            .before(at)
            .filter(|before| self.is_sign(*before, ")"))
            .and_then(|close| self.opens(close))
            .and_then(|open| self.before(open))
            .is_some_and(|word| self.is_word(word, "func"));
        // Only methods and types stand between the braces of an interface, and
        // a name in brackets there belongs to the types of a method.
        let mut place = at;
        let around = std::iter::from_fn(|| {
            place = self.before(place)?;
            if let Some(open) = self.opens(place) {
                place = open;
            }
            Some(place)
        })
        .take(MOST_IN_AN_INTERFACE)
        .find(|place| {
            ["{", "(", "["]
                .iter()
                .any(|sign| self.is_sign(*place, sign))
                && self.closes(*place).is_some_and(|close| close > at)
        });
        let in_an_interface = around.is_some_and(|open| {
            self.is_sign(open, "{")
                && self
                    .before(open)
                    .is_some_and(|word| self.is_word(word, "interface"))
        });
        of_a_type || in_an_interface
    }

    /// Whether a name stands behind the name of a package of Go.
    fn is_in_package(&self, at: usize, package: &str) -> bool {
        let (parts, _) = self.path(at);
        match parts.as_slice() {
            [name, _] => self.imports.get(*name).is_some_and(|path| path == package),
            // `import . "crypto/cipher"`
            [_] => self.imports.contains_key(&format!(".{package}")),
            _ => false,
        }
    }

    /// `cipher.NewGCM(block)` behind `block, err := aes.NewCipher(key)`.
    fn mode_of_go(&mut self, at: usize, (call, mode, function): (&str, &str, Option<Function>)) {
        if !self.is_in_package(at, "crypto/cipher") || self.is_method_of_go(at) {
            return;
        }
        let Some(part) = self.arguments(at).first().cloned() else {
            return;
        };
        let cipher = match self.word(part.start).filter(|_| part.len() == 1) {
            Some(name) => self.algorithm_of_variable(name, at),
            None => None,
        };
        // A caller, a field of an object or one of two values says which
        // cipher it is.
        let Some(cipher) = cipher else {
            self.settle(at, Outcome::AtRunTime, function, format!("cipher.{call}"));
            return;
        };
        // A cipher without a name here is said where it is made.
        let spec = names::parse(&cipher)
            .filter(|spec| spec.class() == Class::Symmetric && spec.mode.is_none())
            .and_then(|spec| names::parse(&format!("{}-{mode}", spec.name())));
        if let Some(spec) = spec {
            self.add(at, spec, function, format!("cipher.{call}"), false);
        }
    }

    /// `x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}`. A comparison
    /// is not a use.
    fn signature_of_go(&mut self, at: usize, (name, algorithm): (&str, &str)) {
        let (_, start) = self.path(at);
        let given = start.checked_sub(2).is_some_and(|field| {
            self.is_word(field, "SignatureAlgorithm")
                && (self.is_sign(field + 1, ":") || self.is_sign(field + 1, "="))
        });
        if !given || !self.is_in_package(at, "crypto/x509") {
            return;
        }
        if let Some(spec) = names::parse(algorithm) {
            self.add(at, spec, SIGN, format!("x509.{name}"), false);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::found;
    use crate::knowledge::names;

    #[test]
    fn a_file_with_the_package_crypto_alone_and_the_other_packages() {
        let text = "package a\n\nimport \"crypto\"\n\nfunc f() { h := crypto.SHA1.New() }\n";
        assert_eq!(found("a.go", text), ["SHA-1@5"]);
        let text = "package a\n\nimport (\n\t\"golang.org/x/crypto/ed25519\"\n\t\"golang.org/x/crypto/sha3\"\n)\n\nfunc f() {\n\tp, k, _ := ed25519.GenerateKey(nil)\n\th := sha3.NewLegacyKeccak256()\n}\n";
        let all = found("a.go", text);
        assert_eq!(all.len(), 2, "{all:?}");
        assert!(
            all[0] == "Ed25519@9" && all[1].contains("Keccak-256"),
            "{all:?}"
        );
        let text =
            "package a\n\nimport \"example.org/crypto\"\n\nfunc f() { h := crypto.SHA1.New() }\n";
        assert!(found("a.go", text).is_empty(), "{:?}", found("a.go", text));
    }

    #[test]
    fn the_hash_of_oaep_is_the_one_of_the_call() {
        let text = "package a\n\nimport (\n\t\"crypto/rsa\"\n\t\"crypto/sha512\"\n)\n\nfunc f() {\n\tc, _ := rsa.EncryptOAEP(sha512.New(), r, k, m, nil)\n\td, _ := rsa.DecryptOAEP(h, r, k, c, nil)\n}\n";
        let all = found("a.go", text);
        assert!(all.contains(&"RSA-OAEP-SHA-512@9".to_string()), "{all:?}");
        assert!(
            !all.iter().any(|one| one.starts_with("RSA-OAEP-SHA-1@")),
            "{all:?}"
        );
    }

    #[test]
    fn modes_around_a_block_cipher_of_go() {
        let text = "package a\n\nimport (\n\t\"crypto/aes\"\n\t\"crypto/cipher\"\n\t\"crypto/des\"\n\tother \"example.com/cipher\"\n)\n\n\
            func one(k, iv []byte) {\n\tblock, err := aes.NewCipher(k)\n\tcipher.NewCBCEncrypter(block, iv)\n\tcipher.NewGCM(block)\n\tother.NewCTR(block)\n}\n\n\
            func two(block cipher.Block, iv []byte) {\n\tcipher.NewCTR(block, iv)\n}\n\n\
            func three(k, iv []byte, old bool) {\n\tblock, _ := aes.NewCipher(k)\n\tif old {\n\t\tblock, _ = des.NewCipher(k)\n\t}\n\tcipher.NewOFB(block, iv)\n}\n\n\
            func four(k, iv []byte) {\n\tblock, _ := des.NewTripleDESCipher(k)\n\tcipher.NewCFBDecrypter(block, iv)\n}\n";
        assert_eq!(
            found("a.go", text),
            [
                "3DES-CFB@31",
                "3DES@30",
                "AES-CBC@12",
                "AES-GCM@13",
                "AES@11",
                "AES@22",
                "DES@24",
                "Unknown (chosen at run time)@18",
                "Unknown (chosen at run time)@26",
            ]
        );
    }

    #[test]
    fn a_cipher_of_go_that_is_not_known_is_said_to_be_open() {
        for (body, want) in [
            // A field, and what a function of the program gives.
            (
                "cipher.NewGCM(c.block)",
                vec!["Unknown (chosen at run time)@7"],
            ),
            (
                "cipher.NewGCM(ours(k))",
                vec!["Unknown (chosen at run time)@7"],
            ),
            // The second value of a list is not the first one.
            (
                "a, b := aes.NewCipher(k), des.NewCipher(k); cipher.NewGCM(b)",
                vec!["AES@7", "DES@7", "Unknown (chosen at run time)@7"],
            ),
            (
                "m[k], b = aes.NewCipher(k), des.NewCipher(k); cipher.NewGCM(b)",
                vec!["AES@7", "DES@7", "Unknown (chosen at run time)@7"],
            ),
            // A later list gives a variable another value.
            (
                "b, _ := aes.NewCipher(k); x, b := one(), two(); cipher.NewGCM(b)",
                vec!["AES@7", "Unknown (chosen at run time)@7"],
            ),
            (
                "if b, err := aes.NewCipher(k); err == nil { cipher.NewGCM(b) }",
                vec!["AES-GCM@7", "AES@7"],
            ),
        ] {
            let text = format!(
                "package a\n\nimport (\n\t\"crypto/aes\"; \"crypto/cipher\"; \"crypto/des\"\n)\nfunc f(k []byte) {{\n{body}\n}}\n"
            );
            assert_eq!(found("a.go", &text), want, "{body}");
        }
    }

    #[test]
    fn signatures_that_a_certificate_of_go_is_to_get() {
        let text = "package a\n\nimport \"crypto/x509\"\n\nvar a = x509.Certificate{SignatureAlgorithm: x509.SHA1WithRSA}\n\n\
            func f(c *x509.Certificate) bool {\n\tc.SignatureAlgorithm = x509.SHA256WithRSAPSS\n\tif c.SignatureAlgorithm == x509.MD5WithRSA {\n\t\treturn false\n\t}\n\
            \tswitch c.SignatureAlgorithm {\n\tcase x509.ECDSAWithSHA1:\n\t}\n\treturn true\n}\n";
        assert_eq!(
            found("a.go", text),
            ["RSA-PKCS1-1.5-SHA-1@5", "RSA-PSS-SHA-256@8"]
        );
        for (_, algorithm) in super::OF_X509 {
            assert!(names::parse(algorithm).is_some(), "{algorithm}");
        }
    }
}
