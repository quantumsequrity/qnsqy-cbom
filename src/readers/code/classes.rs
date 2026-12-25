//! The classes of Bouncy Castle, in Java and in C#. They are put into each
//! other, and only the whole says the algorithm:
//! `new CBCBlockCipher(new DESEngine())`.
//!
//! The names and their meaning are from the public class documentation, the
//! packages below `org.bouncycastle.crypto`:
//! <https://downloads.bouncycastle.org/java/docs/bcprov-jdk18on-javadoc/>,
//! and for C# from the same folders of
//! <https://github.com/bcgit/bc-csharp/tree/master/crypto/src/crypto>. The two
//! differ in small and capital letters only (`SHA1Digest`, `Sha1Digest`), so
//! these count as the same. Android programs carry the library under the name
//! Spongy Castle.

use std::collections::HashMap;
use std::ops::Range;

use super::split::Kind;
use super::{functions_of, meanings, postquantum, Code, Language, Outcome, Value};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Class, Family, Function, Mode, Primitive};

/// What a class stands for.
#[derive(Clone, Copy)]
pub(super) enum Is {
    /// One algorithm
    One(&'static str),
    /// An algorithm whose size is the first argument: `new SHA3Digest(512)`
    Sized(&'static str),
    /// A stream cipher whose number of rounds is the first argument: its name
    /// with the number, and its name without an argument, which has 20
    Rounds(&'static str, &'static str),
    /// A pattern around what the first argument stands for: `HMAC-{}`. `{2}`
    /// is the second argument.
    Around(&'static str),
    /// A pattern around a hash function, and the one that is used where none
    /// is given
    Hash(&'static str, &'static str),
    /// What the first argument stands for. A block cipher without a mode
    /// encrypts each block by itself.
    Buffer,
    /// The same with ciphertext stealing: a form of CBC, or of ECB
    Stealing,
    /// CFB around the first argument, with a segment of as many bits as the
    /// second one says: "the block size (in bits) used for the CFB mode"
    Segment,
    /// Rijndael, which is AES where its block has 128 bits: the first
    /// argument, or none
    Block,
}

use Is::{Around, Block, Buffer, Hash, One, Rounds, Segment, Sized as Size, Stealing};

const CLASSES: &[(&str, Is)] = &[
    // org.bouncycastle.crypto.digests
    ("MD2Digest", One("MD2")),
    ("MD4Digest", One("MD4")),
    ("MD5Digest", One("MD5")),
    ("SHA1Digest", One("SHA-1")),
    ("SHA224Digest", One("SHA-224")),
    ("SHA256Digest", One("SHA-256")),
    ("SHA384Digest", One("SHA-384")),
    ("SHA512Digest", One("SHA-512")),
    ("SHA512tDigest", Size("SHA-512/")),
    ("SHA3Digest", Size("SHA3-")),
    ("SHAKEDigest", Size("SHAKE")),
    ("KeccakDigest", Size("Keccak-")),
    ("RIPEMD128Digest", One("RIPEMD-128")),
    ("RIPEMD160Digest", One("RIPEMD-160")),
    ("RIPEMD256Digest", One("RIPEMD-256")),
    ("RIPEMD320Digest", One("RIPEMD-320")),
    ("TigerDigest", One("Tiger")),
    ("WhirlpoolDigest", One("Whirlpool")),
    ("SM3Digest", One("SM3")),
    ("GOST3411Digest", One("GOST R 34.11-94")),
    ("GOST3411_2012_256Digest", One("Streebog-256")),
    ("GOST3411_2012_512Digest", One("Streebog-512")),
    ("Blake2bDigest", One("BLAKE2b")),
    ("Blake2sDigest", One("BLAKE2s")),
    ("Blake3Digest", One("BLAKE3")),
    ("SkeinDigest", One("Skein")),
    ("DSTU7564Digest", One("DSTU 7564")),
    // org.bouncycastle.crypto.engines
    ("AESEngine", One("AES")),
    ("AESFastEngine", One("AES")),
    ("AESLightEngine", One("AES")),
    ("RijndaelEngine", Block),
    ("AESWrapEngine", One("AES-KW")),
    ("AESWrapPadEngine", One("AES-KWP")),
    ("RFC3394WrapEngine", Around("{}-KW")),
    ("RFC5649WrapEngine", Around("{}-KWP")),
    ("DESEngine", One("DES")),
    ("DESedeEngine", One("3DES")),
    ("DESedeWrapEngine", One("3DES")),
    ("BlowfishEngine", One("Blowfish")),
    ("TwofishEngine", One("Twofish")),
    ("SerpentEngine", One("Serpent")),
    ("CAST5Engine", One("CAST5")),
    ("CAST6Engine", One("CAST6")),
    ("IDEAEngine", One("IDEA")),
    ("RC2Engine", One("RC2")),
    ("RC2WrapEngine", One("RC2")),
    ("RC4Engine", One("RC4")),
    ("RC532Engine", One("RC5")),
    ("RC564Engine", One("RC5")),
    ("RC6Engine", One("RC6")),
    ("SEEDEngine", One("SEED")),
    ("SEEDWrapEngine", One("SEED")),
    ("ARIAEngine", One("ARIA")),
    ("CamelliaEngine", One("Camellia")),
    ("CamelliaLightEngine", One("Camellia")),
    ("CamelliaWrapEngine", One("Camellia")),
    ("SkipjackEngine", One("Skipjack")),
    ("TEAEngine", One("TEA")),
    ("XTEAEngine", One("XTEA")),
    ("NoekeonEngine", One("Noekeon")),
    ("GOST28147Engine", One("GOST28147")),
    ("GOST3412_2015Engine", One("Kuznyechik")),
    ("SM4Engine", One("SM4")),
    ("LEAEngine", One("LEA")),
    ("ThreefishEngine", One("Threefish")),
    ("Shacal2Engine", One("SHACAL-2")),
    ("Salsa20Engine", Rounds("Salsa20/", "Salsa20")),
    ("XSalsa20Engine", One("XSalsa20")),
    // "ChaChaEngine(int rounds)", and 20 without one
    ("ChaChaEngine", Rounds("ChaCha", "ChaCha20")),
    ("ChaCha7539Engine", One("ChaCha20")),
    ("HC128Engine", One("HC-128")),
    ("HC256Engine", One("HC-256")),
    ("ISAACEngine", One("ISAAC")),
    ("VMPCEngine", One("VMPC")),
    ("Grainv1Engine", One("Grain")),
    ("Grain128Engine", One("Grain")),
    ("RSAEngine", One("RSA")),
    ("RSABlindedEngine", One("RSA")),
    ("RSABlindingEngine", One("RSA")),
    ("ElGamalEngine", One("ElGamal")),
    ("SM2Engine", One("SM2")),
    ("IESEngine", One("IES")),
    // org.bouncycastle.crypto.modes
    ("CBCBlockCipher", Around("{}-CBC")),
    ("CFBBlockCipher", Segment),
    ("OFBBlockCipher", Around("{}-OFB")),
    ("SICBlockCipher", Around("{}-CTR")),
    ("ECBBlockCipher", Around("{}-ECB")),
    ("GCMBlockCipher", Around("{}-GCM")),
    ("GCMSIVBlockCipher", Around("{}-GCM-SIV")),
    ("CCMBlockCipher", Around("{}-CCM")),
    ("EAXBlockCipher", Around("{}-EAX")),
    ("OCBBlockCipher", Around("{}-OCB")),
    ("OpenPGPCFBBlockCipher", Around("{}-CFB")),
    ("PGPCFBBlockCipher", Around("{}-CFB")),
    // Its `getAlgorithmName()` ends with "/GCTR": the key stream is a counter
    // that is encrypted, not the last block.
    ("GOFBBlockCipher", Around("{}-CTR")),
    ("CTSBlockCipher", Stealing),
    ("NISTCTSBlockCipher", Around("{2}-CTS")),
    ("ChaCha20Poly1305", One("ChaCha20-Poly1305")),
    ("XChaCha20Poly1305", One("XChaCha20-Poly1305")),
    // org.bouncycastle.crypto and org.bouncycastle.crypto.paddings
    ("BufferedBlockCipher", Buffer),
    ("DefaultBufferedBlockCipher", Buffer),
    ("PaddedBufferedBlockCipher", Buffer),
    ("BufferedAsymmetricBlockCipher", Around("{}")),
    ("BufferedStreamCipher", Around("{}")),
    ("BufferedAeadBlockCipher", Around("{}")),
    // org.bouncycastle.crypto.macs
    ("HMac", Around("HMAC-{}")),
    ("OldHMac", Around("HMAC-{}")),
    ("CMac", Around("{}-CMAC")),
    ("CMacWithIV", Around("{}-CMAC")),
    ("CBCBlockCipherMac", Around("{}-CBC-MAC")),
    ("CFBBlockCipherMac", Around("{}-CFB-MAC")),
    (
        "ISO9797Alg3Mac",
        One("MAC with DES and a key of double length (ANSI X9.19)"),
    ),
    ("GMac", Around("{}")),
    ("KMAC", Size("KMAC")),
    ("Poly1305", One("Poly1305")),
    ("SipHash", One("SipHash")),
    ("SipHash128", One("SipHash")),
    ("GOST28147Mac", One("GOST 28147-89 MAC")),
    // org.bouncycastle.crypto.encodings: "OAEP padding as defined in PKCS 1
    // V2.0". The constructor without a hash calls the one with a hash and
    // gives it `DigestFactory.createSHA1()`.
    ("PKCS1Encoding", Around("{}-PKCS1-1.5")),
    ("OAEPEncoding", Around("{}-OAEP-{2=SHA-1}")),
    ("ISO9796d1Encoding", Around("{}")),
    // org.bouncycastle.crypto.signers
    ("RSADigestSigner", Hash("RSA-{}", "")),
    ("PSSSigner", Around("{}-PSS-{2}")),
    ("ISO9796d2Signer", Around("{}-{2}")),
    ("ISO9796d2PSSSigner", Around("{}-{2}")),
    ("X931Signer", Around("{}-{2}")),
    ("GenericSigner", Around("{}-{2}")),
    ("DSADigestSigner", Around("{}-{2}")),
    ("DSASigner", One("DSA")),
    ("ECDSASigner", One("ECDSA")),
    ("ECNRSigner", One("EC-NR")),
    ("SM2Signer", One("SM2")),
    ("GOST3410Signer", One("GOST R 34.10-94")),
    ("ECGOST3410Signer", One("GOST R 34.10-2001")),
    ("ECGOST3410_2012Signer", One("GOST R 34.10-2012")),
    ("DSTU4145Signer", One("DSTU 4145")),
    ("Ed25519Signer", One("Ed25519")),
    ("Ed25519ctxSigner", One("Ed25519")),
    ("Ed25519phSigner", One("Ed25519")),
    ("Ed448Signer", One("Ed448")),
    ("Ed448phSigner", One("Ed448")),
    ("MLDSASigner", One("ML-DSA")),
    ("HashMLDSASigner", One("ML-DSA")),
    ("SLHDSASigner", One("SLH-DSA")),
    ("HashSLHDSASigner", One("SLH-DSA")),
    ("LMSSigner", One("LMS")),
    ("HSSSigner", One("HSS")),
    ("XMSSSigner", One("XMSS")),
    ("XMSSMTSigner", One("XMSSMT")),
    // org.bouncycastle.crypto.generators: "This generator uses a SHA-1 HMac
    // as the calculation function."
    ("PKCS5S2ParametersGenerator", Hash("PBKDF2-{}", "SHA-1")),
    ("PKCS5S1ParametersGenerator", Hash("PBKDF1-{}", "")),
    ("HKDFBytesGenerator", Hash("HKDF-{}", "")),
    ("PKCS12ParametersGenerator", Hash("PKCS12-KDF-{}", "")),
    (
        "OpenSSLPBEParametersGenerator",
        One("EVP_BytesToKey (OpenSSL)"),
    ),
    ("Argon2BytesGenerator", One("Argon2")),
    ("RSAKeyPairGenerator", One("RSA")),
    ("DSAKeyPairGenerator", One("DSA")),
    ("DSAParametersGenerator", One("DSA")),
    ("DHKeyPairGenerator", One("DH")),
    ("DHBasicKeyPairGenerator", One("DH")),
    ("DHParametersGenerator", One("DH")),
    ("ECKeyPairGenerator", One("EC")),
    ("ElGamalKeyPairGenerator", One("ElGamal")),
    ("ElGamalParametersGenerator", One("ElGamal")),
    ("GOST3410KeyPairGenerator", One("GOST R 34.10-94")),
    ("Ed25519KeyPairGenerator", One("Ed25519")),
    ("Ed448KeyPairGenerator", One("Ed448")),
    ("X25519KeyPairGenerator", One("X25519")),
    ("X448KeyPairGenerator", One("X448")),
    ("DESKeyGenerator", One("DES")),
    ("DESedeKeyGenerator", One("3DES")),
    ("MLKEMKeyPairGenerator", One("ML-KEM")),
    ("MLDSAKeyPairGenerator", One("ML-DSA")),
    ("SLHDSAKeyPairGenerator", One("SLH-DSA")),
    // org.bouncycastle.crypto.agreement and org.bouncycastle.crypto.kems
    ("DHAgreement", One("DH")),
    ("DHBasicAgreement", One("DH")),
    ("ECDHBasicAgreement", One("ECDH")),
    ("ECDHCBasicAgreement", One("ECDH")),
    ("ECDHRawAgreement", One("ECDH")),
    ("ECDHCRawAgreement", One("ECDH")),
    ("ECMQVBasicAgreement", One("ECMQV")),
    ("MQVBasicAgreement", One("MQV")),
    ("X25519Agreement", One("X25519")),
    ("X448Agreement", One("X448")),
    ("MLKEMGenerator", One("ML-KEM")),
    ("MLKEMExtractor", One("ML-KEM")),
    // C# only: crypto/src/crypto/kems
    ("MLKEMEncapsulator", One("ML-KEM")),
    ("MLKEMDecapsulator", One("ML-KEM")),
];

/// Signers around RSA with a padding of their own, that of ISO 9796-2 or X9.31,
/// or with none (`GenericSigner` hands the bare hash to the engine). A hash
/// beside RSA would be read as PKCS #1 v1.5.
const NOT_PKCS1: &[&str] = &[
    "ISO9796d2Signer",
    "ISO9796d2PSSSigner",
    "X931Signer",
    "GenericSigner",
];

/// What an object of a class is for, where the end of its name says it.
fn use_by_name(name: &str) -> Option<Function> {
    let name = name.to_ascii_lowercase();
    if name.ends_with("pairgenerator") || name.ends_with("keygenerator") {
        Some(Function::Keygen)
    } else if name.ends_with("mac") {
        Some(Function::Tag)
    } else {
        None
    }
}

/// Classes with a call that does the work without an object of the class.
const STATIC: &[(&str, &str, &str, Function)] = &[
    ("SCrypt", "generate", "scrypt", Function::Keyderive),
    ("BCrypt", "generate", "bcrypt", Function::Digest),
    ("OpenBSDBCrypt", "generate", "bcrypt", Function::Digest),
    ("OpenBSDBCrypt", "checkPassword", "bcrypt", Function::Verify),
];

/// The parameters of a new key with its size in bits: "strength: the size, in
/// bits, of the keys we want to produce".
const KEY_PARAMETERS: &[(&str, &str, usize)] = &[
    ("RSAKeyGenerationParameters", "RSA", 2),
    ("DSAParameterGenerationParameters", "DSA", 0),
];

/// What the name of a class says without the call that makes an object of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ByName {
    /// This algorithm
    One(&'static str),
    /// This algorithm in this use only
    Used(&'static str, Function),
    /// This algorithm when the object is made without an argument, and the
    /// words for one whose number of rounds is not known
    Rounds(&'static str, &'static str),
    /// This cipher, which a mode or a padding can be put around
    Cipher(&'static str),
    /// This mode or padding around a cipher that is handed over
    Around(&'static str),
    /// CFB around a cipher that is handed over. So is the size of its
    /// segments, which the name of the class does not say.
    Segment,
}

/// Ciphers with blocks that this tool has no judgement on.
const OTHER_BLOCKS: &[&str] = &[
    "DSTU 7624",
    "LEA",
    "Noekeon",
    "SHACAL-2",
    "TEA",
    "Threefish",
    "Tnepres",
    "XTEA",
];

/// The meaning of a class of Bouncy Castle by its whole name with `/`, for a
/// compiled program that names it. `None` also for one that only hands on
/// what another class does.
pub(crate) fn by_name(path: &str) -> Option<ByName> {
    let (package, name) = path.rsplit_once('/')?;
    let package = format!("{package}/").to_ascii_lowercase();
    let (_, inside) = package
        .split_once("bouncycastle/")
        .or_else(|| package.split_once("spongycastle/"))?;
    if !inside.starts_with("crypto/") && !inside.contains("/crypto/") {
        return None;
    }
    if let Some((_, _, algorithm, _)) = STATIC
        .iter()
        .find(|(known, ..)| known.eq_ignore_ascii_case(name))
    {
        return Some(ByName::One(algorithm));
    }
    let Some((name, is)) = class(name) else {
        let (algorithm, function) = postquantum::class_by_name(name)?;
        return Some(match function {
            Some(function) => ByName::Used(algorithm, function),
            None => ByName::One(algorithm),
        });
    };
    let says = by_meaning(name, is)?;
    Some(match (says, use_by_name(name)) {
        (ByName::One(algorithm), Some(function)) => ByName::Used(algorithm, function),
        _ => says,
    })
}

/// What a class of the table says by its name alone.
fn by_meaning(name: &str, is: Is) -> Option<ByName> {
    Some(match is {
        One(algorithm) if name.contains("Engine") && !name.contains("Wrap") => {
            let takes_blocks = match names::parse(algorithm) {
                Some(spec) => {
                    matches!(spec.primitive(), Primitive::BlockCipher)
                        || matches!(spec.family, Family::Rsa | Family::ElGamal)
                }
                None => OTHER_BLOCKS.contains(&algorithm),
            };
            if takes_blocks {
                ByName::Cipher(algorithm)
            } else {
                ByName::One(algorithm)
            }
        }
        One(algorithm) => ByName::One(algorithm),
        Block => ByName::Cipher("AES"),
        Rounds("ChaCha", plain) => ByName::Rounds(plain, "ChaCha, number of rounds not known"),
        Rounds(_, plain) => ByName::Rounds(plain, "Salsa20, number of rounds not known"),
        Size("SHA-512/") => ByName::One("SHA-512/t"),
        Size(name) => ByName::One(name.trim_end_matches('-')),
        // It signs with the padding of PKCS #1 v1.5.
        Hash("RSA-{}", _) => ByName::One("RSASSA-PKCS1-v1_5"),
        Hash(pattern, _) | Around(pattern @ "HMAC-{}") => ByName::One(pattern.strip_suffix("-{}")?),
        Around(pattern) => {
            let (pattern, _) = hash_by_default(pattern);
            let around = pattern
                .strip_prefix("{}-")
                .or_else(|| pattern.strip_prefix("{2}-"))?;
            match around.trim_end_matches("{2}").trim_end_matches('-') {
                "" => return None,
                around => ByName::Around(around),
            }
        }
        Segment => ByName::Segment,
        // `CTSBlockCipher` takes a cipher in CBC or in ECB.
        Buffer | Stealing => return None,
    })
}

/// The last names that this module looks at.
pub(super) fn last_names() -> impl Iterator<Item = &'static str> {
    CLASSES
        .iter()
        .chain(super::classes_more::MORE)
        .map(|(name, _)| *name)
        .chain(STATIC.iter().map(|(_, call, _, _)| *call))
        .chain(KEY_PARAMETERS.iter().map(|(name, _, _)| *name))
        .chain(["newInstance", "NewInstance", "Generate", "CheckPassword"])
}

/// How deep classes are put into each other.
const DEEPEST: u32 = 8;

/// The variables of a file that hold an object of these classes: the token of
/// the class, `None` for one that is given several.
pub(super) type Objects = Option<HashMap<String, Option<usize>>>;

pub(super) fn class(name: &str) -> Option<(&'static str, Is)> {
    CLASSES
        .iter()
        .chain(super::classes_more::MORE)
        .find(|(known, _)| known.eq_ignore_ascii_case(name))
        .copied()
}

/// The mark `-{2=SHA-1}` at the end of a pattern: the hash of the second
/// argument, or this one where the call has no second argument.
fn hash_by_default(pattern: &str) -> (&str, Option<&str>) {
    match pattern.split_once("-{2=") {
        Some((pattern, hash)) => (pattern, Some(hash.trim_end_matches('}'))),
        None => (pattern, None),
    }
}

/// HMAC, HKDF or PBKDF2 without their hash, for a class that stands for one
/// of them.
fn keyed(is: Is) -> Option<AlgorithmSpec> {
    let (Around(pattern) | Hash(pattern, _)) = is else {
        return None;
    };
    let base = pattern.strip_suffix("-{}")?;
    matches!(base, "HMAC" | "HKDF" | "PBKDF1" | "PBKDF2")
        .then(|| names::parse(base))
        .flatten()
}

impl Code<'_> {
    /// Whether the file uses Bouncy Castle. Its names of classes are plain
    /// enough (`HMac`) that another program may have its own.
    pub(super) fn uses_bouncy_castle(&self) -> bool {
        (0..self.tokens.len()).any(|at| {
            matches!(
                self.word(at),
                Some("bouncycastle" | "BouncyCastle" | "spongycastle" | "SpongyCastle")
            )
        })
    }

    /// `MD5Digest()` of Kotlin and Scala, which make an object without the word
    /// `new`. Not the class that another one builds on (`class A :
    /// MD5Digest()`), and not a class of the program.
    pub(super) fn is_made_without_new(
        &self,
        at: usize,
        parts: &[&str],
        start: usize,
        depth: u32,
    ) -> bool {
        let is_one = parts.len() == 1 || parts.contains(&"bouncycastle");
        self.language == Language::Java
            && is_one
            && self.is_sign(at + 1, "(")
            && parts.last().is_some_and(|name| {
                name.starts_with(|c: char| c.is_ascii_uppercase()) && !self.own.contains(*name)
            })
            && self.before(start).is_some_and(|before| {
                !self.is_sign(before, ":")
                    || self
                        .before(before)
                        .is_none_or(|name| self.is_sign(name, ")"))
            })
            && !self.is_declared(start, at, depth)
    }

    /// A call that makes an object of a class of Bouncy Castle, or one that
    /// works without an object. Whether it was one.
    pub(super) fn class_of_bouncy_castle(&mut self, at: usize, parts: &[&str], new: bool) -> bool {
        if !self.bouncy {
            return false;
        }
        if self.castle_operator(at, parts, new) {
            return true;
        }
        let Some(last) = parts.last() else {
            return false;
        };
        let owner = parts.len().checked_sub(2).and_then(|n| parts.get(n));
        if new {
            if self.own.contains(&self.folded(last)) {
                return false;
            }
            if let Some((name, algorithm, place)) = KEY_PARAMETERS
                .iter()
                .find(|(name, _, _)| name.eq_ignore_ascii_case(last))
            {
                let size = self
                    .arguments(at)
                    .get(*place)
                    .cloned()
                    .map(|part| self.value(part, 0));
                if let (Some(Value::Number(size)), Some(spec)) = (size, names::parse(algorithm)) {
                    if (256..=16_384).contains(&size) {
                        let symbol = format!("new {name}");
                        self.add(at, spec.bits(size), Some(Function::Keygen), symbol, false);
                    }
                }
                return true;
            }
        } else {
            if let Some((name, call, algorithm, function)) =
                STATIC.iter().find(|(name, call, _, _)| {
                    call.eq_ignore_ascii_case(last)
                        && owner.is_some_and(|owner| owner.eq_ignore_ascii_case(name))
                })
            {
                if let Some(spec) = names::parse(algorithm) {
                    let symbol = format!("{name}.{call}");
                    self.add(at, spec, Some(*function), symbol, false);
                }
                return true;
            }
            // `CBCBlockCipher.newInstance(AESEngine.newInstance())`
            if !last.eq_ignore_ascii_case("newInstance")
                || owner.and_then(|owner| class(owner)).is_none()
            {
                return false;
            }
        }
        let name = if new { Some(last) } else { owner };
        let Some((name, is)) = name.and_then(|name| class(name)) else {
            return false;
        };
        let algorithm = self.object(at, is, 0);
        let mut open = false;
        let outcome = match algorithm {
            Some(algorithm) => {
                let written = algorithm.contains("PKCS1");
                let mut spec = names::parse(&algorithm)
                    .or_else(|| meanings::rijndael_named(&algorithm))
                    .unwrap_or_else(|| AlgorithmSpec::unknown(algorithm));
                if !written && NOT_PKCS1.contains(&name) {
                    spec.rsa_scheme = None;
                }
                Outcome::Known(spec)
            }
            // `new HMac(digest)`: HMAC, whatever the hash is.
            None => match keyed(is) {
                Some(spec) => {
                    open = self.takes_a_variable(at);
                    Outcome::Known(spec)
                }
                None => Outcome::AtRunTime,
            },
        };
        let function = match &outcome {
            Outcome::Known(spec) => use_by_name(name).or_else(|| functions_of(spec)),
            _ => use_by_name(name),
        };
        let symbol = if new {
            format!("new {name}")
        } else {
            format!("{name}.newInstance")
        };
        self.settle(at, outcome, function, symbol);
        if open {
            self.hash_is_open();
        }
        true
    }

    /// Whether the first argument of a call is a variable: `new HMac(digest)`.
    fn takes_a_variable(&self, call: usize) -> bool {
        let Some(part) = self.arguments(call).first().cloned() else {
            return false;
        };
        let new = self.is_word(self.next(part.start), "new");
        !new && part
            .into_iter()
            .all(|at| self.word(at).is_some() || self.is_sign(at, "."))
    }

    /// The algorithm of an object: its class with what is put into it. `None`
    /// where a part of it is only known at run time.
    fn object(&mut self, at: usize, is: Is, depth: u32) -> Option<String> {
        if depth > DEEPEST {
            return None;
        }
        let arguments = if self.is_sign(at + 1, "(") {
            self.arguments(at)
        } else {
            Vec::new()
        };
        match is {
            One(algorithm) => Some(algorithm.to_string()),
            Block => {
                let first = arguments.first().cloned().map(|part| self.value(part, 0));
                Some(match first {
                    Some(Value::Missing) | None | Some(Value::Number(128)) => "AES".to_string(),
                    Some(Value::Number(bits)) => meanings::name_of_rijndael(Some(bits)),
                    _ => meanings::name_of_rijndael(None),
                })
            }
            Rounds(name, plain) => {
                let first = arguments.first().cloned().map(|part| self.value(part, 0));
                Some(match first {
                    Some(Value::Missing) | None | Some(Value::Number(20)) => plain.to_string(),
                    Some(Value::Number(rounds)) => format!("{name}{rounds}"),
                    _ => format!("{}, number of rounds not known", name.trim_end_matches('/')),
                })
            }
            Size(name) => {
                let first = arguments.first().cloned().map(|part| self.value(part, 0));
                match first {
                    Some(Value::Number(size)) if size < 2048 => Some(format!("{name}{size}")),
                    // The documentation names no size for an empty call.
                    Some(Value::Missing) | None => {
                        Some(name.trim_end_matches(['-', '/']).to_string())
                    }
                    _ => None,
                }
            }
            Around(pattern) => {
                let (pattern, default) = hash_by_default(pattern);
                let mut whole = pattern.to_string();
                for (mark, place) in [("{}", 0), ("{2}", 1)] {
                    if pattern.contains(mark) {
                        let part = arguments.get(place).cloned()?;
                        whole = whole.replace(mark, &self.part(part, depth)?);
                    }
                }
                // A hash that the call has but that is not read is left out.
                let hash = match arguments.get(1).cloned() {
                    Some(part) if default.is_some() => self.part(part, depth),
                    _ => default.map(str::to_string),
                };
                Some(
                    hash.map(|hash| format!("{whole}-{hash}"))
                        .filter(|named| names::parse(named).is_some())
                        .unwrap_or(whole),
                )
            }
            Hash(pattern, without) => {
                let hash = match arguments.first().cloned() {
                    Some(part) => self.part(part, depth)?,
                    None if without.is_empty() => return None,
                    None => without.to_string(),
                };
                Some(pattern.replace("{}", &hash))
            }
            Segment => {
                let inner = self.part(arguments.first().cloned()?, depth)?;
                let given = arguments.get(1).cloned().unwrap_or_default();
                let of_the_cipher = given.clone().any(|at| {
                    self.word(at)
                        .is_some_and(|word| word.eq_ignore_ascii_case("getBlockSize"))
                });
                let mode = match self.value(given, 0) {
                    Value::Missing => Some(Mode::Cfb),
                    Value::Number(bits) => {
                        let family = names::parse(&inner).map(|spec| spec.family);
                        let block = if family.is_some_and(names::blocks_of_128_bits) {
                            128
                        } else {
                            64
                        };
                        Mode::cfb_with(bits, block)
                    }
                    // `cipher.getBlockSize() * 8`
                    _ => of_the_cipher.then_some(Mode::Cfb),
                };
                Some(match mode {
                    Some(mode) => format!("{inner}-{}", mode.name()),
                    None => inner,
                })
            }
            Buffer | Stealing => {
                let part = arguments.first().cloned()?;
                let inner = self.part(part, depth)?;
                let bare = names::parse(&inner)
                    .or_else(|| meanings::rijndael_named(&inner))
                    .is_some_and(|spec| {
                        matches!(spec.class(), Class::Symmetric | Class::Unknown)
                            && spec.mode.is_none()
                    });
                let of_cbc = matches!(is, Stealing)
                    && names::parse(&inner).is_some_and(|spec| spec.mode == Some(Mode::Cbc));
                Some(if bare {
                    format!("{inner}-ECB")
                } else if of_cbc {
                    format!("{inner}-CTS")
                } else {
                    inner
                })
            }
        }
    }

    /// The algorithm of an argument: a new object, or a variable that holds
    /// one.
    fn part(&mut self, part: Range<usize>, depth: u32) -> Option<String> {
        let mut at = self.next(part.start);
        // `(IBlockCipher) new DesEngine()`
        while self.is_sign(at, "(") && at < part.end {
            at = self.next(self.closes(at)? + 1);
        }
        let new = self.is_word(at, "new");
        if new {
            at = self.next(at + 1);
        }
        // `org.bouncycastle.crypto.engines.DESEngine`, `AESEngine.newInstance`
        let mut last = at;
        while self.is_sign(last + 1, ".") && last + 2 < part.end {
            last += 2;
        }
        // `HMac(MD5Digest())` of Kotlin and Scala.
        let without = self.language == Language::Java
            && self.is_sign(last + 1, "(")
            && self.word(last).is_some_and(|name| !self.own.contains(name))
            && self.word(last).and_then(class).is_some();
        if new || without {
            return self.object_at(last, last, depth);
        }
        if self.word(last)?.eq_ignore_ascii_case("newInstance") && last >= at + 2 {
            return self.object_at(last - 2, last, depth);
        }
        // `DigestFactory.createSHA1()` and the like stay unknown: only a
        // variable that is given one object in the file is followed.
        if last != at || at + 1 != part.end.max(at + 1) {
            let behind = self.next(at + 1);
            if last != at || behind < part.end {
                return None;
            }
        }
        let name = self.word(at)?.to_string();
        if self.objects.is_none() {
            self.objects = Some(self.objects_of_file());
        }
        let made = (*self.objects.as_ref()?.get(&name)?)?;
        let mut last = made;
        while self.is_sign(last + 1, ".") {
            last += 2;
        }
        if self.is_word(last, "newInstance") || self.is_word(last, "NewInstance") {
            return self.object_at(last.checked_sub(2)?, last, depth);
        }
        self.object_at(last, last, depth)
    }

    /// The algorithm of the class at a token, with the brackets behind
    /// another one. The class is not looked at again.
    fn object_at(&mut self, name: usize, call: usize, depth: u32) -> Option<String> {
        let (_, is) = class(self.word(name)?)?;
        let whole = self.object(call, is, depth + 1);
        let is_argument = self
            .before(name)
            .is_some_and(|_| self.is_argument_of_another(name));
        if is_argument {
            self.used.insert(name);
            self.used.insert(call);
        }
        whole
    }

    /// Whether a class stands inside the brackets of another call: then the
    /// outer one says what it is for.
    fn is_argument_of_another(&self, at: usize) -> bool {
        let mut place = at;
        for _ in 0..64 {
            let Some(before) = place.checked_sub(1) else {
                return false;
            };
            place = before;
            if self.kind(place) != Some(Kind::Sign) {
                continue;
            }
            match self.text(place) {
                "(" => return place.checked_sub(1).is_some_and(|n| self.word(n).is_some()),
                "=" | ";" | "{" | "}" => return false,
                ")" => match self.opens(place) {
                    Some(open) => place = open,
                    None => return false,
                },
                _ => {}
            }
        }
        false
    }

    /// The variables that are given a new object: `x = new DESEngine();`,
    /// `x = AESEngine.newInstance();`.
    fn objects_of_file(&self) -> HashMap<String, Option<usize>> {
        let mut all: HashMap<String, Option<usize>> = HashMap::new();
        for at in 1..self.tokens.len() {
            if !self.is_sign(at, "=") || self.is_sign(at + 1, "=") {
                continue;
            }
            let Some(name) = self.before(at).and_then(|name| self.word(name)) else {
                continue;
            };
            let mut value = self.next(at + 1);
            let new = self.is_word(value, "new");
            if new {
                value = self.next(value + 1);
            }
            let made = self.word(value).is_some().then_some(value);
            all.entry(name.to_string())
                .and_modify(|have| *have = None)
                .or_insert(made);
        }
        all
    }

    /// Whether the language has these classes.
    pub(super) fn has_classes(&self) -> bool {
        matches!(
            self.language,
            Language::Java | Language::CSharp | Language::Basic | Language::PowerShell
        )
    }
}

#[cfg(test)]
mod tests {
    use super::super::tests::found;
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn every_class_is_read_or_said_to_be_unknown() {
        let mut unknown = BTreeSet::new();
        let mut seen = BTreeSet::new();
        for (name, is) in CLASSES {
            assert!(
                seen.insert(name.to_ascii_lowercase()),
                "{name} stands twice"
            );
            let whole = match is {
                One(algorithm) => (*algorithm).to_string(),
                Size(name) => format!("{name}256"),
                Around(pattern) => {
                    let (pattern, default) = hash_by_default(pattern);
                    assert_eq!(default.is_some(), *name == "OAEPEncoding");
                    let inner = if pattern.starts_with("HMAC") {
                        "SHA-1"
                    } else if pattern.contains("OAEP")
                        || pattern.contains("PKCS1")
                        || pattern.contains("PSS")
                        || pattern == "{}-{2}"
                    {
                        "RSA"
                    } else {
                        "AES"
                    };
                    let second = if pattern.starts_with("{2}") {
                        "AES"
                    } else {
                        "SHA-1"
                    };
                    pattern.replace("{}", inner).replace("{2}", second)
                }
                Hash(pattern, _) => pattern.replace("{}", "SHA-1"),
                Block => "AES".to_string(),
                Rounds(_, plain) => (*plain).to_string(),
                Buffer | Stealing | Segment => continue,
            };
            if names::parse(&whole).is_none_or(|spec| spec.family == crate::model::Family::Unknown)
            {
                unknown.insert(whole);
            }
        }
        // Algorithms that this tool has no judgement on.
        let expected: BTreeSet<String> = [
            "AES-CBC-MAC",
            "AES-CFB-MAC",
            "AES-GCM-SIV",
            "DSTU 4145",
            "DSTU 7564",
            "EC-NR",
            "ECMQV",
            "EVP_BytesToKey (OpenSSL)",
            "GOST 28147-89 MAC",
            "Grain",
            "HC-128",
            "HC-256",
            "IES",
            "ISAAC",
            "KMAC256",
            "Keccak-256",
            "LEA",
            "MAC with DES and a key of double length (ANSI X9.19)",
            "MQV",
            "Noekeon",
            "SHACAL-2",
            "Skein",
            "Streebog-256",
            "Streebog-512",
            "TEA",
            "Threefish",
            "Tiger",
            "VMPC",
            "XSalsa20",
            "XTEA",
        ]
        .iter()
        .map(|name| (*name).to_string())
        .collect();
        assert_eq!(unknown, expected);
    }

    /// The segment of `CFBBlockCipher` in bits, by a number or by the block of
    /// the cipher. One that is not read leaves the mode open.
    #[test]
    fn the_segment_of_cfb_is_the_second_argument() {
        for (made, want) in [
            ("new CFBBlockCipher(new AESEngine(), 8)", "AES-CFB8@3"),
            (
                "CFBBlockCipher.newInstance(new AESEngine(), 8)",
                "AES-CFB8@3",
            ),
            ("new CFBBlockCipher(new AESEngine(), 128)", "AES-CFB@3"),
            ("new CFBBlockCipher(new DESEngine(), 64)", "DES-CFB@3"),
            ("new CFBBlockCipher(new DESEngine(), 8)", "DES-CFB8@3"),
            (
                "new CFBBlockCipher(new AESEngine(), e.getBlockSize() * 8)",
                "AES-CFB@3",
            ),
            ("new CFBBlockCipher(new AESEngine(), 64)", "AES@3"),
            ("new CFBBlockCipher(new AESEngine(), bits)", "AES@3"),
        ] {
            let text = format!(
                "import org.bouncycastle.crypto.modes.*;\nclass A {{ void f() {{\nObject c = {made};\n}} }}\n"
            );
            let found = crate::readers::code::tests::found("A.java", &text);
            assert_eq!(
                found.last().map(String::as_str),
                Some(want),
                "{made}: {found:?}"
            );
        }
    }

    /// `CTSBlockCipher` of Bouncy Castle "can only accept ECB, or CBC ciphers".
    #[test]
    fn ciphertext_stealing_is_read_around_cbc_only() {
        for (made, want) in [
            (
                "new CTSBlockCipher(new CBCBlockCipher(new AESEngine()))",
                "AES-CTS@3",
            ),
            ("new CTSBlockCipher(new AESEngine())", "AES-ECB@3"),
            (
                "new BufferedBlockCipher(new CBCBlockCipher(new AESEngine()))",
                "AES-CBC@3",
            ),
        ] {
            let text = format!(
                "import org.bouncycastle.crypto.modes.*;\nclass A {{ void f() {{\nObject c = {made};\n}} }}\n"
            );
            let found = crate::readers::code::tests::found("A.java", &text);
            assert_eq!(
                found.last().map(String::as_str),
                Some(want),
                "{made}: {found:?}"
            );
        }
    }

    #[test]
    fn a_signer_with_another_padding_is_not_pkcs1() {
        for (signer, want) in [
            (
                "ISO9796d2Signer(new RSAEngine(), new SHA256Digest())",
                "RSA-SHA-256@3",
            ),
            (
                "ISO9796d2PSSSigner(new RSAEngine(), new SHA1Digest(), 20)",
                "RSA-SHA-1@3",
            ),
            (
                "X931Signer(new RSABlindedEngine(), new SHA256Digest())",
                "RSA-SHA-256@3",
            ),
            (
                "GenericSigner(new RSAEngine(), new SHA256Digest())",
                "RSA-SHA-256@3",
            ),
            (
                "GenericSigner(new PKCS1Encoding(new RSAEngine()), new SHA256Digest())",
                "RSA-PKCS1-1.5-SHA-256@3",
            ),
            (
                "RSADigestSigner(new SHA256Digest())",
                "RSA-PKCS1-1.5-SHA-256@3",
            ),
            (
                "DSADigestSigner(new ECDSASigner(), new SHA256Digest())",
                "ECDSA-SHA-256@3",
            ),
        ] {
            let text = format!(
                "import org.bouncycastle.crypto.*;\nclass A {{ void f() {{\ns = new {signer};\n// t = new {signer};\n}} }}\n"
            );
            assert_eq!(found("A.java", &text), [want], "{signer}");
        }
    }

    /// The cipher of GOST 28147-89 keeps its name inside a mode. `GOFB` is its
    /// own mode: "implements the GOST 28147 OFB counter mode (GCTR)"
    /// (`GOFBBlockCipher.java`).
    #[test]
    fn the_cipher_of_gost_is_known_inside_its_modes() {
        for (class, want) in [
            ("GOST28147Engine()", "GOST28147@3"),
            ("GOFBBlockCipher(new GOST28147Engine())", "GOST28147-CTR@3"),
            ("SICBlockCipher(new GOST28147Engine())", "GOST28147-CTR@3"),
            ("GCFBBlockCipher(new GOST28147Engine())", "GOST28147-CFB@3"),
            (
                "CFBBlockCipher(new GOST28147Engine(), 64)",
                "GOST28147-CFB@3",
            ),
            ("CBCBlockCipher(new GOST28147Engine())", "GOST28147-CBC@3"),
            // The same mode around another cipher, and around one that the
            // line does not name.
            ("GOFBBlockCipher(new DESEngine())", "DES-CTR@3"),
            ("GOFBBlockCipher(engine)", "Unknown (chosen at run time)@3"),
        ] {
            let text = format!(
                "import org.bouncycastle.crypto.*;\nclass A {{ void f() {{\ns = new {class};\n// t = new {class};\n}} }}\n"
            );
            assert_eq!(found("A.java", &text), [want], "{class}");
        }
    }

    #[test]
    fn a_name_says_the_use_and_the_schemes_for_after_quantum_computers() {
        let of = |name: &str| by_name(&format!("org/bouncycastle/{name}"));
        for (name, want) in [
            (
                "crypto/macs/Blake3Mac",
                ByName::Used("BLAKE3", Function::Tag),
            ),
            ("crypto/macs/KMAC", ByName::Used("KMAC", Function::Tag)),
            (
                "crypto/generators/DESKeyGenerator",
                ByName::Used("DES", Function::Keygen),
            ),
            (
                "crypto/generators/LMSKeyPairGenerator",
                ByName::Used("LMS", Function::Keygen),
            ),
            ("crypto/digests/Blake3Digest", ByName::One("BLAKE3")),
            ("crypto/modes/GOFBBlockCipher", ByName::Around("CTR")),
            ("crypto/engines/TnepresEngine", ByName::Cipher("Tnepres")),
            (
                "crypto/agreement/ECDHWithKdfBasicAgreement",
                ByName::One("ECDH"),
            ),
            (
                "crypto/kems/FrodoKEMGenerator",
                ByName::Used("FrodoKEM", Function::Encapsulate),
            ),
            (
                "pqc/crypto/crystals/dilithium/DilithiumSigner",
                ByName::One("Dilithium"),
            ),
            (
                "pqc/crypto/hqc/HqcKemExtractor",
                ByName::Used("HQC", Function::Decapsulate),
            ),
        ] {
            assert_eq!(of(name), Some(want), "{name}");
        }
        for name in [
            "pqc/crypto/falcon/FalconKeyParameters",
            "pqc/crypto/util/Signer",
            "pqc/jcajce/provider/falcon/FalconSigner",
            "crypto/KeyPairGenerator",
        ] {
            assert_eq!(of(name), None, "{name}");
        }
        assert_eq!(by_name("com/example/crypto/FalconSigner"), None);
    }
}
