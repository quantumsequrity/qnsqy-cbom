//! The callable services of IBM's cryptography on the mainframe (ICSF, and the
//! same interface on Linux), with the words that choose the algorithm.
//!
//! A program gives these services a "rule array": words of eight characters
//! that name the algorithm, the hash and the mode.
//!
//! Source: IBM, "z/OS Cryptographic Services Integrated Cryptographic Service
//! Facility Application Programmer's Guide", SA22-7522-15,
//! <https://publibz.boulder.ibm.com/epubs/pdf/csfb4za2.pdf>. The numbers of
//! tables below are those of this book. A few words of later years are from
//! IBM, "Secure Key Solution with the Common Cryptographic Architecture
//! Application Programmer's Guide", SC33-8294-07,
//! <https://public.dhe.ibm.com/software/dw/linux390/docu/l52xcc07.pdf>.
//!
//! Where the book says that the length of a key decides between DES and Triple
//! DES, both are said, and the find is one for review.

use crate::model::{AlgorithmSpec, Function};

use super::names;

/// One service.
#[derive(Debug)]
pub struct Service {
    /// The names, one space between them. `+` at the end: also with a `1`
    /// behind it, for text in a data space.
    names: &'static str,
    /// The place of the rule array among the arguments, counted from 0
    pub rules_at: usize,
    function: Option<Function>,
    /// What a rule word says, in the order in which they are looked for
    words: &'static [Word],
    /// What the service does when none of the words is given
    default: &'static str,
    /// What is certain when the rule array is not known
    certain: &'static str,
}

/// A rule word, what it says, and what the service then does, where that is
/// not the same for all words.
type Word = (&'static str, &'static str, Option<Function>);

/// The rule words that a program gives a service.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Rules {
    /// The words
    pub words: Vec<String>,
    /// Whether these are all of them
    pub complete: bool,
}

// What a text of the tables says: the name of an algorithm, or with `?` in
// front the reason why it is one for review. `{mode}`, `{in}` and `{hash}`
// are filled in from the other rule words. An empty text says nothing.
const LATER: &str = "?chosen at run time";
const BY_LENGTH: &str = "?DES or 3DES{in} by the length of the key";

const ENCRYPT: Option<Function> = Some(Function::Encrypt);
const DECRYPT: Option<Function> = Some(Function::Decrypt);
const SIGN: Option<Function> = Some(Function::Sign);
const VERIFY: Option<Function> = Some(Function::Verify);
const TAG: Option<Function> = Some(Function::Tag);
const HASH: Option<Function> = Some(Function::Digest);
const KEYGEN: Option<Function> = Some(Function::Keygen);
const DERIVE: Option<Function> = Some(Function::Keyderive);

/// The words for the way a block cipher is used (tables 129, 132, 135, 137,
/// 139, 142 and 320).
const MODES: &[(&str, &str)] = &[
    ("CBC", "CBC"),
    ("CBC-CS", "CTS"),
    ("CBC-PAD", "CBC"),
    ("CUSP", "CBC"),
    ("IPS", "CBC"),
    ("PKCS-PAD", "CBC"),
    ("X9.23", "CBC"),
    ("4700-PAD", "CBC"),
    ("ECB", "ECB"),
    ("CFB", "CFB"),
    ("CFB-LCFB", "CFB"),
    ("OFB", "OFB"),
    ("GCM", "GCM"),
    ("GCMIVGEN", "GCM"),
];

/// The words for a hash (tables 145, 157, 306 and 310).
const HASHES: &[(&str, &str)] = &[
    ("MD2", "MD2"),
    ("MD5", "MD5"),
    ("RPMD-160", "RIPEMD-160"),
    ("SHA-1", "SHA-1"),
    ("SHA-224", "SHA-224"),
    ("SHA-256", "SHA-256"),
    ("SHA-384", "SHA-384"),
    ("SHA-512", "SHA-512"),
];

/// Tables 137 and 135: AES is the only algorithm.
const SYMMETRIC_ALGORITHM: &[Word] = &[("AES", "AES{mode}", None)];

/// Tables 142 and 139: "The algorithm, DES or TDES, will be determined from
/// the length of the key supplied."
const SYMMETRIC_KEY: &[Word] = &[("AES", "AES{mode}", None), ("DES", BY_LENGTH, None)];

/// Table 157.
const ONE_WAY_HASH: &[Word] = &[
    ("MD5-LG", "?MD5-LG: an old hash like MD5", None),
    ("RPMD-LG", "?RPMD-LG: an old hash like RIPEMD-160", None),
    ("MD5", "MD5", None),
    ("RPMD-160", "RIPEMD-160", None),
    ("SHA-1", "SHA-1", None),
    ("SHA-224", "SHA-224", None),
    ("SHA-256", "SHA-256", None),
    ("SHA-384", "SHA-384", None),
    ("SHA-512", "SHA-512", None),
];

/// Tables 151 and 153. X9.9-1 is the default.
const CODES: &[Word] = &[
    ("TDES-MAC", "?CBC-MAC with 3DES (ISO 16609)", None),
    (
        "EMVMACD",
        "?MAC with DES and a key of double length (EMV)",
        None,
    ),
    (
        "X9.19OPT",
        "?MAC with DES and a key of double length (ANSI X9.19)",
        None,
    ),
    ("EMVMAC", "?CBC-MAC with DES (EMV)", None),
    ("X9.9-1", "?CBC-MAC with DES (ANSI X9.9-1)", None),
];

/// Table 155: hashes made with DES.
const MDC: &[Word] = &[
    ("MDC-2", "?MDC-2: a hash made with DES", None),
    ("PADMDC-2", "?MDC-2: a hash made with DES", None),
    ("MDC-4", "?MDC-4: a hash made with DES", None),
    ("PADMDC-4", "?MDC-4: a hash made with DES", None),
];

/// Tables 74 and 76; `PKCSOAEP` from the later book.
const RSA_KEYS: &[Word] = &[
    ("PKCS-1.2", "RSA-PKCS1-1.5", None),
    ("PKCSOAEP", "RSA-OAEP{hash}", None),
];

/// Tables 95, 101 and 104.
const WRAPPED_KEYS: &[Word] = &[
    ("AESKW", "AES-KW", None),
    ("PKCSOAEP", "RSA-OAEP{hash}", None),
    ("PKCS-1.2", "RSA-PKCS1-1.5", None),
    ("PKOAEP2", "RSA", None),
    ("PKA92", "RSA", None),
    ("ZERO-PAD", "RSA", None),
];

/// Tables 225 and 227. The formatting methods are "valid for RSA digital
/// signature generation only"; without one the key decides.
const SIGNATURES: &[Word] = &[
    ("ECDSA", "ECDSA", None),
    ("PKCS-1.0", "RSASSA-PKCS1-v1_5", None),
    ("PKCS-1.1", "RSASSA-PKCS1-v1_5", None),
    ("ISO-9796", "RSA", None),
    ("X9.31", "RSA", None),
    ("ZERO-PAD", "RSA", None),
];
const BY_KEY: &str = "?RSA or DSA or ECDSA by the key";

/// Table 234; `RSA-AESC` and `RSA-AESM` from the later book.
const KEY_TOKENS: &[Word] = &[
    ("RSA-AESC", "RSA", None),
    ("RSA-AESM", "RSA", None),
    ("RSA-CRT", "RSA", None),
    ("RSA-PRIV", "RSA", None),
    ("RSA-PUBL", "RSA", None),
    ("RSAMEVAR", "RSA", None),
    ("ECC-PAIR", "EC", None),
    ("ECC-PUBL", "EC", None),
    ("DSS-PRIV", "DSA", None),
    ("DSS-PUBL", "DSA", None),
];

/// Table 36.
const NEW_KEYS: &[Word] = &[("AES", "AES", None), ("HMAC", "HMAC", None)];

/// Table 28: the length of the key, and with it the type of the key.
const KEY_LENGTHS: &[Word] = &[
    ("SINGLE", "DES", None),
    ("SINGLE-R", "DES", None),
    ("KEYLN8", "DES", None),
    ("KEYLN32", "AES-256", None),
];

/// Table 19.
const DIVERSIFIED: &[Word] = &[
    ("TDES-ENC", "3DES", None),
    ("TDES-DEC", "3DES", None),
    ("TDES-XOR", "3DES", None),
    ("TDESEMV2", "3DES", None),
    ("TDESEMV4", "3DES", None),
    ("SESS-XOR", "", None),
];

/// Table 310.
const TOKEN_HASH: &[Word] = &[
    ("SIGN-RSA", "RSA-PKCS1-1.5{hash}", SIGN),
    ("VER-RSA", "RSA-PKCS1-1.5{hash}", VERIFY),
    ("SIGN-DSA", "DSA{hash}", SIGN),
    ("VER-DSA", "DSA{hash}", VERIFY),
    ("SIGN-EC", "ECDSA{hash}", SIGN),
    ("VER-EC", "ECDSA{hash}", VERIFY),
    ("MD2", "MD2", None),
    ("MD5", "MD5", None),
    ("RPMD-160", "RIPEMD-160", None),
    ("SHA-1", "SHA-1", None),
    ("SHA-224", "SHA-224", None),
    ("SHA-256", "SHA-256", None),
    ("SHA-384", "SHA-384", None),
    ("SHA-512", "SHA-512", None),
];

/// Table 320, and the one for decryption. "If not specified, mechanism will be
/// taken from key type of secret key."
const TOKEN_CIPHER: &[Word] = &[
    ("AES", "AES{mode}", None),
    ("DES", "DES{mode}", None),
    ("DES3", "3DES{mode}", None),
    ("BLOWFISH", "Blowfish{mode}", None),
    ("RC4", "RC4", None),
];

/// Table 306.
const TOKEN_CODE: &[Word] = &[
    ("SSL3-MD5", "?MAC of SSL 3.0 with MD5", None),
    ("SSL3-SHA", "?MAC of SSL 3.0 with SHA-1", None),
];

/// Tables 312 and 313.
const TOKEN_SIGNATURE: &[Word] = &[
    ("RSA-ZERO", "RSA", None),
    ("RSA-PKCS", "RSASSA-PKCS1-v1_5", None),
    ("DSA", "DSA", None),
    ("ECDSA", "ECDSA", None),
];

/// Table 298.
const TOKEN_DERIVE: &[Word] = &[("PKCS-DH", "DH", None), ("EC-DH", "ECDH", None)];

/// Tables 326 and 327.
const TOKEN_WRAP: &[Word] = &[
    ("PKCS-1.2", "RSA-PKCS1-1.5", None),
    ("AES", "AES", None),
    ("DES", "DES", None),
    ("DES3", "3DES", None),
];

const fn service(
    names: &'static str,
    rules_at: usize,
    function: Option<Function>,
    words: &'static [Word],
    default: &'static str,
    certain: &'static str,
) -> Service {
    Service {
        names,
        rules_at,
        function,
        words,
        default,
        certain,
    }
}

const SERVICES: &[Service] = &[
    // "using the cipher block chaining mode ... The selection between
    // single-DES encryption mode and triple-DES encryption mode is controlled
    // by the length of the key"
    service("CSNBENC+", 9, ENCRYPT, &[], BY_LENGTH_CBC, BY_LENGTH_CBC),
    service("CSNBDEC+", 9, DECRYPT, &[], BY_LENGTH_CBC, BY_LENGTH_CBC),
    service(
        "CSNBSAE+",
        5,
        ENCRYPT,
        SYMMETRIC_ALGORITHM,
        "AES{mode}",
        "AES",
    ),
    service(
        "CSNBSAD+",
        5,
        DECRYPT,
        SYMMETRIC_ALGORITHM,
        "AES{mode}",
        "AES",
    ),
    service("CSNBSYE+", 5, ENCRYPT, SYMMETRIC_KEY, LATER, LATER),
    service("CSNBSYD+", 5, DECRYPT, SYMMETRIC_KEY, LATER, LATER),
    service("CSNBOWH+", 5, HASH, ONE_WAY_HASH, LATER, LATER),
    service("CSNBHMG+ CSNBHMV+", 5, TAG, &[], "HMAC{hash}", "HMAC{hash}"),
    service(
        "CSNBMGN+ CSNBMVR+",
        8,
        TAG,
        CODES,
        "?CBC-MAC with DES (ANSI X9.9-1)",
        "?MAC with DES or 3DES by the rule array",
    ),
    service(
        "CSNBMDG+",
        7,
        HASH,
        MDC,
        LATER,
        "?MDC-2 or MDC-4: hashes made with DES",
    ),
    // Table 159: "CBC MAC with padding for any key length. This is the
    // default value."
    service(
        "CSNBSMG+ CSNBSMV+",
        9,
        TAG,
        &[("XCBC-MAC", "AES-XCBC-MAC", None)],
        "?CBC-MAC with AES",
        "?MAC with AES by the rule array",
    ),
    service("CSNDPKE", 5, ENCRYPT, RSA_KEYS, "RSA", "RSA"),
    service("CSNDPKD", 5, DECRYPT, RSA_KEYS, "RSA", "RSA"),
    service("CSNDDSG", 5, SIGN, SIGNATURES, BY_KEY, BY_KEY),
    service("CSNDDSV", 5, VERIFY, SIGNATURES, BY_KEY, BY_KEY),
    service("CSNDEDH", 5, DERIVE, &[], "ECDH", "ECDH"),
    service(
        "CSNDPKG",
        5,
        KEYGEN,
        &[],
        "?RSA or DSA or ECC by the key token",
        "?RSA or DSA or ECC by the key token",
    ),
    service("CSNDPKB", 5, None, KEY_TOKENS, LATER, LATER),
    service("CSNBKGN2", 5, KEYGEN, NEW_KEYS, LATER, LATER),
    // The length of the key; its type stands behind it.
    service(KEY_GENERATE, 5, KEYGEN, KEY_LENGTHS, LATER, LATER),
    service("CSNDSYG", 5, ENCRYPT, WRAPPED_KEYS, "RSA", "RSA"),
    service(
        "CSNDSYX",
        5,
        ENCRYPT,
        WRAPPED_KEYS,
        LATER,
        "?RSA or AES key wrap by the rule array",
    ),
    service("CSNDSYI", 5, DECRYPT, WRAPPED_KEYS, "RSA", "RSA"),
    service("CSNBDKG", 5, DERIVE, DIVERSIFIED, LATER, LATER),
    service("CSFPOWH", 5, HASH, TOKEN_HASH, LATER, LATER),
    service("CSFPSKE", 5, ENCRYPT, TOKEN_CIPHER, LATER, LATER),
    service("CSFPSKD", 5, DECRYPT, TOKEN_CIPHER, LATER, LATER),
    service(
        "CSFPHMG CSFPHMV",
        5,
        TAG,
        TOKEN_CODE,
        "HMAC{hash}",
        "?HMAC or a MAC of SSL 3.0 by the rule array",
    ),
    service("CSFPPKS", 5, SIGN, TOKEN_SIGNATURE, LATER, LATER),
    service("CSFPPKV", 5, VERIFY, TOKEN_SIGNATURE, LATER, LATER),
    service("CSFPDVK", 5, DERIVE, TOKEN_DERIVE, LATER, LATER),
    service(
        "CSFPGKP CSFPGSK",
        6,
        KEYGEN,
        &[],
        BY_ATTRIBUTES,
        BY_ATTRIBUTES,
    ),
    service("CSFPWPK", 5, ENCRYPT, TOKEN_WRAP, LATER, LATER),
    service("CSFPUWK", 5, DECRYPT, TOKEN_WRAP, LATER, LATER),
];

const BY_LENGTH_CBC: &str = "?DES or 3DES in CBC mode by the length of the key";
const BY_ATTRIBUTES: &str = "?by the list of attributes";
/// The one service whose length and type of the key say the algorithm.
const KEY_GENERATE: &str = "CSNBKGN";

/// All names of a service: `CSNB` and `CSND` as they stand; `CSNE` and `CSNF`
/// for programs with 64-bit addresses, `6` behind `CSFP`; and `CSF` in place
/// of `CSNB` ("The format CSFxxxx can be used in place of CSNBxxx").
fn names_of(service: &'static Service) -> impl Iterator<Item = String> {
    service.names.split_ascii_whitespace().flat_map(|name| {
        let (name, second) = name
            .strip_suffix('+')
            .map_or((name, false), |name| (name, true));
        let mut all = vec![name.to_string()];
        if let Some(rest) = name.strip_prefix("CSNB") {
            all.push(format!("CSNE{rest}"));
            all.push(format!("CSF{rest}"));
        } else if let Some(rest) = name.strip_prefix("CSND") {
            all.push(format!("CSNF{rest}"));
        } else {
            all.push(format!("{name}6"));
        }
        if second {
            let with: Vec<String> = all.iter().map(|name| format!("{name}1")).collect();
            all.extend(with);
        }
        all
    })
}

/// Every name of every service.
pub fn known() -> impl Iterator<Item = String> {
    SERVICES.iter().flat_map(names_of)
}

/// The service with a name.
#[must_use]
pub fn service_named(name: &str) -> Option<&'static Service> {
    if !name.starts_with("CS") || name.len() > 9 {
        return None;
    }
    SERVICES
        .iter()
        .find(|service| names_of(service).any(|known| known == name))
}

impl Service {
    /// Whether the word behind the rule word is needed too: the type of a key
    /// that is made.
    #[must_use]
    pub fn takes_type(&self) -> bool {
        self.names == KEY_GENERATE
    }

    /// The algorithm that the rule words choose, and what the service does
    /// with it. `None` where there is nothing to say.
    #[must_use]
    pub fn read(&self, rules: &Rules) -> Option<(AlgorithmSpec, Option<Function>)> {
        let has = |word: &str| rules.words.iter().any(|given| given == word);
        let of = |list: &[(&'static str, &'static str)]| {
            list.iter()
                .find(|(word, _)| has(word))
                .map(|(_, says)| *says)
        };
        let found = self.words.iter().find(|(word, _, _)| has(word));
        let mut function = found
            .and_then(|(_, _, function)| *function)
            .or(self.function);
        // Tables 312 and 313: the same service also opens and closes data.
        let opens = self.names == "CSFPPKS" && has("DECRYPT");
        let closes = self.names == "CSFPPKV" && has("ENCRYPT");
        if opens || closes {
            function = if opens { DECRYPT } else { ENCRYPT };
        }
        let says = if self.takes_type() && found.is_none() {
            key_of(&rules.words)
        } else {
            match found {
                Some(("RSA-PKCS", _, _)) if opens || closes => "RSA-PKCS1-1.5",
                Some((_, says, _)) => says,
                None if rules.complete => self.default,
                None => self.certain,
            }
        };
        // Without a word for it the mode is CBC, in every table that has one.
        let mode = of(MODES).or(rules.complete.then_some("CBC"));
        let text = says
            .replace(
                "{mode}",
                &mode.map_or(String::new(), |mode| format!("-{mode}")),
            )
            .replace(
                "{in}",
                &mode.map_or(String::new(), |mode| format!(" in {mode} mode")),
            )
            .replace(
                "{hash}",
                &of(HASHES).map_or(String::new(), |hash| format!("-{hash}")),
            );
        if text.is_empty() {
            return None;
        }
        let spec = match text.strip_prefix('?') {
            Some(reason) => AlgorithmSpec::unknown(reason),
            None => names::parse(&text).unwrap_or_else(|| AlgorithmSpec::unknown(text)),
        };
        Some((spec, function))
    }
}

/// Tables 28 to 30: a key of 16 or 24 bytes is one of AES or of Triple DES, by
/// its type.
fn key_of(words: &[String]) -> &'static str {
    let has = |word: &str| words.iter().any(|given| given == word);
    let aes = has("AESDATA") || has("AESTOKEN");
    // `TOKEN` and a type that is not known say nothing.
    let des = [
        "DATA", "DATAC", "DATAM", "DATAMV", "MAC", "MACVER", "EXPORTER", "IMPORTER", "IKEYXLAT",
        "OKEYXLAT", "CIPHER", "DECIPHER", "ENCIPHER", "IPINENC", "OPINENC", "PINGEN", "PINVER",
    ]
    .iter()
    .any(|known| has(known));
    match (has("DOUBLE") || has("KEYLN16"), has("KEYLN24")) {
        (true, _) if aes => "AES-128",
        (_, true) if aes => "AES-192",
        (true, _) | (_, true) if des => "3DES",
        (true, _) | (_, true) => "?3DES or AES by the type of the key",
        _ => LATER,
    }
}

/// The rule words in a text: each stands in eight characters of its own, with
/// blanks behind it.
#[must_use]
pub fn words_in(text: &str) -> Vec<String> {
    let mut words: Vec<String> = Vec::new();
    let mut take = |word: &str| {
        let word = word.trim().to_ascii_uppercase();
        if !word.is_empty() && word.len() <= 8 && !words.contains(&word) {
            words.push(word);
        }
    };
    if text.is_ascii() {
        for part in text.as_bytes().chunks(8).take(32) {
            take(std::str::from_utf8(part).unwrap_or_default());
        }
    }
    for part in text.split_ascii_whitespace().take(32) {
        take(part);
    }
    words
}

// ---- IBM i

/// A call of the cryptographic services of IBM i. The algorithm is a number,
/// in a structure or as the type of a key.
///
/// Source: IBM, "System i Programming, Cryptographic Services APIs", Version 6
/// Release 1,
/// <https://public.dhe.ibm.com/systems/power/docs/systemi/v6r1/en_US/crypt.pdf>
/// (required parameter groups and "Algorithm Description Formats").
#[derive(Debug)]
pub struct SystemCall {
    /// The name of the program and the one of the procedure
    names: [&'static str; 2],
    /// What says the algorithm
    pub by: By,
    /// What the call does
    pub function: Option<Function>,
}

/// What says the algorithm of a call of IBM i.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum By {
    /// The structure at this place, counted from 0; behind it the name of its
    /// format (`ALGD0200`)
    Description(usize),
    /// The number at this place, with the size of the key behind it
    KeyType(usize),
    /// The name of the call
    Name(&'static str),
}

const fn call(
    program: &'static str,
    name: &'static str,
    by: By,
    f: Option<Function>,
) -> SystemCall {
    SystemCall {
        names: [program, name],
        by,
        function: f,
    }
}

const SYSTEM_CALLS: &[SystemCall] = &[
    call("QC3ENCDT", "Qc3EncryptData", By::Description(3), ENCRYPT),
    call("QC3DECDT", "Qc3DecryptData", By::Description(2), DECRYPT),
    call("QC3ENCWM", "Qc3EncryptWithMAC", By::Description(4), ENCRYPT),
    call("QC3DECWM", "Qc3DecryptWithMAC", By::Description(4), DECRYPT),
    call("QC3CALHA", "Qc3CalculateHash", By::Description(3), HASH),
    call("QC3CALHM", "Qc3CalculateHMAC", By::Description(3), TAG),
    call("QC3CALMA", "Qc3CalculateMAC", By::Description(3), TAG),
    call(
        "QC3CALSG",
        "Qc3CalculateSignature",
        By::Description(3),
        SIGN,
    ),
    call("QC3VFYSG", "Qc3VerifySignature", By::Description(5), VERIFY),
    call(
        "QC3CRTAX",
        "Qc3CreateAlgorithmContext",
        By::Description(0),
        None,
    ),
    call("QC3GENSK", "Qc3GenSymmetricKey", By::KeyType(0), KEYGEN),
    call("QC3GENPK", "Qc3GenPKAKeyPair", By::KeyType(0), KEYGEN),
    call("QC3GENKR", "Qc3GenKeyRecord", By::KeyType(2), KEYGEN),
    call("QC3GENDK", "Qc3GenDHKeyPair", By::Name("DH"), KEYGEN),
    call("QC3GENDP", "Qc3GenDHParms", By::Name("DH"), None),
    call(
        "QC3CALDS",
        "Qc3CalculateDHSecretKey",
        By::Name("DH"),
        DERIVE,
    ),
];

/// The names of the calls of IBM i.
pub fn system_calls() -> impl Iterator<Item = &'static str> {
    SYSTEM_CALLS.iter().flat_map(|call| call.names)
}

/// The call of IBM i with a name.
#[must_use]
pub fn system_call(name: &str) -> Option<&'static SystemCall> {
    if !name
        .get(..3)
        .is_some_and(|begin| begin.eq_ignore_ascii_case("QC3"))
    {
        return None;
    }
    SYSTEM_CALLS.iter().find(|call| {
        call.names
            .iter()
            .any(|known| known.eq_ignore_ascii_case(name))
    })
}

/// What a program puts into the structure that describes the algorithm.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Description {
    /// `ALGD0200` and the like
    pub format: Option<String>,
    /// The algorithm: a number of the manual or a name
    pub algorithm: Option<String>,
    /// The mode of a block cipher: a digit or a name
    pub mode: Option<String>,
    /// The way a hash is prepared for RSA
    pub block: Option<String>,
    /// The hash of a signature
    pub hash: Option<String>,
}

/// The number of an algorithm, in all formats and for the type of a key.
fn numbered(number: &str) -> Option<&'static str> {
    Some(match number.trim_start_matches('0') {
        "1" => "MD5",
        "2" => "SHA-1",
        "3" => "SHA-256",
        "4" => "SHA-384",
        "5" => "SHA-512",
        "20" => "DES",
        "21" => "3DES",
        "22" => "AES",
        "23" => "RC2",
        "30" => "RC4",
        "50" | "51" => "RSA",
        _ => return None,
    })
}

/// The algorithm of a number or of a constant (`Qc3_AES`).
fn algorithm_of(text: &str) -> Option<String> {
    if let Some(name) = numbered(text) {
        return Some(name.to_string());
    }
    let word = text.strip_prefix("Qc3_")?;
    let name = names::parse(word).filter(|spec| spec.family != crate::model::Family::Unknown)?;
    Some(name.name())
}

/// "Mode: The mode of operation." CUSP is "a special type of CBC mode".
fn mode_of(text: &str) -> Option<&'static str> {
    Some(match text.trim_start_matches("Qc3_") {
        "0" | "ECB" => "ECB",
        "1" | "6" | "CBC" | "CUSP" => "CBC",
        "2" | "OFB" => "OFB",
        // "CFB 1-bit", "CFB 8-bit", "CFB 64-bit".
        "3" => "CFB1",
        "4" => "CFB8",
        "5" => "CFB",
        "7" | "CTR" => "CTR",
        _ => return None,
    })
}

impl SystemCall {
    /// The algorithm that a structure describes. `None` where the algorithm
    /// was said by the call that made its context (`ALGD0100`).
    #[must_use]
    pub fn described(&self, said: &Description) -> Option<AlgorithmSpec> {
        let format = said.format.as_deref().unwrap_or_default();
        if format == "ALGD0100" {
            return None;
        }
        let by_format = match format {
            // "Valid values: 30 RC4-compatible", "50 RSA": the only ones.
            "ALGD0300" => Some("RC4".to_string()),
            "ALGD0400" => Some("RSA".to_string()),
            _ => None,
        };
        let algorithm = said
            .algorithm
            .as_deref()
            .and_then(algorithm_of)
            .or(by_format);
        let Some(algorithm) = algorithm else {
            let reason = if format == "ALGD0200" {
                "DES or 3DES or AES or RC2 by the algorithm description"
            } else {
                "chosen at run time"
            };
            return Some(AlgorithmSpec::unknown(reason));
        };
        let hash = said.hash.as_deref().and_then(algorithm_of);
        let mode = said.mode.as_deref().and_then(mode_of);
        let text = match (self.function, algorithm.as_str()) {
            (Some(Function::Tag), "AES" | "DES" | "3DES" | "RC2") => {
                return Some(AlgorithmSpec::unknown(format!("MAC with {algorithm}")));
            }
            (Some(Function::Tag), hash) => format!("HMAC-{hash}"),
            (Some(Function::Sign | Function::Verify), "RSA") => {
                // Block type 00 and 01 of PKCS #1.
                match (matches!(said.block.as_deref(), Some("0" | "1")), hash) {
                    (true, Some(hash)) => format!("RSA-PKCS1-1.5-{hash}"),
                    (true, None) => "RSASSA-PKCS1-v1_5".to_string(),
                    (false, Some(hash)) => format!("RSA-{hash}"),
                    (false, None) => "RSA".to_string(),
                }
            }
            (_, "RSA") => match said.block.as_deref() {
                Some("2") => "RSA-PKCS1-1.5".to_string(),
                _ => "RSA".to_string(),
            },
            _ => mode.map_or(algorithm.clone(), |mode| format!("{algorithm}-{mode}")),
        };
        Some(names::parse(&text).unwrap_or_else(|| AlgorithmSpec::unknown(text)))
    }

    /// The algorithm of a key by the number of its type and its size: "For RSA
    /// keys this length is specified in bits. For all other keys it is
    /// specified in bytes." A type that is a hash is a key for HMAC.
    #[must_use]
    pub fn key(&self, kind: Option<&str>, size: Option<u32>) -> AlgorithmSpec {
        let Some(name) = kind.and_then(algorithm_of) else {
            return AlgorithmSpec::unknown("chosen at run time");
        };
        let of_hash = names::parse(&format!("HMAC-{name}"))
            .filter(|_| name.starts_with("SHA") || name.starts_with("MD"));
        if let Some(spec) = of_hash {
            return spec;
        }
        let bits = size.and_then(|size| match name.as_str() {
            "RSA" => Some(size),
            "AES" => size.checked_mul(8),
            _ => None,
        });
        let spec = names::parse(&name).unwrap_or_else(|| AlgorithmSpec::unknown(name));
        match bits.filter(|bits| (128..=16_384).contains(bits)) {
            Some(bits) if spec.key_bits.is_none() => spec.bits(bits),
            _ => spec,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Family;

    fn rules(words: &[&str], complete: bool) -> Rules {
        Rules {
            words: words.iter().map(|word| (*word).to_string()).collect(),
            complete,
        }
    }

    fn read(name: &str, words: &[&str], complete: bool) -> Option<String> {
        let service = service_named(name).unwrap();
        service
            .read(&rules(words, complete))
            .map(|(spec, _)| spec.name())
    }

    /// A slip in a table would come out as a strange text behind "Unknown".
    #[test]
    fn every_rule_word_gives_an_algorithm_or_a_reason_for_review() {
        let more = MODES.iter().chain(HASHES).map(|(word, _)| *word);
        let more: Vec<&str> = more.collect();
        for service in SERVICES {
            for name in names_of(service) {
                let found = service_named(&name).unwrap();
                assert_eq!(found.names, service.names, "{name} stands for two services");
            }
            let check = |words: &[&str], complete: bool, says: &str| {
                let Some((spec, _)) = service.read(&rules(words, complete)) else {
                    assert!(says.is_empty(), "{} {words:?}", service.names);
                    return;
                };
                let name = spec.name();
                assert_eq!(
                    spec.family == Family::Unknown,
                    says.starts_with('?'),
                    "{} {words:?}: {name}",
                    service.names
                );
                assert!(!name.contains(['{', '}', '?', ',']), "{words:?}: {name}");
            };
            for (word, says, _) in service.words {
                assert!(word.len() <= 8, "{word} is longer than a rule word");
                assert_eq!(*word, word.to_ascii_uppercase());
                check(&[word], false, says);
                check(&[word], true, says);
                for other in &more {
                    if !service.words.iter().any(|(known, _, _)| known == other) {
                        check(&[word, other], true, says);
                    }
                }
            }
            if !service.takes_type() {
                check(&[], true, service.default);
                check(&[], false, service.certain);
            }
        }
    }

    #[test]
    fn the_rule_words_choose_as_the_book_says() {
        let length = "Unknown (DES or 3DES in CBC mode by the length of the key)";
        assert_eq!(read("CSNBENC", &[], false).unwrap(), length);
        assert_eq!(read("CSNEDEC", &["CUSP"], true).unwrap(), length);
        assert_eq!(read("CSFOWH1", &["SHA-1", "ONLY"], true).unwrap(), "SHA-1");
        assert_eq!(read("CSNBSYE", &["AES", "ECB"], true).unwrap(), "AES-ECB");
        assert_eq!(read("CSNBSAE", &[], true).unwrap(), "AES-CBC");
        assert_eq!(read("CSNBSAE", &[], false).unwrap(), "AES");
        assert_eq!(read("CSNBKGN", &["KEYLN24", "DATA"], true).unwrap(), "3DES");
        assert_eq!(read("CSNBKGN", &["SINGLE"], true).unwrap(), "DES");
        assert_eq!(
            read("CSNBKGN", &["KEYLN16", "TOKEN"], true).unwrap(),
            "Unknown (3DES or AES by the type of the key)"
        );
        assert_eq!(
            read("CSFPSKE6", &["DES3", "ECB"], true).unwrap(),
            "3DES-ECB"
        );
        assert_eq!(read("CSNBHMG", &["SHA-256"], true).unwrap(), "HMAC-SHA-256");
        assert!(service_named("CSNBXYZ").is_none());
        assert!(service_named("CSNBENC2").is_none());
    }

    #[test]
    fn rule_words_are_read_by_their_eight_places() {
        assert_eq!(
            words_in("AES     CBC     KEY-CLR "),
            ["AES", "CBC", "KEY-CLR"]
        );
        assert_eq!(words_in("SHA-1"), ["SHA-1"]);
        // Two words with no blank between them.
        assert!(words_in("TDES-MACX9.19OPT").contains(&"X9.19OPT".to_string()));
        assert!(words_in("").is_empty());
        // A text that is no rule word chooses nothing.
        let strange = words_in("\u{e4}\u{e4}\u{e4}\u{e4}SHA-1");
        let words: Vec<&str> = strange.iter().map(String::as_str).collect();
        assert_eq!(
            read("CSNBOWH", &words, false).unwrap(),
            "Unknown (chosen at run time)"
        );
        assert!(words_in(&"A ".repeat(100_000)).len() <= 64);
    }

    #[test]
    fn the_numbers_of_ibm_i_are_read() {
        for number in 0..=99 {
            if let Some(name) = numbered(&number.to_string()) {
                let spec = names::parse(name).unwrap();
                assert_ne!(spec.family, Family::Unknown, "{number}");
            }
        }
        for name in system_calls() {
            assert!(system_call(name).is_some(), "{name}");
            assert!(system_call(&name.to_ascii_lowercase()).is_some(), "{name}");
        }
        let encrypt = system_call("Qc3EncryptData").unwrap();
        let said = |format: &str, algorithm: Option<&str>, mode: Option<&str>| Description {
            format: Some(format.to_string()),
            algorithm: algorithm.map(str::to_string),
            mode: mode.map(str::to_string),
            ..Description::default()
        };
        let read = |said: Description| encrypt.described(&said).map(|spec| spec.name());
        assert_eq!(
            read(said("ALGD0200", Some("20"), Some("0"))).unwrap(),
            "DES-ECB"
        );
        assert_eq!(
            read(said("ALGD0200", Some("Qc3_TDES"), Some("1"))).unwrap(),
            "3DES-CBC"
        );
        assert_eq!(
            read(said("ALGD0200", None, None)).unwrap(),
            "Unknown (DES or 3DES or AES or RC2 by the algorithm description)"
        );
        assert_eq!(read(said("ALGD0100", None, None)), None);
        let key = system_call("QC3GENPK").unwrap();
        assert_eq!(key.key(Some("50"), Some(1024)).name(), "RSA-1024");
    }
}
