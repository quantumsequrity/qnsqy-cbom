//! Delphi: the classes and procedures of Indy, DCPcrypt and LockBox.
//!
//! The names and what they stand for are from the public units:
//!
//! - Indy: `IdHashMessageDigest.pas`, `IdHashSHA.pas`, `IdHMACMD5.pas`,
//!   `IdHMACSHA1.pas`,
//!   <https://github.com/IndySockets/Indy/tree/master/Lib/Protocols>
//! - DCPcrypt 2: `DCPcrypt2.pas` and the units of its ciphers and hashes,
//!   <https://github.com/StephenGenusa/DCPCrypt>
//! - LockBox 2: `LbCipher.pas`, `LbClass.pas`, `LbString.pas`, `LbProc.pas`,
//!   `LbRSA.pas`, <https://github.com/jarto/lockbox2/tree/master/source>
//! - LockBox 3: `uTPLb_Constants.pas`, `uTPLb_Codec.pas`, `uTPLb_Hash.pas`,
//!   <https://github.com/TurboPack/LockBox3/tree/master/run>

use std::collections::{HashMap, HashSet};
use std::ops::Range;

use super::split::Kind;
use super::{functions_of, said, Code, Outcome, Value};
use crate::knowledge::names;
use crate::model::{AlgorithmSpec, Class, Family, Function, HashAlg, Mode};

/// The classes that stand for one algorithm.
const CLASSES: &[(&str, &str)] = &[
    ("tidhashmessagedigest2", "MD2"),
    ("tidhashmessagedigest4", "MD4"),
    ("tidhashmessagedigest5", "MD5"),
    ("tidhashsha1", "SHA-1"),
    ("tidhashsha224", "SHA-224"),
    ("tidhashsha256", "SHA-256"),
    ("tidhashsha384", "SHA-384"),
    ("tidhashsha512", "SHA-512"),
    ("tidhmacmd5", "HMAC-MD5"),
    ("tidhmacsha1", "HMAC-SHA-1"),
    ("tidhmacsha224", "HMAC-SHA-224"),
    ("tidhmacsha256", "HMAC-SHA-256"),
    ("tidhmacsha384", "HMAC-SHA-384"),
    ("tidhmacsha512", "HMAC-SHA-512"),
    ("tdcp_md4", "MD4"),
    ("tdcp_md5", "MD5"),
    ("tdcp_sha1", "SHA-1"),
    ("tdcp_sha256", "SHA-256"),
    ("tdcp_sha384", "SHA-384"),
    ("tdcp_sha512", "SHA-512"),
    ("tdcp_ripemd128", "RIPEMD-128"),
    ("tdcp_ripemd160", "RIPEMD-160"),
    ("tdcp_haval", "HAVAL"),
    ("tdcp_tiger", "Tiger"),
    ("tdcp_des", "DES"),
    ("tdcp_3des", "3DES"),
    ("tdcp_rijndael", "AES"),
    ("tdcp_blowfish", "Blowfish"),
    ("tdcp_twofish", "Twofish"),
    ("tdcp_serpent", "Serpent"),
    ("tdcp_cast128", "CAST5"),
    ("tdcp_cast256", "CAST6"),
    ("tdcp_idea", "IDEA"),
    ("tdcp_gost", "GOST 28147-89"),
    ("tdcp_ice", "ICE"),
    ("tdcp_ice2", "ICE"),
    ("tdcp_thinice", "ICE"),
    ("tdcp_mars", "MARS"),
    ("tdcp_misty1", "MISTY1"),
    ("tdcp_rc2", "RC2"),
    ("tdcp_rc4", "RC4"),
    ("tdcp_rc5", "RC5"),
    ("tdcp_rc6", "RC6"),
    ("tdcp_tea", "TEA"),
    ("tlbmd5", "MD5"),
    ("tlbsha1", "SHA-1"),
    ("tlbdes", "DES"),
    ("tlb3des", "3DES"),
    ("tlbblowfish", "Blowfish"),
    ("tlbrijndael", "AES"),
    ("tlbrsa", "RSA"),
    ("tlbrsassa", "RSA"),
    ("tlbdsa", "DSA"),
];

/// The procedures of LockBox 2: how their names begin and end, and the
/// algorithm between. `DESEncryptString` encrypts each block by itself,
/// `DESEncryptStringCBC` chains them. The ciphers LBC, LQC and LSC and the
/// hash LMD are LockBox's own ("LockBox Cipher", "LockBox Quick Cipher",
/// "LockBox message digest").
const CIPHERS: &[(&str, &str, bool)] = &[
    ("tripledes", "3DES", true),
    ("des", "DES", true),
    ("bf", "Blowfish", true),
    ("rdl", "AES", true),
    ("lbc", "LBC of LockBox", false),
    ("lqc", "LQC of LockBox", false),
    ("lsc", "LSC of LockBox", false),
    ("rng32", "RNG32 of LockBox", false),
    ("rng64", "RNG64 of LockBox", false),
];

const HASHES: &[(&str, &str)] = &[("md5", "MD5"), ("sha1", "SHA-1"), ("lmd", "LMD of LockBox")];

/// The names of algorithms and of modes in LockBox 3.
const IDS: &[(&str, &str)] = &[
    ("aes_progid", "native.AES-"),
    ("des_progid", "native.DES"),
    ("tripledes_progid", "native.3DES.2"),
    ("tripledes_ko1_progid", "native.3DES.1"),
    ("blowfish_progid", "native.Blowfish"),
    ("twofish_progid", "native.Twofish"),
    ("xxtea_large_progid", "native.XXTEA.Large.Littleend"),
    ("rsa_progid", "native.RSA"),
    ("ecb_progid", "native.ECB"),
    ("cbc_progid", "native.CBC"),
    ("cfb_progid", "native.CFB"),
    ("cfb8bit_progid", "native.CFB-8bit"),
    ("ctr_progid", "native.CTR"),
    ("ofb_progid", "native.OFB"),
    ("md5_progid", "native.hash.MD5"),
    ("sha1_progid", "native.hash.SHA-1"),
    ("sha224_progid", "native.hash.SHA-224"),
    ("sha256_progid", "native.hash.SHA-256"),
    ("sha384_progid", "native.hash.SHA-384"),
    ("sha512_progid", "native.hash.SHA-512"),
    ("sha512_224_progid", "native.hash.SHA-512/224"),
    ("sha512_256_progid", "native.hash.SHA-512/256"),
];

/// The mode of a word such as `cbc`, `cfbblock`, `cfb8bit` or `CFB-8bit`.
fn mode_of(word: &str) -> Option<Mode> {
    let word = word.to_ascii_lowercase();
    if matches!(word.as_str(), "cfb8bit" | "cfb-8bit") {
        return Some(Mode::Cfb8);
    }
    names::mode(word.get(..3)?)
}

/// The properties of LockBox 3 that take such a name for an algorithm.
const PROPERTIES: &[&str] = &["hashid", "blockcipherid", "streamcipherid"];

/// What a program sets on an object after it made it.
#[derive(Default, Clone)]
struct Settings {
    mode: Option<Mode>,
    bits: Option<u32>,
    hash: Option<&'static str>,
}

/// What this module keeps while a file is read.
#[derive(Default)]
pub(super) struct Pascal {
    settings: Option<HashMap<String, Settings>>,
    /// The classes that the file makes objects of
    made: HashSet<String>,
    /// The classes of which a declaration was taken
    declared: HashSet<String>,
}

/// The names that this module looks at.
pub(super) fn names_of_calls() -> Vec<String> {
    let mut all: Vec<String> = CLASSES
        .iter()
        .map(|(name, _)| (*name).to_string())
        .collect();
    all.extend(PROPERTIES.iter().map(|name| (*name).to_string()));
    for (short, _, chained) in CIPHERS {
        for name in ["string", "stringex", "file", "stream"] {
            all.push(format!("{short}encrypt{name}"));
        }
        for name in ["stringcbc", "stringcbcex", "filecbc", "streamcbc"] {
            all.push(format!("{short}encrypt{name}"));
        }
        all.push(format!("encrypt{short}"));
        all.push(format!("encrypt{short}cbc"));
        if *chained {
            all.push(format!("encrypt{short}3key"));
            all.push(format!("encrypt{short}cbc3key"));
        }
    }
    for (short, _) in HASHES {
        for before in ["hash", "stringhash", "streamhash", "init"] {
            all.push(format!("{before}{short}"));
        }
        all.push(format!("generate{short}key"));
    }
    for size in ["", "ex", "128", "256", "512", "768", "1024", "2048", "3072"] {
        all.push(format!("encryptrsa{size}"));
        all.push(format!("decryptrsa{size}"));
    }
    for name in [
        "rsaencryptfile",
        "rsaencryptstream",
        "rsaencryptstring",
        "generatersakeys",
        "generatersakeysex",
    ] {
        all.push(name.to_string());
    }
    all
}

/// The algorithm of a procedure of LockBox 2, with what it does.
fn procedure(name: &str) -> Option<(String, Option<Function>)> {
    for (short, algorithm) in HASHES {
        let hashes = ["hash", "stringhash", "streamhash", "init"]
            .iter()
            .any(|before| name.strip_prefix(before) == Some(short));
        if hashes || name == format!("generate{short}key") {
            return Some(((*algorithm).to_string(), Some(Function::Digest)));
        }
    }
    if name.starts_with("generatersakeys") {
        return Some(("RSA".to_string(), Some(Function::Keygen)));
    }
    if let Some(size) = name.strip_prefix("encryptrsa") {
        return Some((with_size(size), Some(Function::Encrypt)));
    }
    if let Some(size) = name.strip_prefix("decryptrsa") {
        return Some((with_size(size), Some(Function::Decrypt)));
    }
    if name.starts_with("rsaencrypt") {
        return Some(("RSA".to_string(), None));
    }
    let (short, rest) = match name.split_once("encrypt") {
        Some(("", behind)) => CIPHERS
            .iter()
            .find_map(|(short, _, _)| Some((*short, behind.strip_prefix(short)?)))?,
        Some((before, behind)) => (before, behind),
        None => return None,
    };
    let (_, algorithm, known) = CIPHERS.iter().find(|(known, _, _)| *known == short)?;
    let mode = if rest.contains("cbc") { "CBC" } else { "ECB" };
    Some(if *known {
        (format!("{algorithm}-{mode}"), None)
    } else {
        ((*algorithm).to_string(), None)
    })
}

fn with_size(size: &str) -> String {
    if size.is_empty() || size == "ex" {
        "RSA".to_string()
    } else {
        format!("RSA-{size}")
    }
}

impl Code<'_> {
    /// Reads a word of one of these libraries. Whether it was one.
    pub(super) fn word_in_pascal(&mut self, at: usize) -> bool {
        let word = self.text(at).to_ascii_lowercase();
        if let Some((_, algorithm)) = CLASSES.iter().find(|(name, _)| *name == word) {
            self.class_of_pascal(at, &word, algorithm);
            return true;
        }
        let gives = self.is_sign(at + 1, ":") && self.is_sign(at + 2, "=");
        if gives && PROPERTIES.contains(&word.as_str()) {
            self.property_of_lockbox(at);
            return true;
        }
        if !self.is_sign(at + 1, "(")
            || self.is_joint_before(at)
            || self.own.contains(&word)
            || self.before(at).is_some_and(|before| {
                self.is_word(before, "procedure") || self.is_word(before, "function")
            })
        {
            return false;
        }
        let Some((algorithm, function)) = procedure(&word) else {
            return false;
        };
        let mut spec =
            names::parse(&algorithm).unwrap_or_else(|| AlgorithmSpec::unknown(algorithm));
        if word == "generatersakeysex" {
            let arguments = self.arguments(at);
            let size = arguments
                .get(2)
                .and_then(|part| self.word(self.next(part.start)))
                .and_then(size_of);
            spec = spec.maybe_bits(size);
        }
        let symbol = self.text(at).to_string();
        self.add(at, spec, function, symbol, false);
        true
    }

    /// A class: an object of it is made, a variable is declared, or the class
    /// is given to a call (`Cipher.InitStr(Key, TDCP_sha1)`).
    fn class_of_pascal(&mut self, at: usize, class: &str, algorithm: &str) {
        let before = self.before(at);
        let creates = self.is_sign(at + 1, ".") && self.is_word(at + 2, "Create");
        let behind = self.next(at + 1);
        let declares =
            before.is_some_and(|before| self.is_sign(before, ":")) && self.is_sign(behind, ";");
        let given = !creates
            && before.is_some_and(|before| self.is_sign(before, ",") || self.is_sign(before, "("))
            && (self.is_sign(behind, ")") || self.is_sign(behind, ","));
        if !(creates || declares || given) {
            return;
        }
        let mut symbol = self.text(at).to_string();
        let variable = if creates {
            symbol.push_str(".Create");
            // `Cipher := TDCP_des.Create(nil)`
            before
                .filter(|before| self.is_sign(*before, "="))
                .and_then(|equal| self.before(equal))
                .and_then(|colon| self.before(colon))
        } else if declares {
            if self.pascal.made.is_empty() {
                self.pascal.made = self.classes_made();
            }
            // The place where the object is made says more.
            if self.pascal.made.contains(class) || !self.pascal.declared.insert(class.to_string()) {
                return;
            }
            before.and_then(|colon| self.before(colon))
        } else {
            // A class in the head of a procedure or of another class.
            let inside = self.brackets_of_a_declaration(at);
            if inside {
                return;
            }
            None
        };
        let Some(mut spec) =
            names::parse(algorithm).or_else(|| Some(AlgorithmSpec::unknown(algorithm)))
        else {
            return;
        };
        let settings = variable
            .and_then(|name| self.word(name))
            .map(str::to_ascii_lowercase)
            .and_then(|name| self.settings_of(&name));
        if let Some(settings) = settings {
            // "HashMethod": MD5 where the program sets none.
            if class == "tlbrsassa" {
                let hash = settings.hash.unwrap_or("MD5");
                spec = names::parse(&format!("RSA-{hash}")).unwrap_or(spec);
            }
            let block = spec.class() == Class::Symmetric && algorithm != "RC4";
            if block && spec.mode.is_none() {
                spec = spec.maybe_mode(settings.mode);
            }
            if spec.key_bits.is_none() && !matches!(algorithm, "DES" | "3DES") {
                spec = spec.maybe_bits(settings.bits);
            }
        }
        let function = functions_of(&spec);
        self.add(at, spec, function, symbol, false);
    }

    /// Whether the brackets around a token belong to the head of a class or
    /// of a procedure.
    fn brackets_of_a_declaration(&self, at: usize) -> bool {
        let Some(open) = (at.saturating_sub(60)..at)
            .rev()
            .find(|before| self.is_sign(*before, "("))
        else {
            return true;
        };
        let Some(name) = self.before(open) else {
            return true;
        };
        self.is_word(name, "class")
            || self.is_word(name, "interface")
            || self.before(name).is_some_and(|before| {
                ["procedure", "function", "constructor"]
                    .iter()
                    .any(|word| self.is_word(before, word))
            })
    }

    /// The classes with a `.Create` behind them.
    fn classes_made(&self) -> HashSet<String> {
        // Never empty, so that it is made once.
        let mut made = HashSet::from([String::new()]);
        for at in 0..self.tokens.len() {
            if self.is_sign(at + 1, ".") && self.is_word(at + 2, "Create") {
                if let Some(word) = self.word(at) {
                    made.insert(word.to_ascii_lowercase());
                }
            }
        }
        made
    }

    /// What the file sets on the object of a variable.
    fn settings_of(&mut self, variable: &str) -> Option<Settings> {
        if self.pascal.settings.is_none() {
            self.pascal.settings = Some(self.settings_of_file());
        }
        self.pascal
            .settings
            .as_ref()
            .and_then(|all| all.get(variable))
            .cloned()
            .or_else(|| Some(Settings::default()))
    }

    fn settings_of_file(&mut self) -> HashMap<String, Settings> {
        let mut all: HashMap<String, Settings> = HashMap::new();
        for at in 2..self.tokens.len() {
            if !self.is_sign(at - 1, ".") {
                continue;
            }
            let (Some(owner), Some(word)) = (self.word(at - 2), self.word(at)) else {
                continue;
            };
            let owner = owner.to_ascii_lowercase();
            let word = word.to_ascii_lowercase();
            let gives = self.is_sign(at + 1, ":") && self.is_sign(at + 2, "=");
            let value = self.next(at + 3);
            let given = self.word(value).map(str::to_ascii_lowercase);
            let mut new = Settings::default();
            match (word.as_str(), given.as_deref()) {
                ("ciphermode", Some(given)) if gives => {
                    // `cmCBC`, `cmCFB8bit`, `cmCFBblock`
                    new.mode = given.strip_prefix("cm").and_then(mode_of);
                }
                ("keysize", Some(given)) if gives => new.bits = size_of(given),
                ("hashmethod", Some("hmmd5")) if gives => new.hash = Some("MD5"),
                ("hashmethod", Some("hmsha1")) if gives => new.hash = Some("SHA-1"),
                ("chainmodeid", _) if gives => {
                    new.mode = self
                        .id_of_lockbox(value)
                        .and_then(|id| mode_of(id.strip_prefix("native.")?));
                }
                // `Init(const Key; Size: longword; InitVector: pointer)`,
                // the size in bits.
                ("init", _) if self.is_sign(at + 1, "(") => {
                    let size = self
                        .arguments(at)
                        .get(1)
                        .cloned()
                        .map(|part| self.value(part, 0));
                    if let Some(Value::Number(size)) = size {
                        new.bits = Some(size).filter(|size| (40..=448).contains(size));
                    }
                }
                _ if self.is_sign(at + 1, "(") => {
                    let name = word
                        .strip_prefix("encrypt")
                        .or_else(|| word.strip_prefix("decrypt"));
                    if let Some(name @ ("ecb" | "cbc" | "cfb8bit" | "cfbblock" | "ofb" | "ctr")) =
                        name
                    {
                        new.mode = mode_of(name);
                    }
                }
                _ => {}
            }
            let have = all.entry(owner).or_default();
            have.mode = have.mode.or(new.mode);
            have.bits = have.bits.or(new.bits);
            have.hash = have.hash.or(new.hash);
        }
        all
    }

    /// The name of LockBox 3 at a token: a text, or one of its constants,
    /// also inside `Format(AES_ProgId, [256])`.
    fn id_of_lockbox(&self, at: usize) -> Option<String> {
        let end = (at..at + 16)
            .find(|at| self.is_sign(*at, ";") || self.kind(*at).is_none())
            .unwrap_or(at + 16);
        let mut id = None;
        let mut size = None;
        for at in at..end {
            match self.kind(at) {
                Some(Kind::Text) => {
                    let text = self.plain_text(at)?;
                    if text.starts_with("native.") {
                        id = Some(text.to_string());
                    }
                }
                Some(Kind::Word) => {
                    let word = self.text(at).to_ascii_lowercase();
                    if let Some((_, text)) = IDS.iter().find(|(name, _)| *name == word) {
                        id = Some((*text).to_string());
                    }
                }
                Some(Kind::Number) => size = Some(self.text(at).to_string()),
                _ => {}
            }
        }
        let id = id?;
        Some(match size {
            Some(size) if id.ends_with('-') => format!("{id}{size}"),
            _ => id,
        })
    }

    /// `Codec.BlockCipherId := 'native.AES-256';`
    fn property_of_lockbox(&mut self, at: usize) {
        let value = self.next(at + 3);
        let owner = at
            .checked_sub(2)
            .and_then(|owner| self.word(owner))
            .map(str::to_ascii_lowercase);
        let symbol = self.text(at).to_string();
        let Some(id) = self.id_of_lockbox(value) else {
            // `StreamCipherId := BlockCipher_ProgId` says that a block cipher
            // follows. Another variable is chosen at run time.
            let word = self.word(value).unwrap_or_default();
            if !word.to_ascii_lowercase().ends_with("_progid") && !word.is_empty() {
                self.settle(at, Outcome::AtRunTime, None, symbol);
            }
            return;
        };
        let name = id
            .strip_prefix("native.")
            .map_or(id.as_str(), |name| {
                name.strip_prefix("hash.").unwrap_or(name)
            })
            .trim_end_matches('-');
        // `3DES.1`, `XXTEA.Large.Littleend`
        let name = name.split('.').next().unwrap_or(name);
        let spec = names::parse(name).or_else(|| said(name).map(AlgorithmSpec::unknown));
        let Some(mut spec) = spec else { return };
        if spec.class() == Class::Symmetric && spec.mode.is_none() {
            let mode = owner
                .and_then(|owner| self.settings_of(&owner))
                .and_then(|settings| settings.mode);
            spec = spec.maybe_mode(mode);
        }
        let function = functions_of(&spec);
        self.settle(at, Outcome::Known(spec), function, symbol);
    }

    /// The options of a cipher of Perl's `Crypt::CBC`: the name of the cipher
    /// stands behind `-cipher`, or behind the key in the way of the versions
    /// before 2.0. "For convenience, you may omit the initial "Crypt::" part
    /// of the package name."
    /// <https://metacpan.org/pod/Crypt::CBC>
    pub(super) fn chained_cipher_of_perl(&mut self, at: usize) {
        let arguments = self.arguments(at);
        let first = arguments.first().cloned();
        let is_option = |code: &Self, part: &Range<usize>| {
            let at = code.next(part.start);
            code.is_sign(at, "-") || code.is_sign(at, "{") || code.text(at).starts_with('-')
        };
        let options = first.as_ref().is_some_and(|part| is_option(self, part));
        let (list, is_open) = self.options_of_chained_cipher(&arguments);
        // Of two options with one name the last one counts.
        let named = self
            .option_of_perl(&list, "cipher")
            .or_else(|| self.named(&arguments, "cipher"));
        let part = if named.is_some() {
            named
        } else if options {
            None
        } else if let Some(part) = arguments.get(1) {
            Some(part.clone())
        } else {
            // `new Crypt::CBC($key => 'DES')`
            first.and_then(|part| {
                let joint = (part.start..part.end)
                    .find(|at| self.is_sign(*at, "=") && self.is_sign(*at + 1, ">"))?;
                Some(joint + 2..part.end)
            })
        };
        // `new($options)`: a list by its place, or a passphrase alone.
        let is_a_variable = arguments.len() == 1
            && arguments
                .iter()
                .any(|part| self.text(self.next(part.start)).starts_with('$'));
        let mode = self
            .option_of_perl(&list, "chain_mode")
            .or_else(|| self.named(&arguments, "chain_mode"));
        let mode = match mode {
            Some(part) => self.mode(&part),
            None => Some(Mode::Cbc),
        };
        let is_named = part
            .as_ref()
            .is_none_or(|part| matches!(self.value(part.clone(), 0), Value::Name(_)));
        let outcome = match part.map(|part| self.value(part, 0)) {
            // What the list holds is not seen: it can name the cipher.
            None if is_open || is_a_variable => Outcome::AtRunTime,
            // The default of the module changed with its versions.
            None => Outcome::Known(AlgorithmSpec::unknown("the default cipher of Crypt::CBC")),
            Some(Value::Name(name)) => {
                let short = name.rsplit("::").next().unwrap_or(&name);
                match names::parse(short).or_else(|| said(short).map(AlgorithmSpec::unknown)) {
                    Some(spec) if spec.mode.is_none() => Outcome::Known(spec.maybe_mode(mode)),
                    Some(spec) => Outcome::Known(spec),
                    None => Outcome::AtRunTime,
                }
            }
            Some(_) => Outcome::AtRunTime,
        };
        self.settle(at, outcome, None, "Crypt::CBC->new".to_string());
        if !is_open {
            self.key_of_chained_cipher(at, &list, is_named);
        }
    }

    /// The options of a call of `Crypt::CBC`, and whether a list from
    /// elsewhere is among them.
    fn options_of_chained_cipher(&self, arguments: &[Range<usize>]) -> (Vec<Range<usize>>, bool) {
        // `new({ -key => ... })`: the options stand inside.
        let first = arguments.first().map(|part| self.next(part.start));
        let inside = first.filter(|open| arguments.len() == 1 && self.is_sign(*open, "{"));
        let options = match inside {
            Some(open) => self.parts(open + 1, self.closes(open).unwrap_or(open + 1)),
            None => arguments.to_vec(),
        };
        // `new(%options, -iter => 500)`: what the list holds is not seen.
        let is_open = options.iter().any(|part| {
            let first = self.next(part.start);
            self.is_sign(first, "%")
                || self.is_sign(first, "@")
                || self.text(first).starts_with(['%', '@'])
        });
        (options, is_open)
    }

    /// How `Crypt::CBC` makes the key out of the passphrase: `-pbkdf`, and
    /// without it "opensslv1", a series of MD5 hashes. `-literal_key => 1` and
    /// `-pbkdf => 'none'` take the key as it is. By `CBC.pm` 3.07 and the
    /// modules in `Crypt/CBC/PBKDF`.
    fn key_of_chained_cipher(&mut self, at: usize, options: &[Range<usize>], is_named: bool) {
        if self.closes(at + 1).is_none() {
            return;
        }
        let symbol = "Crypt::CBC->new".to_string();
        let derives = Some(Function::Keyderive);
        let set = |code: &mut Self, name: &str| {
            let part = code.option_of_perl(options, name)?;
            Some(code.value(part, 0))
        };
        // What Perl takes for false: `0`, `''` and `'0'`.
        let is_false = |value: &Value| match value {
            Value::Number(number) => *number == 0,
            Value::Name(text) => matches!(text.as_str(), "" | "0"),
            Value::Open | Value::Missing => false,
        };
        let method = match set(self, "pbkdf").filter(|value| !is_false(value)) {
            Some(Value::Name(method)) => method,
            Some(_) => {
                self.settle(at, Outcome::AtRunTime, derives, symbol);
                return;
            }
            None => {
                // `new($key, 'DES')` and `new($key => 'DES')` of the versions
                // before 2.0
                let joined = options
                    .iter()
                    .flat_map(|part| part.clone())
                    .any(|at| self.is_sign(at, "=") && self.is_sign(at + 1, ">"));
                let of_a_variable = options
                    .first()
                    .is_some_and(|part| self.text(self.next(part.start)).starts_with('$'));
                let by_place = of_a_variable && options.len() == if joined { 1 } else { 2 };
                let has_words = by_place
                    || ["pass", "key"]
                        .iter()
                        .any(|name| self.option_of_perl(options, name).is_some());
                // A cipher object has its key already.
                if !has_words || !is_named {
                    return;
                }
                let literal = set(self, "literal_key");
                let again = set(self, "regenerate_key");
                let is_literal = literal.as_ref().is_some_and(|value| !is_false(value))
                    || again
                        .as_ref()
                        .is_some_and(|value| is_false(value) || *value == Value::Open);
                if is_literal {
                    return;
                }
                match set(self, "header") {
                    Some(Value::Name(header)) if header == "randomiv" => header,
                    Some(Value::Open) => return,
                    _ => "opensslv1".to_string(),
                }
            }
        };
        let of_openssl = |digest| AlgorithmSpec::new(Family::EvpBytesToKey).with_digest(digest);
        let spec = match method.as_str() {
            "opensslv1" => of_openssl(HashAlg::Md5),
            "opensslv2" => of_openssl(HashAlg::Sha256),
            // MD5 of the passphrase without a salt, and MD5 of that
            "randomiv" | "nosalt" => match names::parse("MD5") {
                Some(spec) => spec,
                None => return,
            },
            "pbkdf2" => {
                let hash = self.hash_of_pbkdf2(options);
                let name = hash.map_or_else(
                    || "PBKDF2".to_string(),
                    |hash| format!("PBKDF2-HMAC-{hash}"),
                );
                let Some(spec) = names::parse(&name) else {
                    return;
                };
                let rounds = match self.option_of_perl(options, "iter") {
                    None => Some(10_000),
                    Some(part) => self.worked_out(part, 0),
                };
                self.add(at, spec, derives, symbol, false);
                // 0 is false, and the default is taken.
                if let Some(rounds) = rounds {
                    self.state_rounds(if rounds == 0 { 10_000 } else { rounds });
                }
                return;
            }
            _ => return,
        };
        self.add(at, spec, derives, symbol, false);
    }

    /// The value of an option of Perl. Of two with one name the last one
    /// counts, as in every hash of Perl.
    fn option_of_perl(&self, options: &[Range<usize>], name: &str) -> Option<Range<usize>> {
        options.iter().rev().find_map(|part| {
            let key = self.next(part.start);
            let key = key + usize::from(self.is_sign(key, "-"));
            let known = self.text(key).trim_start_matches('-').to_ascii_lowercase() == name;
            let joint = key + 1;
            let gives = self.is_sign(joint, "=") && self.is_sign(joint + 1, ">");
            (known && gives && joint + 2 < part.end).then(|| joint + 2..part.end)
        })
    }

    /// The hash function that `-hasher` gives to PBKDF2, `HMACSHA2` with 256
    /// bits without it. `None` for one that is not known.
    fn hash_of_pbkdf2(&mut self, options: &[Range<usize>]) -> Option<String> {
        let Some(part) = self.option_of_perl(options, "hasher") else {
            return Some("SHA-256".to_string());
        };
        // `Crypt::PBKDF2::Hash::HMACSHA2->new(sha_size => 512)`,
        // `'HMACSHA1'`
        let (at, class) = part.clone().find_map(|at| {
            let class = self.text(at).rsplit("::").next().unwrap_or("");
            class.starts_with("HMACSHA").then_some((at, class))
        })?;
        let size = if self.is_word(at + 3, "new") && self.is_sign(at + 4, "(") {
            let inside = self.parts(at + 5, self.closes(at + 4)?);
            match self.option_of_perl(&inside, "sha_size") {
                Some(size) => Some(self.worked_out(size, 0)?),
                None => None,
            }
        } else {
            None
        };
        match (class, size.unwrap_or(256)) {
            ("HMACSHA1", _) => Some("SHA-1".to_string()),
            ("HMACSHA2", size @ (224 | 256 | 384 | 512)) => Some(format!("SHA-{size}")),
            ("HMACSHA3", size @ (224 | 256 | 384 | 512)) => Some(format!("SHA3-{size}")),
            _ => None,
        }
    }
}

/// `ks256`, `aks1024`: a size in LockBox 2.
fn size_of(word: &str) -> Option<u32> {
    let word = word.to_ascii_lowercase();
    let size = word
        .strip_prefix("aks")
        .or_else(|| word.strip_prefix("ks"))?;
    size.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfb_of_eight_bits_is_a_mode_of_its_own() {
        for (word, want) in [
            ("cfb8bit", Some(Mode::Cfb8)),
            ("CFB-8bit", Some(Mode::Cfb8)),
            ("cfbblock", Some(Mode::Cfb)),
            ("CFB", Some(Mode::Cfb)),
            ("CBC", Some(Mode::Cbc)),
            ("xx", None),
        ] {
            assert_eq!(mode_of(word), want, "{word}");
        }
    }

    #[test]
    fn every_name_that_is_looked_at_stands_for_something() {
        let mut unknown: Vec<String> = Vec::new();
        for (name, algorithm) in CLASSES {
            assert_eq!(*name, name.to_ascii_lowercase());
            let spec = names::parse(algorithm);
            if spec.is_none_or(|spec| spec.family == crate::model::Family::Unknown) {
                unknown.push((*algorithm).to_string());
            }
        }
        unknown.sort();
        unknown.dedup();
        assert_eq!(unknown, ["HAVAL", "ICE", "MARS", "MISTY1", "TEA", "Tiger"]);
        for (name, algorithm) in [
            ("desencryptstring", "DES-ECB"),
            ("desencryptstringcbcex", "DES-CBC"),
            ("tripledesencryptfile", "3DES-ECB"),
            ("encrypttripledescbc3key", "3DES-CBC"),
            ("encryptrdlcbc", "AES-CBC"),
            ("bfencryptstreamcbc", "Blowfish-CBC"),
            ("encryptlbccbc", "LBC of LockBox"),
            ("stringhashmd5", "MD5"),
            ("generatesha1key", "SHA-1"),
            ("encryptrsa512", "RSA-512"),
        ] {
            assert_eq!(
                procedure(name).map(|(name, _)| name),
                Some(algorithm.into())
            );
        }
        assert!(procedure("encryptthis").is_none());
        for name in names_of_calls() {
            let known = CLASSES.iter().any(|(class, _)| *class == name)
                || PROPERTIES.contains(&name.as_str())
                || procedure(&name).is_some();
            assert!(known, "{name}");
        }
    }

    #[test]
    fn keys_of_crypt_cbc() {
        use crate::readers::code::tests::{found, scanned, NOW};
        let perl = |body: &str| found("a.pl", &format!("use Crypt::CBC;\n{body}\n"));
        let des = "DES-CBC@2";
        let md5 = "EVP_BytesToKey-MD5@2";
        for (options, want) in [
            // Without a word it is opensslv1.
            ("-pass => $p, -cipher => 'Crypt::DES'", &[des, md5][..]),
            ("{ key => $p, cipher => 'DES' }", &[des, md5][..]),
            ("$key, 'DES'", &[des, md5][..]),
            ("$key => 'DES'", &[des, md5][..]),
            ("-pass => $p, -cipher => 'DES', -pbkdf => 'opensslv1'", &[des, md5][..]),
            ("-key => $p, -cipher => 'DES', -pbkdf => ''", &[des, md5][..]),
            ("-key => $p, -cipher => 'DES', -literal_key => 0", &[des, md5][..]),
            (
                "-pass => $p, -cipher => 'DES', -pbkdf => 'opensslv2'",
                &[des, "EVP_BytesToKey-SHA-256@2"][..],
            ),
            ("-pass => $p, -cipher => 'DES', -pbkdf => 'randomiv'", &[des, "MD5@2"][..]),
            ("-key => $p, -cipher => 'DES', -header => 'randomiv'", &[des, "MD5@2"][..]),
            (
                "-pass => $p, -cipher => 'DES', -pbkdf => 'pbkdf2'",
                &[des, "PBKDF2-SHA-256@2"][..],
            ),
            (
                "-pass => $p, -cipher => 'DES', -pbkdf => 'pbkdf2', -hasher => Crypt::PBKDF2::Hash::HMACSHA2->new(sha_size => 512)",
                &[des, "PBKDF2-SHA-512@2"][..],
            ),
            (
                "-pass => $p, -cipher => 'DES', -pbkdf => 'pbkdf2', -hasher => 'HMACSHA1'",
                &[des, "PBKDF2-SHA-1@2"][..],
            ),
            (
                "-pass => $p, -cipher => 'DES', -pbkdf => 'pbkdf2', -hasher => $h",
                &[des, "PBKDF2@2"][..],
            ),
            // Set twice: the last one counts.
            (
                "-pass => $p, -cipher => 'DES', -pbkdf => 'opensslv1', -pbkdf => 'pbkdf2'",
                &[des, "PBKDF2-SHA-256@2"][..],
            ),
            // No derivation, or none that the file shows.
            ("-key => $k, -cipher => 'DES', -pbkdf => 'none', -iv => $iv", &[des][..]),
            ("-key => $k, -cipher => 'DES', -literal_key => 1", &[des][..]),
            ("-key => $k, -cipher => 'DES', -literal_key => $l", &[des][..]),
            ("-key => $k, -cipher => 'DES', -regenerate_key => 0", &[des][..]),
            ("-key => $k, -cipher => 'DES', -header => $h", &[des][..]),
            ("%more, -key => $k, -cipher => 'DES'", &[des][..]),
            ("-cipher => 'DES'", &[des][..]),
            // The cipher and the mode that count are the last ones too.
            (
                "-pass => $p, -cipher => 'Blowfish', -cipher => 'DES', -pbkdf => 'pbkdf2'",
                &[des, "PBKDF2-SHA-256@2"][..],
            ),
            (
                "{-key => $k, -literal_key => 1, -chain_mode => 'ofb', -Cipher => 'DES', -chain_mode => 'ctr'}",
                &["DES-CTR@2"][..],
            ),
            // A list from elsewhere can name the cipher.
            ("%options", &["Unknown (chosen at run time)@2"][..]),
            ("{ %$options, -pass => $p }", &["Unknown (chosen at run time)@2"][..]),
            ("$options", &["Unknown (chosen at run time)@2"][..]),
            // Nothing is open here: the module has a default.
            (
                "-pass => $p",
                &["EVP_BytesToKey-MD5@2", "Unknown (the default cipher of Crypt::CBC)@2"][..],
            ),
        ] {
            assert_eq!(perl(&format!("my $c = Crypt::CBC->new({options});")), want, "{options}");
        }
        for body in [
            "# my $c = Crypt::CBC->new(-key => $k, -cipher => 'DES');",
            "=pod\n\n Crypt::CBC->new(-key => $k, -cipher => 'DES');\n\n=cut",
        ] {
            assert!(perl(body).is_empty(), "{body}");
        }
        let rounds = |iter: &str| {
            let text = format!(
                "use Crypt::CBC;\nmy $c = Crypt::CBC->new(\n  -pass => $p,\n  -cipher => 'Rijndael',\n  -pbkdf => 'pbkdf2'{iter});\n"
            );
            let all = scanned(&[("a.pl", &text)], &crate::scan::ScanOptions::at(NOW));
            let kept = all
                .assets()
                .find(|asset| asset.name == "PBKDF2-SHA-256")
                .map(|asset| asset.properties.get("protection.kdf.iterations").cloned());
            kept.expect("PBKDF2").unwrap_or_default()
        };
        assert_eq!(rounds(", -iter => 500"), "500");
        assert_eq!(rounds(", -iter => 1_000 # no\n"), "1000");
        assert_eq!(rounds(""), "10000");
        assert_eq!(rounds(", -iter => $n"), "");
        assert_eq!(rounds(", -iter => 500, -iter => 20_000"), "20000");
    }
}
