//! What program code in a language that no reader knows names of
//! cryptography, besides whole texts in quotes and commands: a library that
//! it takes in, and a function or a type with the name of an algorithm.
//!
//! The names of the libraries are those of their own documentation: the
//! Python library reference (`hashlib`, `hmac`, `ssl`) and the packages that
//! the reader of Python knows, the namespace `System.Security.Cryptography`
//! of .NET, `std.crypto` of Zig, `haxe.crypto`, the packages `java.security`
//! and `javax.crypto`, `Cryptokit` of OCaml and `openssl` of Crystal, Nim and
//! Racket. The functions of Solidity are those of "Units and Globally
//! Available Variables". The parts of a notebook are those of "The Notebook
//! file format" (nbformat 4, and `worksheets` and `input` of version 3).

use super::{comments, holds, Look, ALGORITHM, FUNCTION, MAX_DEPTH};
use zeroize::Zeroizing;

/// The language of a notebook, as [`crate::readers::code`] names it.
pub(super) const NOTEBOOK: &str = "Jupyter notebook";
/// The language of a text with programs of Haskell in it, by the same names.
pub(super) const LITERATE_HASKELL: &str = "literate Haskell";

/// What a line names that takes in a library. A function or an algorithm on a
/// later line says more.
pub(super) const LIBRARY: &str = "a cryptographic library";

/// Names of nothing else than an algorithm, in any case.
const ALGORITHMS: &str = "md4 md5 sha1 sha224 sha256 sha384 sha512 ripemd160 rmd160 keccak256 \
     hmac hmacmd5 hmacsha1 hmacsha256 hmacsha384 hmacsha512 ecdsa ed25519 x25519 secp256k1 \
     tripledes desede des3 rc4 arcfour blowfish twofish chacha20 poly1305 pbkdf2 bcrypt scrypt \
     ecrecover";
/// Names that mean something else as well: RSA is also an analysis, DSA a
/// subject of teaching, and `aes` draws in R. They count in capitals or as a
/// name of a type, and with a word that says what is done.
const SHORT: &str = "DES Des AES Aes RSA Rsa rsa DSA Dsa RC2 Rc2 ECDH Ecdh";
const DONE: &str = "new create generate gen keygen newkeys import construct load encrypt decrypt \
     encryptor decryptor sign verify key keys private public provider crypto managed gcm cbc ecb \
     ctr cipher";

/// Libraries, wherever their name stands.
const ANYWHERE: &[&str] = &[
    "System.Security.Cryptography",
    "Org.BouncyCastle",
    "java.security.KeyPairGenerator",
    "java.security.MessageDigest",
    "java.security.Signature",
    "javax.crypto",
    "haxe.crypto",
    "std.crypto",
];
/// Libraries where a line takes them in.
const TAKEN_IN: &str = "Cryptokit openssl nimcrypto node:crypto OpenSSL";
/// The same in a notebook, whose language is nearly always Python.
const TAKEN_IN_PYTHON: &str = "hashlib hmac ssl cryptography Crypto Cryptodome OpenSSL nacl \
     argon2 bcrypt passlib paramiko rsa ecdsa jwt";
/// How such a line begins.
const TAKES_IN: &str =
    "import from open use using uses require include #require #use (require (import @import";

/// Whether a file with this content is worth a look, though none of the
/// words that settings have stands in it.
pub(super) fn may_name(data: &[u8]) -> bool {
    static WORDS: std::sync::LazyLock<Option<regex::bytes::Regex>> =
        std::sync::LazyLock::new(|| {
            regex::bytes::Regex::new(
                "(?-u)hashlib|hmac|[cC]rypto|nacl|keccak|ecrecover|jwt|paramiko|passlib",
            )
            .ok()
        });
    WORDS.as_ref().is_some_and(|words| words.is_match(data))
}

/// What a line of code in a language names, without its comment. The texts in
/// quotes on it are looked at elsewhere.
pub(super) fn names(line: &str, language: &str) -> Option<&'static str> {
    let stands = |name: &str| {
        line.match_indices(name).any(|(at, _)| {
            let before = line.get(..at).and_then(|text| text.chars().next_back());
            let after = line.get(at + name.len()..).and_then(|t| t.chars().next());
            let ends = |c: Option<char>| !c.is_some_and(|c| c.is_alphanumeric() || c == '_');
            ends(before) && ends(after)
        })
    };
    let first = line.split_whitespace().next().unwrap_or("");
    // `use m = MD5.Create()` takes in nothing.
    let takes_in = (holds(TAKES_IN, first) && !line.contains('=')) || line.contains("require(");
    let used = calls(line, language);
    if !takes_in && used.is_some() {
        return used;
    }
    if ANYWHERE.iter().any(|name| stands(name)) {
        return Some(LIBRARY);
    }
    if takes_in {
        // The parts of `digest/md5`, `Crypto.Cipher`, `std/sha1`.
        let mut names = line
            .split(|c: char| {
                c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | ',' | ';')
            })
            .filter(|word| !word.is_empty())
            .take(super::MAX_WORDS);
        let known = if language == NOTEBOOK {
            TAKEN_IN_PYTHON
        } else {
            TAKEN_IN
        };
        if names.any(|name| {
            let library = name.split(['.', '/']).next().unwrap_or(name);
            let is = |list: &str| list.split_ascii_whitespace().any(|own| own == library);
            is(known) || is(TAKEN_IN) || name.split(['.', '/']).any(|part| holds(ALGORITHMS, part))
        }) {
            return Some(LIBRARY);
        }
    }
    used
}

/// Whether what stands in front of a name shows that it belongs to an
/// address: `https://a.example/md5-sha1.html`.
fn in_an_address(before: &str) -> bool {
    let word = before
        .rsplit(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | '(' | '<' | ','))
        .next();
    word.is_some_and(|word| word.contains("://"))
}

/// Whether a line calls a function with the name of an algorithm, or uses
/// something of a type or a module that has it: `MD5.Create()`, `md5Of("x")`,
/// `hashlib.md5(b"x")`, `Digest::MD5`, `(md5 #"x")`.
fn calls(line: &str, language: &str) -> Option<&'static str> {
    // In a shell a name with something behind it is a file (`md5.txt`) or a
    // part of a sentence, and commands are looked at elsewhere.
    if matches!(
        language,
        "C shell" | "CL of IBM i" | "JCL" | "Windows batch" | "fish"
    ) {
        return None;
    }
    let lisp = matches!(language, "Clojure" | "Lisp" | "Racket" | "Scheme");
    let is_name = |c: char| c.is_ascii_alphanumeric() || c == '_';
    // One alone is a sign of a type or of a name in some languages.
    let single = line.matches('\'').count().is_multiple_of(2);
    let mut rest = line;
    let mut before = "";
    let mut words = 0;
    let mut quote: Option<char> = None;
    while words < super::MAX_WORDS {
        // Up to the next name outside of quotes.
        let at = rest.find(is_name)?;
        let (signs, from) = rest.split_at(at);
        for sign in signs.chars() {
            quote = match quote {
                Some(open) if open == sign => None,
                None if matches!(sign, '"' | '`') || (sign == '\'' && single) => Some(sign),
                kept => kept,
            };
        }
        let end = from.find(|c| !is_name(c)).unwrap_or(from.len());
        let (name, after) = from.split_at(end);
        words += 1;
        let whole = line.len() - from.len();
        before = line.get(..whole).unwrap_or(before);
        rest = after;
        // `(md5 x)`
        let in_lisp = lisp && before.ends_with('(') && after.starts_with(' ');
        let names = used(name, before, if in_lisp { "(" } else { after }, lisp);
        if names.is_some() && quote.is_none() && !in_an_address(before) {
            return names;
        }
    }
    None
}

/// What a name between these texts is: a function, a type or a module of
/// cryptography that is used there, or an algorithm that is only named.
fn used(name: &str, before: &str, after: &str, lisp: bool) -> Option<&'static str> {
    let parts = parts(name);
    let mut algorithm = parts.iter().any(|part| holds(ALGORITHMS, part));
    let next = after.trim_start();
    // `sha1/hex` in Clojure. Elsewhere it is a path.
    let member = after
        .strip_prefix('.')
        .or_else(|| after.strip_prefix("::"))
        .or_else(|| after.strip_prefix('/').filter(|_| lisp))
        .filter(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic()));
    if !algorithm && parts.iter().any(|part| exactly(SHORT, part)) {
        // `RSA.generate(`, `RSACryptoServiceProvider(`, `AesGcm.new(`.
        let following = member.map(|rest| {
            let end = rest
                .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
                .unwrap_or(rest.len());
            rest.get(..end).unwrap_or("").to_string()
        });
        let following = following.as_deref().map(self::parts).unwrap_or_default();
        algorithm = parts.iter().chain(&following).any(|part| holds(DONE, part));
    }
    if !algorithm {
        return None;
    }
    // A call, also with a blank in front of what is given to it.
    if next.starts_with('(') || member.is_some() {
        return Some(FUNCTION);
    }
    // `ChecksumType.MD5`, `Digest::MD5`. In small letters it is a field with
    // the checksum of something: `file.md5`. And RC4 is also a code of an
    // answer (`flags.RC4`) and the fourth trial version of a program.
    let named = (before.ends_with('.') || before.ends_with("::"))
        && name.starts_with(|c: char| c.is_ascii_uppercase())
        && !name.eq_ignore_ascii_case("rc4");
    named.then_some(ALGORITHM)
}

/// Whether a list holds a word as it is written.
fn exactly(list: &str, word: &str) -> bool {
    list.split_ascii_whitespace().any(|own| own == word)
}

/// The words that a name is made of: `md5Of` is `md5` and `Of`,
/// `RSACryptoServiceProvider` begins with `RSA`.
fn parts(name: &str) -> Vec<&str> {
    let mut out = Vec::new();
    for piece in name.split('_').filter(|piece| !piece.is_empty()) {
        let bytes = piece.as_bytes();
        let mut start = 0;
        for at in 1..bytes.len() {
            let (Some(last), Some(this)) = (bytes.get(at - 1), bytes.get(at)) else {
                break;
            };
            let next_is_small = bytes.get(at + 1).is_some_and(u8::is_ascii_lowercase);
            let begins = this.is_ascii_uppercase()
                && (last.is_ascii_lowercase() || last.is_ascii_digit() || next_is_small);
            if begins {
                out.push(piece.get(start..at).unwrap_or(""));
                start = at;
            }
        }
        out.push(piece.get(start..).unwrap_or(""));
    }
    out
}

impl Look {
    /// The code of a notebook, up to the first line that names cryptography.
    pub(super) fn notebook(&mut self, text: &str) {
        for cell in code_of_a_notebook(text) {
            // A text of several lines ends with its cell at the latest.
            let size = cell.iter().map(|(_, code)| code.len() + 1).sum();
            let mut code = Zeroizing::new(String::with_capacity(size));
            let mut numbers = Vec::new();
            for (number, part) in &cell {
                for line in part.lines() {
                    code.push_str(line);
                    code.push('\n');
                    numbers.push(*number);
                }
            }
            if let Some(parts) = comments::parts(NOTEBOOK, &code) {
                let number = |index| {
                    let at = usize::try_from(index).ok();
                    at.and_then(|at| numbers.get(at)).copied().unwrap_or(1)
                };
                self.without_comments(&code, &parts, NOTEBOOK, number);
            }
            if self.first.is_some() {
                return;
            }
        }
    }
}

/// The texts in each code cell of a notebook, each with its line in the file.
/// What a cell gave out and the text between the code are left out. Each byte
/// is passed once.
fn code_of_a_notebook(text: &str) -> Vec<Vec<(u64, String)>> {
    let bytes = text.as_bytes();
    let byte = |at: usize| bytes.get(at).copied().unwrap_or(0);
    let mut out = Vec::new();
    // The code of the cell that is open, and whether it is one of code.
    let mut cell: Vec<(u64, String)> = Vec::new();
    let mut is_code = false;
    // The last name at each depth.
    let mut names: Vec<&str> = vec![""];
    let mut too_deep = 0_usize;
    let mut line = 1_u64;
    let mut at = 0;
    while at < bytes.len() {
        match byte(at) {
            b'\n' => line += 1,
            b'{' | b'[' => {
                if names.len() < MAX_DEPTH {
                    names.push("");
                } else {
                    too_deep += 1;
                }
            }
            b'}' | b']' if too_deep > 0 => too_deep -= 1,
            b'}' | b']' => {
                if names.len() > 1 {
                    names.pop();
                }
                // Back in the list of the cells: a cell ends here.
                if matches!(names.as_slice(), [.., "cells", ""]) {
                    if is_code {
                        out.push(std::mem::take(&mut cell));
                    }
                    cell.clear();
                    is_code = false;
                }
            }
            b'"' => {
                let start = at;
                at += 1;
                while at < bytes.len() && byte(at) != b'"' {
                    at += if byte(at) == b'\\' { 2 } else { 1 };
                }
                let quoted = text.get(start..=at.min(bytes.len().saturating_sub(1)));
                let value = quoted
                    .and_then(|text| text.get(1..text.len().saturating_sub(1)))
                    .unwrap_or("");
                let mut next = at + 1;
                while matches!(byte(next), b' ' | b'\t') {
                    next += 1;
                }
                if byte(next) == b':' {
                    at = next;
                    if let Some(name) = names.last_mut().filter(|_| too_deep == 0) {
                        *name = value;
                    }
                } else if too_deep == 0 {
                    let of_cell = |name: &&&str| !name.is_empty();
                    let own = names.iter().rev().find(of_cell).copied().unwrap_or("");
                    match own {
                        "cell_type" => is_code = value == "code",
                        // `input` in version 3.
                        "source" | "input" => {
                            let plain = quoted.and_then(|q| serde_json::from_str::<String>(q).ok());
                            cell.push((line, plain.unwrap_or_else(|| value.to_string())));
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        at += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_function_with_the_name_of_an_algorithm_is_known_in_many_languages() {
        for line in [
            "let m = MD5.Create()",
            "let r = new RSACryptoServiceProvider(1024)",
            "let h = SHA256.HashData(data)",
            "h = hashlib.md5(b\"x\")",
            "k = rsa.generate_private_key(public_exponent=65537, key_size=1024)",
            "c = DES.new(k, DES.MODE_ECB)",
            "auto h = md5Of(\"x\");",
            "let g = Cryptokit.Hash.md5 ()",
            "let k = Mirage_crypto_pk.Rsa.generate ~bits:1024 ()",
            "echo getMD5(\"x\")",
            "data a; h = md5(\"x\"); run;",
            "bytes32 k = keccak256(\"x\");",
            "address s = ecrecover(h, 27, h, h);",
            "d = Digest::MD5.hexdigest(\"x\")",
            "let t = new HMACSHA256(key)",
            "let a = new AesManaged()",
            "use m = MD5.Create()",
            "import hashlib; h = hashlib.md5(b\"x\")",
            "var h = haxe.crypto.Md5.encode(\"x\");",
            "std.crypto.hash.Md5.hash(\"x\", &o, .{});",
        ] {
            assert_eq!(names(line, "F#"), Some(FUNCTION), "{line}");
        }
        assert_eq!(names("(md5 #\"x\")", "Racket"), Some(FUNCTION));
        assert_eq!(names("(sha1/hex x)", "Clojure"), Some(FUNCTION));
        // Named, and not called.
        for line in [
            "var h = Checksum.compute_for_string(ChecksumType.MD5, \"x\");",
            "let a = HashAlgorithmName.SHA256",
            "x = Digest::MD5",
        ] {
            assert_eq!(names(line, "Vala"), Some(ALGORITHM), "{line}");
        }
        for (line, notebook) in [
            ("open System.Security.Cryptography", false),
            ("import hashlib", true),
            ("from Crypto.Cipher import DES", true),
            (
                "from cryptography.hazmat.primitives.asymmetric import rsa",
                true,
            ),
            ("import ssl, socket", true),
            ("import md5", false),
            ("require \"digest/md5\"", false),
            ("(require file/md5)", false),
            ("import nimcrypto/sha2", false),
            ("import haxe.crypto.Md5;", false),
            ("const s = std.crypto.sign;", false),
        ] {
            let language = if notebook { NOTEBOOK } else { "Nim" };
            assert_eq!(names(line, language), Some(LIBRARY), "{line}");
        }
    }

    #[test]
    fn a_name_that_means_something_else_is_none() {
        for line in [
            // The checksum of a file, a drawing, an analysis, a subject.
            "print(row.md5, file.sha256)",
            "md5 = \"aa\"",
            "sha256 = entry[\"sha256\"]",
            "ggplot(df, aes(x='a', y='b'))",
            "g = sns.aes",
            "rsa.corr(a, b)",
            "RSA(model, data)",
            "class DSA(Enum):",
            "des = df.describe()",
            "la.des(x)",
            "print(\"see MD5.Create() and sha1(x)\")",
            "import numpy as np",
            "from sklearn import metrics",
            "open System",
            "import std.stdio;",
            "use strict",
            "key.generate()",
            "import crypto_prices",
            "hash(x)",
            "print('see MD5.Create() and sha1(x)')",
            "if (md5 == x) {",
            "(md5 for md5 in list)",
        ] {
            assert_eq!(names(line, NOTEBOOK), None, "{line}");
        }
        // The code of an answer, a trial version, a path, a file, a sentence.
        for (line, language) in [
            ("elseif rPkt.flags.RC3 and rPkt.flags.RC4 then", "nse"),
            ("v = Version.RC4", "Nim"),
            ("cp /a/md5/table x", "awk"),
            ("certutil -hashfile a.iso x > md5.txt", "Windows batch"),
            ("echo The checksum of MD5 (128 bits)", "Windows batch"),
        ] {
            assert_eq!(names(line, language), None, "{line}");
        }
        // A name with nothing behind it, cut texts, and none at all.
        for line in ["", "(", "md5", "\"", "MD5.", "::MD5::", "(md5", "é.md5é("] {
            let _ = (names(line, "Lisp"), names(line, NOTEBOOK));
        }
    }

    #[test]
    fn a_name_in_an_address_or_in_a_text_of_several_lines_is_no_call() {
        let code = |text: &str, language: &str| {
            let mut look = Look::default();
            look.code(text, language);
            look.result()
        };
        for none in [
            "x = 1\n(https://a.example/2013/md5-sha1.html)\n",
            "description = [[\nIt uses\nmd5 (see RFC 1321), md5.sum(x)\n]]\n",
        ] {
            assert_eq!(code(none, "nse"), None, "{none}");
        }
        assert_eq!(code("let a = \"\"\"\nMD5.Create()\n\"\"\"\n", "F#"), None);
        // The text has an end, and what stands in front of it is code.
        for (text, line) in [
            ("a = [[\nmd5.sum(x)\n]]\nb = md5.sum(x)\n", 4),
            ("a = [[ b ]]\nb = md5.sum(x)\n", 2),
            ("a = \"[[\"\nb = md5.sum(x)\n", 2),
            ("a = \"\\\"[[\"\nb = md5.sum(x)\n", 2),
            ("a = md5.sum([[\nb\n]])\n", 1),
            ("get(\"https://a.example/\" .. md5.sum(x))\n", 1),
        ] {
            assert_eq!(code(text, "lua"), Some((line, FUNCTION)), "{text}");
        }
        // Three quotes are a text of several lines in some languages only.
        let other = "a = \"\"\"\nmd5(x)\n";
        assert_eq!(code(other, "SAS"), Some((2, FUNCTION)));
        // In a notebook such a text ends with its cell at the latest.
        let cell = |lines: &str| format!("{{\"cell_type\":\"code\",\"source\":[{lines}]}}");
        let book = |cells: &[String]| {
            let mut look = Look::default();
            look.notebook(&format!("{{\"cells\":[\n{}\n]}}", cells.join(",\n")));
            look.result()
        };
        let text = cell("\"'''\\n\",\"hashlib.md5(x)\\n\"");
        let open = cell("\"a = '''\\n\",\"hashlib.md5(x)\\n\"");
        let call = cell("\"hashlib.md5(x)\"");
        assert_eq!(book(std::slice::from_ref(&text)), None);
        assert_eq!(book(&[text, open, call]), Some((4, FUNCTION)));
    }

    #[test]
    fn a_name_is_taken_apart_at_its_capitals() {
        assert_eq!(parts("getMD5"), ["get", "MD5"]);
        assert_eq!(parts("md5Of"), ["md5", "Of"]);
        assert_eq!(
            parts("RSACryptoServiceProvider"),
            ["RSA", "Crypto", "Service", "Provider"]
        );
        assert_eq!(parts("SHA1Managed"), ["SHA1", "Managed"]);
        assert_eq!(parts("compute_md5"), ["compute", "md5"]);
        assert_eq!(parts("HMACSHA256"), ["HMACSHA256"]);
        assert!(parts("__").is_empty());
    }

    #[test]
    fn only_the_code_of_a_notebook_is_looked_at() {
        let look = |text: &str| {
            let mut look = Look::default();
            look.notebook(text);
            look.result()
        };
        let book = "{\n \"cells\": [\n  {\n   \"cell_type\": \"markdown\",\n   \"source\": [\n    \
                    \"MD5.Create() and hashlib.md5(x)\\n\"\n   ]\n  },\n  {\n   \"cell_type\": \
                    \"code\",\n   \"outputs\": [{\"text\": [\"hashlib.md5(y)\"]}],\n   \"source\": \
                    [\n    \"import numpy\\n\",\n    \"h = hashlib.md5(b\\\"x\\\")\\n\"\n   ]\n  \
                    }\n ],\n \"nbformat\": 4\n}\n";
        assert_eq!(look(book), Some((14, FUNCTION)));
        // In one line, with the kind behind the code, and version 3.
        let one = "{\"cells\":[{\"source\":\"import hashlib\\nx\",\"cell_type\":\"code\"}]}";
        assert_eq!(look(one), Some((1, LIBRARY)));
        let old = "{\"worksheets\":[{\"cells\":[{\"cell_type\":\"code\",\"input\":[\"import \
                   ssl\"],\"language\":\"python\"}]}]}";
        assert_eq!(look(old), Some((1, LIBRARY)));
        // What is called says more than the library that is taken in.
        let both = "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"import hashlib\\n\",\n\
                    \"h = hashlib.md5(x)\"]}]}";
        assert_eq!(look(both), Some((2, FUNCTION)));
        for none in [
            "{\"cells\":[{\"cell_type\":\"raw\",\"source\":\"import hashlib\"}]}",
            "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"# hashlib.md5(x)\"]}]}",
            // Cut and broken files.
            "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"import hashlib",
            "{\"cells\":[{\"cell_type\":\"code\",\"source\":[\"a\\",
            "]}]}{{{\"",
            "",
        ] {
            assert_eq!(look(none), None, "{none}");
        }
        // As deep as a file wants, in one pass.
        let deep = "[".repeat(200_000) + "\"import hashlib\"" + &"]".repeat(200_000);
        assert_eq!(look(&deep), None);
    }
}
