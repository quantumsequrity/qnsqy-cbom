//! The algorithms of SSH that a program asks for by their names: libssh and
//! libssh2 in C, JSch in Java, `golang.org/x/crypto/ssh` in Go, and the
//! command `ssh` in scripts. For JSch also the keys that a program makes.
//!
//! The names are those of the settings of OpenSSH and are read by the same
//! table. A list that begins with `-` takes something out of the default and
//! turns nothing on.
//!
//! Sources, read on 22 December 2026: libssh, `ssh_options_set` and
//! `src/options.c`; libssh2, `libssh2_session_method_pref(3)` and
//! `libssh2.h`; JSch (com.github.mwiede), `JSch.java`, `Session.java` and
//! `KeyPair.java`, the last one also as in com.jcraft 0.1.55;
//! `golang.org/x/crypto/ssh` 0.52, `common.go` and `keys.go`; OpenSSH,
//! `ssh(1)` and `ssh_config(5)`.

use std::collections::BTreeSet;
use std::ops::Range;

use super::split::Kind;
use super::{said, Code, Find, Language, Outcome, Value, IN_A_KEY_EXCHANGE};
use crate::knowledge::{names, ssh_names};
use crate::model::{AlgorithmSpec, Function};

/// What a list holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum What {
    Kex,
    Cipher,
    Mac,
    Key,
}

/// The endings of the constants of libssh and libssh2.
const OF_C: &[(&str, What)] = &[
    ("_OPTIONS_KEY_EXCHANGE", What::Kex),
    ("_OPTIONS_CIPHERS_C_S", What::Cipher),
    ("_OPTIONS_CIPHERS_S_C", What::Cipher),
    ("_OPTIONS_HMAC_C_S", What::Mac),
    ("_OPTIONS_HMAC_S_C", What::Mac),
    ("_OPTIONS_HOSTKEYS", What::Key),
    ("_OPTIONS_HOSTKEY_ALGORITHMS", What::Key),
    ("_OPTIONS_PUBLICKEY_ACCEPTED_TYPES", What::Key),
    ("_OPTIONS_PUBKEY_ACCEPTED_KEY_TYPES", What::Key),
    ("LIBSSH2_METHOD_KEX", What::Kex),
    ("LIBSSH2_METHOD_HOSTKEY", What::Key),
    ("LIBSSH2_METHOD_CRYPT_CS", What::Cipher),
    ("LIBSSH2_METHOD_CRYPT_SC", What::Cipher),
    ("LIBSSH2_METHOD_MAC_CS", What::Mac),
    ("LIBSSH2_METHOD_MAC_SC", What::Mac),
    ("LIBSSH2_METHOD_SIGN_ALGO", What::Key),
];

/// The settings of JSch.
const OF_JAVA: &[(&str, What)] = &[
    ("kex", What::Kex),
    ("server_host_key", What::Key),
    ("PubkeyAcceptedAlgorithms", What::Key),
    ("cipher.c2s", What::Cipher),
    ("cipher.s2c", What::Cipher),
    ("mac.c2s", What::Mac),
    ("mac.s2c", What::Mac),
];

/// The fields of the settings in Go.
const OF_GO: &[(&str, What)] = &[
    ("KeyExchanges", What::Kex),
    ("Ciphers", What::Cipher),
    ("MACs", What::Mac),
    ("HostKeyAlgorithms", What::Key),
    ("PublicKeyAuthAlgorithms", What::Key),
];

/// The constants of the package for Go that stand for a name.
const NAMES_OF_GO: &[(&str, &str)] = &[
    ("CipherAES128GCM", "aes128-gcm@openssh.com"),
    ("CipherAES256GCM", "aes256-gcm@openssh.com"),
    ("CipherChaCha20Poly1305", "chacha20-poly1305@openssh.com"),
    ("CipherAES128CTR", "aes128-ctr"),
    ("CipherAES192CTR", "aes192-ctr"),
    ("CipherAES256CTR", "aes256-ctr"),
    ("InsecureCipherAES128CBC", "aes128-cbc"),
    ("InsecureCipherTripleDESCBC", "3des-cbc"),
    ("InsecureCipherRC4", "arcfour"),
    ("InsecureCipherRC4128", "arcfour128"),
    ("InsecureCipherRC4256", "arcfour256"),
    ("InsecureKeyExchangeDH1SHA1", "diffie-hellman-group1-sha1"),
    ("InsecureKeyExchangeDH14SHA1", "diffie-hellman-group14-sha1"),
    ("KeyExchangeDH14SHA256", "diffie-hellman-group14-sha256"),
    ("KeyExchangeDH16SHA512", "diffie-hellman-group16-sha512"),
    ("KeyExchangeECDHP256", "ecdh-sha2-nistp256"),
    ("KeyExchangeECDHP384", "ecdh-sha2-nistp384"),
    ("KeyExchangeECDHP521", "ecdh-sha2-nistp521"),
    ("KeyExchangeCurve25519", "curve25519-sha256"),
    (
        "InsecureKeyExchangeDHGEXSHA1",
        "diffie-hellman-group-exchange-sha1",
    ),
    (
        "KeyExchangeDHGEXSHA256",
        "diffie-hellman-group-exchange-sha256",
    ),
    ("KeyExchangeMLKEM768X25519", "mlkem768x25519-sha256"),
    ("HMACSHA256ETM", "hmac-sha2-256-etm@openssh.com"),
    ("HMACSHA512ETM", "hmac-sha2-512-etm@openssh.com"),
    ("HMACSHA256", "hmac-sha2-256"),
    ("HMACSHA512", "hmac-sha2-512"),
    ("HMACSHA1", "hmac-sha1"),
    ("InsecureHMACSHA196", "hmac-sha1-96"),
    ("KeyAlgoRSA", "ssh-rsa"),
    ("KeyAlgoDSA", "ssh-dss"),
    ("InsecureKeyAlgoDSA", "ssh-dss"),
    ("KeyAlgoECDSA256", "ecdsa-sha2-nistp256"),
    ("KeyAlgoSKECDSA256", "sk-ecdsa-sha2-nistp256@openssh.com"),
    ("KeyAlgoECDSA384", "ecdsa-sha2-nistp384"),
    ("KeyAlgoECDSA521", "ecdsa-sha2-nistp521"),
    ("KeyAlgoED25519", "ssh-ed25519"),
    ("KeyAlgoSKED25519", "sk-ssh-ed25519@openssh.com"),
    ("KeyAlgoRSASHA256", "rsa-sha2-256"),
    ("KeyAlgoRSASHA512", "rsa-sha2-512"),
];

/// The settings of the command `ssh`, also of `scp` and `sftp`.
const OF_COMMANDS: &[(&str, What)] = &[
    ("kexalgorithms", What::Kex),
    ("ciphers", What::Cipher),
    ("macs", What::Mac),
    ("hostkeyalgorithms", What::Key),
    ("pubkeyacceptedalgorithms", What::Key),
    ("pubkeyacceptedkeytypes", What::Key),
    ("hostbasedacceptedalgorithms", What::Key),
    ("casignaturealgorithms", What::Key),
];

/// The most names that one list gives.
const MOST_NAMES: usize = 100;

/// Whether a command takes these settings.
pub(super) fn is_command(name: &str) -> bool {
    matches!(name, "ssh" | "scp" | "sftp")
}

fn one(what: What, name: &str) -> Option<AlgorithmSpec> {
    match what {
        What::Kex => ssh_names::kex(name),
        What::Cipher => ssh_names::cipher(name),
        What::Mac => ssh_names::mac(name),
        What::Key => ssh_names::key_algorithm(name),
    }
}

/// The algorithms of a list as it is written in the settings of OpenSSH, each
/// with whether it is the hash function of a key exchange.
fn list(what: What, text: &str) -> Vec<(AlgorithmSpec, bool)> {
    let text = text.trim();
    if text.starts_with('-') {
        return Vec::new();
    }
    text.trim_start_matches(['+', '^'])
        .split(',')
        .map(str::trim)
        .filter(|name| {
            // `none` switches the cipher off, and a pattern names nothing.
            !(name.is_empty()
                || *name == "none"
                || name.contains(['*', '?', '$', '%', '{'])
                || (what == What::Kex && ssh_names::is_kex_marker(name)))
        })
        .take(MOST_NAMES)
        .flat_map(|name| {
            let hash = ssh_names::kex_with_sha1(name).filter(|_| what == What::Kex);
            one(what, name)
                .or_else(|| said(name).map(AlgorithmSpec::unknown))
                .map(|spec| (spec, false))
                .into_iter()
                .chain(hash.map(|spec| (spec, true)))
        })
        .collect()
}

/// One find is left of a hash function that a line names twice. Where only one
/// of the two is in a key exchange, nothing is said of the purpose:
/// `ssh -oKexAlgorithms=+diffie-hellman-group1-sha1 h cat a | sha1sum`.
pub(super) fn say_what_a_line_says(finds: &mut [Find]) {
    let in_one = |find: &Find| find.note.as_deref() == Some(IN_A_KEY_EXCHANGE);
    if !finds.iter().any(in_one) {
        return;
    }
    let others: BTreeSet<(String, u32)> = finds
        .iter()
        .filter(|find| !in_one(find))
        .map(|find| (find.spec.slug(), find.line))
        .collect();
    for find in finds.iter_mut().filter(|find| in_one(find)) {
        if others.contains(&(find.spec.slug(), find.line)) {
            find.note = None;
        }
    }
}

impl Code<'_> {
    /// The lists of SSH in a program.
    pub(super) fn lists_of_ssh(&mut self) {
        let signs: &[&[u8]] = match self.language {
            Language::C => &[
                b"ssh_options_set",
                b"ssh_bind_options_set",
                b"libssh2_session_method_pref",
            ],
            Language::Java => &[b"jcraft"],
            Language::Go => &[b"golang.org/x/crypto/ssh"],
            _ => return,
        };
        let has = |name: &[u8]| crate::parse::pem::find(self.data, name).is_some();
        if !signs.iter().any(|sign| has(sign)) {
            return;
        }
        if self.other_bracket.is_empty() {
            self.match_brackets();
            self.collect();
        }
        let mut of_jsch = None;
        for at in 0..self.tokens.len() {
            if self.stopped {
                break;
            }
            let Some(word) = self.word(at) else {
                continue;
            };
            match self.language {
                Language::C
                    if matches!(
                        word,
                        "ssh_options_set" | "ssh_bind_options_set" | "libssh2_session_method_pref"
                    ) && self.is_sign(at + 1, "(") =>
                {
                    self.list_of_c(at);
                }
                Language::Java
                    if matches!(word, "setConfig" | "put" | "setProperty")
                        && self.is_sign(at + 1, "(") =>
                {
                    self.list_of_jsch(at);
                }
                Language::Java if word == "genKeyPair" && self.is_sign(at + 1, "(") => {
                    let known = match self.path(at).0.as_slice() {
                        ["com", "jcraft", "jsch", "KeyPair", _] => true,
                        ["KeyPair", _] => {
                            *of_jsch.get_or_insert_with(|| self.takes_in_key_pair_of_jsch())
                        }
                        _ => false,
                    };
                    if known {
                        self.key_of_jsch(at);
                    }
                }
                Language::Go => {
                    if let Some((_, what)) = OF_GO.iter().find(|(name, _)| *name == word) {
                        self.list_of_go(at, *what);
                    }
                }
                _ => {}
            }
        }
        self.settle_steps();
    }

    fn list_of_ssh(&mut self, at: usize, what: What, text: &str, symbol: &str) {
        for (spec, is_hash) in list(what, text) {
            let before = self.finds.len();
            self.add(at, spec, None, symbol.to_string(), false);
            if is_hash && self.finds.len() > before {
                self.with_note(IN_A_KEY_EXCHANGE.to_string());
            }
        }
    }

    /// `ssh_options_set(session, SSH_OPTIONS_CIPHERS_C_S, "aes128-cbc")`.
    fn list_of_c(&mut self, at: usize) {
        let arguments = self.arguments(at);
        let (Some(option), Some(names)) = (arguments.get(1), arguments.get(2).cloned()) else {
            return;
        };
        let Some(option) = self.word(self.next(option.start)) else {
            return;
        };
        let what = OF_C
            .iter()
            .find(|(ending, _)| option.ends_with(ending))
            .map(|(_, what)| *what);
        if let (Some(what), Value::Name(text)) = (what, self.value(names, 0)) {
            let symbol = self.text(at).to_string();
            self.list_of_ssh(at, what, &text, &symbol);
        }
    }

    /// `session.setConfig("kex", "diffie-hellman-group1-sha1")`.
    fn list_of_jsch(&mut self, at: usize) {
        let arguments = self.arguments(at);
        let [setting, names] = arguments.as_slice() else {
            return;
        };
        let (setting, names) = (setting.clone(), names.clone());
        let Value::Name(setting) = self.value(setting, 0) else {
            return;
        };
        let Some((_, what)) = OF_JAVA.iter().find(|(name, _)| *name == setting) else {
            return;
        };
        if let Value::Name(text) = self.value(names, 0) {
            let symbol = self.text(at).to_string();
            self.list_of_ssh(at, *what, &text, &symbol);
        }
    }

    /// Whether `KeyPair` in a Java file is the class of JSch: an import names
    /// it, or the whole package, and no other class of this name is there.
    fn takes_in_key_pair_of_jsch(&self) -> bool {
        let mut of_jsch = false;
        for at in 0..self.tokens.len() {
            match self.word(at) {
                Some("import" | "package") => {
                    let path = at + 1..=self.end_of_path(at + 1);
                    let path: Vec<&str> = path.filter_map(|at| self.word(at)).collect();
                    match path.as_slice() {
                        ["com", "jcraft", "jsch"] | ["com", "jcraft", "jsch", "KeyPair"] => {
                            of_jsch = true;
                        }
                        [.., "KeyPair"] => return false,
                        _ => {}
                    }
                }
                Some("class" | "interface" | "enum" | "record")
                    if self.is_word(at + 1, "KeyPair") =>
                {
                    return false;
                }
                _ => {}
            }
        }
        of_jsch
    }

    /// `KeyPair.genKeyPair(jsch, KeyPair.RSA, 2048)`. Without a size the
    /// library takes 1024 bits (`KeyPair.java`).
    fn key_of_jsch(&mut self, at: usize) {
        let arguments = self.arguments(at);
        let Some(kind) = arguments.get(1).map(|part| self.text(part.end - 1)) else {
            return;
        };
        let size = match arguments.get(2).cloned() {
            Some(part) => match self.value(part, 0) {
                Value::Number(size) => Some(size),
                _ => None,
            },
            None => Some(1024),
        };
        let name = match (kind, size) {
            ("ECDSA", Some(size @ (256 | 384 | 521))) => format!("ECDSA-P-{size}"),
            ("RSA" | "DSA" | "ECDSA" | "ED25519" | "ED448", _) => kind.to_string(),
            _ => String::new(),
        };
        let outcome = match names::parse(&name) {
            Some(spec) if matches!(kind, "RSA" | "DSA") => {
                let size = size.filter(|size| (512..=16_384).contains(size));
                Outcome::Known(size.map_or_else(|| spec.clone(), |size| spec.clone().bits(size)))
            }
            Some(spec) => Outcome::Known(spec),
            None => Outcome::AtRunTime,
        };
        let symbol = "KeyPair.genKeyPair".to_string();
        self.settle(at, outcome, Some(Function::Keygen), symbol);
    }

    /// `KeyExchanges: []string{"...", ssh.InsecureKeyExchangeDH1SHA1}` and
    /// `config.Ciphers = append(config.Ciphers, "...")`.
    fn list_of_go(&mut self, at: usize, what: What) {
        let begin = if self.is_sign(at + 1, ":") && self.is_sign(at + 2, "=") {
            return;
        } else if self.is_sign(at + 1, ":")
            || (self.is_sign(at + 1, "=") && !self.is_sign(at + 2, "="))
        {
            at + 2
        } else {
            return;
        };
        // `[]string{` or `append(`
        let open = (begin..begin + 5).find(|at| self.is_sign(*at, "{") || self.is_sign(*at, "("));
        let Some(open) = open else {
            return;
        };
        let written = if self.is_sign(open, "{") {
            self.is_word(open.saturating_sub(1), "string")
        } else {
            self.is_word(open.saturating_sub(1), "append")
        };
        let Some(close) = self.closes(open).filter(|_| written) else {
            return;
        };
        let inside: Range<usize> = open + 1..close;
        let symbol = self.text(at).to_string();
        for place in inside.take(MOST_NAMES * 4) {
            if let Some(text) = self.plain_text(place) {
                self.list_of_ssh(place, what, text, &symbol);
            } else if self.kind(place) == Some(Kind::Word) {
                let word = self.text(place);
                if let Some((_, name)) = NAMES_OF_GO.iter().find(|(known, _)| *known == word) {
                    self.list_of_ssh(place, what, name, &symbol);
                }
            }
        }
    }

    /// `ssh -c aes128-cbc -m hmac-md5 -oKexAlgorithms=+diffie-hellman-group1-sha1`:
    /// the name of the command, and the words behind it.
    pub(super) fn command_of_ssh(&mut self, first: usize, rest: &[usize]) {
        let name = self.text(first);
        let name = name.rsplit('/').next().unwrap_or(name).to_string();
        if !is_command(&name) {
            return;
        }
        let is_ssh = name == "ssh";
        let mut found: Vec<(usize, What, String)> = Vec::new();
        let mut rest = rest.iter().copied();
        while let Some(at) = rest.next() {
            let word = self.said_in_shell(at);
            // Behind the name of the computer stands what runs there.
            if !word.starts_with('-') {
                break;
            }
            let Some(letter) = word.get(1..2) else {
                continue;
            };
            let behind = word.get(2..).unwrap_or("").to_string();
            let value = |rest: &mut dyn Iterator<Item = usize>| {
                if behind.is_empty() {
                    rest.next().map(|at| self.said_in_shell(at))
                } else {
                    Some(behind.clone())
                }
            };
            match letter {
                "c" | "m" if is_ssh || letter == "c" => {
                    let what = if letter == "c" {
                        What::Cipher
                    } else {
                        What::Mac
                    };
                    if let Some(value) = value(&mut rest) {
                        found.push((at, what, value));
                    }
                }
                "o" => {
                    let Some(value) = value(&mut rest) else {
                        break;
                    };
                    let Some((setting, names)) = value.split_once(['=', ' ']) else {
                        continue;
                    };
                    let setting = setting.trim().to_ascii_lowercase();
                    if let Some((_, what)) = OF_COMMANDS.iter().find(|(name, _)| *name == setting) {
                        found.push((at, *what, names.trim().to_string()));
                    }
                }
                // The other options with a value.
                "B" | "b" | "D" | "E" | "e" | "F" | "I" | "i" | "J" | "L" | "l" | "O" | "p"
                | "P" | "Q" | "R" | "S" | "W" | "w" | "X" => {
                    // `-X` of ssh and `-p` of the two others stand alone.
                    let alone = if is_ssh { "X" } else { "p" };
                    let takes = behind.is_empty() && letter != alone;
                    if takes {
                        rest.next();
                    }
                }
                _ => {}
            }
        }
        for (at, what, text) in found {
            self.list_of_ssh(at, what, &text, &name);
        }
    }

    /// A word of a command without its quotes.
    fn said_in_shell(&self, at: usize) -> String {
        self.plain_text(at)
            .unwrap_or_else(|| self.text(at))
            .to_string()
    }
}

#[cfg(test)]
mod tests {
    use crate::readers::code::tests::{found, scanned, NOW};
    use crate::readers::code::IN_A_KEY_EXCHANGE;
    use crate::scan::ScanOptions;

    #[test]
    fn lists_in_programs() {
        let c = "void f(void) {\n ssh_options_set(s, SSH_OPTIONS_CIPHERS_C_S, \"aes128-cbc,3des-cbc\");\n libssh2_session_method_pref(s, LIBSSH2_METHOD_KEX, \"diffie-hellman-group1-sha1\");\n ssh_options_set(s, SSH_OPTIONS_HMAC_C_S, \"-hmac-md5\");\n ssh_options_set(s, SSH_OPTIONS_HOST, \"arcfour\");\n}\n";
        let found_in_c = found("a.c", c);
        assert!(
            found_in_c.contains(&"AES-128-CBC@2".to_string()),
            "{found_in_c:?}"
        );
        assert!(
            found_in_c.contains(&"3DES-168-CBC@2".to_string()),
            "{found_in_c:?}"
        );
        // The group and the hash of the key exchange.
        for want in ["FFDHE-modp1024@3", "SHA-1@3"] {
            assert!(found_in_c.contains(&want.to_string()), "{found_in_c:?}");
        }
        assert_eq!(found_in_c.len(), 4, "{found_in_c:?}");
        let go = "package a\nimport \"golang.org/x/crypto/ssh\"\nvar c = ssh.Config{\n Ciphers: []string{\"aes128-cbc\", ssh.InsecureCipherRC4},\n MACs: []string{\"hmac-sha1\"},\n}\nvar x = Other{Ciphers: names}\n";
        assert_eq!(
            found("a.go", go),
            ["AES-128-CBC@4", "HMAC-SHA-1@5", "RC4-128@4"]
        );
        let java = "import com.jcraft.jsch.Session;\nclass A { void f(Session s) {\n s.setConfig(\"cipher.c2s\", \"3des-cbc\");\n s.setConfig(\"StrictHostKeyChecking\", \"no\");\n} }\n";
        assert_eq!(found("A.java", java), ["3DES-168-CBC@3"]);
        // The same words without the library.
        let other = "class A { void f(Map s) {\n s.put(\"cipher.c2s\", \"3des-cbc\");\n} }\n";
        assert!(found("A.java", other).is_empty());
    }

    #[test]
    fn keys_that_jsch_makes() {
        let of = |call: &str| {
            let text = format!(
                "import com.jcraft.jsch.*;\nclass A {{ KeyPair f(JSch jsch, int n) throws JSchException {{\n return {call};\n}} }}\n"
            );
            found("A.java", &text)
        };
        for (call, want) in [
            ("KeyPair.genKeyPair(jsch, KeyPair.RSA, 4096)", "RSA-4096@3"),
            ("KeyPair.genKeyPair(jsch, KeyPair.RSA, n)", "RSA@3"),
            // The library takes 1024 bits where the call gives no size.
            ("KeyPair.genKeyPair(new JSch(), KeyPair.RSA)", "RSA-1024@3"),
            ("KeyPair.genKeyPair(jsch, KeyPair.DSA)", "DSA-1024@3"),
            (
                "KeyPair.genKeyPair(jsch, KeyPair.ECDSA, 384)",
                "ECDSA-P-384@3",
            ),
            ("KeyPair.genKeyPair(jsch, KeyPair.ECDSA, n)", "ECDSA@3"),
            ("KeyPair.genKeyPair(jsch, KeyPair.ED25519)", "Ed25519@3"),
            (
                "com.jcraft.jsch.KeyPair.genKeyPair(jsch, com.jcraft.jsch.KeyPair.ED448, 0)",
                "Ed448@3",
            ),
        ] {
            assert_eq!(of(call), [want], "{call}");
        }
        // The kind is chosen while the program runs.
        let open = of("KeyPair.genKeyPair(jsch, n, 2048)");
        assert!(
            open.len() == 1 && open[0].starts_with("Unknown"),
            "{open:?}"
        );
        // Other classes, and the same words without the library.
        for call in [
            "Keys.genKeyPair(jsch, KeyPair.RSA)",
            "KeyPair.load(jsch, a, b)",
        ] {
            assert!(of(call).is_empty(), "{call}");
        }
        let own = "class A { void f(int n) {\n KeyPair.genKeyPair(a, KeyPair.RSA, 1024);\n} }\n";
        assert!(found("A.java", own).is_empty());
    }

    /// Other classes are called `KeyPair` too, and a file can have one itself.
    #[test]
    fn a_key_pair_is_that_of_jsch_when_the_file_takes_it_in() {
        for (head, class, known) in [
            ("import com.jcraft.jsch.KeyPair;", "KeyPair", true),
            ("import com.jcraft.jsch.*;", "KeyPair", true),
            ("package com.jcraft.jsch;", "KeyPair", true),
            ("import java.util.List;", "com.jcraft.jsch.KeyPair", true),
            ("import com.jcraft.jsch.Session;", "KeyPair", false),
            (
                "import com.jcraft.jsch.*; import org.example.KeyPair;",
                "KeyPair",
                false,
            ),
            (
                "import com.jcraft.jsch.*; class KeyPair { }",
                "KeyPair",
                false,
            ),
            (
                "import com.jcraft.jsch.KeyPair; class B { enum KeyPair { RSA } }",
                "KeyPair",
                false,
            ),
            ("import com.jcraft.jsch.*;", "org.example.KeyPair", false),
        ] {
            let text = format!(
                "{head}\nclass A {{ void f(JSch jsch) {{\n {class}.genKeyPair(jsch, {class}.RSA, 2048);\n}} }}\n"
            );
            let want: &[&str] = if known { &["RSA-2048@3"] } else { &[] };
            assert_eq!(found("A.java", &text), want, "{head} {class}");
        }
    }

    #[test]
    fn commands_of_scripts() {
        let text = "#!/bin/sh\nssh -c aes128-cbc -m hmac-md5 host ls\nssh -oKexAlgorithms=+diffie-hellman-group14-sha1 -p 22 -o 'Ciphers aes256-ctr' h\nscp -c 3des-cbc a h:\nssh -o Ciphers=-arcfour h\nssh host tool -c arcfour\n";
        let all = found("a.sh", text);
        for want in ["AES-128-CBC@2", "HMAC-MD5@2", "AES-256-CTR@3"] {
            assert!(all.contains(&want.to_string()), "{want}: {all:?}");
        }
        assert!(!all.iter().any(|one| one.starts_with("RC4")), "{all:?}");
    }

    /// What the finding on SHA-1 in calls says: its places, those of them that
    /// name a key exchange, the message, the advice and the source.
    struct Said {
        places: Vec<String>,
        in_ssh: Vec<String>,
        message: String,
        advice: String,
        source: &'static str,
    }

    fn said_of_sha1(files: &[(&str, &str)]) -> Option<Said> {
        let inv = scanned(files, &ScanOptions::at(NOW));
        for asset in inv.assets() {
            crate::ingest::must_read_back(asset);
        }
        let mut all = inv
            .findings
            .iter()
            .filter(|found| found.rule == "weak/sha1-call");
        let finding = all.next()?;
        assert!(all.next().is_none(), "one finding");
        assert_eq!(finding.severity, crate::model::Severity::Low);
        assert_eq!(finding.asset_name, "SHA-1");
        let asset = inv.get(&finding.asset).unwrap();
        let about: Vec<_> = asset
            .occurrences
            .iter()
            .filter(|place| finding.is_about(place))
            .collect();
        let in_ssh = |place: &&&crate::model::Occurrence| {
            let context = place.context.as_deref().unwrap_or("");
            context.starts_with(&format!("{IN_A_KEY_EXCHANGE}: call in source code;"))
        };
        Some(Said {
            places: about.iter().map(|place| place.place()).collect(),
            in_ssh: about
                .iter()
                .filter(in_ssh)
                .map(|place| place.place())
                .collect(),
            message: finding.message.clone(),
            advice: finding.advice.clone(),
            source: finding.source,
        })
    }

    const ONLY_SSH: &str = "SHA-1 has known collisions. The call names it for a key exchange of \
         SSH: the keys of the connection and the proof of who the server is rest on it. It is \
         called in source code; whether the call ever runs is not known.";

    #[test]
    fn the_hash_of_a_key_exchange_says_what_it_is_for() {
        for (name, text, places) in [
            (
                "a.sh",
                "#!/bin/sh\nssh -oKexAlgorithms=+diffie-hellman-group14-sha1 h ls\n",
                vec!["a.sh:2"],
            ),
            (
                "a.sh",
                "#!/bin/sh\nssh -o 'KexAlgorithms diffie-hellman-group1-sha1' h\nscp -o \
                 KexAlgorithms=diffie-hellman-group-exchange-sha1 a h:\n",
                vec!["a.sh:2", "a.sh:3"],
            ),
            (
                "a.go",
                "package a\nimport \"golang.org/x/crypto/ssh\"\nvar c = ssh.Config{\n \
                 KeyExchanges: []string{ssh.InsecureKeyExchangeDH14SHA1},\n}\n",
                vec!["a.go:4"],
            ),
            (
                "a.c",
                "void f(void) {\n libssh2_session_method_pref(s, LIBSSH2_METHOD_KEX, \
                 \"curve25519-sha256,diffie-hellman-group1-sha1\");\n}\n",
                vec!["a.c:2"],
            ),
            (
                "A.java",
                "import com.jcraft.jsch.Session;\nclass A { void f(Session s) {\n \
                 s.setConfig(\"kex\", \"diffie-hellman-group14-sha1\");\n} }\n",
                vec!["A.java:3"],
            ),
        ] {
            let said = said_of_sha1(&[(name, text)]).unwrap();
            assert_eq!(said.places, places, "{text}");
            assert_eq!(said.in_ssh, places, "{text}");
            assert_eq!(said.message, ONLY_SSH, "{text}");
            assert!(said.advice.contains("mlkem768x25519-sha256"), "{text}");
            assert!(said.source.starts_with("RFC 9142"), "{text}");
        }
    }

    #[test]
    fn a_key_exchange_without_sha1_and_one_that_is_taken_out_say_nothing_of_it() {
        for text in [
            "ssh -oKexAlgorithms=diffie-hellman-group14-sha256 h",
            "ssh -oKexAlgorithms=curve25519-sha256,mlkem768x25519-sha256 h",
            // Taken out of the list of OpenSSH.
            "ssh -oKexAlgorithms=-diffie-hellman-group14-sha1 h",
            // A pattern names nothing.
            "ssh -oKexAlgorithms='*-sha1' h",
            // An option of the program that runs there.
            "ssh h tool -oKexAlgorithms=diffie-hellman-group14-sha1",
        ] {
            let text = format!("#!/bin/sh\n{text}\n");
            assert!(said_of_sha1(&[("a.sh", &text)]).is_none(), "{text}");
        }
        // A code for messages is no key exchange, and has its own entry.
        let mac = "#!/bin/sh\nssh -m hmac-sha1 h\n";
        assert!(said_of_sha1(&[("a.sh", mac)]).is_none());
        assert_eq!(found("a.sh", mac), ["HMAC-SHA-1@2"]);
    }

    /// The purpose of another call of SHA-1 is not known, and the finding does
    /// not say that it is.
    #[test]
    fn another_call_of_sha1_keeps_what_is_said_of_it() {
        let ssh = "#!/bin/sh\nssh -oKexAlgorithms=+diffie-hellman-group14-sha1 h ls\n";
        let sum = "#!/bin/sh\nsha1sum a\n";
        let one = said_of_sha1(&[("b.sh", sum)]).unwrap();
        assert_eq!(one.places, ["b.sh:2"]);
        assert!(one.in_ssh.is_empty());
        assert!(
            one.message
                .contains("The call does not show what the hash is for: for a signature"),
            "{}",
            one.message
        );
        assert!(!one.message.contains("SSH"), "{}", one.message);
        // In two files, and in two lines of one.
        for files in [
            vec![("a.sh", ssh.to_string()), ("b.sh", sum.to_string())],
            vec![("a.sh", format!("{ssh}sha1sum a\n"))],
        ] {
            let files: Vec<(&str, &str)> = files
                .iter()
                .map(|(name, text)| (*name, text.as_str()))
                .collect();
            let both = said_of_sha1(&files).unwrap();
            assert_eq!(both.places.len(), 2, "{files:?}");
            assert_eq!(both.in_ssh, ["a.sh:2"], "{files:?}");
            for part in [
                "Some of the calls name it for a key exchange of SSH",
                "The others do not show what the hash is for: for a signature or a password it is \
                 not fit",
            ] {
                assert!(both.message.contains(part), "{}", both.message);
            }
            assert!(both.advice.starts_with("Find out what the hash is for."));
        }
        // In one line there is one place, and what holds for both is said.
        for text in [
            "ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 h cat a | sha1sum",
            "sha1sum a; ssh -oKexAlgorithms=+diffie-hellman-group14-sha1 h ls",
        ] {
            let text = format!("#!/bin/sh\n{text}\n");
            let both = said_of_sha1(&[("a.sh", &text)]).unwrap();
            assert_eq!(both.places, ["a.sh:2"], "{text}");
            assert!(both.in_ssh.is_empty(), "{text}");
            assert_eq!(both.message, one.message, "{text}");
        }
    }

    /// One in a signature has a finding of its own; the other places are those
    /// of the key exchange.
    #[test]
    fn a_key_exchange_beside_a_signature() {
        let text = "#include <openssl/x509.h>\nvoid f(void) {\n X509_sign(x, k, \
                    EVP_sha1());\n ssh_options_set(s, SSH_OPTIONS_KEY_EXCHANGE, \
                    \"diffie-hellman-group14-sha1\");\n}\n";
        let said = said_of_sha1(&[("a.c", text)]).unwrap();
        assert_eq!(said.places, ["a.c:4"]);
        assert_eq!(said.in_ssh, ["a.c:4"]);
        assert!(said
            .message
            .contains("The call names it for a key exchange of SSH"));
        assert!(said
            .message
            .contains("The calls in a signature have a finding of their own."));
        assert!(said.source.starts_with("RFC 9142"));
    }
}
