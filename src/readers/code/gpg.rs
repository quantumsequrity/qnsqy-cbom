//! What a command of GnuPG names: the ciphers and hashes of its options, how
//! it hashes a passphrase, the keys that it makes, and the parameters for an
//! unattended `gpg --batch --generate-key` in the script.
//!
//! Sources: gpg(1) of GnuPG 2.4.9 and its manual, "Unattended key generation";
//! `g10/gpg.c`, `g10/keygen.c`, `g10/misc.c`, `common/openpgp-oid.c` and
//! `common/openpgp-s2k.c` of that version, and `g10/keygen.c` of the version
//! after it for the keys with Kyber; `src/argparse.c` of Libgpg-error for the
//! forms that an option may have; RFC 9580, sections 3.7.1 and 9.

use std::collections::HashSet;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::commands::is_open;
use super::{names, Code, Find, Kind, Outcome, AT_RUN_TIME};
use crate::model::{AlgorithmSpec, Class, Family, Function, HashAlg};
use crate::readers::openpgp;

/// What an option of `gpg` says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Says {
    Cipher,
    Digest,
    DigestForKeys,
    /// The ciphers and hashes that the user likes best, in their order
    Ciphers,
    Digests,
    /// How a passphrase is hashed, with which hash, how long, and for which
    /// cipher
    Mode,
    Hash,
    Count,
    Lock,
    /// The passphrase itself
    Passphrase,
    /// The algorithms of a key for which none is named
    KeysByDefault,
    MakesAKey,
    AddsAKey,
    /// To keep to a standard, which sets some of the others back
    Standard,
    Compliance,
    /// `--symmetric`
    Locks,
    Encrypts,
    Signs,
}

/// The options that this reader knows, with the least number of letters that
/// name each of them.
const OPTIONS: &[(&str, usize, Says)] = &[
    ("cipher-algo", 2, Says::Cipher),
    ("digest-algo", 3, Says::Digest),
    ("cert-digest-algo", 6, Says::DigestForKeys),
    ("personal-cipher-preferences", 11, Says::Ciphers),
    ("personal-cipher-prefs", 11, Says::Ciphers),
    ("personal-digest-preferences", 10, Says::Digests),
    ("s2k-mode", 5, Says::Mode),
    ("s2k-digest-algo", 5, Says::Hash),
    ("s2k-count", 6, Says::Count),
    ("s2k-cipher-algo", 6, Says::Lock),
    ("passphrase", 10, Says::Passphrase),
    ("default-new-key-algo", 18, Says::KeysByDefault),
    ("quick-generate-key", 7, Says::MakesAKey),
    ("quick-gen-key", 7, Says::MakesAKey),
    ("quick-add-key", 11, Says::AddsAKey),
    ("quick-addkey", 10, Says::AddsAKey),
    ("openpgp", 3, Says::Standard),
    ("rfc2440", 7, Says::Standard),
    ("rfc4880", 7, Says::Standard),
    ("compliance", 6, Says::Compliance),
    ("symmetric", 2, Says::Locks),
    ("encrypt", 7, Says::Encrypts),
    ("encrypt-files", 13, Says::Encrypts),
    ("sign", 4, Says::Signs),
    ("clear-sign", 2, Says::Signs),
    ("clearsign", 2, Says::Signs),
    ("detach-sign", 3, Says::Signs),
];

/// The commands that encrypt and sign no file of the user: they open, check,
/// list, change or pass on what is there.
const READS: &str = "card-edit card-status change-passphrase change-pin check-sig \
     check-signatures check-sigs check-trustdb dearmor dearmour decrypt decrypt-files \
     delete-keys delete-secret-and-public-keys delete-secret-keys edit-card edit-key enarmor \
     enarmour export export-ownertrust export-secret-keys export-secret-ssh-key \
     export-secret-subkeys export-ssh-key fast-import fetch-keys fingerprint gen-prime \
     gen-random import import-ownertrust key-edit list-config list-key list-keys list-packets \
     list-public-keys list-secret-keys list-sig list-signatures list-sigs list-trustdb \
     locate-external-keys locate-keys passwd print-md print-mds receive-keys recv-keys \
     refresh-keys search-keys send-keys show-key show-keys store update-trustdb verify \
     verify-files";

/// The commands that ask for the parameters of a key, or read them.
const GENERATES: &str = "full-gen-key full-generate-key gen-key generate-key";

/// Options without a value that are no command and often stand in scripts.
const NO_COMMAND: &str = "armor armour batch no-batch no-tty no-verbose quiet textmode verbose yes";

/// The other options that have a value behind them.
const WITH_A_VALUE: &str = "add-desig-revoker aead-algo agent-program assert-pubkey-algo \
     assert-signer attribute-fd attribute-file auto-key-locate bzip2-compress-level \
     cert-notation cert-policy-url charset chuid chunk-size command-fd command-file comment \
     compatibility-flags completes-needed compress-algo compress-level compression-algo \
     ctapi-driver debug debug-allow-large-chunks debug-level debug-set-iobuf-size \
     default-cert-check-level default-cert-expire default-cert-level default-key \
     default-keyserver-url default-new-key-adsk default-preference-list default-recipient \
     default-sig-expire dirmngr-program disable-cipher-algo disable-pubkey-algo display \
     display-charset encrypt-to exec-path export-filter export-options faked-system-time \
     force-ownertrust gpg-agent-info group hidden-encrypt-to hidden-recipient \
     hidden-recipient-file homedir import-filter import-options input-size-hint \
     kbx-buffer-size key-origin keyboxd-program keyid-format keyring keyserver \
     keyserver-options known-notation lc-ctype lc-messages limit-card-insert-tries \
     list-filter list-options local-user log-file logger-fd logger-file marginals-needed \
     max-cert-depth max-output min-cert-level min-rsa-length options output override-session-key \
     override-session-key-fd passphrase-fd passphrase-file passphrase-repeat pcsc-driver \
     personal-aead-preferences personal-compress-preferences personal-compress-prefs \
     photo-viewer pinentry-mode primary-keyring reader-port recipient recipient-file \
     remote-user request-origin secret-keyring sender set-filename set-filesize set-notation \
     set-policy-url sig-keyserver-url sig-notation sig-policy-url sign-with status-fd \
     status-file temp-directory tofu-db-format tofu-default-policy trust-model trustdb-name \
     trusted-key try-secret-key ttyname ttytype ungroup user verify-options weak-digest \
     xauthority";

/// What is said beside a key that gets no passphrase.
const NO_PASSPHRASE: &str = "the key gets no passphrase";

/// What is said of the algorithm of a key that this tool does not know. Its
/// name is not shown: a passphrase may stand there.
const NOT_KNOWN: &str = "key algorithm of GnuPG not recognised";

/// Whether a name stands in one of the lists above. It may be cut short, as
/// long as no other option begins so: GnuPG refuses it otherwise.
fn is_in(list: &str, name: &str) -> bool {
    let whole = |list: &str| list.split_ascii_whitespace().any(|known| known == name);
    if whole(list) {
        return true;
    }
    let is_whole = [READS, GENERATES, WITH_A_VALUE].into_iter().any(whole)
        || OPTIONS.iter().any(|(known, _, _)| *known == name)
        // It has no value, and `debug-allow-large-chunks` has one.
        || name == "debug-all";
    let short = |known: &str| known.starts_with(name);
    name.len() > 2 && !is_whole && list.split_ascii_whitespace().any(short)
}

impl Says {
    fn takes_a_value(self) -> bool {
        !matches!(
            self,
            Self::MakesAKey
                | Self::AddsAKey
                | Self::Standard
                | Self::Locks
                | Self::Encrypts
                | Self::Signs
        )
    }

    /// The option of this name, which may be cut short.
    fn of(name: &str) -> Option<Self> {
        let whole = OPTIONS.iter().find(|(known, _, _)| *known == name);
        let short = || {
            OPTIONS
                .iter()
                .find(|(known, least, _)| name.len() >= *least && known.starts_with(name))
        };
        whole.or_else(short).map(|(_, _, says)| *says)
    }
}

/// What a command of `gpg` is told. Each option sets one value, so the last
/// one of its kind counts.
#[derive(Debug, Default)]
struct Asked<'t> {
    cipher: Option<&'t str>,
    digest: Option<&'t str>,
    digest_for_keys: Option<&'t str>,
    ciphers: Option<&'t str>,
    digests: Option<&'t str>,
    mode: Option<&'t str>,
    hash: Option<&'t str>,
    count: Option<&'t str>,
    lock: Option<&'t str>,
    keys_by_default: Option<&'t str>,
    /// Whether an empty passphrase is given
    no_passphrase: bool,
    /// Whether the command makes a key, or adds one to a key that is there
    makes: bool,
    adds: bool,
    locks: bool,
    encrypts: bool,
    signs: bool,
    reads: bool,
    /// Whether the parameters of a key are asked for
    generates: bool,
    /// Whether an option stands there that may be a command, for all that this
    /// tool knows
    may_be_a_command: bool,
    /// The words that are no options, from the command on that makes a key
    words: Vec<&'t str>,
}

impl<'t> Asked<'t> {
    fn of(arguments: &[&'t str]) -> Self {
        let mut asked = Self::default();
        let mut words = arguments.iter().copied().peekable();
        while let Some(word) = words.next() {
            if word == "--" {
                asked.words.extend(words);
                break;
            }
            if let Some(option) = word.strip_prefix("--") {
                let (name, given) = match option.split_once('=') {
                    Some((name, value)) => (name, Some(value)),
                    None => (option, None),
                };
                let says = Says::of(name);
                let takes_a_value = says.map_or(is_in(WITH_A_VALUE, name), Says::takes_a_value);
                let value = if given.is_some() || !takes_a_value {
                    given
                } else if says == Some(Says::Passphrase) {
                    // Its value may be left out, and is empty then.
                    words.next_if(|next| !next.starts_with('-'))
                } else {
                    words.next()
                };
                if let Some(says) = says {
                    asked.take(says, value);
                } else {
                    asked.reads |= is_in(READS, name);
                    asked.generates |= is_in(GENERATES, name);
                    asked.may_be_a_command |= !takes_a_value
                        && !NO_COMMAND
                            .split_ascii_whitespace()
                            .any(|known| known == name);
                }
            } else if let Some(letters) = word.strip_prefix('-').filter(|rest| !rest.is_empty()) {
                for (n, letter) in letters.char_indices() {
                    match letter {
                        'c' => asked.locks = true,
                        'e' => asked.encrypts = true,
                        's' | 'b' => asked.signs = true,
                        'd' | 'k' | 'K' => asked.reads = true,
                        'F' | 'N' | 'R' | 'f' | 'o' | 'r' | 'u' | 'z' => {
                            // Its value stands right behind it, or is the next
                            // word.
                            if n + 1 == letters.len() {
                                words.next();
                            }
                            break;
                        }
                        'a' | 'n' | 'q' | 't' | 'v' => {}
                        _ => asked.may_be_a_command = true,
                    }
                }
            } else {
                asked.words.push(word);
            }
        }
        asked.reads |= asked.has_a_file_alone();
        asked
    }

    /// Whether a file is named and no command. gpg(1): then it decrypts,
    /// checks or lists what the file holds, and never encrypts or signs.
    fn has_a_file_alone(&self) -> bool {
        let has_a_command = self.locks
            || self.encrypts
            || self.signs
            || self.makes
            || self.adds
            || self.generates
            || self.may_be_a_command;
        !has_a_command && !self.words.is_empty() && !self.words.iter().any(|word| is_open(word))
    }

    fn take(&mut self, says: Says, value: Option<&'t str>) {
        match says {
            Says::Cipher => self.cipher = value,
            Says::Digest => self.digest = value,
            Says::DigestForKeys => self.digest_for_keys = value,
            Says::Ciphers => self.ciphers = value,
            Says::Digests => self.digests = value,
            Says::Mode => self.mode = value,
            Says::Hash => self.hash = value,
            Says::Count => self.count = value,
            Says::Lock => self.lock = value,
            Says::Passphrase => self.no_passphrase = value.unwrap_or_default().is_empty(),
            Says::KeysByDefault => self.keys_by_default = value,
            Says::MakesAKey | Says::AddsAKey => {
                self.makes = says == Says::MakesAKey;
                self.adds = !self.makes;
                self.words.clear();
            }
            // `set_compliance_option` of `g10/gpg.c` sets the mode to 3. The
            // names of ciphers and hashes count wherever they stand.
            Says::Standard => self.mode = None,
            Says::Compliance => {
                if matches!(value, Some("openpgp" | "rfc2440" | "rfc4880" | "de-vs")) {
                    self.mode = None;
                }
            }
            Says::Locks => self.locks = true,
            Says::Encrypts => self.encrypts = true,
            Says::Signs => self.signs = true,
        }
    }

    /// The number of the mode as the program reads it (`01` is 1), which is 3
    /// where no option names one. `None` where it only shows at run time.
    fn number_of_the_mode(&self) -> Option<u32> {
        let Some(mode) = self.mode else {
            return Some(3);
        };
        let mode = mode.trim_start();
        let end = mode.find(|sign: char| !sign.is_ascii_digit());
        let digits = mode.get(..end.unwrap_or(mode.len()))?;
        digits.parse().ok().filter(|_| !is_open(mode))
    }

    /// Whether the command may encrypt with a passphrase, which alone is hashed
    /// by the options for it. gpg-agent hashes the passphrase of a key by rules
    /// of its own. A command that is not named here may stand in a variable.
    fn may_lock(&self) -> bool {
        let does_something_else =
            self.encrypts || self.signs || self.makes || self.adds || self.generates;
        !self.reads && (self.locks || !does_something_else)
    }

    /// How the passphrase is hashed, where an option says something about it,
    /// and which option that is.
    fn passphrase_function(&self) -> Option<(AlgorithmSpec, &'static str)> {
        let option = match (self.mode, self.hash, self.count) {
            (Some(_), _, _) => "gpg --s2k-mode",
            (None, Some(_), _) => "gpg --s2k-digest-algo",
            (None, None, Some(_)) => "gpg --s2k-count",
            (None, None, None) => return None,
        };
        let hash = self.hash.and_then(hash_of_gpg);
        let spec = AlgorithmSpec::new(Family::OpenPgpS2k).maybe_digest(hash);
        let spec = match self.number_of_the_mode() {
            Some(0) => spec.set("simple"),
            Some(1) => spec.set("salted"),
            Some(3) => spec.set("iterated-salted"),
            // It only shows at run time.
            _ if self.mode.is_some_and(is_open) => spec,
            // GnuPG refuses every other number.
            _ => return None,
        };
        Some((spec, option))
    }

    /// What is said of the count, which the mode 3 alone has. It stands for a
    /// number of bytes and not of rounds (RFC 9580, section 3.7.1.3).
    fn count_of_bytes(&self) -> Option<String> {
        let count = self.count.filter(|_| self.number_of_the_mode() == Some(3));
        let count: u64 = count?.trim().parse().ok()?;
        Some(format!("s2k-count {count}"))
    }
}

/// The number behind a letter: `S9` for a cipher, `H2` for a hash.
fn by_number(name: &str, letters: [char; 2]) -> Option<u8> {
    name.strip_prefix(letters)?.parse().ok()
}

fn cipher_of_gpg(name: &str) -> Option<AlgorithmSpec> {
    match by_number(name, ['S', 's']) {
        // The same name as for `3DES`
        Some(2) => names::parse("3DES"),
        Some(number) => openpgp::cipher(number, None),
        None => names::parse(name).filter(|spec| spec.class() == Class::Symmetric),
    }
}

fn hash_of_gpg(name: &str) -> Option<HashAlg> {
    match by_number(name, ['H', 'h']) {
        Some(number) => openpgp::hash(number),
        None => names::digest(name),
    }
}

/// The names of a list of preferences, each of them once: a second one says
/// more, and gpg refuses it (`set_one_pref` in `g10/keygen.c`).
fn listed(list: Option<&str>) -> impl Iterator<Item = &str> {
    let mut seen = HashSet::new();
    list.unwrap_or_default()
        .split([' ', ',', '\t'])
        .filter(move |name| !name.is_empty() && seen.insert(*name))
}

/// A key of a kind that has a size in bits.
fn key_of_size(family: Family, size: &str) -> AlgorithmSpec {
    // GnuPG makes no other size: it takes one of its own then, or rounds it up
    // (`gen_rsa`, `gen_dsa` and `gen_elg` of `g10/keygen.c`). RSA with up to
    // 8192 bits is made with `--enable-large-rsa` alone.
    let is_made = |size: &u32| match family {
        Family::Dsa => {
            (768..=1_024).contains(size) && size.is_multiple_of(64) || matches!(size, 2_048 | 3_072)
        }
        _ => (1_024..=4_096).contains(size) && size.is_multiple_of(32),
    };
    let size: Option<u32> = size.trim().parse().ok();
    AlgorithmSpec::new(family).maybe_bits(size.filter(is_made))
}

/// A key on an elliptic curve, by the name of the curve. `encrypts`: what it
/// is for, where the curve can do both.
fn key_on(curve: &str, encrypts: bool) -> Option<AlgorithmSpec> {
    let name = curve.to_ascii_lowercase();
    match name.as_str() {
        "ed25519" | "ed448" => names::parse(&name),
        "cv25519" | "curve25519" | "x25519" => names::parse("X25519"),
        "cv448" | "x448" => names::parse("X448"),
        _ => {
            let family = if encrypts {
                Family::Ecdh
            } else {
                Family::Ecdsa
            };
            Some(AlgorithmSpec::new(family).on(names::curve(curve)?))
        }
    }
}

/// A key with Kyber: `kyber`, `kyber1024`, `ky768_cv25519`. GnuPG joins it with
/// a key on a curve.
fn kyber_key(name: &str) -> Option<AlgorithmSpec> {
    let name = name.to_ascii_lowercase();
    let rest = name
        .strip_prefix("kyber")
        .or_else(|| name.strip_prefix("ky"))?;
    let set = match rest.split('_').next()? {
        "" | "768" => "Kyber768",
        "1024" => "Kyber1024",
        _ => return None,
    };
    Some(AlgorithmSpec::new(Family::Kyber).set(set))
}

/// Whether the words for the use of a key say that it encrypts. Where there
/// are none, the key that is added to another one does.
fn encrypts(uses: &str, added: bool) -> bool {
    let mut uses = uses
        .split([',', ' ', '\t'])
        .filter(|word| !is_default(word))
        .peekable();
    if uses.peek().is_none() {
        return added;
    }
    uses.any(|word| {
        ["encr", "encrypt", "ecdh"]
            .iter()
            .any(|known| word.eq_ignore_ascii_case(known))
    })
}

/// The key that a name behind `--quick-generate-key` stands for: `rsa1024`,
/// `ed25519/cert,sign`.
fn key_named(name: &str, uses: &str, added: bool) -> Option<AlgorithmSpec> {
    let (name, flags) = name.split_once('/').unwrap_or((name, ""));
    let uses = if flags.is_empty() { uses } else { flags };
    let (kind, size) = name.split_at_checked(3).unwrap_or((name, ""));
    let family = match kind.to_ascii_lowercase().as_str() {
        "rsa" => Some(Family::Rsa),
        "dsa" => Some(Family::Dsa),
        "elg" => Some(Family::ElGamal),
        _ => None,
    };
    let sized = is_open(size) || size.bytes().all(|sign| sign.is_ascii_digit());
    match family.filter(|_| sized) {
        Some(family) => Some(key_of_size(family, size)),
        None => key_on(name, encrypts(uses, added)).or_else(|| kyber_key(name)),
    }
}

/// Whether a word leaves the choice to GnuPG.
fn is_default(word: &str) -> bool {
    matches!(word, "" | "-") || word.eq_ignore_ascii_case("default")
}

/// Whether the algorithm behind a word depends on the version of GnuPG, or on
/// a card.
fn is_of_the_version(word: &str) -> bool {
    is_default(word)
        || ["future-default", "futuredefault", "pqc", "card"]
            .iter()
            .any(|known| word.eq_ignore_ascii_case(known))
}

/// Whether a text holds the parameters of a key that GnuPG is to make.
pub(super) fn asks_for_a_key(text: &[u8]) -> bool {
    text.split(|sign| *sign == b'\n').any(|line| {
        let start = line.trim_ascii_start().get(..9);
        start.is_some_and(|start| start.eq_ignore_ascii_case(b"key-type:"))
    })
}

/// The parameters in a here-document of another file (a Dockerfile), as one of a
/// script of a shell. `from`: the number of its first line. The lines that say
/// nothing about a key are left out: a passphrase may stand there.
pub(super) fn parameters_as_a_script(from: usize, text: &[&str]) -> Option<Vec<(usize, String)>> {
    let asks = |line: &&str| asks_for_a_key(line.as_bytes());
    if !text.iter().any(asks) {
        return None;
    }
    let says = |line: &str| {
        let line = line.trim_start().to_ascii_lowercase();
        ["key-", "subkey-", "%"]
            .iter()
            .any(|start| line.starts_with(start))
    };
    let mut script = vec![(from.saturating_sub(1), "cat <<'END'".to_string())];
    let lines = (from..).zip(text).filter(|(_, line)| says(line));
    script.extend(lines.map(|(number, line)| (number, (*line).to_string())));
    script.push((from.saturating_add(text.len()), "END".to_string()));
    Some(script)
}

/// A key in the parameters for an unattended generation.
#[derive(Debug, Default)]
struct Wanted {
    line: u32,
    /// `None` where no key is made
    kind: Option<String>,
    size: String,
    curve: String,
    uses: String,
}

/// The parameters of one key and of its subkey.
#[derive(Debug, Default)]
struct Block {
    /// The token in which they begin
    at: usize,
    key: Wanted,
    subkey: Wanted,
    no_passphrase: bool,
    /// The words that were set, each with the token in which it stands
    set: Vec<(String, usize)>,
}

/// The parameters that were gone over so far.
#[derive(Debug, Default)]
struct Parameters {
    block: Option<Block>,
    no_passphrase: bool,
    /// `%dry-run`: no key is made
    only_a_test: bool,
    /// The token in which GnuPG stops, since one word is set twice
    stopped: Option<usize>,
}

impl Parameters {
    /// Takes one line. Gives the block that ends with it.
    fn take(&mut self, at: usize, line: u32, text: &str) -> Option<Block> {
        if self.stopped == Some(at) {
            return None;
        }
        let text = text.trim();
        if text.starts_with('%') {
            // Two of them in a text for `printf`
            let control = text.trim_start_matches('%');
            let word = control.split_ascii_whitespace().next().unwrap_or_default();
            match word.to_ascii_lowercase().as_str() {
                "no-protection" => self.no_passphrase = true,
                "dry-run" => self.only_a_test = true,
                "commit" => return self.end(),
                _ => {}
            }
            return None;
        }
        let (word, value) = text.split_once(':')?;
        let value = value.trim();
        let word = word.to_ascii_lowercase();
        if word == "key-type" {
            let ended = self.end();
            let mut block = Block {
                at,
                ..Block::default()
            };
            block.key.kind = Some(value.to_string());
            block.key.line = line;
            self.block = Some(block);
            return ended;
        }
        let block = self.block.as_mut()?;
        let field_of_a_key = ["type", "length", "curve", "usage"]
            .iter()
            .any(|field| word.strip_prefix("sub").unwrap_or(&word) == format!("key-{field}"));
        let mut value = value;
        if field_of_a_key {
            // "duplicate keyword": GnuPG reads no further, and does not make
            // the key.
            if block
                .set
                .iter()
                .any(|(set, place)| *set == word && *place == at)
            {
                self.block = None;
                self.stopped = Some(at);
                return None;
            }
            // In another text of the script it may stand in another branch, so
            // that the value is open.
            if block.set.iter().any(|(set, _)| *set == word) {
                value = "$";
            }
            block.set.push((word.clone(), at));
        }
        let (key, field) = match word.strip_prefix("sub") {
            Some(field) => (&mut block.subkey, field),
            None => (&mut block.key, word.as_str()),
        };
        // Nothing else is kept: a name or a passphrase may stand there.
        match field {
            "key-type" => {
                key.kind = Some(value.to_string());
                key.line = line;
            }
            "key-length" => key.size = value.to_string(),
            "key-curve" => key.curve = value.to_string(),
            "key-usage" => key.uses = value.to_string(),
            // A key that is there already
            "key-grip" | "keygrip" => key.kind = None,
            _ => {}
        }
        None
    }

    fn end(&mut self) -> Option<Block> {
        let mut block = self.block.take().filter(|_| !self.only_a_test)?;
        block.no_passphrase = self.no_passphrase;
        Some(block)
    }
}

impl Wanted {
    /// The key that is made.
    fn outcome(&self) -> Outcome {
        let kind = self.kind.as_deref().unwrap_or_default();
        if is_open(kind) {
            return Outcome::AtRunTime;
        }
        let on_a_curve =
            |family, uses| key_on(&self.curve, uses).unwrap_or_else(|| AlgorithmSpec::new(family));
        // The numbers are those of RFC 9580, section 9.1.
        let spec = match kind.to_ascii_lowercase().as_str() {
            "1" | "rsa" => key_of_size(Family::Rsa, &self.size),
            "17" | "dsa" => key_of_size(Family::Dsa, &self.size),
            "16" | "20" | "elg" | "elg-e" | "elgamal" => key_of_size(Family::ElGamal, &self.size),
            "18" | "ecdh" => on_a_curve(Family::Ecdh, true),
            "19" | "ecdsa" => on_a_curve(Family::Ecdsa, false),
            "22" | "eddsa" => on_a_curve(Family::EdDsa, false),
            "kyber" => match kyber_key(&format!("kyber{}", self.size)) {
                Some(key) => key,
                None => AlgorithmSpec::new(Family::Kyber),
            },
            // RSA for one use alone, which GnuPG does not make.
            "2" | "3" => return Outcome::Nothing,
            kind if is_default(kind) => return Outcome::Nothing,
            // `Key-Type:` may stand in a text for another program.
            _ if [&self.size, &self.curve, &self.uses]
                .iter()
                .all(|said| said.is_empty()) =>
            {
                return Outcome::Nothing
            }
            _ => AlgorithmSpec::unknown(NOT_KNOWN),
        };
        Outcome::Known(spec)
    }
}

/// The start of the parameters of a key.
static PARAMETERS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new("(?i)key-type:").ok());

/// A program of GnuPG in a script.
static GNUPG: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new("(?i)gpg").ok());

impl<'a> Code<'a> {
    /// `gpg --symmetric --s2k-mode 0 --cipher-algo 3DES`
    pub(super) fn gpg(&mut self, at: usize, arguments: &[&str]) {
        let asked = Asked::of(arguments);
        let named = |option: &str| format!("gpg {option}");
        // `default_cipher_algo` of `g10/misc.c`: the cipher that is named, else
        // the first one of the list, else the one for a passphrase.
        let mut ciphers: Vec<AlgorithmSpec> =
            listed(asked.ciphers).filter_map(cipher_of_gpg).collect();
        let only_locks = asked.locks && !asked.encrypts;
        if only_locks {
            ciphers.truncate(1);
        }
        let overruled = asked.cipher.is_some() || !ciphers.is_empty();
        // What is there already is opened with the cipher and checked with the
        // hash that it names itself.
        let only_reads = asked.reads && !(asked.locks || asked.encrypts || asked.signs);
        if let Some(cipher) = asked.cipher.filter(|_| !only_reads) {
            let outcome = match cipher_of_gpg(cipher) {
                Some(cipher) => Outcome::Known(cipher),
                None if is_open(cipher) => Outcome::AtRunTime,
                None => Outcome::Nothing,
            };
            self.settle(at, outcome, None, named("--cipher-algo"));
        } else if !asked.reads {
            for cipher in ciphers {
                let symbol = named("--personal-cipher-preferences");
                self.add(at, cipher, None, symbol, false);
            }
        }
        let lock = asked.lock.filter(|_| {
            (asked.encrypts || asked.may_lock()) && !asked.reads && !(only_locks && overruled)
        });
        if let Some(cipher) = lock.and_then(cipher_of_gpg) {
            self.add(at, cipher, None, named("--s2k-cipher-algo"), false);
        }
        let mut digests = vec![
            ("--digest-algo", asked.digest.filter(|_| !only_reads)),
            ("--cert-digest-algo", asked.digest_for_keys),
        ];
        // The list of hashes is for signatures: it says nothing to a command
        // that makes none.
        if asked.signs || !(asked.locks || asked.encrypts || asked.reads) {
            let list = listed(asked.digests).map(Some);
            digests.extend(list.map(|name| ("--personal-digest-preferences", name)));
        }
        for (option, name) in digests {
            let outcome = match name.and_then(hash_of_gpg) {
                Some(hash) => Outcome::Known(hash.spec()),
                None if name.is_some_and(is_open) => Outcome::AtRunTime,
                None => Outcome::Nothing,
            };
            self.settle(at, outcome, None, named(option));
        }
        if let Some((spec, symbol)) = asked.passphrase_function().filter(|_| asked.may_lock()) {
            let derives = Some(Function::Keyderive);
            if let Some(find) = self.add_and_tell(at, spec, derives, symbol.to_string()) {
                find.note = asked.count_of_bytes();
                find.hash_is_open = asked.hash.is_some_and(is_open);
            }
        }
        self.keys_of_gpg(at, &asked);
    }

    /// The keys that a command of `gpg` makes.
    fn keys_of_gpg(&mut self, at: usize, asked: &Asked<'_>) {
        // Behind the name of the owner, or the number of the key.
        let name = asked.words.get(1).copied().unwrap_or_default();
        let uses = asked.words.get(2).copied().unwrap_or_default();
        let is_named = (asked.makes || asked.adds) && !is_default(name);
        let does_something_else = asked.locks || asked.encrypts || asked.signs || asked.reads;
        let (list, symbol) = match asked.keys_by_default {
            _ if is_named && asked.adds => (name, "gpg --quick-add-key"),
            _ if is_named => (name, "gpg --quick-generate-key"),
            Some(list) if !does_something_else => (list, "gpg --default-new-key-algo"),
            _ => return,
        };
        // `rsa3072/cert,sign+rsa3072/encr`: the key, and the one that is added
        // to it.
        let (first, second) = match list.split_once('+') {
            Some((first, second)) => (first, Some(second)),
            None => (list, None),
        };
        let mut keys = Vec::new();
        if asked.adds {
            keys.push((second.unwrap_or(first), true));
        } else {
            keys.push((first, false));
            keys.extend(second.filter(|_| !is_named).map(|second| (second, true)));
        }
        // gpg(1): "To create a key without any protection --passphrase '' may
        // be used."
        let open = asked.makes && asked.no_passphrase;
        for (name, added) in keys {
            // `&` and a number: a key that is there already
            if is_of_the_version(name) || name.starts_with('&') {
                continue;
            }
            let outcome = match key_named(name, uses, added) {
                Some(key) => Outcome::Known(key),
                None if is_open(name) => Outcome::AtRunTime,
                None => Outcome::Known(AlgorithmSpec::unknown(NOT_KNOWN)),
            };
            self.key_made(at, outcome, symbol, open);
        }
    }

    /// Adds a key that is made. `open`: whether it gets no passphrase.
    fn key_made(
        &mut self,
        at: usize,
        outcome: Outcome,
        symbol: &str,
        open: bool,
    ) -> Option<&mut Find> {
        let spec = match outcome {
            Outcome::Known(spec) => spec,
            Outcome::AtRunTime => AlgorithmSpec::unknown(AT_RUN_TIME),
            Outcome::Nothing => return None,
        };
        let makes = Some(Function::Keygen);
        let find = self.add_and_tell(at, spec, makes, symbol.to_string())?;
        if open {
            find.note = Some(NO_PASSPHRASE.to_string());
        }
        Some(find)
    }

    /// The keys that a script asks for with the parameters of an unattended
    /// `gpg --generate-key`: in a here-document, in a text between quotes, or
    /// in several of them, one line in each.
    pub(super) fn keys_by_parameters(&mut self) {
        let has = |word: &LazyLock<Option<Regex>>| {
            word.as_ref().is_some_and(|word| word.is_match(self.data))
        };
        if !has(&PARAMETERS) {
            return;
        }
        // Between quotes they may be a message, so that a program of GnuPG has
        // to stand in the script.
        let with_gnupg = has(&GNUPG);
        let mut parameters = Parameters::default();
        let mut blocks: Vec<Block> = Vec::new();
        for at in 0..self.tokens.len() {
            let Some((text, literal)) = self.text_for_a_program(at, with_gnupg) else {
                continue;
            };
            let mut number = self.line(at);
            let mut lines = 0_usize;
            for line in text.split(|sign| *sign == b'\n') {
                // A name in it may be in an older set of letters.
                for part in String::from_utf8_lossy(line).split("\\n") {
                    let part = part.trim();
                    lines += 1;
                    if literal || !part.contains('$') || !part.contains(':') {
                        blocks.extend(parameters.take(at, number, part));
                    } else {
                        let part = self.script.with_values(part);
                        blocks.extend(parameters.take(at, number, &part));
                    }
                }
                number = number.saturating_add(1);
            }
            // One line alone may go on in the next command.
            if lines > 1 {
                blocks.extend(parameters.end());
                parameters = Parameters::default();
            }
        }
        blocks.extend(parameters.end());
        for block in blocks {
            for (key, symbol) in [
                (&block.key, "gpg Key-Type"),
                (&block.subkey, "gpg Subkey-Type"),
            ] {
                let open = block.no_passphrase;
                if let Some(find) = self.key_made(block.at, key.outcome(), symbol, open) {
                    find.line = key.line;
                }
            }
        }
    }

    /// The text at a token that a program may get: a here-document, and with
    /// `quoted` what stands between quotes. With whether the shell puts nothing
    /// into it.
    fn text_for_a_program(&self, at: usize, quoted: bool) -> Option<(&'a [u8], bool)> {
        let token = self.tokens.get(at)?;
        let text = self.data.get(token.range())?;
        match token.kind {
            Kind::Text => {
                let quote = self.byte_in_front(at);
                let between = matches!(quote, Some(b'"' | b'\''));
                let literal = quote == Some(b'\'') || token.plain;
                (quoted || !between).then_some((text, literal))
            }
            // `KEY="Key-Type: RSA ..."`
            Kind::Word if quoted => {
                let is_quote = |sign: &u8| matches!(sign, b'"' | b'\'');
                let from = text.iter().position(is_quote)?;
                let quote = *text.get(from)?;
                let rest = text.get(from + 1..)?;
                let end = rest.iter().rposition(|sign| *sign == quote);
                let inner = rest.get(..end.unwrap_or(rest.len()))?;
                Some((inner, quote == b'\''))
            }
            _ => None,
        }
    }
}
