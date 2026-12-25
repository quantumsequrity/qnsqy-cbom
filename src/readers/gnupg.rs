//! GnuPG's own key stores.
//!
//! GnuPG 2.1 and later does not keep its keys in OpenPGP files. Public keys
//! are in a keybox (`pubring.kbx`), and each private key is a file of its
//! own in `private-keys-v1.d`, written as an S-expression. The OpenPGP
//! reader finds nothing in either, so a scan of a GnuPG home would miss
//! every key in it. This reader reads both.
//!
//! A keybox is a row of blobs (GnuPG, `kbx/keybox-blob.c`). A blob of type
//! 2 holds one OpenPGP key as ordinary packets and a blob of type 3 one
//! X.509 certificate; each is handed to the reader for that format.
//!
//! A private key file (GnuPG, `agent/keyformat.txt`) holds
//! `(private-key (rsa (n ..) (e ..) (d ..) ..))`. The list is named
//! `protected-private-key` when it says how the secret parts are encrypted
//! under the passphrase, and `shadowed-private-key` when the key is on a
//! smart card and the file is only a reference to it. The list is the whole
//! file, or in the extended format the value of the field `Key`. The lines
//! of that value are folded at any point, within a word too, so they are
//! joined before the list is read, in a copy that is wiped. Only the public
//! parts are decoded: the reader steps over the secret ones.

use super::keys::{self, Encryption, KeyFacts, KeyProtection};
use super::{openpgp, x509, Ctx};
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::{names, oids};
use crate::model::{
    AlgorithmSpec, Asset, AssetKind, Basis, Curve, Family, Found, MaterialAsset, MaterialType,
    Mode, Occurrence,
};
use crate::parse::pem::find;
use crate::parse::{be_u32, shown};
use zeroize::Zeroizing;

/// What this reader looks for.
pub const ABOUT: &str = "GnuPG's own key stores: the keybox of public keys and certificates \
     (pubring.kbx) and the private key files of gpg-agent (private-keys-v1.d)";

/// The magic of the first blob of a keybox.
const KEYBOX_MAGIC: &[u8] = b"KBXf";
/// The most blobs read from one keybox.
const MAX_BLOBS: usize = 20_000;
/// The largest private key file read. A key file is a few kilobytes.
const MAX_KEY_FILE: u64 = 1024 * 1024;
/// The most parts of one list that are looked at.
const MAX_PARTS: usize = 64;
/// The largest public value decoded, in bytes.
const MAX_VALUE: usize = 16 * 1024;

const OID_ED25519: &str = "1.3.101.112";
const OID_ED448: &str = "1.3.101.113";
const OID_X25519: &str = "1.3.101.110";
const OID_X448: &str = "1.3.101.111";

/// How a private key file starts, in the readable and in the length-prefixed
/// form of an S-expression.
const STARTS: &[&[u8]] = &[
    b"(private-key",
    b"(protected-private-key",
    b"(shadowed-private-key",
    b"(11:private-key",
    b"(21:protected-private-key",
    b"(20:shadowed-private-key",
];

/// Read one file.
///
/// # Errors
///
/// When the file cannot be read.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let head = view.head();
    if head.get(4) == Some(&1) && head.get(8..12) == Some(KEYBOX_MAGIC) {
        return keybox(view, cx, out);
    }
    // The name of the list may be folded too. A key file of GnuPG is always
    // named `.key`, so the field is looked for in such files alone.
    let is_key_file = find(head, b"private-key").is_some()
        || (view.ext() == "key" && !fields(head, "Key").is_empty());
    if !is_key_file {
        return Ok(());
    }
    private_key_file(view, cx, out)
}

/// Read a keybox: hand every OpenPGP key and every certificate in it to the
/// reader for its format.
fn keybox(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let mut rest: &[u8] = data;
    let mut offset = 0u64;
    let mut entry = 0usize;
    let mut blobs = 0usize;
    while !rest.is_empty() {
        let length = be_u32(rest).and_then(|n| usize::try_from(n).ok());
        let Some(length) = length.filter(|n| *n >= 16 && *n <= rest.len()) else {
            // A blob that is cut, or bytes that are no blob.
            out.partly_read = true;
            break;
        };
        if blobs >= MAX_BLOBS {
            out.partly_read = true;
            break;
        }
        blobs += 1;
        let (blob, after) = rest.split_at(length);
        let kind = blob.get(4).copied();
        // Type 2 is an OpenPGP key, type 3 an X.509 certificate. Type 1 is
        // the first blob, which holds no key.
        if matches!(kind, Some(2 | 3)) {
            entry += 1;
            let body = (|| {
                let start = usize::try_from(be_u32(blob.get(8..12)?)?).ok()?;
                let size = usize::try_from(be_u32(blob.get(12..16)?)?).ok()?;
                let end = start.checked_add(size)?;
                Some((start, blob.get(start..end)?))
            })();
            let read = body.is_some_and(|(start, body)| {
                let at = offset.saturating_add(u64::try_from(start).unwrap_or(0));
                let occurrence = Occurrence::at(&rel)
                    .offset(at)
                    .context(format!("GnuPG keybox, entry {entry}"));
                let size = u64::try_from(body.len()).unwrap_or(u64::MAX);
                if kind == Some(2) {
                    let format = "OpenPGP key (GnuPG keybox)";
                    openpgp::packets(body, format, size, cx.now_unix, &occurrence, out)
                } else {
                    x509::certificate(
                        body,
                        "X.509 (GnuPG keybox)",
                        "",
                        cx.now_unix,
                        cx.limits.der_max_depth,
                        &occurrence,
                        out,
                    )
                    .is_some()
                }
            });
            if !read {
                out.partly_read = true;
            }
        }
        offset = offset.saturating_add(u64::try_from(length).unwrap_or(0));
        rest = after;
    }
    Ok(())
}

/// One token of an S-expression. A token is a slice of the file: nothing is
/// copied or decoded until a public value is asked for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Token<'a> {
    Open,
    Close,
    /// A word, a quoted string or a length-prefixed string
    Text(&'a [u8]),
    /// The text between two `#`: hexadecimal digits
    Hex(&'a [u8]),
}

/// Splits an S-expression into tokens, in its readable form (words, quoted
/// strings, `#hex#`) and in its length-prefixed form (`3:rsa`).
struct Lexer<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Lexer<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn rest(&self) -> &'a [u8] {
        self.data.get(self.pos..).unwrap_or(&[])
    }

    /// The next token, or `None` at the end of the data and where the data
    /// is not an S-expression.
    fn token(&mut self) -> Option<Token<'a>> {
        self.pos += self
            .rest()
            .iter()
            .take_while(|b| b.is_ascii_whitespace())
            .count();
        let rest = self.rest();
        let first = *rest.first()?;
        match first {
            b'(' => {
                self.pos += 1;
                Some(Token::Open)
            }
            b')' => {
                self.pos += 1;
                Some(Token::Close)
            }
            // Hexadecimal between two `#`, base64 between two `|`. Base64 is
            // stepped over: no public value is written that way.
            b'#' | b'|' => {
                let inner = rest.get(1..)?;
                let len = inner.iter().position(|b| *b == first)?;
                self.pos += len + 2;
                let text = inner.get(..len)?;
                Some(if first == b'#' {
                    Token::Hex(text)
                } else {
                    Token::Text(&[])
                })
            }
            b'"' => {
                let inner = rest.get(1..)?;
                let mut len = 0usize;
                loop {
                    match *inner.get(len)? {
                        b'"' => break,
                        b'\\' => len += 2,
                        _ => len += 1,
                    }
                }
                self.pos += len + 2;
                Some(Token::Text(inner.get(..len)?))
            }
            _ => {
                // `<length>:<bytes>`, the form without white space.
                let digits = rest.iter().take_while(|b| b.is_ascii_digit()).count();
                if (1..=9).contains(&digits) && rest.get(digits) == Some(&b':') {
                    let length: usize = std::str::from_utf8(rest.get(..digits)?)
                        .ok()?
                        .parse()
                        .ok()?;
                    let start = digits + 1;
                    let end = start.checked_add(length)?;
                    let text = rest.get(start..end)?;
                    self.pos += end;
                    return Some(Token::Text(text));
                }
                let len = rest
                    .iter()
                    .take_while(|b| {
                        !b.is_ascii_whitespace() && !matches!(**b, b'(' | b')' | b'#' | b'"' | b'|')
                    })
                    .count();
                if len == 0 {
                    return None;
                }
                self.pos += len;
                Some(Token::Text(rest.get(..len)?))
            }
        }
    }

    /// Step to after the end of the list that is open.
    fn skip_list(&mut self) -> Option<()> {
        let mut depth = 1u32;
        while depth > 0 {
            match self.token()? {
                Token::Open => depth = depth.checked_add(1)?,
                Token::Close => depth -= 1,
                Token::Text(_) | Token::Hex(_) => {}
            }
        }
        Some(())
    }
}

/// How the secret parts of a key are kept.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Storage {
    /// In the file, not encrypted
    Clear,
    /// In the file, encrypted
    Protected,
    /// Not in the file: on a smart card or another token
    Shadowed,
}

/// The words of the list with the parameters of a protection, each at its
/// place: `(hash salt count)`, or for a key that was taken over unchanged
/// `(protection check cipher iv mode hash salt count)`. A place that holds
/// no word, such as that of a salt, is empty.
type Words = [Option<String>; 8];

/// The public parts of a key's list, and how its secret parts are kept.
#[derive(Debug, Default)]
struct KeyList {
    /// The name of the algorithm as the file gives it, in lower case
    algorithm: String,
    n: Option<Vec<u8>>,
    e: Option<Vec<u8>>,
    prime_bits: Option<u32>,
    curve: Option<String>,
    flags: Vec<String>,
    point: Option<Vec<u8>>,
    /// The protection mode, such as `openpgp-s2k3-ocb-aes`
    protection: Option<String>,
    parameters: Option<Words>,
    /// The protocol of a key on a token, such as `t1-v1`
    token_protocol: Option<String>,
}

/// A short printable word, as written.
fn printable(text: &[u8]) -> Option<String> {
    if text.is_empty()
        || text.len() > 64
        || !text.iter().all(|b| b.is_ascii_graphic() || *b == b' ')
    {
        return None;
    }
    std::str::from_utf8(text).ok().map(str::to_string)
}

/// A short printable word, in lower case.
fn word(text: &[u8]) -> Option<String> {
    printable(text).map(|w| w.to_ascii_lowercase())
}

fn hex_digit(byte: u8) -> Option<u8> {
    char::from(byte)
        .to_digit(16)
        .and_then(|d| u8::try_from(d).ok())
}

/// Decode a public value. Called only for the public parts of a key.
fn public_value(token: Token<'_>) -> Option<Vec<u8>> {
    match token {
        Token::Hex(text) => {
            let digits: Vec<u8> = text
                .iter()
                .copied()
                .filter(|b| !b.is_ascii_whitespace())
                .collect();
            if digits.is_empty() || !digits.len().is_multiple_of(2) || digits.len() > MAX_VALUE * 2
            {
                return None;
            }
            digits
                .chunks(2)
                .map(|pair| Some(hex_digit(*pair.first()?)? << 4 | hex_digit(*pair.get(1)?)?))
                .collect()
        }
        Token::Text(text) if !text.is_empty() && text.len() <= MAX_VALUE => Some(text.to_vec()),
        _ => None,
    }
}

/// The size in bits of an unsigned number given as its bytes.
fn magnitude_bits(value: &[u8]) -> Option<u32> {
    let zeros = value.iter().take_while(|b| **b == 0).count();
    let significant = value.get(zeros..)?;
    let first = *significant.first()?;
    let whole = u32::try_from(significant.len().checked_sub(1)?)
        .ok()?
        .checked_mul(8)?;
    whole.checked_add(8 - first.leading_zeros())
}

/// Read `(protected mode (parameters) data)` from after its name. The mode
/// is kept, and the words of the list with its parameters:
/// `((hash salt count) nonce)` of the passphrase modes, and
/// `(openpgp-private-key .. (protection ..))` of a key that was taken over
/// unchanged. Everything else is stepped over.
fn protection(lexer: &mut Lexer<'_>, list: &mut KeyList) -> Option<()> {
    let mut depth = 1u32;
    let mut position = 0usize;
    let mut words = Words::default();
    let mut wanted = false;
    let mut passphrase_mode = false;
    while depth > 0 {
        match lexer.token()? {
            Token::Open => {
                depth = depth.checked_add(1)?;
                if depth == 3 {
                    position = 0;
                    words = Words::default();
                    wanted = passphrase_mode;
                }
            }
            Token::Close => {
                if depth == 3 && wanted && list.parameters.is_none() {
                    list.parameters = Some(std::mem::take(&mut words));
                }
                depth -= 1;
            }
            Token::Text(text) => {
                if depth == 1 && list.protection.is_none() {
                    let mode = word(text)?;
                    passphrase_mode = mode.starts_with("openpgp-s2k3-");
                    list.protection = Some(mode);
                } else if depth == 3 {
                    // The other lists hold the key itself: no word of them
                    // is kept.
                    wanted |= position == 0 && text == b"protection";
                    if let Some(place) = words.get_mut(position).filter(|_| wanted) {
                        *place = word(text);
                    }
                    position += 1;
                }
            }
            Token::Hex(_) => {
                if depth == 3 {
                    position += 1;
                }
            }
        }
    }
    Some(())
}

/// Read one part of a key's list, `(name value ..)`, from after its name to
/// after its closing parenthesis.
fn part(lexer: &mut Lexer<'_>, name: &[u8], list: &mut KeyList) -> Option<()> {
    let rsa = list.algorithm == "rsa";
    let discrete_log = matches!(list.algorithm.as_str(), "dsa" | "elg");
    let elliptic = matches!(list.algorithm.as_str(), "ecc" | "ecdsa" | "ecdh" | "eddsa");
    match name {
        b"protected" => return protection(lexer, list),
        b"flags" if elliptic => {
            // Every word up to the end of the list.
            for _ in 0..MAX_PARTS {
                match lexer.token()? {
                    Token::Close => return Some(()),
                    Token::Text(flag) => list.flags.extend(word(flag)),
                    Token::Open => lexer.skip_list()?,
                    Token::Hex(_) => {}
                }
            }
            return None;
        }
        _ => {}
    }
    // The value is one token. A list in its place is stepped over.
    let value = match lexer.token()? {
        Token::Close => return Some(()),
        Token::Open => {
            lexer.skip_list()?;
            return lexer.skip_list();
        }
        value => value,
    };
    // Only names of public parts are listed here: `d`, the primes of an RSA
    // key and every other secret part fall through and are never decoded.
    match name {
        b"n" if rsa => list.n = public_value(value),
        b"e" if rsa => list.e = public_value(value),
        b"p" if discrete_log => {
            list.prime_bits = public_value(value).as_deref().and_then(magnitude_bits)
        }
        b"q" if elliptic => list.point = public_value(value),
        b"curve" if elliptic => {
            if let Token::Text(text) = value {
                list.curve = printable(text);
            }
        }
        b"shadowed" => {
            if let Token::Text(text) = value {
                list.token_protocol = word(text);
            }
        }
        _ => {}
    }
    lexer.skip_list()
}

/// Read the list of a key: `(kind (algorithm (name value) ..) ..)`.
fn parse_key(expression: &[u8]) -> Option<(Storage, KeyList)> {
    let mut lexer = Lexer::new(expression);
    if lexer.token()? != Token::Open {
        return None;
    }
    let Token::Text(kind) = lexer.token()? else {
        return None;
    };
    let storage = match kind {
        b"private-key" => Storage::Clear,
        b"protected-private-key" => Storage::Protected,
        b"shadowed-private-key" => Storage::Shadowed,
        _ => return None,
    };
    if lexer.token()? != Token::Open {
        return None;
    }
    let Token::Text(algorithm) = lexer.token()? else {
        return None;
    };
    let mut list = KeyList {
        algorithm: word(algorithm)?,
        ..KeyList::default()
    };
    for _ in 0..MAX_PARTS {
        match lexer.token()? {
            Token::Close => return Some((storage, list)),
            Token::Open => match lexer.token()? {
                Token::Text(name) => part(&mut lexer, name, &mut list)?,
                Token::Close => {}
                Token::Open => {
                    lexer.skip_list()?;
                    lexer.skip_list()?;
                }
                Token::Hex(_) => lexer.skip_list()?,
            },
            Token::Text(_) | Token::Hex(_) => {}
        }
    }
    None
}

/// The curve a name of Libgcrypt stands for (its table of names and aliases
/// in `cipher/ecc-curves.c`).
fn curve(name: &str) -> Option<Curve> {
    Some(match name.to_ascii_lowercase().as_str() {
        "ed25519" => Curve::Ed25519,
        "ed448" => Curve::Ed448,
        "curve25519" | "x25519" => Curve::Curve25519,
        "x448" => Curve::Curve448,
        "nist p-192" | "prime192v1" | "secp192r1" | "nistp192" => Curve::P192,
        "nist p-224" | "secp224r1" | "nistp224" => Curve::P224,
        "nist p-256" | "prime256v1" | "secp256r1" | "nistp256" => Curve::P256,
        "nist p-384" | "secp384r1" | "nistp384" => Curve::P384,
        "nist p-521" | "secp521r1" | "nistp521" => Curve::P521,
        "secp256k1" => Curve::Secp256k1,
        "brainpoolp256r1" | "bp256" => Curve::BrainpoolP256r1,
        "brainpoolp384r1" | "bp384" => Curve::BrainpoolP384r1,
        "brainpoolp512r1" | "bp512" => Curve::BrainpoolP512r1,
        "sm2p256v1" => Curve::Sm2,
        // A curve given by its object identifier.
        other => return oids::curve(other).and_then(|(curve, _)| curve),
    })
}

fn discrete_log(family: Family, bits: Option<u32>) -> KeyFacts {
    let basis = if bits.is_some() {
        Basis::Read
    } else {
        Basis::FamilyOnly
    };
    keys::bare_facts(AlgorithmSpec::new(family).maybe_bits(bits), basis)
}

fn elliptic(list: &KeyList) -> KeyFacts {
    let Some(name) = list.curve.as_deref() else {
        return keys::bare_facts(AlgorithmSpec::new(Family::Ec), Basis::FamilyOnly);
    };
    let point = list.point.as_deref().unwrap_or(&[]);
    // The native public key of these curves is written after an octet 0x40.
    let native = |length: usize| {
        if point.len() == length + 1 {
            point.strip_prefix(&[0x40]).unwrap_or(point)
        } else {
            point
        }
    };
    match curve(name) {
        Some(Curve::Ed25519) => keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
            OID_ED25519,
            native(32),
        ),
        Some(Curve::Ed448) => keys::raw_public_key(
            AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
            OID_ED448,
            native(57),
        ),
        Some(Curve::Curve25519) => keys::raw_public_key(
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
            OID_X25519,
            native(32),
        ),
        Some(Curve::Curve448) => keys::raw_public_key(
            AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
            OID_X448,
            native(56),
        ),
        Some(named) => {
            // The file does not say whether the key signs or agrees on keys.
            let family = match list.algorithm.as_str() {
                "ecdsa" => Family::Ecdsa,
                "ecdh" => Family::Ecdh,
                _ => Family::Ec,
            };
            keys::ec_from_point(family, named, point)
        }
        None => keys::bare_facts(
            AlgorithmSpec::new(Family::Ec).set(name.to_string()),
            Basis::Read,
        ),
    }
}

/// What the public parts of a key's list say about the key.
fn facts(list: &KeyList) -> KeyFacts {
    let mut facts = match list.algorithm.as_str() {
        "rsa" => list
            .n
            .as_deref()
            .zip(list.e.as_deref())
            .and_then(|(n, e)| keys::rsa_from_magnitudes(n, e))
            .unwrap_or_else(|| {
                keys::bare_facts(AlgorithmSpec::new(Family::Rsa), Basis::FamilyOnly)
            }),
        "dsa" => discrete_log(Family::Dsa, list.prime_bits),
        "elg" => discrete_log(Family::ElGamal, list.prime_bits),
        "ecc" | "ecdsa" | "ecdh" | "eddsa" => elliptic(list),
        other => keys::bare_facts(
            AlgorithmSpec::unknown(format!(
                "GnuPG private key of type \"{other}\", not recognised"
            )),
            Basis::Read,
        ),
    };
    if !list.flags.is_empty() {
        facts
            .notes
            .push(("gnupg.flags".to_string(), list.flags.join(" ")));
    }
    facts
}

/// White space as `isspace` of the C library sees it, which GnuPG asks.
fn is_blank(byte: u8) -> bool {
    matches!(byte, b' ' | 0x09..=0x0D)
}

fn trim_start(text: &[u8]) -> &[u8] {
    let skip = text.iter().take_while(|b| is_blank(**b)).count();
    text.get(skip..).unwrap_or(&[])
}

fn trim_end(text: &[u8]) -> &[u8] {
    let end = text.iter().rposition(|b| !is_blank(*b));
    text.get(..end.map_or(0, |last| last + 1)).unwrap_or(&[])
}

fn starts_like_key(text: &[u8]) -> bool {
    let text = trim_start(text);
    STARTS.iter().any(|start| text.starts_with(start))
}

/// The fields of the extended format that have this name, each as its lines:
/// what stands behind the colon, and the lines that go on with it.
///
/// Read as GnuPG reads it (`agent/keyformat.txt`, and `do_nvc_parse` in
/// `common/name-value.c`): names are compared without regard to capitals. A
/// line that starts with a blank and an empty one belong to the field before
/// them, and outside of a field they say nothing, as a line with `#` at its
/// start.
fn fields<'a>(data: &'a [u8], name: &str) -> Vec<Vec<&'a [u8]>> {
    let mut found: Vec<Vec<&[u8]>> = Vec::new();
    let mut in_field = false;
    let mut wanted = false;
    let data = data.strip_suffix(b"\n").unwrap_or(data);
    for line in data.split(|b| *b == b'\n') {
        let text = trim_start(line);
        if in_field && (text.is_empty() || line.starts_with(b" ") || line.starts_with(b"\t")) {
            if let Some(lines) = found.last_mut().filter(|_| wanted) {
                lines.push(line);
            }
            continue;
        }
        let start = name_and_rest(text);
        in_field = start.is_some();
        wanted = false;
        if let Some((_, rest)) = start.filter(|(n, _)| n.eq_ignore_ascii_case(name.as_bytes())) {
            wanted = true;
            found.push(vec![rest]);
        }
    }
    found
}

/// The name of the field that a line starts, and what stands behind the
/// colon. A name holds letters, digits and hyphens, and a letter comes first.
fn name_and_rest(line: &[u8]) -> Option<(&[u8], &[u8])> {
    let colon = line.iter().position(|b| *b == b':')?;
    let (name, rest) = line.split_at(colon);
    let is_name = name.first().is_some_and(u8::is_ascii_alphabetic)
        && name.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-');
    is_name.then(|| (name, rest.get(1..).unwrap_or(&[])))
}

/// The value that these lines of a field hold together, joined as GnuPG joins
/// them (`continuation_length` in `common/name-value.c`). One blank at the
/// start of a line goes, and all at its end, so a word that was folded is
/// whole again. An empty line stands for a line end, and behind it all blanks
/// at the start of the next line go. The value may hold a secret: it is wiped
/// when it is dropped, and it never moves while it grows.
fn joined(lines: &[&[u8]]) -> Zeroizing<Vec<u8>> {
    let room = lines.iter().map(|line| line.len() + 1).sum();
    let mut value = Zeroizing::new(Vec::with_capacity(room));
    let mut after_empty = false;
    for line in lines {
        let text = match line.split_first() {
            _ if after_empty => trim_start(line),
            Some((first, rest)) if is_blank(*first) => rest,
            _ => line,
        };
        let text = trim_end(text);
        after_empty = text.is_empty();
        value.extend_from_slice(if after_empty { b"\n" } else { text });
    }
    value
}

/// Whether gpg-agent offers the key to SSH: the first field of this name
/// counts, and it holds `yes`, `true` or a number other than zero
/// (`nvc_get_boolean` in `common/name-value.c`, which reads the number as
/// `atoi` does).
fn is_for_ssh(data: &[u8]) -> bool {
    let Some(value) = fields(data, "Use-for-ssh")
        .first()
        .map(|lines| joined(lines))
    else {
        return false;
    };
    if value.eq_ignore_ascii_case(b"yes") || value.eq_ignore_ascii_case(b"true") {
        return true;
    }
    let number = trim_start(&value);
    let digits = match number.split_first() {
        Some((b'+' | b'-', digits)) => digits,
        _ => number,
    };
    digits
        .iter()
        .take_while(|b| b.is_ascii_digit())
        .any(|b| *b != b'0')
}

/// How the secret parts of a key in a `protected-private-key` are kept.
enum Kept {
    /// Not encrypted, although the list calls itself protected
    Clear,
    Password(Box<Encryption>),
    /// In a way that is not known, with what the file says of it
    NotKnown(String),
}

/// How the list says that the secret parts are kept (GnuPG, `agent_unprotect`
/// in `agent/protect.c` and `agent/keyformat.txt`, "Protected Private Key
/// Format").
fn kept(list: &KeyList) -> Kept {
    let Some(scheme) = list.protection.as_deref() else {
        return Kept::NotKnown("a protection that the file does not name".to_string());
    };
    let not_known = || Kept::NotKnown(format!("the protection {scheme} of a GnuPG key"));
    let word = |place: usize| list.parameters.as_ref()?.get(place)?.as_deref();
    let scheme_note = ("scheme".to_string(), scheme.to_string());
    let (bits, mode) = match scheme {
        "openpgp-s2k3-sha1-aes-cbc" => (128, Mode::Cbc),
        "openpgp-s2k3-sha1-aes256-cbc" => (256, Mode::Cbc),
        "openpgp-s2k3-ocb-aes" => (128, Mode::Ocb),
        // The agent took the key over from an OpenPGP file without asking for
        // the passphrase (`gpg --batch --import`), as that file kept it: also
        // when it kept it in the clear.
        "openpgp-native" => {
            if word(1) == Some("none") {
                return Kept::Clear;
            }
            let words = [1, 2, 4, 5, 7].map(|place| word(place).unwrap_or_default());
            return openpgp::protection_in_words(words).map_or_else(not_known, |mut enc| {
                enc.notes.push(scheme_note);
                Kept::Password(Box::new(enc))
            });
        }
        _ => return not_known(),
    };
    let mut notes = vec![scheme_note];
    let digest = word(0).and_then(names::digest);
    if digest.is_none() {
        let what = match word(0) {
            Some(name) => format!("OpenPGP S2K digest {}", shown(name, 64)),
            None => "OpenPGP S2K digest not stated".to_string(),
        };
        notes.push(("kdf.notRecognised".to_string(), what));
    }
    // The number of octets hashed, not of rounds. Old versions of gpg-agent
    // wrote it as OpenPGP does, in one octet that stands for it, and a number
    // below 256 is such an octet.
    let count = word(2)
        .and_then(|text| text.trim().parse::<u64>().ok())
        .filter(|count| *count != 0)
        .map(|count| u8::try_from(count).map_or(count, openpgp::octets_hashed));
    if let Some(count) = count {
        notes.push(("kdf.s2k.octetsHashed".to_string(), count.to_string()));
    }
    Kept::Password(Box::new(Encryption {
        cipher: Some(AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode)),
        kdf: Some(
            AlgorithmSpec::new(Family::OpenPgpS2k)
                .set("iterated-salted")
                .maybe_digest(digest),
        ),
        notes,
        ..Encryption::default()
    }))
}

/// The keygrip, which GnuPG uses as the name of a private key file.
fn keygrip(name: &str) -> Option<String> {
    let grip = name.strip_suffix(".key")?;
    (grip.len() == 40 && grip.bytes().all(|b| b.is_ascii_hexdigit()))
        .then(|| grip.to_ascii_uppercase())
}

/// A file that starts like a private key file and could not be read.
fn unread(rel: &str, occurrence: &Occurrence) -> Asset {
    let id = keys::public_id(format!("GnuPG private key file not read at {rel}").as_bytes());
    Asset::new(
        format!("crypto/private-key/unread-{id}"),
        "GnuPG private key (not read)".to_string(),
        AssetKind::Material(Box::new(MaterialAsset::new(MaterialType::PrivateKey))),
        Basis::Assumed,
        occurrence.clone(),
    )
    .with("format", "GnuPG private key file")
    .with("read", "false")
    .with(
        "read.reason",
        "the file starts like a GnuPG private key, but its list could not be read",
    )
}

/// Read a private key file of gpg-agent.
fn private_key_file(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let rel = view.rel().to_string();
    let name = view.name().to_string();
    let Some(data) = view.full(MAX_KEY_FILE.min(cx.limits.max_file_bytes))? else {
        out.partly_read = true;
        return Ok(());
    };
    // A file that starts with a parenthesis is the list alone. In the extended
    // format the field `Key` must occur only once. Where it stands twice, both
    // keys lie in the file, and both are reported.
    let values: Vec<Zeroizing<Vec<u8>>>;
    let mut lists: Vec<&[u8]> = if starts_like_key(data) {
        vec![trim_start(data)]
    } else {
        values = fields(data, "Key")
            .iter()
            .map(|lines| joined(lines))
            .collect();
        values
            .iter()
            .map(|value| trim_start(value))
            .filter(|value| starts_like_key(value))
            .collect()
    };
    if lists.len() > MAX_PARTS {
        lists.truncate(MAX_PARTS);
        out.partly_read = true;
    }
    let mut notes: Vec<(String, String)> = Vec::new();
    // The file is named by the grip of its one key.
    if let Some(grip) = keygrip(&name).filter(|_| lists.len() == 1) {
        notes.push(("gnupg.keygrip".to_string(), grip));
    }
    if is_for_ssh(data) {
        notes.push(("gnupg.useForSsh".to_string(), "true".to_string()));
    }
    let occurrence = Occurrence::at(&rel).context("GnuPG private key file".to_string());
    for text in lists {
        match parse_key(text) {
            Some((storage, list)) => emit(text, storage, &list, &notes, &occurrence, out),
            None => {
                out.add(unread(&rel, &occurrence));
            }
        }
    }
    Ok(())
}

/// Report one key: `text` is its list, and `notes` is what the file says of
/// it outside of the list.
fn emit(
    text: &[u8],
    storage: Storage,
    list: &KeyList,
    notes: &[(String, String)],
    occurrence: &Occurrence,
    out: &mut Found,
) {
    let mut facts = facts(list);
    facts.notes.extend_from_slice(notes);
    let format = "GnuPG private key file";
    match storage {
        Storage::Clear => {
            keys::emit_private_key(out, &facts, format, KeyProtection::Clear, text, occurrence);
        }
        Storage::Protected => {
            let kept = kept(list);
            let how = match &kept {
                Kept::Clear => KeyProtection::Clear,
                Kept::Password(encryption) => KeyProtection::Password(encryption),
                Kept::NotKnown(_) => KeyProtection::NotRead,
            };
            let reference = keys::emit_private_key(out, &facts, format, how, text, occurrence);
            let Kept::NotKnown(what) = kept else {
                return;
            };
            // This is said of the private key alone, not of its public half.
            if let Some(key) = out.assets.iter_mut().rfind(|a| a.bom_ref == reference) {
                let mut say = |name: &str, value: String| {
                    key.properties.insert(name.to_string(), value);
                };
                if let Some(scheme) = &list.protection {
                    say("protection.scheme", scheme.clone());
                }
                say("protection.notRecognised", what);
            }
        }
        Storage::Shadowed => {
            facts.notes.push((
                "key.privatePart".to_string(),
                "on a smart card or another token; this file is a reference to it".to_string(),
            ));
            if let Some(protocol) = &list.token_protocol {
                facts
                    .notes
                    .push(("gnupg.shadowed".to_string(), protocol.clone()));
            }
            keys::emit_public_key(
                out,
                &facts,
                "GnuPG reference to a key on a token",
                occurrence,
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::limits::Limits;
    use crate::model::Inventory;
    use crate::parse::hex;

    fn scan(name: &str, bytes: &[u8]) -> Found {
        let limits = Limits::default();
        let mut view = FileView::from_bytes(name, bytes.to_vec(), &limits);
        let cx = Ctx {
            limits: &limits,
            now_unix: 1_700_000_000,
        };
        let mut out = Found::new();
        read(&mut view, &cx, &mut out).unwrap();
        out
    }

    fn rules(found: Found) -> Vec<&'static str> {
        let mut inv = Inventory::new(100);
        inv.absorb(found);
        inv.finish();
        crate::assess::assess(&mut inv);
        inv.findings.iter().map(|f| f.rule).collect()
    }

    /// Filler bytes that are no key.
    fn filler(len: usize, first: u8) -> Vec<u8> {
        let mut bytes: Vec<u8> = (0..len).map(|i| (i * 7 + 3) as u8).collect();
        bytes[0] = first;
        bytes
    }

    fn material(found: &Found, kind: MaterialType) -> Vec<&Asset> {
        found
            .assets
            .iter()
            .filter(|a| matches!(&a.kind, AssetKind::Material(m) if m.kind == kind))
            .collect()
    }

    /// The modulus of a 2048-bit key as GnuPG writes it: a zero octet first.
    fn modulus_hex() -> String {
        format!("00{}", hex(&filler(256, 0xC3)))
    }

    const SECRET_MARK: &str = "D00DFEEDD00DFEED";

    fn rsa_file(kind: &str, secret: &str) -> String {
        format!(
            "({kind}\n (rsa\n  (n #{}#)\n  (e #010001#)\n{secret} )\n (created-at \"20260102T030405\")\n)\n",
            modulus_hex()
        )
    }

    #[test]
    fn an_unprotected_key_is_read_and_its_secret_parts_are_left_where_they_are() {
        let secret = format!(
            "  (d #{m}{m}#)\n  (p #00{m}#)\n  (q #00{m}#)\n  (u #{m}#)\n",
            m = SECRET_MARK
        );
        let name = format!("private-keys-v1.d/{}.key", "ab".repeat(20));
        let found = scan(&name, rsa_file("private-key", &secret).as_bytes());
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private.len(), 1);
        assert!(private[0].name.contains("RSA-2048"), "{}", private[0].name);
        assert_eq!(private[0].properties["protection"], "none");
        assert_eq!(private[0].properties["gnupg.keygrip"], "AB".repeat(20));
        assert!(!format!("{found:?}").contains(SECRET_MARK));
        assert!(rules(found).contains(&"protection/unencrypted-private-key"));
    }

    #[test]
    fn the_same_key_in_the_keybox_and_in_the_key_file_is_one_key() {
        let from_file = scan(
            "a.key",
            rsa_file("private-key", "  (d #0102#)\n").as_bytes(),
        );
        let from_box = scan("pubring.kbx", &keybox(&[(2, &openpgp_rsa_key())]));
        let public_of = |found: &Found| {
            material(found, MaterialType::PublicKey)
                .first()
                .map(|a| a.bom_ref.clone())
                .unwrap()
        };
        assert_eq!(public_of(&from_file), public_of(&from_box));
    }

    #[test]
    fn a_protected_key_in_the_extended_format_says_how_it_is_protected() {
        let point = hex(&filler(32, 0x11));
        let text = format!(
            "Created: 20261128T221914\nUse-for-ssh: yes\nKey: (protected-private-key\n (ecc\n  (curve Ed25519)\n  \
             (flags eddsa)\n  (q #40{point}#)\n  (protected openpgp-s2k3-ocb-aes\n   ((sha1 #0102030405060708# \
             \"24117248\") #000102030405060708090A0B#)\n   #{SECRET_MARK}{SECRET_MARK}#)\n  (protected-at \
             \"20261128T221914\")\n )\n)\n"
        );
        let found = scan("x.key", text.as_bytes());
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private.len(), 1);
        let key = private[0];
        assert!(key.name.contains("Ed25519"), "{}", key.name);
        assert_eq!(key.properties["protection"], "password");
        assert_eq!(key.properties["protection.scheme"], "openpgp-s2k3-ocb-aes");
        assert_eq!(
            key.properties["protection.kdf.s2k.octetsHashed"],
            "24117248"
        );
        assert!(!key.properties.contains_key("protection.kdf.iterations"));
        assert_eq!(key.properties["gnupg.useForSsh"], "true");
        assert_eq!(key.properties["gnupg.flags"], "eddsa");
        let md5 = text.replace("((sha1 ", "((md5 ");
        assert!(rules(scan("x.key", md5.as_bytes())).contains(&"weak/broken-hash"));
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.iter().any(|n| n.contains("AES-128-OCB")), "{names:?}");
        assert!(!format!("{found:?}").contains(SECRET_MARK));
        assert!(!rules(found).contains(&"protection/unencrypted-private-key"));
    }

    #[test]
    fn the_length_prefixed_form_is_read() {
        let mut bytes = b"(11:private-key(3:ecc(5:curve10:NIST P-256)(1:q65:".to_vec();
        bytes.extend(crate::parse::ecpoint::sample::point(
            crate::model::Curve::P256,
            0x11,
        ));
        bytes.extend(b")(1:d32:");
        bytes.extend(filler(32, 0x99));
        bytes.extend(b")))");
        let found = scan("b.key", &bytes);
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private.len(), 1);
        assert!(private[0].name.contains("P-256"), "{}", private[0].name);
        assert_eq!(private[0].properties["protection"], "none");
    }

    #[test]
    fn a_key_on_a_smart_card_is_a_public_key_with_a_note() {
        let text = rsa_file(
            "shadowed-private-key",
            "  (shadowed t1-v1 (#D2760001240102000005000011730000# OPENPGP.1))\n",
        );
        let found = scan("c.key", text.as_bytes());
        assert!(material(&found, MaterialType::PrivateKey).is_empty());
        let public = material(&found, MaterialType::PublicKey);
        assert_eq!(public.len(), 1);
        assert!(public[0].properties["key.privatePart"].contains("smart card"));
        assert_eq!(public[0].properties["gnupg.shadowed"], "t1-v1");
    }

    #[test]
    fn a_discrete_log_key_gives_the_size_of_its_prime() {
        let text = format!(
            "(private-key (dsa (p #00{}#) (q #00C1#) (g #05#) (y #07#) (x #{SECRET_MARK}#)))",
            hex(&filler(384, 0x80))
        );
        let found = scan("d.key", text.as_bytes());
        let private = material(&found, MaterialType::PrivateKey);
        assert!(private[0].name.contains("DSA-3072"), "{}", private[0].name);
        assert!(!format!("{found:?}").contains(SECRET_MARK));
    }

    #[test]
    fn an_algorithm_that_is_not_known_is_named_and_left_for_review() {
        let found = scan("e.key", b"(private-key (kyber768 (p #0102#) (s #0304#)))");
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private.len(), 1);
        let names: Vec<&str> = found.assets.iter().map(|a| a.name.as_str()).collect();
        assert!(names.iter().any(|n| n.contains("kyber768")), "{names:?}");
        assert!(rules(found).contains(&"review/not-identified"));
    }

    #[test]
    fn a_protection_mode_this_reader_does_not_know_is_recorded_as_not_read() {
        let text = rsa_file(
            "protected-private-key",
            "  (protected openpgp-native (openpgp-private-key (version 4) (algo rsa)))\n",
        );
        let found = scan("f.key", text.as_bytes());
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private[0].properties["protection"], "not read");
        assert_eq!(private[0].properties["protection.scheme"], "openpgp-native");
        assert_eq!(
            private[0].properties["protection.notRecognised"],
            "the protection openpgp-native of a GnuPG key"
        );
        // The public half has no protection, and nothing is said of one.
        let public = material(&found, MaterialType::PublicKey);
        assert_eq!(public.len(), 1);
        let of_protection = |a: &Asset| a.properties.keys().any(|k| k.starts_with("protection"));
        assert!(!of_protection(public[0]), "{:?}", public[0].properties);
        assert_eq!(
            rules(found),
            ["quantum/public-key", "review/not-identified"],
            "whether the key is encrypted is not known, and that is said"
        );
        // A list that calls itself protected and does not say how.
        let silent = scan("f.key", rsa_file("protected-private-key", "").as_bytes());
        let private = material(&silent, MaterialType::PrivateKey);
        assert_eq!(private[0].properties["protection"], "not read");
        assert_eq!(
            private[0].properties["protection.notRecognised"],
            "a protection that the file does not name"
        );
        assert!(!private[0].properties.contains_key("protection.scheme"));
    }

    /// A field as GnuPG writes it (`assert_raw_value` in
    /// `common/name-value.c`): 70 columns, and the break before a blank among
    /// the last ones or else anywhere.
    fn written(name: &str, value: &str) -> String {
        let bytes = value.as_bytes();
        let mut text = format!("{name}:");
        let mut at = 0;
        while at < bytes.len() {
            let room = if at == 0 { 69 - name.len() } else { 70 };
            let take = if bytes.len() - at <= room {
                bytes.len() - at
            } else {
                (room - 30..room)
                    .rev()
                    .find(|i| bytes[at + i] == b' ')
                    .unwrap_or(room)
            };
            text.push_str(&format!(" {}\n", &value[at..at + take]));
            at += take;
        }
        text
    }

    /// The list of a key in one line, as GnuPG puts it into the field `Key`.
    fn elliptic_list(curve: &str, point: &[u8], protected: &str) -> String {
        format!(
            "(protected-private-key (ecc (curve {curve})(q #{}#){protected}))",
            hex(point)
        )
    }

    /// A protection by a passphrase, over filler bytes.
    fn passphrase(mode: &str, hash: &str, count: &str) -> String {
        format!(
            "(protected {mode} (({hash} #{}# \"{count}\")#{}#)#{SECRET_MARK}{SECRET_MARK}#)\
             (protected-at \"20261223T060301\")",
            hex(&filler(8, 1)),
            hex(&filler(12, 2)),
        )
    }

    /// Everything that is said of a file: each entry with its properties, and
    /// the findings.
    fn said(found: Found) -> Vec<String> {
        let mut lines: Vec<String> = found
            .assets
            .iter()
            .map(|a| format!("{} {:?}", a.name, a.properties))
            .collect();
        assert!(!format!("{found:?}").contains(SECRET_MARK));
        assert!(!found.partly_read);
        lines.extend(rules(found).into_iter().map(str::to_string));
        lines
    }

    fn names_of(found: &Found) -> Vec<&str> {
        found.assets.iter().map(|a| a.name.as_str()).collect()
    }

    #[test]
    fn a_key_that_gnupg_folds_within_a_word_is_read_whole() {
        // The point of a curve of 256 bits puts the end of a line into the
        // word `protected`.
        let point = crate::parse::ecpoint::sample::point(Curve::P256, 0x11);
        let list = elliptic_list(
            "\"NIST P-256\"",
            &point,
            &passphrase("openpgp-s2k3-ocb-aes", "sha1", "107373568"),
        );
        let text = format!("Created: 20261223T060301\n{}", written("Key", &list));
        assert!(
            text.contains("(prote\n cted openpgp-s2k3-ocb-aes "),
            "{text}"
        );
        let found = scan("x.key", text.as_bytes());
        assert_eq!(
            names_of(&found),
            [
                "EC-P-256",
                "AES-128-OCB",
                "OpenPGP-S2K-iterated-salted-SHA-1",
                // The algorithm of the public half, which is the same entry.
                "EC-P-256",
                "EC-P-256 public key",
                "EC-P-256 private key",
            ]
        );
        let private = material(&found, MaterialType::PrivateKey);
        let property = |name: &str| private[0].properties.get(name).map(String::as_str);
        assert_eq!(property("protection"), Some("password"));
        assert_eq!(property("protection.scheme"), Some("openpgp-s2k3-ocb-aes"));
        assert_eq!(
            property("protection.kdf.s2k.octetsHashed"),
            Some("107373568")
        );
        assert_eq!(property("protection.kdf.iterations"), None);
        assert_eq!(
            rules(found),
            ["lifecycle/hash-function-ends", "quantum/public-key"]
        );
    }

    #[test]
    fn a_value_may_be_folded_at_any_point() {
        let mut point = filler(33, 0x40);
        point[0] = 0x40;
        let lock = passphrase("openpgp-s2k3-sha1-aes-cbc", "sha1", "107373568");
        let list = elliptic_list("Ed25519", &point, &lock).replace("(q #", "(flags eddsa)(q #");
        let whole = said(scan("x.key", format!("Key: {list}\n").as_bytes()));
        assert!(whole.len() > 5, "{whole:?}");
        for end in ["\n ", "\n\t", "\r\n ", "  \n "] {
            for at in 1..list.len() {
                let (before, after) = list.split_at(at);
                // GnuPG takes the blanks at the end of a line away, and never
                // breaks a line behind one.
                if before.ends_with(' ') {
                    continue;
                }
                let text = format!("Key: {before}{end}{after}\n");
                assert_eq!(
                    said(scan("x.key", text.as_bytes())),
                    whole,
                    "broken by {end:?} behind {before}"
                );
            }
        }
        // Each byte on a line of its own, the list on the line below the
        // name, and the name in other letters.
        let blank_kept = |c: char| {
            if c == ' ' {
                "\n  ".to_string()
            } else {
                format!("\n {c}")
            }
        };
        let tall: String = list.chars().map(blank_kept).collect();
        for text in [
            format!("Key:{tall}\n"),
            format!("Key:\n {list}\n"),
            format!("key: {list}"),
            format!("Created: 20261223T060301\n\nKEY:\n\n   {list}\n\n"),
        ] {
            assert_eq!(said(scan("x.key", text.as_bytes())), whole, "{text}");
        }
        // The file that is a list alone has no lines to join: a word ends with
        // the line.
        let alone = list.replace("(curve Ed25519)", "(curve\n Ed25519\n)");
        assert_eq!(said(scan("x.key", alone.as_bytes())), whole);
        let cut = list.replace("-sha1-aes-cbc", "-sha1-aes\n -cbc");
        let other = scan("x.key", cut.as_bytes());
        let private = material(&other, MaterialType::PrivateKey);
        assert_eq!(
            private[0].properties["protection.notRecognised"],
            "the protection openpgp-s2k3-sha1-aes of a GnuPG key"
        );
    }

    #[test]
    fn a_key_file_that_is_cut_off_never_says_something_else() {
        let point = crate::parse::ecpoint::sample::point(Curve::P256, 0x11);
        let lock = passphrase("openpgp-s2k3-ocb-aes", "sha1", "107373568");
        let list = elliptic_list("\"NIST P-256\"", &point, &lock);
        let text = format!("Use-for-ssh: yes\n{}", written("Key", &list));
        let whole = said(scan("x.key", text.as_bytes()));
        let mut unread = 0;
        for end in 0..text.len() {
            let found = scan("x.key", &text.as_bytes()[..end]);
            match names_of(&found)[..] {
                [] => {}
                ["GnuPG private key (not read)"] => unread += 1,
                _ => assert_eq!(said(found), whole, "{}", &text[..end]),
            }
        }
        assert!(unread > 300, "{unread}");
    }

    #[test]
    fn the_field_for_ssh_is_read_as_gnupg_reads_it() {
        let point = filler(33, 0x40);
        let lock = passphrase("openpgp-s2k3-ocb-aes", "sha1", "107373568");
        let list = elliptic_list("Ed25519", &point, &lock);
        for (field, expected) in [
            ("Use-for-ssh: yes\n", true),
            ("use-for-SSH:YES  \n", true),
            ("Use-for-ssh: True\n", true),
            ("Use-for-ssh: 1\n", true),
            ("Use-for-ssh: -010\n", true),
            ("Use-for-ssh: ye\n s\n", true),
            // A number may follow on the next line, for `atoi` skips the line
            // end. A word may not: with the line end it is another word.
            ("Use-for-ssh:\n 1\n", true),
            ("Use-for-ssh:\n yes\n", false),
            ("Use-for-ssh: yes\n\n", false),
            ("Use-for-ssh: no\n", false),
            ("Use-for-ssh: 0\n", false),
            ("Use-for-ssh:\n", false),
            // The first field of a name counts.
            ("Use-for-ssh: yes\nUse-for-ssh: no\n", true),
            ("Use-for-ssh: no\nUse-for-ssh: yes\n", false),
            // A comment, a part of another field, another name.
            ("#Use-for-ssh: yes\n", false),
            (" # Use-for-ssh: yes\n", false),
            ("Description: a key\n Use-for-ssh: yes\n", false),
            ("Not-Use-for-ssh: yes\n", false),
            ("", false),
        ] {
            for text in [
                format!("{field}Key: {list}\n"),
                format!("Key: {list}\n{field}"),
            ] {
                let found = scan("x.key", text.as_bytes());
                let private = material(&found, MaterialType::PrivateKey);
                assert_eq!(private.len(), 1, "{field:?}");
                let stated = private[0].properties.get("gnupg.useForSsh");
                assert_eq!(
                    stated.map(String::as_str),
                    expected.then_some("true"),
                    "{text}"
                );
            }
        }
    }

    #[test]
    fn a_key_that_was_taken_over_unchanged_says_how_the_other_file_kept_it() {
        // As `convert_transfer_key` in `agent/cvt-openpgp.c` builds the list.
        let taken_over = |protection: &str, mark: &str| {
            rsa_file(
                "protected-private-key",
                &format!(
                    "  (protected openpgp-native\n   (openpgp-private-key\n    (version 4)\n    (algo \
                     rsa)\n    (skey _ #{}# _ #010001# {mark} #{SECRET_MARK}{SECRET_MARK}#)\n    \
                     (csum \"4711\")\n    {protection}))\n",
                    modulus_hex()
                ),
            )
        };
        let by_password = |check: &str, cipher: &str, mode: &str, hash: &str, count: &str| {
            let list = format!(
                "(protection {check} {cipher} #{}# {mode} {hash} #{}# {count})",
                hex(&filler(16, 3)),
                hex(&filler(8, 4)),
            );
            taken_over(&list, "e")
        };
        // Imported with `gpg --batch --import` and without a passphrase: the
        // list calls itself protected, and the key lies there in the clear.
        let found = scan("n.key", taken_over("(protection none)", "_").as_bytes());
        assert!(!format!("{found:?}").contains(SECRET_MARK));
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(private[0].name, "RSA-2048 private key");
        assert_eq!(private[0].properties["protection"], "none");
        assert_eq!(
            private[0].occurrences[0].context.as_deref(),
            Some("GnuPG private key file, not encrypted")
        );
        assert_eq!(
            rules(found),
            ["protection/unencrypted-private-key", "quantum/public-key"]
        );
        // The words of GnuPG and of the example in its description, where a
        // number is quoted or stands behind its length.
        let sha_256 = "OpenPGP-S2K-iterated-salted-SHA-256";
        for (text, cipher, kdf, count, finds) in [
            (
                by_password("sha1", "AES256", "\"3\"", "SHA256", "\"255\""),
                "AES-256-CFB",
                sha_256,
                "65011712",
                &["quantum/public-key"][..],
            ),
            (
                by_password("sha1", "aes", "1:3", "sha256", "3:190"),
                "AES-128-CFB",
                sha_256,
                "3932160",
                &["quantum/public-key"],
            ),
            (
                by_password("sha1", "TWOFISH", "3", "SHA1", "96"),
                "Twofish-256-CFB",
                "OpenPGP-S2K-iterated-salted-SHA-1",
                "65536",
                &["lifecycle/hash-function-ends", "quantum/public-key"],
            ),
        ] {
            let found = scan("n.key", text.as_bytes());
            assert!(!format!("{found:?}").contains(SECRET_MARK));
            let names = names_of(&found);
            assert!(names.contains(&cipher) && names.contains(&kdf), "{names:?}");
            let private = material(&found, MaterialType::PrivateKey);
            assert_eq!(private[0].properties["protection"], "password");
            assert_eq!(private[0].properties["protection.scheme"], "openpgp-native");
            assert_eq!(
                private[0].properties["protection.kdf.s2k.octetsHashed"],
                count
            );
            assert_eq!(rules(found), finds, "{text}");
        }
        // Weak ones get their findings.
        let weak = scan(
            "n.key",
            by_password("sum", "3DES", "0", "MD5", "0").as_bytes(),
        );
        let names = names_of(&weak);
        assert!(names.contains(&"3DES-168-CFB"), "{names:?}");
        assert!(names.contains(&"OpenPGP-S2K-simple-MD5"), "{names:?}");
        let private = material(&weak, MaterialType::PrivateKey);
        assert_eq!(
            private[0].properties["protection.integrity"],
            "16-bit checksum only"
        );
        assert_eq!(
            rules(weak),
            [
                "weak/key-derivation",
                "weak/triple-des",
                "weak/broken-hash",
                "quantum/public-key",
            ]
        );
        // GnuPG writes a cipher that it does not know as a question mark.
        for (cipher, hash, count) in [
            ("?", "SHA256", "96"),
            ("AES", "?", "96"),
            ("AES", "SHA1", "256"),
        ] {
            let text = by_password("sha1", cipher, "3", hash, count);
            let found = scan("n.key", text.as_bytes());
            let private = material(&found, MaterialType::PrivateKey);
            assert_eq!(private[0].properties["protection"], "not read");
            assert_eq!(
                rules(found),
                ["quantum/public-key", "review/not-identified"]
            );
        }
    }

    #[test]
    fn the_modes_and_the_count_are_read_as_the_agent_reads_them() {
        let point = filler(33, 0x40);
        for (mode, count, cipher, octets) in [
            (
                "openpgp-s2k3-ocb-aes",
                "107373568",
                "AES-128-OCB",
                "107373568",
            ),
            ("openpgp-s2k3-sha1-aes-cbc", "65536", "AES-128-CBC", "65536"),
            (
                "openpgp-s2k3-sha1-aes256-cbc",
                "107373568",
                "AES-256-CBC",
                "107373568",
            ),
            // An old agent wrote one octet that stands for the number.
            ("openpgp-s2k3-sha1-aes-cbc", "96", "AES-128-CBC", "65536"),
            (
                "openpgp-s2k3-sha1-aes-cbc",
                "255",
                "AES-128-CBC",
                "65011712",
            ),
        ] {
            let list = elliptic_list("Ed25519", &point, &passphrase(mode, "sha1", count));
            let found = scan("x.key", list.as_bytes());
            let names = names_of(&found);
            assert!(names.contains(&cipher), "{mode}: {names:?}");
            let private = material(&found, MaterialType::PrivateKey);
            let property = |name: &str| private[0].properties[name].clone();
            assert_eq!(property("protection.scheme"), mode);
            assert_eq!(property("protection.kdf.s2k.octetsHashed"), octets);
        }
        for (hash, name) in [
            ("sha1", "OpenPGP-S2K-iterated-salted-SHA-1"),
            ("sha224", "OpenPGP-S2K-iterated-salted-SHA-224"),
            ("sha256", "OpenPGP-S2K-iterated-salted-SHA-256"),
            ("sha384", "OpenPGP-S2K-iterated-salted-SHA-384"),
            ("sha512", "OpenPGP-S2K-iterated-salted-SHA-512"),
            ("md5", "OpenPGP-S2K-iterated-salted-MD5"),
            ("rmd160", "OpenPGP-S2K-iterated-salted-RIPEMD-160"),
            ("ripemd160", "OpenPGP-S2K-iterated-salted-RIPEMD-160"),
        ] {
            let lock = passphrase("openpgp-s2k3-ocb-aes", hash, "107373568");
            let found = scan("x.key", elliptic_list("Ed25519", &point, &lock).as_bytes());
            let names = names_of(&found);
            assert!(names.contains(&name), "{hash}: {names:?}");
            assert!(!rules(found).contains(&"review/not-identified"));
        }
        let lock = passphrase("openpgp-s2k3-ocb-aes", "sh", "107373568");
        let found = scan("x.key", elliptic_list("Ed25519", &point, &lock).as_bytes());
        let private = material(&found, MaterialType::PrivateKey);
        assert_eq!(
            private[0].properties["protection.kdf.notRecognised"],
            "OpenPGP S2K digest sh"
        );
        assert_eq!(
            rules(found)
                .iter()
                .filter(|r| **r == "review/not-identified")
                .count(),
            1
        );
    }

    #[test]
    fn two_fields_with_a_key_are_two_keys() {
        let lock = passphrase("openpgp-s2k3-ocb-aes", "sha1", "107373568");
        let one = elliptic_list("Ed25519", &filler(33, 0x40), &lock);
        let point = crate::parse::ecpoint::sample::point(Curve::P256, 0x11);
        let other = format!(
            "(private-key (ecc (curve \"NIST P-256\")(q #{}#)(d #01#)))",
            hex(&point)
        );
        let name = format!("{}.key", "ab".repeat(20));
        let found = scan(&name, format!("Key: {one}\nKey: {other}\n").as_bytes());
        let private = material(&found, MaterialType::PrivateKey);
        let of = |at: usize| {
            (
                private[at].name.as_str(),
                private[at].properties["protection"].as_str(),
            )
        };
        assert_eq!(private.len(), 2);
        assert_eq!(of(0), ("Ed25519 private key", "password"));
        assert_eq!(of(1), ("EC-P-256 private key", "none"));
        // The name of the file is the grip of one key, and which one it is of
        // is not known.
        assert!(private
            .iter()
            .all(|k| !k.properties.contains_key("gnupg.keygrip")));
        // A key that is commented out is none.
        let found = scan(&name, format!("#Key: {other}\nKey: {one}\n").as_bytes());
        assert_eq!(material(&found, MaterialType::PrivateKey).len(), 1);
        // Far more of them than any file has.
        let many = scan(&name, format!("Key: {other}\n").repeat(100).as_bytes());
        assert!(many.partly_read);
    }

    #[test]
    fn a_cut_file_is_reported_as_not_read_and_other_text_is_left_alone() {
        let whole = rsa_file("private-key", "  (d #0102#)\n");
        let cut = &whole.as_bytes()[..whole.len() / 2];
        let found = scan("g.key", cut);
        assert_eq!(found.assets.len(), 1);
        assert_eq!(found.assets[0].properties["read"], "false");
        assert!(rules(found).contains(&"review/not-identified"));
        assert!(scan("notes.txt", b"how gpg-agent stores a private-key on disk\n").is_empty());
        assert!(scan(
            "mail.txt",
            b"Subject: x\nKey: the private-key is in the safe\n"
        )
        .is_empty());
        assert!(scan("list.lisp", b"(defun private-key-p (x) nil)\n").is_empty());
    }

    /// A version 4 OpenPGP public key packet for an RSA key made of filler.
    fn openpgp_rsa_key() -> Vec<u8> {
        let mut body = vec![4, 0x65, 0, 0, 0, 1];
        body.extend([0x08, 0x00]);
        body.extend(filler(256, 0xC3));
        body.extend([0x00, 0x11, 0x01, 0x00, 0x01]);
        let length = body.len() - 192;
        let mut packet = vec![0xC6, (length >> 8) as u8 + 192, (length & 0xFF) as u8];
        packet.extend(body);
        packet
    }

    /// A keybox: the first blob, then one blob for each (type, content).
    fn keybox(entries: &[(u8, &[u8])]) -> Vec<u8> {
        let mut out = vec![0, 0, 0, 32, 1, 1, 0, 2];
        out.extend(KEYBOX_MAGIC);
        out.resize(32, 0);
        for (kind, content) in entries {
            let start = 40usize;
            let length = start + content.len() + 20;
            let mut blob = (length as u32).to_be_bytes().to_vec();
            blob.extend([*kind, 1, 0, 0]);
            blob.extend((start as u32).to_be_bytes());
            blob.extend((content.len() as u32).to_be_bytes());
            blob.resize(start, 0);
            blob.extend(*content);
            blob.resize(length, 0);
            out.extend(blob);
        }
        out
    }

    #[test]
    fn a_keybox_gives_its_openpgp_keys() {
        let key = openpgp_rsa_key();
        let found = scan("home/.gnupg/pubring.kbx", &keybox(&[(2, &key), (2, &key)]));
        let public = material(&found, MaterialType::PublicKey);
        assert!(!public.is_empty());
        assert!(public[0].name.contains("RSA-2048"), "{}", public[0].name);
        let contexts: Vec<String> = found
            .assets
            .iter()
            .flat_map(|a| a.occurrences.iter())
            .filter_map(|o| o.context.clone())
            .collect();
        assert!(
            contexts
                .iter()
                .any(|c| c.starts_with("GnuPG keybox, entry 1")),
            "{contexts:?}"
        );
        assert!(
            contexts
                .iter()
                .any(|c| c.starts_with("GnuPG keybox, entry 2")),
            "{contexts:?}"
        );
        assert!(!found.partly_read);
    }

    #[test]
    fn an_empty_keybox_holds_nothing_and_a_damaged_one_is_partly_read() {
        let empty = scan("pubring.kbx", &keybox(&[]));
        assert!(empty.is_empty() && !empty.partly_read);
        // A certificate blob whose content is no certificate.
        let bad = scan("pubring.kbx", &keybox(&[(3, b"not a certificate")]));
        assert!(bad.is_empty() && bad.partly_read);
        // A blob that says it is longer than the file.
        let mut cut = keybox(&[(2, &openpgp_rsa_key())]);
        cut.truncate(cut.len() - 30);
        assert!(scan("pubring.kbx", &cut).partly_read);
        // A blob whose content lies outside it.
        let mut outside = keybox(&[(2, &openpgp_rsa_key())]);
        outside[32 + 8..32 + 12].copy_from_slice(&0x00FF_FFFFu32.to_be_bytes());
        assert!(scan("pubring.kbx", &outside).partly_read);
    }

    #[test]
    fn the_lexer_reads_both_forms() {
        let mut lexer = Lexer::new(b"(a \"b c\" #0A 0b# 3:x)y |AAAA|)");
        let mut tokens = Vec::new();
        while let Some(token) = lexer.token() {
            tokens.push(token);
        }
        assert_eq!(
            tokens,
            vec![
                Token::Open,
                Token::Text(b"a"),
                Token::Text(b"b c"),
                Token::Hex(b"0A 0b"),
                Token::Text(b"x)y"),
                Token::Text(b""),
                Token::Close,
            ]
        );
        assert_eq!(public_value(Token::Hex(b"0A 0b")), Some(vec![0x0A, 0x0B]));
        assert_eq!(public_value(Token::Hex(b"0A0")), None);
        assert_eq!(magnitude_bits(&[0, 0x80, 0]), Some(16));
        assert_eq!(magnitude_bits(&[0, 0]), None);
    }
}
