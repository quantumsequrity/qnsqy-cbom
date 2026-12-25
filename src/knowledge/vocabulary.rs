//! Whether a text is made of words, or can be a key.
//!
//! A text of the letters of Base64 that has no meaning for this tool is either
//! a name that it does not know or a piece of a key. The two are told apart by
//! a price. A model of names gives every text a probability: a name is a chain
//! of words that the tables of this tool hold, of numbers, of words made of
//! letters that follow each other as they do in names and in English, and of
//! signs between them. The price is what the model asks for the text, in bits.
//!
//! **How likely it is that a key passes.** The probabilities that the model
//! gives to all texts of [`WINDOW`] letters add up to 1 at most: each step of
//! the chain shares out at most 1, and [`price`] takes the best chain only. In a
//! key each of the 64^22 texts is as likely as any other, which is a price of 6
//! bits for a letter. A text passes when the model asks at least [`MARGIN`]
//! bits less than that, so when it is `2^MARGIN` times as likely as a name as
//! it is as a key. There can be at most `64^22 / 2^MARGIN` such texts, or the
//! model would share out more than 1. So a key of 16 bytes passes with a
//! probability of at most `2^-MARGIN`, less than one in sixteen millions. This
//! holds for every key, by counting, and rests on no sample. The words
//! decide only how many names pass.
//!
//! Every stretch of 22 letters has to pass. So it does not help a key that a
//! name stands beside it without a sign, and a longer key has to pass several
//! times: one of 32 bytes holds one whole stretch and nearly a second one that
//! have nothing to do with each other.

use std::collections::{HashMap, HashSet};
use std::ops::Range;
use std::sync::LazyLock;

use super::{functions, iana_table, names, oids, registered, tls_names};

/// The letters of a key of 16 bytes in Base64 without padding. Nothing
/// shorter is looked at.
pub(crate) const WINDOW: usize = 22;

/// By how many bits a name has to be cheaper than a key.
const MARGIN: f64 = 24.0;

/// Words of settings, of names and of plain English in small letters, one in a
/// line, and behind them whole names: those of the pages of this tool and of the names that its readers look
/// for. They also teach which letters follow each other.
const PLAIN: &str = include_str!("words.txt");

/// Every name of the tables that a file can write in one piece.
fn every_name() -> impl Iterator<Item = &'static str> {
    let suites = iana_table::TLS_SUITES.iter().map(|row| row.2);
    let openssl = tls_names::openssl_suites().flat_map(|(one, other)| [one, other]);
    let groups = iana_table::TLS_GROUPS.iter().map(|row| row.1);
    let schemes = iana_table::TLS_SIGNATURE_SCHEMES.iter().map(|row| row.1);
    let jose = iana_table::JOSE_ALGORITHMS.iter().map(|row| row.0);
    let ssh = iana_table::SSH_KEX.iter().map(|row| row.0);
    let ssh = ssh.chain(
        [
            iana_table::SSH_ENCRYPTION,
            iana_table::SSH_MAC,
            iana_table::SSH_PUBLIC_KEY,
            iana_table::JOSE_CURVES,
            iana_table::JOSE_KEY_TYPES,
        ]
        .into_iter()
        .flatten()
        .copied(),
    );
    let ike = [
        iana_table::IKEV2_ENCR,
        iana_table::IKEV2_PRF,
        iana_table::IKEV2_INTEG,
        iana_table::IKEV2_KE,
    ];
    let ike = ike.into_iter().flatten().map(|row| row.1);
    let hashes = [
        iana_table::LMS,
        iana_table::LMOTS,
        iana_table::XMSS,
        iana_table::XMSSMT,
    ];
    let hashes = hashes.into_iter().flatten().map(|row| row.1);
    suites
        .chain(openssl)
        .chain(groups)
        .chain(schemes)
        .chain(jose)
        .chain(ssh)
        .chain(ike)
        .chain(hashes)
        .chain(oids::every_name())
        .chain(registered::every_name())
        .chain(functions::known())
        .chain(names::every_word())
}

/// What the model knows.
struct Model {
    /// Whole names: these are shown whatever they cost
    names: HashSet<&'static str>,
    /// The price of each word
    words: HashMap<Vec<u8>, f64>,
    longest: usize,
    /// The price of a letter behind the two in front of it, where 26 stands for
    /// the start of the word
    letters: Vec<f64>,
}

/// How often a sign stands behind a word, and behind another sign. Else a word
/// or a number stands there.
const SIGN_BEHIND: [f64; 2] = [0.4, 0.03];
/// Which sign it is. These add up to 1.
const SIGNS: [(u8, f64); 5] = [
    (b'-', 0.4),
    (b'_', 0.4),
    (b'/', 0.12),
    (b'+', 0.06),
    (b'=', 0.02),
];
/// Whether a word is a known one, a number of any size, or not known. These
/// add up to 1.
const KNOWN: f64 = 0.6;
const NUMBER: f64 = 0.04;
const NOT_KNOWN: f64 = 0.36;
/// Whether a word that is not known has small letters, capital ones, or a
/// capital one in front. These add up to 1.
const FORMS: [f64; 3] = [0.4, 0.35, 0.25];
/// How often a word that is not known goes on behind a letter, and a number
/// behind a digit.
const GOES_ON: f64 = 0.8;
/// How much the two letters in front say of the next one, how much the one in
/// front says, and what each letter has in any case. These add up to 1.
const TAUGHT: [f64; 3] = [0.6, 0.3, 0.1];

/// The place of a letter behind two others in a list.
fn place(before: [usize; 2], letter: usize) -> usize {
    let [first, second] = before;
    (first * 27 + second) * 26 + letter
}

fn bits(probability: f64) -> f64 {
    -probability.log2()
}

/// The words of a name: digits, small letters with the capital one in front of
/// them, and capital letters.
fn split(name: &str) -> Vec<&[u8]> {
    let bytes = name.as_bytes();
    let mut words = Vec::new();
    for piece in bytes.split(|b| !b.is_ascii_alphanumeric()) {
        let mut start = 0;
        for at in 1..=piece.len() {
            let ends = match (piece.get(at - 1), piece.get(at), piece.get(at + 1)) {
                (_, None, _) => true,
                (Some(one), Some(next), behind) => {
                    one.is_ascii_digit() != next.is_ascii_digit()
                        || (one.is_ascii_lowercase() && next.is_ascii_uppercase())
                        || (one.is_ascii_uppercase()
                            && next.is_ascii_uppercase()
                            && behind.is_some_and(u8::is_ascii_lowercase))
                }
                (None, ..) => false,
            };
            if ends {
                words.extend(piece.get(start..at).filter(|word| !word.is_empty()));
                start = at;
            }
        }
    }
    words
}

/// Two to four words of a name that stand together without a sign, where one is
/// a number: `P256r1`, `tls13`, `MLKEM768`.
fn joined(name: &str) -> Vec<&[u8]> {
    let mut all = Vec::new();
    for piece in name.split(|c: char| !c.is_ascii_alphanumeric()) {
        let lengths: Vec<usize> = split(piece).iter().map(|word| word.len()).collect();
        let mut start = 0;
        for (first, length) in lengths.iter().enumerate() {
            let mut end = start + length;
            for next in lengths.iter().skip(first + 1).take(3) {
                end += next;
                let words = piece.as_bytes().get(start..end).unwrap_or(&[]);
                if words.iter().any(u8::is_ascii_digit) {
                    all.push(words);
                }
            }
            start += length;
        }
    }
    all
}

/// The prices of the letters, from the words: each letter by the two in front.
fn letters<'a>(words: impl Iterator<Item = &'a [u8]>) -> Vec<f64> {
    let mut two = vec![0.0_f64; 27 * 27 * 26];
    let mut one = vec![0.0_f64; 27 * 27 * 26];
    for word in words {
        let mut before = [26, 26];
        for letter in word.iter().filter(|b| b.is_ascii_lowercase()) {
            let letter = usize::from(letter - b'a');
            let [_, last] = before;
            for (list, at) in [
                (&mut two, place(before, letter)),
                (&mut one, place([0, last], letter)),
            ] {
                if let Some(count) = list.get_mut(at) {
                    *count += 1.0;
                }
            }
            before = [last, letter];
        }
    }
    let share = |list: &[f64], before: [usize; 2], letter: usize| {
        let row = list.get(place(before, 0)..place(before, 26)).unwrap_or(&[]);
        let all: f64 = row.iter().sum();
        let count = row.get(letter).copied().unwrap_or(0.0);
        if all > 0.0 {
            count / all
        } else {
            1.0 / 26.0
        }
    };
    let [of_two, of_one, of_none] = TAUGHT;
    let mut prices = Vec::with_capacity(two.len());
    for first in 0..27 {
        for second in 0..27 {
            prices.extend((0..26).map(|letter| {
                bits(
                    of_two * share(&two, [first, second], letter)
                        + of_one * share(&one, [0, second], letter)
                        + of_none / 26.0,
                )
            }));
        }
    }
    prices
}

static MODEL: LazyLock<Model> = LazyLock::new(|| {
    let mut names = HashSet::new();
    // Whole numbers: their sum is the same in every order.
    let mut counts: HashMap<Vec<u8>, u32> = HashMap::new();
    let of_tables: Vec<&str> = every_name().filter(|name| names.insert(*name)).collect();
    let mut add = |word: &[u8], as_written: u32, else_written: u32| {
        if as_written > 0 {
            *counts.entry(word.to_vec()).or_default() += as_written;
        }
        let small = word.to_ascii_lowercase();
        let mut first = small.clone();
        if let Some(letter) = first.first_mut() {
            letter.make_ascii_uppercase();
        }
        // A count of 0 would be a word that costs without end.
        for other in [word.to_ascii_uppercase(), first, small]
            .into_iter()
            .filter(|_| else_written > 0)
        {
            *counts.entry(other).or_default() += else_written;
        }
    };
    let (words, whole): (Vec<&str>, Vec<&str>) = PLAIN
        .lines()
        .partition(|line| line.bytes().all(|b| b.is_ascii_lowercase()));
    names.extend(whole.iter().copied());
    for name in of_tables.into_iter().chain(whole) {
        for word in split(name) {
            add(word, 10, 2);
        }
        for words in joined(name) {
            add(words, 5, 0);
        }
    }
    for word in &words {
        add(word.as_bytes(), 0, 10);
    }
    // Names carry the date of a version: `2025-09`.
    let dates = (2000..2050).map(|year| year.to_string());
    for number in dates.chain((1..=31).map(|day| format!("{day:02}"))) {
        add(number.as_bytes(), 10, 0);
    }
    let all = f64::from(counts.values().sum::<u32>());
    Model {
        names,
        longest: counts.keys().map(Vec::len).max().unwrap_or(0),
        words: counts
            .into_iter()
            .map(|(word, count)| (word, bits(f64::from(count) / all)))
            .collect(),
        letters: letters(words.iter().map(|word| word.as_bytes())),
    }
});

/// The best price so far of a text up to a place, behind a word and behind a
/// sign.
type Best = [f64; 2];

/// What the model asks for a text, in bits. The text can be a piece of a longer
/// one, so it begins as if a word stood in front.
fn price(text: &[u8]) -> f64 {
    let model = &*MODEL;
    let mut best: Vec<Best> = vec![[f64::INFINITY; 2]; text.len() + 1];
    if let Some(start) = best.first_mut() {
        *start = [0.0, f64::INFINITY];
    }
    let lower = |there: Option<&mut f64>, price: f64| {
        if let Some(there) = there {
            *there = there.min(price);
        }
    };
    for (at, one) in text.iter().enumerate() {
        let here = best.get(at).copied().unwrap_or([f64::INFINITY; 2]);
        let [behind_word, behind_sign] = here;
        let [often, rarely] = SIGN_BEHIND;
        if let Some((_, share)) = SIGNS.iter().find(|(sign, _)| sign == one) {
            let price = (behind_word + bits(often)).min(behind_sign + bits(rarely));
            let there = best.get_mut(at + 1).and_then(|there| there.get_mut(1));
            lower(there, price + bits(*share));
            continue;
        }
        let here = (behind_word + bits(1.0 - often)).min(behind_sign + bits(1.0 - rarely));
        let mut offer = |length: usize, price: f64| {
            let there = best
                .get_mut(at + length)
                .and_then(|there| there.first_mut());
            lower(there, here + price);
        };
        let rest = text.get(at..).unwrap_or(&[]);
        for length in 1..=model.longest.min(rest.len()) {
            if let Some(price) = rest.get(..length).and_then(|word| model.words.get(word)) {
                offer(length, bits(KNOWN) + price);
            }
        }
        if one.is_ascii_digit() {
            let mut price = bits(NUMBER) + bits(1.0 - GOES_ON);
            for length in 1..=rest.iter().take_while(|b| b.is_ascii_digit()).count() {
                price += 10.0_f64.log2();
                offer(length, price);
                price += bits(GOES_ON);
            }
            continue;
        }
        for (form, share) in FORMS.into_iter().enumerate() {
            let mut price = bits(NOT_KNOWN) + bits(share) + bits(1.0 - GOES_ON);
            let mut before = [26, 26];
            for (length, letter) in rest.iter().enumerate() {
                let capital = form == 1 || (form == 2 && length == 0);
                if !letter.is_ascii_alphabetic() || letter.is_ascii_uppercase() != capital {
                    break;
                }
                let letter = usize::from(letter.to_ascii_lowercase() - b'a');
                let of_letter = model.letters.get(place(before, letter));
                price += of_letter.copied().unwrap_or(f64::INFINITY);
                offer(length + 1, price);
                price += bits(GOES_ON);
                let [_, last] = before;
                before = [last, letter];
            }
        }
    }
    best.last()
        .map_or(f64::INFINITY, |[word, sign]| word.min(*sign))
}

/// Whether a text of the letters of Base64 is a name or made of words, so that
/// it can be shown. One that is shorter than any key is.
pub(crate) fn is_made_of_words(text: &str) -> bool {
    // The model is built when the first text comes that it has to judge.
    if text.len() < WINDOW || MODEL.names.contains(text) {
        return true;
    }
    // A key in hex has 4 bits in a letter, and a word of a name never has that
    // many of these letters.
    let mut hex = 0;
    for b in text.bytes() {
        hex = if b.is_ascii_hexdigit() { hex + 1 } else { 0 };
        if hex >= WINDOW {
            return false;
        }
    }
    #[allow(clippy::cast_precision_loss)]
    let most = 6.0 * WINDOW as f64 - MARGIN;
    text.as_bytes()
        .windows(WINDOW)
        .all(|part| price(part) <= most)
}

/// The parts of a text that can be a key: the runs of the letters of Base64
/// and of its form for addresses, and between them the keys in groups.
pub(crate) fn keys_in(text: &str) -> Vec<&str> {
    let mut keys = Vec::new();
    let mut rest = text;
    for run in runs_in(text).filter(|run| !is_a_name(run)) {
        let before = (run.as_ptr() as usize).saturating_sub(rest.as_ptr() as usize);
        keys.extend(groups_in(rest.get(..before).unwrap_or("")));
        rest = rest.get(before + run.len()..).unwrap_or("");
        keys.push(run);
    }
    keys.extend(groups_in(rest));
    keys
}

/// The runs of the letters of Base64. In an address its three signs are written
/// `%2B`, `%2F` and `%3D`, and these end no run.
fn runs_in(text: &str) -> impl Iterator<Item = &str> {
    let mut rest = text;
    std::iter::from_fn(move || {
        let begin = rest.find(|c: char| is_of_base64(c) || c == '%')?;
        rest = rest.get(begin..)?;
        let mut end = 0;
        while let Some(c) = rest.get(end..).and_then(|rest| rest.chars().next()) {
            if is_of_base64(c) {
                end += c.len_utf8();
            } else if rest.get(end..end + 3).is_some_and(is_a_sign_of_base64) {
                end += 3;
            } else {
                break;
            }
        }
        // A sign `%` that stands for nothing is a run of no letters.
        let (run, behind) = rest.split_at(end);
        rest = if end == 0 { rest.get(1..)? } else { behind };
        Some(run)
    })
}

/// A sign of Base64 as an address has it.
fn is_a_sign_of_base64(three: &str) -> bool {
    ["%2B", "%2F", "%3D"]
        .iter()
        .any(|sign| three.eq_ignore_ascii_case(sign))
}

/// [`is_made_of_words`] for a run in which signs can be written as in an
/// address.
fn is_a_name(run: &str) -> bool {
    if !run.contains('%') {
        return is_made_of_words(run);
    }
    let mut plain = run.to_string();
    for (from, to) in [("%2B", "+"), ("%2F", "/"), ("%3D", "=")] {
        plain = plain.replace(from, to).replace(&from.to_lowercase(), to);
    }
    // The letters of a sign can differ in their case (`%2b`, `%3d`), and no
    // other `%` is in a run.
    is_made_of_words(&plain)
}

/// A piece of a text: its letters and digits, and the signs behind them.
struct Group<'a> {
    start: usize,
    letters: &'a str,
    /// It begins with `0x`
    is_number: bool,
    behind: &'a str,
}

/// The pieces of a text. `0x9c` and the `x9c` of `\x9c` are the byte `9c`, and
/// `0x9c1f22ab` is a number in hex of any length.
fn pieces(text: &str) -> Vec<Group<'_>> {
    let mut all = Vec::new();
    let mut at = 0;
    while let Some(rest) = text.get(at..) {
        let Some(begin) = rest.find(|c: char| c.is_ascii_alphanumeric()) else {
            break;
        };
        let rest = rest.get(begin..).unwrap_or("");
        let is_sign = |c: char| !c.is_ascii_alphanumeric();
        let (letters, behind) = rest.split_at(rest.find(is_sign).unwrap_or(rest.len()));
        let signs = behind.find(|c: char| c.is_ascii_alphanumeric());
        let is_byte = |b: &&str| b.len() == 2 && b.bytes().all(|b| b.is_ascii_hexdigit());
        let is_hex = |b: &&str| !b.is_empty() && b.bytes().all(|b| b.is_ascii_hexdigit());
        let number = ["0x", "0X"]
            .iter()
            .find_map(|mark| letters.strip_prefix(mark))
            .filter(is_hex);
        let byte = letters.strip_prefix('x').filter(is_byte);
        all.push(Group {
            start: at + begin,
            letters: number.or(byte).unwrap_or(letters),
            is_number: number.is_some(),
            behind: behind.get(..signs.unwrap_or(behind.len())).unwrap_or(""),
        });
        at += begin + letters.len();
    }
    all
}

/// The first bytes of the numbers that TLS gives to suites, groups and
/// signature schemes. A list of such numbers is no key.
fn is_of_tls(hex: &[u8]) -> bool {
    let known = |number: &[u8]| {
        let first = number.get(..2).and_then(|b| std::str::from_utf8(b).ok());
        first
            .and_then(|first| u8::from_str_radix(first, 16).ok())
            .is_some_and(|first| {
                first < 0x10 || matches!(first, 0x11 | 0x13 | 0x56 | 0xC0 | 0xC1 | 0xCC | 0xD0)
            })
            // Values that a client adds for no use: `0a0a`, `1a1a` (RFC 8701)
            || matches!(number, [a, b'a' | b'A', c, b'a' | b'A'] if a == c)
    };
    !hex.is_empty() && hex.len().is_multiple_of(4) && hex.chunks(4).all(known)
}

/// Whether groups that all have the same length, but for the last one, can be a
/// key: bytes in hex, the digits of a key for recovery, or Base32 and Base64 in
/// groups for the eye.
fn is_a_key_in_groups(length: usize, groups: &[Group<'_>], whole: &str) -> bool {
    /// So many digits hold 16 bytes with 6 bits less.
    const DIGITS: usize = 37;
    let together: String = groups.iter().map(|group| group.letters).collect();
    let all = |wanted: fn(&u8) -> bool| together.as_bytes().iter().all(wanted);
    let hex = all(u8::is_ascii_hexdigit);
    if together.len() < WINDOW || (length < 4 && !hex) {
        return false;
    }
    // Names can have the same length too (`CSNBENC, CSNBOWH, CSNBSYE`). Of keys
    // of 16 bytes in Base32 one in 200 has no digit, and of longer ones fewer.
    let listed = groups
        .first()
        .is_some_and(|first| first.behind.contains(','));
    if !hex && (listed || !together.bytes().any(|b| b.is_ascii_digit())) {
        return false;
    }
    if all(u8::is_ascii_digit) && together.len() < DIGITS {
        return false;
    }
    // A word of the same length can stand in front of a list of numbers.
    let in_hex = |group: &&Group<'_>| group.letters.bytes().all(|b| b.is_ascii_hexdigit());
    let word = groups.first().is_some_and(|first| !in_hex(&first));
    let numbers = groups.iter().skip(usize::from(word));
    let numbers: String = numbers.map(|group| group.letters).collect();
    if is_of_tls(numbers.as_bytes()) || (hex && whole.parse::<std::net::Ipv6Addr>().is_ok()) {
        return false;
    }
    // Small numbers and flags of 32 bits: `0x00000800, 0x00000200, 0x00000080`.
    let is_small = |group: &Group<'_>| group.is_number && group.letters.starts_with("0000");
    if length >= 8 && groups.iter().all(is_small) {
        return false;
    }
    !is_made_of_words(&together)
}

/// Whether numbers can be the bytes of a key. Numbers of groups and of ports
/// stand in a list in their order; 16 bytes of a key do so once in 10^13.
fn are_bytes(groups: &[Group<'_>]) -> bool {
    let numbers: Vec<u8> = groups
        .iter()
        .map_while(|group| group.letters.parse().ok())
        .collect();
    let in_order = |two: &[u8]| matches!(two, [a, b] if a < b);
    let back = |two: &[u8]| matches!(two, [a, b] if a > b);
    numbers.len() >= 16
        && numbers.len() == groups.len()
        && !numbers.windows(2).all(in_order)
        && !numbers.windows(2).all(back)
}

/// Whether numbers in hex without a zero in front (`0x9c, 0x3, 0xf1`) can be
/// the bytes of a key.
fn are_bytes_in_hex(groups: &[Group<'_>]) -> bool {
    let bytes: Vec<u8> = groups
        .iter()
        .map_while(|group| u8::from_str_radix(group.letters, 16).ok())
        .collect();
    let numbers: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
    let in_order = |two: &[u8]| matches!(two, [a, b] if a < b);
    bytes.len() >= 16
        && bytes.len() == groups.len()
        && !bytes.windows(2).all(in_order)
        && !is_of_tls(numbers.as_bytes())
}

/// How many of the pieces at the start of a list fit, with the same signs
/// between all of them.
fn alike(rest: &[Group<'_>], fits: impl Fn(&Group<'_>) -> bool) -> usize {
    let Some(first) = rest.first().filter(|first| !first.behind.is_empty()) else {
        return rest.len().min(1);
    };
    let mut count = 0;
    for group in rest {
        if !fits(group) {
            break;
        }
        count += 1;
        // The last one has other signs behind it, or none.
        if group.behind != first.behind {
            break;
        }
    }
    count.max(1)
}

/// The parts of a text that are a key in groups.
fn groups_in(text: &str) -> Vec<&str> {
    // Nothing shorter has as many letters and a sign between them.
    if text.len() <= WINDOW {
        return Vec::new();
    }
    let all = pieces(text);
    let mut keys: Vec<Range<usize>> = Vec::new();
    let place = |groups: &[Group<'_>]| {
        let start = groups.first().map_or(0, |first| first.start);
        start..groups.last().map_or(0, |last| last.end(text))
    };
    let mut from = 0;
    while from < all.len() {
        let rest = all.get(from..).unwrap_or(&[]);
        let in_hex = rest.first().is_some_and(|first| first.is_number);
        let count = alike(rest, |group| {
            group.is_number == in_hex
                && if in_hex {
                    group.letters.len() < 3
                } else {
                    group.letters.parse::<u8>().is_ok()
                }
        });
        let numbers = rest.get(..count).unwrap_or(&[]);
        let is_a_key = if in_hex { are_bytes_in_hex } else { are_bytes };
        if is_a_key(numbers) {
            keys.push(place(numbers));
        }
        from += (count - 1).max(1);
    }
    let numbers = keys.len();
    let mut next_number = 0;
    from = 0;
    while let Some(first) = all.get(from) {
        let rest = all.get(from..).unwrap_or(&[]);
        let length = first.letters.len();
        // Two or three letters are a part of a key in hex alone.
        let hex = |group: &Group<'_>| group.letters.bytes().all(|b| b.is_ascii_hexdigit());
        let fits = |group: &Group<'_>| {
            group.letters.len() == length && length > 1 && (length > 3 || hex(group))
        };
        let same = alike(rest, fits);
        // The rest of a key that does not fill a group
        let joined = rest
            .get(same - 1)
            .is_some_and(|last| last.behind == first.behind);
        let short = rest
            .get(same)
            .is_some_and(|last| same > 1 && joined && last.letters.len() < length);
        let groups = rest.get(..same + usize::from(short)).unwrap_or(&[]);
        let is_a_key = |groups: &[Group<'_>]| {
            let shown = text.get(place(groups)).unwrap_or("");
            groups.len() > 1 && is_a_key_in_groups(length, groups, shown)
        };
        // Names of the same length can stand beside a key in hex:
        // `modp2048,9c1f22ab,0d3e4455,...`.
        let found = if same < 2 {
            Vec::new()
        } else if is_a_key(groups) {
            vec![groups]
        } else {
            groups
                .chunk_by(|one, other| hex(one) == hex(other))
                .filter(|part| part.len() < groups.len() && part.first().is_some_and(hex))
                .filter(|part| is_a_key(part))
                .collect()
        };
        for whole in found.iter().map(|part| place(part)) {
            // Both lists are in the order of the text. Three digits each can
            // be a part of a list of bytes, which is found as a whole.
            while keys
                .get(..numbers)
                .and_then(|numbers| numbers.get(next_number))
                .is_some_and(|key| key.end <= whole.start)
            {
                next_number += 1;
            }
            let apart = keys
                .get(..numbers)
                .and_then(|numbers| numbers.get(next_number))
                .is_none_or(|key| whole.end <= key.start);
            if apart {
                keys.push(whole);
            }
        }
        // The last piece can be the first of the next part when the signs
        // behind it are others.
        from += if found.is_empty() {
            (same - 1).max(1)
        } else {
            groups.len()
        };
    }
    keys.into_iter().filter_map(|key| text.get(key)).collect()
}

impl Group<'_> {
    /// The place behind the letters of a group, with the mark of a byte.
    fn end(&self, text: &str) -> usize {
        let from = text.get(self.start..).unwrap_or("");
        let letters = from.find(|c: char| !c.is_ascii_alphanumeric());
        self.start + letters.unwrap_or(from.len())
    }
}

/// Whether a letter belongs to Base64 or to its form for addresses.
pub(crate) fn is_of_base64(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '=')
}

/// Whether the words of a list are words, or can be the pieces of a key that
/// was cut at its signs. A piece asks more for each of its letters than a key
/// may ask that passes. When such words have together as many letters as a key,
/// they can be one. Words of one or two letters say nothing and are not counted.
pub(crate) fn are_words(list: &[&str]) -> bool {
    let all = list.iter().filter(|word| word.len() > 2);
    if all.map(|word| word.len()).sum::<usize>() < WINDOW {
        return true;
    }
    #[allow(clippy::cast_precision_loss)]
    let most = 6.0 - MARGIN / WINDOW as f64;
    let letters: usize = list
        .iter()
        .filter(|word| word.len() > 2)
        .filter(|word| {
            // A long word is judged by itself. Here its start is enough.
            let start = word.as_bytes().get(..WINDOW).unwrap_or(word.as_bytes());
            #[allow(clippy::cast_precision_loss)]
            let limit = most * start.len() as f64;
            price(start) > limit
        })
        .map(|word| word.len())
        .sum();
    letters < WINDOW
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Random bytes by a formula, the same ones each time.
    struct Chance(u64);

    impl Chance {
        fn bytes(&mut self, count: usize) -> Vec<u8> {
            (0..count)
                .map(|_| {
                    self.0 ^= self.0 << 13;
                    self.0 ^= self.0 >> 7;
                    self.0 ^= self.0 << 17;
                    (self.0 >> 56) as u8
                })
                .collect()
        }
    }

    /// The forms in which a key is written.
    fn forms(key: &[u8]) -> Vec<String> {
        use base64::engine::general_purpose::{STANDARD, STANDARD_NO_PAD, URL_SAFE};
        use base64::Engine as _;
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        vec![
            STANDARD.encode(key),
            STANDARD_NO_PAD.encode(key),
            URL_SAFE.encode(key),
            hex.to_uppercase(),
            hex,
        ]
    }

    /// How many keys of each length pass, alone and glued behind the name of a
    /// cipher.
    fn passed(count: usize) -> usize {
        let of_length = |length: usize| {
            let mut chance = Chance(0x9E37_79B9_7F4A_7C15 ^ length as u64);
            let keys = (0..count).flat_map(|_| forms(&chance.bytes(length)));
            keys.filter(|key| {
                is_made_of_words(key) || is_made_of_words(&format!("AES256-SHA{key}"))
            })
            .count()
        };
        std::thread::scope(|threads| {
            let of_length = &of_length;
            let lengths = [16, 24, 32, 48, 64];
            let started = lengths.map(|length| threads.spawn(move || of_length(length)));
            started.into_iter().map(|one| one.join().unwrap()).sum()
        })
    }

    #[test]
    fn no_key_is_made_of_words() {
        assert_eq!(passed(10_000), 0);
    }

    /// The same with 100,000 keys of each length, once by hand.
    #[test]
    #[ignore = "takes a minute"]
    fn no_key_of_very_many_is_made_of_words() {
        assert_eq!(passed(100_000), 0);
    }

    /// The model shares out no more than 1, on which the calculation rests.
    #[test]
    fn the_shares_of_the_model_are_no_more_than_one() {
        let near = |sum: f64| (sum - 1.0).abs() < 1e-9;
        assert!(near(KNOWN + NUMBER + NOT_KNOWN));
        assert!(near(FORMS.iter().sum()));
        assert!(near(TAUGHT.iter().sum()));
        assert!(near(SIGNS.iter().map(|(_, share)| share).sum()));
        let of_bits = |bits: &f64| (-bits).exp2();
        assert!(near(MODEL.words.values().map(of_bits).sum()));
        for row in MODEL.letters.chunks(26) {
            assert!(near(row.iter().map(of_bits).sum()));
        }
        // A word without a letter would cost nothing for its length.
        assert!(MODEL.words.keys().all(|word| !word.is_empty()));
    }

    #[test]
    fn every_name_of_the_tables_is_made_of_words() {
        let mut count = 0;
        for name in every_name() {
            for run in name.split(|c: char| {
                !(c.is_ascii_alphanumeric() || matches!(c, '+' | '/' | '-' | '_' | '='))
            }) {
                assert!(is_made_of_words(run), "{name}");
                // Also as a word of the model alone, without the list of names.
                let known = MODEL.names.contains(run);
                count += usize::from(run.len() >= WINDOW && known);
            }
        }
        assert!(count > 1000, "{count}");
    }

    #[test]
    fn names_that_nobody_knows_are_made_of_words() {
        for name in [
            "MILENAGE-AgE-new-cipher-with-a-name",
            "sntrup761x25519-sha512",
            "TLS_NEWCIPHER_WITH_AES_1024_GCM_SHA999",
            "hypercrypt-quantum-safe-v2",
            "WhirlpoolTurboCipher2048",
            "KuznyechikAcpkmOmacStreebog",
            "X25519MLKEM2048/SecP521r1MLKEM2048",
            "aes512-sha1024-modp16384-ke1_mlkem2048",
            "ELBSecurityPolicy-TLS13-1-2-Res-PQ-2031-01",
            "a-short-name",
        ] {
            assert!(is_made_of_words(name), "{name}: {}", worst(name));
        }
    }

    /// The logarithm is a function of the system and can differ in the last
    /// of its digits. No name that is known stands so near to the limit.
    #[test]
    fn no_known_name_stands_at_the_limit() {
        #[allow(clippy::cast_precision_loss)]
        let most = 6.0 * WINDOW as f64 - MARGIN;
        let (near, name) = MODEL
            .names
            .iter()
            .filter(|name| name.len() >= WINDOW)
            .map(|name| ((worst(name) - most).abs(), *name))
            .min_by(|one, other| one.0.total_cmp(&other.0))
            .unwrap();
        assert!(near > 1e-6, "{name}: {near}");
    }

    /// The highest price of a stretch.
    fn worst(name: &str) -> f64 {
        let stretches = name.as_bytes().windows(WINDOW);
        stretches.map(price).fold(0.0, f64::max)
    }

    #[test]
    fn the_pieces_of_a_key_are_no_words() {
        assert!(!are_words(&["hK3xQv9TzB", "Wm7RfYc2LpN", "Gd5JsUe8XaV"]));
        assert!(!are_words(&[
            "cipher",
            "hK3xQv9TzB",
            "of",
            "Wm7RfYc2LpN",
            "md5",
            "x9Q"
        ]));
        assert!(are_words(&[
            "the", "name", "of", "a", "cipher", "suite", "takes"
        ]));
        assert!(are_words(&["foo1", "x9Q", "new2", "sha512"]));
        assert!(are_words(&[]));
    }

    /// A key in groups, as people and programs write one.
    #[test]
    fn a_key_in_groups_is_found_whole() {
        let mut chance = Chance(0x2545_F491_4F6C_DD1D);
        let groups = |text: &str, length: usize, sign: &str| {
            let all: Vec<&str> = text
                .as_bytes()
                .chunks(length)
                .map(|part| std::str::from_utf8(part).unwrap())
                .collect();
            all.join(sign)
        };
        let base32 = |bytes: &[u8]| -> String {
            let letter =
                |b: &u8| char::from(b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[usize::from(b >> 3)]);
            bytes.iter().map(letter).collect()
        };
        for _ in 0..2_000 {
            for length in [16, 20, 32] {
                let key = chance.bytes(length);
                let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
                let numbers: Vec<String> = key.iter().map(u8::to_string).collect();
                // As many letters as Base32 has for so many bytes
                let mut letters = base32(&chance.bytes((length * 8).div_ceil(5)));
                letters.replace_range(..1, "7");
                let digits: String = chance
                    .bytes(48)
                    .iter()
                    .map(|b| (b % 10).to_string())
                    .collect();
                let mut all = vec![
                    letters.clone(),
                    letters.to_lowercase(),
                    format!("\\x{}", groups(&hex, 2, "\\x")),
                    format!("0x{}", groups(&hex, 2, ", 0x")),
                    format!("%{}", groups(&hex, 2, "%")),
                    groups(&digits, 6, "-"),
                    groups(&digits, 6, " "),
                    numbers.join(", "),
                    numbers.join(","),
                    numbers.join(" "),
                ];
                for sign in [":", ".", " ", "-"] {
                    all.extend([2, 4, 8].map(|length| groups(&hex, length, sign)));
                    all.push(groups(&hex.to_uppercase(), 2, sign));
                    all.extend([4, 5, 8].map(|length| groups(&letters, length, sign)));
                    all.push(groups(&letters.to_lowercase(), 4, sign));
                }
                for text in all {
                    let text = text.trim_start_matches(['\\', '%']);
                    // 16 bytes like this are an address of IPv6, and shown.
                    if text.parse::<std::net::Ipv6Addr>().is_ok() {
                        continue;
                    }
                    for before in ["new", "to", "a"] {
                        let said = format!("{before} {text}; other");
                        assert_eq!(keys_in(&said), [text], "{said}");
                    }
                }
            }
        }
    }

    /// A list goes on into a key with the same sign: the names in front of it
    /// and behind it can be as long as its groups.
    #[test]
    fn a_key_in_groups_beside_names_of_the_same_length_is_found() {
        let mut chance = Chance(0x0123_4567_89AB_CDEF);
        for _ in 0..500 {
            for count in [16, 24, 32] {
                let hex: String = chance
                    .bytes(count)
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect();
                for (length, front, behind) in [(4, "ARIA", "SEED"), (8, "modp2048", "rijndael")] {
                    let groups: Vec<&str> = hex
                        .as_bytes()
                        .chunks(length)
                        .map(|part| std::str::from_utf8(part).unwrap())
                        .collect();
                    for sign in [",", ", "] {
                        let key = groups.join(sign);
                        let all = format!("aes-sha1-{front}{sign}{key}");
                        assert_eq!(keys_in(&all), [key.as_str()], "{all}");
                        let all = [front, &key, behind].join(sign);
                        assert_eq!(keys_in(&all), [key.as_str()], "{all}");
                    }
                    // With other signs the names are withheld with the key.
                    for sign in [";", "|", " "] {
                        let key = groups.join(sign);
                        let all = [front, &key, behind].join(sign);
                        assert_eq!(keys_in(&all), [all.as_str()]);
                    }
                }
            }
        }
    }

    /// The words of a table in C, and its bytes without a zero in front.
    #[test]
    fn numbers_in_hex_of_every_length_can_be_a_key() {
        let mut chance = Chance(0xFEDC_BA98_7654_3210);
        for _ in 0..500 {
            for count in [16, 24, 32] {
                let key = chance.bytes(count);
                let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
                let mut all: Vec<String> = [4, 8, 16]
                    .iter()
                    .map(|length| {
                        let words = hex.as_bytes().chunks(*length);
                        let words = words.map(|part| std::str::from_utf8(part).unwrap());
                        let words: Vec<String> = words.map(|word| format!("0x{word}")).collect();
                        words.join(", ")
                    })
                    .collect();
                let bytes: Vec<String> = key.iter().map(|b| format!("0x{b:x}")).collect();
                all.extend([bytes.join(", "), bytes.join(","), bytes.join(" ")]);
                all.push(all[0].to_uppercase().replace("0X", "0x"));
                for text in all {
                    assert_eq!(keys_in(&format!("aes128, {text}")).len(), 1, "{text}");
                    assert!(
                        keys_in(&format!("aes128: {text}"))[0].contains(&text),
                        "{text}"
                    );
                }
            }
        }
    }

    /// The work grows with the length of a text, and not with its square.
    #[test]
    fn very_many_groups_cost_little() {
        let start = crate::worktime::used();
        for part in [
            "1 ",
            "ab:",
            "zz ",
            "abcd-",
            "12,",
            "a1b2 zz ",
            "%2B%",
            "\\x9c",
            "zzzz,abcd,",
            "0x9,",
            "0xabcd1234, ",
            "zzzz,1301,",
        ] {
            keys_in(&part.repeat(200_000));
        }
        let used = crate::worktime::used() - start;
        assert!(used.as_secs() < 10, "{used:?}");
    }

    #[test]
    fn signs_of_an_address_end_no_key() {
        use base64::Engine as _;
        let mut chance = Chance(0x9E37_79B9_7F4A_7C15);
        for _ in 0..2_000 {
            let key = base64::engine::general_purpose::STANDARD.encode(chance.bytes(32));
            let coded = key
                .replace('+', "%2B")
                .replace('/', "%2f")
                .replace('=', "%3D");
            assert_eq!(keys_in(&format!("k={coded}&a")), [format!("k={coded}")]);
        }
        for name in [
            "RSA%2FECB%2FOAEPWithSHA-256AndMGF1Padding",
            "100%",
            "%",
            "50%-of-the-names-are-shown",
            "a%2",
        ] {
            assert!(keys_in(name).is_empty(), "{name}");
        }
    }

    #[test]
    fn what_stands_in_groups_and_is_no_key_is_shown() {
        for text in [
            // Numbers of TLS, of groups and of things
            "1301:1302:1303:c02b:c02f:c02c:c030:cca9:cca8",
            "0xC0,0x2C,0xC0,0x30,0x00,0x9F,0xCC,0xA9,0xCC,0xA8,0x13,0x01",
            "list 1301 1302 c02b c02f c02c c030 cca9",
            "0403 0804 0401 0503 0805 0501 0806 0601",
            "0x1301, 0x1302, 0x1303, 0xc02b, 0xc02f, 0xc02c, 0xc030, 0xcca9",
            "0x3a3a, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xDADA, 0x11EC, 0x001D",
            "ARIA,1301,1302,1303,c02b,c02f,c02c,c030",
            "0x0300C02F, 0x0300C030, 0x03001301",
            "0x00000800, 0x00000200, 0x00000080, 0x00000020",
            "0x1, 0x2, 0x3, 0x4, 0x5, 0x6, 0x7, 0x8, 0x9, 0xa, 0xb, 0xc, 0xd, 0xe, 0xf, 0x10, 0x11",
            "modp1536,modp2048,modp3072,modp4096",
            "1 2 5 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28",
            "31,30,29,28,21,20,19,18,17,16,15,14,5,2,1,0",
            "2.16.840.1.101.3.4.3.17",
            "1.2.840.113549.1.1.11 1.2.840.113549.1.1.12",
            "2001:0db8:85a3:0000:0000:8a2e:0370:7334",
            "00:1a:2b:3c:4d:5e",
            "20250101 20250202 20250303",
            // Words that have the same length
            "CSNBENC, CSNBOWH, CSNBSYE, CSNDDSG",
            "CSNBENC CSNBOWH CSNBSYE CSNDDSG",
            "SEED:IDEA:ARIA:HIGH:aRSA:kRSA:NULL:eNULL",
            "with some more text that says what else",
            "AES128 SHA256 AES256 SHA384 AES192 SHA512",
            "aes128-sha256-modp2048,aes256-sha512-modp4096",
        ] {
            assert!(keys_in(text).is_empty(), "{text}: {:?}", keys_in(text));
        }
    }

    #[test]
    fn a_long_run_of_hex_is_no_name_and_a_short_one_can_be() {
        assert!(!is_made_of_words("aes-0123456789abcdef012345"));
        assert!(!is_made_of_words("2222222222222222222222"));
        assert!(is_made_of_words("md5-decade-facade-128-256"));
        assert!(
            is_made_of_words("hK3xQv9TzBWm7RfYc2LpN"),
            "shorter than a key"
        );
    }
}
