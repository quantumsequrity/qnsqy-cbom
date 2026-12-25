//! The fixed tables of ciphers and hash functions, and the fixed numbers of
//! public-key algorithms, by which an algorithm is found in a program that
//! names none: it was built in, and the names were taken out. They are looked
//! for in a program in which no function and no class tells an algorithm,
//! whatever libraries it has, and with `--deep` in every file.
//!
//! A table says that the algorithm is in the file, not that it is ever run.
//! Some other algorithm may use the same table (ARIA has the one of AES,
//! Salsa20 the text of ChaCha20), and a program that lets the processor do the
//! work has none.

use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};

use crate::knowledge::written_curves;

/// The beginning of a table, as text: this program holds none of the tables
/// itself, and is not taken for one that has these algorithms built in.
enum Begin {
    /// Bytes, in one order only
    Bytes(&'static str),
    /// Numbers of 32 bits, in both byte orders
    Words(&'static str),
    /// Numbers of 64 bits, in both byte orders
    Long(&'static str),
    /// Numbers of 16 bits, in both byte orders
    Short(&'static str),
    /// One large number, with the highest and with the lowest byte first
    Large(&'static str),
}

/// The algorithm, and how a table of it begins.
const TABLES: &[(&str, Begin)] = &[
    // FIPS 197, figure 7: the substitution table, and the one to decrypt.
    (
        "AES",
        Begin::Bytes("63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76"),
    ),
    (
        "AES",
        Begin::Bytes("52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB"),
    ),
    // The same table with the next step of the cipher worked in.
    ("AES", Begin::Words("C66363A5 F87C7C84 EE777799 F67B7B8D")),
    ("AES", Begin::Words("A56363C6 A56363C6 847C7CF8 847C7CF8")),
    // FIPS 46-3: the first substitution box, the choice of the bits of the
    // key (counted from 1 and from 0), and two forms of the boxes with the
    // permutation worked in.
    (
        "DES",
        Begin::Bytes("0E 04 0D 01 02 0F 0B 08 03 0A 06 0C 05 09 00 07"),
    ),
    (
        "DES",
        Begin::Bytes("39 31 29 21 19 11 09 01 3A 32 2A 22 1A 12 0A 02"),
    ),
    (
        "DES",
        Begin::Bytes("38 30 28 20 18 10 08 00 39 31 29 21 19 11 09 01"),
    ),
    ("DES", Begin::Words("02080800 00080000 02000002 02080802")),
    ("DES", Begin::Words("01010400 00000000 00010000 01010404")),
    // The end of the fourth substitution box of Blowfish: the digits of pi
    // from place 8,321 on. Other algorithms take the digits from the start,
    // and none of them comes this far.
    (
        "Blowfish",
        Begin::Words("B74E6132 CE77E25B 578FDFE3 3AC372E6"),
    ),
    // RFC 1321, section 3.4.
    ("MD5", Begin::Words("D76AA478 E8C7B756 242070DB C1BDCEEE")),
    // FIPS 180-4, sections 4.2.1 to 4.2.3: one number for each part of the
    // work, once or four times over for a processor that does four steps at
    // once.
    ("SHA-1", Begin::Words("5A827999 6ED9EBA1 8F1BBCDC CA62C1D6")),
    (
        "SHA-1",
        Begin::Words("5A827999 5A827999 5A827999 5A827999 6ED9EBA1 6ED9EBA1"),
    ),
    (
        "SHA-256",
        Begin::Words("428A2F98 71374491 B5C0FBCF E9B5DBA5"),
    ),
    ("SHA-512", Begin::Long("428A2F98D728AE22 7137449123EF65CD")),
    // FIPS 202, section 3.2.5: the numbers of the rounds, from the second on.
    (
        "SHA-3",
        Begin::Long("0000000000008082 800000000000808A 8000000080008000"),
    ),
    // RFC 8439, section 2.3: a text in the first words of each block.
    (
        "ChaCha20",
        Begin::Bytes("65 78 70 61 6E 64 20 33 32 2D 62 79 74 65 20 6B"),
    ),
    // FIPS 203, appendix A: the powers of 17, and the same numbers as they
    // are held for a multiplication after Montgomery.
    (
        "ML-KEM",
        Begin::Short("0001 06C1 0A14 0CD9 0A52 0276 0769 0350"),
    ),
    (
        "ML-KEM",
        Begin::Short("FBEC FD0A FE99 FA13 05D5 058E 011F 00CA"),
    ),
    // FIPS 204, appendix B: the powers of 1753 from the second on, and the
    // two forms for a multiplication after Montgomery.
    (
        "ML-DSA",
        Begin::Words("00495E02 00397567 00396569 004F062B"),
    ),
    (
        "ML-DSA",
        Begin::Words("000064F7 00581103 0077F504 00039E44"),
    ),
    (
        "ML-DSA",
        Begin::Words("000064F7 FFD83102 FFF81503 00039E44"),
    ),
    // RFC 8032, section 5.1: the order of the base point.
    (
        "Ed25519",
        Begin::Large("1000000000000000000000000000000014DEF9DEA2F79CD65812631A5CF5D3ED"),
    ),
    // RFC 3526 and RFC 7919: how the primes of the groups begin.
    (
        "FFDH",
        Begin::Large("FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"),
    ),
    (
        "FFDH",
        Begin::Large("FFFFFFFFFFFFFFFFADF85458A2BB4A9AAFDC5620273D3CF1"),
    ),
    // Older ciphers and hash functions. RFC 2268, section 2.
    (
        "RC2",
        Begin::Bytes("D9 78 F9 C4 19 DD B5 ED 28 E9 FD 79 4A A0 D8 9D"),
    ),
    // RFC 1319, section 3.2.
    (
        "MD2",
        Begin::Bytes("29 2E 43 C9 A2 D8 7C 01 3D 36 54 A1 EC F0 06 13"),
    ),
    // RFC 2144, appendix A.
    ("CAST5", Begin::Words("30FB40D4 9FA0FF0B 6BECCD2F 3F258C7A")),
    // RFC 3713, section 2.4.1, and the same table with the next step.
    (
        "Camellia",
        Begin::Bytes("70 82 2C EC B3 27 C0 E5 E4 85 57 35 EA 0C AE 41"),
    ),
    (
        "Camellia",
        Begin::Words("70707000 82828200 2C2C2C00 ECECEC00"),
    ),
    // RFC 4269, appendix A.
    ("SEED", Begin::Words("2989A1A8 05858184 16C6D2D4 13C3D3D0")),
    // GB/T 32907-2016: the substitution table.
    (
        "SM4",
        Begin::Bytes("D6 90 E9 FE CC E1 3D B7 16 B6 14 C2 28 FB 2C 05"),
    ),
];

/// The curves whose numbers are looked for, by their name in
/// [`written_curves`], and what a find is called.
const CURVES: &[(&str, &str)] = &[
    ("secp192r1", "EC-P-192"),
    ("secp224r1", "EC-P-224"),
    ("secp256r1", "EC-P-256"),
    ("secp384r1", "EC-P-384"),
    ("secp521r1", "EC-P-521"),
    ("secp256k1", "secp256k1"),
    ("brainpoolP256r1", "brainpoolP256r1"),
    ("brainpoolP384r1", "brainpoolP384r1"),
    ("brainpoolP512r1", "brainpoolP512r1"),
];

/// What RSA puts in front of the hash that it signs (RFC 8017, section 9.2,
/// note 1), by the hash.
const SIGNED: &[(&str, &str)] = &[
    ("MD5", "3020300C06082A864886F70D020505000410"),
    ("SHA-1", "3021300906052B0E03021A05000414"),
    ("SHA-224", "302D300D06096086480165030402040500041C"),
    ("SHA-256", "3031300D060960864801650304020105000420"),
    ("SHA-384", "3041300D060960864801650304020205000430"),
    ("SHA-512", "3051300D060960864801650304020305000440"),
];

/// The algorithm that [`SIGNED`] speaks for: a signature and never encryption,
/// whose padding holds no name of a hash (RFC 8017, section 7.2.1).
pub(super) const RSA: &str = "RSASSA-PKCS1-v1_5";

/// So near to each other stand the entries of [`SIGNED`] in a program that
/// signs or checks. The same bytes also stand in signed data in front of a
/// hash, but there each one alone.
pub(super) const SIDE_BY_SIDE: u64 = 128;

/// What was seen at one place.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Seen {
    /// A table of this algorithm
    Table(&'static str),
    /// What RSA puts in front of a hash of this kind
    InFrontOf(&'static str),
}

/// By what an algorithm was found, in words.
pub(super) fn words(algorithm: &str) -> &'static str {
    match algorithm {
        RSA => "the fixed beginnings of its signatures",
        "ChaCha20" => "its fixed text",
        "Ed25519" => "the order of its curve",
        "FFDH" => "the prime of a standard group",
        _ if CURVES.iter().any(|(_, name)| *name == algorithm) => "the numbers of the curve",
        _ => "its fixed table",
    }
}

/// The longest beginning, in bytes.
pub(super) const LONGEST: usize = 66;

/// The bytes of a number in hexadecimal, the highest byte first.
fn bytes(hex: &str) -> Vec<u8> {
    let digits: Vec<u8> = hex
        .chars()
        .filter_map(|digit| digit.to_digit(16))
        .filter_map(|digit| u8::try_from(digit).ok())
        .collect();
    // The first byte has one digit when their number is odd.
    digits
        .rchunks(2)
        .rev()
        .map(|pair| pair.iter().fold(0, |byte, digit| byte << 4 | digit))
        .collect()
}

/// The bytes looked for, each with its algorithm.
static PATTERNS: LazyLock<Vec<(Vec<u8>, Seen)>> = LazyLock::new(|| {
    let mut patterns = Vec::new();
    let mut large = |hex: &str, seen: Seen| {
        let mut number = bytes(hex);
        patterns.push((number.clone(), seen));
        number.reverse();
        patterns.push((number, seen));
    };
    for (name, numbers) in written_curves::generators_and_orders() {
        if let Some((_, algorithm)) = CURVES.iter().find(|(curve, _)| *curve == name) {
            for number in numbers {
                large(number, Seen::Table(algorithm));
            }
        }
    }
    for (algorithm, begin) in TABLES {
        if let Begin::Large(number) = begin {
            large(number, Seen::Table(algorithm));
        }
    }
    patterns.extend(
        SIGNED
            .iter()
            .map(|(hash, hex)| (bytes(hex), Seen::InFrontOf(hash))),
    );
    for (algorithm, begin) in TABLES {
        let (text, width, both) = match begin {
            Begin::Bytes(text) => (text, 1, false),
            Begin::Short(text) => (text, 2, true),
            Begin::Words(text) => (text, 4, true),
            Begin::Long(text) => (text, 8, true),
            Begin::Large(_) => continue,
        };
        let algorithm = Seen::Table(algorithm);
        let numbers: Vec<[u8; 8]> = text
            .split(' ')
            .filter_map(|number| u64::from_str_radix(number, 16).ok())
            .map(u64::to_be_bytes)
            .collect();
        let high = |number: &[u8; 8]| number.iter().copied().skip(8 - width).collect::<Vec<u8>>();
        patterns.push((numbers.iter().flat_map(high).collect(), algorithm));
        if both {
            let low = |number: &[u8; 8]| {
                number
                    .iter()
                    .rev()
                    .copied()
                    .take(width)
                    .collect::<Vec<u8>>()
            };
            patterns.push((numbers.iter().flat_map(low).collect(), algorithm));
        }
    }
    patterns
});

static ANY: LazyLock<Option<Regex>> = LazyLock::new(|| {
    let patterns: Vec<String> = PATTERNS
        .iter()
        .map(|(bytes, _)| bytes.iter().map(|byte| format!("\\x{byte:02X}")).collect())
        .collect();
    RegexBuilder::new(&patterns.join("|"))
        .unicode(false)
        .build()
        .ok()
});

/// What is in `data`, each time with its place.
pub(super) fn find(data: &[u8]) -> impl Iterator<Item = (usize, Seen)> + '_ {
    ANY.as_ref()
        .into_iter()
        .flat_map(move |any| any.find_iter(data))
        .filter_map(|seen| {
            let what = PATTERNS
                .iter()
                .find(|(bytes, _)| bytes == seen.as_bytes())
                .map(|(_, what)| *what)?;
            Some((seen.start(), what))
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The number in the field of AES that gives 1 when multiplied by it.
    fn inverse(value: u8) -> u8 {
        let times = |mut a: u8, mut b: u8| {
            let mut sum = 0;
            while b != 0 {
                if b & 1 == 1 {
                    sum ^= a;
                }
                a = (a << 1) ^ if a & 0x80 != 0 { 0x1B } else { 0 };
                b >>= 1;
            }
            sum
        };
        (1..=255)
            .find(|other| times(value, *other) == 1)
            .unwrap_or(0)
    }

    /// The numbers of the table with this place among those of an algorithm.
    fn expected(algorithm: &str, at: usize) -> Vec<u64> {
        let (_, begin) = TABLES
            .iter()
            .filter(|(name, _)| *name == algorithm)
            .nth(at)
            .unwrap();
        let (Begin::Bytes(text)
        | Begin::Short(text)
        | Begin::Words(text)
        | Begin::Long(text)
        | Begin::Large(text)) = begin;
        text.split(' ')
            .map(|number| u64::from_str_radix(number, 16).unwrap())
            .collect()
    }

    /// `base` to the power of `exponent`, modulo `prime`.
    fn power(base: u64, exponent: u32, prime: u64) -> u64 {
        (0..exponent).fold(1, |value, _| value * base % prime)
    }

    #[test]
    fn the_numbers_of_the_post_quantum_algorithms_are_those_of_the_standards() {
        // FIPS 203, section 4.3, and FIPS 204, section 7.5: a root of unity to
        // the power of the bits of the place read backwards.
        let backwards = |place: u32, bits: u32| place.reverse_bits() >> (32 - bits);
        let q = 3329u64;
        for (place, value) in (0u32..).zip(expected("ML-KEM", 0)) {
            let root = power(17, backwards(place, 7), q);
            assert_eq!(value, root);
            // The same times 2 to the 16, between the halves of the prime.
            let form = root * (1 << 16) % q;
            let signed = i64::try_from(form).unwrap() - if form > q / 2 { 3329 } else { 0 };
            let held = expected("ML-KEM", 1)[place as usize];
            assert_eq!(held, signed as u64 & 0xFFFF);
        }
        let q = 8_380_417u64;
        for (place, value) in (1u32..).zip(expected("ML-DSA", 0)) {
            let root = power(1753, backwards(place, 8), q);
            assert_eq!(value, root);
            let form = root * (1u64 << 32) % q;
            let at = place as usize - 1;
            assert_eq!(expected("ML-DSA", 1)[at], form);
            let signed = i64::try_from(form).unwrap() - if form > q / 2 { 8_380_417 } else { 0 };
            assert_eq!(expected("ML-DSA", 2)[at], signed as u64 & 0xFFFF_FFFF);
        }
    }

    #[test]
    fn the_numbers_of_sha3_ed25519_and_sm4_are_those_of_the_standards() {
        // FIPS 202, algorithms 5 and 6: a register of 8 bits.
        let bit = |time: u32| {
            (0..time % 255).fold(1u32, |register, _| {
                let next = register << 1;
                next ^ if next & 0x100 != 0 { 0x171 } else { 0 }
            }) & 1
        };
        for (round, value) in (1u32..).zip(expected("SHA-3", 0)) {
            let number = (0..7u32).fold(0u64, |number, j| {
                number | u64::from(bit(j + 7 * round)) << ((1u32 << j) - 1)
            });
            assert_eq!(value, number, "{round}");
        }
        // RFC 8032: 2 to the 252 and this number.
        let low = 27_742_317_777_372_353_535_851_937_790_883_648_493u128;
        let order: Vec<Vec<u8>> = PATTERNS
            .iter()
            .filter(|(_, seen)| *seen == Seen::Table("Ed25519"))
            .map(|(bytes, _)| bytes.clone())
            .collect();
        let mut number = (1u128 << 124).to_be_bytes().to_vec();
        number.extend(low.to_be_bytes());
        assert_eq!(order[0], number);
        number.reverse();
        assert_eq!(order[1], number);
        assert_eq!(order.len(), 2);
        // The table of SM4: a step of bits, the inverse in the field of
        // x^8+x^7+x^6+x^5+x^4+x^2+1, and the step again.
        let times = |mut a: u32, mut b: u32| {
            let mut sum = 0;
            while b != 0 {
                if b & 1 == 1 {
                    sum ^= a;
                }
                a <<= 1;
                a ^= if a & 0x100 != 0 { 0x1F5 } else { 0 };
                b >>= 1;
            }
            sum
        };
        let step = |x: u32| {
            (0..8u32).fold(0, |value, i| {
                let row = u32::from(0xA7u8.rotate_left(i));
                value | ((row & x).count_ones() & 1) << i
            }) ^ 0xD3
        };
        for (at, value) in (0u32..).zip(expected("SM4", 0)) {
            let x = step(at);
            let inverse = (1..256).find(|other| times(x, *other) == 1).unwrap_or(0);
            assert_eq!(value, u64::from(step(inverse)), "{at}");
        }
        let text: Vec<u8> = expected("ChaCha20", 0).iter().map(|b| *b as u8).collect();
        assert_eq!(text, ["expand 32", "byte k"].join("-").as_bytes());
    }

    #[test]
    fn what_rsa_signs_is_put_together_as_the_standard_has_it() {
        // RFC 8017, appendix A.2.4 and section 9.2.
        for (hash, last, length) in [
            ("SHA-224", 4u8, 28u8),
            ("SHA-256", 1, 32),
            ("SHA-384", 2, 48),
            ("SHA-512", 3, 64),
        ] {
            let mut whole = vec![0x30, 17 + length, 0x30, 13, 6, 9];
            whole.extend([0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last, 5, 0, 4, length]);
            let (_, hex) = SIGNED.iter().find(|(name, _)| *name == hash).unwrap();
            assert_eq!(bytes(hex), whole, "{hash}");
        }
        let old = |hash: &str| bytes(SIGNED.iter().find(|(name, _)| *name == hash).unwrap().1);
        let mut whole = vec![0x30, 33, 0x30, 9, 6, 5];
        whole.extend([0x2B, 14, 3, 2, 26, 5, 0, 4, 20]);
        assert_eq!(old("SHA-1"), whole);
        let mut whole = vec![0x30, 32, 0x30, 12, 6, 8];
        whole.extend([0x2A, 0x86, 0x48, 0x86, 0xF7, 13, 2, 5, 5, 0, 4, 16]);
        assert_eq!(old("MD5"), whole);
    }

    #[test]
    fn every_name_is_one_that_this_tool_reads_and_every_curve_is_there() {
        let names = TABLES
            .iter()
            .map(|(name, _)| *name)
            .chain(CURVES.iter().map(|(_, name)| *name))
            .chain([RSA]);
        for name in names {
            let spec = crate::knowledge::names::parse(name);
            assert!(spec.is_some(), "{name}");
        }
        for (curve, algorithm) in CURVES {
            let count = PATTERNS
                .iter()
                .filter(|(_, seen)| *seen == Seen::Table(algorithm))
                .count();
            // Two numbers, each with the highest and the lowest byte first.
            assert_eq!(count, 4, "{curve}");
            assert_eq!(words(algorithm), "the numbers of the curve");
        }
        assert_eq!(bytes("1FF"), [1, 0xFF]);
        assert_eq!(words("AES"), "its fixed table");
    }

    #[test]
    fn the_tables_are_those_of_the_standards() {
        // AES: the inverse in the field, then the fixed step (FIPS 197,
        // section 5.1.1).
        let boxed = |value: u8| {
            let x = inverse(value);
            x ^ x.rotate_left(1) ^ x.rotate_left(2) ^ x.rotate_left(3) ^ x.rotate_left(4) ^ 0x63
        };
        let table = expected("AES", 0);
        for (at, value) in table.iter().enumerate() {
            assert_eq!(*value, u64::from(boxed(u8::try_from(at).unwrap())));
        }
        let back = expected("AES", 1);
        for (at, value) in back.iter().enumerate() {
            assert_eq!(usize::from(boxed(u8::try_from(*value).unwrap())), at);
        }
        let words = expected("AES", 2);
        for (at, word) in words.iter().enumerate() {
            let s = boxed(u8::try_from(at).unwrap());
            let two = (s << 1) ^ if s & 0x80 != 0 { 0x1B } else { 0 };
            assert_eq!(word.to_be_bytes(), [0, 0, 0, 0, two, s, s, two ^ s]);
        }
        // MD5: the sine of the number of the step (RFC 1321, section 3.4).
        let words = expected("MD5", 0);
        for (at, word) in words.iter().enumerate() {
            let sine = (at as f64 + 1.0).sin().abs() * 4_294_967_296.0;
            assert_eq!(*word, sine as u64);
        }
        // SHA-1: the square roots of 2, 3, 5 and 10; SHA-2: the cube roots
        // of the first primes. The largest number whose power fits.
        let root = |of: u128, power: u32| {
            let mut root = 0u128;
            for bit in (0..64).rev() {
                let more = root | 1 << bit;
                if more.checked_pow(power).is_some_and(|value| value <= of) {
                    root = more;
                }
            }
            root
        };
        let words = expected("SHA-1", 0);
        for (word, of) in words.iter().zip([2u128, 3, 5, 10]) {
            assert_eq!(u128::from(*word), root(of << 60, 2));
        }
        let words = expected("SHA-256", 0);
        for (word, prime) in words.iter().zip([2u128, 3, 5, 7]) {
            assert_eq!(u128::from(*word), root(prime << 96, 3) & 0xFFFF_FFFF);
        }
        let long = expected("SHA-512", 0);
        for (long, word) in long.iter().zip(words.iter()) {
            assert_eq!(long >> 32, *word);
        }
    }

    #[test]
    fn a_table_is_found_in_both_byte_orders_and_nothing_in_other_bytes() {
        for (bytes, what) in PATTERNS.iter() {
            assert!(bytes.len() <= LONGEST && bytes.len() >= 15, "{what:?}");
            let mut data = vec![0x55u8; 37];
            data.extend(bytes);
            data.extend([0x55; 9]);
            let found: Vec<(usize, Seen)> = find(&data).collect();
            assert_eq!(found, [(37, *what)]);
            // Cut off by one byte.
            data.truncate(37 + bytes.len() - 1);
            assert_eq!(find(&data).count(), 0, "{what:?}");
        }
        let counting: Vec<u8> = (0..=255u8).cycle().take(100_000).collect();
        assert_eq!(find(&counting).count(), 0);
        assert_eq!(find(&[]).count(), 0);
    }
}
