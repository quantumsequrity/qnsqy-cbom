//! The numbered groups of Diffie-Hellman over a prime that IKE and SSH share.
//!
//! Sources: RFC 2409, sections 6.1 and 6.2 (groups 1 and 2); RFC 3526,
//! sections 2 to 7 (groups 5 and 14 to 18); RFC 5114, sections 2.1 to 2.3
//! (groups 22 to 24). SSH takes the same groups by their numbers: RFC 4253,
//! section 8.1 (its `group1` is the group 2) and RFC 8268, section 3. The
//! groups of TLS: RFC 7919, appendix A.

use crate::model::{AlgorithmSpec, Family};
use sha2::{Digest, Sha256};

/// Name, size of the prime in bits, and whether the subgroup is as large as
/// it can be. The groups 22 to 24 have one of 160, 224 and 256 bits, and
/// "the seeds for these groups have not been publicly released, resulting in
/// reduced trust in these groups" (RFC 8247, section 2.4).
const GROUPS: &[(&str, u32, bool)] = &[
    ("modp768", 768, true),
    ("modp1024", 1024, true),
    ("modp1536", 1536, true),
    ("modp2048", 2048, true),
    ("modp3072", 3072, true),
    ("modp4096", 4096, true),
    ("modp6144", 6144, true),
    ("modp8192", 8192, true),
    ("modp1024s160", 1024, false),
    ("modp2048s224", 2048, false),
    ("modp2048s256", 2048, false),
    // The prime of one of these three with another generator or another q
    // beside it. The numbers are not that group, and what the prime is made
    // from is not known for them either.
    ("modp1024s160-prime-only", 1024, false),
    ("modp2048s224-prime-only", 2048, false),
    ("modp2048s256-prime-only", 2048, false),
];

/// The key agreement on the group with this name.
#[must_use]
pub fn group(name: &str) -> Option<AlgorithmSpec> {
    let (name, bits, _) = GROUPS.iter().find(|(known, _, _)| *known == name)?;
    Some(AlgorithmSpec::new(Family::Dh).bits(*bits).set(*name))
}

/// The SHA-256 of the prime of each group, over its bytes from the highest to
/// the lowest. The primes were computed from the formulas of RFC 2409, RFC
/// 3526 and RFC 7919 and compared with those of OpenSSL 3.5; the ones of RFC
/// 5114 are written out there, and are those of OpenSSL as well.
const PRIMES: &[(&str, [u8; 32])] = &[
    (
        "modp768",
        [
            0xb5, 0x2b, 0xa6, 0xa3, 0x02, 0x65, 0x20, 0xa6, 0xc4, 0x9d, 0x37, 0xe4, 0x58, 0x76,
            0x01, 0x80, 0x1b, 0xee, 0x50, 0x01, 0x23, 0xb3, 0x25, 0x9b, 0x6b, 0xf0, 0x3e, 0x7c,
            0xec, 0xc3, 0xe6, 0x3d,
        ],
    ),
    (
        "modp1024",
        [
            0x3f, 0x35, 0xa3, 0xf5, 0xf6, 0xc4, 0x37, 0x6a, 0x74, 0x4a, 0xca, 0xd4, 0x09, 0xbb,
            0x22, 0xf8, 0xd8, 0x97, 0xf9, 0x49, 0xd2, 0x31, 0x1d, 0x88, 0x5a, 0xda, 0xa8, 0x90,
            0x98, 0x1b, 0x67, 0xa0,
        ],
    ),
    (
        "modp1536",
        [
            0x64, 0xfc, 0xc8, 0x3e, 0xc4, 0x03, 0x93, 0x0b, 0xf1, 0x83, 0x93, 0xdb, 0xc8, 0x83,
            0xcc, 0xaa, 0x1f, 0xbb, 0x08, 0xac, 0x87, 0x6f, 0x77, 0xf7, 0xaa, 0x99, 0x74, 0x8c,
            0xa9, 0x45, 0x01, 0x9b,
        ],
    ),
    (
        "modp2048",
        [
            0xd6, 0x64, 0x36, 0xf7, 0x9b, 0xbd, 0x6b, 0x2e, 0x38, 0xc0, 0xff, 0xbd, 0x07, 0x9b,
            0xe9, 0x04, 0xd2, 0x64, 0x14, 0x15, 0xe2, 0xe6, 0x71, 0x40, 0xe0, 0x94, 0x48, 0xbe,
            0x9a, 0x60, 0x89, 0x0e,
        ],
    ),
    (
        "modp3072",
        [
            0x48, 0xcf, 0x8b, 0x09, 0x2f, 0xbc, 0xe4, 0x35, 0x9d, 0x98, 0x71, 0xab, 0xf7, 0x4f,
            0x98, 0xe2, 0x5b, 0x61, 0x63, 0x37, 0x9e, 0xaa, 0x15, 0xcd, 0x90, 0x87, 0xe8, 0x00,
            0xc6, 0xd1, 0xc5, 0x5c,
        ],
    ),
    (
        "modp4096",
        [
            0x4e, 0xe9, 0x51, 0x87, 0x68, 0x2b, 0xcb, 0x23, 0x0a, 0xd2, 0x6a, 0x95, 0x20, 0x5f,
            0x69, 0x20, 0xe8, 0x47, 0x08, 0xf6, 0x25, 0x1b, 0x38, 0x94, 0x32, 0x9b, 0x09, 0xec,
            0x23, 0x91, 0x9e, 0x33,
        ],
    ),
    (
        "modp6144",
        [
            0xd1, 0xbf, 0xe6, 0xd0, 0x92, 0x5c, 0xe7, 0xe4, 0xda, 0x26, 0x2b, 0x62, 0x86, 0x15,
            0x14, 0xa7, 0x75, 0x5e, 0x35, 0x83, 0x1e, 0x42, 0x9f, 0x34, 0x3e, 0x7b, 0x86, 0x48,
            0x48, 0x65, 0x7e, 0xfd,
        ],
    ),
    (
        "modp8192",
        [
            0x39, 0xab, 0x4f, 0xea, 0xb9, 0x50, 0xa3, 0x12, 0x8f, 0xb7, 0x1a, 0xcc, 0xb9, 0xfc,
            0x39, 0x65, 0xd8, 0x57, 0x01, 0x2e, 0x08, 0x19, 0x98, 0xa8, 0x59, 0x96, 0xe3, 0xea,
            0x8b, 0x3c, 0x3b, 0xcf,
        ],
    ),
    (
        "modp1024s160",
        [
            0x44, 0xc5, 0x5c, 0xfe, 0xe5, 0xc0, 0x75, 0x92, 0x7c, 0xf6, 0x82, 0xda, 0x5b, 0x68,
            0x1b, 0xde, 0xcb, 0xd5, 0xc3, 0xeb, 0x07, 0x84, 0xc1, 0x4f, 0x5d, 0xce, 0x76, 0x10,
            0xf0, 0xef, 0x13, 0x3d,
        ],
    ),
    (
        "modp2048s224",
        [
            0xbf, 0xe5, 0x45, 0x86, 0x2c, 0xa1, 0x02, 0xad, 0x1e, 0xed, 0xdb, 0x5f, 0xbf, 0xa5,
            0xbf, 0x85, 0x5a, 0xc4, 0x99, 0x5c, 0x56, 0xa8, 0xb4, 0x08, 0xce, 0x3f, 0xe0, 0x99,
            0xdc, 0xe9, 0x3a, 0x9d,
        ],
    ),
    (
        "modp2048s256",
        [
            0x0b, 0x78, 0x35, 0x72, 0x2c, 0xb6, 0x19, 0x82, 0x76, 0x10, 0xc2, 0x54, 0x9f, 0xdd,
            0xa5, 0x58, 0x74, 0x21, 0x68, 0x6c, 0x44, 0x09, 0xa1, 0x38, 0x65, 0xe7, 0x62, 0x25,
            0x52, 0x2d, 0xdc, 0xc9,
        ],
    ),
    (
        "ffdhe2048",
        [
            0x9c, 0xd3, 0xb7, 0xf3, 0x36, 0x87, 0x2f, 0x46, 0xc0, 0x94, 0x28, 0xd1, 0xbb, 0xc1,
            0x98, 0x77, 0xa4, 0xd4, 0x40, 0x51, 0x2c, 0xda, 0x8d, 0x1c, 0x1c, 0xf0, 0xcd, 0x6e,
            0x33, 0x69, 0x89, 0x66,
        ],
    ),
    (
        "ffdhe3072",
        [
            0x0e, 0xaf, 0x67, 0xdb, 0x3a, 0x83, 0x91, 0x56, 0xd5, 0x01, 0x34, 0x94, 0xa5, 0x31,
            0x8a, 0x77, 0x2b, 0x56, 0x97, 0xd2, 0x70, 0xd7, 0x21, 0xf3, 0x7f, 0x09, 0x2e, 0xfc,
            0x69, 0xea, 0x5a, 0x17,
        ],
    ),
    (
        "ffdhe4096",
        [
            0x46, 0x48, 0x41, 0x42, 0x24, 0xac, 0x88, 0x1b, 0x3d, 0x0d, 0xc5, 0x9b, 0x46, 0x6f,
            0x96, 0xd0, 0x6a, 0x55, 0x82, 0x78, 0x77, 0x68, 0x07, 0x79, 0x7e, 0xcf, 0x1f, 0x66,
            0xff, 0x39, 0x7b, 0x3e,
        ],
    ),
    (
        "ffdhe6144",
        [
            0x22, 0x7a, 0xc9, 0x06, 0x6b, 0x3d, 0xdd, 0x9e, 0x19, 0x36, 0x70, 0xcd, 0xa2, 0x38,
            0x8f, 0xa8, 0x84, 0xf6, 0x5b, 0xa0, 0xcf, 0x98, 0xb7, 0x42, 0xd1, 0xfe, 0x77, 0xa6,
            0x68, 0x7c, 0x79, 0xc7,
        ],
    ),
    (
        "ffdhe8192",
        [
            0x77, 0x0b, 0x14, 0xef, 0xaf, 0x6f, 0x04, 0x99, 0x29, 0xc5, 0x23, 0x11, 0x3b, 0x3f,
            0xa9, 0x9a, 0x8d, 0x11, 0xda, 0xb1, 0xb1, 0x8a, 0xf3, 0x60, 0x95, 0x90, 0x12, 0x20,
            0x75, 0xd1, 0x98, 0x33,
        ],
    ),
];

/// The SHA-256 of the generator and of the order q of the groups of RFC 5114,
/// written like the primes. The numbers are those of OpenSSL (`bn_dh.c`), and
/// they fit: q divides p - 1, and the generator has the order q.
const SMALL_SUBGROUPS: &[(&str, [u8; 32], [u8; 32])] = &[
    (
        "modp1024s160",
        [
            0x10, 0x73, 0x3f, 0x8a, 0x18, 0x17, 0x73, 0xb6, 0xd1, 0xcd, 0x57, 0x9b, 0xf8, 0xa1,
            0xa0, 0x22, 0x0c, 0xe6, 0x43, 0x66, 0x16, 0x5e, 0x02, 0xe0, 0x55, 0x5c, 0x91, 0x8f,
            0x56, 0x93, 0xcb, 0x36,
        ],
        [
            0xfb, 0xed, 0xfd, 0x79, 0x3f, 0x4c, 0xc1, 0xb7, 0x32, 0xc9, 0x47, 0x82, 0x54, 0x95,
            0xcf, 0x09, 0xa5, 0xd2, 0x1d, 0xc4, 0xd1, 0x6f, 0x71, 0xb6, 0x25, 0x2e, 0xf8, 0xc3,
            0x68, 0xf3, 0x50, 0xd2,
        ],
    ),
    (
        "modp2048s224",
        [
            0x30, 0x4f, 0xa9, 0xe9, 0x30, 0x72, 0x77, 0xfa, 0xc7, 0x6a, 0x88, 0x6a, 0x98, 0x17,
            0x09, 0x24, 0x37, 0x3a, 0x50, 0xa2, 0x90, 0xd8, 0x36, 0xf8, 0x2b, 0x39, 0xe4, 0x94,
            0x9f, 0x70, 0xd6, 0xc2,
        ],
        [
            0x76, 0x8c, 0x6a, 0xab, 0xc7, 0x42, 0xdc, 0x98, 0x02, 0xb1, 0xb7, 0x4a, 0x50, 0x0c,
            0xa1, 0x7a, 0xa6, 0x7d, 0xad, 0xb5, 0x06, 0xd6, 0x24, 0x23, 0x3c, 0xd1, 0xdf, 0x47,
            0xcf, 0x55, 0xc6, 0xe9,
        ],
    ),
    (
        "modp2048s256",
        [
            0xa1, 0x6f, 0x15, 0xda, 0x21, 0xd7, 0xd6, 0x10, 0xda, 0xd3, 0xaf, 0x0f, 0x3e, 0xa9,
            0xf8, 0x0c, 0x7d, 0xe8, 0x30, 0xd9, 0x7f, 0x8f, 0x83, 0x92, 0xcb, 0x29, 0x07, 0x11,
            0x28, 0xac, 0x8a, 0x4b,
        ],
        [
            0xf0, 0xdb, 0x11, 0x5b, 0x38, 0x4f, 0x87, 0x9f, 0x40, 0xf2, 0xf4, 0xdb, 0xae, 0x5d,
            0xbd, 0x16, 0x81, 0xaf, 0xda, 0xbd, 0xcd, 0x1b, 0xe0, 0x02, 0xdc, 0xa6, 0x09, 0xe6,
            0x86, 0x9a, 0xae, 0x0f,
        ],
    ),
];

/// The digits of a number without the zeros in front of them.
fn digits(number: &[u8]) -> &[u8] {
    let zeros = number.iter().take_while(|byte| **byte == 0).count();
    number.get(zeros..).unwrap_or_default()
}

fn hash(number: &[u8]) -> [u8; 32] {
    Sha256::digest(digits(number)).into()
}

/// Whether `q` is half of `p` less one: the order of the subgroup in a group
/// with a safe prime.
fn is_half(q: &[u8], p: &[u8]) -> bool {
    let mut carry = 0;
    let half: Vec<u8> = digits(p)
        .iter()
        .map(|byte| {
            let out = (byte >> 1) | carry;
            carry = byte << 7;
            out
        })
        .collect();
    digits(&half) == digits(q)
}

/// The group that a prime belongs to, for the bytes of a file in which only
/// numbers stand. `None` for a prime that is none of these.
#[must_use]
pub fn by_prime(prime: &[u8]) -> Option<AlgorithmSpec> {
    let hash = hash(prime);
    let (name, _) = PRIMES.iter().find(|(_, known)| *known == hash)?;
    named(name)
}

/// The group that these numbers are: the prime, the generator, and the order
/// of the subgroup where it stands there too. All of them must be those of
/// the group (as in OpenSSL, `ossl_ffc_numbers_to_dh_named_group`). A safe
/// prime with another number beside it is a group without a name; a prime of
/// RFC 5114 is still said, because no strength is known for it.
#[must_use]
pub fn by_numbers(p: &[u8], g: Option<&[u8]>, q: Option<&[u8]>) -> Option<AlgorithmSpec> {
    let spec = by_prime(p)?;
    let set = spec.parameter_set.as_deref()?;
    let Some((_, own_g, own_q)) = SMALL_SUBGROUPS.iter().find(|(name, _, _)| *name == set) else {
        // The generator of every other group is 2.
        let own = g.map(digits) == Some(&[2]) && q.is_none_or(|q| is_half(q, p));
        return own.then_some(spec);
    };
    if g.map(hash) == Some(*own_g) && q.is_none_or(|q| hash(q) == *own_q) {
        return Some(spec);
    }
    group(&format!("{set}-prime-only"))
}

fn named(name: &str) -> Option<AlgorithmSpec> {
    group(name).or_else(|| {
        let bits = name.strip_prefix("ffdhe")?.parse().ok()?;
        Some(AlgorithmSpec::new(Family::Dh).bits(bits).set(name))
    })
}

/// Whether a parameter set is one of these groups with a prime that is safe.
#[must_use]
pub fn is_safe(set: &str) -> bool {
    GROUPS.iter().any(|(name, _, safe)| *safe && *name == set)
}

/// Whether a parameter set is one of the groups with a small subgroup.
#[must_use]
pub fn has_a_small_subgroup(set: &str) -> bool {
    GROUPS.iter().any(|(name, _, safe)| !*safe && *name == set)
}

/// The group in a name as this tool writes it (`FFDHE-modp2048`).
#[must_use]
pub fn in_a_name(name: &str) -> Option<AlgorithmSpec> {
    match name.split_once('-')? {
        ("FFDHE", set) => group(set).map(AlgorithmSpec::ephemeral),
        ("FFDH", set) => group(set),
        _ => None,
    }
}

/// The numbers of the groups of RFC 5114, sections 2.1 to 2.3, for tests.
#[cfg(test)]
pub(crate) mod sample {
    /// Name, and p, g and q in hexadecimal digits.
    pub const GROUPS: [(&str, [&str; 3]); 3] = [
        (
            "modp1024s160",
            [
                "B10B8F96A080E01DDE92DE5EAE5D54EC52C99FBCFB06A3C69A6A9DCA52D23B61\
             6073E28675A23D189838EF1E2EE652C013ECB4AEA906112324975C3CD49B83BF\
             ACCBDD7D90C4BD7098488E9C219A73724EFFD6FAE5644738FAA31A4FF55BCCC0\
             A151AF5F0DC8B4BD45BF37DF365C1A65E68CFDA76D4DA708DF1FB2BC2E4A4371",
                "A4D1CBD5C3FD34126765A442EFB99905F8104DD258AC507FD6406CFF14266D31\
             266FEA1E5C41564B777E690F5504F213160217B4B01B886A5E91547F9E2749F4\
             D7FBD7D3B9A92EE1909D0D2263F80A76A6A24C087A091F531DBF0A0169B6A28A\
             D662A4D18E73AFA32D779D5918D08BC8858F4DCEF97C2A24855E6EEB22B3B2E5",
                "F518AA8781A8DF278ABA4E7D64B7CB9D49462353",
            ],
        ),
        (
            "modp2048s224",
            [
                "AD107E1E9123A9D0D660FAA79559C51FA20D64E5683B9FD1B54B1597B61D0A75\
             E6FA141DF95A56DBAF9A3C407BA1DF15EB3D688A309C180E1DE6B85A1274A0A6\
             6D3F8152AD6AC2129037C9EDEFDA4DF8D91E8FEF55B7394B7AD5B7D0B6C12207\
             C9F98D11ED34DBF6C6BA0B2C8BBC27BE6A00E0A0B9C49708B3BF8A3170918836\
             81286130BC8985DB1602E714415D9330278273C7DE31EFDC7310F7121FD5A074\
             15987D9ADC0A486DCDF93ACC44328387315D75E198C641A480CD86A1B9E587E8\
             BE60E69CC928B2B9C52172E413042E9B23F10B0E16E79763C9B53DCF4BA80A29\
             E3FB73C16B8E75B97EF363E2FFA31F71CF9DE5384E71B81C0AC4DFFE0C10E64F",
                "AC4032EF4F2D9AE39DF30B5C8FFDAC506CDEBE7B89998CAF74866A08CFE4FFE3\
             A6824A4E10B9A6F0DD921F01A70C4AFAAB739D7700C29F52C57DB17C620A8652\
             BE5E9001A8D66AD7C17669101999024AF4D027275AC1348BB8A762D0521BC98A\
             E247150422EA1ED409939D54DA7460CDB5F6C6B250717CBEF180EB34118E98D1\
             19529A45D6F834566E3025E316A330EFBB77A86F0C1AB15B051AE3D428C8F8AC\
             B70A8137150B8EEB10E183EDD19963DDD9E263E4770589EF6AA21E7F5F2FF381\
             B539CCE3409D13CD566AFBB48D6C019181E1BCFE94B30269EDFE72FE9B6AA4BD\
             7B5A0F1C71CFFF4C19C418E1F6EC017981BC087F2A7065B384B890D3191F2BFA",
                "801C0D34C58D93FE997177101F80535A4738CEBCBF389A99B36371EB",
            ],
        ),
        (
            "modp2048s256",
            [
                "87A8E61DB4B6663CFFBBD19C651959998CEEF608660DD0F25D2CEED4435E3B00\
             E00DF8F1D61957D4FAF7DF4561B2AA3016C3D91134096FAA3BF4296D830E9A7C\
             209E0C6497517ABD5A8A9D306BCF67ED91F9E6725B4758C022E0B1EF4275BF7B\
             6C5BFC11D45F9088B941F54EB1E59BB8BC39A0BF12307F5C4FDB70C581B23F76\
             B63ACAE1CAA6B7902D52526735488A0EF13C6D9A51BFA4AB3AD8347796524D8E\
             F6A167B5A41825D967E144E5140564251CCACB83E6B486F6B3CA3F7971506026\
             C0B857F689962856DED4010ABD0BE621C3A3960A54E710C375F26375D7014103\
             A4B54330C198AF126116D2276E11715F693877FAD7EF09CADB094AE91E1A1597",
                "3FB32C9B73134D0B2E77506660EDBD484CA7B18F21EF205407F4793A1A0BA125\
             10DBC15077BE463FFF4FED4AAC0BB555BE3A6C1B0C6B47B1BC3773BF7E8C6F62\
             901228F8C28CBB18A55AE31341000A650196F931C77A57F2DDF463E5E9EC144B\
             777DE62AAAB8A8628AC376D282D6ED3864E67982428EBC831D14348F6F2F9193\
             B5045AF2767164E1DFC967C1FB3F2E55A4BD1BFFE83B9C80D052B985D182EA0A\
             DB2A3B7313D3FE14C8484B1E052588B9B7D2BBD2DF016199ECD06E1557CD0915\
             B3353BBB64E0EC377FD028370DF92B52C7891428CDC67EB6184B523D1DB246C3\
             2F63078490F00EF8D647D148D47954515E2327CFEF98C582664B4C0F6CC41659",
                "8CF83642A709A097B447997640129DA299B1A47D1EB3750BA308B0FE64F5FBD3",
            ],
        ),
    ];

    /// The bytes of a number in hexadecimal digits.
    pub fn bytes(hex: &str) -> Vec<u8> {
        let even = if hex.len() % 2 == 1 {
            format!("0{hex}")
        } else {
            hex.to_string()
        };
        (0..even.len())
            .step_by(2)
            .map(|at| u8::from_str_radix(&even[at..at + 2], 16).unwrap())
            .collect()
    }

    /// The prime of the group 2 (RFC 2409, section 6.2).
    pub const MODP1024: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
         020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
         4FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED\
         EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF";
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::{names, strength};

    /// The primes of RFC 2409, sections 6.1 and 6.2: they begin alike.
    #[test]
    fn a_prime_alone_names_its_group() {
        const BEGIN: &str = "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74\
             020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F1437\
             4FE1356D6D51C245E485B576625E7EC6F44C42E9A63";
        let bytes = |end: &str| {
            let hex = format!("{BEGIN}{end}");
            let digit = |b: u8| (b as char).to_digit(16).unwrap();
            hex.as_bytes()
                .chunks(2)
                .map(|two| u8::try_from(digit(two[0]) * 16 + digit(two[1])).unwrap())
                .collect::<Vec<u8>>()
        };
        let first = bytes("A3620FFFFFFFFFFFFFFFF");
        let second = bytes(
            "7ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF",
        );
        for (prime, name) in [(&first, "modp768"), (&second, "modp1024")] {
            assert_eq!(by_prime(prime), group(name), "{name}");
            // The form of a file puts a byte of zeros in front of it.
            let signed = [&[0u8][..], prime].concat();
            assert_eq!(by_prime(&signed), group(name), "{name}");
            let mut other = prime.clone();
            other[40] ^= 1;
            assert_eq!(by_prime(&other), None, "{name}");
        }
        for nothing in [&[][..], &[0, 0], &[7]] {
            assert_eq!(by_prime(nothing), None);
        }
    }

    #[test]
    fn a_group_is_its_prime_with_its_own_generator_and_order() {
        let set = |p: &[u8], g: Option<&[u8]>, q: Option<&[u8]>| {
            by_numbers(p, g, q).map(|spec| spec.parameter_set.unwrap())
        };
        for (name, numbers) in sample::GROUPS {
            let [p, g, q] = numbers.map(sample::bytes);
            let own = Some(name.to_string());
            let changed = Some(format!("{name}-prime-only"));
            assert_eq!(set(&p, Some(&g), Some(&q)), own);
            assert_eq!(set(&p, Some(&g), None), own);
            let signed = [&[0][..], &g].concat();
            assert_eq!(set(&p, Some(&signed), None), own);
            assert_eq!(set(&p, Some(&[2]), None), changed);
            assert_eq!(set(&p, None, None), changed);
            assert_eq!(set(&p, Some(&g), Some(&g)), changed);
        }
        let p = sample::bytes(sample::MODP1024);
        let half = sample::bytes(
            "7FFFFFFFFFFFFFFFE487ED5110B4611A62633145C06E0E68948127044533E63A\
         0105DF531D89CD9128A5043CC71A026EF7CA8CD9E69D218D98158536F92F8A1B\
         A7F09AB6B6A8E122F242DABB312F3F637A262174D31BF6B585FFAE5B7A035BF6\
         F71C35FDAD44CFD2D74F9208BE258FF324943328F67329C0FFFFFFFFFFFFFFFF",
        );
        let own = Some("modp1024".to_string());
        assert_eq!(set(&p, Some(&[2]), None), own);
        assert_eq!(set(&p, Some(&[0, 2]), Some(&half)), own);
        assert_eq!(set(&p, Some(&[5]), None), None);
        assert_eq!(set(&p, Some(&[2]), Some(&p)), None);
        assert_eq!(set(&half, Some(&[2]), None), None);
    }

    #[test]
    fn a_group_keeps_its_name_and_reads_back() {
        for (name, bits, strength) in [
            ("modp768", 768, None),
            ("modp1024", 1024, Some(80)),
            ("modp1536", 1536, Some(80)),
            ("modp2048", 2048, Some(112)),
            ("modp3072", 3072, Some(128)),
            ("modp4096", 4096, Some(128)),
            ("modp6144", 6144, Some(128)),
            ("modp8192", 8192, Some(192)),
            ("modp1024s160", 1024, None),
            ("modp2048s224", 2048, None),
            ("modp2048s256", 2048, None),
            ("modp1024s160-prime-only", 1024, None),
            ("modp2048s224-prime-only", 2048, None),
            ("modp2048s256-prime-only", 2048, None),
        ] {
            let spec = group(name).unwrap();
            assert_eq!(spec.key_bits, Some(bits), "{name}");
            assert_eq!(strength::classical_bits(&spec), strength, "{name}");
            for spec in [spec.clone(), spec.ephemeral()] {
                assert_eq!(names::parse(&spec.name()), Some(spec.clone()), "{name}");
            }
        }
        for other in ["modp", "modp2047", "modp2048s", "MODP2048", "ffdhe2048", ""] {
            assert_eq!(group(other), None, "{other}");
            assert_eq!(in_a_name(&format!("FFDHE-{other}")), None, "{other}");
        }
    }
}
