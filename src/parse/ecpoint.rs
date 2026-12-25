//! Whether a public point lies on its elliptic curve.
//!
//! The public key of an elliptic curve is a point, and its two coordinates
//! satisfy the equation of the curve: `y^2 = x^3 + ax + b` modulo a prime.
//! Bytes that were damaged, or that were put together from the wrong pieces
//! of a text, do not. This is a check of public values. It protects nothing
//! and works on no secret.

use crate::model::Curve;

/// A number below 2^576, in 64-bit parts, the lowest first. The largest prime
/// here has 521 bits, so the sum of two reduced numbers always fits.
type Number = [u64; 9];

/// The prime, `a` and `b` of a curve, in hexadecimal digits. They are the
/// numbers that OpenSSL 3.5 prints (`ecparam -param_enc explicit`); P-192
/// (FIPS 186-4) and SM2 (GB/T 32918.5), which it does not hold, were checked
/// in the same way as all: the base point is on the curve, and its published
/// order takes it to zero. `None` for a curve of another kind.
fn equation(curve: Curve) -> Option<(&'static str, &'static str, &'static str)> {
    Some(match curve {
        Curve::P192 => (
            "fffffffffffffffffffffffffffffffeffffffffffffffff",
            "fffffffffffffffffffffffffffffffefffffffffffffffc",
            "64210519e59c80e70fa7e9ab72243049feb8deecc146b9b1",
        ),
        Curve::P224 => (
            "ffffffffffffffffffffffffffffffff000000000000000000000001",
            "fffffffffffffffffffffffffffffffefffffffffffffffffffffffe",
            "b4050a850c04b3abf54132565044b0b7d7bfd8ba270b39432355ffb4",
        ),
        Curve::P256 => (
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff",
            "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc",
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b",
        ),
        Curve::P384 => (
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000ffffffff",
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffeffffffff0000000000000000fffffffc",
            "b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875ac656398d8a2ed19d2a85c8edd3ec2aef",
        ),
        Curve::P521 => (
            "01ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
            "01fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffc",
            "0051953eb9618e1c9a1f929a21a0b68540eea2da725b99b315f3b8b489918ef109e156193951ec7e937b1652c0bd3bb1bf073573df883d2c34f1ef451fd46b503f00",
        ),
        Curve::Secp256k1 => (
            "fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f",
            "0000000000000000000000000000000000000000000000000000000000000000",
            "0000000000000000000000000000000000000000000000000000000000000007",
        ),
        Curve::BrainpoolP256r1 => (
            "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
            "7d5a0975fc2c3057eef67530417affe7fb8055c126dc5c6ce94a4b44f330b5d9",
            "26dc5c6ce94a4b44f330b5d9bbd77cbf958416295cf7e1ce6bccdc18ff8c07b6",
        ),
        Curve::BrainpoolP384r1 => (
            "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
            "7bc382c63d8c150c3c72080ace05afa0c2bea28e4fb22787139165efba91f90f8aa5814a503ad4eb04a8c7dd22ce2826",
            "04a8c7dd22ce28268b39b55416f0447c2fb77de107dcd2a62e880ea53eeb62d57cb4390295dbc9943ab78696fa504c11",
        ),
        Curve::BrainpoolP512r1 => (
            "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
            "7830a3318b603b89e2327145ac234cc594cbdd8d3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94ca",
            "3df91610a83441caea9863bc2ded5d5aa8253aa10a2ef1c98b9ac8b57f1117a72bf2c7b9e7c1ac4d77fc94cadc083e67984050b75ebae5dd2809bd638016f723",
        ),
        Curve::BrainpoolP256t1 => (
            "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5377",
            "a9fb57dba1eea9bc3e660a909d838d726e3bf623d52620282013481d1f6e5374",
            "662c61c430d84ea4fe66a7733d0b76b7bf93ebc4af2f49256ae58101fee92b04",
        ),
        Curve::BrainpoolP384t1 => (
            "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec53",
            "8cb91e82a3386d280f5d6f7e50e641df152f7109ed5456b412b1da197fb71123acd3a729901d1a71874700133107ec50",
            "7f519eada7bda81bd826dba647910f8c4b9346ed8ccdc64e4b1abd11756dce1d2074aa263b88805ced70355a33b471ee",
        ),
        Curve::BrainpoolP512t1 => (
            "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f3",
            "aadd9db8dbe9c48b3fd4e6ae33c9fc07cb308db3b3c9d20ed6639cca703308717d4d9b009bc66842aecda12ae6a380e62881ff2f2d82c68528aa6056583a48f0",
            "7cbbbcf9441cfab76e1890e46884eae321f70c0bcb4981527897504bec3e36a62bcdfa2304976540f6450085f2dae145c22553b465763689180ea2571867423e",
        ),
        Curve::Sm2 => (
            "fffffffeffffffffffffffffffffffffffffffff00000000ffffffffffffffff",
            "fffffffeffffffffffffffffffffffffffffffff00000000fffffffffffffffc",
            "28e9fa9e9d9f5e344d5a9e4bcf6509a7f39789f515ab8f92ddbcbd414d940e93",
        ),
        Curve::Curve25519 | Curve::Curve448 | Curve::Ed25519 | Curve::Ed448 | Curve::Frp256v1 => {
            return None
        }
    })
}

/// A big-endian number of at most 72 bytes.
fn number(bytes: &[u8]) -> Option<Number> {
    let mut out: Number = [0; 9];
    let mut parts = bytes.rchunks(8);
    for (part, slot) in parts.by_ref().zip(out.iter_mut()) {
        *slot = part
            .iter()
            .fold(0u64, |sum, byte| (sum << 8) | u64::from(*byte));
    }
    parts.next().is_none().then_some(out)
}

fn digits(text: &str) -> Option<Number> {
    let bytes: Option<Vec<u8>> = text
        .as_bytes()
        .chunks(2)
        .map(|pair| u8::from_str_radix(std::str::from_utf8(pair).ok()?, 16).ok())
        .collect();
    number(&bytes?)
}

fn less(a: &Number, b: &Number) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

fn add(a: &Number, b: &Number) -> Number {
    let mut out = [0; 9];
    let mut carry = false;
    for (slot, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        let (sum, first) = x.overflowing_add(*y);
        let (sum, second) = sum.overflowing_add(u64::from(carry));
        *slot = sum;
        carry = first || second;
    }
    out
}

fn subtract(a: &Number, b: &Number) -> Number {
    let mut out = [0; 9];
    let mut borrow = false;
    for (slot, (x, y)) in out.iter_mut().zip(a.iter().zip(b)) {
        let (rest, first) = x.overflowing_sub(*y);
        let (rest, second) = rest.overflowing_sub(u64::from(borrow));
        *slot = rest;
        borrow = first || second;
    }
    out
}

/// The sum of two numbers below the prime `p`, modulo `p`.
fn add_mod(a: &Number, b: &Number, p: &Number) -> Number {
    let sum = add(a, b);
    if less(&sum, p) {
        sum
    } else {
        subtract(&sum, p)
    }
}

/// The product of two numbers below the prime `p`, modulo `p`: one doubling
/// for each bit of `a`, from the highest.
fn multiply_mod(a: &Number, b: &Number, p: &Number) -> Number {
    let mut out: Number = [0; 9];
    for part in a.iter().rev().skip_while(|part| **part == 0) {
        for bit in (0..u64::BITS).rev() {
            out = add_mod(&out, &out, p);
            if (part >> bit) & 1 == 1 {
                out = add_mod(&out, b, p);
            }
        }
    }
    out
}

/// The right side of the equation of a curve at `x`.
fn right_side(x: &Number, a: &Number, b: &Number, p: &Number) -> Number {
    let square = multiply_mod(x, x, p);
    let cube = multiply_mod(&square, x, p);
    add_mod(&add_mod(&cube, &multiply_mod(a, x, p), p), b, p)
}

/// Whether an encoded point (SEC 1, 2.3.3) is a point of the curve. `None`
/// when it is not checked: a curve that is not in the table, or a compressed
/// point, of which only the size and the range are looked at.
#[must_use]
pub fn on_curve(curve: Curve, point: &[u8]) -> Option<bool> {
    let (p, a, b) = equation(curve)?;
    let size = p.len() / 2;
    let (p, a, b) = (digits(p)?, digits(a)?, digits(b)?);
    let (form, coordinates) = match point.split_first() {
        Some((form, rest)) => (*form, rest),
        None => return Some(false),
    };
    match form {
        2 | 3 if coordinates.len() == size => {
            let x = number(coordinates)?;
            if less(&x, &p) {
                None
            } else {
                Some(false)
            }
        }
        4 | 6 | 7 if coordinates.len() == size * 2 => {
            let (x, y) = coordinates.split_at_checked(size)?;
            let (x, y) = (number(x)?, number(y)?);
            let odd = y.first().is_some_and(|part| part & 1 == 1);
            Some(
                less(&x, &p)
                    && less(&y, &p)
                    && (form == 4 || odd == (form == 7))
                    && multiply_mod(&y, &y, &p) == right_side(&x, &a, &b, &p),
            )
        }
        _ => Some(false),
    }
}

/// Points for tests. They belong to no known private key.
#[cfg(test)]
pub mod sample {
    use super::*;

    fn bytes(number: &Number, size: usize) -> Vec<u8> {
        let all: Vec<u8> = number
            .iter()
            .rev()
            .flat_map(|part| part.to_be_bytes())
            .collect();
        all[all.len() - size..].to_vec()
    }

    /// A point of the curve whose `x` starts with bytes of `fill`: the first
    /// one at or after that number. For the curves whose prime leaves 3 when
    /// it is divided by 4, where a square root is a power.
    pub fn point(curve: Curve, fill: u8) -> Vec<u8> {
        let (p, a, b) = equation(curve).unwrap();
        let size = p.len() / 2;
        let (p, a, b) = (digits(p).unwrap(), digits(a).unwrap(), digits(b).unwrap());
        assert_eq!(p[0] % 4, 3);
        // (p + 1) / 4
        let mut one: Number = [0; 9];
        one[0] = 1;
        let mut power = add(&p, &one);
        for _ in 0..2 {
            let mut high = 0;
            for part in power.iter_mut().rev() {
                let low = *part & 1;
                *part = (*part >> 1) | (high << 63);
                high = low;
            }
        }
        let mut start = vec![fill; size];
        start[0] = 0;
        let mut x = number(&start).unwrap();
        loop {
            let square = right_side(&x, &a, &b, &p);
            let mut root = one;
            for part in power.iter().rev() {
                for bit in (0..64).rev() {
                    root = multiply_mod(&root, &root, &p);
                    if (part >> bit) & 1 == 1 {
                        root = multiply_mod(&root, &square, &p);
                    }
                }
            }
            if multiply_mod(&root, &root, &p) == square {
                let mut out = vec![4];
                out.extend(bytes(&x, size));
                out.extend(bytes(&root, size));
                return out;
            }
            x = add(&x, &one);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn from_hex(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    /// The published base point of each curve is on it, in every form, and
    /// every neighbour of it is not.
    #[test]
    fn the_base_point_of_each_curve_is_on_it_and_its_neighbours_are_not() {
        let bases = [
            (
                Curve::P192,
                "188da80eb03090f67cbf20eb43a18800f4ff0afd82ff1012",
                "07192b95ffc8da78631011ed6b24cdd573f977a11e794811",
            ),
            (
                Curve::P224,
                "b70e0cbd6bb4bf7f321390b94a03c1d356c21122343280d6115c1d21",
                "bd376388b5f723fb4c22dfe6cd4375a05a07476444d5819985007e34",
            ),
            (
                Curve::P256,
                "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296",
                "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5",
            ),
            (
                Curve::P384,
                "aa87ca22be8b05378eb1c71ef320ad746e1d3b628ba79b9859f741e082542a385502f25dbf55296c3a545e3872760ab7",
                "3617de4a96262c6f5d9e98bf9292dc29f8f41dbd289a147ce9da3113b5f0b8c00a60b1ce1d7e819d7a431d7c90ea0e5f",
            ),
            (
                Curve::P521,
                "00c6858e06b70404e9cd9e3ecb662395b4429c648139053fb521f828af606b4d3dbaa14b5e77efe75928fe1dc127a2ffa8de3348b3c1856a429bf97e7e31c2e5bd66",
                "011839296a789a3bc0045c8a5fb42c7d1bd998f54449579b446817afbd17273e662c97ee72995ef42640c550b9013fad0761353c7086a272c24088be94769fd16650",
            ),
            (
                Curve::Secp256k1,
                "79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
                "483ada7726a3c4655da4fbfc0e1108a8fd17b448a68554199c47d08ffb10d4b8",
            ),
            (
                Curve::BrainpoolP256r1,
                "8bd2aeb9cb7e57cb2c4b482ffc81b7afb9de27e1e3bd23c23a4453bd9ace3262",
                "547ef835c3dac4fd97f8461a14611dc9c27745132ded8e545c1d54c72f046997",
            ),
            (
                Curve::BrainpoolP384r1,
                "1d1c64f068cf45ffa2a63a81b7c13f6b8847a3e77ef14fe3db7fcafe0cbd10e8e826e03436d646aaef87b2e247d4af1e",
                "8abe1d7520f9c2a45cb1eb8e95cfd55262b70b29feec5864e19c054ff99129280e4646217791811142820341263c5315",
            ),
            (
                Curve::BrainpoolP512r1,
                "81aee4bdd82ed9645a21322e9c4c6a9385ed9f70b5d916c1b43b62eef4d0098eff3b1f78e2d0d48d50d1687b93b97d5f7c6d5047406a5e688b352209bcb9f822",
                "7dde385d566332ecc0eabfa9cf7822fdf209f70024a57b1aa000c55b881f8111b2dcde494a5f485e5bca4bd88a2763aed1ca2b2fa8f0540678cd1e0f3ad80892",
            ),
            (
                Curve::BrainpoolP256t1,
                "a3e8eb3cc1cfe7b7732213b23a656149afa142c47aafbc2b79a191562e1305f4",
                "2d996c823439c56d7f7b22e14644417e69bcb6de39d027001dabe8f35b25c9be",
            ),
            (
                Curve::BrainpoolP384t1,
                "18de98b02db9a306f2afcd7235f72a819b80ab12ebd653172476fecd462aabffc4ff191b946a5f54d8d0aa2f418808cc",
                "25ab056962d30651a114afd2755ad336747f93475b7a1fca3b88f2b6a208ccfe469408584dc2b2912675bf5b9e582928",
            ),
            (
                Curve::BrainpoolP512t1,
                "640ece5c12788717b9c1ba06cbc2a6feba85842458c56dde9db1758d39c0313d82ba51735cdb3ea499aa77a7d6943a64f7a3f25fe26f06b51baa2696fa9035da",
                "5b534bd595f5af0fa2c892376c84ace1bb4e3019b71634c01131159cae03cee9d9932184beef216bd71df2dadf86a627306ecff96dbb8bace198b61e00f8b332",
            ),
            (
                Curve::Sm2,
                "32c4ae2c1f1981195f9904466a39c9948fe30bbff2660be1715a4589334c74c7",
                "bc3736a2f4f6779c59bdcee36b692153d0a9877cc62a474002df32e52139f0a0",
            ),
        ];
        for (curve, x, y) in bases {
            let name = curve.name();
            let point = |form: u8, y: &str| [vec![form], from_hex(x), from_hex(y)].concat();
            let good = point(4, y);
            assert_eq!(on_curve(curve, &good), Some(true), "{name}");
            let odd = good.last().unwrap() & 1;
            assert_eq!(on_curve(curve, &point(6 + odd, y)), Some(true), "{name}");
            assert_eq!(on_curve(curve, &point(7 - odd, y)), Some(false), "{name}");
            for at in [1, good.len() / 2, good.len() - 1] {
                let mut bad = good.clone();
                bad[at] ^= 1;
                assert_eq!(on_curve(curve, &bad), Some(false), "{name} {at}");
            }
            // The two halves the other way round, a byte more or less, no
            // point at all, the raw coordinates without their first byte.
            let swapped = [vec![4], from_hex(y), from_hex(x)].concat();
            assert_eq!(on_curve(curve, &swapped), Some(false), "{name}");
            assert_eq!(on_curve(curve, &good[..good.len() - 1]), Some(false));
            assert_eq!(
                on_curve(curve, &[good.clone(), vec![0]].concat()),
                Some(false)
            );
            assert_eq!(on_curve(curve, &[0]), Some(false));
            assert_eq!(on_curve(curve, &[]), Some(false));
            assert_eq!(on_curve(curve, &good[1..]), Some(false));
            // A compressed point is not checked, one out of range is none.
            let short = [vec![2 + odd], from_hex(x)].concat();
            assert_eq!(on_curve(curve, &short), None, "{name}");
            let large = [vec![2], vec![0xff; x.len() / 2]].concat();
            assert_eq!(on_curve(curve, &large), Some(false), "{name}");
        }
        assert_eq!(on_curve(Curve::Curve25519, &[0x40; 33]), None);
        assert_eq!(on_curve(Curve::Ed448, &[1; 57]), None);
    }

    #[test]
    fn the_points_made_for_tests_are_on_their_curves_and_differ() {
        for curve in [Curve::P256, Curve::P384, Curve::P521, Curve::Secp256k1] {
            let (one, two) = (sample::point(curve, 0x11), sample::point(curve, 0x22));
            assert_ne!(one, two);
            assert_eq!(on_curve(curve, &one), Some(true));
            assert_eq!(on_curve(curve, &two), Some(true));
        }
    }
}
