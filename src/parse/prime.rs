//! Arithmetic with large numbers, for two questions.
//!
//! Whether one is a prime, for telling the prime of Diffie-Hellman parameters
//! from the modulus of an RSA key: both are written as two numbers without a
//! name, and an RSA modulus is never a prime. And what an RSA signature gives
//! with a public key, for telling whose key has made it. No secret is worked
//! with here.

/// The largest number that is worked with, in 64-bit words (4096 bits). The time
/// grows with the third power of the size, and whoever wrote the file chose
/// the number.
const MOST_WORDS: usize = 64;

/// Whether the number in these bytes, from the highest to the lowest, passes
/// the test of Fermat to the base 2. Every odd prime does; of the products of
/// large primes made for RSA practically none. `None` when the number is too
/// large to be tested.
#[must_use]
pub fn is_probable(bytes: &[u8]) -> Option<bool> {
    let n = words(bytes);
    if n.len() > MOST_WORDS {
        return None;
    }
    let Some(lowest) = n.first().copied() else {
        return Some(false);
    };
    if lowest & 1 == 0 || n == [1] {
        return Some(n == [2]);
    }
    let minus_inverse = minus_inverse(lowest);
    let one = in_form(&[1], &n);
    // 2^(n-1): n is odd, so n - 1 has the bits of n without the last one.
    let mut power = one.clone();
    for (at, word) in n.iter().enumerate().rev() {
        let word = if at == 0 { word ^ 1 } else { *word };
        for bit in (0..u64::BITS).rev() {
            power = multiply(&power, &power, &n, minus_inverse);
            if (word >> bit) & 1 == 1 {
                double(&mut power, &n);
            }
        }
    }
    Some(power == one)
}

/// `base` to the power of `exponent`, modulo the odd number `n`, with as many
/// bytes as `n` has. All numbers are written from the highest byte to the
/// lowest. `None` when `n` is even or too large, or `base` is not below it.
#[must_use]
pub fn power_modulo(base: &[u8], exponent: u32, n: &[u8]) -> Option<Vec<u8>> {
    let zeros = n.iter().take_while(|byte| **byte == 0).count();
    let length = n.len() - zeros;
    let (base, n) = (words(base), words(n));
    let lowest = n.first().copied()?;
    let below =
        base.len() < n.len() || base.len() == n.len() && base.iter().rev().lt(n.iter().rev());
    if lowest & 1 == 0 || n.len() > MOST_WORDS || !below {
        return None;
    }
    if n == [1] {
        return Some(vec![0]);
    }
    let minus_inverse = minus_inverse(lowest);
    let base = in_form(&base, &n);
    let mut power = in_form(&[1], &n);
    for bit in (0..u32::BITS - exponent.leading_zeros()).rev() {
        power = multiply(&power, &power, &n, minus_inverse);
        if (exponent >> bit) & 1 == 1 {
            power = multiply(&power, &base, &n, minus_inverse);
        }
    }
    // Out of Montgomery's form again: times one.
    let mut one = vec![0; n.len()];
    if let Some(word) = one.first_mut() {
        *word = 1;
    }
    let power = multiply(&power, &one, &n, minus_inverse);
    let mut bytes: Vec<u8> = power.iter().rev().flat_map(|w| w.to_be_bytes()).collect();
    Some(bytes.split_off(bytes.len().checked_sub(length)?))
}

/// The words of a number, from the lowest to the highest, without zeros above.
fn words(bytes: &[u8]) -> Vec<u64> {
    let mut words: Vec<u64> = bytes
        .rchunks(8)
        .map(|part| part.iter().fold(0, |word, b| (word << 8) | u64::from(*b)))
        .collect();
    while words.last() == Some(&0) {
        words.pop();
    }
    words
}

/// Minus the inverse of the lowest word of an odd number, modulo 2^64, by
/// Newton's method: each step doubles the number of right bits, from three on.
fn minus_inverse(lowest: u64) -> u64 {
    let mut inverse = lowest;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(lowest.wrapping_mul(inverse)));
    }
    inverse.wrapping_neg()
}

/// A number below `n` in Montgomery's form: times 2^(64 * words) modulo `n`,
/// by doubling.
fn in_form(number: &[u64], n: &[u64]) -> Vec<u64> {
    let mut out = number.to_vec();
    out.resize(n.len(), 0);
    for _ in 0..n.len() * 64 {
        double(&mut out, n);
    }
    out
}

/// Twice `a` modulo `n`, for `a` below `n`.
fn double(a: &mut [u64], n: &[u64]) {
    let mut carry = 0;
    for word in a.iter_mut() {
        let next = *word >> 63;
        *word = (*word << 1) | carry;
        carry = next;
    }
    reduce_once(a, carry, n);
}

/// Take `n` away once when `a`, with `top` above its highest word, is not
/// below it.
fn reduce_once(a: &mut [u64], top: u64, n: &[u64]) {
    if top == 0 && a.iter().rev().lt(n.iter().rev()) {
        return;
    }
    let mut borrow = false;
    for (word, take) in a.iter_mut().zip(n) {
        let (less, first) = word.overflowing_sub(*take);
        let (less, second) = less.overflowing_sub(u64::from(borrow));
        *word = less;
        borrow = first || second;
    }
}

/// The low and the high word of a double word.
fn split(double: u128) -> (u64, u64) {
    #[allow(clippy::cast_possible_truncation)]
    (double as u64, (double >> 64) as u64)
}

/// The product of `a` and `b` in Montgomery's form.
fn multiply(a: &[u64], b: &[u64], n: &[u64], minus_inverse: u64) -> Vec<u64> {
    // Add `factor * by` to the words, and return what goes above them.
    let add = |words: &mut [u64], by: &[u64], factor: u64| {
        let mut carry = 0;
        for (word, by) in words.iter_mut().zip(by) {
            let sum = u128::from(*word) + u128::from(factor) * u128::from(*by) + u128::from(carry);
            (*word, carry) = split(sum);
        }
        carry
    };
    let mut out = vec![0u64; a.len()];
    let mut top = 0u64;
    for factor in a {
        let above = add(&mut out, b, *factor);
        let (low, high) = split(u128::from(above) + u128::from(top));
        let lowest = out.first().copied().unwrap_or(0);
        let above = add(&mut out, n, lowest.wrapping_mul(minus_inverse));
        // The lowest word is zero by now: the rest moves down by one word.
        out.rotate_left(1);
        let (last, carry) = split(u128::from(above) + u128::from(low));
        if let Some(word) = out.last_mut() {
            *word = last;
        }
        top = high + carry;
    }
    reduce_once(&mut out, top, n);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 2^bits - 1.
    fn ones(bits: usize) -> Vec<u8> {
        let mut bytes = vec![0xff; bits.div_ceil(8)];
        bytes[0] = 0xff >> (bytes.len() * 8 - bits);
        bytes
    }

    #[test]
    fn a_prime_is_told_from_a_product() {
        for prime in [2u32, 3, 5, 7, 65_537, 4_294_967_291] {
            assert_eq!(is_probable(&prime.to_be_bytes()), Some(true), "{prime}");
        }
        for other in [0u32, 1, 4, 9, 15, 65_535, 4_294_967_295] {
            assert_eq!(is_probable(&other.to_be_bytes()), Some(false), "{other}");
        }
        assert_eq!(is_probable(&[]), Some(false));
        // Next to a power of two: 2^64 - 59 and 2^64 + 13 are primes.
        assert_eq!(is_probable(&(u64::MAX - 58).to_be_bytes()), Some(true));
        assert_eq!(is_probable(&(u64::MAX - 56).to_be_bytes()), Some(false));
        let above = (1u128 << 64) + 13;
        assert_eq!(is_probable(&above.to_be_bytes()), Some(true));
        assert_eq!(is_probable(&(above + 2).to_be_bytes()), Some(false));
        // All words of 2^521 - 1 but the highest are full. A number of this
        // form passes to the base 2 whenever its exponent is a prime, so the
        // products are of another form.
        assert_eq!(is_probable(&ones(521)), Some(true));
        let mut product = ones(521);
        product[20] ^= 0x10;
        assert_eq!(is_probable(&product), Some(false));
        assert_eq!(is_probable(&ones(4097)), None);
    }

    /// Large powers, worked out with another program.
    #[test]
    fn a_power_modulo_a_number() {
        let number = |hex: &str| -> Vec<u8> {
            (0..hex.len())
                .step_by(2)
                .map(|at| u8::from_str_radix(&hex[at..at + 2], 16).unwrap())
                .collect()
        };
        for (base, exponent, n, power) in [
            (
                "2fcf134d5bd5d495f7c613afebb92ccc",
                3,
                "b9c3a9cfccecb198a97bb2f4ae30ce77",
                "4599148c2a45dd7223bef9f06e64186c",
            ),
            (
                "7ff6084095fbe02bf72873fc58870d9afab9ee1361cb559ba6cf696f8904a5fc\
                 a82ba54d1c3234aa4640be4acd082da9a4e48c2eb91b60a39933299333af5801\
                 ecd6ea691332693b7200729e8e19abcc11ce6ce9717073aa857551c56480acc4\
                 734338569b8f7c9c5934e4e5131fd6f1a407c55316c7df3391846f9389eb7ae5",
                65537,
                "c8a3f6ff6c27d985cca39c3d60a0f58dac4d8ae42e364a35acaf7aba760113ca\
                 b60ebd3aca6fc18f5e9ffd7f9c83cb57fc7a2edf137c354eacc61b550dc81bef\
                 92ce093a2d94184e7dd00269862d4f6707d5b119b5931e22f467f7c11f396b90\
                 fc03db419095ce9ea2c539e8e5a47a41ae3141f4308510e279312823a92bd82d",
                "b900edac2c7762605cbb341cfe5e0ed68bb862a17cfddb4fa4b518956904f15e\
                 7902162f5be76fba3bca472ea007d4358917e6e00550bcada0292d05a43afb56\
                 42dbb5814faf7bb2c1a0ad38f1056a28f577f62378ed636f79e37f7d53e14e54\
                 4c33e27d9b20ff9d65949f4cbf8d0190f3626ebe2797492b5e6eff07222e6b7b",
            ),
            (
                "8021b85d414c7c60b5d09747c30e7ec4598f20a32421d2b9f759edadbfc483f3\
                 8b577bb352a8ed493b23d604aa88245a7fc7e165b4742c36de86df726fc2c860\
                 9f",
                17,
                "0131c5dda74243bd4904376becf6671d47e0602f375025aa70d3e106cb154c2d\
                 32ca984d8910a57c3c678d3a56efca4e547aaa7c0aeedc91e6a5cd419c25da33\
                 a623",
                "00f4afde9e4bf747c911823e3dfa40dadb0412b4dac4b58b8dbfdd6835740ea93e\
                 f25a57b4ccd0b0fac7ca664e05ca415b1f97bcbf4d950f1a67bcccf0d13f71fe\
                 06",
            ),
        ] {
            let (base, n, power) = (number(base), number(n), number(power));
            assert_eq!(power_modulo(&base, exponent, &n), Some(power), "{exponent}");
        }
        assert_eq!(power_modulo(&[3], 5, &[7]), Some(vec![5]));
        assert_eq!(power_modulo(&[0, 3], 1, &[0, 7]), Some(vec![3]));
        assert_eq!(power_modulo(&[3], 0, &[7]), Some(vec![1]));
        // As long as the number, with its zeros in front.
        assert_eq!(power_modulo(&[2], 3, &[1, 1]), Some(vec![0, 8]));
        // An even number, one that is not below, none at all, a large one.
        assert_eq!(power_modulo(&[3], 5, &[8]), None);
        assert_eq!(power_modulo(&[7], 5, &[7]), None);
        assert_eq!(power_modulo(&[0], 5, &[1]), Some(vec![0]));
        assert_eq!(power_modulo(&[3], 5, &[]), None);
        assert_eq!(power_modulo(&[3], 5, &[0, 0]), None);
        assert_eq!(power_modulo(&[3], 5, &ones(4097)), None);
    }

    #[test]
    fn the_primes_of_the_groups_are_primes() {
        for (name, numbers) in crate::knowledge::modp::sample::GROUPS {
            let [p, _, _] = numbers.map(crate::knowledge::modp::sample::bytes);
            assert_eq!(is_probable(&p), Some(true), "{name}");
            let mut other = p.clone();
            other[40] ^= 1;
            assert_eq!(is_probable(&other), Some(false), "{name}");
        }
    }
}
