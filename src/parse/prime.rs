//! Whether a large number is a prime, for telling the prime of
//! Diffie-Hellman parameters from the modulus of an RSA key: both are written
//! as two numbers without a name, and an RSA modulus is never a prime.

/// The largest number that is tested, in 64-bit words (4096 bits). The time
/// grows with the third power of the size, and whoever wrote the file chose
/// the number.
const MOST_WORDS: usize = 64;

/// Whether the number in these bytes, from the highest to the lowest, passes
/// the test of Fermat to the base 2. Every odd prime does; of the products of
/// large primes made for RSA practically none. `None` when the number is too
/// large to be tested.
#[must_use]
pub fn is_probable(bytes: &[u8]) -> Option<bool> {
    let mut n: Vec<u64> = bytes
        .rchunks(8)
        .map(|part| part.iter().fold(0, |word, b| (word << 8) | u64::from(*b)))
        .collect();
    while n.last() == Some(&0) {
        n.pop();
    }
    if n.len() > MOST_WORDS {
        return None;
    }
    let Some(lowest) = n.first().copied() else {
        return Some(false);
    };
    if lowest & 1 == 0 || n == [1] {
        return Some(n == [2]);
    }
    // The inverse of the lowest word, by Newton's method: each step doubles
    // the number of right bits, from three on.
    let mut inverse = lowest;
    for _ in 0..5 {
        inverse = inverse.wrapping_mul(2u64.wrapping_sub(lowest.wrapping_mul(inverse)));
    }
    let minus_inverse = inverse.wrapping_neg();
    // One in Montgomery's form: 2^(64 * words) modulo n, by doubling.
    let mut one = vec![0; n.len()];
    if let Some(word) = one.first_mut() {
        *word = 1;
    }
    for _ in 0..n.len() * 64 {
        double(&mut one, &n);
    }
    // 2^(n-1): n is odd, so n - 1 has the bits of n without the last one.
    let mut power = one.clone();
    for (at, word) in n.iter().enumerate().rev() {
        let word = if at == 0 { word ^ 1 } else { *word };
        for bit in (0..u64::BITS).rev() {
            power = square(&power, &n, minus_inverse);
            if (word >> bit) & 1 == 1 {
                double(&mut power, &n);
            }
        }
    }
    Some(power == one)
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

/// The square of `a` in Montgomery's form.
fn square(a: &[u64], n: &[u64], minus_inverse: u64) -> Vec<u64> {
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
        let above = add(&mut out, a, *factor);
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
