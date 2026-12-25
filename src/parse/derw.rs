//! A minimal DER writer.
//!
//! The tool writes DER in one place only: to rebuild the public
//! `SubjectPublicKeyInfo` of a private key from the public parts the private
//! key file itself holds, so that a private key, its public key and its
//! certificate get the same fingerprint and are linked in the inventory. No
//! secret value passes through this module.

/// The DER length octets for a content of `len` bytes.
#[must_use]
pub fn length(len: usize) -> Vec<u8> {
    if len < 0x80 {
        return vec![u8::try_from(len).unwrap_or(0)];
    }
    let bytes = len.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    let digits = bytes.get(skip..).unwrap_or(&[]);
    let mut out = Vec::with_capacity(1 + digits.len());
    out.push(0x80 | u8::try_from(digits.len()).unwrap_or(0));
    out.extend_from_slice(digits);
    out
}

/// One element: an identifier octet, the length, and the content.
#[must_use]
pub fn element(identifier: u8, content: &[u8]) -> Vec<u8> {
    let len = length(content.len());
    let mut out = Vec::with_capacity(1 + len.len() + content.len());
    out.push(identifier);
    out.extend_from_slice(&len);
    out.extend_from_slice(content);
    out
}

/// A SEQUENCE of already encoded members.
#[must_use]
pub fn sequence(members: &[&[u8]]) -> Vec<u8> {
    element(0x30, &members.concat())
}

/// A BIT STRING with no unused bits.
#[must_use]
pub fn bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut content = Vec::with_capacity(bytes.len() + 1);
    content.push(0);
    content.extend_from_slice(bytes);
    element(0x03, &content)
}

/// An OBJECT IDENTIFIER from its dotted form. `None` when the text is not a
/// valid identifier.
#[must_use]
pub fn oid(dotted: &str) -> Option<Vec<u8>> {
    let arcs: Vec<u64> = dotted
        .split('.')
        .map(|a| a.parse::<u64>().ok())
        .collect::<Option<Vec<u64>>>()?;
    let (first, second) = (*arcs.first()?, *arcs.get(1)?);
    if first > 2 || (first < 2 && second > 39) {
        return None;
    }
    let mut content = Vec::new();
    push_base128(&mut content, first.checked_mul(40)?.checked_add(second)?);
    for arc in arcs.iter().skip(2) {
        push_base128(&mut content, *arc);
    }
    Some(element(0x06, &content))
}

fn push_base128(out: &mut Vec<u8>, mut value: u64) {
    let mut groups = [0u8; 10];
    let mut count = 0usize;
    loop {
        if let Some(slot) = groups.get_mut(count) {
            *slot = u8::try_from(value & 0x7f).unwrap_or(0);
        }
        count += 1;
        value >>= 7;
        if value == 0 || count >= groups.len() {
            break;
        }
    }
    for i in (0..count).rev() {
        let group = groups.get(i).copied().unwrap_or(0);
        out.push(if i == 0 { group } else { group | 0x80 });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::parse::ber;

    #[test]
    fn lengths() {
        assert_eq!(length(0), vec![0x00]);
        assert_eq!(length(127), vec![0x7f]);
        assert_eq!(length(128), vec![0x81, 0x80]);
        assert_eq!(length(256), vec![0x82, 0x01, 0x00]);
        assert_eq!(length(65536), vec![0x83, 0x01, 0x00, 0x00]);
    }

    #[test]
    fn identifiers_round_trip_through_the_reader() {
        for dotted in [
            "1.2.840.113549.1.1.1",
            "1.2.840.10045.2.1",
            "1.3.101.112",
            "2.16.840.1.101.3.4.2.1",
            "2.999.3",
            "0.9.2342.19200300.100.1.25",
        ] {
            let der = oid(dotted).unwrap();
            let (tlv, rest) = ber::parse(&der, 2).unwrap();
            assert!(rest.is_empty());
            assert_eq!(tlv.oid().unwrap(), dotted);
        }
        assert!(oid("3.1").is_none());
        assert!(oid("1.40").is_none());
        assert!(oid("1").is_none());
        assert!(oid("1.x.3").is_none());
    }

    #[test]
    fn a_sequence_with_a_bit_string_reads_back() {
        let inner = element(0x02, &[0x05]);
        let der = sequence(&[&inner, &bit_string(&[0xaa, 0xbb])]);
        let (seq, _) = ber::parse(&der, 4).unwrap();
        let mut members = seq.children();
        assert_eq!(members.next().unwrap().uint(), Some(5));
        assert_eq!(
            members.next().unwrap().bit_string().unwrap(),
            vec![0xaa, 0xbb]
        );
    }
}
