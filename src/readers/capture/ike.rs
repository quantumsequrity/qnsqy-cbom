//! The clear part of IKE: the proposal that the answering side chose
//! (RFC 7296, section 3; RFC 2408 and RFC 2409 for version 1).

use super::bytes::Rest;

/// What was chosen. The numbers are those of the registries of IANA.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct Choice {
    /// Version 1
    pub old: bool,
    /// The cipher and the size of its key
    pub encryption: Option<(u16, Option<u16>)>,
    pub prf: Option<u16>,
    pub integrity: Option<u16>,
    pub group: Option<u16>,
    /// More key exchanges after the first one (RFC 9370)
    pub more_groups: Vec<u16>,
    /// How the two sides prove who they are (version 1)
    pub authentication: Option<u16>,
}

/// The choice in a datagram that answers a proposal. `None` for every other
/// one.
pub(super) fn answer(datagram: &[u8]) -> Option<Choice> {
    let mut rest = Rest(datagram);
    // On port 4500 four zeros tell it from encrypted traffic.
    if datagram.starts_with(&[0, 0, 0, 0]) {
        rest.take(4)?;
    }
    rest.take(8)?;
    let answering = rest.take(8)?;
    let next = rest.u8()?;
    let version = rest.u8()?;
    let exchange = rest.u8()?;
    let flags = rest.u8()?;
    rest.take(8)?;
    if answering.iter().all(|byte| *byte == 0) {
        return None;
    }
    match (version, exchange) {
        (0x20, 34) if flags & 0x20 != 0 => version_2(next, rest),
        (0x10, 2 | 4) if flags & 1 == 0 && next == 1 => version_1(rest),
        _ => None,
    }
}

fn version_2(mut next: u8, mut rest: Rest<'_>) -> Option<Choice> {
    // The payloads stand one after the other; 33 is the proposal.
    let mut proposal = loop {
        let kind = next;
        next = rest.u8()?;
        rest.u8()?;
        let length = usize::from(rest.u16()?).checked_sub(4)?;
        let body = rest.take(length)?;
        if kind == 33 {
            break Rest(body);
        }
        if next == 0 {
            return None;
        }
    };
    proposal.take(4)?;
    proposal.u8()?;
    proposal.u8()?;
    let spi = usize::from(proposal.u8()?);
    let count = proposal.u8()?;
    proposal.take(spi)?;
    let mut choice = Choice::default();
    for _ in 0..count {
        proposal.take(2)?;
        let length = usize::from(proposal.u16()?).checked_sub(4)?;
        let mut body = Rest(proposal.take(length)?);
        let kind = body.u8()?;
        body.u8()?;
        let number = body.u16()?;
        match kind {
            1 => {
                let mut bits = None;
                while let Some((14, value)) = attribute(&mut body) {
                    bits = Some(value);
                }
                choice.encryption = Some((number, bits));
            }
            2 => choice.prf = Some(number),
            3 => choice.integrity = Some(number).filter(|number| *number != 0),
            4 => choice.group = Some(number),
            6..=12 if number != 0 => choice.more_groups.push(number),
            _ => {}
        }
    }
    choice.encryption.is_some().then_some(choice)
}

/// A property of a transform: its kind and a value of 16 bits. A longer
/// value gives 0.
fn attribute(rest: &mut Rest<'_>) -> Option<(u16, u16)> {
    let kind = rest.u16()?;
    if kind & 0x8000 != 0 {
        return Some((kind & 0x7fff, rest.u16()?));
    }
    rest.list(2)?;
    Some((kind, 0))
}

fn version_1(mut rest: Rest<'_>) -> Option<Choice> {
    rest.take(2)?;
    let length = usize::from(rest.u16()?).checked_sub(4)?;
    let mut body = Rest(rest.take(length)?);
    // The domain and the situation, then the head of the proposal.
    body.take(8)?;
    body.take(4)?;
    body.u8()?;
    body.u8()?;
    let spi = usize::from(body.u8()?);
    body.u8()?;
    body.take(spi)?;
    // The first transform. An answer has only one.
    body.take(2)?;
    let length = usize::from(body.u16()?).checked_sub(4)?;
    let mut transform = Rest(body.take(length)?);
    transform.take(4)?;
    let mut choice = Choice {
        old: true,
        ..Choice::default()
    };
    let mut cipher = None;
    let mut bits = None;
    while let Some((kind, value)) = attribute(&mut transform) {
        match kind {
            1 => cipher = Some(value),
            2 => choice.prf = Some(value),
            3 => choice.authentication = Some(value),
            4 => choice.group = Some(value),
            14 => bits = Some(value),
            _ => {}
        }
    }
    choice.encryption = Some((cipher?, bits));
    Some(choice)
}

/// The names of a cipher, a hash and a way to prove who one is of version 1
/// (RFC 2409, appendix A, and the registry of IANA).
pub(super) fn old_cipher(number: u16) -> Option<&'static str> {
    Some(match number {
        1 => "DES-CBC",
        2 => "IDEA-CBC",
        3 => "Blowfish-CBC",
        5 => "3DES-CBC",
        6 => "CAST5-CBC",
        7 => "AES-CBC",
        8 => "CAMELLIA-CBC",
        _ => return None,
    })
}

/// Whether a cipher has keys of several sizes, so that its name does not say
/// the size: RC5, CAST, Blowfish, AES and Camellia (RFC 7296, section 3.3.5,
/// RFC 2409, appendix A, and the registries of IANA).
pub(super) fn has_sizes(old: bool, number: u16) -> bool {
    if old {
        matches!(number, 3 | 4 | 6..=8)
    } else {
        matches!(number, 4 | 6 | 7 | 12..=16 | 18..=21 | 23..=27 | 29 | 30)
    }
}

pub(super) fn old_hash(number: u16) -> Option<&'static str> {
    Some(match number {
        1 => "HMAC-MD5",
        2 => "HMAC-SHA1",
        4 => "HMAC-SHA256",
        5 => "HMAC-SHA384",
        6 => "HMAC-SHA512",
        _ => return None,
    })
}

pub(super) fn old_authentication(number: u16) -> Option<&'static str> {
    Some(match number {
        1 => "a pre-shared key",
        2 => "a DSS signature",
        3 => "an RSA signature",
        4 | 5 => "RSA encryption",
        9..=11 => "an ECDSA signature",
        _ => return None,
    })
}
