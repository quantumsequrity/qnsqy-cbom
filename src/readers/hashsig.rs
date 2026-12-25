//! Stateful hash-based signature keys: HSS/LMS (RFC 8554, RFC 9858) and
//! XMSS, XMSS^MT (RFC 8391).
//!
//! The parameter set of such a key is written in the first bytes of the
//! public key. It tells which hash family the key uses (SHA-256 with 32-byte
//! or 24-byte output, SHAKE256 with 32-byte or 24-byte output) and how many
//! signatures the key can make, which is what an inventory needs to record.
//!
//! No strength figure is derived for these schemes (NIST SP 800-208 assigns
//! none).

use crate::knowledge::iana;
use crate::parse::{be_u32, ber};

/// What the public key of an HSS/LMS key states.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HssPublic {
    /// The number of levels (1 for a single LMS tree)
    pub levels: u32,
    /// The LMS parameter set of the top tree (`LMS_SHA256_M32_H10`)
    pub lms_name: String,
    /// The LM-OTS parameter set (`LMOTS_SHA256_N32_W8`)
    pub lmots_name: String,
}

impl HssPublic {
    /// The hash family of the key: `SHA-256`, `SHA-256/192`, `SHAKE256` or
    /// `SHAKE256/192`.
    #[must_use]
    pub fn hash_family(&self) -> &'static str {
        match (
            self.lms_name.contains("SHAKE"),
            self.lms_name.contains("_M24_"),
        ) {
            (false, false) => "SHA-256",
            (false, true) => "SHA-256/192",
            (true, false) => "SHAKE256",
            (true, true) => "SHAKE256/192",
        }
    }

    /// The height of the top tree.
    #[must_use]
    pub fn height(&self) -> Option<u32> {
        self.lms_name.rsplit("_H").next()?.parse().ok()
    }

    /// The facts as name and value, for the asset's properties.
    #[must_use]
    pub fn notes(&self) -> Vec<(String, String)> {
        let mut out = vec![
            ("hashsig.scheme".to_string(), "HSS/LMS".to_string()),
            ("hashsig.levels".to_string(), self.levels.to_string()),
            ("hashsig.lms".to_string(), self.lms_name.clone()),
            ("hashsig.lmots".to_string(), self.lmots_name.clone()),
            (
                "hashsig.hashFamily".to_string(),
                self.hash_family().to_string(),
            ),
        ];
        if let Some(h) = self.height() {
            out.push(("hashsig.topTreeHeight".to_string(), h.to_string()));
            if self.levels == 1 {
                // A single tree of height h signs at most 2^h messages.
                out.push((
                    "hashsig.maxSignatures".to_string(),
                    (1u64 << h.min(62)).to_string(),
                ));
            }
        }
        out
    }
}

/// The node size in bytes of an LMS parameter set, from its name.
fn lms_node_bytes(name: &str) -> Option<usize> {
    if name.contains("_M32_") {
        Some(32)
    } else if name.contains("_M24_") {
        Some(24)
    } else {
        None
    }
}

/// An HSS public key: `u32(L) || u32(LMS type) || u32(LM-OTS type) || I (16
/// bytes) || T[1] (m bytes)` (RFC 8554, sections 5.3 and 6.1).
///
/// Also accepts the key wrapped in an ASN.1 OCTET STRING, a form that older
/// software wrote into certificates.
#[must_use]
pub fn hss_public_key(bytes: &[u8]) -> Option<HssPublic> {
    if let Some(found) = hss_raw(bytes) {
        return Some(found);
    }
    let (tlv, rest) = ber::parse(bytes, 1)?;
    if rest.is_empty() && tlv.is(ber::tag::OCTET_STRING) && !tlv.constructed {
        return hss_raw(tlv.content);
    }
    None
}

fn hss_raw(bytes: &[u8]) -> Option<HssPublic> {
    let levels = be_u32(bytes)?;
    if !(1..=8).contains(&levels) {
        return None;
    }
    let lms_type = be_u32(bytes.get(4..)?)?;
    let lmots_type = be_u32(bytes.get(8..)?)?;
    let lms_name = iana::lms(lms_type)?;
    let lmots_name = iana::lmots(lmots_type)?;
    // The length must be exactly what the parameter set calls for: this is
    // what tells a key from twelve bytes that happen to fit.
    let want = 12 + 16 + lms_node_bytes(lms_name)?;
    if bytes.len() != want {
        return None;
    }
    Some(HssPublic {
        levels,
        lms_name: lms_name.to_string(),
        lmots_name: lmots_name.to_string(),
    })
}

/// The parameter set of an XMSS public key: `u32(identifier) || root ||
/// SEED` (RFC 8391, section 4.1.7).
#[must_use]
pub fn xmss_public_key(bytes: &[u8]) -> Option<&'static str> {
    let name = iana::xmss(be_u32(bytes)?)?;
    if bytes.len() == 4 + 2 * xmss_node_bytes(name)? {
        Some(name)
    } else {
        None
    }
}

/// The parameter set of an XMSS^MT public key (RFC 8391, section 4.2.3).
#[must_use]
pub fn xmssmt_public_key(bytes: &[u8]) -> Option<&'static str> {
    let name = iana::xmssmt(be_u32(bytes)?)?;
    if bytes.len() == 4 + 2 * xmss_node_bytes(name)? {
        Some(name)
    } else {
        None
    }
}

/// The node size in bytes of an XMSS parameter set, from the last number of
/// its name (`XMSS-SHA2_10_256` has 256-bit nodes).
fn xmss_node_bytes(name: &str) -> Option<usize> {
    let bits: usize = name.rsplit('_').next()?.parse().ok()?;
    match bits {
        192 => Some(24),
        256 => Some(32),
        512 => Some(64),
        _ => None,
    }
}

/// The hash family of an XMSS parameter set name.
#[must_use]
pub fn xmss_hash_family(name: &str) -> &'static str {
    let shake = name.contains("SHAKE");
    match (shake, name.rsplit('_').next()) {
        (false, Some("192")) => "SHA-256/192",
        (false, Some("512")) => "SHA-512",
        (false, _) => "SHA-256",
        (true, Some("192")) => "SHAKE256/192",
        (true, Some("512")) => "SHAKE256 (512-bit)",
        (true, _) => {
            if name.contains("SHAKE256") {
                "SHAKE256"
            } else {
                "SHAKE128"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hss(levels: u32, lms: u32, lmots: u32, node: usize) -> Vec<u8> {
        let mut key = Vec::new();
        key.extend_from_slice(&levels.to_be_bytes());
        key.extend_from_slice(&lms.to_be_bytes());
        key.extend_from_slice(&lmots.to_be_bytes());
        key.extend_from_slice(&[0x11; 16]);
        key.extend(std::iter::repeat_n(0x22, node));
        key
    }

    #[test]
    fn the_four_hash_families_are_told_apart() {
        let cases = [
            (0x06, 0x04, 32, "LMS_SHA256_M32_H10", "SHA-256"),
            (0x0b, 0x08, 24, "LMS_SHA256_M24_H10", "SHA-256/192"),
            (0x10, 0x0c, 32, "LMS_SHAKE_M32_H10", "SHAKE256"),
            (0x15, 0x10, 24, "LMS_SHAKE_M24_H10", "SHAKE256/192"),
        ];
        for (lms, lmots, node, name, family) in cases {
            let read = hss_public_key(&hss(1, lms, lmots, node)).unwrap();
            assert_eq!(read.lms_name, name);
            assert_eq!(read.hash_family(), family);
            assert_eq!(read.height(), Some(10));
            assert_eq!(read.levels, 1);
        }
    }

    #[test]
    fn notes_state_levels_parameters_and_capacity() {
        let read = hss_public_key(&hss(1, 0x05, 0x04, 32)).unwrap();
        let notes = read.notes();
        assert!(notes.contains(&("hashsig.lms".to_string(), "LMS_SHA256_M32_H5".to_string())));
        assert!(notes.contains(&(
            "hashsig.lmots".to_string(),
            "LMOTS_SHA256_N32_W8".to_string()
        )));
        assert!(notes.contains(&("hashsig.maxSignatures".to_string(), "32".to_string())));
        // With more than one level the capacity depends on the lower trees,
        // which the public key does not state: it is not given.
        let two = hss_public_key(&hss(2, 0x05, 0x04, 32)).unwrap();
        assert!(!two
            .notes()
            .iter()
            .any(|(n, _)| n == "hashsig.maxSignatures"));
    }

    #[test]
    fn a_key_of_the_wrong_length_or_with_unknown_typecodes_is_not_read() {
        // Node size does not match the parameter set.
        assert!(hss_public_key(&hss(1, 0x06, 0x04, 24)).is_none());
        // Unassigned typecodes.
        assert!(hss_public_key(&hss(1, 0x19, 0x04, 32)).is_none());
        assert!(hss_public_key(&hss(1, 0x06, 0x11, 32)).is_none());
        // Level count out of range.
        assert!(hss_public_key(&hss(0, 0x06, 0x04, 32)).is_none());
        assert!(hss_public_key(&hss(9, 0x06, 0x04, 32)).is_none());
        assert!(hss_public_key(&[]).is_none());
        assert!(hss_public_key(&[0, 0, 0, 1]).is_none());
    }

    #[test]
    fn a_key_wrapped_in_an_octet_string_is_read() {
        let raw = hss(1, 0x06, 0x04, 32);
        let mut wrapped = vec![0x04, u8::try_from(raw.len()).unwrap()];
        wrapped.extend_from_slice(&raw);
        assert_eq!(
            hss_public_key(&wrapped).unwrap().lms_name,
            "LMS_SHA256_M32_H10"
        );
    }

    #[test]
    fn xmss_parameter_sets() {
        let mut key = vec![0, 0, 0, 1];
        key.extend(std::iter::repeat_n(0x33, 64));
        assert_eq!(xmss_public_key(&key), Some("XMSS-SHA2_10_256"));
        assert_eq!(xmss_hash_family("XMSS-SHA2_10_256"), "SHA-256");
        assert_eq!(xmss_hash_family("XMSS-SHA2_10_192"), "SHA-256/192");
        assert_eq!(xmss_hash_family("XMSS-SHAKE256_10_256"), "SHAKE256");
        assert_eq!(xmss_hash_family("XMSS-SHAKE256_10_192"), "SHAKE256/192");
        // Wrong length for the parameter set.
        key.pop();
        assert_eq!(xmss_public_key(&key), None);
        let mut mt = vec![0, 0, 0, 1];
        mt.extend(std::iter::repeat_n(0x33, 64));
        assert!(xmssmt_public_key(&mt).is_some_and(|n| n.starts_with("XMSSMT-SHA2_20/2")));
    }
}
