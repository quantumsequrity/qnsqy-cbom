//! Time service authentication files. Only the algorithm column is inspected.
use super::{lines, network, AlgorithmSpec, Family, Found, ProtocolType, Setting};
use crate::model::HashAlg;

/// The algorithm that a type of key names.
fn algorithm(name: &str) -> Option<AlgorithmSpec> {
    match name.to_ascii_lowercase().as_str() {
        // chrony names the cipher alone, and makes a CMAC with it
        // (chrony.conf(5), `keyfile`).
        "aes-128-cmac" | "aes128cmac" | "aes128" => {
            Some(AlgorithmSpec::new(Family::Cmac).set("AES").bits(128))
        }
        "aes-256-cmac" | "aes256cmac" | "aes256" => {
            Some(AlgorithmSpec::new(Family::Cmac).set("AES").bits(256))
        }
        // The one-letter types of xntpd (ntp.keys of IBM AIX).
        "m" => Some(HashAlg::Md5.spec()),
        // More hash functions of chrony (chrony.conf(5), `keyfile`).
        "sha3-224" => Some(HashAlg::Sha3_224.spec()),
        "sha3-256" => Some(HashAlg::Sha3_256.spec()),
        "sha3-384" => Some(HashAlg::Sha3_384.spec()),
        "sha3-512" => Some(HashAlg::Sha3_512.spec()),
        "whirlpool" => Some(HashAlg::Whirlpool.spec()),
        "tiger" => Some(AlgorithmSpec::unknown("Tiger")),
        token => network::digest(token).map(|h| h.spec()),
    }
}

pub(super) fn read(data: &str, rel: &str, out: &mut Found) {
    let of_chrony = rel.ends_with("chrony.keys");
    for (line, raw) in lines(data) {
        // chrony has four signs for a comment (`CPS_NormalizeLine`).
        if of_chrony && raw.starts_with(['!', ';', '#', '%']) {
            continue;
        }
        // It takes them at the start of a line only.
        let text = if of_chrony {
            raw
        } else {
            raw.split('#').next().unwrap_or_default()
        };
        let mut fields = text.split_ascii_whitespace();
        let Some(id) = fields.next() else {
            continue;
        };
        if !id.bytes().all(|b| b.is_ascii_digit()) || !id.parse::<u32>().is_ok_and(|n| n > 0) {
            out.partly_read = true;
            continue;
        }
        let name = match (fields.next(), fields.next()) {
            // "Require two or three words" (`CPS_ParseKey` of chrony): a line
            // with more is refused, and its key is none.
            (Some(_), Some(_)) if of_chrony && fields.next().is_some() => {
                out.partly_read = true;
                continue;
            }
            (Some(name), Some(_)) => name,
            // "Each line consists of an ID, optional type, and key", and "the
            // default type is MD5" (chrony.conf(5), `keyfile`). Where the name
            // of a type stands alone, the key was cut off.
            (Some(key), None) if of_chrony && algorithm(key).is_none() => "MD5",
            _ => {
                out.partly_read = true;
                continue;
            }
        };
        let mut s = Setting::new("NTP authentication settings", ProtocolType::Other, line);
        if let Some(spec) = algorithm(name) {
            s.algorithm(line, "authentication", spec);
        } else {
            s.unknown("ntp.algorithm.notRecognised");
        }
        s.emit(rel, out);
    }
}
