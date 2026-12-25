//! SSH algorithm names and what each one is.
//!
//! The names are those of the IANA "Secure Shell (SSH) Protocol Parameters"
//! registry and of OpenSSH (`ssh -Q kex`, `ssh -Q cipher`, `ssh -Q mac`,
//! `ssh -Q key`). A name this file does not know is reported as unknown by
//! the reader, never guessed.

use super::modp;
use super::oids::{self, Meaning};
use super::strength;
use crate::model::{AlgorithmSpec, Curve, Family, HashAlg, Mode, RsaScheme};

/// A name without the `@domain` suffix of a private-use algorithm.
fn base(name: &str) -> &str {
    name.split('@').next().unwrap_or(name)
}

/// Whether a cipher of SSH protects its data against changes itself. The MAC
/// that the two sides agree on is not used with it (RFC 5647, section 5.1,
/// and `PROTOCOL.chacha20poly1305` of OpenSSH).
#[must_use]
pub fn protects_itself(name: &str) -> bool {
    cipher(name).is_some_and(|spec| spec.mode == Some(Mode::Gcm) || spec.family == Family::ChaCha20)
}

/// The cipher an SSH encryption algorithm name stands for.
#[must_use]
pub fn cipher(name: &str) -> Option<AlgorithmSpec> {
    let aes = |bits, mode| AlgorithmSpec::new(Family::Aes).bits(bits).mode(mode);
    Some(match base(name) {
        "aes128-ctr" => aes(128, Mode::Ctr),
        "aes192-ctr" => aes(192, Mode::Ctr),
        "aes256-ctr" => aes(256, Mode::Ctr),
        "aes128-cbc" => aes(128, Mode::Cbc),
        "aes192-cbc" => aes(192, Mode::Cbc),
        "aes256-cbc" | "rijndael-cbc" => aes(256, Mode::Cbc),
        "aes128-gcm" | "AEAD_AES_128_GCM" => aes(128, Mode::Gcm),
        "aes256-gcm" | "AEAD_AES_256_GCM" => aes(256, Mode::Gcm),
        "chacha20-poly1305" => AlgorithmSpec::new(Family::ChaCha20).set("ChaCha20-Poly1305"),
        "3des-cbc" => AlgorithmSpec::new(Family::TripleDes)
            .bits(168)
            .mode(Mode::Cbc),
        "des-cbc" => AlgorithmSpec::new(Family::Des).mode(Mode::Cbc),
        "blowfish-cbc" => AlgorithmSpec::new(Family::Blowfish).mode(Mode::Cbc),
        "cast128-cbc" => AlgorithmSpec::new(Family::Cast5).bits(128).mode(Mode::Cbc),
        "idea-cbc" => AlgorithmSpec::new(Family::Idea).mode(Mode::Cbc),
        "arcfour" | "arcfour128" => AlgorithmSpec::new(Family::Rc4).bits(128),
        "arcfour256" => AlgorithmSpec::new(Family::Rc4).bits(256),
        "twofish-cbc" | "twofish256-cbc" => AlgorithmSpec::new(Family::Twofish)
            .bits(256)
            .mode(Mode::Cbc),
        "twofish192-cbc" => AlgorithmSpec::new(Family::Twofish)
            .bits(192)
            .mode(Mode::Cbc),
        "twofish128-cbc" => AlgorithmSpec::new(Family::Twofish)
            .bits(128)
            .mode(Mode::Cbc),
        "serpent256-cbc" => AlgorithmSpec::new(Family::Serpent)
            .bits(256)
            .mode(Mode::Cbc),
        "serpent192-cbc" => AlgorithmSpec::new(Family::Serpent)
            .bits(192)
            .mode(Mode::Cbc),
        "serpent128-cbc" => AlgorithmSpec::new(Family::Serpent)
            .bits(128)
            .mode(Mode::Cbc),
        "camellia128-cbc" => AlgorithmSpec::new(Family::Camellia)
            .bits(128)
            .mode(Mode::Cbc),
        "camellia192-cbc" => AlgorithmSpec::new(Family::Camellia)
            .bits(192)
            .mode(Mode::Cbc),
        "camellia256-cbc" => AlgorithmSpec::new(Family::Camellia)
            .bits(256)
            .mode(Mode::Cbc),
        "camellia128-ctr" => AlgorithmSpec::new(Family::Camellia)
            .bits(128)
            .mode(Mode::Ctr),
        "camellia192-ctr" => AlgorithmSpec::new(Family::Camellia)
            .bits(192)
            .mode(Mode::Ctr),
        "camellia256-ctr" => AlgorithmSpec::new(Family::Camellia)
            .bits(256)
            .mode(Mode::Ctr),
        _ => return None,
    })
}

/// The MAC an SSH MAC algorithm name stands for.
#[must_use]
pub fn mac(name: &str) -> Option<AlgorithmSpec> {
    let stem = base(name);
    let stem = stem.strip_suffix("-etm").unwrap_or(stem);
    let hmac = |digest| AlgorithmSpec::new(Family::Hmac).with_digest(digest);
    // The number at the end is the length of the tag. RFC 4253, section 6.4:
    // "hmac-sha1-96 ... first 96 bits of HMAC-SHA1 (digest length = 12, key
    // length = 20)". RFC 4418, section 1: UMAC with a tag of 64 or 128 bits.
    Some(match stem {
        "hmac-sha1" => hmac(HashAlg::Sha1),
        "hmac-sha1-96" => hmac(HashAlg::Sha1).tag(96),
        "hmac-sha2-256" => hmac(HashAlg::Sha256),
        "hmac-sha2-512" => hmac(HashAlg::Sha512),
        "hmac-sha2-256-96" => hmac(HashAlg::Sha256).tag(96),
        "hmac-sha2-512-96" => hmac(HashAlg::Sha512).tag(96),
        "hmac-md5" => hmac(HashAlg::Md5),
        "hmac-md5-96" => hmac(HashAlg::Md5).tag(96),
        "hmac-ripemd160" => hmac(HashAlg::Ripemd160),
        "umac-64" => AlgorithmSpec::new(Family::Umac).tag(64),
        "umac-128" => AlgorithmSpec::new(Family::Umac).tag(128),
        "AEAD_AES_128_GCM" => AlgorithmSpec::new(Family::Aes).bits(128).mode(Mode::Gcm),
        "AEAD_AES_256_GCM" => AlgorithmSpec::new(Family::Aes).bits(256).mode(Mode::Gcm),
        _ => return None,
    })
}

/// The fixed Diffie-Hellman group of SSH (RFC 4253, RFC 8268).
fn dh_group(group: &str) -> Option<&'static str> {
    Some(match group {
        "group1" => "modp1024",
        "group14" => "modp2048",
        "group15" => "modp3072",
        "group16" => "modp4096",
        "group17" => "modp6144",
        "group18" => "modp8192",
        _ => return None,
    })
}

fn nist_curve(name: &str) -> Option<Curve> {
    Some(match name {
        "nistp256" => Curve::P256,
        "nistp384" => Curve::P384,
        "nistp521" => Curve::P521,
        _ => return None,
    })
}

/// An algorithm on the curve that ends a name of SSH (RFC 5656): a required
/// curve by its name (`nistp256`), any other by its object identifier. The
/// registry writes a family of such names with a star, which is no curve.
/// `None` for a curve that no table holds.
fn on_curve(spec: AlgorithmSpec, curve: &str) -> Option<AlgorithmSpec> {
    if curve == "*" {
        return Some(spec);
    }
    if let Some(curve) = nist_curve(curve) {
        return Some(spec.on(curve));
    }
    match oids::lookup(curve)?.1 {
        Meaning::Curve(Curve::Ed25519 | Curve::Ed448 | Curve::Curve25519 | Curve::Curve448) => None,
        Meaning::Curve(curve) => Some(spec.on(curve)),
        Meaning::CurveNamed(name) => Some(spec.set(name)),
        _ => None,
    }
}

/// ECDSA on the curve that ends a key type of SSH. RFC 5656, section 6.2.1,
/// takes the hash from the size of the curve: SHA-256 up to 256 bits,
/// SHA-384 up to 384 bits, SHA-512 above.
fn ecdsa_key(curve: &str) -> Option<AlgorithmSpec> {
    let mut spec = on_curve(AlgorithmSpec::new(Family::Ecdsa), curve)?;
    let named = spec.parameter_set.as_deref();
    let bits = spec
        .curve
        .map(Curve::field_bits)
        .or_else(|| named.and_then(strength::named_curve_bits));
    spec.digest = bits.map(|bits| match bits {
        0..=256 => HashAlg::Sha256,
        257..=384 => HashAlg::Sha384,
        _ => HashAlg::Sha512,
    });
    Some(spec)
}

/// The key in the certificate of a key type of RFC 6187, by what stands
/// behind `x509v3-`. It signs, as the key type of the same name without a
/// certificate does. `rsa2048-sha256` is a signature too: RSA with the
/// padding of PKCS #1 version 1.5 over SHA-256, with a modulus of at least
/// 2048 bits. The key exchange of RFC 4432 that has these letters for its
/// whole name is another thing ([`kex`]). The keys for ECMQV agree on a
/// secret and sign nothing.
fn key_in_a_certificate(key: &str) -> Option<AlgorithmSpec> {
    if let Some(curve) = key.strip_prefix("ecmqv-sha2-") {
        return if curve == "*" {
            kex("ecmqv-sha2")
        } else {
            on_curve(AlgorithmSpec::new(Family::Ecdh), curve)
        };
    }
    if let Some(curve) = key.strip_prefix("ecdsa-sha2-") {
        return ecdsa_key(curve);
    }
    match key {
        "ssh-rsa" | "ssh-dss" => key_algorithm(key),
        "rsa2048-sha256" => key_algorithm("rsa-sha2-256").map(|spec| spec.bits(2048)),
        _ => None,
    }
}

fn hybrid(label: &str) -> AlgorithmSpec {
    let mut spec = AlgorithmSpec::new(Family::Hybrid);
    spec.label = Some(label.to_string());
    spec
}

/// What a name of Diffie-Hellman or of GSS-API says: what the secret is agreed
/// on with (`group14`, `group-exchange`, `gex`, `nistp256`) and the hash. The
/// whole name counts: `diffie-hellman-group14-sha1-foo` is no method.
///
/// The form is `diffie-hellman-GROUP-HASH` (RFC 4253, RFC 4419, RFC 8268;
/// servers have more pairs of the two than the registry has), and
/// `gss-GROUP-HASH-MECHANISM` (RFC 4462, RFC 8732).
fn group_and_hash(stem: &str) -> Option<(&str, &str)> {
    let (group, hash) = if let Some(rest) = stem.strip_prefix("diffie-hellman-") {
        rest.rsplit_once('-')?
    } else {
        let (method, mechanism) = stem.strip_prefix("gss-")?.rsplit_once('-')?;
        if !(mechanism.is_empty() || mechanism == "*" || is_md5_in_base64(mechanism)) {
            return None;
        }
        method.rsplit_once('-')?
    };
    matches!(hash, "sha1" | "sha224" | "sha256" | "sha384" | "sha512").then_some((group, hash))
}

/// Whether a text has the form of an MD5 hash in base64, as it stands at the
/// end of the GSS-API methods ("the base64 encoding of the MD5 hash of the
/// ASN.1 DER encoding of the corresponding GSS-API mechanism's OID", RFC
/// 8732). OpenSSH leaves it out in its settings (`gss-gex-sha1-`), the
/// registry has a star.
fn is_md5_in_base64(text: &str) -> bool {
    text.strip_suffix("==").is_some_and(|text| {
        text.len() == 22
            && text
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/')
    })
}

/// Whether the end of an `ecdh-sha2-` name has the form of a curve: a name
/// (`nistk283`, `brainpoolp256r1`, `curve25519`), an object identifier (RFC
/// 5656, section 10.1), or the MD5 hash of one in base64, as some servers
/// send it.
fn has_the_form_of_a_curve(end: &str) -> bool {
    let size = |rest: &str| rest.len() == 3 && rest.bytes().all(|c| c.is_ascii_digit());
    let nist = ["nistp", "nistk", "nistb", "nistt"]
        .iter()
        .any(|kind| end.strip_prefix(kind).is_some_and(size));
    let brainpool = end
        .strip_prefix("brainpoolp")
        .and_then(|rest| rest.strip_suffix("r1").or_else(|| rest.strip_suffix("t1")))
        .is_some_and(size);
    let arcs = || end.split('.');
    let identifier = arcs().count() > 2
        && arcs().all(|arc| !arc.is_empty() && arc.bytes().all(|c| c.is_ascii_digit()));
    nist || brainpool || identifier || end == "curve25519" || is_md5_in_base64(end)
}

/// SHA-1, where the name of a key exchange method says that it hashes with it:
/// `diffie-hellman-group14-sha1`, `gss-gex-sha1-...`. The hash goes into the
/// keys of the connection and under the signature of the server (RFC 4253,
/// sections 7.2 and 8), and RFC 9142 keeps such methods for old devices alone.
/// `None` for a name that is no method. For RSA the hash is a part of the
/// entry already.
#[must_use]
pub fn kex_with_sha1(name: &str) -> Option<AlgorithmSpec> {
    let (_, hash) = group_and_hash(base(name))?;
    (hash == "sha1" && kex(name).is_some()).then(|| HashAlg::Sha1.spec())
}

/// The key exchange an SSH key exchange method name stands for. `None` for
/// names that are not algorithms (`ext-info-c`, `kex-strict-s-v00`) and for
/// names this file does not know.
#[must_use]
pub fn kex(name: &str) -> Option<AlgorithmSpec> {
    let stem = base(name);
    // The group is negotiated: its size is not in the name.
    let negotiated = || {
        AlgorithmSpec::new(Family::Dh)
            .set("group-exchange")
            .ephemeral()
    };
    if stem.starts_with("diffie-hellman-") {
        return match group_and_hash(stem)?.0 {
            "group-exchange" => Some(negotiated()),
            group => modp::group(dh_group(group)?).map(AlgorithmSpec::ephemeral),
        };
    }
    if let Some(rest) = stem.strip_prefix("ecdh-sha2-") {
        return Some(match nist_curve(rest) {
            Some(curve) => AlgorithmSpec::new(Family::Ecdh).on(curve).ephemeral(),
            // The registry has the family of names as `ecdh-sha2-*`: the
            // star is no curve.
            None if rest == "*" => AlgorithmSpec::new(Family::Ecdh).ephemeral(),
            None if has_the_form_of_a_curve(rest) => AlgorithmSpec::new(Family::Ecdh)
                .set(rest.to_string())
                .ephemeral(),
            None => return None,
        });
    }
    Some(match stem {
        "curve25519-sha256" => AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519),
        "curve448-sha512" => AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448),
        "sntrup761x25519-sha512"
        | "mlkem768x25519-sha256"
        | "mlkem768nistp256-sha256"
        | "mlkem1024nistp384-sha384" => hybrid(stem),
        "mlkem512-sha256" => AlgorithmSpec::new(Family::MlKem).set("ML-KEM-512"),
        "mlkem768-sha256" => AlgorithmSpec::new(Family::MlKem).set("ML-KEM-768"),
        "mlkem1024-sha384" => AlgorithmSpec::new(Family::MlKem).set("ML-KEM-1024"),
        // RFC 4432, section 4: the secret is encrypted with RSAES-OAEP, with
        // the hash of the method (sections 5 and 6). The number in the name
        // is the smallest modulus the method allows.
        "rsa1024-sha1" => AlgorithmSpec::new(Family::Rsa)
            .bits(1024)
            .scheme(RsaScheme::Oaep)
            .with_digest(HashAlg::Sha1),
        "rsa2048-sha256" => AlgorithmSpec::new(Family::Rsa)
            .bits(2048)
            .scheme(RsaScheme::Oaep)
            .with_digest(HashAlg::Sha256),
        "ecmqv-sha2" => AlgorithmSpec::new(Family::Ecdh).set("ECMQV"),
        _ => {
            // GSS-API methods name a group or curve after "gss-".
            let (part, _) = group_and_hash(stem).filter(|_| stem.starts_with("gss-"))?;
            if let Some(group) = dh_group(part).and_then(modp::group) {
                group.ephemeral()
            } else if part == "gex" {
                negotiated()
            } else if let Some(curve) = nist_curve(part) {
                AlgorithmSpec::new(Family::Ecdh).on(curve).ephemeral()
            } else if part == "curve25519" {
                AlgorithmSpec::new(Family::Xdh).on(Curve::Curve25519)
            } else if part == "curve448" {
                AlgorithmSpec::new(Family::Xdh).on(Curve::Curve448)
            } else {
                return None;
            }
        }
    })
}

/// Whether a key exchange name is a marker and not an algorithm: `ext-info-c`
/// and `ext-info-s` (RFC 8308), `kex-strict-c-v00` and `kex-strict-s-v00`
/// (`PROTOCOL` of OpenSSH), also with another number or none.
#[must_use]
pub fn is_kex_marker(name: &str) -> bool {
    let stem = base(name);
    if let Some(side) = stem.strip_prefix("ext-info-") {
        return matches!(side, "c" | "s");
    }
    let Some(rest) = stem.strip_prefix("kex-strict-") else {
        return false;
    };
    let (side, version) = rest.split_once("-v").unwrap_or((rest, "0"));
    matches!(side, "c" | "s") && !version.is_empty() && version.bytes().all(|c| c.is_ascii_digit())
}

/// The key types of OpenSSH that hold two keys, whose certificates have a
/// name without a version.
const TWO_KEYS: [&str; 2] = ["ssh-mldsa44-ed25519", "ssh-mldsa87-p384"];

/// The key type of the key in an SSH certificate, by the type name of the
/// certificate without its `@domain`: `ssh-ed25519` for
/// `ssh-ed25519-cert-v01`. `None` when the name is not that of a certificate.
///
/// The certificates of the keys that hold two keys have no version in their
/// name: `ssh-mldsa44-ed25519-cert` and `ssh-mldsa87-p384-cert`
/// (`sshkey_mldsa44_ed25519_cert_impl` in ssh-mldsa-eddsa.c and
/// `sshkey_mldsa87_p384_cert_impl` in ssh-mldsa-ecdsa.c of OpenSSH, December
/// 2026). For any other type such a name is not known, and it stays so.
#[must_use]
pub fn certified_type(stem: &str) -> Option<&str> {
    stem.strip_suffix("-cert-v01").or_else(|| {
        stem.strip_suffix("-cert")
            .filter(|key| TWO_KEYS.contains(key))
    })
}

/// The signature algorithm an SSH public key algorithm name stands for (a
/// host key algorithm, a `PubkeyAcceptedAlgorithms` entry, or the type of a
/// key). The size of an RSA or DSA key is in the key, not in the name.
#[must_use]
pub fn key_algorithm(name: &str) -> Option<AlgorithmSpec> {
    let stem = base(name);
    if let Some(key) = stem.strip_prefix("x509v3-") {
        return key_in_a_certificate(key);
    }
    let stem = certified_type(stem).unwrap_or(stem);
    let stem = stem.strip_prefix("sk-").unwrap_or(stem);
    let rsa = |digest| {
        AlgorithmSpec::new(Family::Rsa)
            .scheme(RsaScheme::Pkcs1v15Signature)
            .with_digest(digest)
    };
    Some(match stem {
        "ssh-mldsa-44" => AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-44"),
        "ssh-mldsa-65" => AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-65"),
        "ssh-mldsa-87" => AlgorithmSpec::new(Family::MlDsa).set("ML-DSA-87"),
        "ssh-mldsa44-ed25519" | "ssh-mldsa87-p384" => hybrid(stem),
        "ssh-rsa" => rsa(HashAlg::Sha1),
        "rsa-sha2-256" => rsa(HashAlg::Sha256),
        "rsa-sha2-512" => rsa(HashAlg::Sha512),
        "ssh-dss" => AlgorithmSpec::new(Family::Dsa).with_digest(HashAlg::Sha1),
        "ssh-ed25519" => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed25519),
        "ssh-ed448" => AlgorithmSpec::new(Family::EdDsa).on(Curve::Ed448),
        _ => return ecdsa_key(stem.strip_prefix("ecdsa-sha2-")?),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::iana;
    use crate::model::Class;

    #[test]
    fn ciphers() {
        assert_eq!(cipher("aes256-ctr").unwrap().name(), "AES-256-CTR");
        assert_eq!(
            cipher("aes256-gcm@openssh.com").unwrap().name(),
            "AES-256-GCM"
        );
        assert_eq!(
            cipher("chacha20-poly1305@openssh.com").unwrap().name(),
            "ChaCha20-Poly1305"
        );
        assert_eq!(cipher("3des-cbc").unwrap().name(), "3DES-168-CBC");
        assert_eq!(cipher("arcfour").unwrap().name(), "RC4-128");
        assert!(cipher("none").is_none());
        assert!(cipher("made-up").is_none());
    }

    #[test]
    fn macs() {
        assert_eq!(mac("hmac-sha2-256").unwrap().name(), "HMAC-SHA-256");
        assert_eq!(
            mac("hmac-sha2-512-etm@openssh.com").unwrap().name(),
            "HMAC-SHA-512"
        );
        assert_eq!(mac("hmac-sha1-96").unwrap().name(), "HMAC-SHA-1-96");
        assert_eq!(mac("hmac-md5").unwrap().name(), "HMAC-MD5");
        assert_eq!(mac("umac-128-etm@openssh.com").unwrap().name(), "UMAC-128");
        assert!(mac("made-up").is_none());
    }

    #[test]
    fn the_number_of_a_mac_is_the_length_of_its_tag_and_says_nothing_of_the_key() {
        // RFC 4253, section 6.4: "hmac-sha1-96 ... first 96 bits of HMAC-SHA1
        // (digest length = 12, key length = 20)".
        for (name, tag) in [
            ("hmac-sha1-96", 96),
            ("hmac-sha1-96-etm@openssh.com", 96),
            ("hmac-md5-96", 96),
            ("hmac-sha2-256-96", 96),
            ("hmac-sha2-512-96", 96),
            ("umac-64@openssh.com", 64),
            ("umac-128-etm@openssh.com", 128),
        ] {
            let read = mac(name).unwrap();
            assert_eq!((read.tag_bits, read.key_bits), (Some(tag), None), "{name}");
        }
        for name in ["hmac-sha1", "hmac-sha2-256", "hmac-md5"] {
            let read = mac(name).unwrap();
            assert_eq!((read.tag_bits, read.key_bits), (None, None), "{name}");
        }
    }

    #[test]
    fn key_exchange() {
        assert_eq!(
            kex("diffie-hellman-group1-sha1").unwrap().name(),
            "FFDHE-modp1024"
        );
        assert_eq!(
            kex("diffie-hellman-group14-sha256").unwrap().name(),
            "FFDHE-modp2048"
        );
        assert_eq!(
            kex("diffie-hellman-group16-sha512").unwrap().name(),
            "FFDHE-modp4096"
        );
        assert_eq!(
            kex("diffie-hellman-group-exchange-sha256").unwrap().name(),
            "FFDHE-group-exchange"
        );
        assert_eq!(kex("ecdh-sha2-nistp384").unwrap().name(), "ECDHE-P-384");
        assert_eq!(kex("ecdh-sha2-*").unwrap().name(), "ECDHE");
        assert_eq!(
            kex("ecdh-sha2-1.3.132.0.10").unwrap().name(),
            "ECDHE-1.3.132.0.10"
        );
        assert_eq!(kex("curve25519-sha256").unwrap().name(), "x25519");
        assert_eq!(
            kex("curve25519-sha256@libssh.org").unwrap().name(),
            "x25519"
        );
        let pq = kex("mlkem768x25519-sha256").unwrap();
        assert_eq!(pq.class(), Class::Hybrid);
        assert_eq!(pq.name(), "mlkem768x25519-sha256");
        assert_eq!(
            kex("sntrup761x25519-sha512@openssh.com").unwrap().class(),
            Class::Hybrid
        );
        assert_eq!(kex("mlkem768-sha256").unwrap().name(), "ML-KEM-768");
        assert!(kex("ext-info-c").is_none());
        assert!(is_kex_marker("ext-info-c"));
        assert!(is_kex_marker("kex-strict-s-v00@openssh.com"));
    }

    /// RFC 4251, section 6: a method has one exact name.
    #[test]
    fn a_name_that_only_begins_like_a_key_exchange_is_none() {
        for name in [
            "diffie-hellman-group14-sha1-foo",
            "diffie-hellman-group14-sha1-",
            "diffie-hellman-group14-sha",
            "diffie-hellman-group14-",
            "diffie-hellman-group14",
            "diffie-hellman-group14x-sha1",
            "diffie-hellman-group2-sha1",
            "diffie-hellman-group14-md5",
            "diffie-hellman-group-exchange-",
            "diffie-hellman-group-exchange-foo",
            "diffie-hellman-group-exchange-sha1-foo",
            "DIFFIE-HELLMAN-GROUP14-SHA1",
            "ecdh-sha2-",
            "ecdh-sha2-foo",
            "ecdh-sha2-nistp256-foo",
            "ecdh-sha2-nistp2567",
            "ecdh-sha2-nistk28",
            "ecdh-sha2-brainpoolp256",
            "ecdh-sha2-1.3.",
            "ecdh-sha2-*x",
            "gss-group14-sha1",
            "gss-group14-sha1-foo",
            "gss-group14-foo-*",
            "gss-group14-*",
            "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g",
            "gss-foo-sha1-*",
            "gss-",
            "foo-sha1",
        ] {
            assert_eq!(kex(name), None, "{name}");
            assert_eq!(kex_with_sha1(name), None, "{name}");
        }
        for name in [
            "ext-info-foo",
            "ext-info-",
            "kex-strict-x-v00@openssh.com",
            "kex-strict-s-v",
            "kex-strict-s-foo",
        ] {
            assert!(!is_kex_marker(name), "{name}");
        }
        for name in ["ext-info-s", "kex-strict-c", "kex-strict-c-v01@openssh.com"] {
            assert!(is_kex_marker(name), "{name}");
        }
        assert_eq!(mac("hmac-sha1-etm-etm@openssh.com"), None);
    }

    /// Names that servers send, beside those of the registry.
    #[test]
    fn a_whole_name_of_a_key_exchange_is_known_with_its_hash() {
        for (name, read, sha1) in [
            ("diffie-hellman-group14-sha1", "FFDHE-modp2048", true),
            ("diffie-hellman-group1-sha256", "FFDHE-modp1024", false),
            (
                "diffie-hellman-group14-sha224@ssh.com",
                "FFDHE-modp2048",
                false,
            ),
            (
                "diffie-hellman-group15-sha384@ssh.com",
                "FFDHE-modp3072",
                false,
            ),
            (
                "diffie-hellman-group-exchange-sha1",
                "FFDHE-group-exchange",
                true,
            ),
            (
                "diffie-hellman-group-exchange-sha512@ssh.com",
                "FFDHE-group-exchange",
                false,
            ),
            ("gss-gex-sha1-", "FFDHE-group-exchange", true),
            (
                "gss-gex-sha1-toWM5Slw5Ew8Mqkay+al2g==",
                "FFDHE-group-exchange",
                true,
            ),
            ("gss-group14-sha1-*", "FFDHE-modp2048", true),
            (
                "gss-group16-sha512-toWM5Slw5Ew8Mqkay+al2g==",
                "FFDHE-modp4096",
                false,
            ),
            ("gss-nistp256-sha256-", "ECDHE-P-256", false),
            ("gss-curve25519-sha256-*", "x25519", false),
            ("ecdh-sha2-nistk283", "ECDHE-nistk283", false),
            (
                "ecdh-sha2-brainpoolp256r1@genua.de",
                "ECDHE-brainpoolp256r1",
                false,
            ),
            (
                "ecdh-sha2-qCbG5Cn/jjsZ7nBeR7EnOA==",
                "ECDHE-qCbG5Cn/jjsZ7nBeR7EnOA==",
                false,
            ),
        ] {
            let spec = kex(name).map(|spec| spec.name());
            assert_eq!(spec.as_deref(), Some(read), "{name}");
            assert_eq!(kex_with_sha1(name).is_some(), sha1, "{name}");
        }
    }

    #[test]
    fn registered_ml_dsa_keys_are_identified() {
        let mut count = 0;
        for name in iana::ssh_public_key_names().filter(|n| n.starts_with("ssh-mldsa")) {
            let spec = key_algorithm(name).unwrap_or_else(|| panic!("{name}"));
            assert_eq!(
                spec.family,
                if name.starts_with("ssh-mldsa-") {
                    Family::MlDsa
                } else {
                    Family::Hybrid
                }
            );
            count += 1;
        }
        assert!(count >= 5);
    }

    #[test]
    fn key_algorithms() {
        assert_eq!(
            key_algorithm("ssh-rsa").unwrap().name(),
            "RSA-PKCS1-1.5-SHA-1"
        );
        assert_eq!(
            key_algorithm("rsa-sha2-512").unwrap().name(),
            "RSA-PKCS1-1.5-SHA-512"
        );
        assert_eq!(key_algorithm("ssh-ed25519").unwrap().name(), "Ed25519");
        assert_eq!(
            key_algorithm("ecdsa-sha2-nistp256").unwrap().name(),
            "ECDSA-P-256-SHA-256"
        );
        assert_eq!(
            key_algorithm("sk-ssh-ed25519@openssh.com").unwrap().name(),
            "Ed25519"
        );
        assert_eq!(
            key_algorithm("ssh-ed25519-cert-v01@openssh.com")
                .unwrap()
                .name(),
            "Ed25519"
        );
        assert!(key_algorithm("ssh-unknown").is_none());
    }

    #[test]
    fn the_certificate_of_a_key_that_holds_two_keys_is_the_algorithm_of_that_key() {
        for key in TWO_KEYS {
            let own = key_algorithm(key).unwrap();
            for name in [format!("{key}-cert"), format!("{key}-cert@openssh.com")] {
                assert_eq!(key_algorithm(&name).as_ref(), Some(&own), "{name}");
            }
            assert_eq!(certified_type(key), None);
        }
        // A name that no program has is not guessed.
        for name in [
            "ssh-ed25519-cert",
            "ssh-rsa-cert",
            "ssh-mldsa-44-cert",
            "ssh-mldsa44-ed25519-cert-x",
            "ssh-mldsa65-ed25519-cert",
            "-cert",
        ] {
            assert_eq!(key_algorithm(name), None, "{name}");
        }
    }

    #[test]
    fn a_key_type_with_an_x509_certificate_is_the_algorithm_of_its_key() {
        for (name, read) in [
            ("x509v3-ssh-rsa", "RSA-PKCS1-1.5-SHA-1"),
            ("x509v3-ssh-dss", "DSA-SHA-1"),
            ("x509v3-rsa2048-sha256", "RSA-PKCS1-1.5-SHA-256-2048"),
            ("x509v3-ecdsa-sha2-nistp256", "ECDSA-P-256-SHA-256"),
            ("x509v3-ecdsa-sha2-nistp384", "ECDSA-P-384-SHA-384"),
            ("x509v3-ecdsa-sha2-nistp521", "ECDSA-P-521-SHA-512"),
            // A curve that is named by its identifier (RFC 5656).
            ("x509v3-ecdsa-sha2-1.3.132.0.26", "ECDSA-sect233k1-SHA-256"),
            ("x509v3-ecdsa-sha2-1.3.132.0.38", "ECDSA-sect571k1-SHA-512"),
            ("ecdsa-sha2-1.2.840.10045.3.1.1", "ECDSA-P-192-SHA-256"),
            // The registry writes the family of names with a star.
            ("x509v3-ecdsa-sha2-*", "ECDSA"),
            ("ecdsa-sha2-*", "ECDSA"),
            ("x509v3-ecmqv-sha2-*", "ECDH-ECMQV"),
            ("x509v3-ecmqv-sha2-nistp256", "ECDH-P-256"),
            ("x509v3-ecmqv-sha2-1.3.132.0.26", "ECDH-sect233k1"),
        ] {
            let spec = key_algorithm(name);
            assert_eq!(
                spec.as_ref().map(AlgorithmSpec::name).as_deref(),
                Some(read),
                "{name}"
            );
            assert_eq!(
                spec.map(|spec| spec.class()),
                Some(Class::ClassicalPublicKey),
                "{name}"
            );
        }
        // No name of the registry, and a curve that no table holds.
        for name in [
            "x509v3-",
            "x509v3-foo",
            "x509v3-ssh-ed25519-foo",
            "x509v3-rsa-sha2-256",
            "x509v3-ecdsa-sha2-",
            "x509v3-ecdsa-sha2-foo",
            "x509v3-ecdsa-sha2-9.9.9",
            "x509v3-ecdsa-sha2-1.2.840.113549.1.1.1",
            "x509v3-ecmqv-sha2-foo",
            "ecdsa-sha2-foo",
        ] {
            assert_eq!(key_algorithm(name), None, "{name}");
        }
    }

    #[test]
    fn every_registered_key_type_is_known_or_says_how_and_not_what() {
        for name in iana::ssh_public_key_names() {
            // The type of a key in the form of SPKI or OpenPGP, and "null",
            // name a form: `sign-rsa` there leaves the hash to the key.
            if name.starts_with("spki-") || name.starts_with("pgp-") || name == "null" {
                continue;
            }
            assert!(
                key_algorithm(name).is_some(),
                "registered key type {name} is not classified"
            );
        }
    }

    #[test]
    fn every_registered_key_exchange_method_is_known_or_a_marker() {
        // Names with a "*" are families in the registry; "gss-" is a
        // reserved prefix.
        for name in iana::ssh_kex_names() {
            if name.ends_with('*') || name == "gss-" || is_kex_marker(name) {
                continue;
            }
            assert!(
                kex(name).is_some(),
                "registered key exchange {name} is not classified"
            );
        }
    }
}
