//! Names that official lists give to algorithms and that their words do not
//! say (`CKM_AES_CBC_PAD`, `ENCR_AES_GCM_16`, `TPM_ALG_RSAPSS`), each with a
//! name for the same algorithm that this tool reads by its words; and the labels that
//! libraries put in front of a name (`MBEDTLS_MD_SHA256`).
//!
//! A name is looked up as a whole. A name of a list with anything more in it
//! (`CKM_AES_CBC_FOO`) is no name of the list.

use std::collections::HashMap;
use std::sync::LazyLock;

use super::registered_table::LISTS;

/// The names of one official list.
pub(super) struct List {
    /// Whether the list tells its names apart by letter case and by the
    /// characters between the words (the values of JOSE).
    pub(super) exact: bool,
    /// A name that this tool reads, and the names of the list for it.
    pub(super) names: &'static [(&'static str, &'static [&'static str])],
}

/// A name of a list, as the table holds it.
struct Listed {
    exact: bool,
    name: &'static str,
    ours: &'static str,
}

/// One list under two beginnings: the names of the Trusted Computing Group
/// with the prefix of its software stack and of its newest registry, the
/// identifiers of Windows for its key store, and the names of the registry of
/// IKEv2 with its transform type in front.
const OTHER_BEGINNINGS: &[(&str, &str)] = &[
    ("tpm2_", "tpm_"),
    ("tcg_", "tpm_"),
    ("ncrypt_", "bcrypt_"),
    ("ikev2_encr_", "encr_"),
    ("ikev2_prf_", "prf_"),
    ("ikev2_integ_", "auth_"),
];

/// The labels in front of the constants of libraries and interfaces. They say
/// where a constant belongs and nothing about the algorithm: behind them
/// stands its name. The longest one that fits is taken off.
const LABELS: &[&str] = &[
    // Windows: CryptoAPI and its object identifiers
    "ALG_SID_",
    "CALG_",
    "szOID_",
    "szOID_ECC_CURVE_",
    "szOID_NIST_",
    "szOID_OIWSEC_",
    "szOID_RSA_",
    // .NET
    "ECCurve.NamedCurves.",
    "HashAlgorithmName.",
    "System.Security.Cryptography.",
    // PyCryptodome
    "Crypto.Cipher.",
    "Crypto.Hash.",
    "Crypto.Protocol.KDF.",
    // BoringSSL
    "EVP_aead_",
    "SSL_GROUP_",
    "SSL_SIGN_",
    // libgcrypt
    "GCRY_CIPHER_",
    "GCRY_KDF_",
    "GCRY_MAC_",
    "GCRY_MD_",
    "GCRY_PK_",
    // Mbed TLS and the interface of PSA
    "MBEDTLS_CIPHER_",
    "MBEDTLS_CIPHER_ID_",
    "MBEDTLS_ECP_DP_",
    "MBEDTLS_MD_",
    "MBEDTLS_PK_",
    "PSA_ALG_",
    // NSS
    "SEC_OID_",
    "SEC_OID_ANSIX962_",
    "SEC_OID_SECG_",
    // liboqs, wolfSSL, s2n, rustls and ring
    "OQS_KEM_alg_",
    "OQS_SIG_alg_",
    "WC_HASH_TYPE_",
    "WOLFSSL_",
    "s2n_",
    "NamedGroup::",
    "SignatureScheme::",
    "ring::aead::",
    "ring::agreement::",
    "ring::digest::",
    "ring::hmac::",
    "ring::signature::",
    // The key store of Android, and the priority strings of GnuTLS
    "DIGEST_",
    "KEY_ALGORITHM_",
    "GROUP-",
    // The key interface of Linux (`linux/pfkeyv2.h`)
    "SADB_AALG_",
    "SADB_EALG_",
    "SADB_X_AALG_",
    "SADB_X_EALG_",
    // The registry of authenticated encryption (RFC 5116) and that of IKEv2
    "AEAD_",
    "IKEv2_KE_",
];

/// The identifiers of XML signatures and XML encryption are addresses: the
/// name of the algorithm stands behind the `#`.
const XML_SECURITY: &str = "http://www.w3.org/";

/// A name in small letters, with one sign between its words.
fn folded(name: &str) -> String {
    name.chars()
        .map(|c| match c {
            '-' | ' ' => '_',
            c => c.to_ascii_lowercase(),
        })
        .collect()
}

/// The names of the lists, with those that this tool reads and the labels in
/// front of constants, for [`super::vocabulary`].
pub(super) fn every_name() -> impl Iterator<Item = &'static str> {
    let rows = LISTS.iter().flat_map(|list| list.names.iter());
    rows.flat_map(|(ours, names)| std::iter::once(*ours).chain(names.iter().copied()))
        .chain(LABELS.iter().copied())
}

static TABLE: LazyLock<HashMap<String, Listed>> = LazyLock::new(|| {
    LISTS
        .iter()
        .flat_map(|list| {
            list.names.iter().flat_map(|(ours, names)| {
                names.iter().map(|name| {
                    (
                        folded(name),
                        Listed {
                            exact: list.exact,
                            name,
                            ours,
                        },
                    )
                })
            })
        })
        .collect()
});

/// The name by which this tool reads the algorithm that an official list gives
/// this name. `None` for a name that no list holds as a whole.
#[must_use]
pub fn same_as(name: &str) -> Option<&'static str> {
    let name = name.trim();
    let key = folded(name);
    let listed = TABLE.get(&key).or_else(|| {
        OTHER_BEGINNINGS.iter().find_map(|(other, listed)| {
            let rest = key.strip_prefix(other)?;
            TABLE.get(&format!("{listed}{rest}"))
        })
    })?;
    (!listed.exact || listed.name == name).then_some(listed.ours)
}

/// The mechanism of PKCS #11 that a name stands for without its label, as
/// the program `pkcs11-tool` prints it (`AES-CBC-PAD` for `CKM_AES_CBC_PAD`).
#[must_use]
pub fn mechanism(name: &str) -> Option<&'static str> {
    same_as(&format!("CKM_{}", name.trim()))
}

/// A name without the label of a library in front of it. `None` where no
/// label stands there or nothing stands behind it.
#[must_use]
pub fn without_label(name: &str) -> Option<&str> {
    let name = name.trim();
    if let Some(address) = name.strip_prefix(XML_SECURITY) {
        return address
            .split_once('#')
            .map(|(_, fragment)| fragment)
            .filter(|fragment| !fragment.is_empty());
    }
    LABELS
        .iter()
        .filter_map(|label| {
            let (start, rest) = name.split_at_checked(label.len())?;
            (start.eq_ignore_ascii_case(label) && !rest.is_empty()).then_some(rest)
        })
        .min_by_key(|rest| rest.len())
}

/// Every algorithm that a row of the lists gives a name to, for the tests of
/// other parts.
#[cfg(test)]
pub(crate) fn every_algorithm() -> impl Iterator<Item = crate::model::AlgorithmSpec> {
    LISTS
        .iter()
        .flat_map(|list| list.names.iter())
        .filter_map(|(ours, _)| super::names::parse(ours))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::names;
    use crate::model::Family;

    fn rows() -> impl Iterator<Item = (bool, &'static str, &'static str)> {
        LISTS.iter().flat_map(|list| {
            list.names
                .iter()
                .flat_map(|(ours, names)| names.iter().map(|name| (list.exact, *name, *ours)))
        })
    }

    /// Every name of a list is read, and means what the name beside it means.
    #[test]
    fn an_official_name_is_read_as_the_algorithm_its_list_gives() {
        let mut wrong = Vec::new();
        for (_, name, ours) in rows() {
            let meant = names::parse(ours);
            if meant.is_none() || same_as(ours).is_some() {
                wrong.push(format!("{ours} is not read by its words"));
            }
            if names::parse(name) != meant {
                wrong.push(format!("{name} is not read as {ours}"));
            }
        }
        wrong.sort();
        wrong.dedup();
        assert!(wrong.is_empty(), "{wrong:#?}");
    }

    /// The fields of a file of the registries of IANA, without the sources
    /// in brackets, "(deprecated)" and line breaks.
    fn fields(csv: &str) -> Vec<String> {
        let mut out = vec![String::new()];
        let mut quoted = false;
        let mut source = false;
        for c in csv.chars() {
            match c {
                '"' => quoted = !quoted,
                ',' | '\n' if !quoted => {
                    out.push(String::new());
                    source = false;
                }
                '[' => source = true,
                ']' => source = false,
                _ if source => {}
                _ => {
                    if let Some(last) = out.last_mut() {
                        last.push(if c.is_whitespace() { ' ' } else { c });
                    }
                }
            }
        }
        for field in &mut out {
            let words: Vec<&str> = field.split_whitespace().collect();
            *field = words
                .join(" ")
                .trim_end_matches("(deprecated)")
                .trim()
                .to_string();
        }
        out
    }

    /// A name that is said to be one of a registry of IANA stands in it.
    #[test]
    fn a_name_of_a_registry_of_iana_stands_in_its_file() {
        let mut held = 0;
        for (first, files) in [
            (
                "ENCR_DES",
                vec![
                    include_str!("../../data/iana/ikev2-encr.csv"),
                    include_str!("../../data/iana/ikev2-integ.csv"),
                    include_str!("../../data/iana/ikev2-prf.csv"),
                    include_str!("../../data/iana/ikev2-ke.csv"),
                ],
            ),
            (
                "rc4-hmac",
                vec![include_str!("../../data/iana/kerberos-parameters-1.csv")],
            ),
            (
                "HS1",
                vec![include_str!("../../data/iana/jose-algorithms.csv")],
            ),
            (
                "DSA-NSEC3-SHA1",
                vec![include_str!("../../data/iana/dns-sec-alg-numbers-1.csv")],
            ),
            (
                "RSA Encrypt-Only",
                vec![
                    include_str!("../../data/iana/openpgp-public-key.csv"),
                    include_str!("../../data/iana/openpgp-symmetric.csv"),
                ],
            ),
            (
                "gostr34102012_256a",
                vec![include_str!("../../data/iana/tls-signature-schemes.csv")],
            ),
        ] {
            let registry: Vec<String> = files.iter().flat_map(|file| fields(file)).collect();
            let list = LISTS
                .iter()
                .find(|list| list.names.iter().any(|(_, names)| names.contains(&first)))
                .unwrap_or_else(|| panic!("no list holds {first}"));
            for name in list.names.iter().flat_map(|(_, names)| names.iter()) {
                assert!(registry.iter().any(|field| field == name), "{name}");
                held += 1;
            }
        }
        assert!(held > 90, "{held}");
    }

    #[test]
    fn a_name_stands_in_the_lists_once() {
        let names = rows().count();
        assert_eq!(TABLE.len(), names, "two names with one key");
        assert!(names > 800, "{names}");
        for (_, name, ours) in rows() {
            assert_eq!(same_as(name), Some(ours), "{name}");
        }
    }

    /// A name with something more, something less or a word changed is no
    /// name of a list.
    #[test]
    fn a_name_that_no_list_holds_is_not_read_as_one_it_holds() {
        for name in [
            "ENCR_AES_CBC_X",
            "ENCR_AES_GCM_24",
            "CKM_AES_CBC_FOO",
            "XCKM_AES_CBC",
            "CKM_",
            "CKM_CAST3_CBC",
            "CKM_RSA_9797",
            "TPM_ALG_RSAPS",
            "TPM3_ALG_RSA",
            "BCRYPT_AES",
            "BCRYPT_AESX_ALGORITHM",
            "KEM_XWINGS",
            "GOST R 34.10-2020",
        ] {
            assert_eq!(same_as(name), None, "{name}");
            assert_eq!(names::parse(name), None, "{name}");
        }
        // The values of JOSE are case-sensitive.
        assert_eq!(same_as("ES256K"), Some("ECDSA-secp256k1-SHA-256"));
        assert_eq!(same_as("es256k"), None);
        // The names of the other lists are not.
        assert_eq!(same_as("ckm_aes_gcm"), same_as("CKM_AES_GCM"));
    }

    #[test]
    fn one_list_is_read_under_each_of_its_beginnings() {
        for (name, listed) in [
            ("TPM2_ALG_RSAPSS", "TPM_ALG_RSAPSS"),
            ("TCG_ECC_NIST_P384", "TPM_ECC_NIST_P384"),
            ("NCRYPT_ECDSA_P256_ALGORITHM", "BCRYPT_ECDSA_P256_ALGORITHM"),
            ("IKEv2_ENCR_AES_GCM_16", "ENCR_AES_GCM_16"),
            ("IKEv2_PRF_HMAC_SHA2_256", "PRF_HMAC_SHA2_256"),
            ("IKEv2_INTEG_HMAC_SHA2_256_128", "AUTH_HMAC_SHA2_256_128"),
            ("ENCR_AES-CCM_8", "ENCR_AES_CCM_8"),
        ] {
            assert!(names::parse(listed).is_some(), "{listed}");
            assert_eq!(names::parse(name), names::parse(listed), "{name}");
        }
        // `pkcs11-tool` leaves the label out.
        for (name, listed) in [
            ("AES-CBC-PAD", "CKM_AES_CBC_PAD"),
            ("ECDSA-KEY-PAIR-GEN", "CKM_ECDSA_KEY_PAIR_GEN"),
            ("DES3-CMAC", "CKM_DES3_CMAC"),
        ] {
            assert_eq!(names::parse(name), names::parse(listed), "{name}");
        }
        // The scheme of ISO/IEC 9796 is no key of 9796 bits.
        let iso = names::parse("RSA-9796").expect("read");
        assert_eq!((iso.family, iso.key_bits), (Family::Rsa, None));
        assert_eq!(names::parse("CKM_RSA_9796"), Some(iso));
    }

    #[test]
    fn a_label_of_a_library_does_not_hide_the_name_behind_it() {
        for (labelled, name) in [
            ("CALG_SHA_256", "SHA-256"),
            ("ALG_SID_RC4", "RC4"),
            ("szOID_NIST_AES256_CBC", "AES-256-CBC"),
            ("szOID_ECC_CURVE_SECP384R1", "secp384r1"),
            ("ECCurve.NamedCurves.brainpoolP160r1", "brainpoolP160r1"),
            ("Crypto.Cipher.DES3", "DES3"),
            ("EVP_aead_aes_256_gcm", "AES-256-GCM"),
            ("GCRY_MAC_CMAC_3DES", "CMAC-3DES"),
            ("MBEDTLS_CIPHER_ID_ARIA", "ARIA"),
            ("MBEDTLS_CIPHER_DES_EDE3_CBC", "DES-EDE3-CBC"),
            ("PSA_ALG_SHA_1", "SHA-1"),
            ("SEC_OID_ANSIX962_ECDSA_SHA1_SIGNATURE", "ECDSA-SHA-1"),
            ("OQS_KEM_alg_ml_kem_768", "ML-KEM-768"),
            ("SSL_SIGN_RSA_PSS_RSAE_SHA256", "rsa_pss_rsae_sha256"),
            ("NamedGroup::X25519MLKEM768", "X25519MLKEM768"),
            ("ring::digest::SHA512_256", "SHA-512/256"),
            ("AEAD_AES_128_CCM", "AES-128-CCM"),
            (
                "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256",
                "rsa-sha256",
            ),
            (
                "http://www.w3.org/2001/04/xmlenc#tripledes-cbc",
                "tripledes-cbc",
            ),
        ] {
            let read = names::parse(name);
            assert!(read.is_some(), "{name}");
            assert_eq!(names::parse(labelled), read, "{labelled}");
        }
        // Behind the label stands no name, or one that is not read.
        for name in [
            "CALG_",
            "CALG_SEAL",
            "GCRY_MD_CRC32",
            "GCRY_CIPHER_AESX",
            "http://www.w3.org/2000/09/xmldsig#",
            "http://www.w3.org/2000/09/xmldsig#enveloped-signature",
            "http://example.org/2001/04/xmldsig-more#rsa-sha256",
        ] {
            assert_eq!(names::parse(name), None, "{name}");
        }
        // The mask of `szOID_RSA_MGF1` is no RSA.
        assert_eq!(names::parse("szOID_RSA_MGF1"), None);
    }

    /// Whether the use of an RSA key is stated is asked of what is read.
    #[test]
    fn an_official_name_states_the_use_of_an_rsa_key() {
        assert!(names::rsa_use_stated("TPM_ALG_RSAPSS"));
        assert!(names::rsa_use_stated("CKM_SHA256_RSA_PKCS"));
        assert!(names::rsa_use_stated("RSA Sign-Only"));
        assert!(!names::rsa_use_stated("CKK_RSA"));
        assert!(!names::rsa_use_stated("CKM_RSA_9796"));
        assert!(!names::rsa_use_stated("CALG_RSA"));
    }
}
