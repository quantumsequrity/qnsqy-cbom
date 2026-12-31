//! Every rule of the assessment, with a one-line title.
//!
//! A rule's identifier is stable: reports, baselines and code-scanning
//! dashboards refer to it. A test below keeps this table and the rules the
//! assessment uses the same.

/// One rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rule {
    /// The stable identifier
    pub id: &'static str,
    /// What the rule reports, in one line
    pub title: &'static str,
}

const fn r(id: &'static str, title: &'static str) -> Rule {
    Rule { id, title }
}

/// Every rule, ordered by identifier.
pub static RULES: &[Rule] = &[
    r("lifecycle/expired-certificate", "An expired certificate"),
    r(
        "lifecycle/hash-function-ends",
        "SHA-1, a hash function with 112 bits of security or an HMAC key below 128 bits, which NIST ends with the year 2030",
    ),
    r(
        "lifecycle/library-support-ended",
        "A cryptographic library that its project no longer repairs",
    ),
    r(
        "lifecycle/newer-revocation-list-due",
        "A revocation list after which a newer one was due",
    ),
    r(
        "lifecycle/not-yet-valid",
        "A certificate that is not yet valid",
    ),
    r(
        "lifecycle/valid-past-deprecation-date",
        "A certificate valid after the date its algorithm is deprecated",
    ),
    r(
        "lifecycle/valid-past-disallow-date",
        "A certificate valid after the date its algorithm is disallowed",
    ),
    r(
        "pq/pre-standard",
        "A post-quantum algorithm in a form from before its standard",
    ),
    r(
        "protection/low-iteration-count",
        "A password-based key derivation with a low iteration count",
    ),
    r(
        "protection/password-beside-keys",
        "The password of a key store kept in a file beside it",
    ),
    r(
        "protection/unencrypted-private-key",
        "A private key stored without encryption",
    ),
    r(
        "protection/unencrypted-secret-key",
        "A secret key stored without encryption",
    ),
    r(
        "protection/unencrypted-volume-key",
        "An encrypted volume whose key is stored beside it in the clear",
    ),
    r(
        "quantum/classical-fallback",
        "A post-quantum key exchange with a classical one offered beside it",
    ),
    r(
        "quantum/harvest-now-decrypt-later",
        "Confidentiality that rests on an algorithm a large quantum computer breaks",
    ),
    r(
        "quantum/no-post-quantum-in-protocol-version",
        "A protocol version that has no post-quantum key exchange",
    ),
    r("quantum/post-quantum", "Post-quantum cryptography"),
    r(
        "quantum/pre-shared-key",
        "A classical key exchange with a pre-shared key mixed in",
    ),
    r(
        "quantum/public-key",
        "A classical public key whose use is not stated",
    ),
    r(
        "quantum/reduced",
        "Symmetric encryption with a key below 256 bits",
    ),
    r(
        "quantum/signature",
        "Signatures that rest on an algorithm a large quantum computer breaks",
    ),
    r(
        "quantum/tls13-left-out",
        "TLS settings that leave out TLS 1.3, the only version with post-quantum key exchange",
    ),
    r(
        "review/key-exchange-by-default",
        "A key exchange left to the default of the installed software",
    ),
    r(
        "review/no-standard",
        "A post-quantum scheme that is no standard",
    ),
    r(
        "review/not-identified",
        "Something cryptographic that was not identified or not read",
    ),
    r(
        "review/placeholder",
        "A placeholder where a key or a certificate belongs",
    ),
    r("weak/broken-hash", "A broken hash function"),
    r("weak/broken-scheme", "A post-quantum scheme that is broken"),
    r(
        "weak/cipher-list-selector",
        "A cipher list keyword that stands for weak ciphers",
    ),
    r("weak/curve", "A weak elliptic curve"),
    r("weak/des", "Single DES"),
    r(
        "weak/dh-group",
        "A Diffie-Hellman group that is no safe-prime group",
    ),
    r("weak/dsa", "DSA"),
    r("weak/ecb", "A block cipher in ECB mode"),
    r("weak/export-cipher", "Export cipher suites"),
    r(
        "weak/java-disabled-algorithms",
        "A JDK list of disabled TLS algorithms that leaves weak ones out",
    ),
    r("weak/key-derivation", "A weak key derivation"),
    r("weak/key-size", "A key below the minimum size"),
    r("weak/legacy-cipher", "An obsolete cipher"),
    r(
        "weak/no-authentication",
        "Cipher suites without server authentication",
    ),
    r(
        "weak/no-encryption",
        "Cipher suites or a volume that do not encrypt",
    ),
    r(
        "weak/no-integrity",
        "Encryption or storage without integrity protection",
    ),
    r(
        "weak/password-hash",
        "A password stored with a weak hash, or without one",
    ),
    r(
        "weak/peer-not-checked",
        "Connections with the check of the other end switched off",
    ),
    r(
        "weak/pre-hash",
        "A pre-hash or a message digest weaker than the parameter set of its signature",
    ),
    r(
        "weak/protocol-version",
        "A protocol version that must not be offered",
    ),
    r(
        "weak/random-generator",
        "A random number generator whose numbers can be predicted",
    ),
    r(
        "weak/random-key",
        "A key from a random generator that is not for keys",
    ),
    r("weak/rc2", "RC2"),
    r("weak/rc4", "RC4"),
    r(
        "weak/rsa-encryption-padding",
        "RSA encryption with the padding of PKCS #1 version 1.5",
    ),
    r(
        "weak/rsa-exponent",
        "An RSA key with a public exponent that FIPS 186-5 does not allow",
    ),
    r("weak/rsa-without-padding", "RSA without a padding"),
    r("weak/sha1-call", "SHA-1 called in source code"),
    r("weak/sha1-signature", "A signature made with SHA-1"),
    r("weak/triple-des", "Triple DES"),
    r("weak/unsigned-token", "A token without a signature"),
];

/// The rule with an identifier.
#[must_use]
pub fn rule(id: &str) -> Option<&'static Rule> {
    RULES
        .binary_search_by(|rule| rule.id.cmp(id))
        .ok()
        .and_then(|index| RULES.get(index))
}

/// The title of a rule, or the identifier itself for one not in the table.
#[must_use]
pub fn title(id: &str) -> &str {
    // The rule of a policy is named after the policy.
    if id.starts_with("policy/") {
        return "An algorithm that a policy does not allow";
    }
    rule(id).map_or(id, |r| r.title)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn the_table_is_sorted_and_has_no_duplicate() {
        for pair in RULES.windows(2) {
            assert!(pair[0].id < pair[1].id, "{} and {}", pair[0].id, pair[1].id);
        }
        assert_eq!(title("weak/rc4"), "RC4");
        assert_eq!(title("no/such-rule"), "no/such-rule");
    }

    #[test]
    fn the_table_and_the_assessment_use_the_same_rules() {
        let pattern =
            regex::Regex::new(r#""((?:quantum|weak|pq|protection|lifecycle|review)/[a-z0-9-]+)""#)
                .unwrap();
        let mut used: BTreeSet<&str> = BTreeSet::new();
        for source in [include_str!("mod.rs"), include_str!("classify.rs")] {
            // Only the code: a test may name a rule that does not exist.
            let code = source.split("#[cfg(test)]").next().unwrap();
            for found in pattern.captures_iter(code) {
                used.insert(found.get(1).unwrap().as_str());
            }
        }
        let listed: BTreeSet<&str> = RULES.iter().map(|r| r.id).collect();
        let missing: Vec<&&str> = used.difference(&listed).collect();
        let unused: Vec<&&str> = listed.difference(&used).collect();
        assert!(missing.is_empty(), "rules not in the table: {missing:?}");
        assert!(
            unused.is_empty(),
            "rules in the table that nothing uses: {unused:?}"
        );
    }
}
