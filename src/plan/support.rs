//! From which version a library has post-quantum algorithms.
//!
//! Only what the project of the library says itself, with the place where it
//! says so. A library that is not listed here is not said to have none: its
//! standing is not known to this tool.

/// What is known about one library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Support {
    /// The library, as the reader of programs names it
    pub library: &'static str,
    /// The first version, by its first two numbers
    pub since: (u32, u32),
    /// What that version brought
    pub what: &'static str,
    /// Where the project says so
    pub source: &'static str,
}

/// Every library whose standing is known.
pub static SUPPORT: &[Support] = &[
    Support {
        library: "OpenSSL",
        since: (3, 5),
        what: "ML-KEM, ML-DSA and SLH-DSA",
        source: "OpenSSL 3.5 final release, 8 April 2025 \
                 (openssl-library.org/post/2025-04-08-openssl-35-final-release)",
    },
    Support {
        library: "Go standard library",
        since: (1, 24),
        what: "ML-KEM, also in its TLS as X25519MLKEM768",
        source: "Go 1.24 release notes, February 2025 (go.dev/doc/go1.24)",
    },
    Support {
        library: "NSS",
        since: (3, 105),
        what: "the key exchange mlkem768x25519 (ML-KEM)",
        source: "NSS 3.105 release notes, 26 September 2024 \
                 (firefox-source-docs.mozilla.org/security/nss/releases/nss_3_105.html)",
    },
];

/// What a version of a library means for a migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// The version has post-quantum algorithms
    Has(&'static Support),
    /// The version is older than the first one that has them
    Lacks(&'static Support),
    /// The library is known, its version not well enough
    VersionNotKnown(&'static Support),
    /// Nothing is known about this library
    NotKnown,
}

/// The first two numbers of a version: `1.0.2k` is 1 and 0, `3` is 3 alone.
fn numbers(version: &str) -> Option<(u32, Option<u32>)> {
    let version = crate::knowledge::packages::without_epoch(version);
    let mut parts = version.split('.');
    let digits = |part: &str| -> Option<u32> {
        let end = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        part.get(..end)?.parse().ok()
    };
    let first = digits(parts.next()?)?;
    Some((first, parts.next().and_then(digits)))
}

/// The standing of a library in a version.
#[must_use]
pub fn standing(library: &str, version: Option<&str>) -> Standing {
    let Some(support) = SUPPORT.iter().find(|s| s.library == library) else {
        return Standing::NotKnown;
    };
    let Some((major, minor)) = version.and_then(numbers) else {
        return Standing::VersionNotKnown(support);
    };
    let (since_major, since_minor) = support.since;
    match (major.cmp(&since_major), minor) {
        (std::cmp::Ordering::Less, _) => Standing::Lacks(support),
        (std::cmp::Ordering::Greater, _) => Standing::Has(support),
        (std::cmp::Ordering::Equal, None) => Standing::VersionNotKnown(support),
        (std::cmp::Ordering::Equal, Some(minor)) if minor < since_minor => Standing::Lacks(support),
        (std::cmp::Ordering::Equal, Some(_)) => Standing::Has(support),
    }
}

/// The standing of a library by the number in the name of its file.
///
/// OpenSSL has given its files the numbers of its versions up to 3
/// (`libcrypto.so.1.1`, `libcrypto.so.3`). Distributors gave them numbers of
/// their own as well: `libcrypto.so.10` is older than 3, not newer. A number
/// above 3 says nothing of the version.
#[must_use]
pub fn standing_of_file(library: &str, number: Option<&str>) -> Standing {
    let own = number.filter(|number| library != "OpenSSL" || is_by_openssl(number));
    standing(library, own)
}

/// Whether the number in the name of a file of OpenSSL is its version.
#[must_use]
pub fn is_by_openssl(number: &str) -> bool {
    numbers(number).is_some_and(|(major, _)| major <= 3)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_number_of_a_file_is_a_version_only_where_the_project_gave_it() {
        for (number, lacks) in [
            ("0.9.8", true),
            ("1.0.0", true),
            ("1.1", true),
            ("3.0.7", true),
            ("3", false),
            ("10", false),
            ("6", false),
            ("111", false),
            ("50.2", false),
        ] {
            let found = standing_of_file("OpenSSL", Some(number));
            assert!(!matches!(found, Standing::Has(_)), "{number}");
            assert_eq!(matches!(found, Standing::Lacks(_)), lacks, "{number}");
        }
        let full = standing_of_file("OpenSSL", Some("3.5.4"));
        assert!(matches!(full, Standing::Has(_)));
        assert_eq!(standing_of_file("GnuTLS", Some("30")), Standing::NotKnown);
    }

    #[test]
    fn a_version_is_judged_by_its_first_two_numbers() {
        for (version, has) in [
            ("0.9.8zh", Some(false)),
            ("1.0.2k", Some(false)),
            ("1.1.1w", Some(false)),
            ("3.0.7", Some(false)),
            ("3.4.0", Some(false)),
            ("3.5.0", Some(true)),
            ("3.10.1", Some(true)),
            ("4.0.0-dev", Some(true)),
            ("1:3.0.7-18.el9", Some(false)),
            ("1:3.5.1-2", Some(true)),
            ("3", None),
            ("", None),
            ("x", None),
        ] {
            let found = match standing("OpenSSL", Some(version)) {
                Standing::Has(_) => Some(true),
                Standing::Lacks(_) => Some(false),
                Standing::VersionNotKnown(_) => None,
                Standing::NotKnown => panic!("OpenSSL is known"),
            };
            assert_eq!(found, has, "{version}");
        }
        assert!(matches!(standing("NSS", Some("3.104")), Standing::Lacks(_)));
        assert!(matches!(standing("NSS", Some("3.105")), Standing::Has(_)));
        assert_eq!(standing("LibreSSL", Some("4.0.0")), Standing::NotKnown);
        assert!(matches!(
            standing("OpenSSL", None),
            Standing::VersionNotKnown(_)
        ));
    }
}
