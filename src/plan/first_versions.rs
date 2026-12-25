//! From which version more libraries have the algorithms of FIPS 203 to 205,
//! or a key exchange with one of them.
//!
//! Beside [`super::support`], for libraries whose first version needs three
//! numbers, or that had drafts of these algorithms before. So nothing is said
//! of "no post-quantum algorithms" here, only which ones a version does not
//! have yet. Each row is what the project itself says in its release notes,
//! read on 22 December 2026. Of a library that is not listed nothing is said.

/// What is known about one library.
struct First {
    /// The library, by the name that every reader of this tool uses for it
    library: &'static str,
    /// The first version
    version: [u32; 3],
    /// What that version has
    what: &'static str,
    /// What has to be known about it besides, as a sentence, or nothing
    besides: &'static str,
    /// Where the project says so
    source: &'static str,
}

const FIRST: &[First] = &[
    First {
        library: "Bouncy Castle for Java",
        version: [1, 79, 0],
        what: "ML-KEM, ML-DSA and SLH-DSA",
        besides: "",
        source: "Bouncy Castle release notes, version 1.79 \
                 (github.com/bcgit/bc-java, docs/releasenotes.md)",
    },
    First {
        library: "Botan",
        version: [3, 6, 0],
        what: "ML-KEM, ML-DSA and SLH-DSA",
        besides: "",
        source: "Botan release notes, version 3.6.0, 21 October 2024 \
                 (botan.randombit.net/news.html)",
    },
    First {
        library: "GnuTLS",
        version: [3, 8, 8],
        what: "the key exchange X25519MLKEM768 in TLS 1.3",
        besides: "In 3.8.8 it is an experiment, and only in a library that was built for it.",
        source: "GnuTLS NEWS, version 3.8.8, 5 November 2024 (gitlab.com/gnutls/gnutls, NEWS)",
    },
    First {
        library: "Libgcrypt",
        version: [1, 12, 0],
        what: "ML-DSA and the final form of ML-KEM",
        besides: "",
        source: "Libgcrypt NEWS, version 1.12.0, 29 January 2026 (github.com/gpg/libgcrypt, NEWS)",
    },
    First {
        library: "github.com/cloudflare/circl",
        version: [1, 4, 0],
        what: "ML-KEM",
        besides: "ML-DSA is there from 1.5.0.",
        source: "CIRCL release notes, v1.4.0, 20 August 2024, and v1.5.0 \
                 (github.com/cloudflare/circl/releases)",
    },
    First {
        library: "libsodium",
        version: [1, 0, 22],
        what: "ML-KEM-768 and X-Wing",
        besides: "",
        source: "libsodium ChangeLog, version 1.0.22 (github.com/jedisct1/libsodium, ChangeLog)",
    },
    First {
        library: "pyca/cryptography",
        version: [47, 0, 0],
        what: "ML-KEM and ML-DSA",
        besides: "In 47 they are there only when it was built with AWS-LC or BoringSSL, from 48 \
                  also with OpenSSL 3.5.",
        source: "cryptography changelog, 47.0.0, 24 April 2026, and 48.0.0 \
                 (cryptography.io/en/latest/changelog)",
    },
    First {
        library: "rustls",
        version: [0, 23, 22],
        what: "the key exchange X25519MLKEM768",
        besides: "It comes with the provider aws-lc-rs.",
        source: "rustls release notes, 0.23.22, 30 January 2025 \
                 (github.com/rustls/rustls/releases)",
    },
];

/// The numbers of a version, as far as it has them: `v1.3.7` is 1, 3 and 7.
/// `None` for a text that is not made that way, and for a number alone: old
/// versions of Bouncy Castle are written 138 for 1.38.
fn numbers(version: &str) -> Option<([u32; 3], usize)> {
    let version = crate::knowledge::packages::without_epoch(version);
    let version = version.strip_prefix(['v', 'V']).unwrap_or(version);
    let mut out = [0; 3];
    let mut read = 0;
    for (place, part) in out.iter_mut().zip(version.split('.')) {
        let end = part
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(part.len());
        let Ok(number) = part.get(..end)?.parse() else {
            break;
        };
        *place = number;
        read += 1;
        // `1.78-1` and `1.0rc2` end here.
        if end < part.len() {
            break;
        }
    }
    (read > 1).then_some((out, read))
}

/// The step for a version that is older than the first one with these
/// algorithms, in the words of a finding. `None` when that is not known.
pub(super) fn step(library: &str, version: Option<&str>) -> Option<(String, String)> {
    let first = FIRST.iter().find(|first| first.library == library)?;
    let (numbers, read) = numbers(version?)?;
    // `3.8` alone may be 3.8.0 or 3.8.9.
    let older = numbers.iter().zip(&first.version).take(read);
    let order = older
        .map(|(number, wanted)| number.cmp(wanted))
        .find(|order| order.is_ne())?;
    if order.is_gt() {
        return None;
    }
    let [major, minor, patch] = first.version;
    let since = if patch == 0 {
        format!("{major}.{minor}")
    } else {
        format!("{major}.{minor}.{patch}")
    };
    Some((
        format!(
            "This version of {library} does not have {} yet, as its project delivers it.",
            first.what
        ),
        format!(
            "Move to {library} {since} or later, or find out whether the distributor has added \
             this to the one that is there. {}{}Source: {}.",
            first.besides,
            if first.besides.is_empty() { "" } else { " " },
            first.source
        ),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::knowledge::packages::{library, Registry};

    #[test]
    fn a_version_is_judged_by_as_many_numbers_as_it_has() {
        for (library, version, older) in [
            ("Bouncy Castle for Java", "1.78", true),
            ("Bouncy Castle for Java", "1.78.1", true),
            ("Bouncy Castle for Java", "1.79", false),
            ("Bouncy Castle for Java", "1.80.2", false),
            // The old way to write 1.38: not taken for a new version, and
            // nothing is said about it.
            ("Bouncy Castle for Java", "138", false),
            ("GnuTLS", "3.7.11", true),
            ("GnuTLS", "3.8.7", true),
            ("GnuTLS", "3.8", false),
            ("GnuTLS", "3.8.8", false),
            ("GnuTLS", "3.8.10", false),
            ("GnuTLS", "2:3.7.9-2+deb12u3", true),
            ("GnuTLS", "2:3.8.9-2", false),
            ("libsodium", "1.0.18", true),
            ("libsodium", "1.0.22", false),
            ("github.com/cloudflare/circl", "v1.3.7", true),
            (
                "github.com/cloudflare/circl",
                "v1.3.8-0.20240101000000-0a1b2c3d4e5f",
                true,
            ),
            ("github.com/cloudflare/circl", "v1.4.0", false),
            ("rustls", "0.21.12", true),
            ("rustls", "0.23.22", false),
            ("rustls", "0.24.0-dev.0", false),
            ("pyca/cryptography", "46.0.3", true),
            ("pyca/cryptography", "47.0.0", false),
            ("pyca/cryptography", "", false),
            ("pyca/cryptography", "x.y", false),
            ("crypto-js", "4.2.0", false),
        ] {
            assert_eq!(
                step(library, Some(version)).is_some(),
                older,
                "{library} {version}"
            );
        }
        assert_eq!(step("rustls", None), None);
        let (says, do_this) = step("rustls", Some("0.21.12")).unwrap();
        assert!(says.contains("does not have the key exchange X25519MLKEM768"));
        assert!(do_this.starts_with("Move to rustls 0.23.22 or later"));
        assert!(do_this.contains(". It comes with the provider aws-lc-rs. Source: rustls"));
        let (says, do_this) = step("GnuTLS", Some("3.7.9")).unwrap();
        assert_eq!(
            says,
            "This version of GnuTLS does not have the key exchange X25519MLKEM768 in TLS 1.3 yet, \
             as its project delivers it."
        );
        assert!(do_this.contains("In 3.8.8 it is an experiment"));
        // Without anything besides there is one blank before the source.
        let (_, do_this) = step("Botan", Some("2.19.3")).unwrap();
        assert!(do_this.contains("that is there. Source: Botan"));
    }

    #[test]
    fn each_row_is_about_a_library_that_a_reader_names() {
        // One name must not stand for two libraries with other versions.
        for (registry, package, name) in [
            (
                Registry::Maven,
                "org.bouncycastle:bcprov-jdk18on",
                "Bouncy Castle for Java",
            ),
            (Registry::Conan, "botan", "Botan"),
            (Registry::Conan, "gnutls", "GnuTLS"),
            (Registry::Conan, "libgcrypt", "Libgcrypt"),
            (
                Registry::Go,
                "github.com/cloudflare/circl",
                "github.com/cloudflare/circl",
            ),
            (Registry::Conan, "libsodium", "libsodium"),
            (Registry::PyPi, "cryptography", "pyca/cryptography"),
            (Registry::Cargo, "rustls", "rustls"),
        ] {
            assert_eq!(library(registry, package).unwrap().library, name);
            assert!(FIRST.iter().any(|first| first.library == name));
        }
        // Bindings count their own versions.
        for (registry, package) in [
            (Registry::Cargo, "botan"),
            (Registry::Cargo, "libsodium-sys"),
            (Registry::Npm, "libsodium"),
        ] {
            let name = library(registry, package).unwrap().library;
            assert!(!FIRST.iter().any(|first| first.library == name), "{name}");
        }
        for first in FIRST {
            assert!(super::super::support::SUPPORT
                .iter()
                .all(|support| support.library != first.library));
        }
    }
}
