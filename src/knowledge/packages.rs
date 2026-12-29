//! Cryptographic libraries by the names that they have in the registries of
//! packages.
//!
//! A name counts only as a whole, after the rules by which the registry itself
//! takes two names for the same: `Crypto_JS` is not `crypto-js` at npm, and
//! `PyNaCl` is `pynacl` at PyPI. Nothing is concluded from a word in a name.
//! What a library can do is not said here either: the name of a package says
//! nothing about the algorithms that a program takes from it.
//!
//! The names themselves are in [`super::packages_table`].

use super::packages_table;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::LazyLock;

/// A version without the number in front of a colon, which Debian and Fedora
/// add for their package managers: `1:3.0.7` is 3.0.7 of the library.
#[must_use]
pub fn without_epoch(version: &str) -> &str {
    match version.trim().split_once(':') {
        Some((epoch, behind)) if epoch.bytes().all(|b| b.is_ascii_digit()) => behind,
        _ => version.trim(),
    }
}

/// A registry of packages, or a system that has its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Registry {
    /// npm, for JavaScript
    Npm,
    /// The Python Package Index
    PyPi,
    /// crates.io, for Rust
    Cargo,
    /// Modules of Go, by the path that they are imported with
    Go,
    /// Maven Central, for Java: `group:artifact`
    Maven,
    /// NuGet, for .NET
    NuGet,
    /// Packagist, for PHP
    Composer,
    /// RubyGems
    Gem,
    /// CocoaPods, for Apple systems
    CocoaPods,
    /// Packages of Swift, by the place of their repository
    Swift,
    /// Hex, for Erlang and Elixir
    Hex,
    /// pub.dev, for Dart
    Pub,
    /// Conan Center, for C and C++
    Conan,
    /// The ports of vcpkg, for C and C++
    Vcpkg,
    /// Source packages of Debian and of systems made from it
    Debian,
    /// Source packages of Fedora and of systems related to it
    Fedora,
    /// Source packages of Alpine Linux
    Alpine,
}

impl Registry {
    /// The type of the package URL.
    #[must_use]
    pub const fn purl_type(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "pypi",
            Self::Cargo => "cargo",
            Self::Go => "golang",
            Self::Maven => "maven",
            Self::NuGet => "nuget",
            Self::Composer => "composer",
            Self::Gem => "gem",
            Self::CocoaPods => "cocoapods",
            Self::Swift => "swift",
            Self::Hex => "hex",
            Self::Pub => "pub",
            Self::Conan => "conan",
            Self::Vcpkg => "vcpkg",
            Self::Debian => "deb",
            Self::Fedora => "rpm",
            Self::Alpine => "apk",
        }
    }

    /// The name of the registry, as reports show it.
    #[must_use]
    pub const fn shown(self) -> &'static str {
        match self {
            Self::Npm => "npm",
            Self::PyPi => "PyPI",
            Self::Cargo => "crates.io",
            Self::Go => "Go module",
            Self::Maven => "Maven",
            Self::NuGet => "NuGet",
            Self::Composer => "Packagist",
            Self::Gem => "RubyGems",
            Self::CocoaPods => "CocoaPods",
            Self::Swift => "Swift package",
            Self::Hex => "Hex",
            Self::Pub => "pub.dev",
            Self::Conan => "Conan",
            Self::Vcpkg => "vcpkg",
            Self::Debian => "dpkg package",
            Self::Fedora => "RPM package",
            Self::Alpine => "apk package",
        }
    }

    /// The name under which a package is looked up: the registry's own rule
    /// for names that are the same.
    #[must_use]
    pub fn key(self, name: &str) -> Cow<'_, str> {
        match self {
            // PEP 503: runs of `-`, `_` and `.` are one dash, in small letters.
            Self::PyPi => {
                let plain = name
                    .bytes()
                    .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit());
                if plain {
                    return Cow::Borrowed(name);
                }
                let mut out = String::with_capacity(name.len());
                let mut dash = false;
                for sign in name.chars() {
                    if matches!(sign, '-' | '_' | '.') {
                        dash = true;
                        continue;
                    }
                    if dash {
                        out.push('-');
                        dash = false;
                    }
                    out.push(sign.to_ascii_lowercase());
                }
                if dash {
                    out.push('-');
                }
                Cow::Owned(out)
            }
            Self::NuGet | Self::Composer | Self::Swift => {
                if name.bytes().any(|c| c.is_ascii_uppercase()) {
                    Cow::Owned(name.to_ascii_lowercase())
                } else {
                    Cow::Borrowed(name)
                }
            }
            // The major version is a part of the path of a module: `/v5`.
            Self::Go => Cow::Borrowed(without_major(name)),
            _ => Cow::Borrowed(name),
        }
    }
}

/// The path of a Go module without its major version (Go Modules Reference,
/// "Major version suffixes").
fn without_major(path: &str) -> &str {
    match path.rsplit_once("/v") {
        Some((base, number))
            if !number.is_empty()
                && number.bytes().all(|c| c.is_ascii_digit())
                && !number.starts_with('0') =>
        {
            base
        }
        _ => path,
    }
}

/// A package that is a cryptographic library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Package {
    /// The registry
    pub registry: Registry,
    /// The name of the package, as its registry writes it
    pub package: &'static str,
    /// The library, by the name that every reader of this tool uses for it
    pub library: &'static str,
}

/// The packages by registry and key.
static PACKAGES: LazyLock<HashMap<Registry, HashMap<String, Package>>> = LazyLock::new(|| {
    packages_table::ALL
        .iter()
        .map(|(registry, rows)| {
            let rows = rows
                .iter()
                .map(|(package, library)| {
                    let found = Package {
                        registry: *registry,
                        package,
                        library: if library.is_empty() { package } else { library },
                    };
                    (registry.key(package).into_owned(), found)
                })
                .collect();
            (*registry, rows)
        })
        .collect()
});

/// The cryptographic library that a package is, `None` for every other
/// package.
#[must_use]
pub fn library(registry: Registry, name: &str) -> Option<Package> {
    PACKAGES
        .get(&registry)?
        .get(registry.key(name).as_ref())
        .copied()
}

/// What the registry says of a package that nobody maintains any more, in the
/// words of this tool.
#[must_use]
pub fn not_maintained(registry: Registry, package: &str) -> Option<&'static str> {
    packages_table::NOT_MAINTAINED
        .iter()
        .find(|(of, name, _)| *of == registry && *name == package)
        .map(|(_, _, says)| *says)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn a_package_is_known_by_its_whole_name_after_the_rule_of_its_registry() {
        for (registry, name, library_name) in [
            (Registry::Npm, "crypto-js", Some("crypto-js")),
            (Registry::Npm, "@noble/hashes", Some("@noble/hashes")),
            (Registry::PyPi, "cryptography", Some("pyca/cryptography")),
            (Registry::PyPi, "PyNaCl", Some("PyNaCl")),
            (Registry::PyPi, "Argon2_CFFI", Some("argon2-cffi")),
            (Registry::PyPi, "py.OpenSSL", None),
            (Registry::Cargo, "ring", Some("ring")),
            (
                Registry::Go,
                "golang.org/x/crypto",
                Some("golang.org/x/crypto"),
            ),
            (
                Registry::Go,
                "github.com/golang-jwt/jwt/v5",
                Some("github.com/golang-jwt/jwt"),
            ),
            (
                Registry::Maven,
                "org.bouncycastle:bcprov-jdk18on",
                Some("Bouncy Castle for Java"),
            ),
            // Also one that only the registry of Jenkins has.
            (
                Registry::Maven,
                "org.jenkins-ci:trilead-ssh2",
                Some("Trilead SSH-2"),
            ),
            (
                Registry::NuGet,
                "bouncycastle.cryptography",
                Some("Bouncy Castle for .NET"),
            ),
            // Names that only look alike.
            (Registry::Npm, "crypto-jss", None),
            (Registry::Npm, "cryptojs", None),
            (Registry::Npm, "Crypto-JS", None),
            (Registry::Npm, "crypto", None),
            (Registry::Npm, "noble-hashes", None),
            (Registry::PyPi, "python-cryptography", None),
            (Registry::PyPi, "cryptography-vectors", None),
            // This one is a language for expressions, and no library of the
            // project of liboqs.
            (Registry::PyPi, "oqs", None),
            (Registry::PyPi, "crypto", None),
            (Registry::Cargo, "openssl-probe", None),
            (Registry::Cargo, "ring-buffer", None),
            (Registry::Go, "golang.org/x/cryptography", None),
            (Registry::Go, "golang.org/x/net", None),
            (Registry::Go, "github.com/golang-jwt/jwt/v05", None),
            (Registry::Go, "example.org/golang.org/x/crypto", None),
            (Registry::Maven, "bcprov-jdk18on", None),
            (Registry::Maven, "org.bouncycastle:bcprov-jdk18onx", None),
            (Registry::Maven, "com.example:bcprov-jdk18on", None),
            (Registry::NuGet, "BouncyCastle.Cryptographyy", None),
            (Registry::Npm, "", None),
        ] {
            assert_eq!(
                library(registry, name).map(|found| found.library),
                library_name,
                "{registry:?} {name}"
            );
        }
    }

    #[test]
    fn every_row_of_the_table_is_found_and_stands_there_once() {
        let mut names = BTreeSet::new();
        let mut libraries = BTreeSet::new();
        for (registry, rows) in packages_table::ALL {
            let mut last = "";
            for (package, library_name) in *rows {
                assert!(
                    names.insert((*registry, registry.key(package).into_owned())),
                    "{package}"
                );
                assert!(
                    last < *package,
                    "{registry:?}: {package} stands behind {last}"
                );
                last = package;
                let found = library(*registry, package).unwrap();
                assert_eq!(found.package, *package);
                libraries.insert(found.library);
                for text in [*package, *library_name] {
                    assert_eq!(text, text.trim());
                    assert!(text.chars().all(|c| !c.is_control()));
                }
            }
        }
        // The job of this table: the libraries that are widely used.
        assert!(libraries.len() >= 150, "{}", libraries.len());
        for (registry, package, says) in packages_table::NOT_MAINTAINED {
            assert!(library(*registry, package).is_some(), "{package}");
            assert!(!says.is_empty() && !says.contains('\u{2014}'));
            assert_eq!(not_maintained(*registry, package), Some(*says));
        }
    }
}
