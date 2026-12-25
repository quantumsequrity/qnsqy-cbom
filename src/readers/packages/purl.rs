//! The package URL of a package.
//!
//! After ECMA-427 (the specification of package URLs), clause 5, and the
//! definition of each type, in the repository `package-url/purl-spec` at
//! commit 09e295347a69409dcf9609d6ddbc6012b773ff40 of 22 December 2026. The
//! examples in the tests below are those that it publishes in `tests/types/`.

use crate::knowledge::packages::Registry;

/// Put a part of a package URL behind `out`: every byte but letters, digits
/// and `.-_~` is written with a percent sign, and a colon is not.
fn encode(part: &str, out: &mut String) {
    const DIGITS: &[u8; 16] = b"0123456789ABCDEF";
    for byte in part.bytes() {
        if byte.is_ascii_alphanumeric() || b".-_~:".contains(&byte) {
            out.push(char::from(byte));
        } else {
            out.push('%');
            for half in [byte >> 4, byte & 15] {
                out.push(char::from(
                    DIGITS.get(usize::from(half)).copied().unwrap_or(b'0'),
                ));
            }
        }
    }
}

/// The package URL of a package, in the version that is given. `space` is the
/// system that a package of a system is made for (`debian`, `fedora`,
/// `alpine`); the other registries have their names from `package` alone.
/// `None` where the type wants a part that is not known.
pub(super) fn purl(
    registry: Registry,
    space: Option<&str>,
    package: &str,
    version: Option<&str>,
    qualifiers: &[(&str, &str)],
) -> Option<String> {
    let mut out = format!("pkg:{}/", registry.purl_type());
    let of_a_system = matches!(
        registry,
        Registry::Debian | Registry::Fedora | Registry::Alpine
    );
    let package = match registry {
        Registry::PyPi => registry.key(package).into_owned(),
        // "Shall be lowercased" holds for Go too, where the module itself has
        // capitals: its own path stands in the property with the name.
        Registry::Go | Registry::Composer | Registry::Hex | Registry::Debian | Registry::Alpine => {
            package.to_ascii_lowercase()
        }
        Registry::Pub => package
            .to_ascii_lowercase()
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect(),
        _ => package.to_string(),
    };
    let (namespace, name) = match registry {
        Registry::Maven => package.split_once(':').map(|(a, b)| (Some(a), b))?,
        Registry::Npm | Registry::Composer | Registry::Go | Registry::Swift => {
            match package.rsplit_once('/') {
                Some((space, name)) => (Some(space), name),
                None if registry == Registry::Npm => (None, package.as_str()),
                None => return None,
            }
        }
        _ if of_a_system => (Some(space?), package.as_str()),
        _ => (None, package.as_str()),
    };
    if name.is_empty() {
        return None;
    }
    if let Some(namespace) = namespace {
        let mut any = false;
        for segment in namespace.split('/').filter(|segment| !segment.is_empty()) {
            let segment = if of_a_system {
                segment.to_ascii_lowercase()
            } else {
                segment.to_string()
            };
            encode(&segment, &mut out);
            out.push('/');
            any = true;
        }
        if !any {
            return None;
        }
    }
    encode(name, &mut out);
    if let Some(version) = version.filter(|version| !version.is_empty()) {
        out.push('@');
        encode(version, &mut out);
    }
    let mut qualifiers: Vec<_> = qualifiers
        .iter()
        .filter(|(_, value)| !value.is_empty())
        .collect();
    qualifiers.sort_unstable();
    for (at, (name, value)) in qualifiers.into_iter().enumerate() {
        out.push(if at == 0 { '?' } else { '&' });
        out.push_str(name);
        out.push('=');
        encode(value, &mut out);
    }
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_package_url_is_the_one_that_the_specification_publishes() {
        let plain = |registry, package, version| purl(registry, None, package, version, &[]);
        for (registry, package, version, url) in [
            (Registry::Cargo, "rand", "0.7.2", "pkg:cargo/rand@0.7.2"),
            (Registry::Cargo, "clap", "2.33.0", "pkg:cargo/clap@2.33.0"),
            (
                Registry::CocoaPods,
                "AFNetworking",
                "4.0.1",
                "pkg:cocoapods/AFNetworking@4.0.1",
            ),
            (
                Registry::Composer,
                "Laravel/Laravel",
                "5.5.0",
                "pkg:composer/laravel/laravel@5.5.0",
            ),
            (
                Registry::Conan,
                "openssl",
                "3.0.3",
                "pkg:conan/openssl@3.0.3",
            ),
            (
                Registry::Gem,
                "ruby-advisory-db-check",
                "0.12.4",
                "pkg:gem/ruby-advisory-db-check@0.12.4",
            ),
            (
                Registry::Go,
                "github.com/gorilla/context",
                "234fd47e07d1004f0aed9c",
                "pkg:golang/github.com/gorilla/context@234fd47e07d1004f0aed9c",
            ),
            (Registry::Hex, "jason", "1.1.2", "pkg:hex/jason@1.1.2"),
            (
                Registry::Maven,
                "org.apache.xmlgraphics:batik-anim",
                "1.9.1",
                "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1",
            ),
            (
                Registry::Maven,
                "mygroup:myartifact",
                "1.0.0 Final",
                "pkg:maven/mygroup/myartifact@1.0.0%20Final",
            ),
            (
                Registry::Npm,
                "@angular/animation",
                "12.3.1",
                "pkg:npm/%40angular/animation@12.3.1",
            ),
            (Registry::Npm, "foobar", "12.3.1", "pkg:npm/foobar@12.3.1"),
            (
                Registry::NuGet,
                "EnterpriseLibrary.Common",
                "6.0.1304",
                "pkg:nuget/EnterpriseLibrary.Common@6.0.1304",
            ),
            (
                Registry::Pub,
                "characters",
                "1.2.0",
                "pkg:pub/characters@1.2.0",
            ),
            (
                Registry::PyPi,
                "My.PyPI_.--._Package",
                "1.11.1.dev1",
                "pkg:pypi/my-pypi-package@1.11.1.dev1",
            ),
            (
                Registry::Swift,
                "github.com/RxSwiftCommunity/RxFlow",
                "2.12.4",
                "pkg:swift/github.com/RxSwiftCommunity/RxFlow@2.12.4",
            ),
            (Registry::Vcpkg, "bzip2", "1.0.8", "pkg:vcpkg/bzip2@1.0.8"),
        ] {
            assert_eq!(
                plain(registry, package, Some(version)).as_deref(),
                Some(url)
            );
        }
        assert_eq!(
            plain(Registry::Maven, "org.apache.commons:io", None).as_deref(),
            Some("pkg:maven/org.apache.commons/io")
        );
        // Swift: "namespace is required", "name is required".
        assert_eq!(plain(Registry::Swift, "Alamofire", Some("5.4.3")), None);
        assert_eq!(
            plain(Registry::Swift, "github.com/Alamofire/", Some("5.4.3")),
            None
        );
    }

    #[test]
    fn the_package_url_of_a_package_of_a_system_names_the_system() {
        for (registry, space, package, version, qualifiers, url) in [
            (
                Registry::Alpine,
                "alpine",
                "curl",
                "7.83.0-r0",
                &[("arch", "x86")][..],
                "pkg:apk/alpine/curl@7.83.0-r0?arch=x86",
            ),
            (
                Registry::Debian,
                "debian",
                "attr",
                "1:2.4.47-2+b1",
                &[("arch", "amd64")],
                "pkg:deb/debian/attr@1:2.4.47-2%2Bb1?arch=amd64",
            ),
            (
                Registry::Debian,
                "debian",
                "curl",
                "7.50.3-1",
                &[("distro", "jessie"), ("arch", "i386")],
                "pkg:deb/debian/curl@7.50.3-1?arch=i386&distro=jessie",
            ),
            (
                Registry::Fedora,
                "fedora",
                "centerim",
                "4.22.10-1.el6",
                &[("arch", "i686"), ("epoch", "1"), ("distro", "fedora-25")],
                "pkg:rpm/fedora/centerim@4.22.10-1.el6?arch=i686&distro=fedora-25&epoch=1",
            ),
        ] {
            assert_eq!(
                purl(registry, Some(space), package, Some(version), qualifiers).as_deref(),
                Some(url)
            );
        }
        assert_eq!(purl(Registry::Debian, None, "curl", Some("1"), &[]), None);
        assert_eq!(
            purl(
                Registry::Go,
                None,
                "github.com/ProtonMail/go-crypto",
                Some("v1.1.0"),
                &[]
            )
            .as_deref(),
            Some("pkg:golang/github.com/protonmail/go-crypto@v1.1.0")
        );
    }
}
