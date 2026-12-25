//! The files of Composer, Bundler, Mix, the Swift package manager, Conan and
//! vcpkg in which packages are named.
//!
//! The forms, read on 22 December 2026:
//!
//! - `composer.lock`: `res/composer-lock-schema.json` in the repository
//!   `composer/composer`;
//! - `Gemfile.lock` and `mix.lock`: those of `rails/rails` and `hexpm/hexpm`;
//! - `Package.resolved`: `ResolvedPackagesStore.swift` (folder `PackageGraph`) in
//!   the repository `swiftlang/swift-package-manager`, versions 1 to 3;
//! - `conan.lock`, `conanfile.txt`:
//!   <https://docs.conan.io/2/tutorial/versioning/lockfiles.html> and
//!   <https://docs.conan.io/2/reference/conanfile_txt.html>;
//! - `vcpkg.json`:
//!   <https://learn.microsoft.com/en-us/vcpkg/reference/vcpkg-json>, and
//!   `sourceparagraph.cpp` and `versiondeserializers.cpp` in the repository
//!   `microsoft/vcpkg-tool` for what it refuses.

use super::walk::{self, begins, name, Seen, Step};
use super::{asked, settled, How, Parts, Version};
use crate::knowledge::packages::Registry;
use std::collections::BTreeMap;

/// One package of a list, until its table ends.
#[derive(Default)]
struct Entry {
    package: Option<String>,
    version: Option<(String, u32)>,
    line: u32,
    /// A folder of the project itself
    own: bool,
}

/// `composer.lock`.
pub(super) fn composer_lock(text: &str, parts: &mut Parts) -> bool {
    let mut entry = Entry::default();
    walk::json(text, |path, seen, line| {
        if !matches!(name(path, 0), Some("packages" | "packages-dev")) {
            return;
        }
        match (path.len(), name(path, 2), name(path, 3), seen) {
            (3, Some("name"), _, Seen::Text(text)) => entry.package = Some(text.into_owned()),
            (3, Some("version"), _, Seen::Text(text)) => {
                entry.version = Some((text.into_owned(), line));
            }
            (4, Some("dist"), Some("type"), Seen::Text(kind)) => entry.own = kind == "path",
            (2, None, None, Seen::End) => {
                let entry = std::mem::take(&mut entry);
                if let (Some(package), Some((found, line)), false) =
                    (entry.package, entry.version, entry.own)
                {
                    // `dev-main` is a branch, and no version.
                    let found = settled(&found);
                    parts.add(Registry::Composer, &package, found, line, How::Locked);
                }
            }
            _ => {}
        }
    })
}

/// `composer.json`.
pub(super) fn composer_json(text: &str, parts: &mut Parts) -> bool {
    walk::json(text, |path, seen, line| {
        if let (2, Some("require" | "require-dev"), Some(package), Seen::Text(wanted)) =
            (path.len(), name(path, 0), name(path, 1), seen)
        {
            let wanted = asked(&wanted);
            parts.add(Registry::Composer, package, wanted, line, How::Wanted);
        }
    })
}

/// `Gemfile.lock`: below `specs:` a gem has four blanks in front, and what it
/// asks for itself has six.
pub(super) fn gemfile_lock(text: &str, parts: &mut Parts) -> bool {
    let mut section = "";
    let mut good = false;
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        if !row.starts_with(' ') {
            section = row.trim_end();
            good |= matches!(section, "GEM" | "GIT" | "PATH");
            continue;
        }
        let gem = row
            .strip_prefix("    ")
            .filter(|gem| !gem.starts_with(' ') && matches!(section, "GEM" | "GIT"));
        let Some((package, found)) = gem.and_then(|gem| gem.split_once(" (")) else {
            continue;
        };
        // `1.16.0-x86_64-linux`: behind the dash stands the platform.
        let found = found.trim_end().trim_end_matches(')');
        let found = settled(found.split('-').next().unwrap_or(found));
        let elsewhere = section == "GIT";
        parts.take(Registry::Gem, package, found, line, How::Locked, elsewhere);
    }
    good
}

/// `mix.lock`: `"jose": {:hex, :jose, "1.11.6", ...`.
pub(super) fn mix_lock(text: &str, parts: &mut Parts) -> bool {
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        let Some((app, value)) = row.trim_start().split_once(": {") else {
            continue;
        };
        if let Some(value) = value.strip_prefix(":hex, :") {
            // The name at Hex may be another one than that of the program.
            // The oldest form ends behind the version: `"1.0.0"},`.
            let ends = |c: char| "\"},".contains(c);
            let mut words = value.split(", ");
            let package = words.next().unwrap_or("").trim_matches(ends);
            let found = words.next().unwrap_or("").trim_matches(ends);
            let found = settled(found);
            parts.add(Registry::Hex, package, found, line, How::Locked);
        } else if value.starts_with(":git,") {
            let app = app.trim_matches('"');
            parts.take(Registry::Hex, app, Version::Open, line, How::Locked, true);
        }
    }
    text.trim_start().starts_with("%{")
}

/// The name of a Swift package in the table: the place of its repository
/// without the way to get there, which can hold a password.
fn place_of_repository(address: &str) -> String {
    let address = address.trim();
    let address = address.split_once("://").map_or(address, |(_, rest)| rest);
    let address = address.split_once('@').map_or(address, |(_, rest)| rest);
    let address = address.strip_suffix('/').unwrap_or(address);
    let address = address.strip_suffix(".git").unwrap_or(address);
    // `git@github.com:apple/swift-crypto.git`
    address.replacen(':', "/", 1)
}

/// `Package.resolved`: `pins`, in the first version below `object`.
pub(super) fn package_resolved(text: &str, parts: &mut Parts) -> bool {
    let mut entry = Entry::default();
    let mut good = false;
    let whole = walk::json(text, |path, seen, line| {
        let path = if name(path, 0) == Some("object") {
            path.get(1..).unwrap_or(&[])
        } else {
            path
        };
        if name(path, 0) != Some("pins") {
            return;
        }
        good = true;
        match (path.len(), name(path, 2), name(path, 3), seen) {
            (3, Some("location" | "repositoryURL"), _, Seen::Text(text)) => {
                entry.package = Some(place_of_repository(&text));
                entry.line = line;
            }
            (4, Some("state"), Some("version"), Seen::Text(text)) => {
                entry.version = Some((text.into_owned(), line));
            }
            (2, None, None, Seen::End) => {
                let entry = std::mem::take(&mut entry);
                if let Some(package) = entry.package {
                    // Without a version it is a branch or a commit.
                    let (found, line) = entry
                        .version
                        .map_or((Version::Open, entry.line), |(found, line)| {
                            (settled(&found), line)
                        });
                    parts.add(Registry::Swift, &package, found, line, How::Locked);
                }
            }
            _ => {}
        }
    });
    whole && good
}

/// `openssl/3.2.0#revision%time`, `openssl/[>=3 <4]`, `openssl/3.2.0@user/x`.
fn reference(text: &str, line: u32, how: How, parts: &mut Parts) {
    let Some((package, rest)) = text.trim().split_once('/') else {
        return;
    };
    let range = rest.strip_prefix('[').and_then(|rest| rest.split_once(']'));
    let (found, behind) = match range {
        Some((range, behind)) => (asked(range), behind),
        None => {
            let end = rest.find(['#', '@', '%', ' ']).unwrap_or(rest.len());
            let (found, behind) = rest.split_at_checked(end).unwrap_or((rest, ""));
            (settled(found), behind)
        }
    };
    // With a user behind it, it is not the one of Conan Center. `@_/_` says
    // that there is none.
    let user = behind.strip_prefix('@').unwrap_or("");
    let elsewhere = !user.is_empty() && !user.starts_with('#') && !user.starts_with("_/_");
    parts.take(Registry::Conan, package, found, line, how, elsewhere);
}

/// `conan.lock` since version 2.
pub(super) fn conan_lock(text: &str, parts: &mut Parts) -> bool {
    let mut good = false;
    let whole = walk::json(text, |path, seen, line| {
        if !matches!(
            name(path, 0),
            Some("requires" | "build_requires" | "python_requires")
        ) {
            return;
        }
        good = true;
        if let (2, Seen::Text(text)) = (path.len(), seen) {
            reference(&text, line, How::Locked, parts);
        }
    });
    whole && good
}

/// `conanfile.txt`: the sections in which other packages are asked for.
pub(super) fn conanfile(text: &str, parts: &mut Parts) -> bool {
    let mut wanted = false;
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        let row = row.split(" #").next().unwrap_or(row).trim();
        if row.starts_with('#') {
            continue;
        }
        if row.starts_with('[') && row.ends_with(']') {
            wanted = matches!(
                row,
                "[requires]" | "[tool_requires]" | "[build_requires]" | "[test_requires]"
            );
        } else if wanted {
            reference(row, line, How::Wanted, parts);
        }
    }
    true
}

/// `vcpkg.json`: `dependencies`, and the versions set in `overrides`. There
/// each package stands once, with one version under one of four names. vcpkg
/// refuses a file with more, and nothing in it says which version was meant.
pub(super) fn vcpkg(text: &str, parts: &mut Parts) -> bool {
    let mut entry = Entry::default();
    let mut versions = 0;
    let mut overrides: Vec<(String, Version, u32)> = Vec::new();
    let mut sound = true;
    let whole = walk::json(text, |path, seen, line| {
        // What a feature needs is asked for in the same form.
        let of_feature = (name(path, 0), name(path, 2)) == (Some("features"), Some("dependencies"));
        let path = path.get(if of_feature { 2.. } else { 0.. }).unwrap_or(path);
        let wanted = begins(path, &["dependencies"]);
        if !(wanted || begins(path, &["overrides"])) || path.get(1) != Some(&Step::Item) {
            return;
        }
        match (path.len(), name(path, 2), seen) {
            // Which version it is follows from the baseline of the registry.
            (2, None, Seen::Text(text)) => {
                parts.add(Registry::Vcpkg, &text, Version::Open, line, How::Wanted);
            }
            (3, Some("name"), Seen::Text(text)) => {
                entry.package = Some(text.into_owned());
                entry.line = line;
            }
            (3, Some(key), Seen::Text(text)) if is_version(key, wanted) => {
                // `1.2.3#7`: behind the sign is the version of the port.
                let found = text.split('#').next().unwrap_or("").to_string();
                entry.version = Some((found, line));
                versions += 1;
            }
            (2, None, Seen::End) => {
                let mut entry = std::mem::take(&mut entry);
                if std::mem::take(&mut versions) > 1 {
                    entry.version = None;
                    sound = false;
                }
                let Some(package) = entry.package else { return };
                let (found, line) = match entry.version {
                    Some((found, line)) if wanted => (asked(&format!(">={found}")), line),
                    Some((found, line)) => (settled(&found), line),
                    None => (Version::Open, entry.line),
                };
                if wanted {
                    parts.add(Registry::Vcpkg, &package, found, line, How::Wanted);
                } else {
                    overrides.push((package, found, line));
                }
            }
            _ => {}
        }
    });
    let mut count: BTreeMap<String, usize> = BTreeMap::new();
    for (package, _, _) in &overrides {
        *count.entry(package.clone()).or_default() += 1;
    }
    for (package, found, line) in overrides {
        let once = count.get(&package) == Some(&1);
        sound &= once;
        let found = if once { found } else { Version::Open };
        parts.add(Registry::Vcpkg, &package, found, line, How::Set);
    }
    // In the order of the file, whatever stands first in it.
    parts.list.sort_by_key(|part| part.line);
    whole && sound
}

/// The names of a version: of what a dependency asks for at the least, and of
/// what an override sets.
fn is_version(key: &str, wanted: bool) -> bool {
    if wanted {
        key == "version>="
    } else {
        [
            "version",
            "version-semver",
            "version-date",
            "version-string",
        ]
        .contains(&key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_place_of_a_repository_holds_nothing_of_the_way_there() {
        for address in [
            "https://github.com/apple/swift-crypto.git",
            "https://github.com/apple/swift-crypto",
            "https://user:filler@github.com/apple/swift-crypto.git",
            "git@github.com:apple/swift-crypto.git",
            "ssh://git@github.com/apple/swift-crypto/",
        ] {
            assert_eq!(
                place_of_repository(address),
                "github.com/apple/swift-crypto",
                "{address}"
            );
        }
        // The name of a branch is no version.
        assert_eq!(settled("main"), Version::Open);
    }

    #[test]
    fn an_override_of_vcpkg_has_its_version_behind_one_of_four_names() {
        use crate::readers::packages::tests::whole;
        let of = |members: &str| {
            whole(
                "vcpkg.json",
                &format!("{{\"dependencies\": [\"zlib\"],\n\"overrides\": [{{{members}}}]}}"),
            )
        };
        for (name, version) in [
            ("version", "3.1.1"),
            ("version-semver", "3.1.1"),
            ("version-date", "2024-01-01"),
            ("version-date", "2024-01-01.2"),
            ("version-string", "3.1.1"),
        ] {
            let expected = [format!("2 Botan {version} (vcpkg)")];
            for members in [
                format!("\"name\": \"botan\", \"{name}\": \"{version}\""),
                format!("\"{name}\": \"{version}#3\", \"name\": \"botan\""),
            ] {
                assert_eq!(of(&members), expected, "{members}");
            }
        }
        assert_eq!(
            of("\"name\": \"botan\", \"$version-date\": \"2024-01-01\""),
            ["2 Botan (vcpkg, version not settled)"]
        );
    }
}
