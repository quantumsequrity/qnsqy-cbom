//! Files in which a project or a system names the packages that it is made of:
//! which cryptographic libraries are among them, and in which version.
//!
//! These files are read for cryptographic libraries only, by the table in
//! [`crate::knowledge::packages`]. The other packages are not listed, and the
//! reports say so: this is no list of all software.
//!
//! A lock file states a version. A file that is written by hand states what is
//! asked for, and which version is taken is decided when the program is built:
//! such a range stays a range. Nothing is concluded from the name of a package
//! about the algorithms that the program uses.
//!
//! A version, a range and the name from the table reach an output, and nothing
//! else of the file: the address of a registry can hold a password.

mod dotnet;
mod go;
mod gradle;
mod installed;
mod java;
mod npm;
mod others;
pub(crate) mod purl;
mod python;
mod rust;
pub(in crate::readers) mod walk;

use super::code;
use super::keys::public_id;
use super::Ctx;
use crate::error::Result;
use crate::fsio::FileView;
use crate::knowledge::packages::{self, Registry};
use crate::model::{Asset, AssetKind, Basis, Found, LibraryAsset, Occurrence};

/// What it looks for.
pub const ABOUT: &str = "Package files and lock files of npm, Yarn, pnpm, pip, Poetry, uv, PDM, \
     Pipenv, Cargo, Go, Maven, Gradle, NuGet, Composer, Bundler, Mix, Swift, Conan and vcpkg, and \
     the lists of installed packages of dpkg and apk, of Python and in Java archives: the \
     cryptographic libraries among the packages that they name, with the version or the range. \
     No other package is listed, and no algorithm is concluded from a name";

/// The property that says how an entry was found, and its value here.
pub const FOUND_BY: &str = code::FOUND_BY;
/// See [`FOUND_BY`].
pub const PACKAGE_FILE: &str = "package file";
/// The property with the package URL.
pub const PURL: &str = "package.purl";
/// The property with the name of the package in its registry.
pub const PACKAGE: &str = "package.name";
/// The property with the registry.
pub const REGISTRY: &str = "package.registry";
/// The property with the versions that are asked for, where the file settles
/// none.
pub const ASKED_FOR: &str = "package.askedFor";
/// The property with what the registry says of a package that nobody maintains.
pub const NOT_MAINTAINED: &str = "library.notMaintained";
/// The property of a package that does not come from its registry.
pub const FROM_ELSEWHERE: &str = "package.fromElsewhere";

/// The most entries taken from one file.
const MOST_PARTS: usize = 20_000;
/// The longest version or range that is taken.
const LONGEST: usize = 64;

/// What a report says about the package files that were read.
#[must_use]
pub fn statement(files: u64) -> String {
    let read = if files == 1 { "file was" } else { "files were" };
    format!(
        "Package files: {files} {read} read, for cryptographic libraries only. No other package \
         in them is listed. Which algorithms a program takes from a library is not known from \
         its name."
    )
}

/// Whether an entry is a library that a package file names.
#[must_use]
pub fn is_from_package(asset: &Asset) -> bool {
    asset
        .properties
        .get(FOUND_BY)
        .is_some_and(|found| found == PACKAGE_FILE)
}

/// What a file says of the version of a package.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Version {
    /// This one
    Is(String),
    /// One of these
    Asked(String),
    /// Nothing that settles it
    Open,
}

/// How a file names a package.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum How {
    /// The version is settled in a lock file or in a list that a build made
    Locked,
    /// The project asks for it
    Wanted,
    /// The version is set for the case that a part of the project asks for it
    Set,
    /// The package lies there
    Installed,
}

/// A cryptographic library that a file names as a package.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Part {
    found: packages::Package,
    /// The name as the file has it, where the registry has several for one
    /// library (`/v5` of a Go module)
    package: String,
    version: Version,
    line: u32,
    how: How,
    /// From a repository, a folder or an address, and not from the registry
    elsewhere: bool,
}

/// What was found in one file.
#[derive(Debug, Default)]
struct Parts {
    list: Vec<Part>,
    /// Whether there were more than are taken
    more: bool,
}

impl Parts {
    /// Take a package when it is a cryptographic library.
    fn add(&mut self, registry: Registry, package: &str, version: Version, line: u32, how: How) {
        self.take(registry, package, version, line, how, false);
    }

    fn take(
        &mut self,
        registry: Registry,
        package: &str,
        version: Version,
        line: u32,
        how: How,
        elsewhere: bool,
    ) {
        let Some(found) = packages::library(registry, package) else {
            return;
        };
        if self.list.len() >= MOST_PARTS {
            self.more = true;
            return;
        }
        // Only a Go module has more to its name than the table says.
        let package = match registry {
            Registry::Go => package.to_string(),
            _ => found.package.to_string(),
        };
        self.list.push(Part {
            found,
            package,
            version,
            line,
            how,
            elsewhere,
        });
    }
}

/// A version as a file writes it: it begins with a digit, or with a `v` and a
/// digit, and holds nothing that no version has. An address is none.
fn version(text: &str) -> Option<String> {
    let text = text.trim();
    let digits = text.strip_prefix(['v', 'V']).unwrap_or(text);
    // A long text without a dot is a number of something else.
    let good = text.len() <= LONGEST
        && (text.contains('.') || text.len() <= 12)
        && digits.starts_with(|c: char| c.is_ascii_digit())
        && text
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || b".-+_~:!".contains(&c));
    good.then(|| text.to_string())
}

/// What is asked for, when each part of it is a version with signs around it.
/// Everything else (an address, a folder, a variable, a word) is not shown.
fn range(text: &str) -> Option<String> {
    let text = text.trim();
    if text.is_empty() || text.len() > LONGEST {
        return None;
    }
    let signs = |c: char| c.is_ascii_whitespace() || "|,()[]^~<>=!".contains(c);
    let good = text.split(signs).all(|part| {
        matches!(
            part,
            "" | "-" | "*" | "x" | "X" | "+" | "latest" | "next" | "latest.release"
        ) || version(part).is_some()
            || part
                .strip_suffix('*')
                .and_then(|part| part.strip_suffix(['.', '-']))
                .is_some_and(|part| version(part).is_some())
    });
    good.then(|| text.split_ascii_whitespace().collect::<Vec<_>>().join(" "))
}

/// The version that is settled, or nothing.
fn settled(text: &str) -> Version {
    version(text).map_or(Version::Open, Version::Is)
}

/// What is asked for, or nothing.
fn asked(text: &str) -> Version {
    range(text).map_or(Version::Open, Version::Asked)
}

/// A reader of one form of file. Whether it was read to its end.
type Read = fn(&str, &mut Parts) -> bool;

/// The reader for a file, by its name.
fn reader(view: &FileView) -> Option<Read> {
    let name = view.name();
    Some(match name {
        "package.json" => match npm::place(view.rel()) {
            npm::Place::Own => npm::package_json,
            npm::Place::Installed => npm::installed,
            npm::Place::Inside => return None,
        },
        "package-lock.json" | "npm-shrinkwrap.json" | ".package-lock.json" => npm::package_lock,
        "yarn.lock" => npm::yarn_lock,
        "pnpm-lock.yaml" => npm::pnpm_lock,
        "pyproject.toml" => python::pyproject,
        "pipfile" => python::pipfile,
        "pipfile.lock" => python::pipfile_lock,
        "poetry.lock" => python::poetry_lock,
        "uv.lock" | "pdm.lock" => python::lock,
        "cargo.toml" => rust::manifest,
        "cargo.lock" => rust::lock,
        "go.mod" => go::module,
        "modules.txt" if view.place().ends_with("vendor/modules.txt") => go::vendored,
        "composer.lock" => others::composer_lock,
        "composer.json" => others::composer_json,
        "gemfile.lock" | "gems.locked" => others::gemfile_lock,
        "mix.lock" => others::mix_lock,
        "package.resolved" => others::package_resolved,
        "conan.lock" => others::conan_lock,
        "conanfile.txt" => others::conanfile,
        "vcpkg.json" => others::vcpkg,
        // In an archive it is that of a library, which says its own name in
        // the file beside it.
        "pom.xml" if view.place().contains("META-INF/maven/") => return None,
        "pom.xml" => java::pom,
        "pom.properties" if view.place().contains("META-INF/maven/") => installed::maven,
        "metadata" if view.place().ends_with(".dist-info/METADATA") => installed::python,
        "pkg-info" if view.place().contains(".egg-info/") => installed::python,
        "status" if view.place().ends_with("dpkg/status") => installed::dpkg,
        "installed" if view.place().ends_with("apk/db/installed") => installed::apk,
        _ if view.place().contains("dpkg/status.d/") && view.ext() != "md5sums" => installed::dpkg,
        "build.gradle" => gradle::groovy,
        "build.gradle.kts" => gradle::kotlin,
        "gradle.lockfile" | "buildscript-gradle.lockfile" => java::gradle_lock,
        "packages.lock.json" => dotnet::lock,
        "packages.config" => dotnet::config,
        "directory.packages.props" | "directory.build.props" | "directory.build.targets" => {
            dotnet::project
        }
        _ => match view.ext() {
            "txt" | "in" if python::is_requirements(view.place()) => {
                if name.contains("constraints") {
                    python::constraints
                } else {
                    python::requirements
                }
            }
            "toml" if name.ends_with(".versions.toml") => java::catalog,
            "csproj" | "fsproj" | "vbproj" => dotnet::project,
            "json" if name.ends_with(".deps.json") => dotnet::deps,
            _ => return None,
        },
    })
}

/// Whether a file names packages: `Some(true)` for one that holds nothing but
/// names, versions and checksums, `Some(false)` for one that can also hold
/// settings and commands of a project.
pub(super) fn names_packages(view: &FileView) -> Option<bool> {
    if view.name() == "go.sum" {
        return Some(true);
    }
    reader(view)?;
    let of_a_project = matches!(
        view.name(),
        "package.json"
            | "pyproject.toml"
            | "cargo.toml"
            | "composer.json"
            | "pom.xml"
            | "build.gradle"
            | "build.gradle.kts"
            | "directory.build.props"
            | "directory.build.targets"
    ) || matches!(view.ext(), "csproj" | "fsproj" | "vbproj");
    Some(!of_a_project)
}

/// Look for cryptographic libraries in one file that names packages.
pub fn read(view: &mut FileView, cx: &Ctx<'_>, out: &mut Found) -> Result<()> {
    let Some(read) = reader(view) else {
        return Ok(());
    };
    let rel = view.rel().to_string();
    out.packages_read = true;
    let Some(data) = view.full(cx.limits.max_file_bytes)? else {
        out.partly_read = true;
        return Ok(());
    };
    let Ok(text) = std::str::from_utf8(data) else {
        out.partly_read = true;
        return Ok(());
    };
    // An empty file names nothing, and is no damaged one.
    if text.trim().is_empty() {
        return Ok(());
    }
    let mut parts = Parts::default();
    let whole = read(text, &mut parts);
    out.partly_read |= !whole || parts.more;
    for part in parts.list {
        out.add(entry(&rel, part));
    }
    Ok(())
}

/// The identifier of an entry. Where it would lose signs of the text, a part
/// of a hash keeps two texts apart.
fn reference(text: &str) -> String {
    let kept = |c: u8| c.is_ascii_alphanumeric() || b".-+_@/: ".contains(&c);
    if text.len() <= 90 && text.bytes().all(kept) {
        return super::program::library_ref(text);
    }
    let start: String = text.chars().take(70).collect();
    let id = public_id(text.as_bytes());
    super::program::library_ref(&format!("{start}-{}", id.get(..12).unwrap_or(&id)))
}

/// Where a package is from, and its name there where the library has another
/// one: `npm`, `Maven package org.bouncycastle:bcprov-jdk18on`.
fn origin(found: packages::Package, elsewhere: bool) -> String {
    let registry = found.registry.shown();
    let same = found.library.eq_ignore_ascii_case(found.package);
    match (elsewhere, same) {
        (false, true) => registry.to_string(),
        (false, false) if registry.ends_with(" package") => format!("{registry} {}", found.package),
        (false, false) => format!("{registry} package {}", found.package),
        (true, _) if found.registry == Registry::Go => {
            "Go module, another one stands in for it".to_string()
        }
        (true, true) => format!("package not from {registry}"),
        (true, false) => format!("package {} not from {registry}", found.package),
    }
}

/// The entry for a library in a package file.
fn entry(rel: &str, part: Part) -> Asset {
    let Part {
        found,
        package,
        version,
        line,
        how,
        elsewhere,
    } = part;
    let registry = found.registry;
    let library = found.library;
    let origin = origin(found, elsewhere);
    let kind = registry.purl_type();
    let other = if elsewhere { "-elsewhere" } else { "" };
    const LATER: &str = "which version is taken is settled when the program is built";
    let (name, id, says) = match &version {
        // The reader of programs names a module of Go and its version in the
        // same way: one module in one version is one entry.
        Version::Is(version) if registry == Registry::Go => {
            let title = format!("{library} {version}");
            (title.clone(), title, "requires this version".to_string())
        }
        Version::Is(version) => (
            format!("{library} {version} ({origin})"),
            format!("{kind}-{package}-{version}{other}"),
            match how {
                How::Locked => "settled in this version",
                How::Wanted => "asked for in exactly this version",
                How::Set => "this version is set for the parts of the project that ask for it",
                How::Installed => "installed in this version",
            }
            .to_string(),
        ),
        Version::Asked(range) => (
            format!("{library} {range} ({origin}, asked for)"),
            format!("{kind}-{package}-asked:{range}{other}"),
            match how {
                How::Set => format!("set for the parts of the project that ask for it; {LATER}"),
                _ => format!("asked for; {LATER}"),
            },
        ),
        Version::Open => (
            format!("{library} ({origin}, version not settled)"),
            format!("{kind}-{package}-open{other}"),
            "named without a version that this file settles".to_string(),
        ),
    };
    let from = if elsewhere {
        ", from a repository, an address or an archive"
    } else {
        ""
    };
    let place = Occurrence::at(rel)
        .line(line)
        .symbol(package.clone())
        .context(format!("package file: {says}{from}"));
    let settled = match &version {
        Version::Is(version) => Some(version.clone()),
        _ => None,
    };
    let purl = (!elsewhere)
        .then(|| purl::purl(registry, None, &package, settled.as_deref(), &[]))
        .flatten();
    let mut asset = Asset::new(
        reference(&id),
        name,
        AssetKind::Library(LibraryAsset {
            library: library.to_string(),
            version: settled,
        }),
        Basis::Read,
        place,
    )
    .with(FOUND_BY, PACKAGE_FILE)
    .with(REGISTRY, registry.shown())
    .with(PACKAGE, package);
    if let Some(purl) = purl {
        asset = asset.with(PURL, purl);
    }
    if let Version::Asked(range) = version {
        asset = asset.with(ASKED_FOR, range);
    }
    if elsewhere {
        asset = asset.with(FROM_ELSEWHERE, "true");
    }
    if let Some(says) = packages::not_maintained(registry, found.package) {
        asset = asset.with(NOT_MAINTAINED, says);
    }
    asset.used_directly = true;
    asset
}

#[cfg(test)]
pub(crate) mod tests;
