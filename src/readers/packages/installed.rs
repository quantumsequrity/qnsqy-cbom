//! Lists of installed packages, and the files in which an installed package
//! says its own name and version.
//!
//! The forms, read on 22 December 2026:
//!
//! - `var/lib/dpkg/status`: Debian Policy, chapter 5, "Control files and
//!   their fields" (<https://www.debian.org/doc/debian-policy/ch-controlfields.html>).
//!   The table of this tool has the names of source packages. "The source
//!   package name may be followed by a version number in parentheses", and the
//!   field is missing where name and version are those of the package;
//! - `lib/apk/db/installed`: the source of apk-tools, `src/package.c`: `P` is
//!   the name, `V` the version and `o` the package that it was built from;
//! - Python: <https://packaging.python.org/en/latest/specifications/recording-installed-packages/>
//!   and `core-metadata/` beside it;
//! - `pom.properties` in a Java archive:
//!   <https://maven.apache.org/shared/maven-archiver/>.
//!
//! None of the first two says which system it is from, so these packages have
//! no package URL: it would have to name the system.

use super::{settled, How, Parts};
use crate::knowledge::packages::Registry;

/// One package of a list, until its paragraph ends.
#[derive(Default)]
struct Entry<'a> {
    name: Option<&'a str>,
    version: Option<(&'a str, u32)>,
    source: Option<&'a str>,
    removed: bool,
}

impl Entry<'_> {
    fn finish(&mut self, registry: Registry, parts: &mut Parts) {
        let entry = std::mem::take(self);
        let (Some(name), Some((version, line)), false) = (entry.name, entry.version, entry.removed)
        else {
            return;
        };
        let source = entry.source.unwrap_or(name);
        // `openssl (3.0.2-1)`
        let (source, version) = match source.split_once('(') {
            Some((source, version)) => (source.trim(), version.trim_end_matches(')')),
            None => (source, version),
        };
        parts.add(registry, source, settled(version), line, How::Installed);
    }
}

/// `var/lib/dpkg/status`, and the files of `status.d` in images without a
/// package manager.
pub(super) fn dpkg(text: &str, parts: &mut Parts) -> bool {
    let mut entry = Entry::default();
    let mut good = false;
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        if row.trim().is_empty() {
            entry.finish(Registry::Debian, parts);
            continue;
        }
        // A field that goes on.
        if row.starts_with([' ', '\t']) {
            continue;
        }
        let Some((field, value)) = row.split_once(':') else {
            continue;
        };
        let value = value.trim();
        match field {
            "Package" => {
                good = true;
                entry.name = Some(value);
            }
            "Version" => entry.version = Some((value, line)),
            "Source" => entry.source = Some(value),
            // `deinstall ok config-files`: only its settings are left.
            "Status" => entry.removed = !value.ends_with(" installed"),
            _ => {}
        }
    }
    entry.finish(Registry::Debian, parts);
    good
}

/// `lib/apk/db/installed`.
pub(super) fn apk(text: &str, parts: &mut Parts) -> bool {
    let mut entry = Entry::default();
    let mut good = false;
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        if row.is_empty() {
            entry.finish(Registry::Alpine, parts);
            continue;
        }
        match row.split_once(':') {
            Some(("P", value)) => {
                good = true;
                entry.name = Some(value);
            }
            Some(("V", value)) => entry.version = Some((value, line)),
            Some(("o", value)) => entry.source = Some(value),
            _ => {}
        }
    }
    entry.finish(Registry::Alpine, parts);
    good
}

/// `METADATA` in a folder `.dist-info`, `PKG-INFO` in a folder `.egg-info`.
pub(super) fn python(text: &str, parts: &mut Parts) -> bool {
    let mut entry = Entry::default();
    // An empty line ends the fields: behind it stands the description.
    for (line, row) in (1u32..).zip(text.lines().take_while(|row| !row.is_empty())) {
        match row.split_once(':') {
            Some(("Name", value)) => entry.name = Some(value.trim()),
            Some(("Version", value)) => entry.version = Some((value.trim(), line)),
            _ => {}
        }
    }
    let good = entry.name.is_some() && entry.version.is_some();
    entry.finish(Registry::PyPi, parts);
    good
}

/// `META-INF/maven/group/artifact/pom.properties`.
pub(super) fn maven(text: &str, parts: &mut Parts) -> bool {
    let (mut group, mut artifact, mut version) = (None, None, None);
    for (line, row) in (1u32..).zip(text.lines()) {
        match row.split_once('=') {
            Some(("groupId", value)) => group = Some(value.trim()),
            Some(("artifactId", value)) => artifact = Some(value.trim()),
            Some(("version", value)) => version = Some((value.trim(), line)),
            _ => {}
        }
    }
    let (Some(group), Some(artifact), Some((version, line))) = (group, artifact, version) else {
        return false;
    };
    let package = format!("{group}:{artifact}");
    parts.add(
        Registry::Maven,
        &package,
        settled(version),
        line,
        How::Installed,
    );
    true
}
