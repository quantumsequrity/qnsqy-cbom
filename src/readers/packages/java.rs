//! The files of Maven and Gradle in which libraries are named, but for the
//! build file of Gradle ([`super::gradle`]).
//!
//! The forms, read on 22 December 2026:
//!
//! - `pom.xml`: <https://maven.apache.org/pom.html>. A plain version there is
//!   the one that is taken for what the project itself names ("nearest
//!   definition"); one in brackets is a range;
//! - `gradle.lockfile`:
//!   <https://docs.gradle.org/current/userguide/dependency_locking.html>;
//! - `libs.versions.toml`:
//!   <https://docs.gradle.org/current/userguide/version_catalogs.html>, and
//!   what counts of several versions in one entry in the source of Gradle
//!   (`TomlCatalogFileParser`, `DefaultVersionCatalogBuilder` and
//!   `DefaultMutableVersionConstraint`), read on 24 December 2026.

use super::walk::{self, begins, name, Seen, Step};
use super::{asked, settled, version, How, Parts, Version};
use crate::knowledge::packages::Registry::Maven;
use crate::readers::services::xml::{parse, Element};
use std::collections::HashMap;

/// The deepest element of a `pom.xml` that is looked at.
const DEEPEST: usize = 16;

/// The text of an element inside another one.
fn text_of<'a>(of: &Element<'a>, name: &str) -> Option<&'a str> {
    of.child(name).map(|found| found.text)
}

/// `pom.xml`.
pub(super) fn pom(text: &str, parts: &mut Parts) -> bool {
    let Some(roots) = parse(text) else {
        return false;
    };
    for root in &roots {
        let mut names: HashMap<&str, &str> = HashMap::new();
        for group in root.children.iter().filter(|e| e.name == "properties") {
            names.extend(group.children.iter().map(|e| (e.name, e.text)));
        }
        let own = text_of(root, "version").or_else(|| {
            root.child("parent")
                .and_then(|parent| text_of(parent, "version"))
        });
        if let Some(own) = own {
            names.entry("project.version").or_insert(own);
        }
        // A dependency without a version has the one that `dependencyManagement`
        // of the same file sets for it.
        let mut set = HashMap::new();
        versions_set(root, &names, false, 0, &mut set);
        dependencies(root, &names, &set, (false, 0), parts);
    }
    true
}

/// The versions that `dependencyManagement` sets, by package.
fn versions_set<'a>(
    of: &Element<'a>,
    names: &HashMap<&str, &'a str>,
    managed: bool,
    depth: usize,
    out: &mut HashMap<String, &'a str>,
) {
    if depth > DEEPEST {
        return;
    }
    for element in &of.children {
        if element.name != "dependency" {
            let managed = managed || element.name == "dependencyManagement";
            versions_set(element, names, managed, depth + 1, out);
            continue;
        }
        let of = |name| text_of(element, name);
        if let (true, Some(group), Some(artifact), Some(version)) =
            (managed, of("groupId"), of("artifactId"), of("version"))
        {
            let package = format!("{}:{}", valued(group, names), valued(artifact, names));
            out.entry(package).or_insert(version);
        }
    }
}

fn dependencies(
    of: &Element<'_>,
    names: &HashMap<&str, &str>,
    set: &HashMap<String, &str>,
    (managed, depth): (bool, usize),
    parts: &mut Parts,
) {
    if depth > DEEPEST {
        return;
    }
    for element in &of.children {
        if element.name != "dependency" {
            let managed = managed || element.name == "dependencyManagement";
            dependencies(element, names, set, (managed, depth + 1), parts);
            continue;
        }
        let (Some(group), Some(artifact)) =
            (text_of(element, "groupId"), text_of(element, "artifactId"))
        else {
            continue;
        };
        let package = format!("{}:{}", valued(group, names), valued(artifact, names));
        let stated = element.child("version");
        let line = stated.map_or(element.line, |version| version.line);
        let text = stated
            .map(|stated| stated.text)
            .or_else(|| set.get(&package).copied());
        let wanted = text.map_or(Version::Open, |text| {
            let text = valued(text, names);
            // `[1.2]` is one version, `[1.2,1.3)` is a range.
            let one = text
                .strip_prefix('[')
                .and_then(|text| text.strip_suffix(']'))
                .unwrap_or(text);
            match version(one) {
                Some(one) => Version::Is(one),
                None => asked(text),
            }
        });
        let how = if managed { How::Set } else { How::Wanted };
        parts.add(Maven, &package, wanted, line, how);
    }
}

/// `${name}` with the value that the same file gives it. One that stands for
/// another one is followed a few times.
fn valued<'a>(text: &'a str, names: &HashMap<&str, &'a str>) -> &'a str {
    let mut text = text.trim();
    for _ in 0..4 {
        let Some(name) = text
            .strip_prefix("${")
            .and_then(|text| text.strip_suffix('}'))
        else {
            return text;
        };
        let Some(value) = names.get(name) else {
            return text;
        };
        text = value.trim();
    }
    text
}

/// `gradle.lockfile`: `group:name:1.2=compileClasspath,runtimeClasspath`.
pub(super) fn gradle_lock(text: &str, parts: &mut Parts) -> bool {
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        let row = row.trim();
        if row.starts_with('#') {
            continue;
        }
        let stated = row.split('=').next().unwrap_or(row);
        if let Some((package, found)) = stated.rsplit_once(':') {
            parts.add(Maven, package, settled(found), line, How::Locked);
        }
    }
    true
}

/// What a catalog says of one version: a text, or a table with the names of a
/// rich version. The order in which the names stand has no meaning.
#[derive(Default)]
struct Rich {
    /// `"1.2"`
    plain: Option<String>,
    strictly: Option<String>,
    require: Option<String>,
    prefer: Option<String>,
    /// The name of an entry in `[versions]`
    by_name: Option<String>,
    reject: Vec<String>,
    reject_all: bool,
    /// Set twice, or cut off before its end
    unsure: bool,
}

impl Rich {
    /// Take a value with the names that lead to it inside the version. False
    /// when it was set before, which no TOML file may do.
    fn take(&mut self, inside: &[Step<'_>], value: &str) -> bool {
        let in_a_table = self.strictly.is_some()
            || self.require.is_some()
            || self.prefer.is_some()
            || self.by_name.is_some();
        let (place, against) = match (inside.len(), name(inside, 0)) {
            (0, _) => (&mut self.plain, in_a_table),
            (1, Some("strictly")) => (&mut self.strictly, self.plain.is_some()),
            (1, Some("require")) => (&mut self.require, self.plain.is_some()),
            (1, Some("prefer")) => (&mut self.prefer, self.plain.is_some()),
            (1, Some("ref")) => (&mut self.by_name, self.plain.is_some()),
            (1, Some("rejectAll")) => {
                self.reject_all |= value == "true";
                return true;
            }
            (1 | 2, Some("reject")) => {
                self.reject.push(value.trim().to_string());
                return true;
            }
            _ => return true,
        };
        if against || place.is_some() {
            self.unsure = true;
            return false;
        }
        *place = Some(value.to_string());
        true
    }

    /// The version that counts: `strictly` takes the place of `require`, and
    /// `prefer` only chooses among what these two leave open. One that is
    /// refused in the same entry is none.
    fn stated(&self) -> Option<&str> {
        if self.unsure || self.reject_all {
            return None;
        }
        let stated = [&self.plain, &self.strictly, &self.require, &self.prefer]
            .into_iter()
            .find_map(Option::as_deref)?
            .trim();
        let refused = self.reject.iter().any(|no| no == "+" || no == stated);
        (!refused).then_some(stated)
    }
}

/// An entry in `[libraries]` of a catalog.
#[derive(Default)]
struct Library {
    module: Option<String>,
    group: Option<String>,
    artifact: Option<String>,
    version: Rich,
    line: u32,
}

/// Where the last value of a catalog stands that is part of a rich version.
enum Within {
    Version(String),
    Library(usize),
}

/// The name of a version as Gradle compares it: `a-b`, `a_b` and `a.b` are one.
fn one_name(name: &str) -> String {
    name.replace(['-', '_'], ".")
}

/// `libs.versions.toml`: `[versions]` and `[libraries]`.
pub(super) fn catalog(text: &str, parts: &mut Parts) -> bool {
    let mut versions: HashMap<String, Rich> = HashMap::new();
    let mut entries: Vec<Library> = Vec::new();
    // The entry of a name. What belongs to it need not stand together.
    let mut places: HashMap<String, usize> = HashMap::new();
    let mut good = true;
    // Set as long as more can follow in a rich version.
    let mut within: Option<Within> = None;
    let whole = walk::toml(text, |path, seen, line| {
        let of_versions = begins(path, &["versions"]);
        let value = match seen {
            Seen::Text(value) => value,
            // No version is written without quotes.
            Seen::Bare(word @ "true") => word.into(),
            Seen::Bare(_) => "".into(),
            Seen::Begin | Seen::End => {
                // The end of a list in a rich version is not the end of it.
                if path.len() <= if of_versions { 2 } else { 3 } {
                    within = None;
                }
                return;
            }
        };
        within = None;
        let Some(alias) = name(path, 1) else { return };
        if of_versions {
            let inside = path.get(2..).unwrap_or_default();
            let alias = one_name(alias);
            let version = versions.entry(alias.clone()).or_default();
            good &= version.take(inside, &value);
            if !inside.is_empty() {
                within = Some(Within::Version(alias));
            }
            return;
        }
        if !begins(path, &["libraries"]) {
            return;
        }
        let new = |unsure| Library {
            line,
            version: Rich {
                unsure,
                ..Rich::default()
            },
            ..Library::default()
        };
        let mut at = *places.entry(alias.to_string()).or_insert_with(|| {
            entries.push(new(false));
            entries.len() - 1
        });
        let field = name(path, 2);
        let is_set = entries
            .get(at)
            .is_some_and(|entry| match (path.len(), field) {
                (2, _) | (3, Some("module")) => entry.module.is_some(),
                (3, Some("group")) => entry.group.is_some(),
                (3, Some("name")) => entry.artifact.is_some(),
                _ => false,
            });
        if is_set {
            // Two entries under one name: which one is meant is not known, so
            // both are shown and neither has a version.
            good = false;
            if let Some(entry) = entries.get_mut(at) {
                entry.version.unsure = true;
            }
            entries.push(new(true));
            at = entries.len() - 1;
            places.insert(alias.to_string(), at);
        }
        let Some(entry) = entries.get_mut(at) else {
            return;
        };
        match (path.len(), field) {
            (2, _) => {
                // `a = "group:name:1.2"`
                let mut words = value.splitn(3, ':').map(str::trim);
                let two = words.next().zip(words.next());
                entry.module = two.map(|(group, artifact)| format!("{group}:{artifact}"));
                // A fourth part is no version.
                if let Some(version) = words.next().filter(|text| !text.contains(':')) {
                    good &= entry.version.take(&[], version);
                }
            }
            (3, Some("module")) => {
                let words: Vec<&str> = value.split(':').map(str::trim).collect();
                entry.module = Some(words.join(":"));
            }
            (3, Some("group")) => entry.group = Some(value.into_owned()),
            (3, Some("name")) => entry.artifact = Some(value.into_owned()),
            (_, Some("version")) => {
                let inside = path.get(3..).unwrap_or_default();
                good &= entry.version.take(inside, &value);
                // Beside a `ref` nothing else counts.
                if !inside.is_empty() && entry.version.by_name.is_none() {
                    within = Some(Within::Library(at));
                }
            }
            _ => {}
        }
    });
    if !whole {
        // What is cut off could be the part that counts.
        let cut = match within {
            Some(Within::Version(alias)) => versions.get_mut(&alias),
            Some(Within::Library(at)) => entries.get_mut(at).map(|entry| &mut entry.version),
            None => None,
        };
        if let Some(version) = cut {
            version.unsure = true;
        }
    }
    for entry in entries {
        let package = match (entry.module, entry.group.zip(entry.artifact)) {
            (Some(module), _) => module,
            (None, Some((group, artifact))) => format!("{group}:{artifact}"),
            (None, None) => {
                // Gradle takes no such entry, `a.b = { ... }` among them.
                good = false;
                continue;
            }
        };
        let version = match &entry.version.by_name {
            Some(_) if entry.version.unsure => None,
            Some(name) => versions.get(&one_name(name)),
            None => Some(&entry.version),
        };
        let stated = version.and_then(Rich::stated);
        let wanted = stated.map_or(Version::Open, asked);
        parts.add(Maven, &package, wanted, entry.line, How::Set);
    }
    whole && good
}

#[cfg(test)]
mod tests {
    use crate::readers::packages::tests::{found, whole};

    const CATALOG: &str = "gradle/libs.versions.toml";

    /// The entry for java-jwt, without a version where it is empty.
    fn jwt(line: u32, version: &str) -> String {
        if version.is_empty() {
            return format!(
                "{line} Auth0 Java JWT (Maven package com.auth0:java-jwt, version not settled)"
            );
        }
        format!("{line} Auth0 Java JWT {version} (Maven package com.auth0:java-jwt, asked for)")
    }

    fn jbcrypt(line: u32, version: &str) -> String {
        format!("{line} jBCrypt {version} (Maven package org.mindrot:jbcrypt, asked for)")
    }

    /// What is in the braces of a rich version, and the version that counts.
    const RICH: &[(&str, &str)] = &[
        ("prefer = \"4.4.0\"", "4.4.0"),
        ("require = \"4.4.0\"", "4.4.0"),
        ("strictly = \"4.4.0\"", "4.4.0"),
        ("'prefer' = '4.4.0'", "4.4.0"),
        ("\"prefer\"\t=\t\"\"\"4.4.0\"\"\"", "4.4.0"),
        // The order of the names has no meaning.
        (
            "strictly = \"[4.0, 5.0[\", prefer = \"4.4.0\"",
            "[4.0, 5.0[",
        ),
        (
            "prefer = \"4.4.0\", strictly = \"[4.0, 5.0[\"",
            "[4.0, 5.0[",
        ),
        ("require = \"[4.0, 5.0[\", prefer = \"4.4.0\"", "[4.0, 5.0["),
        ("prefer = \"4.4.0\", require = \"[4.0, 5.0[\"", "[4.0, 5.0["),
        ("strictly = \"4.4.0\", require = \"4.3.0\"", "4.4.0"),
        ("require = \"4.3.0\", strictly = \"4.4.0\"", "4.4.0"),
        ("strictly = \"[4.0, 5.0[\"", "[4.0, 5.0["),
        // A stronger one that is not understood is not passed over.
        ("strictly = \"latest.integration\", prefer = \"4.4.0\"", ""),
        ("strictly = 4.4, prefer = \"4.4.0\"", ""),
        // What is refused.
        ("prefer = \"4.4.0\", reject = [\"4.3.0\", \"3.0\"]", "4.4.0"),
        (
            "reject = [\"4.3.0\"], strictly = \"[4.0, 5.0[\"",
            "[4.0, 5.0[",
        ),
        ("reject = [\"4.4.0\"], prefer = \"4.4.0\"", ""),
        ("reject = [\"4.4.0\"]", ""),
        ("prefer = \"4.4.0\", reject = [\"+\"]", ""),
        ("rejectAll = true, prefer = \"4.4.0\"", ""),
        ("rejectAll = false, prefer = \"4.4.0\"", "4.4.0"),
        ("", ""),
    ];

    #[test]
    fn a_rich_version_is_the_same_in_every_place_and_order() {
        for (rich, version) in RICH {
            let behind = "b = \"org.mindrot:jbcrypt:0.4\"\n";
            // Of its own, and by name before and behind the versions.
            let own = format!(
                "[libraries]\na = {{ module = \"com.auth0:java-jwt\", version = {{ {rich} }} }}\n{behind}"
            );
            assert_eq!(
                whole(CATALOG, &own),
                [jwt(2, version), jbcrypt(3, "0.4")],
                "{rich}"
            );
            let first = format!(
                "[libraries]\na = {{ version = {{ {rich} }}, name = \"java-jwt\", group = \"com.auth0\" }}\n{behind}"
            );
            assert_eq!(
                whole(CATALOG, &first),
                [jwt(2, version), jbcrypt(3, "0.4")],
                "{rich}"
            );
            let named = format!(
                "[versions]\nv = {{ {rich} }}\nw = \"9\"\n[libraries]\na = {{ module = \"com.auth0:java-jwt\", version.ref = \"v\" }}\n{behind}"
            );
            assert_eq!(
                whole(CATALOG, &named),
                [jwt(5, version), jbcrypt(6, "0.4")],
                "{rich}"
            );
            let later = format!(
                "[libraries]\na = {{ version = {{ ref = \"v\" }}, module = \"com.auth0:java-jwt\" }}\n{behind}[versions]\nv = {{ {rich} }}\n"
            );
            assert_eq!(
                whole(CATALOG, &later),
                [jwt(2, version), jbcrypt(3, "0.4")],
                "{rich}"
            );
            // As tables of their own, one name on a line.
            if !rich.contains(", ") || rich.contains('[') {
                continue;
            }
            let rows = rich.replace(", ", "\n");
            let tables = format!(
                "[versions.v]\n{rows}\n[libraries.a]\nmodule = \"com.auth0:java-jwt\"\n[libraries.c]\nmodule = \"com.auth0:java-jwt\"\nversion.ref = \"v\"\n[libraries.a.version]\n{rows}\n"
            );
            assert_eq!(
                whole(CATALOG, &tables),
                [jwt(5, version), jwt(7, version)],
                "{rich}"
            );
        }
    }

    #[test]
    fn the_names_of_a_catalog_may_be_written_in_every_way_of_toml() {
        for (text, expected) in [
            // Dotted, and the parts of two libraries between each other.
            (
                "[libraries]\na.module = \"com.auth0:java-jwt\"\nb.module = \"org.mindrot:jbcrypt\"\na.version.prefer = \"4.4.0\"\nb.version = \"0.4\"\n",
                vec![jwt(2, "4.4.0"), jbcrypt(3, "0.4")],
            ),
            (
                "versions.v.prefer = \"4.4.0\"\nlibraries.a.version.ref = \"v\"\nlibraries.a.module = \"com.auth0:java-jwt\"\n",
                vec![jwt(2, "4.4.0")],
            ),
            // A dash and an underscore are one in a name.
            (
                "[versions]\njava-jwt = { prefer = \"4.4.0\" }\n[libraries]\na = { module = \"com.auth0:java-jwt\", version.ref = \"java_jwt\" }\n",
                vec![jwt(4, "4.4.0")],
            ),
            (
                "[libraries]\n\"a-b\" = 'com.auth0 : java-jwt : 4.4.0'\n",
                vec![jwt(2, "4.4.0")],
            ),
            // Beside a name nothing else counts, and one that is not there
            // leaves the version open.
            (
                "[versions]\nv = \"4.4.0\"\n[libraries]\na = { module = \"com.auth0:java-jwt\", version = { strictly = \"3.0\", ref = \"v\" } }\n",
                vec![jwt(4, "4.4.0")],
            ),
            (
                "[libraries]\na = { module = \"com.auth0:java-jwt\", version = { prefer = \"3.0\", ref = \"v\" } }\n",
                vec![jwt(2, "")],
            ),
            // What is commented out counts for nothing.
            (
                "[versions]\nv = { prefer = \"4.4.0\" } # { strictly = \"3.0\" }\n#v = \"3.1\"\n[libraries]\n# b = \"org.mindrot:jbcrypt:0.3m\"\na = { module = \"com.auth0:java-jwt\", version.ref = \"v\" }\n",
                vec![jwt(6, "4.4.0")],
            ),
            (
                "[libraries.a]\nmodule = \"com.auth0:java-jwt\"\n#version.strictly = \"3.0\"\nversion.prefer = \"4.4.0\"\n",
                vec![jwt(2, "4.4.0")],
            ),
        ] {
            assert_eq!(whole(CATALOG, text), expected, "{text}");
            assert_eq!(whole(CATALOG, &text.replace('\n', "\r\n")), expected, "{text}");
        }
    }

    #[test]
    fn what_a_catalog_sets_twice_is_not_settled() {
        let module = "module = \"com.auth0:java-jwt\"";
        let by_name = format!("[libraries]\na = {{ {module}, version.ref = \"v\" }}\n");
        for versions in [
            "v = \"4.4.0\"\nv = \"4.3.0\"\n",
            "v = \"4.4.0\"\nv.strictly = \"4.3.0\"\n",
            "v.prefer = \"4.4.0\"\nv = \"4.3.0\"\n",
            "v = { prefer = \"4.4.0\", prefer = \"4.3.0\" }\n",
        ] {
            let text = format!("[versions]\n{versions}{by_name}");
            let line = text.lines().count() as u32;
            assert_eq!(
                found(CATALOG, &text),
                (vec![jwt(line, "")], false),
                "{text}"
            );
        }
        for version in [
            "version = \"4.4.0\", version = \"4.3.0\"",
            "version.prefer = \"4.4.0\", version = \"4.3.0\"",
            "version = { strictly = \"4.4.0\", strictly = \"4.3.0\" }",
        ] {
            let text = format!("[libraries]\na = {{ {module}, {version} }}\n");
            assert_eq!(found(CATALOG, &text), (vec![jwt(2, "")], false), "{text}");
        }
        // Two libraries under one name: both are shown.
        let text =
            "[libraries]\na = \"com.auth0:java-jwt:4.4.0\"\na = \"org.mindrot:jbcrypt:0.4\"\n";
        let open = "3 jBCrypt (Maven package org.mindrot:jbcrypt, version not settled)";
        assert_eq!(
            found(CATALOG, text),
            (vec![jwt(2, ""), open.to_string()], false)
        );
        // An entry that Gradle does not take is not passed over in silence.
        let text = "[libraries]\na.b = { module = \"com.auth0:java-jwt\", version = \"4.4.0\" }\n";
        assert_eq!(found(CATALOG, text), (Vec::new(), false));
    }

    #[test]
    fn a_catalog_that_is_cut_off_settles_no_version_that_it_does_not_hold() {
        // Wherever it ends, the weaker version is never given for the range.
        for text in [
            "[libraries]\na = { module = \"com.auth0:java-jwt\", version = { prefer = \"4.4.0\", reject = [\"4.3.0\"], strictly = \"[4.0, 5.0[\" } }\n",
            "[libraries]\na = { module = \"com.auth0:java-jwt\", version.ref = \"v\" }\n[versions]\nv = { prefer = \"4.4.0\", reject = [\"4.3.0\"], strictly = \"[4.0, 5.0[\" }\n",
        ] {
            assert_eq!(whole(CATALOG, text), [jwt(2, "[4.0, 5.0[")]);
            let mut last = String::new();
            for (end, _) in text.char_indices().skip(12) {
                let cut = &text[..end];
                let (list, is_whole) = found(CATALOG, cut);
                let ends = cut.trim_end().ends_with(['}', ']', '"']);
                assert!(!is_whole || ends || cut.ends_with('\n'), "{cut}");
                let Some(one) = list.first() else { continue };
                assert_eq!(list.len(), 1, "{cut}");
                assert!([jwt(2, ""), jwt(2, "[4.0, 5.0[")].contains(one), "{cut}: {one}");
                last.clone_from(one);
            }
            assert_eq!(last, jwt(2, "[4.0, 5.0["));
        }
        // What was complete before the damage stays.
        let text = "[versions]\nv = { prefer = \"4.4.0\" }\n[libraries]\na = { module = \"com.auth0:java-jwt\", version.ref = \"v\" }\nb = { module = \"org.mindrot:jbcrypt\", version = { prefer = \"0.4\" } }\n[plugins\n";
        assert_eq!(
            found(CATALOG, text),
            (vec![jwt(4, "4.4.0"), jbcrypt(5, "0.4")], false)
        );
    }

    #[test]
    fn the_strongest_version_of_a_catalog_counts_in_every_order() {
        let of = |stated: &str| {
            let shared = format!("[versions]\nv = {stated}\n[libraries]\na = {{ module = \"com.auth0:java-jwt\", version.ref = \"v\" }}\n");
            let own = format!("[versions]\n\n[libraries]\na = {{ module = \"com.auth0:java-jwt\", version = {stated} }}\n");
            let shared = whole("libs.versions.toml", &shared);
            assert_eq!(shared, whole("libs.versions.toml", &own), "{stated}");
            shared
        };
        for (stated, expected) in [
            ("\"4.4.0\"", "4.4.0"),
            ("{ prefer = \"4.4.0\" }", "4.4.0"),
            ("{ require = '4.4.0' }", "4.4.0"),
            ("{ strictly = \"4.4.0\" }", "4.4.0"),
            (
                "{ strictly = \"[4.0, 5.0[\", prefer = \"4.4.0\" }",
                "[4.0, 5.0[",
            ),
            (
                "{ prefer = \"4.4.0\", strictly = \"[4.0, 5.0[\" }",
                "[4.0, 5.0[",
            ),
            ("{ require = \"4.3.0\", prefer = \"4.4.0\" }", "4.3.0"),
            ("{ prefer = \"4.4.0\", require = \"4.3.0\" }", "4.3.0"),
            ("{ strictly = \"4.4.0\", require = \"4.3.0\" }", "4.4.0"),
            ("{ reject = [\"4.3.0\"], prefer = \"4.4.0\" }", "4.4.0"),
        ] {
            let expected = format!(
                "4 Auth0 Java JWT {expected} (Maven package com.auth0:java-jwt, asked for)"
            );
            assert_eq!(of(stated), [expected], "{stated}");
        }
        for stated in ["{ reject = [\"4.3.0\"] }", "{ rejectAll = true }"] {
            assert_eq!(
                of(stated),
                ["4 Auth0 Java JWT (Maven package com.auth0:java-jwt, version not settled)"]
            );
        }
    }

    #[test]
    fn a_library_of_a_catalog_has_its_version_in_every_form() {
        for (rows, expected) in [
            ("a.module = \"com.auth0:java-jwt\"\na.version.prefer = \"4.4.0\"", Some("4.4.0")),
            ("a = { group = \"com.auth0\", name = \"java-jwt\", version = { prefer = \"4.4.0\" } }", Some("4.4.0")),
            ("a = \"com.auth0:java-jwt:4.4.0\"", Some("4.4.0")),
            ("# a = \"com.auth0:java-jwt:4.4.0\"", None),
        ] {
            let expected: Vec<String> = expected
                .map(|v| format!("2 Auth0 Java JWT {v} (Maven package com.auth0:java-jwt, asked for)"))
                .into_iter()
                .collect();
            let found = whole("libs.versions.toml", &format!("[libraries]\n{rows}\n"));
            assert_eq!(found, expected, "{rows}");
        }
    }
}
