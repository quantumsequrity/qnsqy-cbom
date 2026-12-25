//! The files of .NET in which packages of NuGet are named.
//!
//! The forms, read on 22 December 2026:
//!
//! - project files:
//!   <https://learn.microsoft.com/en-us/nuget/consume-packages/package-references-in-project-files>
//!   and `central-package-management`. A plain version there is the least one
//!   (<https://learn.microsoft.com/en-us/nuget/concepts/package-versioning>),
//!   so it is asked for, and `[1.2]` is this one;
//! - `packages.config`: <https://learn.microsoft.com/en-us/nuget/reference/packages-config>;
//! - `packages.lock.json`: the first of these pages, "Locking dependencies";
//! - `*.deps.json`: <https://github.com/dotnet/sdk/blob/main/documentation/specs/runtime-configuration-file.md>.

use super::walk::{self, name, Seen};
use super::{asked, settled, version, How, Parts, Version};
use crate::knowledge::packages::Registry::NuGet;
use crate::readers::services::xml::{parse, Element};
use std::collections::HashMap;

/// The deepest element of a project file that is looked at.
const DEEPEST: usize = 16;

/// `packages.lock.json`: a framework, a package, and what was resolved.
pub(super) fn lock(text: &str, parts: &mut Parts) -> bool {
    walk::json(text, |path, seen, line| {
        if let (Some("dependencies"), Some(package), Some("resolved"), 4, Seen::Text(found)) = (
            name(path, 0),
            name(path, 2),
            name(path, 3),
            path.len(),
            seen,
        ) {
            parts.add(NuGet, package, settled(&found), line, How::Locked);
        }
    })
}

/// `packages.config`: `<package id="Name" version="1.2" />`.
pub(super) fn config(text: &str, parts: &mut Parts) -> bool {
    let Some(roots) = parse(text) else {
        return false;
    };
    for element in roots.iter().flat_map(|root| &root.children) {
        if let ("package", Some(package)) = (element.name, element.attr("id")) {
            let found = element.attr("version").map_or(Version::Open, settled);
            parts.add(NuGet, package, found, element.line, How::Locked);
        }
    }
    true
}

/// `*.deps.json`: `"libraries": { "Name/1.2": { "type": "package" } }`.
pub(super) fn deps(text: &str, parts: &mut Parts) -> bool {
    walk::json(text, |path, seen, line| {
        if let (Some("libraries"), Some(stated), Some("type"), 3, Seen::Text(kind)) = (
            name(path, 0),
            name(path, 1),
            name(path, 2),
            path.len(),
            seen,
        ) {
            if let (Some((package, found)), "package" | "runtimepack") =
                (stated.split_once('/'), kind.as_ref())
            {
                parts.add(NuGet, package, settled(found), line, How::Locked);
            }
        }
    })
}

/// A project file, and the file with the versions of all projects.
pub(super) fn project(text: &str, parts: &mut Parts) -> bool {
    let Some(roots) = parse(text) else {
        return false;
    };
    let mut names: HashMap<String, &str> = HashMap::new();
    for root in &roots {
        for group in root.children.iter().filter(|e| e.name == "PropertyGroup") {
            for property in &group.children {
                names.insert(property.name.to_ascii_lowercase(), property.text);
            }
        }
    }
    for root in &roots {
        references(root, &names, 0, parts);
    }
    true
}

fn references(of: &Element<'_>, names: &HashMap<String, &str>, depth: usize, parts: &mut Parts) {
    if depth > DEEPEST {
        return;
    }
    for element in &of.children {
        let how = match element.name {
            "PackageReference" | "GlobalPackageReference" => How::Wanted,
            "PackageVersion" => How::Set,
            _ => {
                references(element, names, depth + 1, parts);
                continue;
            }
        };
        let Some(packages) = element.attr("Include").or_else(|| element.attr("Update")) else {
            continue;
        };
        let stated = ["VersionOverride", "Version"].iter().find_map(|wanted| {
            element
                .attr(wanted)
                .or_else(|| element.child(wanted).map(|found| found.text))
        });
        let wanted = stated.map_or(Version::Open, |stated| {
            let mut text = stated.trim();
            if let Some(name) = text
                .strip_prefix("$(")
                .and_then(|text| text.strip_suffix(')'))
            {
                let value = names.get(&name.to_ascii_lowercase());
                text = value.map_or(text, |value| value.trim());
            }
            let one = text
                .strip_prefix('[')
                .and_then(|text| text.strip_suffix(']'))
                .and_then(version);
            one.map_or_else(|| asked(text), Version::Is)
        });
        for package in packages.split(';').take(64) {
            parts.add(NuGet, package.trim(), wanted.clone(), element.line, how);
        }
    }
}
