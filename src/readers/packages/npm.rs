//! `package.json` and the lock files of npm, Yarn and pnpm.
//!
//! The forms, read on 22 December 2026:
//!
//! - `package.json` and `package-lock.json` (versions 1 to 3):
//!   <https://docs.npmjs.com/cli/v11/configuring-npm/package-json> and
//!   `package-lock-json`;
//! - `yarn.lock`: <https://classic.yarnpkg.com/lang/en/docs/yarn-lock/> for
//!   the first form, and the lock file of the Yarn project itself for the
//!   form since version 2;
//! - `pnpm-lock.yaml`: the lock files of the pnpm project itself, with the
//!   keys `/name/1.0.0` (up to version 5), `/name@1.0.0` (6) and `name@1.0.0`
//!   (9). "Lockfile version 5.2" and "6.0" of the pnpm project: a key
//!   can be an address, and `name` and `version` stand below a key that lacks
//!   them. Read on 24 December 2026;
//! - the addresses at which a registry has its archives: "npm API" of GitLab,
//!   "Download a package", and `routes/registry.js` in the source of cnpm;
//!   those of an archive of a repository: "Repositories API" of GitLab. Read
//!   on 23 December 2026.

use super::walk::{self, name, Seen};
use super::{asked, settled, version, How, Parts, Version};
use crate::knowledge::packages::Registry::Npm;

/// Whose `package.json` a file is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// The project's own
    Own,
    /// That of an installed package
    Installed,
    /// A file somewhere inside an installed package
    Inside,
}

/// Whose file it is, by its path. Only the one that lies directly in the
/// folder of a package in `node_modules` speaks for that package.
pub(super) fn place(rel: &str) -> Place {
    let path = rel.replace('\\', "/");
    let Some((_, behind)) = path.rsplit_once("node_modules/") else {
        return Place::Own;
    };
    let folders = behind.split('/').count().saturating_sub(1);
    if folders == 1 + usize::from(behind.starts_with('@')) {
        Place::Installed
    } else {
        Place::Inside
    }
}

/// The name and the rest of `name@rest`; a scope has a sign of its own.
fn split(text: &str) -> Option<(&str, &str)> {
    let at = text
        .char_indices()
        .skip(1)
        .find(|(_, c)| *c == '@')
        .map(|(at, _)| at)?;
    Some((text.get(..at)?, text.get(at + 1..)?))
}

/// Whether what stands behind a name leads to a folder: a part of the project
/// itself, which is read there.
fn is_folder(text: &str) -> bool {
    let starts = [
        "file:",
        "link:",
        "portal:",
        "workspace:",
        "./",
        "../",
        "~/",
        "/",
    ];
    starts.iter().any(|start| text.starts_with(start))
        && ![".tgz", ".tar.gz", ".tar"]
            .iter()
            .any(|end| text.ends_with(end))
}

/// Whether what stands behind a name leads to a repository, an address or an
/// archive.
fn is_elsewhere(text: &str) -> bool {
    text.contains(['/', '#'])
        || ["file:", "git:", "github:", "gitlab:", "bitbucket:", "gist:"]
            .iter()
            .any(|start| text.starts_with(start))
}

/// Take a package with the versions that are asked for. `npm:other@^1` stands
/// for another package.
fn want(parts: &mut Parts, package: &str, wanted: &str, line: u32) {
    let wanted = wanted.trim();
    if is_folder(wanted) {
        return;
    }
    let (package, wanted) = match wanted.strip_prefix("npm:") {
        Some(other) => split(other).unwrap_or(if version(other).is_some() {
            (package, other)
        } else {
            (other, "")
        }),
        None => (package, wanted),
    };
    if is_elsewhere(wanted) {
        parts.take(Npm, package, Version::Open, line, How::Wanted, true);
        return;
    }
    // Three numbers and nothing else are one version.
    let exact = wanted.strip_prefix('=').unwrap_or(wanted);
    let numbers = exact
        .split(['-', '+'])
        .next()
        .unwrap_or("")
        .split('.')
        .filter(|number| !number.is_empty() && number.bytes().all(|c| c.is_ascii_digit()))
        .count();
    let is_one = numbers == 3 && !exact.contains([' ', '|', '*', 'x', 'X']);
    let wanted = if is_one {
        settled(exact)
    } else {
        asked(wanted)
    };
    parts.add(Npm, package, wanted, line, How::Wanted);
}

/// The `package.json` of a project.
pub(super) fn package_json(text: &str, parts: &mut Parts) -> bool {
    walk::json(text, |path, seen, line| {
        let Seen::Text(wanted) = seen else { return };
        let (Some(group), Some(package), 2) = (name(path, 0), name(path, 1), path.len()) else {
            return;
        };
        if matches!(
            group,
            "dependencies" | "devDependencies" | "optionalDependencies" | "peerDependencies"
        ) {
            want(parts, package, &wanted, line);
        }
    })
}

/// The `package.json` of an installed package: its own name and version, and
/// not what it asks for itself.
pub(super) fn installed(text: &str, parts: &mut Parts) -> bool {
    let mut of = None;
    let mut is = None;
    let whole = walk::json(text, |path, seen, line| {
        if let (1, Seen::Text(value)) = (path.len(), seen) {
            match name(path, 0) {
                Some("name") => of = Some(value.into_owned()),
                Some("version") => is = Some((value.into_owned(), line)),
                _ => {}
            }
        }
    });
    if let (Some(package), Some((found, line))) = (of, is) {
        parts.add(Npm, &package, settled(&found), line, How::Installed);
    }
    whole
}

/// One package of a lock file, until its table ends.
#[derive(Default)]
struct Entry {
    package: Option<String>,
    version: Option<(String, u32)>,
    /// The address that it was taken from
    resolved: Option<String>,
    linked: bool,
}

/// Whether a registry has a package at this address: the name of the package,
/// a sign, and one file, in front of which the scope can stand once more. The
/// sign is `/-/`, and with the program `cnpm`, which many mirrors are made
/// with, also `/download/`. GitLab has `/-/` in the addresses of its
/// repositories too, but folders behind it (`/-/archive/v1/x.tar.gz`).
fn is_of_registry(address: &str, package: &str) -> bool {
    let address = address.split(['?', '#']).next().unwrap_or(address);
    let address = address
        .replace("%2f", "/")
        .replace("%2F", "/")
        .replace("%40", "@");
    ["/-/", "/download/"].iter().any(|sign| {
        let Some((before, file)) = address.rsplit_once(sign) else {
            return false;
        };
        let file = match file.split_once('/') {
            Some((scope, file)) if scope.starts_with('@') => file,
            _ => file,
        };
        let is_one_file = !file.is_empty() && !file.contains('/');
        let Some(place) = before
            .strip_suffix(package)
            .and_then(|before| before.strip_suffix('/'))
        else {
            return false;
        };
        // `@a/crypto-js` is another package than `crypto-js`.
        let last = place.rsplit('/').next().unwrap_or(place);
        is_one_file && !last.starts_with('@')
    })
}

/// Whether an older lock file has a package from elsewhere than a registry.
/// There the address can stand without a server: "For registry sources this is
/// path of the tarball relative to the registry URL" (npm), and the name of
/// the archive in a mirror on the own disk (Yarn).
fn is_from_elsewhere(address: &str, package: &str) -> bool {
    address.contains(':') && !is_of_registry(address, package)
}

impl Entry {
    /// Take a package of a lock file of version 1.
    fn finish_older(self, key: &str, parts: &mut Parts) {
        let Some((value, line)) = self.version else {
            return;
        };
        if self.linked || is_folder(&value) {
            return;
        }
        let (package, found) = match value.strip_prefix("npm:").and_then(split) {
            Some(other) => other,
            None => (key, value.as_str()),
        };
        let elsewhere = version(found).is_none()
            || self
                .resolved
                .is_some_and(|address| is_from_elsewhere(&address, package));
        parts.take(Npm, package, settled(found), line, How::Locked, elsewhere);
    }
}

/// `package-lock.json` and `npm-shrinkwrap.json`. Version 2 has every package
/// twice, for older programs: then the newer list counts.
pub(super) fn package_lock(text: &str, parts: &mut Parts) -> bool {
    let mut newer = false;
    let mut entry = Entry::default();
    let mut older = Parts::default();
    // The packages of version 1 around the place that is read, each with its
    // depth and its name.
    let mut around: Vec<(usize, String, Entry)> = Vec::new();
    let whole = walk::json(text, |path, seen, line| {
        if name(path, 0) == Some("packages") {
            newer = true;
            let Some(place) = name(path, 1) else { return };
            match (path.len(), name(path, 2), seen) {
                (3, Some("version"), Seen::Text(value)) => {
                    entry.version = Some((value.into_owned(), line));
                }
                (3, Some("name"), Seen::Text(value)) => entry.package = Some(value.into_owned()),
                (3, Some("resolved"), Seen::Text(value)) => {
                    entry.linked |= is_folder(&value);
                    entry.resolved = Some(value.into_owned());
                }
                (3, Some("link"), Seen::Bare("true")) => entry.linked = true,
                (2, None, Seen::End) => {
                    let entry = std::mem::take(&mut entry);
                    // Without this folder it is a part of the project itself.
                    let Some((_, folder)) = place.rsplit_once("node_modules/") else {
                        return;
                    };
                    let package = entry.package.as_deref().unwrap_or(folder);
                    let elsewhere = entry
                        .resolved
                        .is_some_and(|address| !is_of_registry(&address, package));
                    if let (Some((found, line)), false) = (entry.version, entry.linked) {
                        let found = settled(&found);
                        parts.take(Npm, package, found, line, How::Locked, elsewhere);
                    }
                }
                _ => {}
            }
            return;
        }
        // dependencies/name/version, and the same inside a package.
        let deep = path.len();
        let of = deep - deep % 2;
        let of_packages = (0..of)
            .step_by(2)
            .all(|at| name(path, at) == Some("dependencies"));
        if newer || of < 2 || !of_packages {
            return;
        }
        if deep == of {
            if matches!(seen, Seen::End) {
                if let Some((_, key, entry)) = around.pop_if(|(depth, ..)| *depth == of) {
                    entry.finish_older(&key, &mut older);
                }
            }
            return;
        }
        let (Some(package), Some(member), Seen::Text(value)) =
            (name(path, of - 1), name(path, of), seen)
        else {
            return;
        };
        if !matches!(member, "version" | "resolved") {
            return;
        }
        if around.last().is_none_or(|(depth, ..)| *depth < of) {
            around.push((of, package.to_string(), Entry::default()));
        }
        let Some((_, _, entry)) = around.last_mut() else {
            return;
        };
        if member == "version" {
            entry.version = Some((value.into_owned(), line));
        } else {
            entry.linked = is_folder(&value);
            entry.resolved = Some(value.into_owned());
        }
    });
    // Where the file is cut off, only a package whose address was read is
    // known to be one of the registry.
    for (_, key, entry) in around {
        if entry.resolved.is_some() {
            entry.finish_older(&key, &mut older);
        }
    }
    if !newer {
        parts.list.append(&mut older.list);
        parts.more |= older.more;
    }
    whole
}

/// A line without the quotes around it.
fn unquoted(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix(['"', '\''])
        .and_then(|inside| inside.strip_suffix(['"', '\'']))
        .unwrap_or(text)
}

/// `yarn.lock`, in the form of version 1 and in the one since version 2.
pub(super) fn yarn_lock(text: &str, parts: &mut Parts) -> bool {
    let mut of: Option<(String, bool)> = None;
    // A package whose address may stand in the next row.
    let mut last: Option<(String, Version, u32, bool)> = None;
    let mut take = |last: &mut Option<(String, Version, u32, bool)>, address: Option<&str>| {
        if let Some((package, found, line, elsewhere)) = last.take() {
            let elsewhere = elsewhere || address.is_some_and(|at| is_from_elsewhere(at, &package));
            parts.take(Npm, &package, found, line, How::Locked, elsewhere);
        }
    };
    let mut good = false;
    let mut newer = false;
    let cut = cut_off(text);
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        if row.trim().is_empty() || row.starts_with('#') {
            // The first form says its name in a comment.
            good |= row.contains("yarn lockfile");
            continue;
        }
        if !row.starts_with([' ', '\t']) {
            take(&mut last, None);
            // `a@^1, a@^1.2:` and `"a@npm:^1, a@npm:^1.2":`
            let head = row.trim_end().trim_end_matches(':');
            newer |= head == "__metadata";
            let first = unquoted(head.split(',').next().unwrap_or(""));
            let first = first.trim_matches('"');
            of = split(first).and_then(|(package, wanted)| {
                // Another name for the package behind it.
                let other = wanted.strip_prefix("npm:").and_then(split);
                if is_folder(wanted) {
                    return None;
                }
                let package = other.map_or(package, |(package, _)| package);
                Some((
                    package.to_string(),
                    other.is_none() && is_elsewhere(wanted.trim_start_matches("npm:")),
                ))
            });
            continue;
        }
        let row = row.trim();
        if let Some(address) = row.strip_prefix("resolved ") {
            if cut.is_some_and(|cut| cut == row) {
                break;
            }
            take(&mut last, Some(unquoted(address)));
            continue;
        }
        let Some(value) = row
            .strip_prefix("version:")
            .or_else(|| row.strip_prefix("version "))
        else {
            continue;
        };
        if let Some((package, elsewhere)) = of.take() {
            last = Some((package, settled(unquoted(value)), line, elsewhere));
        }
    }
    // Where the file ends in the address of a package, nothing says whether
    // it is one of the registry. In the newer form its key says that,
    // and in both when it is from elsewhere.
    let in_address = cut.and_then(|row| row.split(' ').next());
    let is_known = newer || last.as_ref().is_some_and(|(.., elsewhere)| *elsewhere);
    if is_known || !in_address.is_some_and(|word| "resolved".starts_with(word)) {
        take(&mut last, None);
    }
    cut.is_none() && (good || newer || !parts.list.is_empty())
}

/// The last row of a file of Yarn that ends in the middle of it. Yarn writes a
/// line end behind the last row. Without that a row can still be whole, since
/// an editor may have taken it away, but not with an open quote, or with a name
/// and no value.
fn cut_off(text: &str) -> Option<&str> {
    let row = text.rsplit('\n').next()?.trim();
    let is_open = row.matches('"').count() % 2 != 0;
    let has_value = row.ends_with(':') || row.contains([' ', '\t']);
    let is_cut = !row.is_empty() && !row.starts_with('#') && (is_open || !has_value);
    is_cut.then_some(row)
}

/// The package and the version of a key in `pnpm-lock.yaml`: the first sign
/// behind the name parts them, whichever of the two it is.
fn of_pnpm(key: &str) -> Option<(&str, &str)> {
    let key = key.strip_prefix('/').unwrap_or(key);
    // The packages that were chosen beside it.
    let key = key.split('(').next().unwrap_or(key);
    let behind_scope = if key.starts_with('@') {
        key.find('/')? + 1
    } else {
        0
    };
    let end = behind_scope + key.get(behind_scope..)?.find(['@', '/'])?;
    let found = key.get(end + 1..)?;
    Some((key.get(..end)?, found.split('_').next().unwrap_or(found)))
}

/// One package of `pnpm-lock.yaml`, until the next one begins.
#[derive(Default)]
struct OfPnpm<'a> {
    key: &'a str,
    line: u32,
    /// `name:` and `version:`, which stand there when the key lacks them
    name: Option<&'a str>,
    version: Option<(&'a str, u32)>,
    /// Whether it has the address of an archive
    archive: bool,
}

impl OfPnpm<'_> {
    fn finish(self, parts: &mut Parts) {
        // The key can be an address: `@host/a.tgz`, `github.com/of/name/0a1b`,
        // or `host/name/1.0.0` for a package of another registry.
        let by_host = match self.key.split_once(['/', '@']) {
            Some((host, rest)) if !host.is_empty() => {
                self.key.as_bytes().get(host.len()) == Some(&b'/') && !rest.is_empty()
            }
            _ => false,
        };
        let key = if by_host {
            self.key.split_once('/').map_or(self.key, |(_, rest)| rest)
        } else {
            self.key
        };
        let stated = self.version.map(|(found, line)| (settled(found), line));
        if let Some(package) = self.name {
            if is_folder(self.key) && !self.archive {
                return;
            }
            let (found, line) = stated.unwrap_or((Version::Open, self.line));
            let address = self.key.strip_prefix('@').unwrap_or(self.key);
            let elsewhere = !is_of_registry(address, package);
            parts.take(Npm, package, found, line, How::Locked, elsewhere);
            return;
        }
        let Some((package, found)) = of_pnpm(key) else {
            return;
        };
        if version(found).is_some() {
            parts.take(Npm, package, settled(found), self.line, How::Locked, false);
        } else if !by_host && (self.archive || !is_folder(found)) {
            let (known, line) = stated.unwrap_or((Version::Open, self.line));
            let elsewhere = !is_of_registry(found, package);
            parts.take(Npm, package, known, line, How::Locked, elsewhere);
        }
    }
}

/// `pnpm-lock.yaml`: the keys below `packages:`, and the name and the version
/// that stand below a key without them.
pub(super) fn pnpm_lock(text: &str, parts: &mut Parts) -> bool {
    let mut inside = false;
    let mut good = false;
    let mut entry = OfPnpm::default();
    let mut line = 0u32;
    for row in text.lines() {
        line = line.saturating_add(1);
        if row.starts_with(|c: char| !c.is_whitespace() && c != '#') {
            good |= row.starts_with("lockfileVersion");
            inside = row.trim_end() == "packages:";
            continue;
        }
        if !inside {
            continue;
        }
        let Some(row) = row.strip_prefix("  ").filter(|row| !row.starts_with('#')) else {
            continue;
        };
        if let Some(row) = row.strip_prefix("  ") {
            let row = row.split(" #").next().unwrap_or(row);
            if let Some(value) = row.strip_prefix("name:") {
                entry.name = Some(unquoted(value));
            } else if let Some(value) = row.strip_prefix("version:") {
                entry.version = Some((unquoted(value), line));
            } else {
                // `resolution: {tarball: ...}`, or on a row of its own.
                entry.archive |= row.contains("tarball:");
            }
            continue;
        }
        if row.starts_with(' ') || row.trim().is_empty() {
            continue;
        }
        let row = row.split(" #").next().unwrap_or(row);
        let key = unquoted(
            row.trim_end()
                .trim_end_matches("{}")
                .trim_end()
                .trim_end_matches(':'),
        );
        let next = OfPnpm {
            key,
            line,
            ..OfPnpm::default()
        };
        std::mem::replace(&mut entry, next).finish(parts);
    }
    entry.finish(parts);
    good
}

#[cfg(test)]
mod tests {
    use crate::readers::packages::tests::{assets, whole};
    use crate::readers::packages::{FROM_ELSEWHERE, PURL};

    /// What a lock file says of a package in this folder with these members.
    fn locked(folder: &str, members: &str) -> Vec<String> {
        let text = format!("{{\"lockfileVersion\": 3, \"packages\": {{\n\"node_modules/{folder}\": {{{members}}}\n}}}}");
        whole("package-lock.json", &text)
    }

    #[test]
    fn a_registry_has_the_name_of_the_package_before_the_file() {
        let registry = "2 crypto-js 4.2.0 (npm)";
        let elsewhere = "2 crypto-js 4.2.0 (package not from npm)";
        for (address, expected) in [
            ("https://registry.npmjs.org/crypto-js/-/crypto-js-4.2.0.tgz", registry),
            ("https://registry.yarnpkg.com/crypto-js/-/crypto-js-4.2.0.tgz#0a1b", registry),
            ("https://npm.example.org/repository/npm-group/crypto-js/-/crypto-js-4.2.0.tgz", registry),
            ("https://gitlab.example.com/api/v4/projects/7/packages/npm/crypto-js/-/crypto-js-4.2.0.tgz", registry),
            // The mirrors made with cnpm.
            ("https://registry.npm.taobao.org/crypto-js/download/crypto-js-4.2.0.tgz", registry),
            ("https://mirror.example.org/crypto-js/download/crypto-js-4.2.0.tgz?cache=0&other_urls=https%3A%2F%2Fa%2Fx", registry),
            // Archives of a repository, and of a job in it.
            ("https://gitlab.example.com/grp/crypto-js/-/archive/v4.2.0/crypto-js-v4.2.0.tar.gz", elsewhere),
            ("https://gitlab.example.com/grp/sub/fork/-/archive/0a1b/fork-0a1b.tar.gz", elsewhere),
            ("https://gitlab.example.com/grp/crypto-js/-/jobs/81/artifacts/raw/crypto-js-4.2.0.tgz", elsewhere),
            ("https://github.com/brix/crypto-js/releases/download/4.2.0/crypto-js.tgz", elsewhere),
            ("https://codeload.github.com/brix/crypto-js/tar.gz/0a1b", elsewhere),
            ("git+ssh://git@github.com/brix/crypto-js.git#0a1b", elsewhere),
            ("file:../crypto-js-4.2.0.tgz", elsewhere),
            // Another package under this name.
            ("https://registry.npmjs.org/crypto-js-fork/-/crypto-js-fork-4.2.0.tgz", elsewhere),
            ("https://registry.npmjs.org/my-crypto-js/-/my-crypto-js-4.2.0.tgz", elsewhere),
            ("https://registry.npmjs.org/@a/crypto-js/-/crypto-js-4.2.0.tgz", elsewhere),
        ] {
            // The names of an entry can stand in any order.
            for members in [
                format!("\"version\": \"4.2.0\", \"resolved\": \"{address}\""),
                format!("\"resolved\": \"{address}\", \"version\": \"4.2.0\""),
            ] {
                assert_eq!(locked("crypto-js", &members), [expected], "{members}");
            }
        }
        // A lock file can leave the address out.
        assert_eq!(locked("crypto-js", "\"version\": \"4.2.0\""), [registry]);
        // A folder of the project is read where it lies.
        for folder in ["packages/crypto-js", "file:../crypto-js"] {
            let members =
                format!("\"version\": \"4.2.0\", \"resolved\": \"{folder}\", \"link\": true");
            assert_eq!(locked("crypto-js", &members), Vec::<String>::new());
        }
    }

    #[test]
    fn a_registry_has_a_scope_in_front_of_the_name() {
        let place = "\"version\": \"1.3.3\", \"resolved\": \"https://a.example.org";
        for (address, expected) in [
            (
                "/@noble/hashes/-/hashes-1.3.3.tgz",
                "2 @noble/hashes 1.3.3 (npm)",
            ),
            (
                "/npm/@noble/hashes/-/@noble/hashes-1.3.3.tgz",
                "2 @noble/hashes 1.3.3 (npm)",
            ),
            (
                "/@noble%2fhashes/-/hashes-1.3.3.tgz",
                "2 @noble/hashes 1.3.3 (npm)",
            ),
            (
                "/%40noble%2Fhashes/-/hashes-1.3.3.tgz",
                "2 @noble/hashes 1.3.3 (npm)",
            ),
            (
                "/@noble/hashes/download/@noble/hashes-1.3.3.tgz",
                "2 @noble/hashes 1.3.3 (npm)",
            ),
            (
                "/@noble/hashes/-/archive/1.3.3/hashes-1.3.3.tar.gz",
                "2 @noble/hashes 1.3.3 (package not from npm)",
            ),
            (
                "/hashes/-/hashes-1.3.3.tgz",
                "2 @noble/hashes 1.3.3 (package not from npm)",
            ),
        ] {
            let members = format!("{place}{address}\"");
            assert_eq!(locked("@noble/hashes", &members), [expected], "{address}");
        }
        // The folder has another name than the package, which stands behind the
        // address here.
        let members = "\"resolved\": \"https://registry.npmjs.org/sha.js/-/sha.js-2.4.11.tgz\", \"version\": \"2.4.11\", \"name\": \"sha.js\"";
        assert_eq!(locked("my-hash", members), ["2 sha.js 2.4.11 (npm)"]);
    }

    #[test]
    fn an_archive_of_a_repository_has_no_package_url_and_no_address() {
        let text = "{\"packages\": {\"node_modules/crypto-js\": {\"version\": \"4.2.0\", \"resolved\": \"https://user:SECRET@gitlab.example.com/grp/crypto-js/-/archive/v4.2.0/crypto-js-v4.2.0.tar.gz\"}, \"node_modules/jws\": {\"version\": \"3.2.2\", \"resolved\": \"https://a/jws/-/jws-3.2.2.tgz\"}}}";
        let (all, _) = assets("package-lock.json", text.as_bytes());
        assert!(!all[0].properties.contains_key(PURL));
        assert_eq!(all[0].properties[FROM_ELSEWHERE], "true");
        assert_eq!(all[1].properties[PURL], "pkg:npm/jws@3.2.2");
        assert!(!all[1].properties.contains_key(FROM_ELSEWHERE));
        assert!(!format!("{all:?}").contains("SECRET"));
        assert!(!format!("{all:?}").contains("example.com"));
    }

    /// What a lock file of version 1 says of its packages.
    fn older(packages: &str) -> Vec<String> {
        let text = format!("{{\"lockfileVersion\": 1, \"dependencies\": {{\n{packages}\n}}}}");
        assert_eq!(
            whole("package-lock.json", &text),
            whole("npm-shrinkwrap.json", &text)
        );
        whole("package-lock.json", &text)
    }

    #[test]
    fn a_lock_file_of_version_1_says_where_a_package_is_from() {
        let registry = "2 crypto-js 4.2.0 (npm)";
        let elsewhere = "2 crypto-js 4.2.0 (package not from npm)";
        for (address, expected) in [
            ("\"https://registry.npmjs.org/crypto-js/-/crypto-js-4.2.0.tgz\"", registry),
            // "path of the tarball relative to the registry URL"
            ("\"crypto-js/-/crypto-js-4.2.0.tgz\"", registry),
            ("false", registry),
            ("\"https://gitlab.example.com/grp/crypto-js/-/archive/v4.2.0/crypto-js-v4.2.0.tar.gz\"", elsewhere),
            ("\"https://github.com/a/crypto-js/archive/4.2.0.tar.gz\"", elsewhere),
            ("\"git+https://git@example.org/crypto-js.git#0a1b\"", elsewhere),
            ("\"file:../crypto-js-4.2.0.tgz\"", elsewhere),
        ] {
            for members in [
                format!("\"version\": \"4.2.0\", \"resolved\": {address}"),
                format!("\"resolved\": {address}, \"version\": \"4.2.0\", \"dev\": true"),
            ] {
                let of = format!("\"crypto-js\": {{{members}}}");
                assert_eq!(older(&of), [expected], "{members}");
            }
        }
        // A folder of the project itself, and one without a version
        let of = "\"bcrypt\": {\"version\": \"5.0.0\", \"resolved\": \"file:../local-bcrypt\"}";
        assert_eq!(older(of), Vec::<String>::new());
        let of = "\"bcrypt\": {\"resolved\": \"https://a/bcrypt/-/bcrypt-5.0.0.tgz\"}";
        assert_eq!(older(of), Vec::<String>::new());
        // Another name: the address is that of the package behind it.
        let of = "\"my-hash\": {\"version\": \"npm:sha.js@2.4.11\", \"resolved\": \"https://a/sha.js/-/sha.js-2.4.11.tgz\"}";
        assert_eq!(older(of), ["2 sha.js 2.4.11 (npm)"]);
    }

    #[test]
    fn packages_of_version_1_keep_their_own_address() {
        let packages = "\"jws\": {\"version\": \"3.2.2\", \"dependencies\": {\n\"crypto-js\": {\"version\": \"4.2.0\", \"resolved\": \"https://github.com/a/crypto-js/archive/4.2.0.tar.gz\"},\n\"jwa\": {\"version\": \"1.4.1\"},\n\"bcryptjs\": {\"version\": \"2.4.3\", \"resolved\": \"file:../bcryptjs\"}\n}, \"requires\": {\"version\": \"1.0.0\"}, \"resolved\": \"https://a/jws/-/jws-3.2.2.tgz\"}";
        let mut all = older(packages);
        all.sort();
        assert_eq!(
            all,
            [
                "2 jws 3.2.2 (npm)",
                "3 crypto-js 4.2.0 (package not from npm)",
                "4 jwa 1.4.1 (npm)",
            ]
        );
    }

    #[test]
    fn a_lock_file_of_version_1_that_is_cut_off_claims_no_registry() {
        let text = "{\"dependencies\": {\n\"jws\": {\"version\": \"3.2.2\"},\n\"crypto-js\": {\"version\": \"4.2.0\", \"resolved\": \"https://github.com/a/crypto-js/archive/4.2.0.tar.gz\"";
        for (end, more) in [(", \"res", None), ("", Some(()))] {
            let text = match more {
                None => format!("{text}{end}"),
                Some(()) => text.split(", \"resolved\"").next().unwrap().to_string(),
            };
            let (all, in_part) = assets("package-lock.json", text.as_bytes());
            let mut names: Vec<_> = all.iter().map(|one| one.name.as_str()).collect();
            let mut expected = vec!["jws 3.2.2 (npm)"];
            if more.is_none() {
                expected.insert(0, "crypto-js 4.2.0 (package not from npm)");
            }
            names.sort_unstable();
            assert_eq!((names, in_part), (expected, true));
        }
    }

    #[test]
    fn a_lock_file_of_yarn_says_where_a_package_is_from() {
        for (address, end) in [
            (
                "https://registry.yarnpkg.com/crypto-js/-/crypto-js-4.2.0.tgz#0a1b",
                "(npm)",
            ),
            // A mirror on the own disk
            ("crypto-js-4.2.0.tgz#0a1b", "(npm)"),
            (
                "https://github.com/a/crypto-js/archive/4.2.0.tar.gz",
                "(package not from npm)",
            ),
        ] {
            let text = format!("# yarn lockfile v1\n\n\ncrypto-js@^4.0.0:\n  version \"4.2.0\"\n  resolved \"{address}\"\n  integrity sha512-x\n\njws@^3.0.0:\n  version \"3.2.2\"\n");
            let expected = [
                format!("5 crypto-js 4.2.0 {end}"),
                "10 jws 3.2.2 (npm)".to_string(),
            ];
            assert_eq!(whole("yarn.lock", &text), expected);
        }
    }

    #[test]
    fn a_comment_behind_a_key_of_pnpm_is_no_part_of_it() {
        let rows = "    resolution: {integrity: sha512-filler}\n";
        for (key, expected) in [
            ("node-forge@1.3.1: # why", "node-forge 1.3.1 (npm)"),
            ("'node-forge@1.3.1': #why", "node-forge 1.3.1 (npm)"),
            ("node-forge@1.3.1: {} # why", "node-forge 1.3.1 (npm)"),
        ] {
            let text = format!("lockfileVersion: '9.0'\n\npackages:\n\n  {key}\n{rows}");
            let line = format!("5 {expected}");
            assert_eq!(whole("pnpm-lock.yaml", &text), [line], "{key}");
        }
        // An address keeps what stands behind its sign.
        let key = "elliptic@git+https://git.example.com/x.git#0a1b2c";
        let text = format!("lockfileVersion: '9.0'\n\npackages:\n\n  {key}:\n    version: 6.5.4\n");
        assert_eq!(
            whole("pnpm-lock.yaml", &text),
            ["6 elliptic 6.5.4 (package not from npm)"]
        );
    }

    #[test]
    fn a_lock_file_of_yarn_that_is_cut_off_is_read_in_part() {
        let start = "# yarn lockfile v1\n\n\njws@^3.0.0:\n  version \"3.2.2\"\n  resolved \"https://a/jws/-/jws-3.2.2.tgz\"\n\ncrypto-js@^4.0.0:\n";
        let jws = "jws 3.2.2 (npm)";
        let crypto = "crypto-js 4.2.0 (npm)";
        let version = "  version \"4.2.0\"\n";
        for (end, expected, in_part) in [
            // Within the address, which could have become any other
            (
                "  version \"4.2.0\"\n  resolved \"https://regis",
                vec![jws],
                true,
            ),
            ("  version \"4.2.0\"\n  resolved \"", vec![jws], true),
            ("  version \"4.2.0\"\n  resolved", vec![jws], true),
            (
                "  version \"4.2",
                vec!["crypto-js (npm, version not settled)", jws],
                true,
            ),
            ("  version \"4.2.0\"\n  res", vec![jws], true),
            ("  version \"4.2.0\"\n  integ", vec![crypto, jws], true),
            // Whole, with and without the last line end
            (version, vec![crypto, jws], false),
            (version.trim_end(), vec![crypto, jws], false),
        ] {
            let (all, partly) = assets("yarn.lock", format!("{start}{end}").as_bytes());
            let mut names: Vec<_> = all.iter().map(|one| one.name.as_str()).collect();
            names.sort_unstable();
            assert_eq!((names, partly), (expected, in_part), "{end}");
        }
        // The key says already that it is from elsewhere.
        let text = "jws@a/jws#1:\n  version \"3.2.2\"\n  resolved \"https://co";
        let (all, partly) = assets("yarn.lock", text.as_bytes());
        assert_eq!(
            (all[0].name.as_str(), partly),
            ("jws 3.2.2 (package not from npm)", true)
        );
        // The other form has no quotes around a version.
        let newer = "__metadata:\n  version: 8\n\n\"crypto-js@npm:^4.0.0\":\n  version: 4.2.0\n";
        assert_eq!(whole("yarn.lock", newer), ["5 crypto-js 4.2.0 (npm)"]);
        for end in ["  resolution: \"crypto-js@npm:4", "  resol", "\"jws@npm"] {
            let text = format!("{newer}{end}");
            let (all, partly) = assets("yarn.lock", text.as_bytes());
            assert_eq!((all.len(), partly), (1, true), "{end}");
        }
    }

    /// What `pnpm-lock.yaml` says of a package with this key and these rows.
    fn of_key(key: &str, rows: &str) -> Vec<String> {
        whole(
            "pnpm-lock.yaml",
            &format!("lockfileVersion: '6.0'\n\npackages:\n\n  {key}:\n{rows}\n  /ms@2.1.2:\n    dev: true\n"),
        )
    }

    #[test]
    fn a_key_of_pnpm_without_a_name_has_it_below() {
        let rows = |name: &str, version: &str| {
            format!("    resolution: {{tarball: https://user:SECRET@example.com/a.tgz}}\n    name: {name}\n    version: {version}\n    dev: false\n")
        };
        let forge = ["8 node-forge 1.3.1 (package not from npm)"];
        for key in [
            "'@example.com/custom-forge.tgz'",
            "\"@example.com/custom-forge.tgz\"",
            "'@codeload.github.com/x/forge/tar.gz/0a1b2c'",
            "github.com/x/forge/0a1b2c",
            "file:custom-forge.tgz",
            "file:../custom-forge.tgz_react@18.2.0",
        ] {
            for rows in [
                rows("node-forge", "1.3.1"),
                rows("'node-forge'", "\"1.3.1\""),
            ] {
                assert_eq!(of_key(key, &rows), forge, "{key}");
            }
        }
        let of_registry = "'@registry.npmjs.org/node-forge/download/node-forge-1.3.1.tgz'";
        assert_eq!(
            of_key(of_registry, &rows("node-forge", "1.3.1")),
            ["8 node-forge 1.3.1 (npm)"]
        );
        // Without a version, and with one that is commented out.
        for more in ["", "    # version: 1.3.1\n"] {
            let rows = format!("    name: node-forge\n{more}");
            assert_eq!(
                of_key("github.com/x/forge/0a1b2c", &rows),
                ["5 node-forge (package not from npm, version not settled)"]
            );
        }
        // Names that belong to something else, and a folder of the project.
        for (key, rows) in [
            ("github.com/x/forge/0a1b2c", "    dependencies:\n      name: node-forge\n      version: 1.3.1\n"),
            ("github.com/x/forge/0a1b2c", "    # name: node-forge\n    version: 1.3.1\n"),
            ("file:packages/forge", "    resolution: {directory: packages/forge, type: directory}\n    name: node-forge\n    version: 1.3.1\n"),
        ] {
            assert_eq!(of_key(key, rows), Vec::<String>::new(), "{key} {rows}");
        }
    }

    #[test]
    fn a_key_of_pnpm_with_an_address_behind_the_name_has_the_version_below() {
        let of = |key: &str| {
            of_key(
                key,
                "    resolution: {integrity: sha512-0a}\n    version: 1.3.1\n",
            )
        };
        for key in [
            "node-forge@https://example.com/custom-forge.tgz",
            "node-forge@https://codeload.github.com/x/forge/tar.gz/0a1b2c",
            "node-forge@git+https://git@example.com/x/forge.git#0a1b2c",
            "node-forge@file:custom-forge.tgz",
        ] {
            assert_eq!(
                of(key),
                ["7 node-forge 1.3.1 (package not from npm)"],
                "{key}"
            );
        }
        assert_eq!(of("node-forge@file:packages/forge"), Vec::<String>::new());
        // A version in the key counts, and the address of its archive says
        // nothing against the registry.
        let tarball = "    resolution: {tarball: https://example.com/custom-forge.tgz}\n";
        for key in [
            "node-forge@1.3.1",
            "/node-forge@1.3.1",
            "/node-forge/1.3.1",
            "/node-forge@1.3.1(react@18.2.0)",
            // Of another registry than the usual one.
            "registry.example.com/node-forge/1.3.1",
            "registry.example.com/node-forge@1.3.1",
        ] {
            assert_eq!(of_key(key, tarball), ["5 node-forge 1.3.1 (npm)"], "{key}");
        }
        assert_eq!(
            of_key("'registry.example.com/@noble/hashes@1.3.3'", ""),
            ["5 @noble/hashes 1.3.3 (npm)"]
        );
    }

    #[test]
    fn the_last_package_of_a_file_of_pnpm_counts_where_it_is_cut_off() {
        let start =
            "lockfileVersion: 5.4\npackages:\n  github.com/x/elliptic/0a1b:\n    name: elliptic\n";
        let open = ["3 elliptic (package not from npm, version not settled)"];
        assert_eq!(whole("pnpm-lock.yaml", start), open);
        assert_eq!(
            whole(
                "pnpm-lock.yaml",
                &format!("{start}\nsnapshots:\n    version: 1\n")
            ),
            open
        );
        assert_eq!(
            whole("pnpm-lock.yaml", &format!("{start}    version: 6.5.4")),
            ["5 elliptic 6.5.4 (package not from npm)"]
        );
    }
}
