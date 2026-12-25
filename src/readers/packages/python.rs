//! The files of Python in which packages are named.
//!
//! The forms, read on 22 December 2026: `requirements.txt`
//! (<https://pip.pypa.io/en/stable/reference/requirements-file-format/>), what
//! stands on a line of it and in `pyproject.toml`
//! (<https://packaging.python.org/en/latest/specifications/dependency-specifiers/>,
//! `pyproject-toml/` and `dependency-groups/` beside it), the tables of Poetry
//! (<https://python-poetry.org/docs/pyproject/>), and the lock files of Poetry,
//! uv, PDM and Pipenv as those projects have them in their own repositories.
//!
//! Where a package is taken from, read on 23 December 2026: "Pipfile" and
//! "Specifiers" of Pipenv, and `clean_resolved_dep` in its source, which
//! writes the version and the repository beside each other; "Dependency
//! specification" of Poetry, by which its own tables add to the list of the
//! project; "Managing dependencies" of uv, section "Dependency sources", and
//! "Resolution", section "Dependency overrides"; "Manage dependencies" of PDM,
//! section "Dependency Overrides".
//!
//! Read on 23 December 2026 too: how `pip` puts rows together ("Line
//! continuations" and "Comments" of the format above, and `join_lines` in its
//! source); the names of archives ("Binary distribution format" and "Source
//! distribution format" in the specifications above); "Dependency constraints"
//! of uv; and `Locker._get_lock_data` in the source of Poetry, which refuses a
//! lock file without the table `metadata`.
//!
//! Read on 24 December 2026: "Exact requirements" and "Multiple constraints
//! dependencies" in "Dependency specification" of Poetry, and
//! `legacy_repository.py` in its source, by which `legacy` is the type of an
//! index of packages.
//!
//! Read on 24 December 2026 too: how options are parted from a requirement, in
//! `break_args_options` and `SUPPORTED_OPTIONS_REQ` of `req_file.py` and in
//! `cmdoptions.py` in the source of `pip` (`--hash`, and `--config-settings`
//! with its short form `-C`), and in `parse_requirement_and_hashes` in the
//! source of uv, which takes a tab before them as well as a blank; and
//! `preprocess` in `req_file.py`, which parts the rows with `splitlines`
//! ("Built-in Types" of Python has the list of what ends a row there).

use super::walk::{self, begins, name, Seen, Step};
use super::{asked, settled, version, How, Parts, Version, MOST_PARTS};
use crate::knowledge::packages::{library, Registry::PyPi};
use std::collections::{HashMap, HashSet};

/// Whether a text file is a list of requirements, by its name or by that of
/// its folder.
pub(super) fn is_requirements(rel: &str) -> bool {
    let path = rel.to_ascii_lowercase().replace('\\', "/");
    let mut parts = path.rsplit('/');
    let file = parts.next().unwrap_or("");
    let folder = parts.next().unwrap_or("");
    let named = ["requirements", "constraints"]
        .iter()
        .any(|start| file.starts_with(start))
        || file.ends_with("-requirements.txt")
        || file.ends_with("_requirements.txt");
    named || folder == "requirements"
}

/// What stands before the options of a row, such as `--hash` and `-C`. An
/// option begins with a dash behind a blank or a tab: a dash inside of a name,
/// a version or an address begins none.
fn without_options(row: &str) -> &str {
    let row = row.split(" -").next().unwrap_or(row);
    row.split("\t-").next().unwrap_or(row)
}

/// What a requirement names: `name[extra] >=1,<2 ; python_version > "3.8"`.
fn requirement(text: &str) -> Option<(&str, Version, bool)> {
    let text = without_options(text.trim());
    let end = text
        .find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')))
        .unwrap_or(text.len());
    let package = text.get(..end).filter(|name| !name.is_empty())?;
    let mut rest = text.get(end..)?.trim_start();
    if let Some(extras) = rest.strip_prefix('[') {
        rest = extras.split_once(']')?.1.trim_start();
    }
    // `name @ address`
    if let Some(place) = rest.strip_prefix('@') {
        let place = place.split_ascii_whitespace().next().unwrap_or("");
        return Some((package, version_at(place, package), true));
    }
    // What holds for some systems only.
    let rest = rest.split(';').next().unwrap_or(rest).trim();
    let rest = rest
        .strip_prefix('(')
        .and_then(|inside| inside.strip_suffix(')'))
        .unwrap_or(rest)
        .trim();
    if rest.is_empty() {
        return Some((package, Version::Open, false));
    }
    if !rest.starts_with(['=', '<', '>', '~', '!']) {
        return None;
    }
    Some((package, wanted(rest), false))
}

/// The version of `==1.2`, and every other form as it is.
fn wanted(text: &str) -> Version {
    let one = text
        .strip_prefix("===")
        .or_else(|| text.strip_prefix("=="))
        .map(str::trim)
        .filter(|one| !one.contains(['*', ',']));
    match one.and_then(version) {
        Some(one) => Version::Is(one),
        None => asked(text),
    }
}

/// What stands alone behind a name in a table: `1.2.3` is this version for
/// Poetry and PDM.
fn short(text: &str) -> Version {
    let text = text.trim();
    if version(text).is_some() {
        settled(text)
    } else {
        wanted(text)
    }
}

/// The package and the version in the name of an archive at the end of an
/// address or a path: `name-1.2-py3-none-any.whl` ("Binary distribution
/// format") or `name-1.2.tar.gz` ("Source distribution format").
fn of_archive(place: &str) -> Option<(&str, Version)> {
    let file = place.split(['#', '?']).next()?.rsplit(['/', '\\']).next()?;
    let lower = file.to_ascii_lowercase();
    let end = ARCHIVES.iter().find(|end| lower.ends_with(*end))?;
    let stem = file.get(..file.len().checked_sub(end.len())?)?;
    let (name, found) = if *end == ".whl" {
        let mut words = stem.split('-');
        (words.next()?, words.next()?)
    } else {
        stem.rsplit_once('-')?
    };
    Some((name, settled(found)))
}

/// The version of this package, where the name of an archive says it.
fn version_at(place: &str, package: &str) -> Version {
    of_archive(place)
        .filter(|(name, _)| PyPi.key(name) == PyPi.key(package))
        .map_or(Version::Open, |(_, version)| version)
}

/// What a row takes from an address or a path. The name of the package stands
/// behind `#egg=`, or in the name of the archive. A folder is a part of the
/// project.
fn of_address(row: &str) -> Option<(&str, Version, bool)> {
    // Behind it stand options, and what holds for some systems only.
    let row = without_options(row);
    let then = if row.contains("://") { "; " } else { ";" };
    let place = row.split(then).next().unwrap_or(row).trim();
    let place = place
        .strip_suffix(']')
        .and_then(|place| place.rsplit_once('['))
        .map_or(place, |(place, _extras)| place);
    if of_place(place) == Source::Folder {
        return None;
    }
    let marks = place.split_once('#').map_or("", |(_, marks)| marks);
    let egg = marks.split('&').find_map(|mark| mark.strip_prefix("egg="));
    let (name, version) = match egg.and_then(requirement) {
        Some((name, Version::Open, _)) => (name, version_at(place, name)),
        Some((name, version, _)) => (name, version),
        None => of_archive(place)?,
    };
    Some((name, version, true))
}

/// What a row of a list names, without its comment.
fn listed(row: &str) -> Option<(&str, Version, bool)> {
    let row = row.trim();
    // `-e` takes a repository as well as a folder of the project.
    let to_edit = row
        .strip_prefix("--editable")
        .or_else(|| row.strip_prefix("-e"))
        .map(|place| place.trim_start_matches([' ', '\t', '=']))
        .map(|place| without_options(place).trim_matches([' ', '\t', '"', '\'']));
    if let Some(place) = to_edit {
        return of_address(place);
    }
    match requirement(row) {
        _ if row.starts_with('-') => None,
        // An archive that lies beside the list has only signs that a name can
        // have too.
        Some((name, _, false)) if of_archive(name).is_some() => of_address(row),
        None => of_address(row),
        found => found,
    }
}

/// A row without its comment, which begins at the start or behind a blank.
fn without_comment(row: &str) -> &str {
    row.match_indices('#')
        .filter_map(|(at, _)| row.get(..at))
        .find(|before| before.is_empty() || before.ends_with(char::is_whitespace))
        .unwrap_or(row)
}

/// `requirements.txt`: one requirement on a line, which goes on behind a
/// backslash.
pub(super) fn requirements(text: &str, parts: &mut Parts) -> bool {
    list(How::Wanted, text, parts)
}

/// `constraints.txt`: the same form. It sets the versions of what is asked for
/// elsewhere, and asks for nothing.
pub(super) fn constraints(text: &str, parts: &mut Parts) -> bool {
    list(How::Set, text, parts)
}

/// What ends a row beside the usual ends of a line: `pip` parts the rows with
/// `splitlines` of Python. A number of a line does not count these, as an
/// editor does not.
const ENDS_ROW: [char; 9] = [
    '\r', '\u{0B}', '\u{0C}', '\u{1C}', '\u{1D}', '\u{1E}', '\u{85}', '\u{2028}', '\u{2029}',
];

fn list(how: How, text: &str, parts: &mut Parts) -> bool {
    let mut take = |row: &str, line: u32| {
        if let Some((package, version, elsewhere)) = listed(without_comment(row)) {
            parts.take(PyPi, package, version, line, how, elsewhere);
        }
    };
    let mut begun: Option<(String, u32)> = None;
    let rows = (1u32..)
        .zip(text.lines())
        .flat_map(|(line, rows)| rows.split(ENDS_ROW).map(move |row| (line, row)));
    for (line, row) in rows {
        // `pip` puts the rows together before it takes out the comments, so
        // one that stands behind a requirement goes on behind a backslash
        // too. A row that is nothing but a comment does not.
        let is_comment = row.trim_start().starts_with('#');
        let more = row.trim_end().strip_suffix('\\').filter(|_| !is_comment);
        let (mut whole, at) = begun.take().unwrap_or((String::new(), line));
        // The rest holds the hashes: a limit on what is gathered loses none
        // of the names.
        if whole.len() < 4096 && !is_comment {
            whole.push_str(more.unwrap_or(row));
        }
        if more.is_some() {
            begun = Some((whole, at));
        } else {
            take(&whole, at);
        }
    }
    // Something has to follow a row that ends in a backslash.
    let is_whole = begun.is_none();
    if let Some((whole, at)) = begun {
        take(&whole, at);
    }
    is_whole
}

/// Where a package is taken from when it is not an index of packages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Source {
    /// A repository, an address or an archive
    Elsewhere,
    /// A folder: a part of the project, which is read where it lies
    Folder,
}

/// The endings of an archive that `pip` installs, by the list in its source
/// (`pip/_internal/utils/filetypes.py`), and the one more that uv takes.
const ARCHIVES: [&str; 13] = [
    ".whl",
    ".zip",
    ".tar.gz",
    ".tgz",
    ".tar",
    ".tar.bz2",
    ".tbz",
    ".tar.xz",
    ".txz",
    ".tlz",
    ".tar.lz",
    ".tar.lzma",
    ".tar.zst",
];

/// What stands behind `path` or `file`. In Pipenv `file` is the name for an
/// address, and in its older versions one for a folder.
fn of_place(place: &str) -> Source {
    let is_address = place.contains("://") && !place.starts_with("file:");
    let path = place.split('#').next().unwrap_or(place);
    let path = path.to_ascii_lowercase();
    if is_address || ARCHIVES.iter().any(|end| path.ends_with(end)) {
        Source::Elsewhere
    } else {
        Source::Folder
    }
}

/// What a name beside a package says of its source. The name of an index says
/// nothing here: a mirror counts as the registry.
fn source(name: &str, seen: &Seen<'_>) -> Option<Source> {
    match (name, seen) {
        ("git" | "hg" | "svn" | "bzr" | "url", Seen::Text(_)) => Some(Source::Elsewhere),
        ("path" | "file", Seen::Text(place)) => Some(of_place(place)),
        // A part of this workspace of uv, or of the one in that folder.
        ("workspace", Seen::Text(_) | Seen::Bare("true")) => Some(Source::Folder),
        _ => None,
    }
}

/// What a table says of a package.
#[derive(Debug, Default)]
struct Wish {
    line: u32,
    version: Option<(Version, u32)>,
    source: Option<(Source, u32)>,
    /// Only for some systems, or for one part of the project
    sometimes: bool,
}

impl Wish {
    fn take(self, package: &str, how: How, parts: &mut Parts) {
        let line = self.source.map_or(self.line, |(_, line)| line);
        let (version, line) = self.version.unwrap_or((Version::Open, line));
        let source = self.source.map(|(source, _)| source);
        if source != Some(Source::Folder) {
            let elsewhere = source.is_some();
            parts.take(PyPi, package, version, line, how, elsewhere);
        }
    }
}

/// The packages of the tables of a file. What is said of one of them can stand
/// on several lines and in any order, so it is gathered before it counts.
#[derive(Debug, Default)]
struct Tables {
    /// The name of each package as the registry compares it, what is said of
    /// it, and whether the last of that can go on
    list: Vec<(String, Vec<Wish>, bool)>,
    /// Where a package of a table is in the list
    places: HashMap<String, usize>,
    wishes: usize,
    more: bool,
}

impl Tables {
    /// Look at a value that may belong to the package whose name stands at
    /// this place of the path. `^1.2` is a version alone, and `read` knows the
    /// one in `{ version = "^1.2" }`.
    fn see(
        &mut self,
        path: &[Step<'_>],
        at: usize,
        seen: &Seen<'_>,
        line: u32,
        read: fn(&str) -> Version,
    ) {
        let Some(package) = name(path, at).filter(|package| library(PyPi, package).is_some())
        else {
            return;
        };
        let package = PyPi.key(package).into_owned();
        let mut place = String::new();
        for name in (0..at).filter_map(|at| name(path, at)) {
            place.push_str(name);
            place.push('\n');
        }
        place.push_str(&package);
        let next = self.list.len();
        let place = *self.places.entry(place).or_insert(next);
        if place == next {
            self.list.push((package, Vec::new(), false));
        }
        let Some((_, wishes, goes_on)) = self.list.get_mut(place) else {
            return;
        };
        // A list has several wishes for one package.
        let is_item = path.get(at + 1) == Some(&Step::Item);
        let inside = at + if is_item { 2 } else { 1 };
        let is_end = matches!(seen, Seen::Begin | Seen::End);
        if is_end && (path.len() > inside || !wishes.is_empty() || *seen == Seen::Begin) {
            // The end of a list inside, such as that of the extras, is none.
            *goes_on &= path.len() > inside;
            return;
        }
        if !*goes_on {
            if self.wishes >= MOST_PARTS {
                self.more = true;
                return;
            }
            self.wishes += 1;
            wishes.push(Wish {
                line,
                ..Wish::default()
            });
            *goes_on = !is_end;
        }
        let Some(wish) = wishes.last_mut() else {
            return;
        };
        match (path.len() - inside, name(path, inside), seen) {
            (0, _, Seen::Text(text)) => wish.version = Some((short(text), line)),
            (1, Some("version"), Seen::Text(text)) => {
                wish.version = Some((read(text.trim()), line));
            }
            (1, Some("marker" | "markers" | "python" | "platform" | "extra" | "group"), _) => {
                wish.sometimes = true;
            }
            (1, Some(name), seen) => {
                if let Some(source) = source(name, seen) {
                    wish.source = Some((source, line));
                }
            }
            _ => {}
        }
    }

    /// Where each package is taken from, by the tables that name a source.
    fn sources(&self) -> HashMap<String, Taken> {
        let mut out: HashMap<String, Taken> = HashMap::new();
        for (package, wishes, _) in &self.list {
            for wish in wishes {
                let Some((source, _)) = wish.source else {
                    continue;
                };
                let taken = out.entry(package.clone()).or_default();
                taken.elsewhere |= source == Source::Elsewhere;
                taken.never_from_an_index |= !wish.sometimes;
            }
        }
        out
    }

    /// Take every package with what is said of it.
    fn finish(self, how: How, parts: &mut Parts) {
        parts.more |= self.more;
        for (package, wishes, _) in self.list {
            for wish in wishes {
                wish.take(&package, how, parts);
            }
        }
    }
}

/// Where a package is taken from that a list names without a source.
#[derive(Debug, Clone, Copy, Default)]
struct Taken {
    /// From a repository, an address or an archive, at least sometimes
    elsewhere: bool,
    never_from_an_index: bool,
}

/// A package that stands in a list, as `name >=1.2`.
#[derive(Debug)]
struct Listed {
    /// Its name as the registry compares it
    package: String,
    version: Version,
    line: u32,
    /// Whether an address stands behind the name
    elsewhere: bool,
    /// Whether it is there to build the project
    of_build: bool,
}

/// What `pyproject.toml` asks for.
#[derive(Debug, Default)]
struct Project {
    listed: Vec<Listed>,
    /// What counts in place of everything that is asked for, by the name
    overrides: Vec<Listed>,
    of_poetry: Tables,
    /// `[tool.uv.sources]`
    of_uv: Tables,
    more: bool,
}

impl Project {
    /// Keep a requirement of a list.
    fn list(&mut self, one: Option<(&str, Version, bool)>, line: u32, of_build: bool) {
        self.listed.extend(keep(one, line, of_build));
        self.count();
    }

    /// Keep what counts in place of what is asked for.
    fn instead(&mut self, one: Option<(&str, Version, bool)>, line: u32) {
        self.overrides.extend(keep(one, line, false));
        self.count();
    }

    fn count(&mut self) {
        if self.listed.len() + self.overrides.len() > MOST_PARTS {
            self.listed.truncate(MOST_PARTS);
            self.overrides.truncate(MOST_PARTS);
            self.more = true;
        }
    }

    fn finish(mut self, parts: &mut Parts) {
        parts.more |= self.more || self.of_uv.more;
        let of_uv = self.of_uv.sources();
        let of_poetry = self.of_poetry.sources();
        let mut take = |one: &Listed, how: How| {
            let of = |sources: &HashMap<String, Taken>| {
                sources.get(&one.package).copied().unwrap_or_default()
            };
            let uv = of(&of_uv);
            let poetry = if one.of_build {
                Taken::default()
            } else {
                of(&of_poetry)
            };
            let elsewhere = one.elsewhere || uv.elsewhere || poetry.elsewhere;
            let never = one.elsewhere || uv.never_from_an_index || poetry.never_from_an_index;
            for (elsewhere, is_so) in [(false, !never), (true, elsewhere)] {
                if is_so {
                    let version = one.version.clone();
                    parts.take(PyPi, &one.package, version, one.line, how, elsewhere);
                }
            }
        };
        let names = |list: &[Listed]| -> HashSet<String> {
            list.iter().map(|one| one.package.clone()).collect()
        };
        let (listed, replaced) = (names(&self.listed), names(&self.overrides));
        for one in &self.listed {
            if !replaced.contains(&one.package) {
                take(one, How::Wanted);
            }
        }
        // An override alone asks for nothing.
        for one in &self.overrides {
            let is_asked_for = listed.contains(&one.package);
            take(one, if is_asked_for { How::Wanted } else { How::Set });
        }
        // Where the project names a package itself, a table of Poetry without
        // a version adds to that and is no wish of its own.
        self.listed.retain(|one| !one.of_build);
        let named = names(&self.listed);
        for (package, wishes, _) in &mut self.of_poetry.list {
            if named.contains(package.as_str()) {
                wishes.retain(|wish| wish.version.is_some());
            }
        }
        self.of_poetry.finish(How::Wanted, parts);
        parts.list.sort_by_key(|part| part.line);
    }
}

/// A requirement as it is kept, when it names a cryptographic library.
fn keep(one: Option<(&str, Version, bool)>, line: u32, of_build: bool) -> Option<Listed> {
    let (package, version, elsewhere) = one?;
    library(PyPi, package)?;
    Some(Listed {
        package: PyPi.key(package).into_owned(),
        version,
        line,
        elsewhere,
        of_build,
    })
}

/// Whether a place of `pyproject.toml` sets the version of a package for the
/// parts of the project that ask for it, and asks for nothing itself.
fn only_sets(path: &[Step<'_>]) -> bool {
    begins(path, &["tool", "uv"])
        && match (name(path, 2), path.len()) {
            (Some("constraint-dependencies" | "build-constraint-dependencies"), 4) => true,
            (Some("build-constraint-dependencies"), 5) => name(path, 4) == Some("requirement"),
            // What counts for the wishes of one package only.
            (Some("override-dependencies"), 6) => name(path, 4) == Some("dependencies"),
            _ => false,
        }
}

/// `pyproject.toml`. What a list names can be taken from somewhere else, or in
/// another version, by a table that stands behind it.
pub(super) fn pyproject(text: &str, parts: &mut Parts) -> bool {
    let mut project = Project::default();
    let whole = walk::toml(text, |path, seen, line| {
        let item = path.last() == Some(&Step::Item);
        if let (true, Seen::Text(text)) = (item, &seen) {
            let of_build = begins(path, &["build-system", "requires"]);
            let list = match path.len() {
                3 => {
                    begins(path, &["project", "dependencies"])
                        || of_build
                        || begins(path, &["dependency-groups"])
                }
                4 => {
                    begins(path, &["project", "optional-dependencies"])
                        || begins(path, &["tool", "uv", "dev-dependencies"])
                }
                5 => begins(path, &["tool", "pdm", "dev-dependencies"]),
                _ => false,
            };
            if list {
                project.list(requirement(text), line, of_build);
                return;
            }
            if path.len() == 4 && begins(path, &["tool", "uv", "override-dependencies"]) {
                project.instead(requirement(text), line);
                return;
            }
        }
        if let (true, Seen::Text(text)) = (only_sets(path), &seen) {
            if let Some((package, version, elsewhere)) = requirement(text) {
                parts.take(PyPi, package, version, line, How::Set, elsewhere);
            }
            return;
        }
        if begins(path, &["tool", "poetry", "dependencies"])
            || begins(path, &["tool", "poetry", "dev-dependencies"])
        {
            project.of_poetry.see(path, 3, &seen, line, short);
        } else if begins(path, &["tool", "poetry", "group"])
            && name(path, 4) == Some("dependencies")
        {
            project.of_poetry.see(path, 5, &seen, line, short);
        } else if begins(path, &["tool", "uv", "sources"]) {
            project.of_uv.see(path, 3, &seen, line, wanted);
        } else if begins(path, &["tool", "pdm", "resolution", "overrides"]) && path.len() == 5 {
            // `1.2.3`, `>=1.2`, or an address.
            if let (Some(package), Seen::Text(text)) = (name(path, 4), &seen) {
                let found = (package, short(text), text.contains("://"));
                project.instead(Some(found), line);
            }
        }
    });
    project.finish(parts);
    whole
}

/// `Pipfile`.
pub(super) fn pipfile(text: &str, parts: &mut Parts) -> bool {
    let mut tables = Tables::default();
    let whole = walk::toml(text, |path, seen, line| {
        let of_packages = !matches!(
            name(path, 0),
            None | Some("source" | "requires" | "scripts" | "pipenv" | "pipfile")
        );
        if of_packages && path.len() > 1 {
            tables.see(path, 1, &seen, line, wanted);
        }
    });
    tables.finish(How::Wanted, parts);
    parts.list.sort_by_key(|part| part.line);
    whole
}

/// `Pipfile.lock`: a group, a package, and `"version": "==1.2"`. A package
/// from a repository has its version there too.
pub(super) fn pipfile_lock(text: &str, parts: &mut Parts) -> bool {
    let mut tables = Tables::default();
    let whole = walk::json(text, |path, seen, line| {
        if name(path, 0).is_some_and(|group| group != "_meta") {
            tables.see(path, 1, &seen, line, |text| {
                settled(text.trim_start_matches('='))
            });
        }
    });
    tables.finish(How::Locked, parts);
    parts.list.sort_by_key(|part| part.line);
    whole
}

/// One `[[package]]` of a lock file.
#[derive(Default)]
struct Entry {
    package: Option<String>,
    version: Option<(String, u32)>,
    /// Not from a registry
    elsewhere: bool,
    /// The address in the table of the source, which is that of an index when
    /// `of_index` is set
    address: bool,
    of_index: bool,
    /// A folder of the project itself
    own: bool,
}

impl Entry {
    fn lies_at(&mut self, place: &str) {
        match of_place(place) {
            Source::Folder => self.own = true,
            Source::Elsewhere => self.elsewhere = true,
        }
    }

    fn finish(&mut self, parts: &mut Parts) {
        let entry = std::mem::take(self);
        if let (Some(package), Some((found, line)), false) =
            (entry.package, entry.version, entry.own)
        {
            let elsewhere = entry.elsewhere || (entry.address && !entry.of_index);
            parts.take(
                PyPi,
                &package,
                settled(&found),
                line,
                How::Locked,
                elsewhere,
            );
        }
    }
}

/// `poetry.lock`. Behind the packages stands the table `metadata`, and Poetry
/// takes no file without it.
pub(super) fn poetry_lock(text: &str, parts: &mut Parts) -> bool {
    let mut metadata = false;
    let read = packages(text, parts, &mut metadata);
    read && metadata
}

/// `uv.lock` and `pdm.lock`.
pub(super) fn lock(text: &str, parts: &mut Parts) -> bool {
    packages(text, parts, &mut false)
}

/// A lock file with a table for each package, and whether it has one with the
/// name `metadata`.
fn packages(text: &str, parts: &mut Parts, metadata: &mut bool) -> bool {
    let mut entry = Entry::default();
    let whole = walk::toml(text, |path, seen, line| {
        *metadata |= name(path, 0) == Some("metadata");
        if name(path, 0) != Some("package") {
            return;
        }
        let source = match (path.get(1), name(path, 1)) {
            // [package.source] of Poetry
            (_, Some("source")) => name(path, 2),
            // source = { registry = "..." } of uv
            (Some(Step::Item), _) if name(path, 2) == Some("source") => name(path, 3),
            _ => None,
        };
        if let Some(source) = source {
            match (source, &seen) {
                ("editable" | "virtual" | "directory", _) => entry.own = true,
                ("path", Seen::Text(place)) => entry.lies_at(place),
                ("git", _) => entry.elsewhere = true,
                ("url", _) => entry.address = true,
                // `legacy` is an index of its own, a mirror among them, whose
                // address stands behind `url`. `file` is an archive.
                ("type", Seen::Text(kind)) => {
                    entry.of_index = kind.as_ref() == "legacy";
                    entry.own |= kind.as_ref() == "directory";
                    entry.elsewhere |= matches!(kind.as_ref(), "git" | "url" | "file");
                }
                _ => {}
            }
            return;
        }
        // `[package.dependencies]` can hold a package with the name `version`.
        if path.get(1) != Some(&Step::Item) {
            return;
        }
        match (path.len(), name(path, 2), seen) {
            (2, None, Seen::Begin) => entry.finish(parts),
            (3, Some("name"), Seen::Text(text)) => entry.package = Some(text.into_owned()),
            (3, Some("version"), Seen::Text(text)) => {
                entry.version = Some((text.into_owned(), line));
            }
            (3, Some("git" | "url"), Seen::Text(_)) => entry.elsewhere = true,
            (3, Some("path"), Seen::Text(place)) => entry.lies_at(&place),
            _ => {}
        }
    });
    entry.finish(parts);
    whole
}

#[cfg(test)]
mod tests {
    use crate::readers::packages::tests::{assets, found, whole};
    use crate::readers::packages::{FROM_ELSEWHERE, PURL};

    const NOTHING: [&str; 0] = [];

    /// What a lock file of Pipenv with this entry for bcrypt gives, in line 4.
    fn locked(entry: &str) -> Vec<String> {
        let text = format!(
            "{{\n\"_meta\": {{\"bcrypt\": {{\"version\": \"==1.0\"}}}},\n\"default\": {{\n\"bcrypt\": {entry}\n}}}}"
        );
        whole("Pipfile.lock", &text)
    }

    #[test]
    fn a_locked_package_of_pipenv_counts_once_and_with_its_source() {
        for (entry, rest) in [
            (r#"{"version": "==4.1.2"}"#, "4.1.2 (PyPI)"),
            (
                r#"{"hashes": ["sha256:0a"], "index": "corp", "markers": "python_version >= '3.7'", "version": "==4.1.2"}"#,
                "4.1.2 (PyPI)",
            ),
            (
                r#"{"hashes": ["sha256:0a"]}"#,
                "(PyPI, version not settled)",
            ),
            (
                r#"{"git": "https://example.org/bcrypt.git", "version": "==4.1.2"}"#,
                "4.1.2 (package not from PyPI)",
            ),
            (
                r#"{"version": "==4.1.2", "ref": "0a1b", "git": "https://example.org/bcrypt.git"}"#,
                "4.1.2 (package not from PyPI)",
            ),
            (
                r#"{"hg": "https://example.org/bcrypt", "version": "==4.1.2"}"#,
                "4.1.2 (package not from PyPI)",
            ),
            (
                r#"{"svn": "https://example.org/bcrypt"}"#,
                "(package not from PyPI, version not settled)",
            ),
            (
                r#"{"bzr": "https://example.org/bcrypt", "editable": true}"#,
                "(package not from PyPI, version not settled)",
            ),
            (
                r#"{"file": "https://example.org/bcrypt-4.1.2.tar.gz", "version": "==4.1.2"}"#,
                "4.1.2 (package not from PyPI)",
            ),
            (
                r#"{"file": "https://example.org/bcrypt-4.1.2.tar.gz", "hashes": ["sha256:0a"]}"#,
                "(package not from PyPI, version not settled)",
            ),
            // An archive is no folder of the project.
            (
                r#"{"path": "./dist/bcrypt-4.1.2-cp39-abi3-WIN32.WHL", "version": "==4.1.2"}"#,
                "4.1.2 (package not from PyPI)",
            ),
            (
                r#"{"file": "file:///srv/bcrypt-4.1.2.zip#sha256=0a", "version": "==4.1.2"}"#,
                "4.1.2 (package not from PyPI)",
            ),
        ] {
            assert_eq!(locked(entry), [format!("4 bcrypt {rest}")], "{entry}");
        }
        for folder in [
            r#"{"path": "./local-bcrypt", "version": "==4.1.2"}"#,
            r#"{"version": "==4.1.2", "editable": true, "path": "."}"#,
            r#"{"file": "file:///srv/bcrypt", "version": "==4.1.2"}"#,
            r#"{"editable": true, "file": "libs/bcrypt"}"#,
        ] {
            assert_eq!(locked(folder), NOTHING, "{folder}");
        }
    }

    #[test]
    fn a_locked_package_from_elsewhere_has_no_address_and_no_package_url() {
        let text = "{\n  \"_meta\": {},\n  \"default\": {\n    \"rsa\": {\n      \"git\": \"https://user:SECRET@example.org/rsa.git\",\n      \"version\": \"==4.9\"\n    }\n  },\n  \"develop\": {\"PyNaCl\": {\"version\": \"==1.5.0\"}}\n}\n";
        assert_eq!(
            whole("Pipfile.lock", text),
            [
                "6 Python-RSA 4.9 (package rsa not from PyPI)",
                "9 PyNaCl 1.5.0 (PyPI)"
            ]
        );
        let (all, _) = assets("Pipfile.lock", text.as_bytes());
        assert!(!all[0].properties.contains_key(PURL));
        assert_eq!(all[0].properties[FROM_ELSEWHERE], "true");
        assert_eq!(all[1].properties[PURL], "pkg:pypi/pynacl@1.5.0");
        assert!(!all[1].properties.contains_key(FROM_ELSEWHERE));
        assert!(!format!("{all:?}").contains("SECRET"));
        // Cut off behind any of its lines it is not read to its end.
        let rows: Vec<&str> = text.split_inclusive('\n').collect();
        for end in 1..rows.len() {
            assert!(!found("Pipfile.lock", &rows[..end].concat()).1, "{end}");
        }
    }

    #[test]
    fn a_package_of_a_pipfile_counts_once_in_every_way_to_write_it() {
        let text = "[packages.bcrypt]\n# version = \"==1.0\"\nref = \"0a\"\nversion = \"==4.1.2\"\nhg = \"https://example.org/b\"\n\n\
            [packages]\nrsa.version = \"==4.9\"\nrsa.file = \"https://example.org/rsa-4.9.tar.gz\"\n\
            pyjwt = {file = \"https://example.org/PyJWT-2.8.0.tar.gz\"}\npynacl = {path = \"./pynacl\", version = \"==1.5.0\"}\n\
            ecdsa = {path = \"dist/ecdsa-0.18.0.TAR.GZ\"}\n\"Argon2_CFFI\" = {extras = [\"dev\"], version = \">=23\"}\n\
            passlib = {svn = \"https://example.org/p\", editable = true}\nparamiko = \"*\"\n# pyopenssl = \"*\"\n\n\
            [special]\nbcrypt = {version = \"==4.0.0\", index = \"corp\"}\n";
        assert_eq!(
            whole("Pipfile", text),
            [
                "4 bcrypt 4.1.2 (package not from PyPI)",
                "8 Python-RSA 4.9 (package rsa not from PyPI)",
                "10 PyJWT (package not from PyPI, version not settled)",
                "12 python-ecdsa (package ecdsa not from PyPI, version not settled)",
                "13 argon2-cffi >=23 (PyPI, asked for)",
                "14 passlib (package not from PyPI, version not settled)",
                "15 paramiko * (PyPI, asked for)",
                "19 bcrypt 4.0.0 (PyPI)",
            ]
        );
    }

    #[test]
    fn uv_takes_a_package_from_the_source_that_its_table_names() {
        let list = "[project]\ndependencies = [\"bcrypt==4.1.2\", \"PyNaCl\"]\n";
        let from_index = [
            "2 bcrypt 4.1.2 (PyPI)",
            "2 PyNaCl (PyPI, version not settled)",
        ];
        let of = |sources: &str| {
            let behind = whole(
                "pyproject.toml",
                &format!("{list}[tool.uv.sources]\n{sources}\n"),
            );
            // The order of the tables has no meaning.
            let before = whole(
                "pyproject.toml",
                &format!("[tool.uv.sources]\n{sources}\n{list}"),
            );
            let without_line = |list: &[String]| -> Vec<String> {
                let rest = |line: &String| line.split_once(' ').unwrap().1.to_string();
                list.iter().map(rest).collect()
            };
            assert_eq!(without_line(&before), without_line(&behind), "{sources}");
            behind
        };
        let elsewhere = "2 bcrypt 4.1.2 (package not from PyPI)";
        for sources in [
            "bcrypt = { git = \"https://example.org/bcrypt\", tag = \"4.1.2\" }",
            "Bcrypt = { url = \"https://example.org/bcrypt-4.1.2.tar.gz\" }",
            "bcrypt = { path = \"dist/bcrypt-4.1.2-py3-none-any.whl\" }",
            "bcrypt.git = \"https://example.org/bcrypt\"",
            "[tool.uv.sources.bcrypt]\nrev = \"0a1b\"\ngit = \"https://example.org/bcrypt\"",
        ] {
            assert_eq!(of(sources), [elsewhere, from_index[1]], "{sources}");
        }
        for sources in [
            "bcrypt = { path = \"../bcrypt\", editable = true }",
            "bcrypt = { workspace = true }",
            "bcrypt = { workspace = \"../other\" }",
        ] {
            assert_eq!(of(sources), [from_index[1]], "{sources}");
        }
        for sources in [
            "",
            "bcrypt = { index = \"corp\" }",
            "# bcrypt = { git = \"https://example.org/bcrypt\" }",
            "cryptography = { git = \"https://example.org/bcrypt\" }",
        ] {
            assert_eq!(of(sources), from_index, "{sources}");
        }
        // On the other systems it comes from the registry.
        for sources in [
            "bcrypt = { git = \"https://example.org/bcrypt\", marker = \"sys_platform == 'darwin'\" }",
            "bcrypt = [\n  { git = \"https://example.org/a\", marker = \"sys_platform == 'darwin'\" },\n  { url = \"https://example.org/b.zip\", extra = \"fast\" },\n]",
            "[[tool.uv.sources.bcrypt]]\ngit = \"https://example.org/a\"\ngroup = \"dev\"\n[[tool.uv.sources.bcrypt]]\nindex = \"corp\"\ngroup = \"test\"",
        ] {
            let expected = [from_index[0], elsewhere, from_index[1]];
            assert_eq!(of(sources), expected, "{sources}");
        }
    }

    #[test]
    fn a_source_holds_for_every_list_of_a_project() {
        let text = "[build-system]\nrequires = [\"rsa==4.9\"]\n[project]\noptional-dependencies.a = [\"rsa>=4\"]\n[dependency-groups]\ntest = [\"rsa\"]\n\
            [tool.uv]\ndev-dependencies = [\"rsa<5\"]\n[tool.uv.sources]\nrsa = { git = \"https://example.org/rsa\" }\n";
        assert_eq!(
            whole("pyproject.toml", text),
            [
                "2 Python-RSA 4.9 (package rsa not from PyPI)",
                "4 Python-RSA >=4 (package rsa not from PyPI, asked for)",
                "6 Python-RSA (package rsa not from PyPI, version not settled)",
                "8 Python-RSA <5 (package rsa not from PyPI, asked for)",
            ]
        );
    }

    #[test]
    fn a_table_of_poetry_adds_to_what_the_project_names() {
        let of = |project: &str, table: &str| {
            let text = format!(
                "[project]\ndependencies = [{project}]\n[tool.poetry.dependencies]\n{table}\n"
            );
            whole("pyproject.toml", &text)
        };
        let named = "\"bcrypt (>=4,<5)\"";
        for (project, table, expected) in [
            (
                named,
                "bcrypt = { git = \"https://example.org/bcrypt\" }",
                &["2 bcrypt >=4,<5 (package not from PyPI, asked for)"][..],
            ),
            (named, "bcrypt = { path = \"../bcrypt\" }", &[]),
            (
                named,
                "bcrypt = { source = \"corp\" }",
                &["2 bcrypt >=4,<5 (PyPI, asked for)"],
            ),
            (
                named,
                "bcrypt = \"^4.1\"",
                &[
                    "2 bcrypt >=4,<5 (PyPI, asked for)",
                    "4 bcrypt ^4.1 (PyPI, asked for)",
                ],
            ),
            (
                "",
                "bcrypt = { source = \"corp\" }",
                &["4 bcrypt (PyPI, version not settled)"],
            ),
            (
                "",
                "bcrypt = { path = \"../dist/bcrypt-4.1.2.tar.gz\" }",
                &["4 bcrypt (package not from PyPI, version not settled)"],
            ),
            ("", "bcrypt = { path = \"../bcrypt/\", develop = true }", &[]),
            // A list holds a wish for each system.
            (
                "",
                "bcrypt = [\n  { version = \"==4.0.0\", python = \"<3.8\" },\n  { version = \"^4.1\", python = \">=3.8\" },\n  { platform = \"darwin\", url = \"https://example.org/b.whl\" },\n]",
                &[
                    "5 bcrypt 4.0.0 (PyPI)",
                    "6 bcrypt ^4.1 (PyPI, asked for)",
                    "7 bcrypt (package not from PyPI, version not settled)",
                ],
            ),
        ] {
            assert_eq!(of(project, table), expected, "{project} {table}");
        }
        // What builds the project is no part of that list.
        let build = "[build-system]\nrequires = [\"bcrypt==4.1.2\"]\n[tool.poetry.dependencies]\nbcrypt = { git = \"https://example.org/bcrypt\" }\n";
        assert_eq!(
            whole("pyproject.toml", build),
            [
                "2 bcrypt 4.1.2 (PyPI)",
                "4 bcrypt (package not from PyPI, version not settled)"
            ]
        );
    }

    #[test]
    fn an_override_counts_in_place_of_what_is_asked_for() {
        let list = "[project]\ndependencies = [\"bcrypt==4.0.0\", \"rsa\"]\n";
        let rsa = "2 Python-RSA (PyPI package rsa, version not settled)";
        for (table, first) in [
            (
                "[tool.uv]\noverride-dependencies = [\"bcrypt==4.1.2\"]",
                "4 bcrypt 4.1.2 (PyPI)",
            ),
            (
                "[tool.pdm.resolution.overrides]\nbcrypt = \"4.1.2\"",
                "4 bcrypt 4.1.2 (PyPI)",
            ),
            (
                "[tool.pdm.resolution.overrides]\nbcrypt = \">=4.1\"",
                "4 bcrypt >=4.1 (PyPI, asked for)",
            ),
            (
                "[tool.pdm.resolution.overrides]\nbcrypt = \"https://example.org/b.whl\"",
                "4 bcrypt (package not from PyPI, version not settled)",
            ),
        ] {
            let text = format!("{list}{table}\n");
            assert_eq!(whole("pyproject.toml", &text), [rsa, first], "{table}");
        }
        for (table, more) in [
            (
                "[tool.uv]\n# override-dependencies = [\"bcrypt==4.1.2\"]",
                None,
            ),
            // One for the wishes of another package.
            (
                "[tool.uv]\noverride-dependencies = [{ package = { name = \"bar\" }, dependencies = [\"bcrypt>4\"] }]",
                Some("4 bcrypt >4 (PyPI, asked for)"),
            ),
        ] {
            let text = format!("{list}{table}\n");
            let expected: Vec<&str> = ["2 bcrypt 4.0.0 (PyPI)", rsa].into_iter().chain(more).collect();
            assert_eq!(whole("pyproject.toml", &text), expected, "{table}");
        }
        // Nothing in the project asks for this one.
        let alone = "[tool.uv]\noverride-dependencies = [\"bcrypt==4.1.2\"]\n";
        let (all, _) = assets("pyproject.toml", alone.as_bytes());
        let said = all[0].occurrences[0].context.as_deref().unwrap();
        assert!(said.contains("is set for the parts"), "{said}");
    }

    #[test]
    fn an_archive_in_a_lock_file_is_no_folder_of_the_project() {
        let uv = |source: &str| {
            whole(
                "uv.lock",
                &format!("version = 1\n\n[[package]]\nname = \"bcrypt\"\nversion = \"4.1.2\"\nsource = {{ {source} }}\n"),
            )
        };
        let elsewhere = ["5 bcrypt 4.1.2 (package not from PyPI)"];
        assert_eq!(
            uv("path = \"dist/bcrypt-4.1.2-py3-none-any.whl\""),
            elsewhere
        );
        assert_eq!(
            uv("url = \"https://example.org/bcrypt-4.1.2.tar.gz\""),
            elsewhere
        );
        assert_eq!(
            uv("registry = \"https://pypi.org/simple\""),
            ["5 bcrypt 4.1.2 (PyPI)"]
        );
        for folder in [
            "directory = \"bcrypt\"",
            "editable = \"bcrypt\"",
            "virtual = \".\"",
        ] {
            assert_eq!(uv(folder), NOTHING, "{folder}");
        }
        let poetry = |kind: &str, place: &str| {
            whole(
                "poetry.lock",
                &format!("[[package]]\nname = \"bcrypt\"\nversion = \"4.1.2\"\n\n[package.source]\ntype = \"{kind}\"\nurl = \"{place}\"\n\n[metadata]\nlock-version = \"2.1\"\n"),
            )
        };
        assert_eq!(
            poetry("file", "dist/bcrypt-4.1.2.tar.gz"),
            ["3 bcrypt 4.1.2 (package not from PyPI)"]
        );
        assert_eq!(poetry("directory", "../bcrypt"), NOTHING);
        let pdm = |place: &str| {
            whole(
                "pdm.lock",
                &format!(
                    "[[package]]\nname = \"bcrypt\"\nversion = \"4.1.2\"\npath = \"{place}\"\n"
                ),
            )
        };
        assert_eq!(
            pdm("./bcrypt-4.1.2.zip"),
            ["3 bcrypt 4.1.2 (package not from PyPI)"]
        );
        assert_eq!(pdm("./bcrypt"), NOTHING);
    }

    #[test]
    fn a_lock_file_of_poetry_ends_with_its_metadata() {
        let rows = "[[package]]\nname = \"bcrypt\"\nversion = \"4.1.2\"\n\n[package.extras]\ntests = [\"pytest\"]\n";
        for end in [
            "\n[metadata]\nlock-version = \"2.1\"\n",
            "\n[extras]\na = [\"bcrypt\"]\n\n[metadata]\ncontent-hash = \"0a\"\n",
            "\n[metadata]\nplatform = \"*\"\n\n[metadata.hashes]\nbcrypt = [\"0a\"]\n",
        ] {
            let all = whole("poetry.lock", &format!("{rows}{end}"));
            assert_eq!(all, ["3 bcrypt 4.1.2 (PyPI)"], "{end}");
        }
        for end in [
            "",
            "\n# [metadata]\n",
            "\n[extras]\na = [\"bcrypt\"]\n",
            "\n[package.metadata]\na = 1\n",
        ] {
            let (all, is_whole) = found("poetry.lock", &format!("{rows}{end}"));
            assert_eq!(all, ["3 bcrypt 4.1.2 (PyPI)"], "{end}");
            assert!(!is_whole, "{end}");
        }
        // The lock files of uv and PDM have nothing behind the packages.
        for name in ["uv.lock", "pdm.lock"] {
            assert_eq!(whole(name, rows), ["3 bcrypt 4.1.2 (PyPI)"], "{name}");
        }
    }

    #[test]
    fn the_rows_of_a_list_are_put_together_before_its_comments_are_taken_out() {
        for (text, expected) in [
            // The second row belongs to the comment of the first one.
            (
                "bcrypt==4.1.2  # pinned \\\npycrypto==2.6.1\nrsa==4.9\n",
                &[
                    "1 bcrypt 4.1.2 (PyPI)",
                    "3 Python-RSA 4.9 (PyPI package rsa)",
                ][..],
            ),
            (
                "bcrypt==4.1.2 \\\n  --hash=sha256:0a  # one \\\npycrypto==2.6.1\n",
                &["1 bcrypt 4.1.2 (PyPI)"],
            ),
            // A row that is nothing but a comment ends there.
            (
                "# bcrypt==4.1.2 \\\npycrypto==2.6.1\n",
                &["2 PyCrypto 2.6.1 (PyPI)"],
            ),
            (
                "bcrypt==4.1.2 \\\n  # pynacl==1.5.0 \\\npycrypto==2.6.1\n",
                &["1 bcrypt 4.1.2 (PyPI)", "3 PyCrypto 2.6.1 (PyPI)"],
            ),
            (
                "bcrypt \\\n  ==4.1.2 \\\n\nrsa",
                &[
                    "1 bcrypt 4.1.2 (PyPI)",
                    "4 Python-RSA (PyPI package rsa, version not settled)",
                ],
            ),
            // Any blank stands before a comment.
            (
                "bcrypt==4.1.2\t# pycrypto\r\n\t# rsa==4.9\r\npynacl==1.5.0 #\r\n",
                &["1 bcrypt 4.1.2 (PyPI)", "3 PyNaCl 1.5.0 (PyPI)"],
            ),
        ] {
            assert_eq!(whole("requirements.txt", text), expected, "{text}");
        }
        // Something has to follow such a row.
        let (all, is_whole) = found(
            "requirements.txt",
            "bcrypt==4.1.2 \\\n  --hash=sha256:0a \\\n",
        );
        assert_eq!(all, ["1 bcrypt 4.1.2 (PyPI)"]);
        assert!(!is_whole);
    }

    #[test]
    fn the_options_behind_a_requirement_are_no_part_of_its_version() {
        for options in [
            " --hash=sha256:0a",
            "\t--hash=sha256:0a",
            " \t  --hash=sha256:0a",
            "\t--hash\tsha256:0a\t--hash=sha256:0b",
            " -C key=value",
            "\t-C\tkey=value",
            " -Ckey=value",
            " -C \"key=a;b -c\" --hash=sha256:0a",
            " --config-settings=key=value",
            " --config-settings key=value -C a=b",
            " \\\n\t--hash=sha256:0a \\\n\t--hash=sha256:0b",
            "\t\\\r\n    -C key=value",
            " -C key=value\t# pycrypto==2.6.1",
            // Cut off half way.
            " -",
            "\t--ha",
            " -C",
        ] {
            for end in ["\n", "\r\n", ""] {
                for (named, expected) in [
                    ("bcrypt==4.1.2", "bcrypt 4.1.2 (PyPI)"),
                    ("bcrypt[a-b] == 4.1.2", "bcrypt 4.1.2 (PyPI)"),
                    (
                        "bcrypt==4.1.2 ; python_version > '3'",
                        "bcrypt 4.1.2 (PyPI)",
                    ),
                    ("bcrypt>=4.0,<5.0", "bcrypt >=4.0,<5.0 (PyPI, asked for)"),
                    ("bcrypt", "bcrypt (PyPI, version not settled)"),
                    ("bcrypt[a-b]", "bcrypt (PyPI, version not settled)"),
                    (
                        "bcrypt @ https://example.org/bcrypt-4.1.2.tar.gz",
                        "bcrypt 4.1.2 (package not from PyPI)",
                    ),
                    (
                        "https://example.org/a-b/bcrypt-4.1.2-cp39-abi3-win32.whl",
                        "bcrypt 4.1.2 (package not from PyPI)",
                    ),
                    (
                        "-e \"git+https://example.org/x-y.git#egg=bcrypt\"",
                        "bcrypt (package not from PyPI, version not settled)",
                    ),
                ] {
                    let text = format!("\n{named}{options}{end}");
                    assert_eq!(
                        whole("requirements.txt", &text),
                        [format!("2 {expected}")],
                        "{text:?}"
                    );
                }
            }
        }
        // A dash that is part of a name begins no option.
        assert_eq!(
            whole("requirements.txt", "argon2-cffi==23.1.0\t-C a=b\n"),
            whole("requirements.txt", "argon2-cffi==23.1.0\n"),
        );
        // Commented out, and named twice.
        assert_eq!(
            whole(
                "requirements.txt",
                "# rsa==4.9\t--hash=sha256:0a\nbcrypt==4.1.2\t--hash=sha256:0a\nbcrypt==4.0.1 -C a=b\n"
            ),
            ["2 bcrypt 4.1.2 (PyPI)", "3 bcrypt 4.0.1 (PyPI)"]
        );
        // Something has to follow a backslash.
        let (all, is_whole) = found("requirements.txt", "bcrypt==4.1.2\t--hash=sha256:0a \\\n");
        assert_eq!(all, ["1 bcrypt 4.1.2 (PyPI)"]);
        assert!(!is_whole);
    }

    #[test]
    fn a_list_names_a_package_by_the_address_that_it_is_taken_from() {
        let open = "(package not from PyPI, version not settled)";
        let settled = "4.1.2 (package not from PyPI)";
        for (row, rest) in [
            (
                "git+https://user:SECRET@example.org/x.git@v1#egg=bcrypt",
                open,
            ),
            (
                "git+https://example.org/x.git#subdirectory=a&egg=bcrypt[test]",
                open,
            ),
            (
                "-e git+ssh://git@example.org/x.git#egg=bcrypt  # to work on it",
                open,
            ),
            ("--editable=hg+https://example.org/x#egg=bcrypt", open),
            ("-e \"git+https://example.org/x.git#egg=bcrypt\"", open),
            ("--editable git+file:///srv/x.git#egg=bcrypt", open),
            ("svn+https://example.org/x#egg=bcrypt==4.1.2", settled),
            (
                "https://example.org/bcrypt-4.1.2-cp39-abi3-win32.whl",
                settled,
            ),
            (
                "https://example.org/bcrypt-4.1.2-cp39-abi3-win32.whl#egg=bcrypt",
                settled,
            ),
            (
                "https://example.org/bcrypt-4.1.2.tar.gz#sha256=0a --hash=sha256:0a",
                settled,
            ),
            (
                "https://example.org/bcrypt-4.1.2.zip?a=b ; python_version > '3'",
                settled,
            ),
            ("https://example.org/bcrypt-main.zip", open),
            (
                "./my wheels/bcrypt-4.1.2-py3-none-any.whl;python_version<'4'",
                settled,
            ),
            ("wheels\\bcrypt-4.1.2.TAR.GZ[test]", settled),
            ("bcrypt-4.1.2.tar.gz", settled),
            ("file:///srv/bcrypt-4.1.2.tgz", settled),
            (
                "bcrypt @ https://example.org/bcrypt-4.1.2.tar.gz ; a",
                settled,
            ),
            ("bcrypt@https://example.org/x-4.1.2.tar.gz", open),
            ("bcrypt @ file:///croot/bcrypt_1686613057838/work", open),
        ] {
            let all = whole("requirements.txt", &format!("\n{row}\n"));
            assert_eq!(all, [format!("2 bcrypt {rest}")], "{row}");
        }
        for row in [
            // Folders of the project, and what the file does not name.
            "-e ./bcrypt",
            "-e .",
            "./bcrypt",
            "file:///srv/bcrypt",
            "git+https://example.org/bcrypt.git@4.1.2",
            "https://example.org/bcrypt/archive/v4.1.2.zip",
            // Another package, an option and a comment.
            "https://example.org/bcryptor-4.1.2.tar.gz",
            "git+https://example.org/bcrypt.git#egg=other",
            "--find-links https://example.org/bcrypt-4.1.2.tar.gz",
            "-r https://example.org/bcrypt-4.1.2.zip",
            "# git+https://example.org/x.git#egg=bcrypt",
            "",
        ] {
            let all = whole("requirements.txt", &format!("{row}\n#\n"));
            assert_eq!(all, NOTHING, "{row}");
        }
        let row = "git+https://user:SECRET@example.org/x.git#egg=bcrypt\n";
        let (all, _) = assets("requirements.txt", row.as_bytes());
        assert_eq!(all[0].properties[FROM_ELSEWHERE], "true");
        assert!(!all[0].properties.contains_key(PURL));
        assert!(!format!("{all:?}").contains("SECRET"));
    }

    #[test]
    fn a_constraint_sets_a_version_and_asks_for_nothing() {
        let says = |name: &str, text: &str| -> Vec<String> {
            let (all, _) = assets(name, text.as_bytes());
            all.iter()
                .map(|asset| {
                    let context = asset.occurrences[0].context.as_deref().unwrap();
                    format!("{}: {context}", asset.name)
                })
                .collect()
        };
        let list = "bcrypt==4.1.2\nrsa>=4\n";
        let set = [
            "bcrypt 4.1.2 (PyPI): package file: this version is set for the parts of the project that ask for it",
            "Python-RSA >=4 (PyPI package rsa, asked for): package file: set for the parts of the project that ask for it; which version is taken is settled when the program is built",
        ];
        for name in ["constraints.txt", "requirements/constraints-dev.in"] {
            assert_eq!(says(name, list), set, "{name}");
        }
        let wanted = "bcrypt 4.1.2 (PyPI): package file: asked for in exactly this version";
        assert_eq!(says("requirements.txt", list)[0], wanted);
        // The same in the tables of uv.
        for table in [
            "constraint-dependencies = [\n\"bcrypt==4.1.2\", \"rsa>=4\"]",
            "build-constraint-dependencies = [\"bcrypt==4.1.2\", { requirement = \"rsa>=4\", hashes = [\"sha256:0a\"] }]",
            "override-dependencies = [{ package = { name = \"x\" }, dependencies = [\"bcrypt==4.1.2\", \"rsa>=4\"] }]",
        ] {
            let text = format!("[tool.uv]\n{table}\n");
            assert_eq!(says("pyproject.toml", &text), set, "{table}");
        }
        // They limit what the project asks for, and do not replace it.
        let both = "[project]\ndependencies = [\"bcrypt\"]\n[tool.uv]\nconstraint-dependencies = [\"bcrypt<5\"]\n# constraint-dependencies = [\"rsa\"]\n";
        assert_eq!(
            whole("pyproject.toml", both),
            [
                "2 bcrypt (PyPI, version not settled)",
                "4 bcrypt <5 (PyPI, asked for)"
            ]
        );
    }

    #[test]
    fn a_version_alone_is_settled_in_every_form_of_poetry() {
        for (rows, expected) in [
            ("[tool.poetry.dependencies]\nbcrypt = \"4.1.2\"", &["2 bcrypt 4.1.2 (PyPI)"][..]),
            ("[tool.poetry.dependencies]\nbcrypt = { version = \"4.1.2\", extras = [\"a\"] }", &["2 bcrypt 4.1.2 (PyPI)"]),
            ("[tool.poetry.dependencies]\nbcrypt = { extras = [\"a\"], version = '==4.1.2' }", &["2 bcrypt 4.1.2 (PyPI)"]),
            ("[tool.poetry.dependencies]\nbcrypt.version = \" 4.1.2 \"", &["2 bcrypt 4.1.2 (PyPI)"]),
            ("[tool.poetry.dependencies.bcrypt]\noptional = true\nversion = \"4.1.2\"", &["3 bcrypt 4.1.2 (PyPI)"]),
            ("[tool.poetry.dev-dependencies]\nbcrypt = { version = \"4.1.2\" }", &["2 bcrypt 4.1.2 (PyPI)"]),
            ("[tool.poetry.group.test.dependencies]\nbcrypt = { version = \"4.1.2\" }", &["2 bcrypt 4.1.2 (PyPI)"]),
            ("[tool.poetry.dependencies]\nbcrypt = { version = \"^4.1.2\" }", &["2 bcrypt ^4.1.2 (PyPI, asked for)"]),
            ("[tool.poetry.dependencies]\nbcrypt = { version = \"4.1.*\" }", &["2 bcrypt 4.1.* (PyPI, asked for)"]),
            ("[tool.poetry.dependencies]\n# bcrypt = { version = \"4.1.2\" }", &[]),
            (
                "[tool.poetry.dependencies]\necdsa = [ { version = \"0.18.0\", python = \"<3.12\" }, { version = \"^0.19\", python = \">=3.12\" } ]",
                &[
                    "2 python-ecdsa 0.18.0 (PyPI package ecdsa)",
                    "2 python-ecdsa ^0.19 (PyPI package ecdsa, asked for)",
                ],
            ),
        ] {
            assert_eq!(whole("pyproject.toml", &format!("{rows}\n")), expected, "{rows}");
        }
    }

    #[test]
    fn an_index_of_its_own_in_a_lock_file_of_poetry_counts_as_the_registry() {
        let rows = |source: &str| {
            format!("[[package]]\nname = \"bcrypt\"\nversion = \"4.1.2\"\n\n[package.source]\n{source}\n\n[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n\n[metadata]\nlock-version = \"2.1\"\n")
        };
        let rsa = "Python-RSA 4.9 (PyPI package rsa)";
        let address = "url = \"https://user:SECRET@mirror.example.com/simple\"";
        for (source, line, expected) in [
            (
                format!("type = \"legacy\"\n{address}\nreference = \"corp\""),
                12,
                "3 bcrypt 4.1.2 (PyPI)",
            ),
            (
                format!("{address}\ntype = 'legacy'"),
                11,
                "3 bcrypt 4.1.2 (PyPI)",
            ),
            (
                format!("type = \"url\"\n{address}"),
                11,
                "3 bcrypt 4.1.2 (package not from PyPI)",
            ),
            (
                format!("type = \"git\"\n{address}\nreference = \"main\""),
                12,
                "3 bcrypt 4.1.2 (package not from PyPI)",
            ),
            (
                format!("# type = \"legacy\"\n{address}"),
                11,
                "3 bcrypt 4.1.2 (package not from PyPI)",
            ),
        ] {
            let text = rows(&source);
            assert_eq!(
                whole("poetry.lock", &text),
                [expected, &format!("{line} {rsa}")],
                "{source}"
            );
            let (all, _) = assets("poetry.lock", text.as_bytes());
            assert_eq!(
                all[0].properties.contains_key(PURL),
                expected.ends_with("(PyPI)")
            );
            assert!(!format!("{all:?}").contains("SECRET"));
        }
        // An index for one package says nothing of the next one.
        let text = "[[package]]\nname = \"rsa\"\nversion = \"4.9\"\n[package.source]\ntype = \"legacy\"\nurl = \"https://a.example/simple\"\n[[package]]\nname = \"bcrypt\"\nversion = \"4.1.2\"\n[package.source]\nurl = \"https://a.example/b.whl\"\n[metadata]\nlock-version = \"2.1\"\n";
        assert_eq!(
            whole("poetry.lock", text),
            [
                format!("3 {rsa}"),
                "9 bcrypt 4.1.2 (package not from PyPI)".to_string()
            ]
        );
    }
}
