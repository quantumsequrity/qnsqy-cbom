//! The repository and the commit of a scanned source tree, from the files of
//! git at its top (gitrepository-layout(5)). git itself is not run.
//!
//! `HEAD` names the branch or the commit, `refs/heads/...` or `packed-refs`
//! holds the commit of the branch, and `config` the address of `origin`. No
//! link is followed and nothing outside the scanned folder is read. What was
//! changed and not committed cannot be seen from these files, and the reports
//! say so.

use crate::fsio::is_away;
use std::path::Path;

/// The largest of the small files that is read: `HEAD` and that of a branch.
const LARGEST_REF: u64 = 4 * 1024;
/// The largest `config`.
const LARGEST_CONFIG: u64 = 1024 * 1024;
/// The largest `packed-refs`, which has a line for each tag and branch.
const LARGEST_PACKED: u64 = 32 * 1024 * 1024;
/// The longest address or name of a branch.
const LONGEST: usize = 1024;
/// The deepest name of a branch (`team/part/work`).
const DEEPEST: usize = 32;

/// What the files of git say of a scanned folder.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Repository {
    /// The scanned folder
    pub root: String,
    /// The commit that is checked out, when it is known
    pub commit: Option<String>,
    /// The branch, unless a commit is checked out directly
    pub branch: Option<String>,
    /// The address of `origin`, without a user name, a password and a query
    pub origin: Option<String>,
}

/// What stands beside the commit in every report.
pub const NOT_SEEN: &str = "changes that were not committed are not seen";

impl Repository {
    /// The repository in one line.
    #[must_use]
    pub fn line(&self) -> String {
        let mut out = self
            .origin
            .clone()
            .unwrap_or_else(|| "a git repository without a known address".to_string());
        if let Some(branch) = &self.branch {
            out.push_str(", branch ");
            out.push_str(branch);
        }
        match &self.commit {
            Some(commit) => out.push_str(&format!(", commit {commit}; {NOT_SEEN}")),
            None => out.push_str(", commit not known"),
        }
        out
    }

    /// The address when it is a URL that others can use.
    #[must_use]
    pub fn url(&self) -> Option<&str> {
        self.origin.as_deref().filter(|origin| {
            ["https://", "http://", "ssh://", "git://"]
                .iter()
                .any(|scheme| origin.starts_with(scheme))
        })
    }
}

/// A file below a folder, as text. Every folder on the way has to be a
/// folder, and the file a file: no link is followed.
fn file(top: &Path, parts: &[&str], largest: u64) -> Option<String> {
    let (name, folders) = parts.split_last()?;
    let mut path = top.to_path_buf();
    for folder in folders {
        path.push(folder);
        let facts = std::fs::symlink_metadata(&path).ok()?;
        if !facts.is_dir() || is_away(&facts) {
            return None;
        }
    }
    path.push(name);
    let facts = std::fs::symlink_metadata(&path).ok()?;
    if !facts.is_file() || facts.len() > largest || is_away(&facts) {
        return None;
    }
    let bytes = crate::fsio::read_document(&path, largest).ok()?;
    String::from_utf8(bytes).ok()
}

/// The name of a commit: SHA-1 or SHA-256 in hexadecimal digits.
fn commit(text: &str) -> Option<String> {
    let text = text.trim();
    let good = matches!(text.len(), 40 | 64) && text.bytes().all(|b| b.is_ascii_hexdigit());
    good.then(|| text.to_ascii_lowercase())
}

/// The name of a branch, when it can be one (git-check-ref-format(1)).
fn branch(name: &str) -> Option<&str> {
    let good = !name.is_empty()
        && name.len() <= LONGEST
        && name.split('/').count() <= DEEPEST
        && name
            .split('/')
            .all(|part| !part.is_empty() && !part.starts_with('.') && !part.ends_with(".lock"))
        && !name.contains("..")
        && !name
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "~^:?*[\\".contains(c));
    good.then_some(name)
}

/// The address of `origin` in the text of `config` (git-config(1)). Files
/// that it includes are not read.
fn origin(config: &str) -> Option<String> {
    let mut inside = false;
    for line in config.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            let name = line.trim_start_matches('[').split(']').next().unwrap_or("");
            inside = name
                .split_once(char::is_whitespace)
                .is_some_and(|(section, rest)| {
                    section.eq_ignore_ascii_case("remote") && rest.trim() == "\"origin\""
                });
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        if inside && key.trim().eq_ignore_ascii_case("url") {
            return address(value);
        }
    }
    None
}

/// An address as it may be shown: without user name, password, query and
/// fragment. `None` for what is no address of another computer, and for one
/// with a token among the parts of its path.
pub(crate) fn address(value: &str) -> Option<String> {
    let value = value.trim();
    let value = value
        .strip_prefix('"')
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or(value);
    if value.is_empty()
        || value.len() > LONGEST
        || !value.is_ascii()
        || value
            .chars()
            .any(|c| c.is_control() || c.is_whitespace() || "\\\"'<>`{}|^".contains(c))
    {
        return None;
    }
    let value = value.split(['?', '#']).next()?;
    if value.split('/').any(crate::handed_on::looks_like_a_token) {
        return None;
    }
    if let Some((scheme, rest)) = value.split_once("://") {
        let scheme = scheme.to_ascii_lowercase();
        if !matches!(scheme.as_str(), "https" | "http" | "ssh" | "git") {
            return None;
        }
        let (host, path) = rest.split_once('/').unwrap_or((rest, ""));
        // Everything in front of the last sign is a user name and a
        // password. A second one may stand in the path by a mistake.
        let host = host.rsplit('@').next()?;
        if host.is_empty() || path.contains('@') {
            return None;
        }
        return Some(format!("{scheme}://{host}/{path}"));
    }
    // The short form for ssh: `user@host:path`.
    let (host, path) = value.split_once(':')?;
    let host = host.rsplit('@').next()?;
    let is_host = host.len() > 1
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || ".-_".contains(c));
    (is_host && !path.is_empty() && !path.contains('@')).then(|| format!("{host}:{path}"))
}

/// The commit of a branch in `packed-refs`.
fn packed(text: &str, reference: &str) -> Option<String> {
    text.lines()
        .filter(|line| !line.starts_with(['#', '^']))
        .filter_map(|line| line.split_once(' '))
        .find(|(_, name)| *name == reference)
        .and_then(|(id, _)| commit(id))
}

/// What the files of git at the top of a scanned folder say. `None` when
/// there is no such folder, or when `.git` is a file that points elsewhere.
#[must_use]
pub fn read(root: &Path, label: &str) -> Option<Repository> {
    let git = root.join(".git");
    if !std::fs::symlink_metadata(&git).ok()?.is_dir() {
        return None;
    }
    let head = file(&git, &["HEAD"], LARGEST_REF)?;
    let head = head.trim();
    let mut out = Repository {
        root: label.to_string(),
        ..Repository::default()
    };
    match head.strip_prefix("ref:").map(str::trim) {
        Some(reference) => {
            let name = branch(reference.strip_prefix("refs/heads/")?)?;
            let mut parts = vec!["refs", "heads"];
            parts.extend(name.split('/'));
            out.commit = file(&git, &parts, LARGEST_REF)
                .and_then(|text| commit(&text))
                .or_else(|| {
                    let text = file(&git, &["packed-refs"], LARGEST_PACKED)?;
                    packed(&text, reference)
                });
            out.branch = Some(name.to_string());
        }
        None => out.commit = Some(commit(head)?),
    }
    out.origin = file(&git, &["config"], LARGEST_CONFIG).and_then(|text| origin(&text));
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "0123456789abcdef0123456789abcdef01234567";
    const OTHER: &str = "ffffffffffffffffffffffffffffffffffffffff";

    /// A source tree with these files below `.git`.
    fn tree(files: &[(&str, &str)]) -> tempfile::TempDir {
        let folder = tempfile::tempdir().unwrap();
        for (name, text) in files {
            let path = folder.path().join(".git").join(name);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
        folder
    }

    fn said(files: &[(&str, &str)]) -> Option<Repository> {
        read(tree(files).path(), "project")
    }

    #[test]
    fn the_commit_of_the_branch_is_read_with_the_address() {
        let config =
            "[core]\n\tbare = false\n[remote \"fork\"]\n\turl = https://example.org/no.git\n\
            [remote \"origin\"]\n\turl = https://jo:filler@example.org/team/project.git?x=y\n\
            \tfetch = +refs/heads/*:refs/remotes/origin/*\n";
        let one = said(&[
            ("HEAD", "ref: refs/heads/team/work\n"),
            ("refs/heads/team/work", &format!("{ID}\n")),
            ("config", config),
        ])
        .unwrap();
        assert_eq!(one.commit.as_deref(), Some(ID));
        assert_eq!(one.branch.as_deref(), Some("team/work"));
        assert_eq!(
            one.origin.as_deref(),
            Some("https://example.org/team/project.git")
        );
        assert_eq!(one.url(), one.origin.as_deref());
        assert_eq!(
            one.line(),
            format!(
                "https://example.org/team/project.git, branch team/work, commit {ID}; {NOT_SEEN}"
            )
        );
    }

    #[test]
    fn packed_branches_and_a_commit_without_a_branch_are_read() {
        let list = format!(
            "# pack-refs with: peeled fully-peeled sorted \n{OTHER} refs/heads/mainly\n\
             {ID} refs/heads/main\n{OTHER} refs/tags/v1\n^{OTHER}\n"
        );
        let packed = said(&[("HEAD", "ref: refs/heads/main\n"), ("packed-refs", &list)]).unwrap();
        assert_eq!(packed.commit.as_deref(), Some(ID));
        // The file of the branch is newer than the packed list.
        let both = said(&[
            ("HEAD", "ref: refs/heads/main\n"),
            ("packed-refs", &list),
            ("refs/heads/main", OTHER),
        ])
        .unwrap();
        assert_eq!(both.commit.as_deref(), Some(OTHER));
        let direct = said(&[("HEAD", ID)]).unwrap();
        assert_eq!((direct.commit.as_deref(), direct.branch), (Some(ID), None));
        // A new repository has a branch and no commit.
        let new = said(&[("HEAD", "ref: refs/heads/main\n")]).unwrap();
        assert_eq!(new.commit, None);
        assert!(new.line().ends_with("branch main, commit not known"));
    }

    #[test]
    fn no_user_name_and_no_password_stays_in_an_address() {
        for (value, shown) in [
            (
                "https://example.org/a.git",
                Some("https://example.org/a.git"),
            ),
            (
                "https://jo@example.org/a.git",
                Some("https://example.org/a.git"),
            ),
            (
                "https://jo:p@ss@example.org:8443/a#x",
                Some("https://example.org:8443/a"),
            ),
            ("ssh://git@example.org:22/a", Some("ssh://example.org:22/a")),
            ("git@example.org:team/a.git", Some("example.org:team/a.git")),
            ("\"https://example.org/a\"", Some("https://example.org/a")),
            // A password with a slash in it would stand in the path.
            ("https://jo:fil/ler@example.org/a.git", None),
            ("jo:fil/ler@example.org:a.git", None),
            // A token in the path, beside names that only look long.
            (
                // In two pieces, so that no search for secrets stops at it.
                concat!(
                    "https://example.org/get/gh",
                    "p_0a1b2c3d4e5f60718293a4b5c6d7/a.git"
                ),
                None,
            ),
            ("https://example.org/x7Qk2Lm9Zt4Vb8Rn3Wp6Yc/a.git", None),
            (
                "https://example.org/team-of-2026/Using-TLS-1.3-with-Java17.git",
                Some("https://example.org/team-of-2026/Using-TLS-1.3-with-Java17.git"),
            ),
            (
                "https://example.org/0123456789abcdef0123456789abcdef01234567/a.git",
                Some("https://example.org/0123456789abcdef0123456789abcdef01234567/a.git"),
            ),
            // No address of another computer.
            ("/srv/git/a.git", None),
            ("../a.git", None),
            ("C:\\git\\a", None),
            ("C:/git/a", None),
            ("file:///srv/git/a", None),
            ("ext::sh -c x", None),
            ("https://", None),
            ("", None),
        ] {
            assert_eq!(address(value).as_deref(), shown, "{value}");
        }
    }

    #[test]
    fn what_is_no_repository_says_nothing() {
        assert_eq!(said(&[]), None);
        assert_eq!(said(&[("config", "")]), None);
        for head in [
            "",
            "ref:",
            "ref: refs/heads/",
            "ref: refs/heads/../../config",
            "ref: refs/heads/a/../../x",
            "ref: refs/remotes/origin/main",
            "ref: /etc/passwd",
            "0123",
            "zz23456789abcdef0123456789abcdef01234567",
        ] {
            assert_eq!(said(&[("HEAD", head)]), None, "{head}");
        }
        let long = format!("ref: refs/heads/{}", "a/".repeat(100_000));
        assert_eq!(said(&[("HEAD", &long)]), None);
        // The folder of a second work tree has a file that points elsewhere.
        let folder = tempfile::tempdir().unwrap();
        std::fs::write(folder.path().join(".git"), "gitdir: /srv/x/.git").unwrap();
        assert_eq!(read(folder.path(), "x"), None);
    }

    #[cfg(unix)]
    #[test]
    fn no_link_is_followed() {
        let outside = tree(&[("HEAD", ID)]);
        let folder = tempfile::tempdir().unwrap();
        std::os::unix::fs::symlink(outside.path().join(".git"), folder.path().join(".git"))
            .unwrap();
        assert_eq!(read(folder.path(), "x"), None);
        let inside = tree(&[("HEAD", "ref: refs/heads/main\n")]);
        let secret = outside.path().join("id");
        std::fs::write(&secret, ID).unwrap();
        std::fs::create_dir_all(inside.path().join(".git/refs/heads")).unwrap();
        std::os::unix::fs::symlink(&secret, inside.path().join(".git/refs/heads/main")).unwrap();
        assert_eq!(read(inside.path(), "x").unwrap().commit, None);
    }
}
