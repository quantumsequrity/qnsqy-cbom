//! `go.mod` and `vendor/modules.txt`.
//!
//! The form: <https://go.dev/ref/mod#go-mod-file>, read on 22 December 2026.
//! The version that a `go.mod` requires is the least one that is taken, and
//! since Go 1.17 the file of a program lists every module that is built into
//! it: `go build` refuses to work with a file that is not so. An older file
//! may lack modules that others ask for.
//!
//! What the reference leaves open stands in the source of Go 1.26, in the
//! folder `cmd/go/internal`: of two rules that replace a module, the one for
//! its version counts before the one for all versions, wherever they stand
//! (`replacement` in `modload/modfile.go`); of a module that is required twice
//! the higher version counts (`newRequirements` in `modload/buildlist.go`);
//! and at the end of `modules.txt` stand the rules that had no effect
//! (`runVendor` in `modcmd/vendor.go`).

use super::{settled, version, How, Parts, Version, MOST_PARTS};
use crate::knowledge::packages::{library, Registry::Go};
use std::cmp::Ordering;
use std::collections::{HashMap, HashSet};

/// What a line names: a path and what stands behind it.
fn two(text: &str) -> Option<(&str, &str)> {
    let mut words = text.split_ascii_whitespace();
    let path = words.next()?.trim_matches(['"', '`']);
    Some((path, words.next().unwrap_or("").trim_matches(['"', '`'])))
}

/// What stands in for a module.
#[derive(Debug, Clone, PartialEq, Eq)]
enum By {
    /// The same module in this version
    Version(String),
    /// Another module, or a folder
    Another,
    /// Two rules say two things: Go refuses to work with such a file
    Conflict,
}

/// What stands on the right side of a rule.
fn by(path: &str, new: &str) -> Option<By> {
    let (other, version) = two(new)?;
    Some(if other == path {
        By::Version(version.to_string())
    } else {
        By::Another
    })
}

/// `go.mod`.
pub(super) fn module(text: &str, parts: &mut Parts) -> bool {
    let mut block = String::new();
    let mut good = false;
    let mut line = 0u32;
    // By the path and the version that is replaced, which is empty in a rule
    // for all versions.
    let mut replaced: HashMap<(String, String), By> = HashMap::new();
    let mut excluded: HashSet<(String, String)> = HashSet::new();
    let mut required: Vec<(String, String, u32)> = Vec::new();
    for row in text.lines() {
        line = line.saturating_add(1);
        let row = row.split("//").next().unwrap_or(row).trim();
        if row.is_empty() {
            continue;
        }
        if !block.is_empty() && row == ")" {
            block.clear();
            continue;
        }
        let (order, rest) = if block.is_empty() {
            let (order, rest) = row.split_once([' ', '\t', '(']).unwrap_or((row, ""));
            if row.ends_with('(') {
                block = order.to_string();
                continue;
            }
            (order, rest)
        } else {
            (block.as_str(), row)
        };
        if order == "module" {
            good = true;
            continue;
        }
        let (old, new) = rest.split_once("=>").unwrap_or((rest, ""));
        // Only what may be one of the table is kept.
        let Some((path, found)) = two(old).filter(|(path, _)| library(Go, path).is_some()) else {
            continue;
        };
        if replaced.len() + excluded.len() + required.len() >= MOST_PARTS {
            parts.more = true;
            break;
        }
        let of = (path.to_string(), found.to_string());
        match order {
            "require" => required.push((of.0, of.1, line)),
            "exclude" => {
                excluded.insert(of);
            }
            "replace" => {
                let Some(by) = by(path, new) else { continue };
                replaced
                    .entry(of)
                    .and_modify(|before| {
                        if *before != by {
                            *before = By::Conflict;
                        }
                    })
                    .or_insert(by);
            }
            _ => {}
        }
    }
    for (path, found, line) in highest(required, &excluded) {
        let Some(found) = found else {
            parts.add(Go, &path, Version::Open, line, How::Wanted);
            continue;
        };
        let of_this = replaced.get(&(path.clone(), found.clone()));
        let by = of_this.or_else(|| replaced.get(&(path.clone(), String::new())));
        match by {
            None => parts.add(Go, &path, settled(&found), line, How::Locked),
            Some(By::Version(by)) => parts.add(Go, &path, settled(by), line, How::Locked),
            Some(By::Conflict) => parts.add(Go, &path, Version::Open, line, How::Wanted),
            Some(By::Another) => {
                parts.take(Go, &path, Version::Open, line, How::Wanted, true);
            }
        }
    }
    // A list in brackets that does not end was cut off.
    good && block.is_empty()
}

/// Each module that is required once, in the version that counts, and without
/// one where every version that is required is excluded: Go passes over those.
fn highest(
    required: Vec<(String, String, u32)>,
    excluded: &HashSet<(String, String)>,
) -> Vec<(String, Option<String>, u32)> {
    let mut out: Vec<(String, Option<String>, u32)> = Vec::new();
    let mut places: HashMap<String, usize> = HashMap::new();
    for (path, found, line) in required {
        let of = (path, found);
        let is_excluded = excluded.contains(&of);
        let (path, found) = of;
        let found = (!is_excluded).then_some(found);
        let before = places.get(&path).and_then(|at| out.get_mut(*at));
        match (before, &found) {
            (None, _) => {
                places.insert(path.clone(), out.len());
                out.push((path, found, line));
            }
            (Some(before), Some(new)) => {
                let is_higher = |old: &String| order(new, old) == Ordering::Greater;
                if before.1.as_ref().is_none_or(is_higher) {
                    *before = (path, found, line);
                }
            }
            (Some(_), None) => {}
        }
    }
    out
}

/// Which of two versions of a module is the higher one, by the rules of
/// Semantic Versioning 2.0.0, section 11, that Go follows: a version with
/// words behind a dash comes before the one without them, and numbers among
/// these words come before the others.
fn order(one: &str, other: &str) -> Ordering {
    let parted = |text: &str| -> (Vec<u64>, Vec<String>) {
        let text = text.trim_start_matches('v');
        let text = text.split('+').next().unwrap_or(text);
        let (numbers, words) = text.split_once('-').unwrap_or((text, ""));
        let numbers = numbers.split('.').take(3);
        let words = words.split('.').take(16).filter(|word| !word.is_empty());
        (
            numbers.map(|n| n.parse().unwrap_or(0)).collect(),
            words.map(str::to_string).collect(),
        )
    };
    let ((numbers, words), (others, other_words)) = (parted(one), parted(other));
    let of_words = |a: &String, b: &String| match (a.parse::<u64>(), b.parse::<u64>()) {
        (Ok(a), Ok(b)) => a.cmp(&b),
        (Ok(_), Err(_)) => Ordering::Less,
        (Err(_), Ok(_)) => Ordering::Greater,
        (Err(_), Err(_)) => a.cmp(b),
    };
    numbers
        .cmp(&others)
        .then_with(|| words.is_empty().cmp(&other_words.is_empty()))
        .then_with(|| {
            let pairs = words.iter().zip(&other_words);
            pairs
                .map(|(a, b)| of_words(a, b))
                .find(|order| order.is_ne())
                .unwrap_or(words.len().cmp(&other_words.len()))
        })
}

/// `vendor/modules.txt`: `# path version` for each module that is copied into
/// the project, and below it whether the project asks for it and its packages.
/// The rules without an effect stand at the end, with nothing below them.
pub(super) fn vendored(text: &str, parts: &mut Parts) -> bool {
    // A rule waits until something stands below it.
    let mut rule: Option<(&str, By, u32)> = None;
    for (line, row) in (1u32..).zip(text.lines()) {
        let Some(stated) = row.strip_prefix("# ") else {
            if row.trim().is_empty() {
                continue;
            }
            match rule.take() {
                Some((path, By::Version(by), line)) => {
                    parts.add(Go, path, settled(&by), line, How::Locked);
                }
                Some((path, _, line)) => {
                    parts.take(Go, path, Version::Open, line, How::Locked, true);
                }
                None => {}
            }
            continue;
        };
        let (old, new) = stated
            .split_once("=>")
            .map_or((stated, None), |(old, new)| (old, Some(new)));
        let Some((path, found)) = two(old) else {
            continue;
        };
        rule = new.and_then(|new| by(path, new)).map(|by| (path, by, line));
        if new.is_none() && version(found).is_some() {
            parts.add(Go, path, settled(found), line, How::Locked);
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::order;
    use crate::readers::packages::tests::{found, whole};
    use std::cmp::Ordering;

    const CRYPTO: &str = "golang.org/x/crypto";
    const REPLACED: &str = "(Go module, another one stands in for it, version not settled)";
    const OPEN: &str = "(Go module, version not settled)";

    fn of_module(rest: &str) -> Vec<String> {
        whole("go.mod", &format!("module a\ngo 1.22\n{rest}"))
    }

    #[test]
    fn a_rule_for_one_version_counts_for_that_one_only() {
        let require = "require golang.org/x/crypto v0.17.0\n";
        let of_this = "replace golang.org/x/crypto v0.17.0 => golang.org/x/crypto v0.31.0\n";
        let of_another = "replace golang.org/x/crypto v0.18.0 => ../other\n";
        let of_all = "replace golang.org/x/crypto => example.org/crypto v1.0.0\n";
        let here = |line: u32, rest: &str| [format!("{line} {CRYPTO} {rest}")];
        for (rules, line, rest) in [
            ([require, of_this, of_another, ""], 3, "v0.31.0"),
            ([require, of_another, of_this, ""], 3, "v0.31.0"),
            ([of_another, of_this, require, ""], 5, "v0.31.0"),
            ([require, of_another, "", ""], 3, "v0.17.0"),
            // The one for this version counts before the one for all.
            ([require, of_this, of_all, of_another], 3, "v0.31.0"),
            ([require, of_all, of_another, of_this], 3, "v0.31.0"),
            ([require, of_another, of_all, ""], 3, REPLACED),
            // The same rule twice, and two that say two things.
            ([require, of_this, of_this, ""], 3, "v0.31.0"),
        ] {
            assert_eq!(of_module(&rules.concat()), here(line, rest), "{rules:?}");
        }
        let two = format!("{require}{of_this}{}", of_this.replace("0.31", "0.30"));
        assert_eq!(of_module(&two), here(3, OPEN));
        // In brackets, with quotes and a comment behind it.
        let block = "require(\n\t\"golang.org/x/crypto\" v0.17.0 // indirect\n)\nreplace (\n\tgolang.org/x/crypto => ../a // for all\n\t`golang.org/x/crypto` v0.17.0 => golang.org/x/crypto v0.31.0\n\t// golang.org/x/crypto v0.17.0 => ../b\n)\n";
        assert_eq!(of_module(block), here(4, "v0.31.0"));
    }

    #[test]
    fn a_version_that_is_excluded_or_not_the_highest_is_not_the_one_in_use() {
        let of = |versions: &[&str], more: &str| {
            let rows = versions.iter().map(|v| format!("\t{CRYPTO} {v}\n"));
            of_module(&format!("require (\n{})\n{more}", rows.collect::<String>()))
        };
        let exclude = "exclude golang.org/x/crypto v0.31.0\n";
        for (versions, more, line, rest) in [
            (&["v0.31.0"][..], exclude, 4, OPEN),
            (
                &["v0.31.0"],
                "exclude golang.org/x/crypto v0.30.0\n",
                4,
                "v0.31.0",
            ),
            (
                &["v0.31.0"],
                "// exclude golang.org/x/crypto v0.31.0\n",
                4,
                "v0.31.0",
            ),
            (&["v0.17.0", "v0.31.0"], "", 5, "v0.31.0"),
            (&["v0.31.0", "v0.17.0"], "", 4, "v0.31.0"),
            (&["v0.31.0", "v0.17.0"], exclude, 5, "v0.17.0"),
            (&["v0.31.0-rc.2", "v0.31.0-rc.10"], "", 5, "v0.31.0-rc.10"),
        ] {
            let expected = [format!("{line} {CRYPTO} {rest}")];
            assert_eq!(of(versions, more), expected, "{versions:?} {more}");
        }
        // Another main version has a path of its own: both are in use.
        let jwt = "require github.com/golang-jwt/jwt/v4 v4.5.0\nrequire github.com/golang-jwt/jwt/v5 v5.2.1\n";
        assert_eq!(
            of_module(jwt),
            [
                "3 github.com/golang-jwt/jwt v4.5.0",
                "4 github.com/golang-jwt/jwt v5.2.1"
            ]
        );
    }

    #[test]
    fn versions_have_the_order_of_semantic_versioning() {
        // The first of them is the example of the specification.
        for rising in [
            &[
                "v1.0.0-alpha",
                "v1.0.0-alpha.1",
                "v1.0.0-alpha.beta",
                "v1.0.0-beta",
                "v1.0.0-beta.2",
                "v1.0.0-beta.11",
                "v1.0.0-rc.1",
                "v1.0.0",
            ][..],
            &[
                "v0.0.0-20190308221718-c2843e01d9a2",
                "v0.0.0-20210921155107-089bfa567519",
                "v0.9.9",
                "v0.10.0",
                "v2.0.0+incompatible",
                "v2.0.1",
            ],
        ] {
            for (at, low) in rising.iter().enumerate() {
                assert_eq!(order(low, low), Ordering::Equal);
                for high in &rising[at + 1..] {
                    assert_eq!(order(low, high), Ordering::Less, "{low} {high}");
                    assert_eq!(order(high, low), Ordering::Greater, "{low} {high}");
                }
            }
        }
    }

    #[test]
    fn a_list_of_modules_that_was_cut_off_is_said_to_be_read_in_part() {
        let text = "module a\nrequire (\n\tgolang.org/x/crypto v0.31.0\n)\nreplace (\n\tgolang.org/x/crypto => ../a\n)\n";
        let rows: Vec<&str> = text.split_inclusive('\n').collect();
        for end in 1..=rows.len() {
            let (list, is_whole) = found("go.mod", &rows[..end].concat());
            // Inside the brackets of `require` and of `replace`.
            assert_eq!(is_whole, !matches!(end, 2 | 3 | 5 | 6), "{end}");
            let rest = match end {
                0..3 => None,
                3..6 => Some("v0.31.0"),
                _ => Some(REPLACED),
            };
            let expected: Vec<String> = rest
                .map(|rest| format!("3 {CRYPTO} {rest}"))
                .into_iter()
                .collect();
            assert_eq!(list, expected, "{end}");
        }
    }

    #[test]
    fn a_rule_without_an_effect_names_no_module_in_a_copy() {
        // As `go mod vendor` writes it, with the rules that it did not need.
        let text = "# filippo.io/age v1.1.1 => ../age\n## explicit\nfilippo.io/age\n\
            # github.com/cloudflare/circl v1.3.7 => github.com/cloudflare/circl v1.5.0\n## explicit; go 1.21\ngithub.com/cloudflare/circl/hpke\n\
            # github.com/ProtonMail/go-crypto v1.0.0\n## go 1.17\n\
            # filippo.io/age => ../age\n# golang.org/x/crypto v0.17.0 => golang.org/x/crypto v0.31.0\n";
        assert_eq!(
            whole("vendor/modules.txt", text),
            [
                format!("1 filippo.io/age {REPLACED}"),
                "4 github.com/cloudflare/circl v1.5.0".to_string(),
                "7 github.com/ProtonMail/go-crypto v1.0.0".to_string(),
            ]
        );
        // Before Go 1.14 only the packages stood below a module.
        let older = "# golang.org/x/crypto v0.0.0-20190308221718-c2843e01d9a2 => golang.org/x/crypto v0.1.0\ngolang.org/x/crypto/ssh\n# filippo.io/age v1.0.0\nfilippo.io/age\n";
        assert_eq!(
            whole("a/vendor/modules.txt", older),
            [
                format!("1 {CRYPTO} v0.1.0"),
                "3 filippo.io/age v1.0.0".to_string()
            ]
        );
    }
}
