//! Ignore patterns.
//!
//! A pattern is written the way a `.gitignore` line is, with a smaller set
//! of rules:
//!
//! - `*` matches any run of characters inside one path component, `?` one
//!   character, `[abc]` and `[a-z]` one character of a set, `**` any number
//!   of components.
//! - A pattern without `/` matches a file or folder of that name at any
//!   depth (`*.tmp`, `node_modules`).
//! - A pattern with `/` is matched from the scan root (`build/out`,
//!   `certs/*.pem`). A leading `/` or `./` is allowed and means the same.
//! - A pattern that ends with `/` matches folders only.
//! - A line that is empty or starts with `#` is a comment.
//! - `\` takes the next character literally. It never stands between folders:
//!   [`with_slashes`] finds a pattern that was written like that.
//!
//! There is no negation (`!pattern`): a tool whose job is an inventory
//! should not have rules that are easy to get wrong in the direction of
//! "silently scanned less than intended".

use crate::error::{Error, Result};
use regex::Regex;

#[derive(Debug, Clone)]
struct Rule {
    source: String,
    regex: Regex,
    folders_only: bool,
}

/// A set of ignore patterns.
#[derive(Debug, Clone, Default)]
pub struct IgnoreSet {
    rules: Vec<Rule>,
}

impl IgnoreSet {
    /// An empty set: nothing is ignored.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Whether the set holds no pattern.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The patterns, as written.
    #[must_use]
    pub fn patterns(&self) -> Vec<String> {
        self.rules.iter().map(|r| r.source.clone()).collect()
    }

    /// Add one pattern.
    ///
    /// # Errors
    ///
    /// When the pattern is malformed (an unclosed `[`, a trailing `\`).
    pub fn add(&mut self, pattern: &str) -> Result<()> {
        let trimmed = pattern.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            return Ok(());
        }
        if trimmed.starts_with('!') {
            return Err(Error::Usage(format!(
                "ignore pattern {trimmed:?}: negation is not supported"
            )));
        }
        let (body, folders_only) = match trimmed.strip_suffix('/') {
            Some(b) => (b, true),
            None => (trimmed, false),
        };
        let dotted = body.starts_with("./");
        let body = body.strip_prefix("./").unwrap_or(body);
        let (body, rooted) = match body.strip_prefix('/') {
            Some(b) => (b, true),
            None => (body, dotted || body.contains('/')),
        };
        if body.is_empty() {
            return Err(Error::Usage(format!(
                "ignore pattern {trimmed:?} matches nothing"
            )));
        }
        let mut re = String::from("(?s)^");
        if !rooted {
            re.push_str("(?:.*/)?");
        }
        translate(body, &mut re)
            .map_err(|why| Error::Usage(format!("ignore pattern {trimmed:?}: {why}")))?;
        re.push('$');
        let regex = Regex::new(&re)
            .map_err(|e| Error::Usage(format!("ignore pattern {trimmed:?}: {e}")))?;
        self.rules.push(Rule {
            source: trimmed.to_string(),
            regex,
            folders_only,
        });
        Ok(())
    }

    /// Add every pattern of an ignore file's text. Returns the lines that
    /// could not be used, each with its line number and the reason.
    pub fn add_text(&mut self, text: &str) -> Vec<String> {
        let mut problems = Vec::new();
        for (index, line) in text.lines().enumerate() {
            if let Err(e) = self.add(line) {
                problems.push(format!("line {}: {}", index + 1, e));
            }
        }
        problems
    }

    /// Whether a path is ignored. `rel` is relative to the scan root with
    /// `/` separators and no leading slash.
    #[must_use]
    pub fn is_ignored(&self, rel: &str, is_folder: bool) -> bool {
        self.rules
            .iter()
            .any(|r| (is_folder || !r.folders_only) && r.regex.is_match(rel))
    }
}

/// Append the regular expression for a pattern body.
/// The pattern with `/` between its folders, when it has `\` there as Windows
/// writes a path. Before a letter, a digit, `.` or `_` a `\` has no other use.
/// In a pattern with a set, `[`, it is not looked for.
#[must_use]
pub fn with_slashes(pattern: &str) -> Option<String> {
    let mut chars = pattern.chars();
    let mut is_path = false;
    while let Some(c) = chars.next() {
        if c == '\\' {
            is_path |= chars
                .next()
                .is_some_and(|next| next.is_alphanumeric() || matches!(next, '.' | '_'));
        }
    }
    (is_path && !pattern.contains('[')).then(|| pattern.replace('\\', "/"))
}

fn translate(body: &str, re: &mut String) -> std::result::Result<(), &'static str> {
    let chars: Vec<char> = body.chars().collect();
    let mut i = 0usize;
    while let Some(&c) = chars.get(i) {
        match c {
            '*' => {
                if (i == 0 || chars.get(i - 1) == Some(&'/'))
                    && chars.get(i + 1) == Some(&'*')
                    && matches!(chars.get(i + 2), None | Some('/'))
                {
                    // "**/" matches zero or more whole components; a bare
                    // "**" matches anything.
                    if chars.get(i + 2) == Some(&'/') {
                        re.push_str("(?:.*/)?");
                        i += 3;
                    } else {
                        re.push_str(".*");
                        i += 2;
                    }
                    continue;
                }
                re.push_str("[^/]*");
            }
            '?' => re.push_str("[^/]"),
            '[' => {
                let mut j = i + 1;
                let mut class = String::from("[");
                if chars.get(j) == Some(&'!') || chars.get(j) == Some(&'^') {
                    class.push('^');
                    j += 1;
                }
                let mut closed = false;
                let mut first = true;
                while let Some(&d) = chars.get(j) {
                    if d == ']' && !first {
                        closed = true;
                        break;
                    }
                    match d {
                        '\\' => {
                            j += 1;
                            let escaped = chars.get(j).ok_or("missing escaped character in set")?;
                            if *escaped == '/' {
                                return Err("a character set cannot contain '/'");
                            }
                            class.push_str(&regex::escape(&escaped.to_string()));
                        }
                        '[' | ']' | '^' | '&' | '~' => {
                            class.push('\\');
                            class.push(d);
                        }
                        '/' => return Err("a character set cannot contain '/'"),
                        _ => class.push(d),
                    }
                    first = false;
                    j += 1;
                }
                if !closed {
                    return Err("unclosed '['");
                }
                class.push(']');
                re.push('[');
                re.push_str(&class);
                re.push_str("&&[^/]]");
                i = j;
            }
            '\\' => match chars.get(i + 1) {
                Some(&next) => {
                    re.push_str(&regex::escape(&next.to_string()));
                    i += 1;
                }
                None => return Err("a pattern cannot end with '\\'"),
            },
            other => re.push_str(&regex::escape(&other.to_string())),
        }
        i += 1;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set(patterns: &[&str]) -> IgnoreSet {
        let mut s = IgnoreSet::new();
        for p in patterns {
            s.add(p).unwrap();
        }
        s
    }

    #[test]
    fn dotted_roots_segment_stars_and_escaped_brackets_are_literal_where_required() {
        let rules = set(&["./*.pem", "dir/x**/y", r"/[\]]"]);
        assert!(rules.is_ignored("a.pem", false));
        assert!(!rules.is_ignored("sub/a.pem", false));
        assert!(!rules.is_ignored("dir/xy", false));
        assert!(rules.is_ignored("dir/x/y", false));
        assert!(rules.is_ignored("]", false));
        assert!(!rules.is_ignored("\\", false));
    }

    /// `reg\nginx.conf` is a path as Windows shows it. Here the pattern has
    /// always meant `regnginx.conf`, and that stays: but it is said.
    #[test]
    fn a_backslash_between_folders_is_taken_as_ever_and_said() {
        let mut s = IgnoreSet::new();
        for (pattern, better) in [
            (r"reg\nginx.conf", Some("reg/nginx.conf")),
            (r"C\1", Some("C/1")),
            (r"a\b\c.pem", Some("a/b/c.pem")),
            (r"home\.ssh", Some("home/.ssh")),
            (r"reg\été.conf", Some("reg/été.conf")),
            (r"certs\sub\*.pem", Some("certs/sub/*.pem")),
            (r"a\*b", None),
            (r"\[id\]", None),
            (r"a\ b", None),
            (r"\\", None),
            (r"a\\b", None),
            ("a/b", None),
        ] {
            s.add(pattern).unwrap();
            assert_eq!(with_slashes(pattern).as_deref(), better, "{pattern}");
        }
        assert!(s.is_ignored("regnginx.conf", false));
        assert!(s.is_ignored("a*b", false) && !s.is_ignored("axb", false));
    }

    #[test]
    fn a_name_without_slash_matches_at_any_depth() {
        let s = set(&["*.tmp", "node_modules"]);
        assert!(s.is_ignored("a.tmp", false));
        assert!(s.is_ignored("x/y/a.tmp", false));
        assert!(s.is_ignored("node_modules", true));
        assert!(s.is_ignored("app/node_modules", true));
        assert!(!s.is_ignored("a.tmpx", false));
        assert!(!s.is_ignored("node_modules_old", true));
    }

    #[test]
    fn a_pattern_with_slash_is_matched_from_the_root() {
        let s = set(&["build/out", "/top.pem", "certs/*.pem"]);
        assert!(s.is_ignored("build/out", true));
        assert!(!s.is_ignored("x/build/out", true));
        assert!(s.is_ignored("top.pem", false));
        assert!(!s.is_ignored("sub/top.pem", false));
        assert!(s.is_ignored("certs/a.pem", false));
        assert!(!s.is_ignored("certs/sub/a.pem", false));
    }

    #[test]
    fn a_trailing_slash_matches_folders_only() {
        let s = set(&["vendor/"]);
        assert!(s.is_ignored("vendor", true));
        assert!(!s.is_ignored("vendor", false));
        assert!(s.is_ignored("a/vendor", true));
    }

    #[test]
    fn double_star_spans_components() {
        let s = set(&["**/testdata/**", "docs/**/*.key"]);
        assert!(s.is_ignored("testdata/a", false));
        assert!(s.is_ignored("x/testdata/a/b", false));
        assert!(s.is_ignored("docs/a/b/c.key", false));
        assert!(s.is_ignored("docs/c.key", false));
        assert!(!s.is_ignored("other/c.key", false));
    }

    #[test]
    fn star_does_not_cross_a_slash() {
        let s = set(&["a/*/c"]);
        assert!(s.is_ignored("a/b/c", false));
        assert!(!s.is_ignored("a/b/x/c", false));
    }

    #[test]
    fn sets_and_escapes() {
        let s = set(&["id_[de]*", "pages/\\[id\\]", "file?.pem"]);
        assert!(s.is_ignored("id_dsa", false));
        assert!(s.is_ignored("id_ed25519", false));
        assert!(!s.is_ignored("id_rsa", false));
        assert!(s.is_ignored("pages/[id]", true));
        assert!(!s.is_ignored("pages/i", true));
        assert!(s.is_ignored("file1.pem", false));
        assert!(!s.is_ignored("file12.pem", false));
    }

    #[test]
    fn regex_characters_in_a_pattern_are_literal() {
        let s = set(&["a.b+c(d)"]);
        assert!(s.is_ignored("a.b+c(d)", false));
        assert!(!s.is_ignored("aXb+c(d)", false));
    }

    #[test]
    fn malformed_patterns_are_errors_not_silent_matches() {
        let mut s = IgnoreSet::new();
        assert!(s.add("pages/[id").is_err());
        assert!(s.add("trailing\\").is_err());
        assert!(s.add("!keep.pem").is_err());
        assert!(s.add("/").is_err());
        assert!(s.is_empty());
    }

    #[test]
    fn comments_and_blank_lines_are_skipped() {
        let mut s = IgnoreSet::new();
        let problems = s.add_text("# a comment\n\n*.tmp\n[bad\n");
        assert_eq!(s.patterns(), vec!["*.tmp".to_string()]);
        assert_eq!(problems.len(), 1);
        assert!(problems[0].starts_with("line 4:"));
    }
}
