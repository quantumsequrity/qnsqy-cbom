//! What a document is about, and who made it.
//!
//! Two kinds of facts stand here. The name, the version and the producer of
//! what was scanned, and the author of the document, are known to the person
//! who runs the tool and to nobody else: they are written when they are given
//! and are never guessed. The operating system and the state of a source tree
//! are read from the files that say so ([`system`], [`repository`]).

pub mod repository;
pub mod system;

use crate::error::{Error, Result};
use crate::model::{AssetKind, Inventory, ScanFacts};
use crate::plan::{self, Change};
use crate::readers::program;

/// The longest name or version. CycloneDX allows a version of 1024
/// characters (`component.version`).
const LONGEST: usize = 1024;

/// What the user says of the scanned thing and of the document.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct About {
    /// The name of what was scanned
    pub name: Option<String>,
    /// Its version
    pub version: Option<String>,
    /// The organisation that makes it
    pub producer: Option<Author>,
    /// The people who made the document
    pub authors: Vec<Author>,
    /// The organisation that made the document
    pub organization: Option<Author>,
}

/// A person or an organisation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Author {
    /// The name
    pub name: String,
    /// The mail address
    pub email: Option<String>,
}

/// A text from the command line that goes into the document as it is.
fn text(option: &str, value: &str) -> Result<String> {
    let value = value.trim();
    if value.is_empty() {
        return Err(Error::Usage(format!("{option} is empty")));
    }
    if value.chars().count() > LONGEST {
        return Err(Error::Usage(format!(
            "{option} is longer than {LONGEST} characters"
        )));
    }
    if value.chars().any(char::is_control) {
        return Err(Error::Usage(format!(
            "{option} holds a line break or another control character"
        )));
    }
    Ok(value.to_string())
}

impl Author {
    /// A person or an organisation given as `Name` or as `Name <address>`.
    fn parse(option: &str, value: &str) -> Result<Self> {
        let value = text(option, value)?;
        let Some((name, rest)) = value.split_once('<') else {
            return Ok(Self {
                name: value,
                email: None,
            });
        };
        let address = rest.strip_suffix('>').map(str::trim).filter(|address| {
            address.split_once('@').is_some_and(|(user, host)| {
                !user.is_empty()
                    && !host.is_empty()
                    && !host.contains('@')
                    && !address.contains(|c: char| c.is_whitespace() || "<>()\"".contains(c))
            })
        });
        let Some(address) = address else {
            return Err(Error::Usage(format!(
                "{option} {value:?} is not of the form \"Name <address>\""
            )));
        };
        Ok(Self {
            name: text(option, name)?,
            email: Some(address.to_string()),
        })
    }
}

impl About {
    /// What was given on the command line.
    ///
    /// # Errors
    ///
    /// When a value is empty, too long or holds a control character, and when
    /// an author or an organisation is not of the form `Name` or `Name
    /// <address>`.
    pub fn given(
        name: Option<&str>,
        version: Option<&str>,
        producer: Option<&str>,
        authors: &[String],
        organization: Option<&str>,
    ) -> Result<Self> {
        let one =
            |option: &str, value: Option<&str>| value.map(|value| text(option, value)).transpose();
        let party = |option: &str, value: Option<&str>| {
            value.map(|value| Author::parse(option, value)).transpose()
        };
        Ok(Self {
            name: one("--target-name", name)?,
            version: one("--target-version", version)?,
            producer: party("--target-producer", producer)?,
            authors: authors
                .iter()
                .map(|author| Author::parse("--author", author))
                .collect::<Result<_>>()?,
            organization: party("--author-organization", organization)?,
        })
    }

    /// Whether nothing was given.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// The name, the version and the producer in one line, when a name or a
    /// producer was given.
    #[must_use]
    pub fn line(&self) -> Option<String> {
        let mut out = self.name.clone().unwrap_or_default();
        if let Some(version) = &self.version {
            if out.is_empty() {
                out.push_str("version");
            }
            out.push(' ');
            out.push_str(version);
        }
        if let Some(producer) = &self.producer {
            if !out.is_empty() {
                out.push_str(", ");
            }
            out.push_str("made by ");
            out.push_str(&producer.name);
        }
        (!out.is_empty()).then_some(out)
    }
}

/// What every report says of the scanned thing: a word for each line, and its
/// text.
#[must_use]
pub fn lines(scan: &ScanFacts) -> Vec<(&'static str, String)> {
    let mut out: Vec<(&'static str, String)> = Vec::new();
    out.extend(scan.about.line().map(|line| ("About", line)));
    for system in &scan.systems {
        let mut line = system.name.clone();
        if let Some(version) = &system.version {
            line.push(' ');
            line.push_str(version);
        }
        out.push(("Operating system", line));
    }
    for repository in &scan.repositories {
        out.push(("Repository", repository.line()));
    }
    out
}

/// The stages of a life cycle that the facts of a scan come from, by what was
/// read: code from the time before a build, programs and images from the time
/// after it, settings and the running system from operation, captures and the
/// results of scanners from the discovery of a network. The words are those
/// of CycloneDX (`metadata.lifecycles`). Files that belong to no stage by
/// themselves, such as a key, give none.
#[must_use]
pub fn phases(inv: &Inventory) -> Vec<&'static str> {
    let scan = &inv.scan;
    let any = |wanted: &dyn Fn(&crate::model::Asset) -> bool| inv.assets().any(wanted);
    let mut out = Vec::new();
    if scan.code_files > 0 || scan.package_files > 0 {
        out.push("pre-build");
    }
    if scan.program_files > 0
        || scan.images > 0
        || !scan.programs_not_read.is_empty()
        || any(&program::is_from_program)
    {
        out.push("post-build");
    }
    if scan.options.contains_key("running")
        || any(&|asset| {
            matches!(asset.kind, AssetKind::Protocol(_))
                && plan::change_of(asset) == Change::Setting
        })
    {
        out.push("operations");
    }
    if any(&plan::is_observed) {
        out.push("discovery");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn given(name: &str, authors: &[&str]) -> Result<About> {
        let authors: Vec<String> = authors.iter().map(|a| (*a).to_string()).collect();
        About::given(Some(name), Some("2.1"), Some("Example Ltd"), &authors, None)
    }

    #[test]
    fn what_is_given_is_kept_as_it_is() {
        let about = given(
            " Payments ",
            &["Jo Example <jo@example.org>", "Sam O'Neil (security)"],
        )
        .unwrap();
        assert_eq!(about.name.as_deref(), Some("Payments"));
        assert_eq!(about.authors[0].name, "Jo Example");
        assert_eq!(about.authors[0].email.as_deref(), Some("jo@example.org"));
        assert_eq!(about.authors[1].name, "Sam O'Neil (security)");
        assert_eq!(about.authors[1].email, None);
        assert_eq!(
            about.line().as_deref(),
            Some("Payments 2.1, made by Example Ltd")
        );
        assert!(About::default().is_empty());
        assert_eq!(About::default().line(), None);
    }

    #[test]
    fn the_address_of_an_organisation_is_no_part_of_its_name() {
        let of = |text: &str| About::given(None, None, Some(text), &[], Some(text));
        let about = of("Example Org <security@example.org>").unwrap();
        for party in [about.producer.clone(), about.organization.clone()] {
            let party = party.unwrap();
            assert_eq!(party.name, "Example Org");
            assert_eq!(party.email.as_deref(), Some("security@example.org"));
        }
        assert_eq!(about.line().as_deref(), Some("made by Example Org"));
        assert_eq!(of("Example Org").unwrap().organization.unwrap().email, None);
        assert!(of("Example Org <security>").is_err());
        assert!(of("<security@example.org>").is_err());
    }

    #[test]
    fn what_cannot_stand_in_a_document_is_refused() {
        for name in ["", "  ", "two\nlines", "bell\u{7}"] {
            assert!(given(name, &[]).is_err(), "{name:?}");
        }
        assert!(given(&"x".repeat(1025), &[]).is_err());
        assert!(given(&"\u{fc}".repeat(1024), &[]).is_ok());
        for author in [
            "",
            "<jo@example.org>",
            "Jo <jo>",
            "Jo <jo@example.org",
            "Jo <@example.org>",
            "Jo <jo@>",
            "Jo <a@b@c>",
            "Jo <jo @example.org>",
        ] {
            assert!(given("x", &[author]).is_err(), "{author:?}");
        }
    }
}
