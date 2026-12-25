//! The table of things that were seen in more than one kind of place, for the
//! reports and for the plan. What it says comes from `crate::seen`.

use super::html::esc;
use super::tables::markdown_text;
use crate::error::terminal;
use crate::seen::{words, Seen, Thing, NOTE};
use serde_json::{json, Value};
use std::fmt::Write as _;

/// The heading of the table.
pub(crate) const HEADING: &str = "Where the same thing was seen";
/// Where a report of a scan sends the reader for the rest.
pub(crate) const IN_THE_CBOM: &str = "Every asset in the CBOM lists the kinds of its places.";

/// What stands for the things that a table leaves out.
fn more(seen: &Seen, shown: usize, whole: &str) -> Option<String> {
    let left = seen.things.len().checked_sub(shown).filter(|n| *n > 0)?;
    Some(format!("{left} more are not shown here. {whole}"))
}

/// The table for a terminal, or nothing where no thing has one.
pub(crate) fn text(out: &mut String, seen: &Seen, most: usize, whole: &str) {
    if seen.things.is_empty() {
        return;
    }
    let _ = writeln!(out, "\n{HEADING} ({})", seen.things.len());
    for thing in seen.things.iter().take(most) {
        let _ = writeln!(out, "  {}, {}", terminal(&thing.name), thing.kind);
        let _ = writeln!(out, "      in: {}", words(&thing.seen));
        for sentence in &thing.follows {
            let _ = writeln!(out, "      {}", terminal(sentence));
        }
    }
    if let Some(more) = more(seen, most, whole) {
        let _ = writeln!(out, "  ... {more}");
    }
    let _ = writeln!(out, "  {NOTE}");
}

/// The table in Markdown.
pub(crate) fn markdown(out: &mut String, seen: &Seen, most: usize, whole: &str) {
    if seen.things.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "\n## {HEADING} ({})\n\n| What | Kind | Seen in | What follows |\n|---|---|---|---|",
        seen.things.len()
    );
    for thing in seen.things.iter().take(most) {
        let _ = writeln!(
            out,
            "| {} | {} | {} | {} |",
            markdown_text(&thing.name),
            thing.kind,
            words(&thing.seen),
            markdown_text(&thing.follows.join(" "))
        );
    }
    if let Some(more) = more(seen, most, whole) {
        let _ = writeln!(out, "\n{more}");
    }
    let _ = writeln!(out, "\n{NOTE}");
}

/// The table in HTML.
pub(crate) fn html(out: &mut String, seen: &Seen, most: usize, whole: &str) {
    if seen.things.is_empty() {
        return;
    }
    let _ = writeln!(
        out,
        "<h2>{HEADING} ({})</h2>\n<table>\n<tr><th>What</th><th>Seen in</th><th>What follows</th></tr>",
        seen.things.len()
    );
    for thing in seen.things.iter().take(most) {
        let _ = writeln!(
            out,
            "<tr><td>{}<div class=\"src\">{}</div></td><td>{}</td><td>{}</td></tr>",
            esc(&thing.name),
            thing.kind,
            words(&thing.seen),
            esc(&thing.follows.join(" "))
        );
    }
    out.push_str("</table>\n");
    if let Some(more) = more(seen, most, whole) {
        let _ = writeln!(out, "<p class=\"note\">{}</p>", esc(&more));
    }
    let _ = writeln!(out, "<p class=\"note\">{NOTE}</p>");
}

/// One thing for programs.
pub(crate) fn json(thing: &Thing) -> Value {
    json!({
        "kind": thing.kind,
        "name": thing.name,
        "severity": thing.severity.map(crate::model::Severity::as_str),
        "seenIn": thing.seen.iter().map(|kind| kind.id()).collect::<Vec<_>>(),
        "follows": thing.follows,
        "assets": thing.entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Inventory;

    /// An inventory whose names are what a hostile file tree would give.
    fn hostile() -> Seen {
        let entry = |id: &str, seen: &str| {
            let mut asset = crate::model::Asset::algorithm(
                crate::model::AlgorithmSpec::new(crate::model::Family::Rsa).bits(1024),
                crate::model::Basis::Read,
                crate::model::Occurrence::at("a"),
            )
            .with(crate::seen::SEEN_IN, seen);
            asset.bom_ref = id.to_string();
            asset.name = "<b>a</b> | x\nb\u{1b}[31m".to_string();
            asset
        };
        let mut inv = Inventory::new(10);
        inv.insert(entry("crypto/algorithm/rsa-1024", "settings"));
        inv.insert(entry("crypto/code/rsa-1024", "program-code"));
        inv.finish();
        crate::seen::seen(&inv)
    }

    #[test]
    fn a_name_from_a_file_puts_nothing_into_any_form() {
        let seen = hostile();
        assert_eq!(seen.things.len(), 1);
        let mut out = String::new();
        text(&mut out, &seen, 5, "");
        assert!(!out.contains('\u{1b}') && !out.contains("x\nb"), "{out}");
        assert!(out.contains("in: program code, settings"), "{out}");
        let mut out = String::new();
        markdown(&mut out, &seen, 5, "");
        assert!(out.contains(r"\<b\>a\</b\> \| x b"), "{out}");
        let mut out = String::new();
        html(&mut out, &seen, 5, "");
        assert!(out.contains("&lt;b&gt;a&lt;/b&gt;"), "{out}");
        assert!(!out.contains("<b>a"), "{out}");
    }

    #[test]
    fn what_a_table_leaves_out_is_counted() {
        let mut seen = hostile();
        let one = seen.things[0].clone();
        seen.things = vec![one; 7];
        for write in [text, markdown, html] {
            let mut out = String::new();
            write(&mut out, &seen, 5, "They are in the other forms.");
            assert!(
                out.contains("2 more are not shown here. They are in the other forms."),
                "{out}"
            );
        }
    }

    #[test]
    fn nothing_is_written_where_nothing_has_two_places() {
        for write in [text, markdown, html] {
            let mut out = String::new();
            write(&mut out, &Seen::default(), 5, "");
            assert_eq!(out, "");
        }
    }
}
