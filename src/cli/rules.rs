//! The `rules` command: what the tool reads.

use super::{out, wants_json, FormatArgs};
use crate::assess::policy::{Policy, BUILT_IN};
use crate::assess::rules::RULES;
use crate::error::{exit, Result};
use crate::output::json_bytes;
use crate::readers::READERS;
use serde_json::{json, Value};

/// The same as JSON, for other programs.
fn as_json() -> Result<Value> {
    let mut policies = Vec::new();
    for policy in BUILT_IN.iter().filter_map(|name| Policy::built_in(name)) {
        let policy = policy?;
        policies.push(json!({
            "id": policy.id,
            "title": policy.title,
            "source": policy.source,
            "note": policy.note,
        }));
    }
    let readers: Vec<Value> = READERS
        .iter()
        .map(|reader| json!({ "id": reader.id, "reads": reader.about }))
        .collect();
    let rules: Vec<Value> = RULES
        .iter()
        .map(|rule| json!({ "id": rule.id, "title": rule.title }))
        .collect();
    let families: Vec<&str> = crate::model::Family::ALL.iter().map(|f| f.id()).collect();
    let document = json!({
        "format": "qnsqy-cbom-rules",
        "formatVersion": 1,
        "tool": { "name": crate::TOOL_NAME, "version": crate::TOOL_VERSION },
        "readers": readers,
        "rules": rules,
        "policies": policies,
        "algorithmFamilies": families,
    });
    #[cfg(test)]
    crate::output::names::check_fields("rules", &document);
    Ok(document)
}

/// Run `rules`.
pub fn run(args: &FormatArgs) -> Result<u8> {
    if wants_json(args.format.as_deref(), "the list of rules")? {
        out(&String::from_utf8_lossy(&json_bytes(&as_json()?)?));
        return Ok(exit::OK);
    }
    let mut text = String::from("Readers (what is looked for in every file)\n");
    for reader in READERS {
        text.push_str(&format!("\n  {}\n    {}\n", reader.id, reader.about));
    }
    text.push_str(
        "\nEvery asset states how it is known: read (parsed from the file), family-only (the \
         file names the family, not the size or curve), assumed (not read), mentioned (a name \
         in text), reported (stated by a CBOM that another tool wrote; see the assess command).\n",
    );
    text.push_str("\nRules (what a finding can say)\n\n");
    for rule in RULES {
        text.push_str(&format!("  {:<46} {}\n", rule.id, rule.title));
    }
    text.push_str("\nBuilt-in policies (scan --policy NAME)\n\n");
    for name in BUILT_IN {
        if let Some(policy) = Policy::built_in(name) {
            let policy = policy?;
            text.push_str(&format!(
                "  {:<46} {}\n      {}\n      {}\n",
                policy.id,
                policy.title,
                policy.source,
                policy.note.as_deref().unwrap_or_default()
            ));
        }
    }
    text.push_str(
        "\nA policy of one's own is a JSON file with the same members as policies/cnsa-2.0.json. \
         Its algorithm families are:\n  ",
    );
    let families: Vec<&str> = crate::model::Family::ALL.iter().map(|f| f.id()).collect();
    text.push_str(&families.join(" "));
    text.push('\n');
    out(&text);
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fields are held against the schema where the document is made.
    #[test]
    fn the_json_names_every_reader_rule_and_policy() {
        let document = as_json().unwrap();
        let names = |list: &str| -> Vec<String> {
            let entries = document[list].as_array().unwrap().iter();
            entries
                .map(|entry| entry["id"].as_str().unwrap().to_string())
                .collect()
        };
        let readers: Vec<&str> = READERS.iter().map(|reader| reader.id).collect();
        assert_eq!(names("readers"), readers);
        let rules: Vec<&str> = RULES.iter().map(|rule| rule.id).collect();
        assert_eq!(names("rules"), rules);
        assert_eq!(names("policies"), BUILT_IN);
    }
}
