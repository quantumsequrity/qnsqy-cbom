//! The plan as a page: in Markdown for a repository or a ticket, and in HTML
//! for a reader who does not open a terminal. Both say what the text says.
//!
//! The HTML is one file with its style inside it. It has no script and loads
//! nothing, like the report of a scan (`crate::output::html`).

use super::output::{
    coverage_words, impact_lines, lines, plural, scenario_words, stages, HOW_LONG, IN_THE_JSON,
    LAST_WORDS, MAX_STEPS, NO_STEP, WHAT_RESTS,
};
use super::Plan;
use crate::output::html::{esc, STYLE};
use crate::output::seen as table;
use crate::output::tables::markdown_text;
use std::fmt::Write as _;

/// The most things in the table of where they were seen.
const MAX_THINGS: usize = 200;

/// What a label of the text means, for a page that has the room to say it.
fn label_words(label: &str) -> &str {
    match label {
        "at" => "Where",
        "seen" => "Seen in",
        "why" => "Why",
        "how" => "How",
        "to" => "Move to",
        "with" => "What else is touched",
        "after" => "After",
        "state" => "Can it be done now",
        other => other,
    }
}

/// What stands for the steps that a stage has beyond the limit.
fn more_steps(count: usize) -> Option<String> {
    let more = count.checked_sub(MAX_STEPS).filter(|more| *more > 0)?;
    Some(format!(
        "{more} more steps of this stage: --format csv and --format json list all."
    ))
}

/// The plan in Markdown.
#[must_use]
pub fn markdown(plan: &Plan) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "# Migration plan\n\nMade from: {} ({}), by {} {}.\n\nCovered: {}",
        markdown_text(&plan.source),
        plural(plan.assets, "cryptographic asset", "cryptographic assets"),
        crate::TOOL_NAME,
        crate::TOOL_VERSION,
        markdown_text(&coverage_words(plan.coverage.as_ref()))
    );
    if plan.steps.is_empty() {
        let _ = writeln!(out, "\n{NO_STEP}");
    }
    for (number, stage, steps) in stages(plan) {
        let _ = writeln!(
            out,
            "\n## Stage {number}: {} ({})\n\n{}",
            stage.title(),
            plural(steps.len(), "step", "steps"),
            stage.why()
        );
        for step in steps.iter().take(MAX_STEPS) {
            let _ = writeln!(
                out,
                "\n### {}. {} ({})\n",
                step.number,
                markdown_text(&step.name),
                step.severity.as_str()
            );
            for (label, lines) in lines(plan, step) {
                let label = label_words(label);
                match lines.as_slice() {
                    [line] => {
                        let _ = writeln!(out, "* **{label}:** {}", markdown_text(line));
                    }
                    _ => {
                        let _ = writeln!(out, "* **{label}:**");
                        for line in &lines {
                            let _ = writeln!(out, "  * {}", markdown_text(line));
                        }
                    }
                }
            }
        }
        if let Some(more) = more_steps(steps.len()) {
            let _ = writeln!(out, "\n{more}");
        }
    }
    if let Some(scenario) = &plan.scenario {
        let _ = writeln!(out, "\n## {HOW_LONG}\n");
        for line in scenario_words(plan, scenario) {
            let _ = writeln!(out, "* {line}");
        }
    }
    let (impact, more) = impact_lines(plan);
    if !impact.is_empty() {
        let _ = writeln!(out, "\n## {WHAT_RESTS}\n");
        for (algorithm, words) in impact {
            let _ = writeln!(out, "* {}: {words}", markdown_text(algorithm));
        }
        if more > 0 {
            let _ = writeln!(out, "* {more} more algorithms");
        }
    }
    table::markdown(&mut out, &plan.seen, MAX_THINGS, IN_THE_JSON);
    if plan.post_quantum > 0 {
        let _ = writeln!(
            out,
            "\nPost-quantum algorithms found: {}",
            plural(plan.post_quantum, "asset", "assets")
        );
    }
    let _ = writeln!(out, "\n{LAST_WORDS}");
    out
}

/// The plan as one page of HTML.
#[must_use]
pub fn html(plan: &Plan) -> String {
    let mut out = String::with_capacity(32 * 1024);
    let _ = write!(
        out,
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" \
         content=\"width=device-width, initial-scale=1\">\n<meta http-equiv=\"Content-Security-Policy\" \
         content=\"default-src 'none'; style-src 'unsafe-inline'\">\n<meta name=\"referrer\" \
         content=\"no-referrer\">\n<title>Migration plan: {}</title>\n<style>{STYLE}</style>\n</head>\n\
         <body>\n<main>\n<h1>Migration plan</h1>\n",
        esc(&plan.source)
    );
    let _ = writeln!(
        out,
        "<p class=\"sub\">Made from <code>{}</code> ({}), by {} {}.</p>\n<p class=\"sub\">Covered: {}</p>",
        esc(&plan.source),
        plural(plan.assets, "cryptographic asset", "cryptographic assets"),
        esc(crate::TOOL_NAME),
        esc(crate::TOOL_VERSION),
        esc(&coverage_words(plan.coverage.as_ref()))
    );
    if plan.steps.is_empty() {
        let _ = writeln!(out, "<p>{NO_STEP}</p>");
    }
    for (number, stage, steps) in stages(plan) {
        let _ = writeln!(
            out,
            "<h2>Stage {number}: {} ({})</h2>\n<p class=\"note\">{}</p>\n<table>",
            esc(stage.title()),
            plural(steps.len(), "step", "steps"),
            esc(stage.why())
        );
        for step in steps.iter().take(MAX_STEPS) {
            let _ = writeln!(
                out,
                "<tr><td class=\"num\">{}</td><td colspan=\"2\"><b>{}</b> <span class=\"sev \
                 {severity}\">{severity}</span></td></tr>",
                step.number,
                esc(&step.name),
                severity = step.severity.as_str()
            );
            for (label, lines) in lines(plan, step) {
                let lines: Vec<String> = lines.iter().map(|line| esc(line)).collect();
                let _ = writeln!(
                    out,
                    "<tr><td></td><th>{}</th><td>{}</td></tr>",
                    label_words(label),
                    lines.join("<br>")
                );
            }
        }
        out.push_str("</table>\n");
        if let Some(more) = more_steps(steps.len()) {
            let _ = writeln!(out, "<p class=\"note\">{more}</p>");
        }
    }
    if let Some(scenario) = &plan.scenario {
        let _ = writeln!(out, "<h2>{HOW_LONG}</h2>");
        for line in scenario_words(plan, scenario) {
            let _ = writeln!(out, "<p>{}</p>", esc(&line));
        }
    }
    let (impact, more) = impact_lines(plan);
    if !impact.is_empty() {
        let _ = writeln!(out, "<h2>{WHAT_RESTS}</h2>\n<table>");
        for (algorithm, words) in impact {
            let _ = writeln!(
                out,
                "<tr><td>{}</td><td>{}</td></tr>",
                esc(algorithm),
                esc(&words)
            );
        }
        out.push_str("</table>\n");
        if more > 0 {
            let _ = writeln!(out, "<p class=\"note\">{more} more algorithms</p>");
        }
    }
    table::html(&mut out, &plan.seen, MAX_THINGS, IN_THE_JSON);
    if plan.post_quantum > 0 {
        let _ = writeln!(
            out,
            "<p>Post-quantum algorithms found: {}</p>",
            plural(plan.post_quantum, "asset", "assets")
        );
    }
    let _ = writeln!(
        out,
        "<footer>{LAST_WORDS}</footer>\n</main>\n</body>\n</html>"
    );
    out
}
