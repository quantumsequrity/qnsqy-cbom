//! The plan as text, as CSV and as JSON. The pages in Markdown and in HTML
//! (`pages`) are made of the same parts.

use super::now::words as now_words;
use super::{Coverage, Dependents, Impact, Plan, Scenario, Stage, Step, YEAR_OF_IR_8547};
use crate::error::terminal;
use crate::output::seen as table;
use crate::output::tables::csv_cell;
use serde_json::{json, Value};
use std::fmt::Write as _;

/// The most steps written for one stage in the text; the rest are counted.
pub(super) const MAX_STEPS: usize = 40;
/// The most reasons, places and names written for one step in the text.
const MAX_IN_STEP: usize = 4;
/// The most algorithms in the table of the text, and the most things in the
/// table of where they were seen.
const MAX_ALGORITHMS: usize = 15;
/// Where the text and the pages send the reader for what they leave out.
pub(super) const IN_THE_JSON: &str = "--format json lists them all.";

pub(super) fn plural(n: usize, one: &str, many: &str) -> String {
    if n == 1 {
        format!("1 {one}")
    } else {
        format!("{n} {many}")
    }
}

/// The first sentence of a text. A full stop inside a name or a number
/// (`Rev. 2`, `TLS 1.0`) does not end it.
fn first_sentence(text: &str) -> &str {
    let mut from = 0;
    while let Some(at) = text.get(from..).and_then(|rest| rest.find(". ")) {
        let end = from + at + 1;
        let next = text.get(end + 1..).and_then(|rest| rest.chars().next());
        if next.is_some_and(char::is_uppercase) {
            return text.get(..end).unwrap_or(text);
        }
        from = end;
    }
    text
}

/// The first few of a list, and how many more there are.
fn few(list: &[String], total: usize, between: &str) -> String {
    let shown: Vec<&str> = list.iter().map(String::as_str).take(MAX_IN_STEP).collect();
    let more = total.saturating_sub(shown.len());
    let mut text = shown.join(between);
    if more > 0 {
        let _ = write!(text, "{between}{more} more");
    }
    text
}

/// What rests on something, in words. Empty when nothing does.
fn dependents_words(dependents: &Dependents) -> String {
    if dependents.total() == 0 {
        return if dependents.cut {
            "not counted: too much rests on too much in this CBOM".to_string()
        } else {
            String::new()
        };
    }
    let kinds: Vec<String> = dependents
        .kinds
        .iter()
        .map(|(kind, count)| format!("{kind}: {count}"))
        .collect();
    let least = if dependents.cut { "at least " } else { "" };
    format!("{least}{}", kinds.join(", "))
}

/// What the scan covered, as sentences.
#[must_use]
pub fn coverage_words(coverage: Option<&Coverage>) -> String {
    let Some(c) = coverage else {
        return "The CBOM does not say how much was looked at. What it leaves out is not in this \
                plan."
            .to_string();
    };
    let mut text = format!(
        "{} looked at, something found in {}.",
        plural(
            usize::try_from(c.examined).unwrap_or(usize::MAX),
            "file",
            "files"
        ),
        c.with_assets
    );
    let gaps: Vec<String> = [
        (c.partly_read, "read only in part"),
        (
            c.not_understood,
            "naming cryptography in a form that is not read",
        ),
        (c.unreadable, "not readable"),
        (c.not_opened, "archives that are not opened"),
        (
            c.code_not_read,
            "program code in languages that are not read",
        ),
        (c.programs_not_taken_apart, "programs not taken apart"),
        (
            c.special,
            "pipes, sockets and devices, which are not opened",
        ),
        (c.ignored, "left out as asked"),
    ]
    .iter()
    .filter(|(count, _)| *count > 0)
    .map(|(count, what)| format!("{what}: {count}"))
    .collect();
    if let Some(statement) = &c.left_out_by_options {
        let _ = write!(text, " {statement}");
    }
    if gaps.is_empty() && c.limits.is_empty() {
        if c.left_out_by_options.is_some() {
            return text;
        }
        text.push_str(
            " Nothing is known to be left out of those files; that is no proof that nothing was.",
        );
        return text;
    }
    let mut left_out = gaps;
    if !c.limits.is_empty() {
        left_out.push(format!("limits reached: {}", c.limits.join(", ")));
    }
    let _ = write!(
        text,
        " Left out, and so not in this plan: {}.",
        left_out.join("; ")
    );
    text
}

/// The scenario, as sentences.
#[must_use]
pub fn scenario_words(plan: &Plan, s: &Scenario) -> Vec<String> {
    let years = |n: u32| plural(usize::try_from(n).unwrap_or(usize::MAX), "year", "years");
    let mut out = vec![format!(
        "Your numbers: data has to stay secret for {}, the migration starts in {} and takes {}, \
         and a quantum computer is reckoned with from {}.",
        years(u32::from(s.data_years)),
        s.start,
        years(u32::from(s.migration_years)),
        s.horizon
    )];
    if !s.horizon_chosen {
        out.push(format!(
            "No year was given with --horizon, so {YEAR_OF_IR_8547} stands there: the year after \
             which NIST IR 8547 no longer allows RSA and elliptic curves. It is a date of policy, \
             not a forecast."
        ));
    }
    let last = u32::from(s.start) + u32::from(s.migration_years);
    let exposed = s.years_exposed();
    if exposed == 0 {
        out.push(format!(
            "The last data under the old algorithms is written in {last} and has to stay secret \
             until {}. With these numbers that is {}.",
            s.secret_until(),
            if s.secret_until() == u32::from(s.horizon) {
                "in the same year as the horizon".to_string()
            } else {
                format!("before {}", s.horizon)
            }
        ));
    } else {
        let finished = s.finished_by();
        let in_time = if finished <= i32::from(s.start) {
            format!(
                "Data that is recorded today is already exposed: the migration would have had to \
                 be finished by {finished}."
            )
        } else {
            format!("To be in time, the migration has to be finished by {finished}.")
        };
        out.push(format!(
            "The last data under the old algorithms is written in {last} and has to stay secret \
             until {}: {} too long. {in_time}",
            s.secret_until(),
            years(exposed)
        ));
    }
    let secrecy: Vec<String> = plan
        .steps
        .iter()
        .filter(|step| step.secrecy)
        .map(|step| step.number.to_string())
        .collect();
    let about = if secrecy.is_empty() {
        "No step of this plan is about secrecy that a quantum computer breaks.".to_string()
    } else {
        format!(
            "This is about {}: {}.",
            plural(secrecy.len(), "step", "steps"),
            few(&secrecy, secrecy.len(), ", ")
        )
    };
    out.push(format!(
        "{about} {} valid in {} or later.",
        match plan.certificates_past_horizon {
            0 => "No certificate is".to_string(),
            1 => "1 certificate is still".to_string(),
            n => format!("{n} certificates are still"),
        },
        s.horizon
    ));
    out.push("This is a calculation with your numbers, not a prediction.".to_string());
    out
}

fn how(step: &Step) -> &'static str {
    if step.stage == Stage::LookInto
        && step
            .reasons
            .iter()
            .any(|(rule, _)| *rule == "lifecycle/not-yet-valid")
    {
        return "Check whether the certificate activation date is correct";
    }
    step.change.how()
}

/// What else a step touches, as lines: how much it is, the first of each kind
/// and what the links of the CBOM do not show.
fn touched(dependents: &Dependents) -> Vec<String> {
    let mut out = Vec::new();
    if !dependents.kinds.is_empty() {
        let mut much = format!(
            "{}{}, together with it in {}",
            if dependents.cut { "at least " } else { "" },
            plural(dependents.total(), "thing", "things"),
            plural(dependents.files, "file", "files")
        );
        if dependents.running() > 0 {
            much.push_str(", and ");
            much.push_str(&plural(
                dependents.running(),
                "running program",
                "running programs",
            ));
        }
        out.push(much);
        for (kind, count) in &dependents.kinds {
            let first = dependents.first.get(kind).map_or(&[][..], Vec::as_slice);
            out.push(format!("{kind}: {count} ({})", few(first, *count, "; ")));
        }
    } else if dependents.cut {
        out.push(dependents_words(dependents));
    } else {
        out.push("nothing that this CBOM links with it".to_string());
    }
    if !dependents.not_counted.is_empty() {
        out.push(format!(
            "Not counted: {}.",
            dependents.not_counted.join("; ")
        ));
    }
    out
}

/// Where the things of a step were seen, and what follows from it.
fn seen_lines(plan: &Plan, step: &Step) -> Vec<String> {
    let mut lines: Vec<String> = Vec::new();
    for thing in step.assets.iter().flat_map(|asset| plan.seen.of(asset)) {
        let mut line = format!("{}: {}.", thing.name, crate::seen::words(&thing.seen));
        for sentence in &thing.follows {
            line.push(' ');
            line.push_str(sentence);
        }
        if !lines.contains(&line) {
            lines.push(line);
        }
    }
    let more = lines.len().saturating_sub(MAX_IN_STEP);
    lines.truncate(MAX_IN_STEP);
    if more > 0 {
        lines.push(format!("{more} more"));
    }
    lines
}

/// Everything that is said of a step below its name, by label. Every form for
/// people is made of these lines.
pub(super) fn lines(plan: &Plan, step: &Step) -> Vec<(&'static str, Vec<String>)> {
    let mut out: Vec<(&'static str, Vec<String>)> = Vec::new();
    let places = usize::try_from(step.places_total)
        .unwrap_or(usize::MAX)
        .max(step.places.len());
    if !step.places.is_empty() {
        out.push((
            "at",
            vec![format!(
                "{} ({})",
                few(&step.places, places, ", "),
                step.evidence
            )],
        ));
    }
    out.push(("seen", seen_lines(plan, step)));
    let mut reasons: Vec<String> = step
        .reasons
        .iter()
        .take(MAX_IN_STEP)
        .map(|(_, message)| first_sentence(message).to_string())
        .collect();
    if step.reasons.len() > MAX_IN_STEP {
        reasons.push(format!("{} more", step.reasons.len() - MAX_IN_STEP));
    }
    out.push(("why", reasons));
    out.push(("how", vec![format!("{}.", how(step))]));
    out.push((
        "to",
        step.advice.iter().take(MAX_IN_STEP).cloned().collect(),
    ));
    out.push(("with", touched(&step.dependents)));
    if !step.after.is_empty() {
        let list: Vec<String> = step.after.iter().map(|n| format!("step {n}")).collect();
        out.push(("after", vec![few(&list, list.len(), ", ")]));
    }
    out.push((
        "state",
        vec![now_words(
            step.state,
            step.condition.as_deref(),
            &step.needs,
            &step.missing,
        )],
    ));
    out.retain(|(_, lines)| !lines.is_empty());
    out
}

fn step_text(out: &mut String, plan: &Plan, step: &Step) {
    let _ = writeln!(
        out,
        "\n  {}. [{}] {}",
        step.number,
        step.severity.as_str(),
        terminal(&step.name)
    );
    for (label, lines) in lines(plan, step) {
        let mut label = format!("{label}:");
        for line in lines {
            let _ = writeln!(out, "     {label:<6} {}", terminal(&line));
            label.clear();
        }
    }
}

/// The steps of each stage that has some, with the number of the stage.
pub(super) fn stages(plan: &Plan) -> Vec<(usize, Stage, Vec<&Step>)> {
    Stage::ALL
        .iter()
        .enumerate()
        .map(|(index, stage)| {
            let steps = plan.steps.iter().filter(|step| step.stage == *stage);
            (index + 1, *stage, steps.collect::<Vec<_>>())
        })
        .filter(|(_, _, steps)| !steps.is_empty())
        .collect()
}

/// The algorithms with what rests on them, as lines, and how many are left
/// out.
pub(super) fn impact_lines(plan: &Plan) -> (Vec<(&str, String)>, usize) {
    let impact: Vec<&Impact> = plan
        .impact
        .iter()
        .filter(|impact| impact.dependents.total() > 0 || impact.dependents.cut)
        .collect();
    let lines = impact
        .iter()
        .take(MAX_ALGORITHMS)
        .map(|impact| {
            let words = format!(
                "{}, in {}",
                dependents_words(&impact.dependents),
                plural(impact.dependents.files, "file", "files")
            );
            (impact.algorithm.as_str(), words)
        })
        .collect();
    let more = if impact.is_empty() {
        0
    } else {
        impact.len().saturating_sub(MAX_ALGORITHMS) + plan.impact_left_out
    };
    (lines, more)
}

/// What a plan says at its end.
pub(super) const LAST_WORDS: &str = "The order follows from the CBOM alone. What a system is \
     worth, and what data has to stay secret for how long, only you know. No plan of this tool is \
     a certification.";
/// What a plan without a step says.
pub(super) const NO_STEP: &str =
    "No step follows from this CBOM. That is no proof that nothing has to be changed.";
/// The heading of the scenario.
pub(super) const HOW_LONG: &str = "How long data has to stay secret";
/// The heading of the algorithms.
pub(super) const WHAT_RESTS: &str = "What rests on the algorithms that a quantum computer breaks";

/// The plan as plain text.
#[must_use]
pub fn text(plan: &Plan) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "{} {}: plan", crate::TOOL_NAME, crate::TOOL_VERSION);
    let _ = writeln!(
        out,
        "Made from: {} ({})",
        terminal(&plan.source),
        plural(plan.assets, "cryptographic asset", "cryptographic assets")
    );
    let _ = writeln!(
        out,
        "Covered:   {}",
        terminal(&coverage_words(plan.coverage.as_ref()))
    );
    if plan.steps.is_empty() {
        let _ = writeln!(out, "\n{NO_STEP}");
    }
    for (number, stage, steps) in stages(plan) {
        let _ = writeln!(
            out,
            "\nStage {number}: {} ({})\n{}",
            stage.title(),
            plural(steps.len(), "step", "steps"),
            stage.why()
        );
        for step in steps.iter().take(MAX_STEPS) {
            step_text(&mut out, plan, step);
        }
        if steps.len() > MAX_STEPS {
            let _ = writeln!(
                out,
                "\n  ... and {} more steps of this stage: --format csv and --format json list all",
                steps.len() - MAX_STEPS
            );
        }
    }
    if let Some(scenario) = &plan.scenario {
        let _ = writeln!(out, "\n{HOW_LONG}");
        for line in scenario_words(plan, scenario) {
            let _ = writeln!(out, "  {line}");
        }
    }
    let (impact, more) = impact_lines(plan);
    if !impact.is_empty() {
        let _ = writeln!(out, "\n{WHAT_RESTS}");
        for (algorithm, words) in impact {
            let _ = writeln!(out, "  {}: {words}", terminal(algorithm));
        }
        if more > 0 {
            let _ = writeln!(out, "  ... and {more} more algorithms");
        }
    }
    table::text(&mut out, &plan.seen, MAX_ALGORITHMS, IN_THE_JSON);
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

/// The plan as CSV: one row for each step.
#[must_use]
pub fn csv(plan: &Plan) -> String {
    let row = |cells: &[&str]| {
        let mut row = cells
            .iter()
            .map(|cell| csv_cell(cell))
            .collect::<Vec<_>>()
            .join(",");
        row.push_str("\r\n");
        row
    };
    let mut out = row(&[
        "step",
        "stage",
        "severity",
        "name",
        "first_location",
        "places",
        "evidence",
        "change",
        "reasons",
        "advice",
        "rests_on_it",
        "files",
        "after",
        "state",
        "condition",
        "needs",
        "missing",
        "what_rests_on_it",
        "not_counted",
        "seen",
    ]);
    for step in &plan.steps {
        let reasons: Vec<&str> = step.reasons.iter().map(|(_, text)| text.as_str()).collect();
        let after: Vec<String> = step.after.iter().map(usize::to_string).collect();
        let mut touched = touched(&step.dependents);
        if !step.dependents.not_counted.is_empty() {
            touched.pop();
        }
        out.push_str(&row(&[
            &step.number.to_string(),
            step.stage.id(),
            step.severity.as_str(),
            &step.name,
            step.places.first().map_or("", String::as_str),
            &step.places_total.to_string(),
            step.evidence,
            step.change.id(),
            &reasons.join(" "),
            &step.advice.join(" "),
            &step.dependents.total().to_string(),
            &step.dependents.files.to_string(),
            &after.join(" "),
            step.state.id(),
            step.condition.as_deref().unwrap_or(""),
            &step.needs.join(", "),
            &step.missing.join(", "),
            &touched.join(", "),
            &step.dependents.not_counted.join(", "),
            &seen_lines(plan, step).join(" "),
        ]));
    }
    out
}

fn dependents_json(dependents: &Dependents) -> Value {
    json!({
        "total": dependents.total(),
        "atLeast": dependents.cut,
        "kinds": dependents.kinds,
        "names": dependents.names,
        "first": dependents.first,
        "files": dependents.files,
        "notCounted": dependents.not_counted,
    })
}

/// The plan as JSON.
#[must_use]
pub fn json(plan: &Plan) -> Value {
    let steps: Vec<Value> = plan
        .steps
        .iter()
        .map(|step| {
            let reasons: Vec<Value> = step
                .reasons
                .iter()
                .map(|(rule, message)| json!({ "rule": rule, "message": message }))
                .collect();
            let mut seen: Vec<Value> = Vec::new();
            for thing in step.assets.iter().flat_map(|asset| plan.seen.of(asset)) {
                let thing = table::json(thing);
                if !seen.contains(&thing) && seen.len() < super::MOST_KEPT {
                    seen.push(thing);
                }
            }
            json!({
                "number": step.number,
                "stage": step.stage.id(),
                "severity": step.severity.as_str(),
                "name": step.name,
                "assets": step.assets,
                "places": step.places,
                "placesTotal": step.places_total,
                "evidence": step.evidence,
                "reasons": reasons,
                "change": step.change.id(),
                "how": how(step),
                "advice": step.advice,
                "restsOnIt": dependents_json(&step.dependents),
                "secrecy": step.secrecy,
                "after": step.after,
                "state": step.state.id(),
                "condition": step.condition,
                "needs": step.needs,
                "missing": step.missing,
                "seen": seen,
            })
        })
        .collect();
    let stages: Vec<Value> = Stage::ALL
        .iter()
        .map(|stage| json!({ "id": stage.id(), "title": stage.title(), "why": stage.why() }))
        .collect();
    let impact: Vec<Value> = plan
        .impact
        .iter()
        .map(|impact| {
            json!({
                "algorithm": impact.algorithm,
                "quantum": impact.quantum,
                "restsOnIt": dependents_json(&impact.dependents),
            })
        })
        .collect();
    let coverage = plan.coverage.as_ref().map(|c| {
        json!({
            "filesLookedAt": c.examined,
            "filesWithAssets": c.with_assets,
            "partlyRead": c.partly_read,
            "notUnderstood": c.not_understood,
            "unreadable": c.unreadable,
            "ignored": c.ignored,
            "archivesNotOpened": c.not_opened,
            "codeNotRead": c.code_not_read,
            "programsNotTakenApart": c.programs_not_taken_apart,
            "specialFilesSkipped": c.special,
            "limits": c.limits,
            "leftOutByOptions": c.left_out_by_options,
            "gaps": c.has_gaps(),
        })
    });
    let scenario = plan.scenario.as_ref().map(|s| {
        json!({
            "start": s.start,
            "dataYears": s.data_years,
            "migrationYears": s.migration_years,
            "horizon": s.horizon,
            "horizonChosen": s.horizon_chosen,
            "secretUntil": s.secret_until(),
            "yearsExposed": s.years_exposed(),
            "finishedBy": s.finished_by(),
            "certificatesPastHorizon": plan.certificates_past_horizon,
            "words": scenario_words(plan, s),
        })
    });
    let document = json!({
        "format": "qnsqy-cbom-plan",
        "formatVersion": 1,
        "tool": { "name": crate::TOOL_NAME, "version": crate::TOOL_VERSION },
        "source": plan.source,
        "assets": plan.assets,
        "coverage": coverage,
        "stages": stages,
        "steps": steps,
        "impact": impact,
        "impactLeftOut": plan.impact_left_out,
        "seen": plan.seen.things.iter().map(table::json).collect::<Vec<_>>(),
        "postQuantum": plan.post_quantum,
        "scenario": scenario,
    });
    #[cfg(test)]
    crate::output::names::check_fields("plan", &document);
    document
}
