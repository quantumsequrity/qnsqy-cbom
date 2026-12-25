//! The `plan` command: what to change, in which order.

use super::outputs::Outputs;
use super::scan::{load_policies, sandbox_mode};
use super::{read_json, time_from, PlanArgs};
use crate::assess::{assess, policy};
use crate::error::{exit, Error, Result};
use crate::ingest;
use crate::limits::Limits;
use crate::output::json_bytes;
use crate::plan::{build, output, pages, Coverage, Scenario, YEAR_OF_IR_8547};
use crate::sandbox;
use time::OffsetDateTime;

/// The form of the result.
#[derive(Clone, Copy)]
enum Form {
    Text,
    Json,
    Csv,
    Markdown,
    Html,
}

fn form(args: &PlanArgs) -> Result<Form> {
    let word = args.format.as_deref().map(str::to_ascii_lowercase);
    match word.as_deref() {
        Some("text" | "txt") => Ok(Form::Text),
        Some("json") => Ok(Form::Json),
        Some("csv") => Ok(Form::Csv),
        Some("markdown" | "md") => Ok(Form::Markdown),
        Some("html" | "htm") => Ok(Form::Html),
        Some(other) => Err(Error::Usage(format!(
            "unknown format {other:?} for a plan; use text, json, csv, markdown or html"
        ))),
        None => {
            let ending = args
                .output
                .as_ref()
                .and_then(|path| path.extension())
                .map(|ending| ending.to_string_lossy().to_ascii_lowercase());
            Ok(match ending.as_deref() {
                Some("json") => Form::Json,
                Some("csv") => Form::Csv,
                Some("md" | "markdown") => Form::Markdown,
                Some("html" | "htm") => Form::Html,
                _ => Form::Text,
            })
        }
    }
}

/// The scenario that the options describe. `None` where none was asked for.
fn scenario(args: &PlanArgs, now_unix: i64) -> Result<Option<Scenario>> {
    let (data_years, migration_years) =
        match (args.data_years, args.migration_years) {
            (Some(data), Some(migration)) => (data, migration),
            (None, None) if args.horizon.is_none() => return Ok(None),
            _ => return Err(Error::Usage(
                "a scenario needs both numbers: --data-years (how long data has to stay secret) \
                 and --migration-years (how long the migration takes); --horizon stands beside \
                 them"
                    .to_string(),
            )),
        };
    let start = OffsetDateTime::from_unix_timestamp(now_unix)
        .ok()
        .and_then(|time| u16::try_from(time.year()).ok())
        .ok_or_else(|| Error::Usage("the time given has no year that can be used".to_string()))?;
    Ok(Some(Scenario {
        start,
        data_years,
        migration_years,
        horizon: args.horizon.unwrap_or(YEAR_OF_IR_8547),
        horizon_chosen: args.horizon.is_some(),
    }))
}

/// Run `plan`.
pub fn run(args: &PlanArgs) -> Result<u8> {
    let form = form(args)?;
    let sandbox_mode = sandbox_mode(args.sandbox.as_deref())?;
    let mut outputs = Outputs::of(
        args.output.as_ref(),
        &[],
        args.force,
        std::iter::once(&args.cbom),
        &args.policy,
    )?;
    let (time, _) = time_from(args.timestamp.as_deref())?;
    let scenario = scenario(args, time)?;
    let policies = load_policies(&args.policy)?;
    let name = args.cbom.display().to_string();
    // The document is someone else's file: the process gives up what it
    // does not need before it reads it.
    sandbox::enter(sandbox_mode, &outputs.folders())?;
    let json = read_json(&args.cbom)?;
    let coverage = Coverage::of_document(&json);
    let mut document = ingest::read(json, &name, time, Limits::default().max_occurrences)?;
    assess(&mut document.inventory);
    if !policies.is_empty() {
        policy::apply(&mut document.inventory, &policies);
    }
    let plan = build(&document.inventory, &name, coverage, scenario);
    let bytes = match form {
        Form::Text => output::text(&plan).into_bytes(),
        Form::Csv => output::csv(&plan).into_bytes(),
        Form::Markdown => pages::markdown(&plan).into_bytes(),
        Form::Html => pages::html(&plan).into_bytes(),
        Form::Json => json_bytes(&output::json(&plan))?,
    };
    outputs.deliver(&bytes, &[], args.quiet)?;
    Ok(exit::OK)
}
