//! The `diff` command: compare two CBOMs.

use super::outputs::Outputs;
use super::{read_json, threshold_from, wants_json, DiffArgs};
use crate::diff::{compare, json, text};
use crate::error::{exit, Error, Result};
use crate::output::json_bytes;
use crate::output::parts::CryptoParts;

/// Run `diff`.
pub fn run(args: &DiffArgs) -> Result<u8> {
    let threshold = threshold_from(args.fail_on.as_deref())?;
    let mut outputs = Outputs::of(
        args.output.as_ref(),
        &[],
        args.force,
        [&args.old, &args.new].into_iter(),
        &[],
    )?;
    let as_json = wants_json(args.format.as_deref(), "a comparison")?;
    let old = CryptoParts::from_document(&read_json(&args.old)?, &args.old.display().to_string())?;
    let new = CryptoParts::from_document(&read_json(&args.new)?, &args.new.display().to_string())?;
    if old.spec != new.spec {
        // The same asset is written differently in the two versions: every
        // asset would count as changed.
        return Err(Error::Usage(format!(
            "the two CBOMs are in different CycloneDX versions ({} and {}); write both in the \
             same version to compare them",
            old.spec.as_str(),
            new.spec.as_str()
        )));
    }
    let comparison = compare(&old, &new);
    let bytes = if as_json {
        json_bytes(&json(&comparison))?
    } else {
        text(&comparison).into_bytes()
    };
    outputs.deliver(&bytes, &[], true)?;
    let reached =
        threshold.is_some_and(|level| comparison.highest_new().is_some_and(|s| s >= level));
    Ok(if reached { exit::FINDINGS } else { exit::OK })
}
