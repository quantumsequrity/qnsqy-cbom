//! The `diff` command: compare two CBOMs.

use super::outputs::Outputs;
use super::{read_json, say_judged_again, threshold_from, time_from, wants_json, DiffArgs};
use crate::diff::{compare, json, text};
use crate::error::{exit, Error, Result};
use crate::ingest::judge_again_to_compare;
use crate::output::json_bytes;
use crate::output::parts::CryptoParts;
use crate::readers::x509::rfc3339;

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
    let names = [&args.old, &args.new].map(|path| path.display().to_string());
    let (mut old, mut new) = (read_json(&args.old)?, read_json(&args.new)?);
    let now = time_from(None).ok().and_then(|(time, _)| rfc3339(time));
    let again = judge_again_to_compare(&mut old, &mut new, &now.unwrap_or_default());
    let old = CryptoParts::from_document(&old, &names[0])?;
    let new = CryptoParts::from_document(&new, &names[1])?;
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
    for (name, judged_again) in names.iter().zip([again.0, again.1]) {
        if judged_again {
            say_judged_again(name);
        }
    }
    let reached =
        threshold.is_some_and(|level| comparison.highest_new().is_some_and(|s| s >= level));
    Ok(if reached { exit::FINDINGS } else { exit::OK })
}
