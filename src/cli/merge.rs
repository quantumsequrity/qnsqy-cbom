//! The `merge` command: add a CBOM to an SBOM that exists, link the two, or
//! join several CBOMs.

use super::outputs::Outputs;
use super::{
    read_json, read_json_and_sum, read_sbom_and_sum, say_judged_again, say_left_out, time_from,
    MergeArgs,
};
use crate::error::{exit, terminal, Result};
use crate::handed_on::clean;
use crate::ingest::judge_again;
use crate::join::{self, Source};
use crate::merge::{extended, link, merge, MergeOptions};
use crate::output::json_bytes;
use crate::output::parts::CryptoParts;
use crate::readers::x509::rfc3339;

/// Run `merge`.
pub fn run(args: &MergeArgs) -> Result<u8> {
    let mut outputs = Outputs::of(
        args.output.as_ref(),
        &[],
        args.force,
        [&args.sbom, &args.cbom].into_iter().chain(&args.more),
        &[],
    )?;
    if args.join {
        return join_all(args, &mut outputs);
    }
    let sbom_name = args.sbom.display().to_string();
    let cbom_name = args.cbom.display().to_string();
    let (mut sbom, sum) = read_sbom_and_sum(&args.sbom)?;
    let mut cbom = read_json(&args.cbom)?;
    let secrets = (
        if args.link { 0 } else { clean(&mut sbom) },
        clean(&mut cbom),
    );
    let say_what_was_left_out = || {
        if !args.quiet {
            say_left_out(&sbom_name, secrets.0);
            say_left_out(&cbom_name, secrets.1);
        }
    };
    if args.link {
        let linked = link(
            cbom,
            &cbom_name,
            &sbom,
            &sbom_name,
            &sum,
            args.drop_signature,
        )?;
        outputs.deliver(&json_bytes(&linked)?, &[], args.quiet)?;
        say_what_was_left_out();
        if !args.quiet && !outputs.to_standard_output() {
            eprintln!(
                "it points at {}, which was not changed",
                terminal(&sbom_name)
            );
        }
        return Ok(exit::OK);
    }
    let (time, _) = time_from(args.timestamp.as_deref())?;
    // What an older version said of the dates of NIST does not go into
    // another document.
    let timestamp = rfc3339(time).unwrap_or_default();
    let again = judge_again(&mut cbom, &cbom_name, &timestamp)?;
    let parts = CryptoParts::from_document(&cbom, &cbom_name)?;
    let merged = merge(
        sbom,
        &parts,
        &MergeOptions {
            timestamp,
            drop_signature: args.drop_signature,
        },
        &sbom_name,
    )?;
    // The merged document was checked against its schema by the merge.
    let bytes = json_bytes(&merged)?;
    outputs.deliver(&bytes, &[], args.quiet)?;
    say_what_was_left_out();
    if again && !args.quiet {
        say_judged_again(&cbom_name);
    }
    if !args.quiet && !outputs.to_standard_output() {
        let extended = extended(&merged);
        eprintln!(
            "added {} cryptographic assets to {}",
            parts.components.len().saturating_sub(extended),
            terminal(&sbom_name)
        );
        if extended > 0 {
            let which = if extended == 1 {
                "1 library stands in it already: what is known of it"
            } else {
                &format!("{extended} libraries stand in it already: what is known of them")
            };
            eprintln!("{which} was added there");
        }
    }
    Ok(exit::OK)
}

/// Join several CBOMs, or point at them from one document.
fn join_all(args: &MergeArgs, outputs: &mut Outputs) -> Result<u8> {
    let mut sources = Vec::new();
    let (time, _) = time_from(args.timestamp.as_deref())?;
    let time = rfc3339(time).unwrap_or_default();
    let mut again = Vec::new();
    for path in [&args.sbom, &args.cbom].into_iter().chain(&args.more) {
        let (mut document, sha256) = read_json_and_sum(path)?;
        let name = path.display().to_string();
        // A document that is only pointed at stays as it is.
        if !args.link && judge_again(&mut document, &name, &time)? {
            again.push(name.clone());
        }
        sources.push(Source::new(name, document, sha256));
    }
    let result = if args.link {
        join::overview(&sources, &time)?
    } else {
        join::union(&sources, &time)?
    };
    outputs.deliver(&json_bytes(&result)?, &[], args.quiet)?;
    if !args.quiet {
        for source in &sources {
            say_left_out(source.file(), source.secrets_left_out());
        }
        for name in &again {
            say_judged_again(name);
        }
    }
    if !args.quiet && !outputs.to_standard_output() {
        eprintln!(
            "{} {} CBOMs, which were not changed",
            if args.link { "it points at" } else { "joined" },
            sources.len()
        );
    }
    Ok(exit::OK)
}
