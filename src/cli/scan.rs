//! The `scan` command.

use super::outputs::Outputs;
use super::{
    format_of, out, read_json, read_sbom_and_sum, say_judged_again, say_left_out, threshold_from,
    time_from, ScanArgs,
};
use crate::assess::policy;
use crate::diff::{self, Comparison};
use crate::error::{exit, Error, Result};
use crate::fsio;
use crate::ingest::judge_again;
use crate::limits::Watch;
use crate::merge::{self, MergeOptions, SbomFormat};
use crate::model::{Inventory, Severity};
use crate::output::cyclonedx::SpecVersion;
use crate::output::parts::CryptoParts;
use crate::output::text::plural;
use crate::output::{self, Format, RenderOptions};
use crate::readers::x509::rfc3339;
use crate::sandbox;
use crate::scan::{scan_with, ScanOptions};
use sha2::{Digest, Sha256};

/// The SHA-256 of the running program, when it can be read.
pub(crate) fn own_hash() -> Option<String> {
    use std::io::Read;
    let path = std::env::current_exe().ok()?;
    let mut file = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; 64 * 1024];
    let mut total: u64 = 0;
    loop {
        let n = file.read(&mut buffer).ok()?;
        if n == 0 {
            break;
        }
        total = total.saturating_add(n as u64);
        if total > 1024 * 1024 * 1024 {
            return None;
        }
        hasher.update(buffer.get(..n)?);
    }
    Some(crate::parse::hex(&hasher.finalize()))
}

/// The mode named with `--sandbox`.
pub(crate) fn sandbox_mode(option: Option<&str>) -> Result<sandbox::Mode> {
    let word = option.unwrap_or("auto");
    sandbox::Mode::parse(word)
        .ok_or_else(|| Error::Usage(format!("--sandbox {word:?}: use auto, require or off")))
}

/// Load the policies named on the command line: built-in names and files.
pub(crate) fn load_policies(names: &[String]) -> Result<Vec<policy::Policy>> {
    policy::load(names, |name| {
        let read = fsio::read_document(std::path::Path::new(name), 4 * 1024 * 1024);
        let bytes = read.map_err(|error| match error {
            // Perhaps the name of a built-in policy, written wrongly.
            Error::Io { source, .. } if source.kind() == std::io::ErrorKind::NotFound => {
                Error::invalid(
                    name,
                    format!(
                        "there is no such file and no built-in policy of this name (built in: {})",
                        policy::BUILT_IN.join(", ")
                    ),
                )
            }
            other => other,
        })?;
        String::from_utf8(bytes).map_err(|_| Error::invalid(name, "not UTF-8 text"))
    })
}

/// The exit code for an inventory under the options given. With a
/// baseline, only the findings that are new count.
fn exit_code(
    inventory: &Inventory,
    args: &ScanArgs,
    threshold: Option<Severity>,
    comparison: Option<&Comparison>,
) -> u8 {
    if let Some(level) = threshold {
        let reached = match comparison {
            Some(c) => c.highest_new().is_some_and(|s| s >= level),
            None => inventory.findings.iter().any(|f| f.severity >= level),
        };
        if reached {
            return exit::FINDINGS;
        }
    }
    if args.strict && inventory.scan.is_incomplete() {
        return exit::INCOMPLETE;
    }
    exit::OK
}

/// A defect in a reader is caught per file by the scan. The message of such a
/// panic could quote file content, so it is not printed.
fn without_panic_messages<T>(work: impl FnOnce() -> T) -> T {
    let hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {}));
    let result = work();
    std::panic::set_hook(hook);
    result
}

/// Run `scan`.
pub fn run(args: &ScanArgs) -> Result<u8> {
    let threshold = threshold_from(args.fail_on.as_deref())?;
    let sandbox_mode = sandbox_mode(args.sandbox.as_deref())?;
    let main_format = match (&args.format, &args.output) {
        (Some(name), _) => Format::parse(name)?,
        (None, Some(path)) => format_of(path, args.quiet),
        (None, None) => Format::Text,
    };
    let (time, fixed) = time_from(args.timestamp.as_deref())?;
    let about = args.about.read()?;
    if let Some(given) = &args.serial {
        output::check_serial(given)?;
    }

    // The documents named on the command line are read before the scan: a
    // file that cannot be used stops the run before any work is done.
    let sbom = match &args.sbom {
        Some(path) => {
            let name = path.display().to_string();
            let (mut doc, _) = read_sbom_and_sum(path)?;
            let secrets = crate::handed_on::clean(&mut doc);
            if !args.quiet {
                say_left_out(&name, secrets);
            }
            let format = merge::sbom_format(&doc, &name)?;
            Some((doc, format, name))
        }
        None => None,
    };
    let policies = load_policies(&args.policy)?;
    let baseline = match &args.baseline {
        Some(path) => {
            let name = path.display().to_string();
            let mut doc = read_json(path)?;
            // What NIST changed since is not new in the files. A baseline
            // that cannot be judged again is compared as it is.
            let timestamp = rfc3339(time).unwrap_or_default();
            if judge_again(&mut doc, &name, &timestamp).unwrap_or(false) && !args.quiet {
                say_judged_again(&name);
            }
            Some(CryptoParts::from_document(&doc, &name)?)
        }
        None => None,
    };

    let mut options = ScanOptions::at(time);
    options.recursive = !args.no_recursive;
    options.one_file_system = args.one_file_system;
    options.ignore.clone_from(&args.ignore);
    options.use_ignore_file = !args.no_ignore_file;
    options.archives = !args.no_archives;
    options.repository = !args.no_repository;
    options.limits.deep = args.deep;
    options.limits.programs = !args.no_programs;
    options.limits.code = !args.no_code;
    options.limits.key_names = args.key_names;
    if let Some(path) = &args.functions {
        options.limits.functions = crate::knowledge::custom::Functions::read(path)?;
        let unknown = options.limits.functions.not_identified();
        if let (Some(first), false) = (unknown.first(), args.quiet) {
            let others = match unknown.len() - 1 {
                0 => String::new(),
                n => format!(" and of {n} more"),
            };
            eprintln!(
                "note: {}: the algorithm that is named for the function {first}{others} is not \
                 known to this tool, so the calls are reported as not identified",
                crate::error::terminal(&path.display().to_string())
            );
        }
    }
    if let Some(n) = args.max_files {
        options.limits.max_files = n;
    }
    if let Some(n) = args.max_entries {
        options.limits.max_entries = n;
    }
    if let Some(n) = args.max_file_size {
        options.limits.max_file_bytes = n;
    }
    if let Some(seconds) = args.max_seconds {
        options.limits.watch = Watch::for_seconds(seconds);
    }
    let mut outputs = Outputs::of(
        args.output.as_ref(),
        &args.write,
        args.force,
        args.paths
            .iter()
            .chain(args.baseline.iter())
            .chain(args.sbom.iter())
            .chain(args.functions.iter()),
        &args.policy,
    )?;
    options.output_files = outputs.files()?;

    // Before the restriction: under it, Linux shows this process nothing of
    // the others.
    #[cfg(target_os = "linux")]
    let running = args
        .running
        .then(|| without_panic_messages(|| crate::scan::running_system(&options)));
    #[cfg(not(target_os = "linux"))]
    let running = None;
    // From here on the process can write only where its outputs go, and
    // can neither run a program nor open a connection.
    let folders = outputs.folders();
    // Looked up before the restriction is entered: whether an output folder
    // shares files with what is scanned.
    let outputs_reach_scanned = sandbox::overlaps(&folders, &args.paths);
    let restriction = sandbox::enter(sandbox_mode, &folders)?;
    if sandbox_mode == sandbox::Mode::Require
        && outputs_reach_scanned
        && restriction.restricts_files()
        && !args.quiet
    {
        // The one thing the restriction asked for does not cover here.
        eprintln!(
            "note: an output is written in or around the scanned folder, and the restriction lets this process \
             write in the folder of an output and below it. Write the outputs to a folder beside the scanned one \
             to keep the scanned files out of its reach."
        );
    }
    let mut inventory = without_panic_messages(|| scan_with(running, &args.paths, &options))?;
    if !args.quiet {
        for pattern in &inventory.scan.ignore_patterns {
            if let Some(better) = crate::glob::with_slashes(pattern) {
                eprintln!(
                    "note: in the pattern {} the \\ does not stand between folders, it takes the next \
                     character as it is: write {}",
                    crate::error::terminal(pattern),
                    crate::error::terminal(&better)
                );
            }
        }
    }
    inventory.scan.about = about;
    if !policies.is_empty() {
        policy::apply(&mut inventory, &policies);
        let names: Vec<&str> = policies.iter().map(|p| p.id.as_str()).collect();
        inventory
            .scan
            .options
            .insert("policy".to_string(), names.join(","));
    }

    let render_options = RenderOptions {
        timestamp: rfc3339(time).unwrap_or_default(),
        serial: args.serial.clone(),
        reproducible: fixed,
        tool_sha256: own_hash(),
        findings_as_vulnerabilities: args.vulnerabilities,
    };
    // Every output is rendered (and checked against its schema) before any
    // file is written: either all files are written, or none.
    let main_bytes = match sbom {
        Some((doc, format, name)) => {
            let version = match format {
                SbomFormat::CycloneDx(schema) => merge::version_for(schema),
                SbomFormat::Spdx2 => SpecVersion::V1_7,
            };
            let parts = output::crypto_parts(&inventory, version, &render_options)?;
            let merged = merge::merge(
                doc,
                &parts,
                &MergeOptions {
                    timestamp: render_options.timestamp.clone(),
                    drop_signature: args.drop_signature,
                },
                &name,
            )?;
            output::json_bytes(&merged)?
        }
        None => output::render(&inventory, main_format, &render_options)?,
    };
    let extra_bytes = outputs
        .formats()
        .map(|format| output::render(&inventory, format, &render_options))
        .collect::<Result<Vec<_>>>()?;
    let comparison = match &baseline {
        Some(old) => {
            let new = output::crypto_parts(&inventory, old.spec, &render_options)?;
            Some(diff::compare(old, &new))
        }
        None => None,
    };

    outputs.deliver(&main_bytes, &extra_bytes, args.quiet)?;
    if let Some(c) = &comparison {
        let report = format!("Compared with the baseline\n{}", diff::text(c));
        if outputs.to_standard_output() && args.sbom.is_none() && main_format == Format::Text {
            out(&format!("\n{report}"));
        } else if !args.quiet {
            eprintln!("{report}");
        }
    }
    if !args.quiet && !outputs.to_standard_output() {
        // With the result in a file, a short summary goes to the terminal.
        let c = output::text::counts(&inventory);
        let files = usize::try_from(inventory.scan.files_examined).unwrap_or(usize::MAX);
        eprintln!(
            "{} examined; {}, {}, {}, {} encrypted, {}, {}{}",
            plural(files, "file", "files"),
            plural(c.certificates, "certificate", "certificates"),
            plural(
                c.private_keys,
                "private or secret key",
                "private and secret keys"
            ),
            plural(c.public_keys, "public key", "public keys"),
            c.encrypted,
            plural(c.protocols, "protocol setting", "protocol settings"),
            plural(inventory.findings.len(), "finding", "findings"),
            if inventory.scan.is_incomplete() {
                "; the scan is incomplete (see the output)"
            } else {
                ""
            }
        );
    }
    Ok(exit_code(&inventory, args, threshold, comparison.as_ref()))
}
