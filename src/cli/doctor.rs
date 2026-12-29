//! The `doctor` command: what this build can do on this system.
//!
//! It prints the facts a bug report needs and a person asks before trusting
//! a result: the version, the system, whether the restriction of the
//! process is in force here, which schemas are inside the program, and the
//! bounds of a scan. It reads no file of the user.

use super::{out, wants_json, FormatArgs};
use crate::assess::policy::BUILT_IN;
use crate::assess::rules::RULES;
use crate::error::{exit, Result};
use crate::limits::Limits;
use crate::output::json_bytes;
use crate::readers::READERS;
use crate::sandbox::{self, Mode, Status};
use crate::validate::Schema;
use serde_json::{json, Value};
use std::fmt::Write as _;

/// The schemas inside the program.
const SCHEMAS: [Schema; 7] = [
    Schema::CycloneDx14,
    Schema::CycloneDx15,
    Schema::CycloneDx16,
    Schema::CycloneDx17,
    Schema::Spdx23,
    Schema::Spdx301,
    Schema::Sarif210,
];

/// Try to create a file outside the output folders: whether the system
/// refused it.
fn a_file_outside_is_refused() -> bool {
    let probe = std::env::temp_dir().join(format!("qnsqy-cbom-doctor-{}.tmp", std::process::id()));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(&probe);
            false
        }
        Err(e) => e.kind() == std::io::ErrorKind::PermissionDenied,
    }
}

/// The same as JSON, for other programs.
fn as_json(status: &Status, refused: Option<bool>) -> Value {
    let limits = Limits::default();
    let document = json!({
        "format": "qnsqy-cbom-doctor",
        "formatVersion": 1,
        "tool": { "name": crate::TOOL_NAME, "version": crate::TOOL_VERSION },
        "system": { "os": std::env::consts::OS, "architecture": std::env::consts::ARCH },
        "sandbox": {
            "state": status.text(),
            "restrictsFiles": status.restricts_files(),
            "fileOutsideRefused": refused,
        },
        "schemas": SCHEMAS.iter().map(|schema| schema.name()).collect::<Vec<_>>(),
        "readers": READERS.len(),
        "rules": RULES.len(),
        "policies": BUILT_IN,
        "limits": {
            "files": limits.max_files,
            "entries": limits.max_entries,
            "fileBytes": limits.max_file_bytes,
            "folderDepth": limits.max_depth,
            "archiveDepth": limits.archive_max_depth,
            "archiveEntries": limits.archive_max_entries,
            "archiveBytes": limits.archive_max_total_bytes,
            "archiveLargeBytes": limits.archive_max_large_bytes,
        },
    });
    #[cfg(test)]
    crate::output::names::check_fields("doctor", &document);
    document
}

/// Run `doctor`.
pub fn run(args: &FormatArgs) -> Result<u8> {
    let to_json = wants_json(args.format.as_deref(), "the state of this build")?;
    // The restriction is entered here as a scan enters it, with no folder
    // to write to, and then tried.
    let status = sandbox::enter(Mode::Auto, &[])?;
    let refused = status.restricts_files().then(a_file_outside_is_refused);
    if to_json {
        let state = as_json(&status, refused);
        out(&String::from_utf8_lossy(&json_bytes(&state)?));
        return Ok(exit::OK);
    }
    let limits = Limits::default();
    let mut text = String::new();
    let _ = writeln!(text, "{} {}", crate::TOOL_NAME, crate::TOOL_VERSION);
    let _ = writeln!(
        text,
        "System: {} on {}",
        std::env::consts::OS,
        std::env::consts::ARCH
    );

    let _ = writeln!(
        text,
        "\nRestriction of the process (sandbox): {}",
        status.text()
    );
    if let Some(refused) = refused {
        let _ = writeln!(
            text,
            "  Tried now: creating a file outside the output folders is {}",
            if refused {
                "refused, as it should be"
            } else {
                "NOT refused (please report this)"
            }
        );
    }
    let _ = writeln!(
        text,
        "  A scan enters the restriction before it reads the first file. scan --sandbox require stops when it is \
         not in force in full; --sandbox off turns it off."
    );
    let _ = writeln!(
        text,
        "  The process may still write in the folder of each output and below it. Write the outputs to a folder \
         beside the scanned one to keep the scanned files out of its reach."
    );

    let _ = writeln!(
        text,
        "\nSchemas inside the program (outputs are checked against them, offline):"
    );
    for schema in SCHEMAS {
        let _ = writeln!(text, "  {}", schema.name());
    }

    let _ = writeln!(
        text,
        "\nReaders: {}; rules: {}; built-in policies: {}",
        READERS.len(),
        RULES.len(),
        BUILT_IN.join(", ")
    );

    let _ = writeln!(
        text,
        "\nBounds of a scan (a bound that is reached is reported, never passed over):"
    );
    let _ = writeln!(
        text,
        "  files examined on the disk (those in archives have a bound of their own): {}",
        limits.max_files
    );
    let _ = writeln!(
        text,
        "  different entries in one result: {}",
        limits.max_entries
    );
    let _ = writeln!(
        text,
        "  a file read whole: up to {} MiB (of a larger text its start, of any other its start and end)",
        limits.max_file_bytes / (1024 * 1024)
    );
    let _ = writeln!(text, "  folders below one another: {}", limits.max_depth);
    let _ = writeln!(
        text,
        "  archives: {} inside one another, {} entries, {} MiB unpacked in all (more for a larger tar or gzip file)",
        limits.archive_max_depth,
        limits.archive_max_entries,
        limits.archive_max_total_bytes / (1024 * 1024)
    );
    let _ = writeln!(
        text,
        "  files of more than {} MiB in archives: {} MiB of them held in memory at one time",
        limits.archive_max_entry_bytes / (1024 * 1024),
        limits.archive_max_large_bytes / (1024 * 1024)
    );

    let _ = writeln!(
        text,
        "\nNetwork: the program has no code that opens a connection. It reads files and writes the outputs \
         named on the command line, nothing else."
    );
    let _ = writeln!(
        text,
        "Scope: no result of this tool is a certification, and no finding is not proof that no cryptography \
         is present."
    );
    out(&text);
    Ok(exit::OK)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The fields are held against the schema where the document is made.
    #[test]
    fn the_json_says_how_far_the_sandbox_goes() {
        for (status, restricts, refused) in [
            (Status::Full { abi: 6 }, true, Some(true)),
            (Status::Partial { abi: 1 }, true, Some(true)),
            (Status::None("an old kernel".to_string()), false, None),
            (Status::Off, false, None),
        ] {
            let document = as_json(&status, refused);
            let sandbox = &document["sandbox"];
            assert_eq!(sandbox["state"], json!(status.text()));
            assert_eq!(sandbox["restrictsFiles"], json!(restricts), "{status:?}");
            assert_eq!(sandbox["fileOutsideRefused"], json!(refused));
        }
    }
}
