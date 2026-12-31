//! The command line.

mod assess;
mod diff;
mod doctor;
mod mcp;
mod merge;
mod outputs;
mod plan;
mod rules;
mod scan;
mod validate;

use crate::about::About;
use crate::error::{exit, Error, Result};
use crate::fsio;
use crate::model::Severity;
use crate::output::Format;
use crate::scan::now_unix;
use clap::{Args, Parser, Subcommand};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// The largest SBOM, CBOM or policy file read from the command line.
pub const MAX_DOCUMENT_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Parser)]
#[command(
    name = "qnsqy-cbom",
    version,
    about = "Finds the cryptography in files and writes a Cryptography Bill of Materials (CBOM).",
    long_about = "Finds keys, certificates, keystores, encrypted data and protocol settings in \
                  files and writes a Cryptography Bill of Materials (CBOM) in CycloneDX.\n\n\
                  It can add the result to an SBOM that exists, so that software and \
                  cryptography are in one file, and compare two results. It can also judge a CBOM \
                  that another tool wrote, by the same rules.\n\n\
                  It works offline, opens no network connection, changes nothing in the files it \
                  reads, and never writes key material to an output.\n\n\
                  No findings is not proof that no cryptography is present, and no result of \
                  this tool is a certification."
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Scan files and folders and report the cryptographic assets found
    Scan(Box<ScanArgs>),
    /// Judge a CBOM that exists, of this tool or of another, by the rules and
    /// policies of a scan
    Assess(AssessArgs),
    /// Add the cryptographic assets of a CBOM to an SBOM that exists
    Merge(MergeArgs),
    /// Compare two CBOMs: what is new, what is gone, what changed
    Diff(DiffArgs),
    /// Turn a CBOM into a plan: what to change first, how it can be changed,
    /// what has to be changed with it, and what stands in the way
    Plan(PlanArgs),
    /// Check a CBOM or SBOM against its official schema, offline
    Validate(ValidateArgs),
    /// List what the tool reads and the rules it applies
    Rules(FormatArgs),
    /// Show what this build can do on this system: the version, whether the
    /// restriction of the process is in force, the schemas inside
    Doctor(FormatArgs),
    /// Let an assistant on this computer use the tool: a server of the Model
    /// Context Protocol on standard input and output
    Mcp(McpArgs),
}

/// Arguments of `rules` and `doctor`.
#[derive(Debug, Args)]
pub struct FormatArgs {
    /// The format of the result: text or json. Default: text
    #[arg(long, value_name = "FORMAT")]
    pub format: Option<String>,
}

/// The number of `--max-entries`: at least one.
fn most_entries(text: &str) -> std::result::Result<usize, String> {
    match text.parse() {
        Ok(0) => Err("at least 1".to_string()),
        Ok(most) => Ok(most),
        Err(_) => Err("not a number of entries".to_string()),
    }
}

/// Whether a result is asked for as JSON, where text is the other choice.
fn wants_json(format: Option<&str>, what: &str) -> Result<bool> {
    match format.map(str::to_ascii_lowercase).as_deref() {
        None | Some("text" | "txt") => Ok(false),
        Some("json") => Ok(true),
        Some(other) => Err(Error::Usage(format!(
            "unknown format {other:?} for {what}; use text or json"
        ))),
    }
}

/// Arguments of `mcp`.
#[derive(Debug, Args)]
pub struct McpArgs {
    /// A folder that may be read, with everything below it; may be given
    /// several times. Without one the server starts and reads no file
    #[arg(long, value_name = "FOLDER")]
    pub root: Vec<PathBuf>,

    /// The one folder in which the assistant may have results written as new
    /// files. No file there is replaced. Without it nothing is written
    #[arg(long, value_name = "FOLDER")]
    pub write_to: Option<PathBuf>,

    /// The most seconds that one scan may take. A scan that reaches them
    /// gives what it found until then, and says that it is not whole
    #[arg(long, value_name = "SECONDS", default_value_t = 300,
          value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub max_seconds: u64,

    /// Restrict the process (Linux) before the first request is read, so that
    /// it can only read the folders of --root and only write in that of
    /// --write-to: auto (when the system offers it), require (stop when it is
    /// not in force in full), off
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,

    /// Print no note to standard error
    #[arg(short, long)]
    pub quiet: bool,
}

/// Arguments of `scan`.
#[derive(Debug, Args)]
pub struct ScanArgs {
    /// Files and folders to scan
    #[arg(value_name = "PATH")]
    #[cfg_attr(target_os = "linux", arg(required_unless_present = "running"))]
    #[cfg_attr(not(target_os = "linux"), arg(required = true))]
    pub paths: Vec<PathBuf>,

    /// Also inventory loaded libraries and kernel and CPU capabilities on Linux.
    /// With no PATH, read only the running system.
    #[cfg(target_os = "linux")]
    #[arg(long)]
    pub running: bool,

    /// Write the result to this file (on Linux and macOS created for the owner only;
    /// not replaced unless --force is given). "-" is standard output
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// The format of the result: text, cyclonedx, cyclonedx-1.6, spdx (2.3), spdx-3.0.1,
    /// sarif, markdown, csv, html, jsonl. Default: text on the terminal; with
    /// --output, the format the file name suggests, else cyclonedx
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,

    /// Write one more output, as FORMAT=FILE; may be given several times
    #[arg(long = "write", value_name = "FORMAT=FILE")]
    pub write: Vec<String>,

    /// Add the result to this SBOM (CycloneDX 1.4 to 1.7, or SPDX 2.2 or
    /// 2.3, in JSON) and write the merged SBOM as the result: one file with
    /// software and cryptography. The SBOM itself is not changed
    #[arg(long, value_name = "FILE", conflicts_with = "format")]
    pub sbom: Option<PathBuf>,

    /// With --sbom: remove the signature of a signed SBOM instead of
    /// refusing to add to it
    #[arg(long, requires = "sbom")]
    pub drop_signature: bool,

    /// Compare with this earlier CBOM and report what is new. With
    /// --fail-on, only new findings count
    #[arg(long, value_name = "FILE")]
    pub baseline: Option<PathBuf>,

    /// Replace output files that exist. Only a normal file is replaced: a
    /// pipe or a device is written into, and a link is followed
    #[arg(long)]
    pub force: bool,

    /// Do not enter sub-folders
    #[arg(long)]
    pub no_recursive: bool,

    /// Stay on the file system of each path given
    #[arg(long)]
    pub one_file_system: bool,

    /// Leave out paths that match this pattern (as in a .gitignore, without
    /// negation); may be given several times
    #[arg(long, value_name = "PATTERN")]
    pub ignore: Vec<String>,

    /// Do not read the file .cbomignore of a scanned folder. Only the one in
    /// the folder that was named is read, and none in the folders below it
    #[arg(long)]
    pub no_ignore_file: bool,

    /// Do not look inside archives (ZIP, JAR, tar, gzip)
    #[arg(long)]
    pub no_archives: bool,

    /// Also search binary files (programs, firmware, databases, network
    /// captures) for certificates and keys that lie inside them. Every such
    /// file is read whole, which makes a scan much slower
    #[arg(long)]
    pub deep: bool,

    /// Do not read compiled programs for the libraries and the functions
    /// they can call
    #[arg(long)]
    pub no_programs: bool,

    /// Do not read program code for the calls of cryptographic functions
    #[arg(long)]
    pub no_code: bool,

    /// Add exact function-to-algorithm mappings for source and compiled programs
    #[arg(long, value_name = "FILE.json")]
    pub functions: Option<PathBuf>,

    /// Judge the result by a policy: a list of the algorithms allowed. A
    /// built-in name (cnsa-2.0, or cnsa-1.0 for the older list) or a JSON
    /// file of one's own; may be given several times
    #[arg(long, value_name = "NAME|FILE")]
    pub policy: Vec<String>,

    /// Exit with 1 when a finding is at or above this severity: critical,
    /// high, medium, low, info. Default: never
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,

    /// Exit with 3 when the scan is incomplete: files that could not be
    /// read, limits reached, ignored paths, archives that are not opened,
    /// and files that name cryptography in a form that is not read. Program
    /// code in a language that is not read counts only when it names
    /// cryptography; every report names the language in any case
    #[arg(long)]
    pub strict: bool,

    /// Also write the findings as CycloneDX "vulnerabilities" entries
    #[arg(long)]
    pub vulnerabilities: bool,

    /// The time of the scan, RFC 3339 (2026-11-28T12:00:00Z). Certificates
    /// are judged valid or expired against it. Default: the environment
    /// variable SOURCE_DATE_EPOCH, else now. With a fixed time the same
    /// files give the same output
    #[arg(long, value_name = "TIME")]
    pub timestamp: Option<String>,

    /// The serial number of the CBOM (urn:uuid:...). Default: random, or
    /// derived from the content when the time is fixed
    #[arg(long, value_name = "URN")]
    pub serial: Option<String>,

    /// Examine at most this many files of the disk. The files inside an
    /// archive do not count here: an archive has limits of its own, which
    /// `qnsqy-cbom doctor` shows
    #[arg(long, value_name = "N")]
    pub max_files: Option<u64>,

    /// Keep at most this many different entries, 100000 when nothing is given.
    /// A scan that finds more ends there, and says that it is not whole (with
    /// --strict: exit code 3). The two halves of a hybrid algorithm come on
    /// top. Each entry takes some memory
    #[arg(long, value_name = "N", value_parser = most_entries)]
    pub max_entries: Option<usize>,

    /// Read files up to this size whole, in bytes; of a larger text only the
    /// start is read, of any other file its start and its end
    #[arg(long, value_name = "BYTES")]
    pub max_file_size: Option<u64>,

    /// The most seconds that the scan may take. A scan that reaches them
    /// gives what it found until then, and says that it is not whole (with
    /// --strict: exit code 3). Without it a scan ends when all is read
    #[arg(long, value_name = "SECONDS",
          value_parser = clap::value_parser!(u64).range(1..=604_800))]
    pub max_seconds: Option<u64>,

    /// What the document is about
    #[command(flatten)]
    pub about: AboutArgs,

    /// Write the names of keys in saved lists of key services (AWS KMS, Azure
    /// Key Vault, Google Cloud KMS, Vault). They hold numbers of accounts and
    /// names of projects, so the result only says that they were withheld
    #[arg(long)]
    pub key_names: bool,

    /// Do not read the address, the branch and the commit of a git repository
    /// that lies at the top of a scanned folder
    #[arg(long)]
    pub no_repository: bool,

    /// Restrict the process before the first file is read, where the system
    /// can (Linux, with Landlock): no writing outside the folders of the
    /// outputs, no running of programs, no TCP connection. auto (the
    /// default), require (stop when it is not in force in full) or off
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,

    /// Print nothing but the result and errors
    #[arg(short, long)]
    pub quiet: bool,
}

/// What a document is about and who made it. The tool writes what is given
/// here and guesses nothing.
#[derive(Debug, Args)]
pub struct AboutArgs {
    /// The name of what is scanned, for the document. Default: the path
    #[arg(long, value_name = "NAME", conflicts_with = "sbom")]
    pub target_name: Option<String>,

    /// The version of what is scanned, for the document
    #[arg(long, value_name = "VERSION", conflicts_with = "sbom")]
    pub target_version: Option<String>,

    /// The organisation that makes what is scanned, for the document, as
    /// "Name" or "Name <mail address>"
    #[arg(long, value_name = "NAME", conflicts_with = "sbom")]
    pub target_producer: Option<String>,

    /// A person who made the document, as "Name" or "Name <mail address>";
    /// may be given several times
    #[arg(long, value_name = "NAME", conflicts_with = "sbom")]
    pub author: Vec<String>,

    /// The organisation that made the document, as "Name" or "Name <mail
    /// address>"
    #[arg(long, value_name = "NAME", conflicts_with = "sbom")]
    pub author_organization: Option<String>,
}

impl AboutArgs {
    /// What was given, checked.
    fn read(&self) -> Result<About> {
        About::given(
            self.target_name.as_deref(),
            self.target_version.as_deref(),
            self.target_producer.as_deref(),
            &self.author,
            self.author_organization.as_deref(),
        )
    }
}

/// Arguments of `assess`.
#[derive(Debug, Args)]
pub struct AssessArgs {
    /// The CBOM to judge: a CycloneDX 1.6 or 1.7 file in JSON, written by
    /// this tool or by another (a tool that reads source code, for one). It
    /// is not changed
    #[arg(value_name = "CBOM")]
    pub cbom: PathBuf,

    /// Write the result to this file (on Linux and macOS created for the owner only;
    /// not replaced unless --force is given). "-" is standard output
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// The format of the result: text, cyclonedx (the document itself, with
    /// the findings added to each asset), spdx (2.3), spdx-3.0.1, sarif, markdown, csv, html,
    /// jsonl. Default: text on the terminal; with --output, the format the
    /// file name suggests, else cyclonedx
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,

    /// Write one more output, as FORMAT=FILE; may be given several times
    #[arg(long = "write", value_name = "FORMAT=FILE")]
    pub write: Vec<String>,

    /// Replace output files that exist. Only a normal file is replaced: a
    /// pipe or a device is written into, and a link is followed
    #[arg(long)]
    pub force: bool,

    /// Judge the assets by a policy too: a list of the algorithms allowed.
    /// A built-in name (cnsa-2.0, or cnsa-1.0 for the older list) or a JSON
    /// file of one's own; may be given several times
    #[arg(long, value_name = "NAME|FILE")]
    pub policy: Vec<String>,

    /// Exit with 1 when a finding is at or above this severity: critical,
    /// high, medium, low, info. Default: never
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,

    /// The time of the assessment, RFC 3339. A certificate that states no
    /// state is judged valid or expired against it. Default: the
    /// environment variable SOURCE_DATE_EPOCH, else now
    #[arg(long, value_name = "TIME")]
    pub timestamp: Option<String>,

    /// Restrict the process before the document is read, as `scan` does:
    /// auto (the default), require or off
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,

    /// Print nothing but the result and errors
    #[arg(short, long)]
    pub quiet: bool,
}

/// Arguments of `merge`.
#[derive(Debug, Args)]
pub struct MergeArgs {
    /// The SBOM to add to: CycloneDX 1.4 to 1.7, or SPDX 2.2 or 2.3, in
    /// JSON. It is not changed
    #[arg(value_name = "SBOM")]
    pub sbom: PathBuf,

    /// The CBOM whose cryptographic assets are added: a CycloneDX file
    /// written by this tool, or the result of `assess` for a CBOM of
    /// another tool
    #[arg(value_name = "CBOM")]
    pub cbom: PathBuf,

    /// With --join: more CBOMs
    #[arg(value_name = "MORE", requires = "join")]
    pub more: Vec<PathBuf>,

    /// Join CBOMs into one, in place of adding to an SBOM: every file given is
    /// a CycloneDX 1.6 or 1.7 CBOM, of this tool or of another. Each keeps its
    /// own settings, programs and relations under its name; an algorithm, a
    /// certificate or a key that several hold stands once, with the places of
    /// all. With --link: only an overview that points at each file
    #[arg(long, conflicts_with = "drop_signature")]
    pub join: bool,

    /// Write the merged SBOM, or with --link the CBOM, to this file. Default,
    /// and with "-": standard output
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Replace the output file when it exists. Only a normal file is
    /// replaced: a pipe or a device is written into, and a link is followed
    #[arg(long)]
    pub force: bool,

    /// Remove the signature of a signed SBOM instead of refusing to add to
    /// it. With --link: the signature of the CBOM
    #[arg(long)]
    pub drop_signature: bool,

    /// Leave the SBOM as it is, with its signature, and write the CBOM with a
    /// link to it (BOM-Link) and its SHA-256
    #[arg(long)]
    pub link: bool,

    /// The time of the merge, RFC 3339. Default: the environment variable
    /// SOURCE_DATE_EPOCH, else now
    #[arg(long, value_name = "TIME")]
    pub timestamp: Option<String>,

    /// Print nothing but the result and errors
    #[arg(short, long)]
    pub quiet: bool,
}

/// Arguments of `diff`.
#[derive(Debug, Args)]
pub struct DiffArgs {
    /// The earlier CBOM (a CycloneDX file written by this tool, or an SBOM
    /// one was merged into)
    #[arg(value_name = "OLD")]
    pub old: PathBuf,

    /// The later CBOM
    #[arg(value_name = "NEW")]
    pub new: PathBuf,

    /// The format of the result: text or json. Default: text
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,

    /// Write the result to this file. Default, and with "-": standard output
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Replace the output file when it exists. Only a normal file is
    /// replaced: a pipe or a device is written into, and a link is followed
    #[arg(long)]
    pub force: bool,

    /// Exit with 1 when a new finding is at or above this severity:
    /// critical, high, medium, low, info. Default: never
    #[arg(long, value_name = "SEVERITY")]
    pub fail_on: Option<String>,
}

/// Arguments of `plan`.
#[derive(Debug, Args)]
pub struct PlanArgs {
    /// The CBOM to plan from: a CycloneDX 1.6 or 1.7 file in JSON, written by
    /// this tool or by another. It is not changed
    #[arg(value_name = "CBOM")]
    pub cbom: PathBuf,

    /// How many years data has to stay secret. Together with
    /// --migration-years the plan then says whether that time is long enough:
    /// a scenario with these numbers, not a prediction
    #[arg(long, value_name = "YEARS", value_parser = clap::value_parser!(u16).range(0..=200))]
    pub data_years: Option<u16>,

    /// How many years the migration takes
    #[arg(long, value_name = "YEARS", value_parser = clap::value_parser!(u16).range(0..=200))]
    pub migration_years: Option<u16>,

    /// The year from which a quantum computer is to be reckoned with in that
    /// scenario. Default: 2032, the year after which NIST plans to disallow
    /// RSA and elliptic curves in general
    #[arg(long, value_name = "YEAR", value_parser = clap::value_parser!(u16).range(2000..=2300))]
    pub horizon: Option<u16>,

    /// The format of the result: text, json, csv, markdown or html. Default:
    /// text on the terminal; with --output, the format the file name suggests,
    /// else text
    #[arg(short, long, value_name = "FORMAT")]
    pub format: Option<String>,

    /// Write the result to this file. Default, and with "-": standard output
    #[arg(short, long, value_name = "FILE")]
    pub output: Option<PathBuf>,

    /// Replace the output file when it exists. Only a normal file is
    /// replaced: a pipe or a device is written into, and a link is followed
    #[arg(long)]
    pub force: bool,

    /// Plan by a policy too: a built-in name (cnsa-2.0, or cnsa-1.0 for the
    /// older list) or a JSON file of one's own; may be given several times
    #[arg(long, value_name = "NAME|FILE")]
    pub policy: Vec<String>,

    /// The time of the plan, RFC 3339. Default: the environment variable
    /// SOURCE_DATE_EPOCH, else now
    #[arg(long, value_name = "TIME")]
    pub timestamp: Option<String>,

    /// Restrict the process before the document is read, as `scan` does:
    /// auto (the default), require or off
    #[arg(long, value_name = "MODE")]
    pub sandbox: Option<String>,

    /// Print nothing but the result and errors
    #[arg(short, long)]
    pub quiet: bool,
}

/// Arguments of `validate`.
#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// The CBOM or SBOM to check
    #[arg(value_name = "FILE")]
    pub file: PathBuf,

    /// The schema to check against: cyclonedx-1.4 to cyclonedx-1.7,
    /// spdx-2.3, spdx-3.0.1, sarif-2.1.0. Default: what the file says it is
    #[arg(long, value_name = "SCHEMA")]
    pub schema: Option<String>,

    /// Also list which fields of a CycloneDX CBOM are empty that the standard
    /// and the guidelines of CERT-In (version 2.0, table 9) ask for: by type
    /// of asset, with a count and an example. It is a list, not a grade
    #[arg(long)]
    pub empty_fields: bool,
}

/// Run the command line. Returns the process exit code.
#[must_use]
pub fn run() -> u8 {
    let cli = match Cli::try_parse() {
        Ok(cli) => cli,
        Err(e) => {
            // clap prints help and version to standard output and usage
            // errors to standard error itself.
            let code = if e.use_stderr() {
                exit::USAGE
            } else {
                exit::OK
            };
            let _ = e.print();
            return code;
        }
    };
    let result: Result<u8> = match cli.command {
        Command::Scan(args) => scan::run(&args),
        Command::Assess(args) => assess::run(&args),
        Command::Merge(args) => merge::run(&args),
        Command::Diff(args) => diff::run(&args),
        Command::Plan(args) => plan::run(&args),
        Command::Validate(args) => validate::run(&args),
        Command::Rules(args) => rules::run(&args),
        Command::Doctor(args) => doctor::run(&args),
        Command::Mcp(args) => mcp::run(&args),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            report(&e);
            e.exit_code()
        }
    }
}

fn report(error: &Error) {
    eprintln!("qnsqy-cbom: {error}");
}

/// Print a line to standard output, ignoring a closed pipe.
pub(crate) fn out(text: &str) {
    use std::io::Write;
    let stdout = std::io::stdout();
    let mut lock = stdout.lock();
    let _ = lock.write_all(text.as_bytes());
    if !text.ends_with('\n') {
        let _ = lock.write_all(b"\n");
    }
}

/// A time given on the command line, else `SOURCE_DATE_EPOCH`, else now: in
/// seconds since 1970, and whether it was fixed by the user.
pub(crate) fn time_from(option: Option<&str>) -> Result<(i64, bool)> {
    if let Some(text) = option {
        let parsed = OffsetDateTime::parse(text, &Rfc3339).map_err(|e| {
            Error::Usage(format!(
                "--timestamp {text:?} is not an RFC 3339 time such as 2026-11-28T12:00:00Z: {e}"
            ))
        })?;
        return Ok((parsed.unix_timestamp(), true));
    }
    if let Ok(epoch) = std::env::var("SOURCE_DATE_EPOCH") {
        return Ok((seconds_of(&epoch)?, true));
    }
    Ok((now_unix(), false))
}

/// The value of `SOURCE_DATE_EPOCH`. One that no date can be written for is
/// refused: a document without its time would say nothing of it.
fn seconds_of(epoch: &str) -> Result<i64> {
    // The specification allows digits alone: no sign, no blank, no fraction.
    let digits = !epoch.is_empty() && epoch.bytes().all(|b| b.is_ascii_digit());
    let seconds = epoch
        .parse::<i64>()
        .ok()
        .filter(|_| digits)
        .ok_or_else(|| {
            Error::Usage(format!(
            "SOURCE_DATE_EPOCH is {epoch:?}, not a number of seconds since 1970 in digits alone"
        ))
        })?;
    if crate::readers::x509::rfc3339(seconds).is_none() {
        return Err(Error::Usage(format!(
            "SOURCE_DATE_EPOCH is {epoch:?}, which is no time before the year 10000"
        )));
    }
    Ok(seconds)
}

/// The severity named with `--fail-on`: `None` for never.
pub(crate) fn threshold_from(option: Option<&str>) -> Result<Option<Severity>> {
    match option {
        None | Some("never") => Ok(None),
        Some(word) => Severity::from_word(word).map(Some).ok_or_else(|| {
            Error::Usage(format!(
                "--fail-on {word:?}: use critical, high, medium, low, info or never"
            ))
        }),
    }
}

/// The format that the name of an output says. One that says none is
/// CycloneDX, and an ending that stands for something else is not passed over
/// without a word.
pub(crate) fn format_of(path: &Path, quiet: bool) -> Format {
    let name = path.to_string_lossy();
    Format::from_file_name(&name).unwrap_or_else(|| {
        if path.extension().is_some() && !quiet {
            eprintln!(
                "note: the ending of {} is none of a format that this tool writes, so CycloneDX \
                 is written; --format names another one",
                crate::error::terminal(&name)
            );
        }
        Format::CycloneDx
    })
}

/// Say that a document of another tool holds secrets that the result leaves
/// out, and that this is not a promise for every other text in it.
pub(crate) fn say_left_out(name: &str, secrets: usize) {
    if secrets > 0 {
        eprintln!(
            "note: {} holds {} that the result leaves out: the value of a key or a password, a \
             sign-in or a token in an address, or a property whose name says that it is one. A \
             secret that its place, name or look does not tell is not recognised and stays",
            crate::error::terminal(name),
            if secrets == 1 {
                "1 secret".to_string()
            } else {
                format!("{secrets} secrets")
            }
        );
    }
}

/// Say that the findings of a CBOM were made again by what holds since NIST
/// replaced its dates, for a result that is made from it or compared with it.
pub(crate) fn say_judged_again(name: &str) {
    eprintln!(
        "note: {} was judged by what NIST said before 30 December 2026. Its findings were made \
         again by what holds since that day; the file itself was not changed",
        crate::error::terminal(name)
    );
}

/// What a file that is named on the command line has to be.
#[derive(Clone, Copy)]
pub(crate) enum Wanted {
    Cbom,
    Sbom,
    /// One of the two.
    Either,
}

/// Read a CBOM named on the command line.
pub(crate) fn read_json(path: &Path) -> Result<serde_json::Value> {
    read_json_and_sum(path).map(|(document, _)| document)
}

/// Read a CBOM, and calculate the SHA-256 of its file.
pub(crate) fn read_json_and_sum(path: &Path) -> Result<(serde_json::Value, String)> {
    read_as(path, Wanted::Cbom)
}

/// Read an SBOM named on the command line, and calculate the SHA-256 of its
/// file.
pub(crate) fn read_sbom_and_sum(path: &Path) -> Result<(serde_json::Value, String)> {
    read_as(path, Wanted::Sbom)
}

fn read_as(path: &Path, wanted: Wanted) -> Result<(serde_json::Value, String)> {
    let bytes = read_list(path, wanted)?;
    crate::ingest::check_links(&bytes, &path.display().to_string())?;
    let document = parse_list(path, &bytes, wanted)?;
    Ok((document, crate::parse::hex(&Sha256::digest(&bytes))))
}

/// Read the file of a CBOM or of an SBOM named on the command line. Who names
/// the folder itself is told what belongs there.
pub(crate) fn read_list(path: &Path, wanted: Wanted) -> Result<Vec<u8>> {
    if path.is_dir() {
        return Err(Error::Refused(format!(
            "{} is a folder. {}",
            path.display(),
            what_belongs_here(path, wanted)
        )));
    }
    fsio::read_document(path, MAX_DOCUMENT_BYTES)
}

/// Read the JSON of a CBOM or of an SBOM.
pub(crate) fn parse_list(path: &Path, bytes: &[u8], wanted: Wanted) -> Result<serde_json::Value> {
    serde_json::from_slice(bytes).map_err(|e| {
        let way = match way_on(path, bytes, wanted) {
            Some(way) => format!(". {way}"),
            None => String::new(),
        };
        Error::invalid(
            path.display().to_string(),
            format!("not valid JSON: {e}{way}"),
        )
    })
}

/// The way on for somebody who named a file that is no JSON, by what its
/// beginning says. `None` when it is JSON with a mistake in it, or empty.
fn way_on(path: &Path, bytes: &[u8], wanted: Wanted) -> Option<String> {
    let marks: [&[u8]; 3] = [b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf"];
    let behind_a_mark = marks.iter().find_map(|mark| bytes.strip_prefix(*mark));
    // Without its zeros, what is ASCII in UTF-16 can be read like the rest.
    let start = behind_a_mark.unwrap_or(bytes).iter().take(4096);
    let start: Vec<u8> = start.copied().filter(|byte| *byte != 0).collect();
    let start = String::from_utf8_lossy(&start).to_ascii_lowercase();
    let start = start.trim_start();
    if start.is_empty() || start.starts_with(['{', '[']) {
        return behind_a_mark.map(|_| {
            "The file begins with a byte order mark, which JSON does not have. Windows PowerShell \
             writes one with >, and --output does not"
                .to_string()
        });
    }
    let another_form = ["cyclonedx.org/schema/bom", "spdxversion", "spdx.org/rdf"];
    if matches!(wanted, Wanted::Sbom) || !another_form.iter().any(|name| start.contains(name)) {
        return Some(what_belongs_here(path, wanted));
    }
    Some("CycloneDX and SPDX are read in JSON only".to_string())
}

/// What the command reads in place of this folder or this file, and for a CBOM
/// the command that makes one of it.
fn what_belongs_here(path: &Path, wanted: Wanted) -> String {
    let reads = match wanted {
        Wanted::Cbom => "This command reads a CBOM, the file that a scan writes. Make one first",
        Wanted::Either => "This command checks a CBOM or an SBOM in JSON. To make a CBOM",
        Wanted::Sbom => {
            return "The SBOM has to be a file in JSON: CycloneDX 1.4 to 1.7, or SPDX 2.2 or 2.3"
                .to_string()
        }
    };
    let word = as_a_word(&path.display().to_string(), cfg!(windows));
    let word = word.unwrap_or_else(|| {
        let what = if path.is_dir() { "FOLDER" } else { "FILE" };
        what.to_string()
    });
    format!("{reads}: qnsqy-cbom scan {word} --output cbom.json")
}

/// A path as one word of a command that somebody copies: as it is, or within
/// double quotes, which the command prompt and PowerShell of Windows and the
/// shells of Linux and macOS read alike. `None` for a name that one of them
/// could take for something else even there.
fn as_a_word(name: &str, windows: bool) -> Option<String> {
    // On Windows a backslash stands between the folders. Elsewhere a shell
    // takes it out.
    let bare = |c: char| c.is_alphanumeric() || "/:._-+~".contains(c) || (windows && c == '\\');
    let quoted = |c: char| bare(c) || " ()',;=&@#[]{}".contains(c);
    if name.is_empty() || name.starts_with('-') {
        return None;
    }
    // At the beginning `~` is the folder of the user.
    if name.chars().all(bare) && !name.starts_with('~') {
        return Some(name.to_string());
    }
    // A backslash before the closing quote would take the quote into the name.
    let name = if windows {
        name.trim_end_matches('\\')
    } else {
        name
    };
    name.chars().all(quoted).then(|| format!("\"{name}\""))
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    /// A normal path stands in the command as it is, also the short form that
    /// Windows gives a long name. One with spaces stands in quotes, and one
    /// that a shell could read as something else is not repeated.
    #[test]
    fn a_path_is_one_word_of_the_command_that_is_shown() {
        for (windows, name, word) in [
            (true, r"C:\Users\me\project", Some(r"C:\Users\me\project")),
            (
                true,
                r"C:\Users\RUNNER~1\AppData\Local\Temp\.tmp29WQTI\tree",
                Some(r"C:\Users\RUNNER~1\AppData\Local\Temp\.tmp29WQTI\tree"),
            ),
            (true, r"\\server\share\app", Some(r"\\server\share\app")),
            (
                true,
                r"C:\Program Files (x86)\Shop",
                Some(r#""C:\Program Files (x86)\Shop""#),
            ),
            (true, "C:\\my shop\\", Some(r#""C:\my shop""#)),
            (true, r"C:\100%\shop", None),
            (false, "/srv/app", Some("/srv/app")),
            (false, "gr\u{f6}\u{df}e.conf", Some("gr\u{f6}\u{df}e.conf")),
            (false, "/srv/my shop", Some("\"/srv/my shop\"")),
            (false, "~old", Some("\"~old\"")),
            (false, r"my\shop", None),
            (false, "$HOME/shop", None),
            (false, "a`b`", None),
            (false, "a\"b", None),
            (false, "a!b", None),
            (false, "a\nb", None),
            (false, "a\u{202e}b", None),
            (false, "--help", None),
            (false, "", None),
        ] {
            assert_eq!(as_a_word(name, windows).as_deref(), word, "{name:?}");
        }
    }

    #[test]
    fn a_time_that_cannot_be_written_is_refused() {
        assert_eq!(seconds_of("0").unwrap(), 0);
        assert_eq!(seconds_of("253402300799").unwrap(), 253_402_300_799);
        for epoch in [
            "253402300800",
            "9223372036854775807",
            "-99999999999999",
            "1.5",
            "",
            "-1",
            "-0",
            "+1700000000",
            " 1700000000",
            "1700000000 ",
            "1700000000\n",
            "\u{0661}",
        ] {
            assert!(
                matches!(seconds_of(epoch), Err(Error::Usage(_))),
                "{epoch:?}"
            );
        }
    }

    #[test]
    fn repair_archive_dependency_lists_are_checked_before_allocating_the_tree() {
        let mut raw = String::from(
            r#"{"dependencies":[{"ref":"a","dependsOn":["b"]},{"ref":"c","provides":["a""#,
        );
        raw.push_str(&r#","b""#.repeat(2_999_999));
        raw.push_str("]}]}");
        assert!(crate::ingest::check_links(raw.as_bytes(), "test").is_err());
        assert!(crate::ingest::check_links(
            br#"{"dependencies":[{"ref":"a","dependsOn":["b"]}]}"#,
            "test"
        )
        .is_ok());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn running_is_optional_and_can_be_the_only_source() {
        assert!(Cli::try_parse_from(["qnsqy-cbom", "scan"]).is_err());
        for (args, expected) in [
            (vec!["scan", "--running"], true),
            (vec!["scan", "."], false),
            (vec!["scan", "--running", "."], true),
        ] {
            let cli = Cli::try_parse_from(std::iter::once("qnsqy-cbom").chain(args)).unwrap();
            let Command::Scan(scan) = cli.command else {
                panic!("scan expected")
            };
            assert_eq!(scan.running, expected);
        }
    }

    #[test]
    fn the_command_line_definition_is_consistent() {
        Cli::command().debug_assert();
    }

    #[test]
    fn thresholds_and_times() {
        assert_eq!(threshold_from(None).unwrap(), None);
        assert_eq!(threshold_from(Some("never")).unwrap(), None);
        assert_eq!(threshold_from(Some("HIGH")).unwrap(), Some(Severity::High));
        assert!(threshold_from(Some("loud")).is_err());
        assert_eq!(
            time_from(Some("2026-01-01T00:00:00Z")).unwrap(),
            (1_767_225_600, true)
        );
        assert!(time_from(Some("yesterday")).is_err());
    }

    #[test]
    fn scan_options_that_do_not_go_together_are_refused() {
        assert!(Cli::try_parse_from([
            "qnsqy-cbom",
            "scan",
            ".",
            "--sbom",
            "s.json",
            "--format",
            "sarif"
        ])
        .is_err());
        assert!(Cli::try_parse_from(["qnsqy-cbom", "scan", ".", "--drop-signature"]).is_err());
        assert!(Cli::try_parse_from([
            "qnsqy-cbom",
            "scan",
            ".",
            "--sbom",
            "s.json",
            "--drop-signature"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["qnsqy-cbom", "merge", "sbom.json"]).is_err());
        assert!(Cli::try_parse_from([
            "qnsqy-cbom",
            "assess",
            "theirs.json",
            "--policy",
            "cnsa-2.0",
            "--fail-on",
            "high"
        ])
        .is_ok());
        assert!(Cli::try_parse_from(["qnsqy-cbom", "assess"]).is_err());
        assert!(
            Cli::try_parse_from(["qnsqy-cbom", "scan", ".", "--sandbox", "require", "--deep"])
                .is_ok()
        );
        assert!(Cli::try_parse_from(["qnsqy-cbom", "doctor"]).is_ok());
        assert!(Cli::try_parse_from([
            "qnsqy-cbom",
            "diff",
            "a.json",
            "b.json",
            "--fail-on",
            "high"
        ])
        .is_ok());
    }
}
