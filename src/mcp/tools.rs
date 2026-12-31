//! The tools: what each takes, and what it does. They do what the commands of
//! the same purpose do, with the same code.

use super::answers::{self, put, Page, Refusal, FROM_CBOM, MARKED, NAME, SENTENCE, STATEMENT};
use super::protocol::Version;
use super::text::clean;
use super::{schemas, Settings};
use crate::assess::policy::{self, Policy, BUILT_IN};
use crate::assess::{assess, rules};
use crate::diff::{self, AssetView, FindingView};
use crate::error::{Error, Result as ToolResult};
use crate::fsio;
use crate::ingest;
use crate::limits::{hit, Limits, Watch};
use crate::model::{Inventory, Severity};
use crate::output::parts::CryptoParts;
use crate::output::{self, Format, RenderOptions};
use crate::plan::{self, Coverage, Plan, Scenario, Stage, Step};
use crate::readers::{x509::rfc3339, READERS};
use crate::scan::{scan_with, ScanOptions};
use crate::validate::{self, Schema, FORMAT_ONLY};
use serde_json::{json, Map, Value};
use std::collections::{BTreeSet, VecDeque};
use std::io::Read as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use time::OffsetDateTime;

/// The largest document that is read, in bytes.
const LARGEST_DOCUMENT: u64 = 64 * 1024 * 1024;
/// The most results that are kept.
const MOST_RESULTS: usize = 4;
/// The most assets, places and findings in all results that are kept. The
/// newest result is kept whatever its size.
const MOST_KEPT: usize = 2_000_000;
/// The most findings in the first answer about a result.
const FIRST_FINDINGS: usize = 20;
/// The most entries of a list beside the pages.
const FEW: usize = 20;
/// The most entries of one page.
const MOST_IN_PAGE: u64 = 100;

/// What an argument may be.
enum Kind {
    /// A text
    Text,
    /// A whole number, and what stands there when none is given
    Number(u64, u64, Option<u64>),
    /// The seconds of a scan: at most those of the server
    Seconds,
    /// One word of a list
    Word(&'static [&'static str], Option<&'static str>),
    /// Different words of a list
    Words(&'static [&'static str]),
    /// Yes or no
    Flag(bool),
}

/// What a tool takes.
struct Argument {
    name: &'static str,
    kind: Kind,
    required: bool,
    about: &'static str,
}

const fn takes(name: &'static str, kind: Kind, about: &'static str) -> Argument {
    Argument {
        name,
        kind,
        required: false,
        about,
    }
}

const fn needs(name: &'static str, kind: Kind, about: &'static str) -> Argument {
    Argument {
        name,
        kind,
        required: true,
        about,
    }
}

type Run = fn(&mut Tools, &Task<'_>, &Arguments) -> Result<Map<String, Value>, Refusal>;

/// One tool.
struct Tool {
    name: &'static str,
    title: &'static str,
    about: &'static str,
    takes: &'static [Argument],
    gives: fn() -> Value,
    run: Run,
    /// Whether it writes a file
    writes: bool,
}

const POLICIES: Argument = takes(
    "policies",
    Kind::Words(BUILT_IN),
    "Also judge by these built-in policies. list_rules says what they are.",
);
const OFFSET: Argument = takes(
    "offset",
    Kind::Number(0, 1_000_000_000, Some(0)),
    "How many entries to pass over: 0, or next_offset of the answer before.",
);
const LIMIT: Argument = takes(
    "limit",
    Kind::Number(1, MOST_IN_PAGE, Some(25)),
    "The most entries in this answer.",
);
const PATH: &str = "It has to be in a folder that was allowed when the server was started; \
                    describe_build lists them. A path that is not absolute is looked up in them.";

/// Every tool, in the order in which they are listed.
static TOOLS: &[Tool] = &[
    Tool {
        name: "scan_files",
        title: "Scan files for cryptography",
        about: "Looks through a folder, or at one file, on this computer: keys, certificates, \
                keystores, encrypted data, protocol settings, and calls of cryptographic functions \
                in programs and program code. Judges what it finds by published rules. The answer \
                has counts, what was not read, and the findings of the highest severity. The whole \
                result stays in this server under the name in the member result: read_result gives \
                it by page, plan_migration makes a plan from it. A scan ends when its time is \
                over, and the answer then says so.",
        takes: &[
            needs("path", Kind::Text, PATH),
            takes(
                "max_seconds",
                Kind::Seconds,
                "The time for this scan. What it did not reach by then is not in the result.",
            ),
            takes(
                "use_ignore_file",
                Kind::Flag(true),
                "Whether to leave out what a file .cbomignore at the top of the folder names. The \
                 answer says how much was left out.",
            ),
            POLICIES,
        ],
        gives: schemas::scan,
        run: scan_files,
        writes: false,
    },
    Tool {
        name: "assess_cbom",
        title: "Judge a CBOM",
        about: "Reads a Cryptography Bill of Materials (CycloneDX 1.6 or 1.7 in JSON), of this \
                tool or of another, and judges the assets that it lists by the rules of a scan. The \
                files behind it are not read. The whole result stays in this server under the name \
                in the member result.",
        takes: &[needs("path", Kind::Text, PATH), POLICIES],
        gives: schemas::assessment,
        run: assess_cbom,
        writes: false,
    },
    Tool {
        name: "read_result",
        title: "Read more of a result",
        about: "Gives a result of scan_files or assess_cbom by page: its findings, its assets, or, \
                for a scan, the paths that were not read whole. The server keeps the last results \
                only.",
        takes: &[
            needs(
                "result",
                Kind::Text,
                "The name from the member result of an earlier answer.",
            ),
            takes(
                "part",
                Kind::Word(&["findings", "assets", "not_read"], Some("findings")),
                "What to read.",
            ),
            takes(
                "minimum_severity",
                Kind::Word(&["info", "low", "medium", "high", "critical"], Some("info")),
                "For findings: leave out those below this severity.",
            ),
            OFFSET,
            LIMIT,
        ],
        gives: schemas::page,
        run: read_result,
        writes: false,
    },
    Tool {
        name: "compare_cboms",
        title: "Compare two CBOMs",
        about: "Says what is new, what is gone and what changed from an older CBOM to a newer one: \
                assets and findings. Both are files (CycloneDX 1.6 or 1.7 in JSON, both in the same \
                version).",
        takes: &[
            needs("old", Kind::Text, PATH),
            needs("new", Kind::Text, PATH),
            takes(
                "offset",
                Kind::Number(0, 1_000_000_000, Some(0)),
                "How many entries of every list to pass over: 0, or next_offset of the answer before.",
            ),
            takes(
                "limit",
                Kind::Number(1, MOST_IN_PAGE, Some(10)),
                "The most entries of every list in this answer.",
            ),
        ],
        gives: schemas::comparison,
        run: compare_cboms,
        writes: false,
    },
    Tool {
        name: "plan_migration",
        title: "Make a plan",
        about: "Turns a CBOM, or a result of this server, into steps: what to change first, how it \
                can be changed, what has to be changed with it, and what stands in the way. Give \
                either path or result. With data_years and migration_years it also works out until \
                when the change has to be finished.",
        takes: &[
            takes("path", Kind::Text, PATH),
            takes(
                "result",
                Kind::Text,
                "The name from the member result of an earlier answer.",
            ),
            takes(
                "policies",
                Kind::Words(BUILT_IN),
                "With path: also judge by these built-in policies. A result keeps those that it was \
                 judged by.",
            ),
            takes(
                "data_years",
                Kind::Number(0, 200, None),
                "How many years data has to stay secret. The user has to say it.",
            ),
            takes(
                "migration_years",
                Kind::Number(0, 200, None),
                "How many years the change takes. The user has to say it.",
            ),
            takes(
                "horizon",
                Kind::Number(2000, 2300, None),
                "The year from which a quantum computer is reckoned with. Without it: 2032, a date \
                 of policy (NIST plans to disallow RSA and elliptic curves after it), not a \
                 forecast.",
            ),
            OFFSET,
            LIMIT,
        ],
        gives: schemas::plan,
        run: plan_migration,
        writes: false,
    },
    Tool {
        name: "validate_document",
        title: "Check a document against its schema",
        about: "Checks a CBOM, an SBOM or a SARIF file against the official schema inside this \
                program: CycloneDX 1.4 to 1.7, SPDX 2.3 and 3.0.1, SARIF 2.1.0, all in JSON. It is \
                about the form of the document, not about whether what it says is true or whole.",
        takes: &[
            needs("path", Kind::Text, PATH),
            takes(
                "schema",
                Kind::Word(
                    &[
                        "cyclonedx-1.4",
                        "cyclonedx-1.5",
                        "cyclonedx-1.6",
                        "cyclonedx-1.7",
                        "spdx-2.3",
                        "spdx-3.0.1",
                        "sarif-2.1.0",
                    ],
                    None,
                ),
                "The schema to check against. Without it: the one that the document names.",
            ),
            OFFSET,
            LIMIT,
        ],
        gives: schemas::validation,
        run: validate_document,
        writes: false,
    },
    Tool {
        name: "list_rules",
        title: "List the rules",
        about: "Lists the rules that a finding can come from, and the built-in policies.",
        takes: &[],
        gives: schemas::rules,
        run: list_rules,
        writes: false,
    },
    Tool {
        name: "describe_build",
        title: "What this server can do",
        about: "Says which version runs, which folders it may read, whether the restriction of the \
                process is in force, what is looked for in files, and the bounds of a scan.",
        takes: &[],
        gives: schemas::build,
        run: describe_build,
        writes: false,
    },
    Tool {
        name: WRITES,
        title: "Write a result to a file",
        about: "Writes a whole result of this server as a new file in the one folder that was \
                allowed for it: as a CBOM, an SPDX document or a report. A file that exists is not \
                replaced.",
        takes: &[
            needs(
                "result",
                Kind::Text,
                "The name from the member result of an earlier answer.",
            ),
            needs(
                "file",
                Kind::Text,
                concat!(
                    "A plain name, without a folder. Its ending says the format: ",
                    super::access::endings!()
                ),
            ),
        ],
        gives: schemas::saved,
        run: save_result,
        writes: true,
    },
];

/// The tools of this server: the one that writes only when a folder was
/// allowed for it.
fn offered(settings: &Settings) -> impl Iterator<Item = &'static Tool> {
    let may_write = !settings.access.writable().is_empty();
    TOOLS.iter().filter(move |tool| may_write || !tool.writes)
}

/// Whether there is a tool of this name.
pub(super) fn is_offered(settings: &Settings, name: &str) -> bool {
    offered(settings).any(|tool| tool.name == name)
}

/// The schema of what a tool takes.
fn input_schema(settings: &Settings, tool: &Tool) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    for argument in tool.takes {
        let mut schema = match &argument.kind {
            Kind::Text => json!({ "type": "string", "minLength": 1, "maxLength": 4096 }),
            Kind::Number(least, most, usual) => {
                let mut schema = json!({ "type": "integer", "minimum": least, "maximum": most });
                if let (Some(schema), Some(usual)) = (schema.as_object_mut(), usual) {
                    put(schema, "default", usual);
                }
                schema
            }
            Kind::Seconds => json!({
                "type": "integer", "minimum": 1, "maximum": settings.seconds,
                "default": settings.seconds
            }),
            Kind::Word(words, usual) => {
                let mut schema = json!({ "type": "string", "enum": words });
                if let (Some(schema), Some(usual)) = (schema.as_object_mut(), usual) {
                    put(schema, "default", usual);
                }
                schema
            }
            Kind::Words(words) => json!({
                "type": "array", "items": { "type": "string", "enum": words }, "uniqueItems": true
            }),
            Kind::Flag(usual) => json!({ "type": "boolean", "default": usual }),
        };
        if let Some(schema) = schema.as_object_mut() {
            put(schema, "description", argument.about);
        }
        properties.insert(argument.name.to_string(), schema);
        if argument.required {
            required.push(argument.name);
        }
    }
    let mut schema = Map::new();
    put(&mut schema, "type", "object");
    put(&mut schema, "properties", properties);
    if !required.is_empty() {
        put(&mut schema, "required", required);
    }
    put(&mut schema, "additionalProperties", false);
    Value::Object(schema)
}

/// The list of the tools, as a version of the protocol has it.
pub(super) fn list(settings: &Settings, version: Version) -> Vec<Value> {
    offered(settings)
        .map(|tool| {
            let mut out = Map::new();
            put(&mut out, "name", tool.name);
            if version.has_structured_answers() {
                put(&mut out, "title", tool.title);
            }
            put(&mut out, "description", tool.about);
            put(&mut out, "inputSchema", input_schema(settings, tool));
            if version.has_structured_answers() {
                put(&mut out, "outputSchema", schemas::in_short(&(tool.gives)()));
            }
            if version.has_marks() {
                put(
                    &mut out,
                    "annotations",
                    json!({
                        "title": tool.title,
                        "readOnlyHint": !tool.writes,
                        "destructiveHint": false,
                        "idempotentHint": !tool.writes,
                        "openWorldHint": false
                    }),
                );
            }
            Value::Object(out)
        })
        .collect()
}

/// The whole schema of what a tool answers.
#[cfg(test)]
pub(super) fn whole_schema(name: &str) -> Value {
    let tool = TOOLS.iter().find(|tool| tool.name == name);
    tool.map(|tool| (tool.gives)()).unwrap_or_default()
}

/// The arguments of a call, after they were checked against what the tool
/// takes.
struct Arguments(Map<String, Value>);

impl Arguments {
    fn check(
        settings: &Settings,
        tool: &Tool,
        given: &Map<String, Value>,
    ) -> Result<Self, Refusal> {
        let wrong = |argument: &Argument, needed: &str| {
            Err(Refusal::new(format!(
                "The argument {} has to be {needed}.",
                argument.name
            )))
        };
        if given
            .keys()
            .any(|name| !tool.takes.iter().any(|argument| argument.name == name))
        {
            let names: Vec<&str> = tool.takes.iter().map(|argument| argument.name).collect();
            return Err(Refusal::new(match names.as_slice() {
                [] => format!("{} takes no argument.", tool.name),
                names => format!("{} takes only: {}.", tool.name, names.join(", ")),
            }));
        }
        let mut checked = Map::new();
        for argument in tool.takes {
            let Some(value) = given.get(argument.name).filter(|value| !value.is_null()) else {
                if argument.required {
                    return Err(Refusal::new(format!(
                        "The argument {} is missing.",
                        argument.name
                    )));
                }
                continue;
            };
            let number_in =
                |least: u64, most: u64| whole(value).is_some_and(|n| (least..=most).contains(&n));
            match &argument.kind {
                Kind::Text if !value.is_string() => return wrong(argument, "a text"),
                Kind::Number(least, most, _) if !number_in(*least, *most) => {
                    return wrong(argument, &format!("a whole number from {least} to {most}"))
                }
                Kind::Seconds if !number_in(1, settings.seconds) => {
                    return wrong(
                        argument,
                        &format!("a whole number from 1 to {}", settings.seconds),
                    )
                }
                Kind::Word(words, _) if !value.as_str().is_some_and(|w| words.contains(&w)) => {
                    return wrong(argument, &format!("one of: {}", words.join(", ")))
                }
                Kind::Words(words) => {
                    let list = value.as_array().map(Vec::as_slice).unwrap_or_default();
                    let different: BTreeSet<&str> = list
                        .iter()
                        .filter_map(Value::as_str)
                        .filter(|word| words.contains(word))
                        .collect();
                    if !value.is_array() || different.len() != list.len() {
                        return wrong(
                            argument,
                            &format!("a list of different words out of: {}", words.join(", ")),
                        );
                    }
                }
                Kind::Flag(_) if !value.is_boolean() => return wrong(argument, "true or false"),
                _ => {}
            }
            checked.insert(argument.name.to_string(), value.clone());
        }
        // What stands there when nothing is given.
        for argument in tool.takes {
            let usual = match &argument.kind {
                Kind::Number(_, _, Some(usual)) => json!(usual),
                Kind::Seconds => json!(settings.seconds),
                Kind::Word(_, Some(usual)) => json!(usual),
                Kind::Flag(usual) => json!(usual),
                _ => continue,
            };
            checked.entry(argument.name).or_insert(usual);
        }
        Ok(Self(checked))
    }

    fn text(&self, name: &str) -> Option<&str> {
        self.0.get(name).and_then(Value::as_str)
    }

    fn number(&self, name: &str) -> Option<u64> {
        self.0.get(name).and_then(whole)
    }

    fn flag(&self, name: &str) -> bool {
        self.0.get(name).and_then(Value::as_bool).unwrap_or(false)
    }

    /// The path of an argument, when it may be read.
    fn path(&self, task: &Task<'_>, name: &str) -> Result<std::path::PathBuf, Refusal> {
        task.settings
            .access
            .path(self.text(name).unwrap_or_default())
    }

    fn policies(&self) -> Result<Vec<Policy>, Refusal> {
        let names: Vec<String> = self
            .0
            .get("policies")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(Value::as_str)
            .map(str::to_string)
            .collect();
        named_policies(&names)
    }

    fn page(&self) -> Page {
        let of = |name| usize::try_from(self.number(name).unwrap_or(0)).unwrap_or(usize::MAX);
        Page {
            offset: of("offset"),
            limit: of("limit"),
        }
    }
}

/// A whole number that is not negative, also when it is written as `5.0`: a
/// schema calls that an integer too.
fn whole(value: &Value) -> Option<u64> {
    value.as_u64().or_else(|| {
        // Up to here every whole number has an exact value of this kind.
        const MOST: f64 = 9_007_199_254_740_992.0;
        value
            .as_f64()
            .filter(|n| n.fract() == 0.0 && (0.0..=MOST).contains(n))
            .map(|n| n as u64)
    })
}

/// Built-in policies. No file is read for them.
fn named_policies(names: &[String]) -> Result<Vec<Policy>, Refusal> {
    policy::load(names, |_| {
        Err(Error::Usage("no built-in policy".to_string()))
    })
    .map_err(|_| Refusal::new("There is no such built-in policy."))
}

/// The one tool that writes a file.
pub(super) const WRITES: &str = "save_result";

/// What a running tool is given besides its arguments.
pub(super) struct Task<'a> {
    pub settings: &'a Settings,
    /// Set when the result is not wanted any more
    pub stop: Arc<AtomicBool>,
    /// Told how many files were examined so far
    pub told: Arc<dyn Fn(u64) + Send + Sync>,
    /// Held while a file is written
    pub writing: &'a Mutex<()>,
}

impl Task<'_> {
    /// Asked before a result is kept: one that nobody wants would push out
    /// one that is still in use.
    fn is_wanted(&self) -> Result<(), Refusal> {
        if self.stop.load(Ordering::Relaxed) {
            return Err(Refusal::new("Stopped before it was done."));
        }
        Ok(())
    }
}

/// Where a result comes from.
enum Source {
    Scan,
    Cbom { coverage: Option<Coverage> },
}

/// A result that is kept.
struct Kept {
    /// Its name
    name: String,
    source: Source,
    inventory: Inventory,
    /// The time by which it was judged, and whether that time was given
    time: (i64, bool),
    /// The policies it was judged by
    policies: Vec<String>,
}

impl Kept {
    /// What it was not made from: said in every answer about it.
    fn put_gaps(&self, out: &mut Map<String, Value>) {
        match &self.source {
            Source::Scan => put(out, "not_read", answers::not_read(&self.inventory.scan)),
            Source::Cbom { coverage } => {
                put(out, "about_the_files", FROM_CBOM);
                put(out, "scan_behind_it", answers::coverage(coverage.as_ref()));
            }
        }
    }

    fn put_judgement(&self, out: &mut Map<String, Value>) {
        let findings = &self.inventory.findings;
        put(out, "assets", answers::asset_counts(&self.inventory));
        put(
            out,
            "findings",
            answers::by_severity(findings.iter().map(|f| f.severity)),
        );
        let worst: Vec<Value> = answers::in_order(findings, Severity::Info)
            .into_iter()
            .take(FIRST_FINDINGS)
            .map(answers::finding)
            .collect();
        put(
            out,
            "findings_not_shown",
            findings.len().saturating_sub(worst.len()),
        );
        put(out, "worst_findings", worst);
        put(out, "statement", STATEMENT);
    }

    /// Roughly how much memory it takes.
    fn weight(&self) -> usize {
        self.inventory
            .assets()
            .map(|asset| 1 + asset.occurrences.len())
            .sum::<usize>()
            .saturating_add(self.inventory.findings.len())
    }

    fn render(&self, settings: &Settings, format: Format) -> ToolResult<Vec<u8>> {
        let (time, fixed) = self.time;
        output::render(
            &self.inventory,
            format,
            &RenderOptions {
                timestamp: rfc3339(time).unwrap_or_default(),
                serial: None,
                reproducible: fixed,
                tool_sha256: settings.tool_sha256.clone(),
                findings_as_vulnerabilities: false,
            },
        )
    }
}

/// The tools with the results they keep. They run one after another.
#[derive(Default)]
pub(super) struct Tools {
    kept: VecDeque<Kept>,
}

impl Tools {
    /// Run a tool. The answer says how many folders may be read, and that
    /// nothing was read when there is none.
    pub(super) fn call(
        &mut self,
        task: &Task<'_>,
        name: &str,
        given: &Map<String, Value>,
    ) -> Result<Map<String, Value>, Refusal> {
        let tool = offered(task.settings)
            .find(|tool| tool.name == name)
            .ok_or_else(|| Refusal::new("There is no such tool."))?;
        let arguments = Arguments::check(task.settings, tool, given)?;
        (tool.run)(self, task, &arguments)
    }

    /// Keep a result under a new name. The name is drawn at random, so that
    /// one from an earlier run of the server never names another result.
    fn keep(&mut self, mut result: Kept) -> Result<&Kept, Refusal> {
        let mut bytes = [0u8; 8];
        getrandom::fill(&mut bytes)
            .map_err(|_| Refusal::new("The system gave no random bytes for a name."))?;
        result.name = format!("result-{}", crate::parse::hex(&bytes));
        self.kept.push_back(result);
        while self.kept.len() > 1
            && (self.kept.len() > MOST_RESULTS
                || self.kept.iter().map(Kept::weight).sum::<usize>() > MOST_KEPT)
        {
            self.kept.pop_front();
        }
        self.kept
            .back()
            .ok_or_else(|| Refusal::new("The result could not be kept."))
    }

    fn kept(&self, arguments: &Arguments) -> Result<&Kept, Refusal> {
        let name = arguments.text("result").unwrap_or_default();
        self.kept
            .iter()
            .find(|kept| kept.name == name)
            .ok_or_else(|| {
                Refusal::new(format!(
                    "This server holds no result of that name. It keeps the last {MOST_RESULTS} \
                     at most, and none from an earlier run. Scan or judge again."
                ))
            })
    }
}

/// The time by which things are judged, as the commands take it.
fn time() -> Result<(i64, bool), Refusal> {
    crate::cli::time_from(None).map_err(|_| {
        Refusal::new("SOURCE_DATE_EPOCH is set for this server and is not a number of seconds.")
    })
}

/// Read a JSON document. What is wrong with it is said without its content.
fn document(path: &Path) -> Result<Value, Refusal> {
    let refused = |e: &Error| Refusal::with("The document could not be read.", &e.reason());
    if path.is_dir() {
        return Err(Refusal::new("This is a folder, not a document."));
    }
    // Opened as a scanned file is. The commands wait for a pipe that the user
    // named: here one that lies among the files would hold up every request.
    let Some((file, about)) = fsio::open_regular(path).map_err(|e| refused(&e))? else {
        return Err(Refusal::new(super::access::NO_FILE));
    };
    let mut bytes = Vec::new();
    if about.len() <= LARGEST_DOCUMENT {
        file.take(LARGEST_DOCUMENT.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|e| refused(&Error::io(path, e)))?;
    }
    if about.len().max(bytes.len() as u64) > LARGEST_DOCUMENT {
        return Err(Refusal::new(format!(
            "The document has more than {} MiB, so it was not read. The commands take larger ones.",
            LARGEST_DOCUMENT >> 20
        )));
    }
    ingest::check_links(&bytes, "the document").map_err(|e| refused(&e))?;
    serde_json::from_slice(&bytes).map_err(|e| {
        Refusal::new(format!(
            "The document could not be read as JSON (line {}, column {}).",
            e.line(),
            e.column()
        ))
    })
}

fn shown(path: &Path) -> String {
    clean(&path.display().to_string(), SENTENCE)
}

fn judge(inventory: &mut Inventory, policies: &[Policy]) {
    if policies.is_empty() {
        return;
    }
    policy::apply(inventory, policies);
    let names: Vec<&str> = policies.iter().map(|p| p.id.as_str()).collect();
    inventory
        .scan
        .options
        .insert("policy".to_string(), names.join(","));
}

fn names_of(policies: &[Policy]) -> Vec<String> {
    policies.iter().map(|p| p.id.clone()).collect()
}

fn scan_files(
    tools: &mut Tools,
    task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let path = arguments.path(task, "path")?;
    let policies = arguments.policies()?;
    let time = time()?;
    let seconds = arguments
        .number("max_seconds")
        .unwrap_or(task.settings.seconds);
    let end = Instant::now().checked_add(Duration::from_secs(seconds));
    let (stop, told) = (Arc::clone(&task.stop), Arc::clone(&task.told));
    let mut options = ScanOptions::at(time.0);
    options.use_ignore_file = arguments.flag("use_ignore_file");
    options.limits.watch = Watch::new(move |files| {
        if stop.load(Ordering::Relaxed) {
            return Some(hit::STOPPED);
        }
        if let Some(files) = files {
            told(files);
        }
        end.is_some_and(|end| Instant::now() >= end)
            .then_some(hit::TIME)
    });
    let mut inventory = scan_with(None, std::slice::from_ref(&path), &options)
        .map_err(|e| Refusal::with("The scan could not be made.", &e.reason()))?;
    task.is_wanted()?;
    judge(&mut inventory, &policies);
    (task.told)(inventory.scan.files_examined);
    let kept = tools.keep(Kept {
        name: String::new(),
        source: Source::Scan,
        inventory,
        time,
        policies: names_of(&policies),
    })?;
    let scan = &kept.inventory.scan;
    let mut out = Map::new();
    put(&mut out, "result", &kept.name);
    put(
        &mut out,
        "files",
        json!({
            "examined": scan.files_examined,
            "with_assets": scan.files_with_assets,
            "programs_read": scan.program_files,
            "program_code_read": scan.code_files,
            "package_files_read": scan.package_files,
            "container_images": scan.images
        }),
    );
    kept.put_gaps(&mut out);
    kept.put_judgement(&mut out);
    put(&mut out, MARKED, json!({ "scanned": shown(&path) }));
    Ok(out)
}

fn assess_cbom(
    tools: &mut Tools,
    task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let path = arguments.path(task, "path")?;
    let policies = arguments.policies()?;
    let time = time()?;
    let json = document(&path)?;
    let coverage = Coverage::of_document(&json);
    // Checked before anything is added to the document.
    let problems = match validate::detect(&json) {
        Some(schema) => validate::errors_without_values(&json, schema)
            .map_err(|e| Refusal::with("The document could not be checked.", &e.reason()))?
            .len(),
        None => 0,
    };
    let mut document = ingest::read(
        json,
        "the document",
        time.0,
        Limits::default().max_occurrences,
    )
    .map_err(|e| Refusal::with("The document could not be judged.", &e.reason()))?;
    assess(&mut document.inventory);
    judge(&mut document.inventory, &policies);
    task.is_wanted()?;
    let suites = document
        .inventory
        .scan
        .options
        .get(ingest::SUITES_LEFT_WHOLE)
        .and_then(|count| count.parse::<u64>().ok());
    let about = json!({
        "format": format!("CycloneDX {}", match document.spec {
            output::cyclonedx::SpecVersion::V1_7 => "1.7",
            output::cyclonedx::SpecVersion::V1_6 => "1.6",
        }),
        "meets_its_schema": problems == 0,
        "problems_with_its_schema": problems,
        "assets_listed": document.assets,
        "assets_of_other_tools": document.of_other_tools,
        "algorithm_names_not_known": document.not_recognised.len(),
        "cipher_suites_not_taken_apart": suites.unwrap_or(0)
    });
    let names: Vec<String> = document
        .not_recognised
        .iter()
        .take(FEW)
        .map(|name| clean(name, NAME))
        .collect();
    let kept = tools.keep(Kept {
        name: String::new(),
        source: Source::Cbom { coverage },
        inventory: document.inventory,
        time,
        policies: names_of(&policies),
    })?;
    let mut out = Map::new();
    put(&mut out, "result", &kept.name);
    put(&mut out, "document", about);
    kept.put_gaps(&mut out);
    kept.put_judgement(&mut out);
    put(
        &mut out,
        MARKED,
        json!({ "document": shown(&path), "algorithm_names_not_known": names }),
    );
    Ok(out)
}

fn read_result(
    tools: &mut Tools,
    _task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let kept = tools.kept(arguments)?;
    let page = arguments.page();
    let part = arguments.text("part").unwrap_or("findings");
    let mut out = Map::new();
    put(&mut out, "result", &kept.name);
    put(&mut out, "part", part);
    let scan = &kept.inventory.scan;
    let mut left_out = 0;
    let (total, (entries, next)) =
        match part {
            "assets" => {
                let list: Vec<_> = kept.inventory.assets().collect();
                (list.len(), page.of(list.into_iter(), answers::asset))
            }
            "not_read" if matches!(kept.source, Source::Cbom { .. }) => return Err(Refusal::new(
                "This result was read from a CBOM, so it has no list of paths that were not read. \
                 The numbers that the CBOM states are in scan_behind_it of the other answers.",
            )),
            "not_read" => {
                let list = answers::paths_not_read(scan);
                // The scan names the first of them and counts the rest.
                left_out = scan
                    .unreadable_total
                    .saturating_add(scan.partly_read)
                    .saturating_add(scan.not_understood)
                    .saturating_sub(list.len() as u64);
                (list.len(), page.of(list.into_iter(), |entry| entry))
            }
            _ => {
                let least = arguments
                    .text("minimum_severity")
                    .and_then(Severity::from_word)
                    .unwrap_or(Severity::Info);
                let list = answers::in_order(&kept.inventory.findings, least);
                (list.len(), page.of(list.into_iter(), answers::finding))
            }
        };
    put(&mut out, "total", total);
    put(&mut out, "offset", page.offset);
    put(&mut out, "entries", entries);
    if let Some(next) = next {
        put(&mut out, "next_offset", next);
    }
    if left_out > 0 {
        put(&mut out, "counted_and_not_named", left_out);
    }
    kept.put_gaps(&mut out);
    put(&mut out, "statement", STATEMENT);
    Ok(out)
}

fn asset_view(asset: &AssetView) -> Value {
    let places: Vec<String> = asset
        .places
        .iter()
        .take(5)
        .map(|place| clean(place, SENTENCE))
        .collect();
    json!({
        "kind": clean(&asset.kind, NAME),
        "name": clean(&asset.name, NAME),
        "first_places": places
    })
}

/// A finding of a CBOM. Its rule is a word of the document, which can be any:
/// only one that this tool has stands beside the marked data.
fn finding_view(finding: &FindingView) -> Value {
    let mut marked = Map::new();
    put(&mut marked, "message", clean(&finding.message, SENTENCE));
    put(&mut marked, "asset", asset_view(&finding.asset));
    let mut out = Map::new();
    match rules::rule(&finding.rule) {
        Some(rule) => {
            put(&mut out, "rule", rule.id);
            put(&mut out, "title", rule.title);
        }
        None => put(&mut marked, "rule", clean(&finding.rule, NAME)),
    }
    put(&mut out, "severity", finding.severity.as_str());
    put(&mut out, MARKED, marked);
    Value::Object(out)
}

fn compare_cboms(
    _tools: &mut Tools,
    task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let page = arguments.page();
    let mut old = document(&arguments.path(task, "old")?)?;
    let mut new = document(&arguments.path(task, "new")?)?;
    let now = time().ok().and_then(|(time, _)| rfc3339(time));
    let again = ingest::judge_again_to_compare(&mut old, &mut new, &now.unwrap_or_default());
    let read = |name: &str, json: &Value| {
        let parts = CryptoParts::from_document(json, "the document").map_err(|e| {
            Refusal::with(
                format!("The document in the argument {name} could not be compared."),
                &e.reason(),
            )
        })?;
        Ok((Coverage::of_document(json), parts))
    };
    let (old_scan, old) = read("old", &old)?;
    let (new_scan, new) = read("new", &new)?;
    if old.spec != new.spec {
        return Err(Refusal::new(
            "The two documents are in different versions of CycloneDX, so they cannot be compared.",
        ));
    }
    let c = diff::compare(&old, &new);
    let mut next = None;
    let mut out = Map::new();
    put(
        &mut out,
        "assets",
        json!({
            "new": c.added.len(), "gone": c.removed.len(), "changed": c.changed.len(),
            "unchanged": c.unchanged
        }),
    );
    put(
        &mut out,
        "findings",
        json!({
            "new": answers::by_severity(c.new_findings.iter().map(|f| f.severity)),
            "gone": answers::by_severity(c.fixed_findings.iter().map(|f| f.severity)),
            "still_there": c.kept_findings
        }),
    );
    let worst_first = |list: &[FindingView]| {
        let mut list = list.to_vec();
        list.sort_by_key(|f| std::cmp::Reverse(f.severity));
        list
    };
    let marked = |asset: &AssetView| json!({ MARKED: asset_view(asset) });
    let mut list = |name: &str, (entries, after): (Vec<Value>, Option<usize>)| {
        put(&mut out, name, entries);
        next = next.max(after);
    };
    let new_findings = worst_first(&c.new_findings);
    list("new_findings", page.of(new_findings.iter(), finding_view));
    let gone_findings = worst_first(&c.fixed_findings);
    list("gone_findings", page.of(gone_findings.iter(), finding_view));
    list("new_assets", page.of(c.added.iter(), marked));
    list("gone_assets", page.of(c.removed.iter(), marked));
    list(
        "changed_assets",
        page.of(c.changed.iter(), |change| {
            let what: Vec<String> = change
                .what
                .iter()
                .take(FEW)
                .map(|what| clean(what, SENTENCE))
                .collect();
            json!({ MARKED: { "asset": asset_view(&change.asset), "what": what } })
        }),
    );
    if let Some(next) = next {
        put(&mut out, "next_offset", next);
    }
    for (name, judged_again) in [("old", again.0), ("new", again.1)] {
        if judged_again {
            let said = format!(
                "The document in the argument {name} was judged by what NIST said before 30 \
                 December 2026. Its findings were made again by what holds since that day, for \
                 this comparison. The file itself was not changed."
            );
            put(&mut out, "judged_again", said);
        }
    }
    put(&mut out, "about_the_files", FROM_CBOM);
    put(
        &mut out,
        "scan_behind_old",
        answers::coverage(old_scan.as_ref()),
    );
    put(
        &mut out,
        "scan_behind_new",
        answers::coverage(new_scan.as_ref()),
    );
    put(
        &mut out,
        "what_gone_means",
        "Gone means not listed in the newer CBOM. It can be repaired or removed, or the newer scan \
         did not read it.",
    );
    put(&mut out, "statement", STATEMENT);
    Ok(out)
}

/// The scenario that the arguments describe, as the plan command takes it.
fn scenario(arguments: &Arguments, now: i64) -> Result<Option<Scenario>, Refusal> {
    let of = |name: &str| arguments.number(name).and_then(|n| u16::try_from(n).ok());
    let horizon = of("horizon");
    let (data_years, migration_years) = match (of("data_years"), of("migration_years")) {
        (Some(data), Some(migration)) => (data, migration),
        (None, None) if horizon.is_none() => return Ok(None),
        _ => return Err(Refusal::new(
            "A scenario needs both data_years and migration_years; horizon stands beside them. \
                 Ask the user for the numbers.",
        )),
    };
    let start = OffsetDateTime::from_unix_timestamp(now)
        .ok()
        .and_then(|time| u16::try_from(time.year()).ok())
        .ok_or_else(|| Refusal::new("The clock of this computer gives no year."))?;
    Ok(Some(Scenario {
        start,
        data_years,
        migration_years,
        horizon: horizon.unwrap_or(plan::YEAR_OF_NIST),
        horizon_chosen: horizon.is_some(),
    }))
}

/// The plan for a CBOM, made as the plan command makes it. It comes with the
/// advice of the findings: those are words of this tool.
fn plan_of(
    json: Value,
    time: i64,
    policies: &[Policy],
    scenario: Option<Scenario>,
) -> Result<(Plan, BTreeSet<String>), Refusal> {
    let coverage = Coverage::of_document(&json);
    let mut document = ingest::read(
        json,
        "the document",
        time,
        Limits::default().max_occurrences,
    )
    .map_err(|e| Refusal::with("No plan can be made from this document.", &e.reason()))?;
    assess(&mut document.inventory);
    policy::apply(&mut document.inventory, policies);
    Ok(plan_from(&document.inventory, coverage, scenario))
}

fn plan_from(
    inventory: &Inventory,
    coverage: Option<Coverage>,
    scenario: Option<Scenario>,
) -> (Plan, BTreeSet<String>) {
    let advice = inventory
        .findings
        .iter()
        .map(|f| f.advice.clone())
        .collect();
    (plan::build(inventory, "", coverage, scenario), advice)
}

fn step(step: &Step, how: &Value, own: &BTreeSet<String>) -> Value {
    let texts = |list: &[String], most: usize| -> Vec<String> {
        list.iter()
            .take(FEW)
            .map(|text| clean(text, most))
            .collect()
    };
    let (advice, more): (Vec<String>, Vec<String>) =
        step.advice.iter().cloned().partition(|a| own.contains(a));
    let rules: BTreeSet<&str> = step.reasons.iter().map(|(rule, _)| *rule).collect();
    let reasons: Vec<String> = step.reasons.iter().map(|(_, text)| text.clone()).collect();
    let mut marked = Map::new();
    put(&mut marked, "name", clean(&step.name, NAME));
    put(&mut marked, "reasons", texts(&reasons, SENTENCE));
    put(&mut marked, "first_places", texts(&step.places, SENTENCE));
    put(
        &mut marked,
        "rests_on_it",
        texts(&step.dependents.names, NAME),
    );
    if !more.is_empty() {
        put(&mut marked, "more_advice", texts(&more, SENTENCE));
    }
    if let Some(condition) = &step.condition {
        put(&mut marked, "condition", clean(condition, SENTENCE));
    }
    if !step.missing.is_empty() {
        put(&mut marked, "missing", texts(&step.missing, SENTENCE));
    }
    json!({
        "number": step.number,
        "stage": step.stage.id(),
        "severity": step.severity.as_str(),
        "state": step.state.id(),
        "needs": step.needs,
        "evidence": step.evidence,
        "rules": rules,
        "change": step.change.id(),
        "how": how,
        "advice": advice,
        "secrecy": step.secrecy,
        "after_steps": step.after,
        "places": step.places_total,
        "rests_on_it": {
            "count": step.dependents.total(),
            "there_may_be_more": step.dependents.cut,
            "kinds": step.dependents.kinds,
            "files": step.dependents.files,
            "not_counted": step.dependents.not_counted
        },
        MARKED: marked
    })
}

fn plan_migration(
    tools: &mut Tools,
    task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let page = arguments.page();
    let (plan, own) = match (arguments.text("path"), arguments.text("result")) {
        (Some(_), None) => {
            let (time, _) = time()?;
            let scenario = scenario(arguments, time)?;
            let json = document(&arguments.path(task, "path")?)?;
            plan_of(json, time, &arguments.policies()?, scenario)?
        }
        (None, Some(_)) => {
            let kept = tools.kept(arguments)?;
            if !arguments.policies()?.is_empty() {
                return Err(Refusal::new(
                    "A result keeps the policies that it was judged by: leave policies out here, or \
                     scan again with them.",
                ));
            }
            let (time, _) = kept.time;
            let scenario = scenario(arguments, time)?;
            match &kept.source {
                Source::Cbom { coverage } => plan_from(&kept.inventory, coverage.clone(), scenario),
                // Through the CBOM that would be written, as the commands go:
                // the plan is the same as the one made from that file.
                Source::Scan if kept.inventory.is_empty() => plan_from(
                    &kept.inventory,
                    Coverage::of_document(&cbom_of(kept, task.settings)?),
                    scenario,
                ),
                Source::Scan => plan_of(
                    cbom_of(kept, task.settings)?,
                    time,
                    &named_policies(&kept.policies)?,
                    scenario,
                )?,
            }
        }
        _ => {
            return Err(Refusal::new(
                "Give either path (a CBOM) or result (the name of a result of this server).",
            ))
        }
    };
    // The words on how something is changed are those of the command.
    let written = plan::output::json(&plan);
    let how = |number: usize| {
        written
            .get("steps")
            .and_then(|steps| steps.get(number))
            .and_then(|step| step.get("how"))
            .cloned()
            .unwrap_or_default()
    };
    let stages: Vec<Value> = Stage::ALL
        .iter()
        .filter_map(|stage| {
            let steps = plan.steps.iter().filter(|s| s.stage == *stage).count();
            (steps > 0).then(|| {
                json!({
                    "stage": stage.id(), "title": stage.title(), "why": stage.why(), "steps": steps
                })
            })
        })
        .collect();
    let (steps, next) = page.of(plan.steps.iter().enumerate(), |(at, one)| {
        step(one, &how(at), &own)
    });
    let mut out = Map::new();
    put(&mut out, "assets", plan.assets);
    put(&mut out, "post_quantum_assets", plan.post_quantum);
    put(
        &mut out,
        "scan_behind_it",
        answers::coverage(plan.coverage.as_ref()),
    );
    put(&mut out, "stages", stages);
    put(&mut out, "total", plan.steps.len());
    put(&mut out, "offset", page.offset);
    put(&mut out, "steps", steps);
    if let Some(next) = next {
        put(&mut out, "next_offset", next);
    }
    if let Some(scenario) = &plan.scenario {
        put(
            &mut out,
            "scenario",
            plan::output::scenario_words(&plan, scenario),
        );
    }
    put(
        &mut out,
        "statement",
        "The order follows from the CBOM alone. What a system is worth, and what data has to stay \
         secret for how long, only the user knows. A plan without a step is no proof that nothing \
         has to be changed, and no plan of this tool is a certification.",
    );
    Ok(out)
}

/// The CBOM that would be written for a scan.
fn cbom_of(kept: &Kept, settings: &Settings) -> Result<Value, Refusal> {
    let bytes = kept
        .render(settings, Format::CycloneDx)
        .map_err(|e| Refusal::with("The CBOM of this result could not be made.", &e.reason()))?;
    serde_json::from_slice(&bytes)
        .map_err(|_| Refusal::new("The CBOM of this result could not be read back."))
}

fn validate_document(
    _tools: &mut Tools,
    task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let page = arguments.page();
    let json = document(&arguments.path(task, "path")?)?;
    let schema = arguments
        .text("schema")
        .and_then(Schema::from_name)
        .or_else(|| validate::detect(&json))
        .ok_or_else(|| {
            Refusal::new(
                "This is no document that this tool has a schema for. Name one in the argument schema.",
            )
        })?;
    let mut problems = validate::errors_without_values(&json, schema)
        .map_err(|e| Refusal::with("The document could not be checked.", &e.reason()))?;
    let cyclonedx = matches!(
        schema,
        Schema::CycloneDx14 | Schema::CycloneDx15 | Schema::CycloneDx16 | Schema::CycloneDx17
    );
    let mut links = (Vec::new(), 0);
    if cyclonedx {
        // What the specification requires and its schema cannot state.
        problems.extend(validate::repeated_refs(&json).iter().map(|reference| {
            format!(
                "(document): the bom-ref {reference:?} is on more than one component or service"
            )
        }));
        links = validate::missing_targets(&json);
    }
    if schema == Schema::Spdx23 {
        problems.extend(
            validate::repeated_spdx_ids(&json)
                .iter()
                .map(|id| format!("(document): the SPDXID {id:?} is on more than one element")),
        );
    }
    let in_form = problems.iter().filter(|p| p.contains(FORMAT_ONLY)).count();
    let (list, next) = page.of(problems.iter(), |problem| json!(clean(problem, SENTENCE)));
    let mut out = Map::new();
    put(&mut out, "valid", problems.is_empty());
    put(&mut out, "schema", schema.name());
    put(&mut out, "problems", problems.len());
    put(&mut out, "problems_only_in_how_a_value_is_written", in_form);
    put(&mut out, "links_to_nothing", links.1);
    put(&mut out, "offset", page.offset);
    if let Some(next) = next {
        put(&mut out, "next_offset", next);
    }
    if cyclonedx {
        put(
            &mut out,
            "scan_behind_it",
            answers::coverage(Coverage::of_document(&json).as_ref()),
        );
    }
    put(
        &mut out,
        "statement",
        "Checked offline against the schema inside this program. Valid is about the form of the \
         document. It says nothing about whether the document is true or whole, and it is no \
         certification.",
    );
    let missing: Vec<String> = links.0.iter().take(FEW).map(|l| clean(l, NAME)).collect();
    put(
        &mut out,
        MARKED,
        json!({ "problems": list, "first_links_to_nothing": missing }),
    );
    Ok(out)
}

fn list_rules(
    _tools: &mut Tools,
    _task: &Task<'_>,
    _arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let list: Vec<Value> = rules::RULES
        .iter()
        .map(|rule| json!({ "id": rule.id, "title": rule.title }))
        .collect();
    let policies: Vec<Value> = BUILT_IN
        .iter()
        .filter_map(|name| Policy::built_in(name)?.ok())
        .map(|policy| {
            json!({
                "id": policy.id,
                "title": policy.title,
                "source": policy.source,
                "note": policy.note,
            })
        })
        .collect();
    let mut out = Map::new();
    put(&mut out, "rules", list);
    put(&mut out, "policies", policies);
    put(&mut out, "statement", STATEMENT);
    Ok(out)
}

fn describe_build(
    _tools: &mut Tools,
    task: &Task<'_>,
    _arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let settings = task.settings;
    let limits = Limits::default();
    let folders = |list: &[std::path::PathBuf]| -> Vec<String> {
        list.iter()
            .map(|path| clean(&path.display().to_string(), 4096))
            .collect()
    };
    let schemas = [
        Schema::CycloneDx14,
        Schema::CycloneDx15,
        Schema::CycloneDx16,
        Schema::CycloneDx17,
        Schema::Spdx23,
        Schema::Spdx301,
        Schema::Sarif210,
    ]
    .map(Schema::name);
    let looks_for: Vec<Value> = READERS
        .iter()
        .map(|reader| json!({ "id": reader.id, "about": reader.about }))
        .collect();
    let mut out = Map::new();
    put(&mut out, "name", crate::TOOL_NAME);
    put(&mut out, "version", crate::TOOL_VERSION);
    put(
        &mut out,
        "system",
        format!("{} on {}", std::env::consts::OS, std::env::consts::ARCH),
    );
    put(
        &mut out,
        "protocol_versions",
        Version::ALL.map(Version::as_str),
    );
    put(
        &mut out,
        MARKED,
        json!({
            "may_read": folders(settings.access.roots()),
            "may_write_new_files_in": folders(settings.access.writable())
        }),
    );
    put(
        &mut out,
        "restriction_of_the_process",
        &settings.restriction,
    );
    put(&mut out, "looks_for", looks_for);
    put(&mut out, "schemas", schemas);
    put(
        &mut out,
        "bounds",
        json!({
            "seconds_of_a_scan": settings.seconds,
            "files_of_a_scan": limits.max_files,
            "entries_of_a_scan": limits.max_entries,
            "bytes_of_a_file_read_whole": limits.max_file_bytes,
            "archives_inside_one_another": limits.archive_max_depth,
            "entries_of_an_archive": limits.archive_max_entries,
            "bytes_of_an_archive": limits.archive_max_total_bytes,
            "bytes_held_of_large_files": limits.archive_max_large_bytes,
            "bytes_of_a_document": LARGEST_DOCUMENT,
            "entries_of_a_page": MOST_IN_PAGE,
            "results_kept": MOST_RESULTS
        }),
    );
    put(
        &mut out,
        "statement",
        "The program has no code that opens a connection, and it changes no file that it reads. A \
         bound that is reached is said in the answer. No findings is no proof that no cryptography \
         is present, and no result of this tool is a certification.",
    );
    Ok(out)
}

fn save_result(
    tools: &mut Tools,
    task: &Task<'_>,
    arguments: &Arguments,
) -> Result<Map<String, Value>, Refusal> {
    let kept = tools.kept(arguments)?;
    let name = arguments.text("file").unwrap_or_default();
    let (path, format) = task.settings.access.file(name)?;
    if matches!(kept.source, Source::Cbom { .. })
        && matches!(format, Format::CycloneDx | Format::CycloneDx16)
    {
        return Err(Refusal::new(
            "This result was read from a CBOM. It can be written as a report, not as a CBOM of \
             this tool: the command qnsqy-cbom assess adds the findings to the CBOM itself.",
        ));
    }
    let bytes = kept
        .render(task.settings, format)
        .map_err(|e| Refusal::with("The file could not be made.", &e.reason()))?;
    {
        let _whole = task
            .writing
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        task.is_wanted()?;
        fsio::write_file(&path, &bytes, false).map_err(|e| {
            // The words are those of this tool and of the system, and the name
            // is the one that was asked for: nothing in them is from a file
            // that was read. The words of the command line name an option that
            // is not here.
            let why = e.reason().replace(
                "; pass --force to replace it",
                "; choose another name, because this server replaces no file",
            );
            Refusal::new(format!(
                "The file was not written: {}",
                why.strip_prefix("refused: ").unwrap_or(&why)
            ))
        })?;
    }
    let mut out = Map::new();
    put(&mut out, "result", &kept.name);
    put(&mut out, "file", name);
    put(&mut out, "bytes", bytes.len());
    kept.put_gaps(&mut out);
    put(&mut out, "statement", STATEMENT);
    Ok(out)
}
