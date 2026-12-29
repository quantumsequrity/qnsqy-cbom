//! Every bound of a scan, in one place.
//!
//! The tool reads files it knows nothing about. Each limit below stops one
//! way a file or a tree could exhaust memory or time. When a limit cuts
//! something short, the scan records which one, and the outputs say that the
//! inventory is incomplete.

/// What a watch is asked with: the files examined so far, where that is known.
type Ask = dyn Fn(Option<u64>) -> Option<&'static str> + Send + Sync;

/// Asked again and again while a scan runs, whether it is to go on. It sees
/// how far the scan is, and can end it: when the time is over, or when whoever
/// started it does not want the result any more.
#[derive(Clone, Default)]
pub struct Watch(Option<std::sync::Arc<Ask>>);

impl Watch {
    /// A watch that calls `ask` with the number of files examined so far
    /// (`None` inside an archive). It returns the name of the limit that ends
    /// the scan ([`hit`]), or `None` to go on.
    #[must_use]
    pub fn new(ask: impl Fn(Option<u64>) -> Option<&'static str> + Send + Sync + 'static) -> Self {
        Self(Some(std::sync::Arc::new(ask)))
    }

    /// A watch that ends the scan when so many seconds are over.
    #[must_use]
    pub fn for_seconds(seconds: u64) -> Self {
        use std::time::{Duration, Instant};
        let end = Instant::now().checked_add(Duration::from_secs(seconds));
        Self::new(move |_| {
            end.is_some_and(|end| Instant::now() >= end)
                .then_some(hit::TIME)
        })
    }

    /// This watch, that also ends the scan with the name `why` as soon as
    /// `when` is set.
    #[must_use]
    pub(crate) fn or_when(
        &self,
        when: std::sync::Arc<std::sync::atomic::AtomicBool>,
        why: &'static str,
    ) -> Self {
        let first = self.clone();
        Self::new(move |files| {
            let set = || when.load(std::sync::atomic::Ordering::Relaxed);
            first.ends(files).or_else(|| set().then_some(why))
        })
    }

    /// The name of the limit that ends the scan here, if it has to end.
    #[must_use]
    pub fn ends(&self, files: Option<u64>) -> Option<&'static str> {
        self.0.as_ref().and_then(|ask| ask(files))
    }
}

impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(if self.0.is_some() { "watched" } else { "none" })
    }
}

/// A watch changes no result by itself, so it does not tell bounds apart.
impl PartialEq for Watch {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for Watch {}

/// The bounds of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limits {
    /// Files examined in one scan
    pub max_files: u64,
    /// Different entries kept in one scan
    pub max_entries: usize,
    /// Depth of folders below a root
    pub max_depth: u32,
    /// Bytes read from the start of every file to recognise it
    pub head_bytes: usize,
    /// Bytes read from the end of a file, for formats that keep their index
    /// there
    pub tail_bytes: usize,
    /// Largest file read whole. A larger file is examined by its head and
    /// tail only.
    pub max_file_bytes: u64,
    /// Paths listed as unreadable; the rest are counted
    pub max_unreadable_listed: usize,
    /// Places listed per asset; the rest are counted
    pub max_occurrences: usize,
    /// Nesting of ASN.1 structures
    pub der_max_depth: u32,
    /// Elements read from one ASN.1 structure
    pub der_max_elements: u32,
    /// Lines read from one text file
    pub text_max_lines: usize,
    /// Bytes of one line of text; a longer line is cut
    pub text_max_line_bytes: usize,
    /// PEM blocks read from one file
    pub pem_max_blocks: usize,
    /// Nesting of archives inside archives
    pub archive_max_depth: u32,
    /// Entries read from one archive
    pub archive_max_entries: u64,
    /// Bytes unpacked from one archive, all entries together
    pub archive_max_total_bytes: u64,
    /// Bytes unpacked from one archive entry
    pub archive_max_entry_bytes: u64,
    /// Bytes of larger entries that are held at one time, with those of the
    /// archives around them. Such an entry is read as a large file on disk is
    pub archive_max_large_bytes: u64,
    /// Nesting of JSON values
    pub json_max_depth: u32,
    /// Search binary files for certificates and keys that lie inside them
    /// (the deep scan). Off unless asked for: it reads every such file whole
    pub deep: bool,
    /// Read the tables of compiled programs and libraries
    pub programs: bool,
    /// Read program code for the calls of cryptographic functions
    pub code: bool,
    /// Write the names of keys in key services, which are left out otherwise
    pub key_names: bool,
    /// Exact in-house function names supplied for this scan only.
    pub functions: crate::knowledge::custom::Functions,
    /// Whether the scan is to go on, asked while it runs
    pub watch: Watch,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_files: 1_000_000,
            max_entries: 100_000,
            max_depth: 64,
            head_bytes: 64 * 1024,
            tail_bytes: 64 * 1024,
            max_file_bytes: 32 * 1024 * 1024,
            max_unreadable_listed: 10_000,
            max_occurrences: 1_000,
            der_max_depth: 32,
            der_max_elements: 100_000,
            text_max_lines: 200_000,
            text_max_line_bytes: 64 * 1024,
            pem_max_blocks: 10_000,
            archive_max_depth: 3,
            archive_max_entries: 100_000,
            archive_max_total_bytes: 1024 * 1024 * 1024,
            archive_max_entry_bytes: 32 * 1024 * 1024,
            archive_max_large_bytes: 512 * 1024 * 1024,
            json_max_depth: 64,
            deep: false,
            programs: true,
            code: true,
            key_names: false,
            functions: Default::default(),
            watch: Watch::default(),
        }
    }
}

/// Names of the limits, as they appear in the scan facts when one is hit.
pub mod hit {
    /// `max_files` was reached: the rest of the tree was not examined
    pub const FILES: &str = "max-files";
    /// `max_entries` was reached: the rest was not examined
    pub const ENTRIES: &str = "max-entries";
    /// `max_depth` was reached: deeper folders were not entered
    pub const DEPTH: &str = "max-depth";
    /// An archive had more entries than `archive_max_entries`
    pub const ARCHIVE_ENTRIES: &str = "archive-entries";
    /// An archive unpacked to more than `archive_max_total_bytes`, or its
    /// packed data has more blocks than are read
    pub const ARCHIVE_BYTES: &str = "archive-bytes";
    /// Archives were nested deeper than `archive_max_depth`
    pub const ARCHIVE_DEPTH: &str = "archive-depth";
    /// The time for the scan was over: the rest was not examined
    pub const TIME: &str = "max-time";
    /// The scan was stopped by whoever started it
    pub const STOPPED: &str = "stopped";
    /// A CBOM named more different cipher suites than are taken apart
    pub const CIPHER_SUITES: &str = "cipher-suites";

    /// What a limit means for the result, in words.
    #[must_use]
    pub fn words(limit: &str) -> &'static str {
        match limit {
            FILES => " (the most files of one scan: the rest was not examined)",
            ENTRIES => " (the most entries of one scan: the rest was not examined)",
            DEPTH => " (folders inside one another: deeper ones were not entered)",
            ARCHIVE_ENTRIES => " (the most files in one archive: the rest was not examined)",
            ARCHIVE_BYTES => {
                " (the most bytes of one archive, or of one file in it: the rest was not examined)"
            }
            ARCHIVE_DEPTH => " (archives inside one another: deeper ones were not opened)",
            TIME => " (the time for the scan was over: the rest was not examined)",
            STOPPED => " (the scan was stopped: the rest was not examined)",
            CIPHER_SUITES => {
                " (the most different cipher suites of one document: the others were not judged by \
                 their algorithms)"
            }
            _ => "",
        }
    }

    /// The same, with the number of what was left out where it was counted.
    #[must_use]
    pub fn words_with(limit: &str, left: Option<u64>) -> String {
        match (limit, left) {
            (CIPHER_SUITES, Some(1)) => {
                " (the most different cipher suites of one document: 1 more \
                 suite, group or signature scheme was not judged by its algorithms)"
                    .to_string()
            }
            (CIPHER_SUITES, Some(left)) => format!(
                " (the most different cipher suites of one document: {left} more suites, groups or \
                 signature schemes were not judged by their algorithms)"
            ),
            _ => words(limit).to_string(),
        }
    }
}
