//! The `mcp` command: an assistant on this computer uses the tool.

use super::scan::{own_hash, sandbox_mode};
use super::McpArgs;
use crate::error::{exit, Error, Result};
use crate::mcp::{self, Access, Settings};
use crate::sandbox;
use std::io::Write as _;

/// Run `mcp`.
pub fn run(args: &McpArgs) -> Result<u8> {
    let mode = sandbox_mode(args.sandbox.as_deref())?;
    let access = Access::new(&args.root, args.write_to.as_deref())?;
    // Read before the restriction: the program itself is in no folder that
    // was allowed.
    let tool_sha256 = own_hash();
    let writes_where_it_reads = sandbox::overlaps(access.writable(), access.roots());
    // From here on the process can read the folders that were allowed, can
    // write in one, and can neither run a program nor open a connection. What
    // the client sends is read after that.
    let restriction = sandbox::enter_for(mode, access.roots(), access.writable())?;
    let mut words = restriction.text();
    if restriction.restricts_files() {
        words.push_str("; no reading outside the folders of --root");
        if writes_where_it_reads {
            // The one thing that the restriction does not cover then.
            words.push_str(
                "; the folder of --write-to is in or around one of --root, so this process can \
                 write among the files that it reads",
            );
        }
    }
    if !args.quiet {
        // Nobody may read it: that is no reason to stop.
        let _ = writeln!(
            std::io::stderr(),
            "{} {}: server for an assistant, on standard input and output. Folders that may be \
             read: {}. Restriction of the process: {}.",
            crate::TOOL_NAME,
            crate::TOOL_VERSION,
            if access.roots().is_empty() {
                "none (allow one with --root FOLDER)".to_string()
            } else {
                access.roots().len().to_string()
            },
            words
        );
    }
    let settings = Settings {
        access,
        seconds: args.max_seconds,
        restriction: words,
        tool_sha256,
    };
    // The message of a defect could quote what a file holds, so none is
    // printed from here on.
    std::panic::set_hook(Box::new(|_| {}));
    mcp::serve(
        std::io::stdin().lock(),
        Box::new(std::io::stdout()),
        settings,
    )
    .map_err(|source| Error::Io {
        path: "standard input".into(),
        source,
    })?;
    Ok(exit::OK)
}
