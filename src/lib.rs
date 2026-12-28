//! qnsqy-cbom: an offline inventory of cryptography in files.
//!
//! The library finds keys, certificates, keystores, encrypted data, tokens
//! and protocol settings in a folder tree, describes each one as a
//! cryptographic asset, assesses the assets against published transition
//! rules, and writes the result as a CycloneDX Cryptography Bill of
//! Materials (CBOM) and in other formats.
//!
//! What it does not do: it opens no network connection, it holds no
//! encryption or signing code (its only cryptographic function is SHA-256,
//! for fingerprints), it changes nothing in the tree it reads, and it never
//! writes secret key material to an output.
//!
//! A result with no findings means that nothing this tool recognises was
//! found. It is not proof that no cryptography is present, and no output of
//! this tool is a certification of any kind.
//!
//! The library is there for the program and its tests, and its functions may
//! change with every version. What stays the same within version 1 are the
//! commands of the program, their options, the exit codes and the outputs.

#![forbid(unsafe_code)]
#![cfg_attr(
    test,
    allow(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::indexing_slicing
    )
)]

pub mod about;
pub mod archive;
pub mod assess;
pub mod cli;
pub mod destination;
pub mod diff;
pub mod error;
pub mod fields;
pub mod fsio;
pub mod glob;
pub(crate) mod handed_on;
pub mod hybrids;
pub mod ingest;
pub mod join;
pub mod knowledge;
pub mod limits;
pub mod link;
pub mod mcp;
pub mod merge;
pub mod model;
pub mod output;
pub mod parse;
pub mod plan;
pub mod readers;
#[cfg(test)]
mod robustness;
pub mod sandbox;
pub mod scan;
pub mod seen;
pub mod validate;
pub mod walk;
#[cfg(test)]
mod worktime;

pub use error::{Error, Result};

/// The name of the tool, as written into every output.
pub const TOOL_NAME: &str = "qnsqy-cbom";

/// The version of the tool.
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");

/// The example on the page about adding a reader is compiled and run with the
/// tests.
#[cfg(doctest)]
#[doc = include_str!("../docs/ADDING-A-READER.md")]
pub struct AddingAReader;
