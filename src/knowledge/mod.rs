//! What the tool knows: identifiers, names and published tables. Each table
//! names its source.

pub mod candidates;
pub mod custom;
pub mod functions;
mod functions_more;
mod functions_native;
mod functions_sodium;
mod functions_table;
pub(crate) mod generators;
pub mod hybrids;
pub mod iana;
mod iana_table;
pub mod mainframe;
pub mod modp;
pub mod names;
mod oid_table;
pub mod oids;
mod openssl_cipher_table;
pub mod packages;
mod packages_table;
pub mod pq_names;
pub mod registered;
mod registered_table;
pub mod registry;
pub mod ssh_names;
pub mod strength;
pub mod tls_names;
pub(crate) mod vocabulary;
pub mod written_curves;
