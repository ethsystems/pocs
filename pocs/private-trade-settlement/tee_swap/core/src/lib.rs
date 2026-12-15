//! The TEE swap's client logic and its mock TEE, with no chain, prover or server I/O, so
//! the native tests and the wasm build (`--features wasm`) run the same code: notes, keys and
//! witnesses, the client-side trees, the TEE's checks, and the demo trace each step
//! records.

pub mod circuit;
pub mod crypto;
pub mod domain;
pub mod merkle_tree;
pub mod party;
pub mod run;
pub mod scenario;
pub mod tee;
pub mod trace;
#[cfg(feature = "wasm")]
mod wasm;
