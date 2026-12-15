//! The shielded pool's client logic with no chain or prover I/O, so the native tests and
//! the wasm build (`--features wasm`) run the same code: notes and witnesses, the client-side
//! trees, note sealing, and the demo trace each step records.

pub mod circuit;
pub mod crypto;
pub mod domain;
pub mod run;
pub mod scenario;
pub mod trace;
pub mod tree;
#[cfg(feature = "wasm")]
mod wasm;
