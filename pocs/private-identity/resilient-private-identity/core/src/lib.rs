//! The identity PoC's client and MPC logic with no chain or prover I/O, so the native
//! tests and the wasm build (`--features wasm`) run the same code: the vOPRF and its seeded
//! MPC network, the identity tree, the circuits' inputs, and the demo trace each step
//! records.

pub mod circuit;
pub mod domain;
pub mod mpc;
pub mod poseidon;
pub mod run;
pub mod scenario;
pub mod trace;
pub mod tree;
pub mod types;
#[cfg(feature = "wasm")]
mod wasm;
