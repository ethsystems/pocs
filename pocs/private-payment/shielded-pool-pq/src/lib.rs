//! shielded-pool-pq: the compliance pool of `shielded-pool-compliance` (SPC) with Binius64
//! proofs. SPC supplies the actors, ports and domain types; this crate adds the `Prover` adapter
//! of `ProofSystem::Binius64R10V1` ([`BiniusProver`]) over the circuits of `pq-gated-circuit`.

use std::path::PathBuf;

use shielded_pool_compliance_core::ports::prover::Circuit;

pub mod binius_prover;
mod tape;
mod transcript;
#[cfg(feature = "test-helpers")]
pub mod witness;
#[cfg(not(feature = "test-helpers"))]
mod witness;

pub use binius_prover::{
    BiniusProver,
    CircuitBuild,
};
pub use tape::{
    Error as CalldataError,
    GrindSite,
};

/// A Merkle tree a witness opens.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TreeKind {
    Attestation,
    Revocation,
    ComplianceNote,
    Commitment,
}

/// What `BiniusProver` reports inside `ProverError::Backend`.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error(
        "public input {index} of the {circuit:?} request is not the statement its witness gives"
    )]
    StatementMismatch { circuit: Circuit, index: usize },
    #[error("the {circuit:?} witness does not satisfy the circuit")]
    Unsatisfied {
        circuit: Circuit,
        #[source]
        source: binius_frontend::PopulateError,
    },
    #[error(
        "the compliance witness's epoch_in {epoch_in} is not the statement's epoch {epoch}"
    )]
    EpochMismatch { epoch_in: u64, epoch: u64 },
    #[error("a {tree:?} opening has {len} steps, more than the tree's depth {max}")]
    PathTooLong {
        tree: TreeKind,
        len: usize,
        max: usize,
    },
    #[error("a {tree:?} opening has {len} steps, not {exact}")]
    PathTooShort {
        tree: TreeKind,
        len: usize,
        exact: usize,
    },
    #[error("no committed build (setup and verification key) of the {0:?} circuit")]
    NoBuild(Circuit),
    #[error("reading {path}")]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("verification key")]
    Vk(#[source] pq_calldata::VkError),
    #[error("setup")]
    Setup(#[source] pq_setup::Error),
    /// Only `BiniusProver::transcript_of` returns it; `verify` answers `false` instead.
    #[cfg(any(test, feature = "test-helpers"))]
    #[error("the proof field does not decode under the build's verification key")]
    Malformed,
    #[error("proving")]
    Prove(#[source] ::binius_prover::zk_config::Error),
    #[error("the OS entropy source")]
    Entropy(#[source] Box<dyn std::error::Error + Send + Sync>),
    #[error("the proof does not convert to calldata")]
    Calldata(#[source] tape::Error),
}
