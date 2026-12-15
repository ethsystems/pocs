//! Resilient Disbursement Rails: Rust crate.
//!
//! The actors' logic lives in the `core/` crate (`resilient-disbursement-rails-core`),
//! which also builds for wasm32; this crate re-exports it and adds the adapters with
//! I/O: the `nargo` + `bb` prover, the transports and the funder's on-chain residual
//! call. Mock vs real adapters are wired at construction time. No Cargo features.

pub use resilient_disbursement_rails_core::{
    COHORT_DEPTH,
    COMMITMENT_DOMAIN_TAG,
    DERIVED_PUBKEY_DOMAIN_TAG,
    DOMAIN_COMMITMENT,
    DOMAIN_DERIVED_PUBKEY,
    DOMAIN_HEADER,
    DOMAIN_LEAF,
    DOMAIN_NULLIFIER,
    DOMAIN_ROSTER,
    DOMAIN_STEALTH,
    DOMAIN_VOUCHER,
    LEAF_DOMAIN_TAG,
    NULL_DOMAIN_TAG,
    POOL_DEPTH,
    VOUCHER_PREIMAGE_LEN,
    clock,
    companion,
    crypto,
    error,
    poseidon,
    registry,
    smartcard,
    types,
};

pub mod adapters;
pub mod funder;
pub mod ports;
pub mod relay;
