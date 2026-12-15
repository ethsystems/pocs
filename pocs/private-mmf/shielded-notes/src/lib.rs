//! Shielded notes: the Rust side of the private MMF PoC. The transfer agent and
//! investors' wallets, the notes, plans and register feed they build, all in
//! `shielded-notes-core`, and the adapters that prove them and submit them to
//! the pool.

pub mod adapters;
pub mod chain;
pub mod client;
pub mod error;

pub use shielded_notes_core::{
    EPOCH_SECONDS,
    FEED_TAG,
    LOCK_TAG,
    MAX_ATTESTATION_TREE_DEPTH,
    MAX_COMMITMENT_TREE_DEPTH,
    NK_TAG,
    OWNER_TAG,
    PLAN_TAG,
    S,
    agent,
    crypto,
    domain,
    ports,
    types,
    wallet,
};
