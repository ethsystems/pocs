//! Integration test for the shielded pool with real proof generation.
//!
//! This test demonstrates the full flow (`DEPOSIT_TRANSFER_WITHDRAW` in
//! `core/src/scenario.rs`):
//! 1. The operator attests Alice and Bob
//! 2. Alice deposits 1,000 mUSDC
//! 3. Bob deposits 500 mUSDC
//! 4. Alice transfers 700 mUSDC to Bob, keeping 300 mUSDC as change
//! 5. Bob finds his note by decrypting the transfer's payload, and withdraws 700 mUSDC
//!
//! The test spawns its own anvil on a free port and deploys the real verifiers with
//! the forge scripts (`tests/common/mod.rs`). It records the run as the demo trace
//! `traces/shielded_pool_deposit_transfer_withdraw.jsonl` (`core/src/trace.rs`).
//!
//! ## Architecture Note
//!
//! Clients maintain local Merkle trees (using lean-imt) and generate proofs locally.
//! The on-chain contracts only store commitment/nullifier data and verify proofs.
//! This matches the LeanIMT architecture where clients are responsible for tracking
//! tree state by listening to contract events. Bob never receives his note in
//! process: the run finds it by decrypting the payload the Transfer event published.
//!
//! ## Prerequisites
//!
//! `anvil` and `forge` (Foundry), `nargo` 1.0.0 and `bb` 6.0.0 on PATH.
//!
//! ```bash
//! cargo test --test integration -- --nocapture
//! ```

mod common;

use common::{
    Stage,
    musdc,
};
use shielded_pool_core::scenario::{
    BOB_PUBLIC,
    DEPOSIT_TRANSFER_WITHDRAW,
};

#[tokio::test]
async fn test_full_shielded_pool_flow() {
    let stage = Stage::play(&DEPOSIT_TRANSFER_WITHDRAW).await;
    assert_eq!(stage.balance(BOB_PUBLIC.address).await, musdc(700));
    stage.finish();
}
