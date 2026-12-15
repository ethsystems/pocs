//! Scenario 3: double-claim rejected (`DOUBLE_CLAIM_REFUSED` in
//! `core/src/scenario.rs`).
//!
//! Cohort 2. Card[0] claims successfully, then attempts a second claim
//! for the same `(card, round, claimContract, chainId)` tuple. Because
//! the claim_nullifier is deterministic in those four values, the second
//! claim's nullifier collides with the first; the contract reverts on
//! `NullifierConsumed`.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::scenario::{
    DOUBLE_CLAIM_REFUSED,
    PER_RECIPIENT,
};

#[tokio::test(flavor = "multi_thread")]
async fn double_claim_rejected() {
    let Some(stage) = Stage::play(&DOUBLE_CLAIM_REFUSED).await else {
        return;
    };
    assert_eq!(stage.pool_balance().await, U256::from(PER_RECIPIENT));
    stage.finish();
}
