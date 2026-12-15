//! Scenario 8: wrong recipient rejected (`REDIRECTED_PAYOUT_REFUSED` in
//! `core/src/scenario.rs`).
//!
//! The relay constructs a pool-withdraw proof with `recipient` set to the
//! relay's own EOA instead of the claim circuit's `destination`. The
//! claim contract's cross-proof binding asserts
//! `poolPublicInputs.recipient == destination`; mismatch => revert with
//! `BadPoolBinding`. Funds do not move.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::scenario::{
    PER_RECIPIENT,
    REDIRECTED_PAYOUT_REFUSED,
};

#[tokio::test(flavor = "multi_thread")]
async fn wrong_recipient_rejected() {
    let Some(stage) = Stage::play(&REDIRECTED_PAYOUT_REFUSED).await else {
        return;
    };
    assert_eq!(stage.pool_balance().await, U256::from(PER_RECIPIENT));
    stage.finish();
}
