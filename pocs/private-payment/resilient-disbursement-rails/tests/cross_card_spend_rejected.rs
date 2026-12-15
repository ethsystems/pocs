//! Scenario 7: cross-card spend rejected (`CROSS_CARD_SPEND_REFUSED` in
//! `core/src/scenario.rs`).
//!
//! Cohort 2 (cards A, B). The relay holds both cards' vouchers and tries to prove a
//! pool withdrawal from B's leaf under A's claim nullifier and payout. The
//! pool-withdraw circuit ties the nullifier to the leaf's card key, so no proof
//! exists and the relay sends nothing. Under mock proofs the test is skipped: only
//! the constraint system blocks the substitution.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::scenario::{
    CROSS_CARD_SPEND_REFUSED,
    PER_RECIPIENT,
};

#[tokio::test(flavor = "multi_thread")]
async fn cross_card_spend_rejected() {
    let Some(stage) = Stage::play(&CROSS_CARD_SPEND_REFUSED).await else {
        return;
    };
    assert_eq!(stage.pool_balance().await, U256::from(2 * PER_RECIPIENT));
    stage.finish();
}
