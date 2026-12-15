//! Scenario 4: non-cohort member rejected (`OUTSIDER_CARD_REFUSED` in
//! `core/src/scenario.rs`).
//!
//! Cohort 2. A third card the registry never enrolled signs a voucher; the relay
//! builds its claim against a forged one-card cohort that holds it. The card signed
//! over the genuine cohort root, which the forged path does not reach, so the claim
//! circuit has no satisfying witness and the relay sends nothing. Under mock proofs
//! the test is skipped.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::scenario::{
    OUTSIDER_CARD_REFUSED,
    PER_RECIPIENT,
};

#[tokio::test(flavor = "multi_thread")]
async fn non_cohort_member_rejected() {
    let Some(stage) = Stage::play(&OUTSIDER_CARD_REFUSED).await else {
        return;
    };
    assert_eq!(stage.pool_balance().await, U256::from(2 * PER_RECIPIENT));
    stage.finish();
}
