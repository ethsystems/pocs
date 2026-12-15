//! Scenario 2: partial claim + residual recovery (`RESIDUAL_RECOVERY` in
//! `core/src/scenario.rs`).
//!
//! Cohort 4. Three cards claim, one does not.
//! - The funder multisig's `funderUnshieldResidual(roundId)` while the timelock has
//!   not yet expired is refused.
//! - Past `closeTime + RESIDUAL_TIMELOCK_SECONDS` (30 days) the multisig recovers the
//!   residual to the funder's residual destination, and a second recovery is refused.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::{
    run::RESIDUAL_DESTINATION,
    scenario::{
        PER_RECIPIENT,
        RESIDUAL_RECOVERY,
    },
};

#[tokio::test(flavor = "multi_thread")]
async fn partial_claim_residual() {
    let Some(stage) = Stage::play(&RESIDUAL_RECOVERY).await else {
        return;
    };
    assert_eq!(
        stage.balance(RESIDUAL_DESTINATION).await,
        U256::from(PER_RECIPIENT)
    );
    assert_eq!(stage.pool_balance().await, U256::ZERO);
    stage.finish();
}
