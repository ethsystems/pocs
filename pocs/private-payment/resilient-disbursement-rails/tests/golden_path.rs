//! Scenario 1: golden path. Cohort 4, single round, all 4 cards claim
//! (`GOLDEN_PATH` in `core/src/scenario.rs`).
//!
//! Asserts each card's one-time address holds `perRecipientAmount` and the pool holds
//! nothing for the claim contract after all four claims.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::scenario::{
    GOLDEN_PATH,
    PER_RECIPIENT,
};

#[tokio::test(flavor = "multi_thread")]
async fn golden_path() {
    let Some(stage) = Stage::play(&GOLDEN_PATH).await else {
        return;
    };
    for card in ["recipient_1", "recipient_2", "recipient_3", "recipient_4"] {
        let [destination] = stage.run.destinations(card)[..] else {
            panic!("{card} named one destination");
        };
        assert_eq!(stage.balance(destination).await, U256::from(PER_RECIPIENT));
    }
    assert_eq!(stage.pool_balance().await, U256::ZERO);
    stage.finish();
}
