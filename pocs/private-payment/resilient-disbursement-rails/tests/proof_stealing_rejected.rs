//! Scenario 6: proof-stealing rejected (`COPIED_CLAIM_REFUSED` in
//! `core/src/scenario.rs`).
//!
//! Cohort 1. The relay builds the card's claim for its account (owner 0). A second
//! relay (owner 1) submits the same calldata first. The claim contract asserts
//! `claimPublicInputs.relaySubmitter == msg.sender`, so it reverts with
//! `BadRelaySubmitter`. The relay then submits its own claim, and the funds go to the
//! card's destination, never to the second relay.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::{
    run::second_relay_account,
    scenario::{
        COPIED_CLAIM_REFUSED,
        PER_RECIPIENT,
    },
};

#[tokio::test(flavor = "multi_thread")]
async fn proof_stealing_rejected() {
    let Some(stage) = Stage::play(&COPIED_CLAIM_REFUSED).await else {
        return;
    };
    let [destination] = stage.run.destinations("recipient_1")[..] else {
        panic!("one destination");
    };
    assert_eq!(stage.balance(destination).await, U256::from(PER_RECIPIENT));
    assert_eq!(stage.balance(second_relay_account()).await, U256::ZERO);
    stage.finish();
}
