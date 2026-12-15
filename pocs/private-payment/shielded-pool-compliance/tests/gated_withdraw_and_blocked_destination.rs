//! Scenario 5: Bob exits through the gated withdraw path, and a withdrawal aimed at a
//! blocked destination reverts even though the proof itself is valid.

mod common;

use alloy::primitives::U256;
use common::*;
use shielded_pool_compliance_core::scenario::GATED_WITHDRAW_AND_BLOCKED_DESTINATION as SCENARIO;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn gated_withdraw_pays_out_and_a_blocked_destination_reverts() {
    let stage = Stage::open(base_epoch()).await;
    let run = stage.play(&SCENARIO).await;

    let token_of = |index| {
        token_balance(
            &stage.harness,
            &stage.deployment,
            stage.harness.account(index),
        )
    };
    assert_eq!(token_of(PAYEE).await, U256::from(5_000_000_000u64));
    assert_eq!(token_of(SANCTIONED).await, U256::ZERO);
    // A refused withdrawal leaves the note spendable.
    assert_eq!(confidential(&run, "bob"), "7000000000");

    finish(run);
}
