//! Scenario 7: `claimBlocked` moves a credited exit to the blocked-funds account.

mod common;

use alloy::primitives::U256;
use common::*;
use shielded_pool_compliance_core::scenario::CLAIM_BLOCKED_FUNDS as SCENARIO;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn claim_blocked_pays_the_blocked_funds_account_and_nobody_else() {
    let stage = Stage::open(base_epoch()).await;
    let run = stage.play(&SCENARIO).await;

    // The payee's claim was refused, so the whole exit went to the blocked-funds
    // account, and the pool holds nothing for it.
    let token_of = |index| {
        token_balance(
            &stage.harness,
            &stage.deployment,
            stage.harness.account(index),
        )
    };
    assert_eq!(token_of(BLOCKED_FUNDS).await, U256::from(SCENARIO.funding));
    assert_eq!(token_of(PAYEE).await, U256::ZERO);
    assert_eq!(
        token_balance(&stage.harness, &stage.deployment, stage.deployment.pool).await,
        U256::ZERO
    );

    finish(run);
}
