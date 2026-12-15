//! Scenario 5: cross-chain replay rejected (`WRONG_CHAIN_REFUSED` in
//! `core/src/scenario.rs`).
//!
//! On one chain, the relay submits a claim whose `claimPublicInputs.chainId_*` limbs
//! encode 31338 instead of the 31337 anvil reports as `block.chainid`. The claim
//! contract enforces `claimPublicInputs.chainId == block.chainid` and
//! `== header.chainId`, so it reverts with `BadChainId`. The factory's
//! `header.chainId == block.chainid` guard is exercised by the `forge test` suite.

mod common;

use alloy::primitives::U256;
use common::Stage;
use resilient_disbursement_rails_core::scenario::{
    PER_RECIPIENT,
    WRONG_CHAIN_REFUSED,
};

#[tokio::test(flavor = "multi_thread")]
async fn cross_chain_replay_rejected() {
    let Some(stage) = Stage::play(&WRONG_CHAIN_REFUSED).await else {
        return;
    };
    assert_eq!(stage.pool_balance().await, U256::from(PER_RECIPIENT));
    stage.finish();
}
