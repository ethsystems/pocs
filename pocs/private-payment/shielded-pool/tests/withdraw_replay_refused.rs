//! A withdraw sent twice: the pool records each spent nullifier, so the copy is
//! refused and pays nothing. Records `traces/shielded_pool_withdraw_replay_refused.jsonl`.
//!
//! ```bash
//! cargo test --test withdraw_replay_refused -- --nocapture
//! ```

mod common;

use common::{
    Stage,
    musdc,
};
use shielded_pool_core::scenario::{
    ALICE_PUBLIC,
    WITHDRAW_REPLAY_REFUSED,
};

#[tokio::test]
async fn withdraw_replay_refused() {
    let stage = Stage::play(&WITHDRAW_REPLAY_REFUSED).await;
    assert_eq!(
        stage.balance(ALICE_PUBLIC.address).await,
        musdc(1_000),
        "paid once"
    );
    stage.finish();
}
