//! Scenario 3: Alice transfers to Bob with change. The transaction sits at seq 1, the
//! predecessor compliance note is opened by Merkle inclusion, and three leaves land.

mod common;

use common::*;
use shielded_pool_compliance::{
    domain::compliance_note::VelocityNullifier,
    types::{
        Epoch,
        Seq,
    },
};
use shielded_pool_compliance_core::scenario::{
    ALICE,
    TRANSFER_WITH_CHANGE as SCENARIO,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn transfer_with_change_sits_at_seq_one_and_inserts_three_leaves() {
    let stage = Stage::open(base_epoch()).await;
    let run = stage.play(&SCENARIO).await;

    // seq 1, not 2: the deposit committed its note at seq 1 and this transaction
    // consumes it, so it carries the same seq.
    let vn = VelocityNullifier::derive(
        stage.profile().hash,
        &ALICE.spending_key(),
        Epoch(base_epoch()),
        Seq(1),
    )
    .expect("a canonical persona key");
    assert!(nullifier_spent(&stage.harness, &stage.deployment, vn.0).await);
    assert_eq!(
        commitment_count(&stage.harness, &stage.deployment).await,
        2 + 3,
        "two output notes plus one compliance note"
    );

    // Bob finds his note with his own viewing key, and Alice keeps the change.
    assert_eq!(confidential(&run, "bob"), "8000000000");
    assert_eq!(confidential(&run, "alice"), "22000000000");

    finish(run);
}
