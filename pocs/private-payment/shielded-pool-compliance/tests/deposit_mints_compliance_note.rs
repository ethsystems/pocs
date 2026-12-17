//! Scenario 2: Alice deposits, minting the compliance note her chain starts from.

mod common;

use alloy::primitives::U256;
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
    DEPOSIT_MINTS_COMPLIANCE_NOTE as SCENARIO,
};

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn deposit_mints_the_seq_zero_compliance_note() {
    let stage = Stage::open(base_epoch()).await;
    let run = stage.play(&SCENARIO).await;

    // The transaction sits at seq 0, so the velocity nullifier derived at seq 0 is
    // consumed, which is what keeps seq 0 single-use.
    let vn = VelocityNullifier::derive(
        stage.profile().hash,
        &ALICE.spending_key(),
        Epoch(base_epoch()),
        Seq(0),
    )
    .expect("a canonical persona key");
    assert!(nullifier_spent(&stage.harness, &stage.deployment, vn.0).await);

    // Two leaves: the value note, then the compliance note.
    assert_eq!(commitment_count(&stage.harness, &stage.deployment).await, 2);
    assert_eq!(
        observed_compliance_commitments(&stage.harness, &stage.deployment)
            .await
            .len(),
        1
    );
    let root = pool_commitment_root(&stage).await;
    assert!(is_known_root(&stage, root).await);
    assert_eq!(
        token_balance(&stage.harness, &stage.deployment, stage.deployment.pool).await,
        U256::from(SCENARIO.funding)
    );

    finish(run);
}

/// A prover of another proof system than the deployment's is refused by name before it
/// proves, rather than failing late as a backend error or an on-chain revert.
#[cfg(feature = "test-mocks")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[should_panic(expected = "WrongProofSystem")]
async fn a_prover_of_another_proof_system_is_refused() {
    use shielded_pool_compliance::{
        adapters::mock_prover::MockProver,
        ports::prover::ProofSystem,
    };

    let stage = Stage::open(base_epoch()).await;
    let mut run = stage.setup(&SCENARIO).await;
    let other = match stage.profile().proof_system {
        ProofSystem::UltraHonkV1 => ProofSystem::Binius64R10V1,
        ProofSystem::Binius64R10V1 => ProofSystem::UltraHonkV1,
    };
    stage
        .step(&mut run, &SCENARIO.moves[0], &MockProver(other))
        .await;
}
