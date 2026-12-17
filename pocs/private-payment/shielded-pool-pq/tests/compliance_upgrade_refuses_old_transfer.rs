//! SPC's `compliance_upgrade_refuses_old_transfer` on the mock prover, with policy v2 of
//! `pq-gated-circuit` as the upgrade. The pool runs on mock verifiers, and the policies are
//! checked on the Binius64 circuits: each proof request is assigned to the circuit of the
//! policy the wallet proves under before the mock prover proves it.
//!
//! The 15,000 payment lands under v1. After activation the pool refuses the same payment
//! proved under v1 (`WrongPolicySourceHash`), a payment under the new limit lands with a
//! witness the v2 circuit accepts, and the wallet, now on v2, refuses to build the 15,000
//! payment at v2's rule.

#[rustfmt::skip]
#[path = "../../shielded-pool-compliance/tests/common/mod.rs"]
mod common;

use common::*;
use pq_gated_circuit::{
    Policy,
    V1,
    V2,
    policy_source_hash,
};
use shielded_pool_compliance::{
    adapters::mock_prover::MockProver,
    error::{
        PolicyError,
        ProverError,
    },
    policy::PolicyVersion,
    ports::{
        chain::ChainReader,
        prover::{
            Circuit,
            CircuitProof,
            ProofRequest,
            ProofSystem,
            Prover,
        },
    },
    wallet,
};
use shielded_pool_compliance_core::{
    run::{
        MoveError,
        Upgrade,
    },
    scenario::{
        COMPLIANCE_UPGRADE_REFUSES_OLD_TRANSFER as SCENARIO,
        MUSDC,
        Move,
    },
};
use shielded_pool_pq::witness::{
    self,
    check as harness_request_check,
};

/// The mock prover, after the request's witness satisfies the circuit built under `P`.
struct Checked<P>(std::marker::PhantomData<P>);

impl<P: Policy + Send + Sync> Prover for Checked<P> {
    fn proof_system(&self) -> ProofSystem {
        ProofSystem::Binius64R10V1
    }

    fn prove(&self, request: &ProofRequest) -> Result<CircuitProof, ProverError> {
        witness::assign::<P>(request).map_err(|e| ProverError::Backend(Box::new(e)))?;
        MockProver(ProofSystem::Binius64R10V1).prove(request)
    }

    fn verify(
        &self,
        circuit: Circuit,
        proof: &CircuitProof,
    ) -> Result<bool, ProverError> {
        MockProver(ProofSystem::Binius64R10V1).verify(circuit, proof)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_policy_upgrade_refuses_a_payment_the_old_policy_let_through() {
    let v1 = Checked::<V1>(std::marker::PhantomData);
    let v2 = Checked::<V2>(std::marker::PhantomData);
    let v2_source_hash = policy_source_hash::<V2>();

    let stage = Stage::open(base_epoch()).await;
    let mut run = stage.setup(&SCENARIO).await;
    // The deployed composite of mock verifiers accepts the mock proofs of either policy.
    run.upgrade(Upgrade {
        verifier: stage.deployment.composite_verifier,
        source_hash: v2_source_hash,
        version: PolicyVersion::V2,
    });

    let mut upgraded = false;
    for step in SCENARIO.moves {
        let prover: &dyn Prover = match step {
            Move::StaleTransfer { .. } => &v1,
            _ if upgraded => &v2,
            _ => &v1,
        };
        stage.step(&mut run, step, prover).await;
        upgraded |= matches!(step, Move::SetPolicy { .. });
    }
    assert_eq!(
        stage
            .ctx
            .rpc
            .effective_policy()
            .await
            .expect("effectivePolicy")
            .policy_source_hash,
        v2_source_hash
    );
    assert_eq!(
        confidential(&run, "bob"),
        (23_000 * MUSDC).to_string(),
        "15,000 under v1 and 8,000 under v2"
    );

    // A wallet on v2 refuses to build the large payment: v2's rule blocks it before any
    // witness exists.
    let large = Move::Transfer {
        actor: "alice",
        to: "bob",
        amount: 15_000 * MUSDC,
    };
    let Err(refused) = run.prepare(&large) else {
        panic!("the wallet must refuse the payment");
    };
    assert!(
        matches!(
            refused,
            MoveError::Wallet(wallet::Error::PolicyBlocked(PolicyError::Blocked))
        ),
        "v2 refuses for another reason: {refused:?}"
    );

    finish(run);
}
