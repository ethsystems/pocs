//! End to end on anvil, through a compliance upgrade, against this PoC's Keccak contracts: Alice
//! deposits and pays Bob under policy v1, governance queues the policy v2 composite and it takes
//! over, the pool refuses a v1 payment, a v2 payment lands, the wallet refuses a payment over v2's
//! single-transaction threshold, Bob withdraws to the payee under v2, and Alice exits her change
//! through the ungated path. `BiniusProver` proves every move live with the build of the policy
//! in force, and the split Binius64 verifier of each build checks it on chain behind
//! `BiniusVerifierAdapter`.
//!
//! The refused v1 payment is proved after activation, not before: the pool checks the epoch
//! before the policy, and the activation epoch is at least three epochs after `setPolicy`, so a
//! proof held back from before would fail on `WrongEpoch`. Proved at activation, against the
//! pool's current root and attestation roots, its only difference from the v2 payment that lands
//! next, which spends the same note, is the policy.
//!
//! `a_compliance_upgrade_verifies_on_chain` runs the moves in seconds with
//! `VCCM_USE_MOCK_PROOFS=1`, on mock verifiers and SPC's mock prover, after each witness satisfies
//! the Binius64 circuit of its policy; without the variable it does nothing. One live proof takes
//! 7 to 48 minutes, by circuit, and several GB, so the live run is ignored by default:
//!
//! ```sh
//! RAYON_NUM_THREADS=4 cargo test --release --features test-mocks --test e2e_anvil -- \
//!     --ignored --nocapture
//! ```

#[rustfmt::skip]
#[path = "../../shielded-pool-compliance/tests/common/mod.rs"]
mod common;

use std::{
    sync::Mutex,
    time::Instant,
};

use alloy::{
    network::TransactionBuilder,
    primitives::{
        Address as AlloyAddress,
        Bytes as AlloyBytes,
        U256,
    },
    providers::Provider,
    rpc::types::TransactionRequest,
    sol_types::{
        SolCall,
        SolError,
    },
};
use common::*;
use pq_gated_circuit::{
    GatedTransfer,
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
    types::Bytes32,
    wallet,
};
use shielded_pool_compliance_core::{
    domain::witness::TransferWitness,
    policy::PolicyVersion,
    run::{
        Call,
        MoveError,
        Prepared,
        Run,
        Upgrade,
    },
    scenario::{
        ALICE,
        BASE_EPOCH,
        BOB,
        MUSDC,
        Move,
        Scenario,
    },
};
use shielded_pool_pq::{
    BiniusProver,
    witness::{
        self,
        check as harness_request_check,
    },
};

alloy::sol! {
    #[sol(rpc)]
    interface ICompositeVerifier {
        function verifyTransfer(bytes calldata proof, bytes32[] calldata publicInputs)
            external view returns (bool);
    }
}

static E2E: Scenario = Scenario {
    name: "e2e_anvil",
    title: "A compliance upgrade on live proofs",
    summary: "Alice deposits 30,000 mUSDC and pays Bob 8,000 under policy v1. Governance \
              queues policy v2, which takes over; the pool refuses a payment proved under v1, \
              and the same payment proved under v2 lands. Bob withdraws his first note to the \
              payee under v2, and Alice exits her change through the ungated path, every move \
              with a live Binius64 proof.",
    funding: 30_000 * MUSDC,
    chapters: &[],
    moves: &[
        Move::Deposit {
            actor: ALICE.id,
            amount: 30_000 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 8_000 * MUSDC,
        },
        Move::SetPolicy {
            activation: BASE_EPOCH + 3,
        },
        // Under the replaced policy, after activation; the test sends it itself.
        Move::StaleTransfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 8_000 * MUSDC,
        },
        Move::Transfer {
            actor: ALICE.id,
            to: BOB.id,
            amount: 8_000 * MUSDC,
        },
        Move::Withdraw {
            actor: BOB.id,
            to: "payee",
        },
        // Last, so the gated moves report before the longest optional step.
        Move::WithdrawBlocked {
            actor: ALICE.id,
            to: "payee",
        },
    ],
};

const CIRCUITS: [Circuit; 4] = [
    Circuit::Deposit,
    Circuit::Transfer,
    Circuit::Withdraw,
    Circuit::WithdrawBlocked,
];

/// Proves under one policy version, timed: live with `BiniusProver`, or on the mock prover
/// after the request's witness satisfies that version's circuit. A live proof blocks for
/// minutes, so it leaves the runtime's worker through `block_in_place`. Keeps the last transfer
/// witness for the forced check.
struct Timed {
    policy: PolicyVersion,
    live: Option<BiniusProver>,
    last_transfer: Mutex<Option<TransferWitness>>,
}

impl Timed {
    fn new(policy: PolicyVersion, live: bool) -> Self {
        Self {
            policy,
            live: live.then(|| BiniusProver::committed(policy)),
            last_transfer: Mutex::new(None),
        }
    }
}

impl Prover for Timed {
    fn proof_system(&self) -> ProofSystem {
        ProofSystem::Binius64R10V1
    }

    fn prove(&self, request: &ProofRequest) -> Result<CircuitProof, ProverError> {
        let started = Instant::now();
        let proof = match &self.live {
            Some(prover) => tokio::task::block_in_place(|| prover.prove(request))?,
            None => {
                match self.policy {
                    PolicyVersion::V1 => witness::assign::<V1>(request).map(drop),
                    PolicyVersion::V2 => witness::assign::<V2>(request).map(drop),
                }
                .map_err(|e| ProverError::Backend(Box::new(e)))?;
                MockProver(ProofSystem::Binius64R10V1).prove(request)?
            }
        };
        eprintln!(
            "proved {:?} under {:?} in {:.0?}",
            request.circuit(),
            self.policy,
            started.elapsed()
        );
        if let ProofRequest::Transfer(w) = request {
            *self.last_transfer.lock().expect("unpoisoned") = Some((**w).clone());
        }
        Ok(proof)
    }

    fn verify(
        &self,
        circuit: Circuit,
        proof: &CircuitProof,
    ) -> Result<bool, ProverError> {
        match &self.live {
            Some(prover) => prover.verify(circuit, proof),
            None => MockProver(ProofSystem::Binius64R10V1).verify(circuit, proof),
        }
    }
}

/// The gas of the confirmed transaction in a recorded step, as JSON.
fn gas_used(value: &serde_json::Value) -> Option<u64> {
    match value {
        serde_json::Value::Object(map) => map
            .get("gas_used")
            .and_then(serde_json::Value::as_u64)
            .or_else(|| map.values().find_map(gas_used)),
        serde_json::Value::Array(items) => items.iter().find_map(gas_used),
        _ => None,
    }
}

/// Plays `step` and requires that it landed; prints its gas.
async fn landed(stage: &Stage, run: &mut Run, step: &Move<'_>, prover: &dyn Prover) {
    stage.step(run, step, prover).await;
    let recorded = run.recorder().steps().last().expect("a recorded step");
    let json = serde_json::to_value(recorded).expect("a step serializes");
    let gas =
        gas_used(&json).unwrap_or_else(|| panic!("{} did not land", recorded.title));
    eprintln!("{} (gas {gas})", recorded.title);
}

/// The revert of `call`, which the pool must refuse.
async fn revert_of(stage: &Stage, call: &Call) -> AlloyBytes {
    assert_eq!(call.from, stage.harness.deployer(), "the operator sends it");
    let request = TransactionRequest::default()
        .with_from(call.from)
        .with_to(call.to)
        .with_input(call.data.clone());
    match stage
        .harness
        .provider(DEPLOYER)
        .send_transaction(request)
        .await
    {
        Ok(_) => panic!("the pool accepted the v1 payment after the upgrade"),
        Err(error) => error
            .as_error_resp()
            .and_then(|e| e.as_revert_data())
            .unwrap_or_else(|| panic!("not a revert: {error}")),
    }
}

async fn verifies_transfer(
    stage: &Stage,
    verifier: AlloyAddress,
    proof: &CircuitProof,
) -> bool {
    ICompositeVerifier::new(verifier, stage.harness.provider(DEPLOYER))
        .verifyTransfer(
            proof.proof.clone().into(),
            proof.public_inputs.iter().copied().map(b256).collect(),
        )
        .call()
        .await
        .expect("verifyTransfer")
}

/// Forces a v2 payment the wallet refuses: `w`, a v2 payment that landed, with its payment
/// raised to `amount` and its change cut to match, assigned without the wallet. The v2 circuit
/// fails exactly its single-transaction assertion; the v1 circuit lets the same witness through.
fn force_over_threshold(w: &TransferWitness, amount: u64) {
    let (mut witness, public) =
        witness::transfer_witness(w).expect("the landed payment's witness");
    let owner = witness.owner_pubkey();
    let total: u64 = witness.outputs.iter().map(|o| o.amount).sum();
    for output in &mut witness.outputs {
        output.amount = if output.owner == owner {
            total - amount
        } else {
            amount
        };
    }

    let (_, v2) =
        GatedTransfer::build::<V2>().assign(&witness.statement::<V2>(&public), &witness);
    let error = v2.expect_err("the v2 circuit must refuse a payment over the threshold");
    assert_eq!(error.total, 1, "one assertion fails: {error}");
    assert!(
        error
            .to_string()
            .contains("policy_single_tx_over_threshold"),
        "the v2 circuit refuses for another reason: {error}"
    );

    let (_, v1) =
        GatedTransfer::build::<V1>().assign(&witness.statement::<V1>(&public), &witness);
    v1.expect("the v1 circuit lets the same payment through");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_compliance_upgrade_verifies_on_chain() {
    if !proof_backend::use_mock_proofs() {
        eprintln!(
            "skipped: set VCCM_USE_MOCK_PROOFS=1; the live run is the ignored test"
        );
        return;
    }
    compliance_upgrade(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[ignore = "proves six moves live (7 to 48 minutes each); run with the command in the \
            module docs"]
async fn a_compliance_upgrade_proves_live_and_verifies_on_chain() {
    assert!(
        !proof_backend::use_mock_proofs(),
        "the live run deploys the split verifiers; unset VCCM_USE_MOCK_PROOFS"
    );
    compliance_upgrade(true).await;
}

/// The moves of the module docs, proved live with `BiniusProver` or on the mock prover. The
/// harness deploys the verifiers that `VCCM_USE_MOCK_PROOFS` selects, which must agree with
/// `live`.
async fn compliance_upgrade(live: bool) {
    let v1 = Timed::new(PolicyVersion::V1, live);
    let v2 = Timed::new(PolicyVersion::V2, live);
    for prover in [&v1, &v2].into_iter().filter_map(|p| p.live.as_ref()) {
        for circuit in CIRCUITS {
            assert!(
                prover.has_build(circuit),
                "{circuit:?}'s build is committed"
            );
        }
    }

    let stage = Stage::open(base_epoch()).await;
    let v1_source_hash = policy_source_hash::<V1>();
    let v2_source_hash = policy_source_hash::<V2>();
    assert_eq!(
        stage.ctx.policy_source_hash, v1_source_hash,
        "the pool starts on v1"
    );
    let v2_composite = stage
        .deployment
        .composite_verifier_v2
        .expect("the deploy script deploys the v2 composite");
    let mut run = stage.setup(&E2E).await;
    run.upgrade(Upgrade {
        verifier: v2_composite,
        source_hash: v2_source_hash,
        version: PolicyVersion::V2,
    });
    let [deposit, pay, set_policy, stale_pay, pay_v2, withdraw, exit] = E2E.moves else {
        unreachable!("seven moves")
    };

    // 1. Under v1: the deposit and the first payment land.
    landed(&stage, &mut run, deposit, &v1).await;
    landed(&stage, &mut run, pay, &v1).await;

    // 2–3. Governance queues the v2 composite; the harness moves the chain to the activation
    // epoch, past the timelock, and v2 is in force.
    landed(&stage, &mut run, set_policy, &v1).await;
    let effective = stage
        .ctx
        .rpc
        .effective_policy()
        .await
        .expect("effectivePolicy");
    assert_eq!(
        effective.policy_source_hash, v2_source_hash,
        "v2 is in force"
    );
    assert_eq!(effective.verifier.as_ref(), v2_composite.as_slice());

    // 4. A payment proved under v1 against the chain as it is now: the pool refuses it on the
    // policy. Its epoch and roots are current, so no other check can refuse it.
    let root = pool_commitment_root(&stage).await;
    let Prepared::Prove(request) =
        run.prepare(stale_pay).expect("the v1 payment prepares")
    else {
        unreachable!("a payment is proved")
    };
    let proof = v1.prove(request).expect("the v1 payment proves");
    let call = run.call(&proof.proof).expect("a prepared move");
    let held = IShieldedPool::transferCall::abi_decode(&call.data)
        .expect("a transfer call")
        .p;
    assert_eq!(held.policySourceHash, b256(v1_source_hash));
    assert_eq!(held.epoch, U256::from(stage.epoch().0), "the current epoch");
    assert_eq!(held.commitmentRoot, b256(root), "the pool's current root");
    let registry = IAttestationRegistry::new(
        stage.deployment.registry,
        stage.harness.provider(DEPLOYER),
    );
    assert_eq!(
        held.attestationRoot,
        registry.attestationRoot().call().await.expect("root")
    );
    assert_eq!(
        held.attesterRevocationRoot,
        registry
            .attesterRevocationRoot()
            .call()
            .await
            .expect("root")
    );
    assert!(
        verifies_transfer(&stage, stage.deployment.composite_verifier, &proof).await,
        "the v1 composite accepts the v1 payment"
    );
    if live {
        assert!(
            !verifies_transfer(&stage, v2_composite, &proof).await,
            "the v2 composite refuses the v1 payment"
        );
    }
    let revert = revert_of(&stage, &call).await;
    assert_eq!(
        revert.as_ref(),
        IShieldedPool::WrongPolicySourceHash::SELECTOR,
        "the pool refuses the v1 payment on its policy, not for {revert}"
    );
    run.refused(&revert)
        .expect("the trace has copy for the refusal");
    eprintln!("the pool refuses the v1 payment: WrongPolicySourceHash");

    // 5. The same payment under v2, spending the same note against the same root, lands.
    assert_eq!(
        pool_commitment_root(&stage).await,
        root,
        "nothing landed in between"
    );
    landed(&stage, &mut run, pay_v2, &v2).await;
    assert!(
        nullifier_spent(
            &stage.harness,
            &stage.deployment,
            Bytes32::from(held.nullifier0.0)
        )
        .await,
        "the v2 payment spent the note the v1 payment tried to"
    );

    // 6. Over v2's single-transaction threshold, the wallet refuses before any proof; forced,
    // the v2 circuit refuses the witness.
    let large = Move::Transfer {
        actor: ALICE.id,
        to: BOB.id,
        amount: 12_000 * MUSDC,
    };
    match run.prepare(&large) {
        Err(MoveError::Wallet(wallet::Error::PolicyBlocked(PolicyError::Blocked))) => {}
        Err(other) => panic!("the wallet refuses for another reason: {other:?}"),
        Ok(_) => panic!("the wallet must refuse the payment"),
    }
    let paid = v2
        .last_transfer
        .lock()
        .expect("unpoisoned")
        .take()
        .expect("the v2 payment's witness");
    force_over_threshold(&paid, 12_000 * MUSDC);

    // 7. Bob withdraws his first note to the payee under v2; Alice exits ungated.
    landed(&stage, &mut run, withdraw, &v2).await;
    landed(&stage, &mut run, exit, &v2).await;

    let payee = stage.harness.account(PAYEE);
    assert_eq!(
        token_balance(&stage.harness, &stage.deployment, payee).await,
        U256::from(8_000 * MUSDC),
        "the payee holds Bob's withdrawal"
    );
    assert_eq!(confidential(&run, "bob"), (8_000 * MUSDC).to_string());
    // The ungated exit credits Alice's change in the pool rather than paying it out.
    assert_eq!(confidential(&run, "alice"), "0", "Alice's change has left");
    assert_eq!(
        token_balance(&stage.harness, &stage.deployment, stage.deployment.pool).await,
        U256::from(22_000 * MUSDC),
        "the pool holds Bob's v2 note and Alice's credited exit"
    );

    finish(run);
}
