//! KATs of the gated deposit (shielded-pool-pq `SPEC.md`, SPC `circuits/deposit/src/main.nr`)
//! under policy v1 and policy v2.
//!
//! `honest_deposit_and_counts`, `honest_deposit_v2_and_counts`: an honest seq-1 deposit of 7e9
//! (the predecessor a gated withdraw of 3e9 earlier in the epoch) satisfies each build with the
//! statement the witness builder computes. Pins the AND, IMUL, BMUL counts, the private words and
//! the R10 VK constants.
//!
//! `invalid_deposit_witnesses_fail`, `invalid_deposit_witnesses_fail_v2`: each case changes the
//! honest scenario or its statement and must fail exactly the pinned assertions
//! (`ConstraintSystem::verify` agrees). A deposit's `value_out` is 0, so neither policy's total can
//! overflow and v2's single-transaction block cannot fire on it.
//!
//! `committed_deposit_proof_verifies`, `committed_deposit_proof_verifies_v2`: the committed files
//! of each build (`tests/common`) load and verify; altered inputs, proof bytes and a trailing byte
//! are rejected. `gate_setup`, `gate_production_proof` and their `_v2` twins (ignored) recompute them.

mod common;

use common::{
    EPOCH,
    Pins,
    address,
    address_width_cases,
    attestation,
    commitment_tree,
    compliance_seq_1,
    failures,
    names,
    open_attestations,
    replace,
    rnd,
    spending_key,
    u64_width_cases,
    wrong_policy_case,
};
use hex_literal::hex;
use pq_gated_circuit::{
    EPOCH_SECONDS,
    Policy,
    Public,
    Statement,
    V1,
    V2,
    Verdict,
    deposit::{
        GatedDeposit,
        N_INPUTS,
        Witness,
        input,
    },
    policy,
    reference::{
        self,
        be32,
    },
};
use shielded_pool_compliance_core::types::{
    Bytes32,
    Flags,
};

fn honest() -> (Witness, Public) {
    let witness = Witness {
        spending_key: spending_key(),
        token: address("token"),
        amount: 7_000_000_000,
        salt: rnd("deposit-salt"),
        attestation: attestation(0, 2, u64::MAX),
        compliance: compliance_seq_1(),
    };
    let public = Public {
        epoch: EPOCH,
        min_accepted_generation: 2,
        payload_commitment: reference::k(&[b"deposit-payload"]),
    };
    (witness, public)
}

/// Builds the commitment tree `[f0, cn_prev, f1]` and the attestation trees of the depositor;
/// returns the commitment tree's root, the pool's current root.
fn open<P: Policy>(w: &mut Witness, epoch: u64) -> Bytes32 {
    let pk = w.owner_pubkey();
    let tree = commitment_tree(&[w.compliance.predecessor::<P>(&pk, epoch)]);
    let c = &mut w.compliance;
    pq_gated_circuit::reference::Opening {
        length: c.proof_length,
        index_bits: c.index_bits,
        siblings: c.path,
    } = tree.opening(1);
    open_attestations(std::slice::from_mut(&mut w.attestation), &[pk]);
    tree.root()
}

fn opened<P: Policy>() -> (Witness, Public, Statement<N_INPUTS>) {
    let (mut w, public) = honest();
    let root = open::<P>(&mut w, public.epoch);
    let statement = w.statement::<P>(&public, root);
    (w, public, statement)
}

use common::Counts;

const COUNTS: Counts = ((41_195, 0, 664, 42_132), (20, 19, 18, 21, 15, 52));
const COUNTS_V2: Counts = ((41_195, 0, 664, 42_132), (20, 19, 18, 21, 15, 52));

fn honest_and_counts<P: Policy>(expected: Counts) {
    let circuit = GatedDeposit::build::<P>();
    let (w, public, statement) = opened::<P>();
    let tx = w.tx_facts(public.epoch);
    let next = P::advance(&w.compliance.prev, &tx).expect("no overflow");
    assert_eq!(
        P::evaluate(&tx, &w.compliance.prev, &next),
        Verdict::Pass { flags: Flags::NONE }
    );
    assert_eq!(
        failures(&circuit.circuit, circuit.assign(&statement, &w)),
        Vec::<String>::new()
    );
    assert_eq!(common::counts_and_params(&circuit.circuit), expected);
}

#[test]
fn honest_deposit_and_counts() {
    honest_and_counts::<V1>(COUNTS);
}

#[test]
fn honest_deposit_v2_and_counts() {
    honest_and_counts::<V2>(COUNTS_V2);
}

type Edit = fn(&mut Witness, &mut Public);

fn invalid<P: Policy>() {
    let circuit = GatedDeposit::build::<P>();
    let scenarios: Vec<(&str, Edit, bool, Vec<String>)> = vec![
        (
            "expired_attestation",
            |w, p| w.attestation.expires_at = (p.epoch + 1) * EPOCH_SECONDS - 1,
            true,
            vec!["subject_attestation_expired".into()],
        ),
        (
            "revoked_attester",
            |w, p| w.attestation.revoked_at = p.epoch,
            true,
            vec!["subject_attestation_attester_revoked".into()],
        ),
        (
            "retired_generation",
            |w, p| w.attestation.generation = p.min_accepted_generation - 1,
            true,
            vec!["subject_attestation_generation_retired".into()],
        ),
        (
            // The registry revoked slot 1 at epoch 100.
            "attester_revoked_long_ago",
            |w, _| {
                w.attestation.attester = common::attesters()[1];
                w.attestation.rev_slot = 1;
                w.attestation.revoked_at = 100;
            },
            true,
            vec!["subject_attestation_attester_revoked".into()],
        ),
        (
            "stale_epoch_predecessor",
            |_, p| p.epoch += 1,
            false,
            names("predecessor_membership", 4),
        ),
        (
            "seq_overflow",
            |w, _| w.compliance.seq = u64::MAX,
            true,
            vec!["seq_overflow".into()],
        ),
        (
            "epoch_end_overflow",
            |w, p| {
                p.epoch = u64::MAX / EPOCH_SECONDS;
                (w.attestation.expires_at, w.attestation.revoked_at) =
                    (u64::MAX, u64::MAX);
            },
            true,
            vec!["epoch_end_overflow".into()],
        ),
        (
            "seq_0_honest",
            |w, _| {
                w.compliance.seq = 0;
                w.compliance.prev = policy::zero();
                w.compliance.path = [Bytes32::from([9; 32]); pq_gated_circuit::MAX_DEPTH];
            },
            false,
            vec![],
        ),
        (
            "seq_0_prev_not_zero",
            |w, _| w.compliance.seq = 0,
            true,
            vec!["origin_prev[0]".into()],
        ),
    ];
    let mut report = Vec::new();
    for (name, edit, reopen, expected) in scenarios {
        let (mut w, mut public) = honest();
        let mut root = open::<P>(&mut w, public.epoch);
        edit(&mut w, &mut public);
        if reopen {
            root = open::<P>(&mut w, public.epoch);
        }
        let got = failures(
            &circuit.circuit,
            circuit.assign(&w.statement::<P>(&public, root), &w),
        );
        report.push((name.to_string(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }

    let (w, public, honest) = opened::<P>();
    let mut statements = address_width_cases(&honest, input::TOKEN, "token");
    for (i, name) in [
        (input::AMOUNT, "amount"),
        (input::EPOCH, "epoch"),
        (input::MIN_ACCEPTED_GENERATION, "min_accepted_generation"),
    ] {
        statements.extend(u64_width_cases(&honest, i, name));
    }
    statements.extend([
        (
            "epoch_seconds_86401".to_string(),
            replace(&honest, input::EPOCH_SECONDS, be32(EPOCH_SECONDS + 1)),
            vec!["epoch_seconds[3]".to_string()],
        ),
        (
            // One more unit than the minted note holds.
            "amount_plus_one".into(),
            replace(&honest, input::AMOUNT, be32(w.amount + 1)),
            [
                names("commitment", 4),
                names("compliance_commitment_out", 4),
            ]
            .concat(),
        ),
        (
            "other_token".into(),
            replace(
                &honest,
                input::TOKEN,
                reference::aw(&address("other-token")),
            ),
            names("commitment", 4),
        ),
        (
            "stale_epoch_statement".into(),
            replace(&honest, input::EPOCH, be32(public.epoch + 1)),
            [
                names("predecessor_membership", 4),
                names("velocity_nullifier", 4),
                names("compliance_commitment_out", 4),
            ]
            .concat(),
        ),
        wrong_policy_case(&honest, input::POLICY_SOURCE_HASH),
        (
            "payload_commitment_free".into(),
            replace(&honest, input::PAYLOAD_COMMITMENT, [7; 32].into()),
            vec![],
        ),
    ]);
    for (name, statement, expected) in statements {
        let got = failures(&circuit.circuit, circuit.assign(&statement, &w));
        report.push((name.clone(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }
    eprintln!("{report:#?}");
}

#[test]
fn invalid_deposit_witnesses_fail() {
    invalid::<V1>();
}

#[test]
fn invalid_deposit_witnesses_fail_v2() {
    invalid::<V2>();
}

// ---------------------------------------------------------------- the gate

const STEM: &str = "gated-deposit";
const STEM_V2: &str = "gated-deposit-v2";

const PINS: Pins = Pins {
    vk: hex!("4f2601fe2a7eb90f48c9f64b23614a7c9d987a441dc712595b8e5a941bbe7625"),
    setup: hex!("3acecf3108981b919e12166ff8ad4781870753258a3f38098fcc7a42e0e0f6ef"),
    proof: hex!("79aeeb965b1fd1d0b4acb8028062ed4108c44b3ffd648256c8964e63272a7b2d"),
    final_state: 0xa47a8a14e6f35c9b31c67aef599b321f,
};

const PINS_V2: Pins = Pins {
    vk: hex!("4d789c5afd8247ef16335f3bc300a36fe7e39c58923ae216c677d36b6733ae14"),
    setup: hex!("dca98508c4e1be69a64782c47d054aa2434fdf62b84216385e1b7a3c28c3fee1"),
    proof: hex!("515b693099c5332ff18426ae623f3f4cf1680daa560b0c78952476d690355500"),
    final_state: 0x3486941e51de01fd3711fd2f62c72843,
};

fn committed<P: Policy>(stem: &str, pins: &Pins) {
    let circuit = GatedDeposit::build::<P>();
    common::committed_gate_proof(
        circuit.circuit.constraint_system().clone(),
        &opened::<P>().2,
        stem,
        pins,
        &[input::PAYLOAD_COMMITMENT, input::AMOUNT, input::EPOCH],
    );
}

#[test]
fn committed_deposit_proof_verifies() {
    committed::<V1>(STEM, &PINS);
}

#[test]
fn committed_deposit_proof_verifies_v2() {
    committed::<V2>(STEM_V2, &PINS_V2);
}

fn setup<P: Policy>(stem: &str, pins: &Pins) {
    let circuit = GatedDeposit::build::<P>();
    common::gate_setup(circuit.circuit.constraint_system().clone(), stem, pins);
}

fn prove<P: Policy>(stem: &str, pins: &Pins) {
    let circuit = GatedDeposit::build::<P>();
    let (w, _, statement) = opened::<P>();
    let (values, result) = circuit.assign(&statement, &w);
    result.expect("the honest deposit");
    common::gate_production_proof(
        circuit.circuit.constraint_system().clone(),
        &values,
        &statement,
        stem,
        pins,
        input::PAYLOAD_COMMITMENT,
    );
}

#[test]
#[ignore = "one R10 setup tree"]
fn gate_setup() {
    setup::<V1>(STEM, &PINS);
}

#[test]
#[ignore = "one R10 proof at production grinds"]
fn gate_production_proof() {
    prove::<V1>(STEM, &PINS);
}

#[test]
#[ignore = "one R10 setup tree"]
fn gate_setup_v2() {
    setup::<V2>(STEM_V2, &PINS_V2);
}

#[test]
#[ignore = "one R10 proof at production grinds"]
fn gate_production_proof_v2() {
    prove::<V2>(STEM_V2, &PINS_V2);
}
