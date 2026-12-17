//! KATs of the gated withdraw (shielded-pool-pq `SPEC.md`, SPC `circuits/withdraw/src/main.nr`)
//! under policy v1 and policy v2.
//!
//! `honest_withdraw_and_counts`, `honest_withdraw_v2_and_counts`: an honest seq-1 withdraw of a
//! whole 8e9 note to a recipient address (the predecessor a gated withdraw of 3e9 earlier in the
//! epoch) satisfies each build with the statement the witness builder computes. Pins the AND,
//! IMUL, BMUL counts, the private words and the R10 VK constants.
//!
//! `invalid_withdraw_witnesses_fail`, `invalid_withdraw_witnesses_fail_v2`: each case changes the
//! honest scenario or its statement and must fail exactly the pinned assertions
//! (`ConstraintSystem::verify` agrees). `v1_withdraw_has_no_v2_witness`: a 12e9 withdraw satisfies
//! v1 (flagged) and fails v2 at the single-transaction block only.
//!
//! `committed_withdraw_proof_verifies`, `committed_withdraw_proof_verifies_v2`: the committed files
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
    Input,
    MAX_DEPTH,
    Policy,
    Public,
    Statement,
    V1,
    V2,
    Verdict,
    policy,
    reference::{
        self,
        be32,
    },
    withdraw::{
        GatedWithdraw,
        N_INPUTS,
        Witness,
        input,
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
        recipient: address("recipient"),
        note: Input {
            amount: 8_000_000_000,
            salt: rnd("withdraw-salt"),
            proof_length: 0,
            index_bits: 0,
            path: [Bytes32::from([0; 32]); MAX_DEPTH],
        },
        attestation: attestation(0, 2, u64::MAX),
        compliance: compliance_seq_1(),
    };
    let public = Public {
        epoch: EPOCH,
        min_accepted_generation: 2,
        payload_commitment: reference::k(&[b"withdraw-payload"]),
    };
    (witness, public)
}

/// 12e9 out: over the single-transaction threshold.
fn over_threshold() -> (Witness, Public) {
    let (mut w, public) = honest();
    w.note.amount = 12_000_000_000;
    (w, public)
}

/// The commitment tree `[f0, note, f1, cn_prev, f2]` and the attestation trees of the subject.
fn open<P: Policy>(w: &mut Witness, epoch: u64) {
    let pk = w.owner_pubkey();
    let note = reference::commitment(&reference::note(
        &w.token,
        w.note.amount,
        &pk,
        &w.note.salt,
    ));
    let tree = commitment_tree(&[note, w.compliance.predecessor::<P>(&pk, epoch)]);
    let n = &mut w.note;
    pq_gated_circuit::reference::Opening {
        length: n.proof_length,
        index_bits: n.index_bits,
        siblings: n.path,
    } = tree.opening(1);
    let c = &mut w.compliance;
    pq_gated_circuit::reference::Opening {
        length: c.proof_length,
        index_bits: c.index_bits,
        siblings: c.path,
    } = tree.opening(3);
    open_attestations(std::slice::from_mut(&mut w.attestation), &[pk]);
}

fn opened<P: Policy>(
    scenario: fn() -> (Witness, Public),
) -> (Witness, Public, Statement<N_INPUTS>) {
    let (mut w, public) = scenario();
    open::<P>(&mut w, public.epoch);
    let statement = w.statement::<P>(&public);
    (w, public, statement)
}

use common::Counts;

const COUNTS: Counts = ((60_335, 0, 1_048, 61_787), (20, 19, 18, 21, 15, 56));
const COUNTS_V2: Counts = ((60_335, 0, 1_048, 61_787), (20, 19, 18, 21, 15, 56));

fn honest_and_counts<P: Policy>(expected: Counts) {
    let circuit = GatedWithdraw::build::<P>();
    let (w, public, statement) = opened::<P>(honest);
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
fn honest_withdraw_and_counts() {
    honest_and_counts::<V1>(COUNTS);
}

#[test]
fn honest_withdraw_v2_and_counts() {
    honest_and_counts::<V2>(COUNTS_V2);
}

/// A 12e9 withdraw is valid under v1, flagged; under v2 the same witness fails only the block.
/// `value_out` is the `amount` input, so no other witness of that statement escapes it.
#[test]
fn v1_withdraw_has_no_v2_witness() {
    let v1 = GatedWithdraw::build::<V1>();
    let v2 = GatedWithdraw::build::<V2>();
    let (w, public, statement) = opened::<V1>(over_threshold);
    let tx = w.tx_facts(public.epoch);
    let next = V1::advance(&w.compliance.prev, &tx).expect("no overflow");
    assert_eq!(
        V1::evaluate(&tx, &w.compliance.prev, &next),
        Verdict::Pass {
            flags: Flags::FLAG_SINGLE_TX,
        }
    );
    assert_eq!(
        failures(&v1.circuit, v1.assign(&statement, &w)),
        Vec::<String>::new()
    );
    let (w, _, statement) = opened::<V2>(over_threshold);
    assert!(
        V2::evaluate(&tx, &w.compliance.prev, &next).blocks(),
        "v2 blocks it"
    );
    assert_eq!(
        failures(&v2.circuit, v2.assign(&statement, &w)),
        vec!["policy_single_tx_over_threshold".to_string()]
    );
}

type Edit = fn(&mut Witness, &mut Public);

fn invalid<P: Policy>(extra: Vec<(&'static str, Edit, bool, Vec<String>)>) {
    let circuit = GatedWithdraw::build::<P>();
    let scenarios: Vec<(&str, Edit, bool, Vec<String>)> = vec![
        (
            "policy_blocks_total_overflow",
            |w, _| w.compliance.prev = [u64::MAX - 1_000_000_000],
            true,
            vec!["policy_total_overflow".into()],
        ),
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
                w.compliance.path = [Bytes32::from([9; 32]); MAX_DEPTH];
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
        (
            // Past the tree's depth. The statement's root follows the note's 32-level opening, so
            // the predecessor's opening no longer reaches it.
            "proof_length_33",
            |w, _| w.note.proof_length = 33,
            false,
            [
                vec!["proof_length".into()],
                names("predecessor_membership", 4),
            ]
            .concat(),
        ),
    ];
    let mut report = Vec::new();
    for (name, edit, reopen, expected) in scenarios.into_iter().chain(extra) {
        let (mut w, mut public) = honest();
        open::<P>(&mut w, public.epoch);
        edit(&mut w, &mut public);
        if reopen {
            open::<P>(&mut w, public.epoch);
        }
        let got = failures(
            &circuit.circuit,
            circuit.assign(&w.statement::<P>(&public), &w),
        );
        report.push((name.to_string(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }

    let (w, public, honest) = opened::<P>(honest);
    let mut statements = address_width_cases(&honest, input::TOKEN, "token");
    statements.extend(address_width_cases(&honest, input::RECIPIENT, "recipient"));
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
            // One unit more than the note holds.
            "amount_plus_one".into(),
            replace(&honest, input::AMOUNT, be32(w.note.amount + 1)),
            [
                names("membership", 4),
                names("nullifier", 4),
                names("compliance_commitment_out", 4),
            ]
            .concat(),
        ),
        (
            // The funds to another address: `exit` is bound in `facts_out`.
            "other_recipient".into(),
            replace(
                &honest,
                input::RECIPIENT,
                reference::aw(&address("other-recipient")),
            ),
            names("compliance_commitment_out", 4),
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
fn invalid_withdraw_witnesses_fail() {
    invalid::<V1>(vec![]);
}

#[test]
fn invalid_withdraw_witnesses_fail_v2() {
    invalid::<V2>(vec![(
        // 10e9 + 1 out: flagged under v1, blocked under v2.
        "v2_blocks_single_tx",
        |w, _| w.note.amount = 10_000_000_001,
        true,
        vec!["policy_single_tx_over_threshold".into()],
    )]);
}

// ---------------------------------------------------------------- the gate

const STEM: &str = "gated-withdraw";
const STEM_V2: &str = "gated-withdraw-v2";

const PINS: Pins = Pins {
    vk: hex!("6848b5f19bf49e703c27cc92aca624732251f27dda8116330ba769d7e03e2e5f"),
    setup: hex!("d58cd8519cb229ad325ae04bb8a96c22b3b25e3440242bb7df58431c5175de0c"),
    proof: hex!("5b0e3ba11e21ade45015636179e5bb0805133d40579ebac8a33d718b1e132fed"),
    final_state: 0x35e6f355d507e2ddb51da93b98847a8b,
};

const PINS_V2: Pins = Pins {
    vk: hex!("2c980415711496791fb49156eb02a9190534e5bcc0801bdf2f6c36f8e5bd71f6"),
    setup: hex!("fb79de5ff4ce7f8bd49973164a0b7f81c318b96da8643e7b44d58d4e89202f55"),
    proof: hex!("2b8311d076b3172c5108f6e5743e20f10ff397497b652544ee017f7895e4ed68"),
    final_state: 0x1f66d24c86fca8464490b03bb5d591e6,
};

fn committed<P: Policy>(stem: &str, pins: &Pins) {
    let circuit = GatedWithdraw::build::<P>();
    common::committed_gate_proof(
        circuit.circuit.constraint_system().clone(),
        &opened::<P>(honest).2,
        stem,
        pins,
        &[
            input::PAYLOAD_COMMITMENT,
            input::RECIPIENT,
            input::AMOUNT,
            input::EPOCH,
        ],
    );
}

#[test]
fn committed_withdraw_proof_verifies() {
    committed::<V1>(STEM, &PINS);
}

#[test]
fn committed_withdraw_proof_verifies_v2() {
    committed::<V2>(STEM_V2, &PINS_V2);
}

fn setup<P: Policy>(stem: &str, pins: &Pins) {
    let circuit = GatedWithdraw::build::<P>();
    common::gate_setup(circuit.circuit.constraint_system().clone(), stem, pins);
}

fn prove<P: Policy>(stem: &str, pins: &Pins) {
    let circuit = GatedWithdraw::build::<P>();
    let (w, _, statement) = opened::<P>(honest);
    let (values, result) = circuit.assign(&statement, &w);
    result.expect("the honest withdraw");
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
