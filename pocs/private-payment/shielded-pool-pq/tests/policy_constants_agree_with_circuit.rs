//! The wallet runs each policy version with SPC's Rust mirror (`PolicyVersion::apply`), and the
//! Binius64 circuits with `pq-gated-circuit`'s policy modules. The two Rust copies carry `K`, the
//! flag bits and the thresholds as separate literals, so this test runs both versions on each
//! side of every threshold and on the slot's overflow: a change to one copy alone fails here
//! instead of failing every proof.

use pq_gated_circuit::{
    Policy as CircuitPolicy,
    V1,
    V2,
    Verdict,
    policy,
};
use shielded_pool_compliance::{
    domain::tx_facts::TxFacts,
    policy::{
        Policy,
        PolicyVersion,
        reference::{
            AGGREGATE_THRESHOLD,
            ReferencePolicy,
            SINGLE_TX_THRESHOLD,
        },
    },
    types::{
        Bytes32,
        Flags,
    },
};

/// The circuit's verdict on a transaction of `value_out` after `total` this epoch: the next
/// slot and the flags, or `None` when no witness satisfies the circuit.
fn circuit<P: CircuitPolicy>(total: u64, value_out: u64) -> Option<(u64, u64)> {
    let facts = policy::Facts {
        epoch: 1,
        seq: 1,
        token: [0; 32],
        subject: [0; 32],
        counterparty: [[0; 32]; 2],
        value_in: value_out,
        value_out,
        exit: [0; 32],
    };
    let prev = [total];
    let next = P::advance(&prev, &facts).ok()?;
    match P::evaluate(&facts, &prev, &next) {
        Verdict::Pass { flags } => Some((next[0], flags.as_u64())),
        Verdict::Block { .. } => None,
    }
}

/// The wallet's verdict on the same transaction under `version`.
fn wallet(version: PolicyVersion, total: u64, value_out: u64) -> Option<(u64, u64)> {
    let zero = Bytes32::from([0; 32]);
    let facts = TxFacts {
        epoch: 1,
        seq: 1,
        token: zero,
        subject: zero,
        counterparty: [zero; 2],
        value_in: value_out,
        value_out,
        exit: zero,
    };
    let outcome = version.apply(&facts, [total]).ok()?;
    Some((outcome.state[0], outcome.flags.as_u64()))
}

#[test]
fn the_wallet_and_the_circuit_apply_the_same_policies() {
    assert_eq!(ReferencePolicy::K, policy::K, "policy::K");
    assert_eq!(Flags::FLAG_SINGLE_TX.as_u64(), policy::FLAG_SINGLE_TX);
    assert_eq!(Flags::FLAG_AGGREGATE.as_u64(), policy::FLAG_AGGREGATE);

    let cases = [
        (0, 0),
        (0, SINGLE_TX_THRESHOLD),
        (0, SINGLE_TX_THRESHOLD + 1),
        (AGGREGATE_THRESHOLD - 1, 1),
        (AGGREGATE_THRESHOLD, 1),
        (
            AGGREGATE_THRESHOLD - SINGLE_TX_THRESHOLD - 1,
            SINGLE_TX_THRESHOLD + 1,
        ),
        (AGGREGATE_THRESHOLD, SINGLE_TX_THRESHOLD),
        (u64::MAX - 1, 1),
        (u64::MAX, 1),
    ];
    for (total, value_out) in cases {
        assert_eq!(
            circuit::<V1>(total, value_out),
            wallet(PolicyVersion::V1, total, value_out),
            "v1: total {total}, value out {value_out}"
        );
        assert_eq!(
            circuit::<V2>(total, value_out),
            wallet(PolicyVersion::V2, total, value_out),
            "v2: total {total}, value out {value_out}"
        );
    }
    // The vectors reach v2's block, so the two versions are told apart.
    assert_ne!(
        wallet(PolicyVersion::V1, 0, SINGLE_TX_THRESHOLD + 1),
        wallet(PolicyVersion::V2, 0, SINGLE_TX_THRESHOLD + 1)
    );
}
