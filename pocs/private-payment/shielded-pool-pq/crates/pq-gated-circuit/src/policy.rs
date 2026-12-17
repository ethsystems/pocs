//! Policy v1, the reference ruleset of SPC `circuits/lib/src/policy.nr`: one slot `TOTAL` (value
//! out this epoch), `FLAG_SINGLE_TX` when one transaction's value out exceeds its threshold,
//! `FLAG_AGGREGATE` when the epoch total does. No hard block beyond the slot's u64 overflow.
//!
//! This file is the policy source the gated circuits compile from: `POLICY_SOURCE_HASH` is
//! `policy_source_hash` over its bytes (`crate::policy_source_hash`). Each rule is here twice, as
//! plain u64 arithmetic for the witness builder and as circuit gates, side by side.

use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire};

/// `policy::K`, the number of state slots.
pub const K: usize = 1;
const TOTAL: usize = 0;

pub const FLAG_SINGLE_TX: u64 = 1;
pub const FLAG_AGGREGATE: u64 = 2;

// Demo values for a 6-decimal test token, as in SPC.
const SINGLE_TX_THRESHOLD: u64 = 10_000_000_000;
const AGGREGATE_THRESHOLD: u64 = 50_000_000_000;

pub type State = [u64; K];

pub fn zero() -> State {
    [0; K]
}

/// `TxFacts` (SPEC.md Policy interface): the 32-byte members are compared only for equality.
pub struct TxFacts<W, B> {
    pub epoch: W,
    pub seq: W,
    pub token: B,
    pub subject: B,
    pub counterparty: [B; 2],
    pub value_in: W,
    pub value_out: W,
    pub exit: B,
}

/// The facts in plain values.
pub type Facts = TxFacts<u64, [u8; 32]>;
/// The facts as wires: a u64 member is one word, a 32-byte member four.
pub type FactsWires = TxFacts<Wire, [Wire; 4]>;

/// `advance`: the next state, and whether a u64 operation overflowed (then no witness satisfies
/// the circuit).
pub fn advance(prev: &State, tx: &Facts) -> (State, bool) {
    let mut next = *prev;
    let (total, overflow) = prev[TOTAL].overflowing_add(tx.value_out);
    next[TOTAL] = total;
    (next, overflow)
}

pub fn evaluate(tx: &Facts, _prev: &State, next: &State) -> u64 {
    let mut flags = 0;
    if tx.value_out > SINGLE_TX_THRESHOLD {
        flags |= FLAG_SINGLE_TX;
    }
    if next[TOTAL] > AGGREGATE_THRESHOLD {
        flags |= FLAG_AGGREGATE;
    }
    flags
}

/// `advance` in gates; the slot addition must not wrap (SPEC.md Amounts, item 4).
pub fn advance_wires(b: &CircuitBuilder, prev: &[Wire; K], tx: &FactsWires) -> [Wire; K] {
    let mut next = *prev;
    let (total, carry) = b.iadd(prev[TOTAL], tx.value_out);
    b.assert_false("policy_total_overflow", carry);
    next[TOTAL] = total;
    next
}

/// `evaluate` in gates: the flags word.
pub fn evaluate_wires(
    b: &CircuitBuilder,
    tx: &FactsWires,
    _prev: &[Wire; K],
    next: &[Wire; K],
) -> Wire {
    let single = b.icmp_ult(b.add_constant_64(SINGLE_TX_THRESHOLD), tx.value_out);
    let aggregate = b.icmp_ult(b.add_constant_64(AGGREGATE_THRESHOLD), next[TOTAL]);
    // Each comparison is an MSB-bool; move it to its flag bit.
    let single = b.shr(single, 63);
    let aggregate = b.shl(b.shr(aggregate, 63), 1);
    debug_assert_eq!((FLAG_SINGLE_TX, FLAG_AGGREGATE), (1, 2));
    b.bxor(single, aggregate)
}

/// `zero()` as constant wires.
pub fn zero_wires(b: &CircuitBuilder) -> [Wire; K] {
    zero().map(|slot| b.add_constant(Word(slot)))
}
