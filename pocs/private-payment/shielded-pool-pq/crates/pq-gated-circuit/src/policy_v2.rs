//! Policy v2, SPC `circuits/upgrade/policy.nr`: policy v1's slot and flags, but a transaction whose
//! value out exceeds the single-transaction threshold is a hard block, not a flag. The slot's u64
//! overflow still blocks.
//!
//! This file is the policy source the v2 builds of the gated circuits compile from:
//! `POLICY_SOURCE_HASH` is `policy_source_hash` over its bytes. Each rule is here twice, as plain
//! u64 arithmetic for the witness builder and as circuit gates, side by side.

use binius_core::word::Word;
use binius_frontend::{CircuitBuilder, Wire};

pub use crate::policy::{Facts, FactsWires, TxFacts};

/// `policy::K`, the number of state slots.
pub const K: usize = 1;
const TOTAL: usize = 0;

pub const FLAG_SINGLE_TX: u64 = 1;
pub const FLAG_AGGREGATE: u64 = 2;

const SINGLE_TX_THRESHOLD: u64 = 10_000_000_000;
const AGGREGATE_THRESHOLD: u64 = 50_000_000_000;

pub type State = [u64; K];

pub fn zero() -> State {
    [0; K]
}

/// `advance`: the next state, and whether a u64 operation overflowed (then no witness satisfies
/// the circuit).
pub fn advance(prev: &State, tx: &Facts) -> (State, bool) {
    let mut next = *prev;
    let (total, overflow) = prev[TOTAL].overflowing_add(tx.value_out);
    next[TOTAL] = total;
    (next, overflow)
}

/// `evaluate`: the flags, and whether the transaction is blocked (then no witness satisfies the
/// circuit).
pub fn evaluate(tx: &Facts, _prev: &State, next: &State) -> (u64, bool) {
    let blocked = tx.value_out > SINGLE_TX_THRESHOLD;
    let mut flags = 0;
    if next[TOTAL] > AGGREGATE_THRESHOLD {
        flags |= FLAG_AGGREGATE;
    }
    (flags, blocked)
}

/// `advance` in gates; the slot addition must not wrap (SPEC.md Amounts, item 4).
pub fn advance_wires(b: &CircuitBuilder, prev: &[Wire; K], tx: &FactsWires) -> [Wire; K] {
    let mut next = *prev;
    let (total, carry) = b.iadd(prev[TOTAL], tx.value_out);
    b.assert_false("policy_total_overflow", carry);
    next[TOTAL] = total;
    next
}

/// `evaluate` in gates: asserts the single-transaction block, returns the flags word.
pub fn evaluate_wires(
    b: &CircuitBuilder,
    tx: &FactsWires,
    _prev: &[Wire; K],
    next: &[Wire; K],
) -> Wire {
    b.assert_false(
        "policy_single_tx_over_threshold",
        b.icmp_ult(b.add_constant_64(SINGLE_TX_THRESHOLD), tx.value_out),
    );
    let aggregate = b.icmp_ult(b.add_constant_64(AGGREGATE_THRESHOLD), next[TOTAL]);
    // The comparison is an MSB-bool; move it to its flag bit.
    debug_assert_eq!(FLAG_AGGREGATE, 2);
    b.shl(b.shr(aggregate, 63), 1)
}

/// `zero()` as constant wires.
pub fn zero_wires(b: &CircuitBuilder) -> [Wire; K] {
    zero().map(|slot| b.add_constant(Word(slot)))
}
