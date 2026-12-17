//! KATs of the ungated withdraw (shielded-pool-pq `SPEC.md`, SPC
//! `circuits/withdraw_ungated/src/main.nr`).
//!
//! `honest_withdraw_and_counts`: an honest withdraw of a whole 5e9 note satisfies the circuit with
//! the statement the witness builder computes. Pins the AND, IMUL, BMUL counts, the private words
//! and the R10 VK constants.
//!
//! `invalid_ungated_withdraw_witnesses_fail`: each case changes the honest scenario or its
//! statement and must fail exactly the pinned assertions (`ConstraintSystem::verify` agrees); the
//! spec's `public_input_canonicality` vectors in the `token`, `amount` and `recipient` slots fail
//! exactly their zero-byte assertions when the spec rejects them.
//!
//! `committed_ungated_withdraw_proof_verifies`: the committed files (`tests/common`) load and
//! verify; altered inputs, proof bytes and a trailing byte are rejected. `gate_setup` and
//! `gate_production_proof` (ignored) recompute them.

mod common;

use std::fs;

use common::{
    Pins,
    address,
    address_width_cases,
    commitment_tree,
    failures,
    names,
    replace,
    rnd,
    spending_key,
    u64_width_cases,
    vectors_path,
};
use hex_literal::hex;
use pq_gated_circuit::{
    Input,
    MAX_DEPTH,
    Statement,
    reference::{
        self,
        be32,
    },
    ungated::{
        N_INPUTS,
        UngatedWithdraw,
        Witness,
        input,
    },
};
use serde_json::Value;
use shielded_pool_compliance_core::types::Bytes32;

fn honest() -> Witness {
    Witness {
        spending_key: spending_key(),
        token: address("token"),
        recipient: address("recipient"),
        note: Input {
            amount: 5_000_000_000,
            salt: rnd("ungated-salt"),
            proof_length: 0,
            index_bits: 0,
            path: [Bytes32::from([0; 32]); MAX_DEPTH],
        },
    }
}

/// The commitment tree `[f0, note, f1]`.
fn open(w: &mut Witness) {
    let pk = reference::owner_pubkey(&w.spending_key);
    let note = reference::commitment(&reference::note(
        &w.token,
        w.note.amount,
        &pk,
        &w.note.salt,
    ));
    let n = &mut w.note;
    pq_gated_circuit::reference::Opening {
        length: n.proof_length,
        index_bits: n.index_bits,
        siblings: n.path,
    } = commitment_tree(&[note]).opening(1);
}

fn opened() -> (Witness, Statement<N_INPUTS>) {
    let mut w = honest();
    open(&mut w);
    let statement = w.statement();
    (w, statement)
}

use common::Counts;

const COUNTS: Counts = ((20_302, 0, 384, 20_826), (20, 19, 18, 20, 14, 20));

#[test]
fn honest_withdraw_and_counts() {
    let circuit = UngatedWithdraw::build();
    let (w, statement) = opened();
    assert_eq!(
        failures(&circuit.circuit, circuit.assign(&statement, &w)),
        Vec::<String>::new()
    );
    assert_eq!(common::counts_and_params(&circuit.circuit), COUNTS);
}

#[test]
fn invalid_ungated_withdraw_witnesses_fail() {
    let circuit = UngatedWithdraw::build();
    let mut report = Vec::new();
    let (w, statement) = opened();
    let mut statements = address_width_cases(&statement, input::TOKEN, "token");
    statements.extend(address_width_cases(
        &statement,
        input::RECIPIENT,
        "recipient",
    ));
    statements.extend(u64_width_cases(&statement, input::AMOUNT, "amount"));
    statements.extend([
        (
            "amount_plus_one".to_string(),
            replace(&statement, input::AMOUNT, be32(w.note.amount + 1)),
            [names("membership", 4), names("nullifier", 4)].concat(),
        ),
        (
            "other_token".into(),
            replace(
                &statement,
                input::TOKEN,
                reference::aw(&address("other-token")),
            ),
            [names("membership", 4), names("nullifier", 4)].concat(),
        ),
        (
            // Unconstrained but for its width, as in the parent's circuit.
            "other_recipient".into(),
            replace(
                &statement,
                input::RECIPIENT,
                reference::aw(&address("other-recipient")),
            ),
            vec![],
        ),
        (
            "unknown_root".into(),
            replace(&statement, input::COMMITMENT_ROOT, rnd("unknown-root")),
            names("membership", 4),
        ),
        (
            // The note's nullifier under another spending key.
            "other_nullifier".into(),
            replace(&statement, input::NULLIFIER, rnd("other-nullifier")),
            names("nullifier", 4),
        ),
    ]);
    for (name, statement, expected) in statements {
        let got = failures(&circuit.circuit, circuit.assign(&statement, &w));
        report.push((name.clone(), got.clone()));
        assert_eq!(got, expected, "{name}");
    }

    // A note from another spending key: the honest statement, the witness's key changed.
    let mut thief = honest();
    open(&mut thief);
    thief.spending_key = rnd("thief-key");
    let got = failures(&circuit.circuit, circuit.assign(&statement, &thief));
    assert_eq!(
        got,
        [names("membership", 4), names("nullifier", 4)].concat()
    );
    let mut long = honest();
    open(&mut long);
    long.note.proof_length = 33;
    let got = failures(&circuit.circuit, circuit.assign(&statement, &long));
    assert_eq!(
        got,
        [vec!["proof_length".to_string()], names("membership", 4)].concat()
    );

    // SPEC.md Canonicalization's vectors in each slot of their type.
    let v: Value = serde_json::from_slice(&fs::read(vectors_path()).expect("vectors"))
        .expect("JSON");
    let mut n = 0;
    for case in v["public_input_canonicality"].as_array().expect("cases") {
        let p: [u8; 32] = (0..32)
            .map(|i| {
                u8::from_str_radix(
                    &case["P"].as_str().expect("hex")[2 * i..2 * i + 2],
                    16,
                )
                .expect("hex")
            })
            .collect::<Vec<_>>()
            .try_into()
            .expect("32 bytes");
        let slots: &[(usize, &str)] = match case["type"].as_str() {
            Some("U64") => &[(input::AMOUNT, "amount")],
            Some("Address") => {
                &[(input::TOKEN, "token"), (input::RECIPIENT, "recipient")]
            }
            _ => &[],
        };
        let reject = case["expect"]
            .as_str()
            .expect("expect")
            .starts_with("reject");
        for &(i, name) in slots {
            let got = failures(
                &circuit.circuit,
                circuit.assign(&replace(&statement, i, p.into()), &w),
            );
            let width: Vec<_> = got
                .iter()
                .filter(|f| f.starts_with(&format!("{name}_high")))
                .collect();
            assert_eq!(
                !width.is_empty(),
                reject,
                "{} in {name}: {got:?}",
                case["name"]
            );
            n += 1;
        }
    }
    assert_eq!(n, 15);
    eprintln!("{report:#?}");
}

// ---------------------------------------------------------------- the gate

const STEM: &str = "withdraw-ungated";

const PINS: Pins = Pins {
    vk: hex!("d5f2a6df7a431e0420c102caf03000d3e5c858aa7314b28c5c64ce5e7538e227"),
    setup: hex!("12b8e2df015d35c0d82695211576dfe97abd5c0000a26f2b5671563c5a13e4f9"),
    proof: hex!("45c8034881c1e8290f1d62444e044cc63c6b452323ed7d77030fde4facf9d05b"),
    final_state: 0x4a5b2158089f2901975359434e86ea20,
};

/// The proof binds `recipient`, which the circuit reads only for its width.
#[test]
fn committed_ungated_withdraw_proof_verifies() {
    let circuit = UngatedWithdraw::build();
    common::committed_gate_proof(
        circuit.circuit.constraint_system().clone(),
        &opened().1,
        STEM,
        &PINS,
        &[input::RECIPIENT, input::AMOUNT, input::TOKEN],
    );
}

#[test]
#[ignore = "one R10 setup tree"]
fn gate_setup() {
    let circuit = UngatedWithdraw::build();
    common::gate_setup(circuit.circuit.constraint_system().clone(), STEM, &PINS);
}

#[test]
#[ignore = "one R10 proof at production grinds"]
fn gate_production_proof() {
    let circuit = UngatedWithdraw::build();
    let (w, statement) = opened();
    let (values, result) = circuit.assign(&statement, &w);
    result.expect("the honest withdraw");
    common::gate_production_proof(
        circuit.circuit.constraint_system().clone(),
        &values,
        &statement,
        STEM,
        &PINS,
        input::RECIPIENT,
    );
}
