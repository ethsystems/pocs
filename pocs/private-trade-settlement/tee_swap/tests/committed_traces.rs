//! Every committed trace in `traces/` passes the checks a consumer runs: SPEC Section
//! 4.2, then Section 4.3. A change to `trace-recorder` that breaks a committed trace
//! fails here, without a chain or a prover.
//!
//! It also resumes each trace after its setup, as the wasm runner does, and checks that the
//! first move rebuilds the recorded proof's public inputs, so the wasm runner can reuse
//! that proof.

use std::{
    fs,
    path::Path,
};

use alloy::primitives::Address;
use tee_swap_core::{
    run::{
        Contracts,
        Deployment,
        Prepared,
        Run,
    },
    trace::open,
};
use trace_recorder::{
    Artifact,
    Trace,
};

#[test]
fn every_committed_trace_checks() {
    let traces = Path::new(env!("CARGO_MANIFEST_DIR")).join("traces");
    let mut checked = 0;
    for entry in fs::read_dir(traces).expect("traces/") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("a readable trace");
        let trace = trace_recorder::parse(&text)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !trace.header.mock_proofs,
            "{} has mock proofs",
            path.display()
        );
        // No note in this PoC is a sealring ciphertext, so no key opens one.
        trace_recorder::check_notes(&trace, open)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));

        let mut run = Run::resume(&text, deployment(&trace))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let first = &run.scenario().moves[0];
        let Prepared::Prove(witness) =
            run.prepare(first).expect("the first move prepares")
        else {
            panic!("{}: the first move proves", path.display());
        };
        let recorded = trace
            .steps
            .iter()
            .flat_map(|step| &step.artifacts)
            .find_map(|artifact| match artifact {
                Artifact::Proof(proof) => Some(proof),
                _ => None,
            })
            .expect("a recorded proof");
        assert_eq!(
            witness
                .public_inputs()
                .words()
                .iter()
                .map(|w| w.to_vec())
                .collect::<Vec<_>>(),
            recorded
                .public_inputs
                .iter()
                .map(|h| h.to_vec())
                .collect::<Vec<_>>(),
            "{}: the resumed run does not rebuild the recorded proof's public inputs",
            path.display()
        );
        checked += 1;
    }
    assert_eq!(checked, 4, "the four recorded scenarios");
}

/// The deployment as far as the header depends on it: no witness reads an address,
/// and the deployer who sends every call.
fn deployment(trace: &Trace<'_>) -> Deployment {
    let operator = trace
        .header
        .personas
        .iter()
        .find(|p| &*p.id == "deployer")
        .and_then(|p| p.address.as_deref())
        .expect("the deployer's address");
    let none = Contracts {
        private_utxo: Address::ZERO,
        tee_lock: Address::ZERO,
    };
    Deployment {
        chain_a: none,
        chain_b: none,
        operator: Address::from_slice(operator),
    }
}
