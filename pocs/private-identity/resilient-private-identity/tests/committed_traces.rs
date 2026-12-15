//! Every committed trace in `traces/` passes the checks a consumer runs (SPEC Section
//! 4.2 of `crates/trace-recorder`). This PoC has no encrypted notes, so Section 4.3
//! opens nothing. A change to `trace-recorder` that breaks a committed trace fails
//! here, without a chain or a prover.
//!
//! It also resumes each trace after its setup, as the wasm runner does, and checks that the
//! first move rebuilds what the recording holds: the recorded proof's public inputs, so
//! the wasm runner can reuse that proof, or the recorded call's calldata.

use std::{
    fs,
    path::Path,
};

use alloy::primitives::Address;
use resilient_private_identity_core::{
    run::{
        Deployment,
        Prepared,
        Run,
    },
    scenario::Scenario,
};
use trace_recorder::{
    Artifact,
    Phase,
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
        trace_recorder::check_notes(&trace, |_, _, _| None)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));

        let mut run = Run::resume(&text, deployment(&trace))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let first = run.scenario().moves[0];
        let mut recorded = trace
            .steps
            .iter()
            .skip_while(|step| step.phase == Phase::Setup)
            .flat_map(|step| &step.artifacts);
        match run.prepare(&first).expect("the first move prepares") {
            Prepared::Prove(witness) | Prepared::Present { witness, .. } => {
                let proof = recorded
                    .find_map(|artifact| match artifact {
                        Artifact::Proof(proof) => Some(proof),
                        _ => None,
                    })
                    .expect("a recorded proof");
                assert_eq!(
                    witness
                        .public_inputs()
                        .iter()
                        .map(|w| w.to_vec())
                        .collect::<Vec<_>>(),
                    proof
                        .public_inputs
                        .iter()
                        .map(|h| h.to_vec())
                        .collect::<Vec<_>>(),
                    "{}: the resumed run does not rebuild the recorded proof's public inputs",
                    path.display()
                );
            }
            Prepared::Send(call) => {
                let input = recorded
                    .find_map(|artifact| match artifact {
                        Artifact::Tx(tx) => tx.input.as_ref(),
                        _ => None,
                    })
                    .expect("a recorded call");
                assert_eq!(
                    call.data.to_vec(),
                    input.to_vec(),
                    "{}: the resumed run does not rebuild the recorded calldata",
                    path.display()
                );
            }
        }
        checked += 1;
    }
    assert_eq!(checked, 4, "the four recorded scenarios");
}

/// The deployment as far as the first move depends on it: each party's account, at the
/// index the scenario gives it.
fn deployment(trace: &Trace<'_>) -> Deployment {
    let scenario = Scenario::all()
        .into_iter()
        .find(|s| s.name == &*trace.header.scenario)
        .expect("a known scenario");
    let mut accounts = vec![Address::ZERO; 10];
    for party in &scenario.parties {
        let Some(index) = party.account else { continue };
        let address = trace
            .header
            .personas
            .iter()
            .find(|p| *p.id == *party.id)
            .and_then(|p| p.address.as_deref())
            .expect("the party's address");
        accounts[index] = Address::from_slice(address);
    }
    Deployment {
        identity_tree: Address::ZERO,
        enrollment: Address::ZERO,
        identity_verifier: Address::ZERO,
        accounts,
    }
}
