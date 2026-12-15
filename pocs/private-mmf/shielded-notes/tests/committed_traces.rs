//! Parses and checks every committed trace, with no chain or prover, and fails
//! when a story has no committed trace.
//!
//! It also resumes each trace after its seed, as the wasm runner does, and plays
//! every move against the calls the trace recorded: each proof the run asks
//! for must have the recorded proof's public inputs, so the wasm runner can reuse
//! that proof, and the replayed trace must say what the committed one says.

mod common;

use alloy::primitives::Address;
use shielded_notes_core::{
    fund::Deployed,
    run::{
        Recorded,
        Run,
    },
    trace::open,
};
use trace_recorder::{
    Artifact,
    Phase,
    Step,
    Trace,
};

#[test]
fn committed_traces_check() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("traces");
    let mut checked = 0;
    for entry in std::fs::read_dir(&dir).expect("traces/ exists") {
        let path = entry.expect("a directory entry").path();
        if path.extension().is_none_or(|ext| ext != "jsonl") {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("the trace reads");
        let trace = trace_recorder::parse(&text)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        assert!(
            !trace.header.mock_proofs,
            "{} has mock proofs",
            path.display()
        );
        trace_recorder::check_notes(&trace, open)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));

        let deployed = deployed(&trace);
        let mut run = Run::resume(&text, deployed)
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let setup = trace
            .steps
            .iter()
            .take_while(|s| s.phase == Phase::Setup)
            .count();
        let mut recorded =
            Recorded::of(&trace.steps[setup..], &deployed).expect("the recorded calls");
        for step in run.scenario().moves() {
            run.replay(&step, &mut recorded)
                .unwrap_or_else(|e| panic!("{}: {step:?}: {e}", path.display()));
        }
        assert_eq!(
            public_inputs(run.recorder().steps()),
            public_inputs(&trace.steps),
            "{}: the resumed run does not rebuild the recorded proofs' public inputs",
            path.display()
        );
        common::assert_same_words(run.recorder(), &path);
        checked += 1;
    }
    assert_eq!(checked, 6, "one trace per story");
}

/// Every proof's public inputs, in order.
fn public_inputs(steps: &[Step<'_>]) -> Vec<Vec<Vec<u8>>> {
    steps
        .iter()
        .flat_map(|s| &s.artifacts)
        .filter_map(|a| match a {
            Artifact::Proof(p) => {
                Some(p.public_inputs.iter().map(|w| w.to_vec()).collect())
            }
            _ => None,
        })
        .collect()
}

/// The deployment as the trace shows it: the pool and the token as its
/// assets, the registry as the seed's attestations' target, and the agent's
/// and the relayer's addresses.
fn deployed(trace: &Trace<'_>) -> Deployed {
    let address = |id: &str| {
        trace
            .header
            .personas
            .iter()
            .find(|p| &*p.id == id)
            .and_then(|p| p.address.as_deref())
            .map(Address::from_slice)
            .expect("the persona's address")
    };
    let asset = |id: &str| {
        trace
            .header
            .assets
            .iter()
            .find(|a| &*a.id == id)
            .map(|a| Address::from_slice(&a.address))
            .expect("the asset")
    };
    let registry = trace
        .steps
        .iter()
        .flat_map(|s| &s.artifacts)
        .find_map(|a| match a {
            Artifact::Tx(tx) if &*tx.method == "addAttestations" => {
                Some(Address::from_slice(&tx.to))
            }
            _ => None,
        })
        .expect("an attestation");
    Deployed {
        contracts: shielded_notes::chain::Deployment {
            pool: asset("units"),
            registry,
            token: asset("shares"),
            chain_id: trace.header.chains[0].chain_id,
        },
        agent: address("agent"),
        relayer: address("relayer"),
        mock_proofs: trace.header.mock_proofs,
    }
}
