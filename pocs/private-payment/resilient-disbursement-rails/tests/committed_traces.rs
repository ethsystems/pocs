//! Parses and checks every committed trace, with no chain or prover, and fails
//! when a traced scenario has no committed trace.
//!
//! It also resumes each trace after its setup, as the wasm runner does, plays its first
//! claim with the recorded proofs and checks that the claim carries the recorded
//! public inputs, so the wasm runner can reuse those proofs.

use alloy::{
    primitives::{
        Address,
        U256,
    },
    sol,
    sol_types::SolCall,
};
use resilient_disbursement_rails_core::{
    run::{
        Deployment,
        Prepared,
        Run,
    },
    trace::open,
};
use trace_recorder::{
    Artifact,
    Phase,
    Proof,
    Trace,
};

sol! {
    function claim(
        bytes claimProof,
        uint256[10] claimPublicInputs,
        bytes poolWithdrawProof,
        uint256[5] poolPublicInputs
    ) external;
}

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
        checked += 1;

        // A scenario whose prover refused records no proof to reuse.
        let recorded: Vec<_> = trace
            .steps
            .iter()
            .flat_map(|step| &step.artifacts)
            .filter_map(|artifact| match artifact {
                Artifact::Proof(proof) => Some(proof),
                _ => None,
            })
            .take(2)
            .collect();
        let [claim, withdraw] = recorded[..] else {
            continue;
        };
        let mut run = Run::resume(&text, deployment(&trace))
            .unwrap_or_else(|e| panic!("{}: {e}", path.display()));
        let mut next = run
            .scenario()
            .moves
            .iter()
            .find_map(|step| match run.prepare(step).expect("the move prepares") {
                Prepared::Message(_) => {
                    run.delivered().expect("the relay opens the voucher");
                    None
                }
                prepared => Some(prepared),
            })
            .expect("a proving move");
        for proof in [claim, withdraw] {
            assert!(
                matches!(next, Prepared::Prove(_)),
                "{}: a proof",
                path.display()
            );
            next = run.call(&proof.bytes).expect("a pending claim");
        }
        let Prepared::Send(call) = next else {
            panic!("{}: the claim sends after two proofs", path.display());
        };
        let sent = claimCall::abi_decode(&call.data).expect("claim calldata");
        let words = |inputs: &[U256]| -> Vec<Vec<u8>> {
            inputs.iter().map(|w| w.to_be_bytes_vec()).collect()
        };
        let recorded = |proof: &Proof<'_>| -> Vec<Vec<u8>> {
            proof.public_inputs.iter().map(|h| h.to_vec()).collect()
        };
        assert_eq!(
            (
                words(&sent.claimPublicInputs),
                words(&sent.poolPublicInputs)
            ),
            (recorded(claim), recorded(withdraw)),
            "{}: the resumed run does not rebuild the recorded proofs' public inputs",
            path.display()
        );
    }
    assert_eq!(checked, 8, "one trace per traced scenario");
}

/// The deployment as far as a witness depends on it: the token, the claim contract
/// the first claim calls, and the accounts the personas name.
fn deployment(trace: &Trace<'_>) -> Deployment {
    let persona = |id: &str| {
        trace
            .header
            .personas
            .iter()
            .find(|p| &*p.id == id)
            .and_then(|p| p.address.as_deref())
            .map(Address::from_slice)
            .unwrap_or_else(|| panic!("{id}'s address"))
    };
    let claim_contract = trace
        .steps
        .iter()
        .filter(|step| step.phase != Phase::Setup)
        .flat_map(|step| &step.artifacts)
        .find_map(|artifact| match artifact {
            Artifact::Tx(tx) => Some(Address::from_slice(&tx.to)),
            _ => None,
        })
        .expect("a claim");
    Deployment {
        registry: Address::ZERO,
        multisig: persona("funder"),
        pool: Address::ZERO,
        claim_contract,
        factory: Address::ZERO,
        token: Address::from_slice(&trace.header.assets[0].address),
        operator: persona("registry_operator"),
    }
}
