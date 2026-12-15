//! Scenario 9: the audit committee reconstructs Alice's chain for one epoch from the
//! ciphertexts the pool emitted, and every recomputed leaf is one the pool holds.

mod common;

use common::*;
use shielded_pool_compliance_core::scenario::AUDITOR_RECONSTRUCTS_CHAIN as SCENARIO;
use trace_recorder::Artifact;

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_committee_rebuilds_alices_epoch_from_ciphertexts_alone() {
    let stage = Stage::open(base_epoch()).await;
    let run = stage.play(&SCENARIO).await;

    let committed =
        observed_compliance_commitments(&stage.harness, &stage.deployment).await;
    assert_eq!(committed.len(), 4);

    // The reconstructions the two disclose steps recorded: Alice's deposit, transfer
    // and gated withdraw at seq 1 to 3, on the first three leaves the pool recorded,
    // then Bob's withdraw, which landed last.
    let chains: Vec<&serde_json::Value> = run
        .recorder()
        .steps()
        .iter()
        .filter(|step| &*step.action == "disclose")
        .flat_map(|step| &step.artifacts)
        .filter_map(|artifact| match artifact {
            Artifact::State(state) => Some(&state.data["txs"]),
            _ => None,
        })
        .collect();
    let column = |chain: &serde_json::Value, key: &str| -> Vec<String> {
        chain
            .as_array()
            .expect("txs")
            .iter()
            .map(|tx| tx[key].to_string().trim_matches('"').to_owned())
            .collect()
    };
    let leaves: Vec<String> = committed.iter().map(ToString::to_string).collect();
    assert_eq!(column(chains[0], "seq"), ["1", "2", "3"]);
    assert_eq!(column(chains[0], "commitment"), leaves[..3]);
    assert_eq!(column(chains[1], "commitment"), leaves[3..]);

    finish(run);
}
