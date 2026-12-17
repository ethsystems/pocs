//! The policy v1 `POLICY_SOURCE_HASH` agrees wherever it is written down: the circuit hashes its
//! own source (`pq_gated_circuit::policy_source_hash`), the publisher hashes the source file with
//! SPC's `policy_source_hash`, and every chain of `deployments.toml` configures the pool with
//! it. `STATE_TAG` follows from it: off-circuit it is SPC's, and the KATs check the circuit's
//! against it. SPC's `policy-tag` binary has no counterpart here: the Binius64 circuit reads its
//! source at build time, so there is no generated tag file to keep current.

use std::path::Path;

use pq_gated_circuit::{
    V1,
    policy_source_hash as circuit_source_hash,
};
use shielded_pool_compliance::{
    hash::HashScheme,
    policy::source_hash::policy_source_hash,
    types::Bytes32,
};

const KECCAK: HashScheme = HashScheme::KeccakPqspV1;

/// Each chain of `deployments.toml` and the policy source hash it configures.
fn configured_policy_source_hashes() -> Vec<(String, Bytes32)> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("deployments.toml");
    let doc: toml::Table =
        toml::from_str(&std::fs::read_to_string(&path).expect("read deployments.toml"))
            .expect("deployments.toml parses");
    doc.iter()
        .map(|(chain, block)| {
            let value = block["bytes32"]["initial_policy_source_hash"]
                .as_str()
                .unwrap_or_else(|| {
                    panic!("deployments.toml [{chain}.bytes32] has initial_policy_source_hash")
                });
            let bytes: [u8; 32] = hex::decode(value.trim_start_matches("0x"))
                .expect("hex")
                .try_into()
                .expect("32 bytes");
            (chain.clone(), Bytes32::from(bytes))
        })
        .collect()
}

#[test]
fn the_circuit_the_publisher_and_the_deployment_agree_on_policy_v1() {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("crates/pq-gated-circuit/src/policy.rs");
    let published = policy_source_hash(KECCAK, &source).expect("read policy.rs");
    let compiled = circuit_source_hash::<V1>();

    assert_eq!(
        published, compiled,
        "the publisher's hash of policy.rs is the circuit's"
    );
    let configured = configured_policy_source_hashes();
    assert!(
        configured.len() >= 2,
        "deployments.toml configures the local chain and Sepolia"
    );
    for (chain, hash) in configured {
        assert_eq!(
            hash, compiled,
            "deployments.toml [{chain}.bytes32].initial_policy_source_hash is stale relative to \
             policy.rs"
        );
    }
}
