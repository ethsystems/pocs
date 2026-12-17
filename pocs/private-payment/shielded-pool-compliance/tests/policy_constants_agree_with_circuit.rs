//! `policy::K`, `SINGLE_TX_THRESHOLD`, and `AGGREGATE_THRESHOLD` are duplicated
//! literals, in each version's Noir source (`circuits/lib/src/policy.nr` for v1,
//! `circuits/upgrade/policy.nr` for v2) and in `core/src/policy/reference.rs`. This test
//! reads each Noir source and asserts its Rust mirror agrees with it, so a change to one
//! alone fails here rather than silently diverging.

use std::path::Path;

use shielded_pool_compliance::policy::{
    Policy,
    PolicyVersion,
    reference::{
        AGGREGATE_THRESHOLD,
        ReferencePolicy,
        SINGLE_TX_THRESHOLD,
        UpgradePolicy,
    },
};

fn extract_u64(contents: &str, marker: &str) -> u64 {
    let start = contents
        .find(marker)
        .unwrap_or_else(|| panic!("marker `{marker}` not found in policy.nr"));
    let rest = &contents[start + marker.len()..];
    let end = rest
        .find(';')
        .expect("a Noir global declaration ends with `;`");
    let literal = rest[..end].trim().replace('_', "");
    literal.parse().unwrap_or_else(|_| {
        panic!("`{literal}` (from `{marker}`) is not a valid integer")
    })
}

fn assert_mirror_agrees<P: Policy>(version: PolicyVersion) {
    let source = version.source_path();
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(source);
    let contents = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", path.display()));

    let k = extract_u64(&contents, "pub global K: u32 =");
    let single_tx_threshold = extract_u64(&contents, "global SINGLE_TX_THRESHOLD: u64 =");
    let aggregate_threshold = extract_u64(&contents, "global AGGREGATE_THRESHOLD: u64 =");

    assert_eq!(k as usize, P::K, "policy::K disagrees with {source}");
    assert_eq!(
        single_tx_threshold, SINGLE_TX_THRESHOLD,
        "SINGLE_TX_THRESHOLD disagrees with {source}"
    );
    assert_eq!(
        aggregate_threshold, AGGREGATE_THRESHOLD,
        "AGGREGATE_THRESHOLD disagrees with {source}"
    );
}

#[test]
fn policy_constants_agree_with_the_noir_source() {
    assert_mirror_agrees::<ReferencePolicy>(PolicyVersion::V1);
}

#[test]
fn policy_v2_constants_agree_with_the_noir_source() {
    assert_mirror_agrees::<UpgradePolicy>(PolicyVersion::V2);
}
