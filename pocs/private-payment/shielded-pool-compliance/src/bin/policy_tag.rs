use std::path::Path;

use shielded_pool_compliance::{
    hash::HashScheme,
    policy::{
        PolicyVersion,
        commit::state_tag,
        reference::ReferencePolicy,
        source_hash::policy_source_hash,
        tag_file::render,
    },
};

/// `policy_tag.nr` holds Noir `Field` literals, so it is always Poseidon over BN254.
const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

fn main() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let policy_path = manifest_dir.join(PolicyVersion::V1.source_path());
    let source_hash = policy_source_hash(SCHEME, &policy_path)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", policy_path.display()));
    let tag = state_tag::<ReferencePolicy>(SCHEME, source_hash)
        .expect("a Poseidon source hash is canonical");

    let contents = render(source_hash, tag);

    let output_path = manifest_dir.join("circuits/lib/src/policy_tag.nr");
    std::fs::write(&output_path, contents)
        .unwrap_or_else(|e| panic!("failed to write {}: {e}", output_path.display()));
}
