//! The persistent `MerkleStore` adapter, over `rotortree::RotorTree` with its `storage`
//! feature, which a native wallet keeps on disk. The node hash and the proof shape are
//! `lean_tree`'s, which the in-memory tree and the wasm build share.

use std::path::Path;

use rotortree::{
    CheckpointPolicy,
    FlushPolicy,
    RotorTree,
    RotorTreeConfig,
    TieringConfig,
};
use shielded_pool_compliance_core::adapters::lean_tree::{
    NodeHasher,
    flatten_proof,
    proof_error,
};

use crate::{
    error::MerkleError,
    hash::HashScheme,
    ports::merkle::{
        LeafIndex,
        MerklePath,
        MerkleStore,
    },
    types::Bytes32,
};

const COMMITMENT_TREE_DEPTH: usize = crate::MAX_COMMITMENT_TREE_DEPTH as usize;
const ATTESTATION_TREE_DEPTH: usize = crate::MAX_ATTESTATION_TREE_DEPTH as usize;

/// A `rotortree::RotorTree`-backed append-only Merkle store, generic over its
/// compile-time depth so `CommitmentTree` and `AttestationTree` share one
/// implementation.
pub struct RotorMerkleTree<const D: usize>(RotorTree<NodeHasher, 2, D>);

pub type CommitmentTree = RotorMerkleTree<COMMITMENT_TREE_DEPTH>;
pub type AttestationTree = RotorMerkleTree<ATTESTATION_TREE_DEPTH>;

impl<const D: usize> RotorMerkleTree<D> {
    /// Opens or creates a tree persisted under `path`, hashing nodes with `scheme`.
    /// Tests get `path` from `tempfile`.
    pub fn open(scheme: HashScheme, path: &Path) -> Result<Self, MerkleError> {
        let config = RotorTreeConfig {
            path: path.to_path_buf(),
            flush_policy: FlushPolicy::default(),
            checkpoint_policy: CheckpointPolicy::default(),
            tiering: TieringConfig::default(),
            verify_checkpoint: true,
        };
        let tree = RotorTree::open(NodeHasher(scheme), config)
            .map_err(|e| MerkleError::Storage(Box::new(e)))?;
        Ok(Self(tree))
    }
}

impl<const D: usize> MerkleStore for RotorMerkleTree<D> {
    fn root(&self) -> Option<Bytes32> {
        self.0.root().map(Bytes32::from)
    }

    fn size(&self) -> u64 {
        self.0.size()
    }

    fn get_proof(&self, index: LeafIndex) -> Result<MerklePath, MerkleError> {
        let snapshot = self.0.snapshot();
        let proof = snapshot.generate_proof(index.0).map_err(proof_error)?;
        Ok(flatten_proof(&proof))
    }

    /// Uses `insert_durable`, blocking until the leaf is fsynced, over the
    /// batching `insert`: the wallet inserts one leaf at a time and correctness (a
    /// root the wallet can hand to a proof) matters more here than throughput.
    fn insert(&self, leaf: Bytes32) -> Result<LeafIndex, MerkleError> {
        let index = self.0.size();
        self.0
            .insert_durable(leaf.into())
            .map_err(|e| MerkleError::Storage(Box::new(e)))?;
        Ok(LeafIndex(index))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn temp_tree<const D: usize>() -> (tempfile::TempDir, RotorMerkleTree<D>) {
        let dir = tempfile::tempdir().expect("create tmp dir");
        let tree = RotorMerkleTree::<D>::open(SCHEME, dir.path()).expect("open tree");
        (dir, tree)
    }

    fn leaf(n: u8) -> Bytes32 {
        let mut bytes = [0u8; 32];
        bytes[31] = n;
        Bytes32::from(bytes)
    }

    /// The persistent tree's root is the in-memory tree's, leaf for leaf.
    #[test]
    fn root_matches_the_in_memory_tree() {
        for size in [1u8, 2, 3, 4, 5, 7] {
            let (_dir, tree) = temp_tree::<10>();
            let lean =
                shielded_pool_compliance_core::adapters::lean_tree::LeanTree::<10>::new(
                    SCHEME,
                );
            for l in (0..size).map(leaf) {
                tree.insert(l).expect("insert");
                lean.insert(l).expect("insert");
            }
            assert_eq!(tree.root(), lean.root(), "size = {size}");
        }
    }

    #[test]
    fn nary_proof_verify_passes_for_every_inserted_leaf() {
        let (_dir, tree) = temp_tree::<10>();
        for l in (0..5).map(leaf) {
            tree.insert(l).expect("insert");
        }
        let snapshot = tree.0.snapshot();
        for i in 0..5 {
            let proof = snapshot.generate_proof(i).expect("generate proof");
            assert!(proof.verify(&NodeHasher(SCHEME)).expect("verify runs"));
        }
    }
}
