use ark_bn254::Fr;
pub use resilient_private_identity_core::tree::*;

use crate::{
    ports::merkle::MerkleStore,
    types::MerklePath,
};

impl MerkleStore for LeanImtMerkleStore {
    fn root(&self) -> Option<Fr> {
        LeanImtMerkleStore::root(self)
    }

    fn size(&self) -> usize {
        LeanImtMerkleStore::size(self)
    }

    fn get_proof(&self, index: usize) -> MerklePath {
        LeanImtMerkleStore::get_proof(self, index)
    }

    fn insert(&mut self, leaf: Fr) -> usize {
        LeanImtMerkleStore::insert(self, leaf)
    }
}
