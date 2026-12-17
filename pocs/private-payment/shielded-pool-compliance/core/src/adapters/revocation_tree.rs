//! Fixed-depth attester revocation tree, mirroring `contracts/src/AttesterRevocationTree.sol`
//! exactly: `ATTESTER_TREE_DEPTH = 5` (32 leaf slots), leaf `Poseidon1(attester,
//! revokedAtEpoch)`, empty slot `Poseidon1(0, 0)`, recomputed in full on every write.
//!
//! Deliberately not built on `rotortree`: a lowering rewrites an existing leaf in
//! place, so the structure is non-monotone. `rotortree::LeanIMT`/`RotorTree` expose
//! `insert`/`insert_many` only, with no rewrite-at-index primitive, so this is a
//! hand-rolled full binary tree instead, and does not implement `ports::merkle::MerkleStore`:
//! that trait's `insert`-only write model does not fit add/remove/lower, and forcing
//! it through the same interface would blur the distinction rather than reuse
//! anything real.

use std::collections::HashMap;

use crate::{
    domain::attestation::AttesterRevocationLeaf,
    error::MerkleError,
    hash::HashScheme,
    ports::merkle::{
        MerklePath,
        PathStep,
        Side,
    },
    types::{
        Address,
        Bytes32,
    },
};

const ATTESTER_TREE_DEPTH: usize = crate::ATTESTER_TREE_DEPTH as usize;
const ATTESTER_TREE_CAPACITY: usize = 1 << ATTESTER_TREE_DEPTH;

/// One attester per issued initial pair (SPEC "Attester revocation": `addAttester`
/// MUST insert the attester's initial `type(uint64).max` pair).
#[derive(Debug, Clone)]
pub struct RevocationTree {
    scheme: HashScheme,
    attesters: Vec<(Address, u64)>,
    revocation_floor: HashMap<Address, u64>,
}

impl RevocationTree {
    pub fn new(scheme: HashScheme) -> Self {
        Self {
            scheme,
            attesters: Vec::new(),
            revocation_floor: HashMap::new(),
        }
    }

    pub fn add_attester(&mut self, attester: Address) -> Result<Bytes32, MerkleError> {
        if self.attesters.iter().any(|(a, _)| *a == attester) {
            return Err(MerkleError::AttesterAlreadyExists(attester));
        }
        if self.attesters.len() >= ATTESTER_TREE_CAPACITY {
            return Err(MerkleError::RevocationTreeFull);
        }
        let floor = self.revocation_floor.get(&attester).copied().unwrap_or(0);
        let revoked_at = if floor == 0 { u64::MAX } else { floor };
        self.attesters.push((attester, revoked_at));
        Ok(self.root())
    }

    /// Swap-and-pop, mirroring the Solidity `remove`: frees the slot back to empty, so
    /// any witness for `attester`'s leaf can no longer produce an inclusion proof
    /// against the resulting root. The revocation floor is left in place.
    pub fn remove_attester(&mut self, attester: Address) -> Result<Bytes32, MerkleError> {
        let pos = self.position_of(attester)?;
        self.attesters.swap_remove(pos);
        Ok(self.root())
    }

    /// SPEC "Attester revocation": `revokedAtEpoch` is non-increasing; enforcing that
    /// monotonicity is the caller's job (mirroring the Solidity contract's timelocked
    /// governance path), not this in-memory mirror's.
    pub fn lower_revocation(
        &mut self,
        attester: Address,
        revoked_at_epoch: u64,
    ) -> Result<Bytes32, MerkleError> {
        let pos = self.position_of(attester)?;
        self.attesters[pos].1 = revoked_at_epoch;
        self.revocation_floor.insert(attester, revoked_at_epoch);
        Ok(self.root())
    }

    pub fn contains(&self, attester: Address) -> bool {
        self.attesters.iter().any(|(a, _)| *a == attester)
    }

    pub fn revoked_at_epoch_of(&self, attester: Address) -> Result<u64, MerkleError> {
        let pos = self.position_of(attester)?;
        Ok(self.attesters[pos].1)
    }

    pub fn root(&self) -> Bytes32 {
        compute_root(self.scheme, &self.attesters)
    }

    pub fn proof(&self, attester: Address) -> Result<MerklePath, MerkleError> {
        let pos = self.position_of(attester)?;
        Ok(compute_proof(self.scheme, &self.attesters, pos))
    }

    fn position_of(&self, attester: Address) -> Result<usize, MerkleError> {
        self.attesters
            .iter()
            .position(|(a, _)| *a == attester)
            .ok_or(MerkleError::AttesterNotFound(attester))
    }
}

/// An empty slot is the leaf of attester `0` revoked at epoch `0`, matching the
/// contract's empty leaf, `Poseidon1(0, 0)` under `PoseidonBn254V1`.
fn leaf_at(scheme: HashScheme, attesters: &[(Address, u64)], i: usize) -> Bytes32 {
    let (attester, revoked_at_epoch) = attesters
        .get(i)
        .copied()
        .unwrap_or((Address::from([0u8; 20]), 0));
    AttesterRevocationLeaf {
        attester,
        revoked_at_epoch,
    }
    .hash(scheme)
}

fn compute_root(scheme: HashScheme, attesters: &[(Address, u64)]) -> Bytes32 {
    let mut nodes: Vec<Bytes32> = (0..ATTESTER_TREE_CAPACITY)
        .map(|i| leaf_at(scheme, attesters, i))
        .collect();
    let mut level_size = ATTESTER_TREE_CAPACITY;
    while level_size > 1 {
        let half = level_size / 2;
        for i in 0..half {
            nodes[i] = scheme.hash_node(nodes[2 * i], nodes[2 * i + 1]);
        }
        level_size = half;
    }
    nodes[0]
}

fn compute_proof(
    scheme: HashScheme,
    attesters: &[(Address, u64)],
    leaf_index: usize,
) -> MerklePath {
    let mut nodes: Vec<Bytes32> = (0..ATTESTER_TREE_CAPACITY)
        .map(|i| leaf_at(scheme, attesters, i))
        .collect();
    let mut steps = Vec::with_capacity(ATTESTER_TREE_DEPTH);
    let mut index = leaf_index;
    let mut level_size = ATTESTER_TREE_CAPACITY;
    while level_size > 1 {
        let sibling_index = index ^ 1;
        let side = if index.is_multiple_of(2) {
            Side::Left
        } else {
            Side::Right
        };
        steps.push(PathStep {
            sibling: nodes[sibling_index],
            side,
        });

        let half = level_size / 2;
        for i in 0..half {
            nodes[i] = scheme.hash_node(nodes[2 * i], nodes[2 * i + 1]);
        }
        level_size = half;
        index /= 2;
    }
    MerklePath::new(steps)
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;

    use super::*;
    use crate::poseidon::poseidon2;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn addr(byte: u8) -> Address {
        Address::from([byte; 20])
    }

    #[test]
    fn add_attester_initializes_revoked_at_to_u64_max() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("add");
        assert_eq!(tree.revoked_at_epoch_of(addr(1)).unwrap(), u64::MAX);
    }

    #[test]
    fn add_attester_rejects_a_duplicate() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("first add");
        assert!(matches!(
            tree.add_attester(addr(1)),
            Err(MerkleError::AttesterAlreadyExists(_))
        ));
    }

    #[test]
    fn root_changes_when_revoked_at_epoch_is_lowered() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("add");
        tree.add_attester(addr(2)).expect("add");
        let before = tree.root();
        tree.lower_revocation(addr(1), 42).expect("lower");
        let after = tree.root();
        assert_ne!(before, after);
    }

    #[test]
    fn root_is_unchanged_by_an_unrelated_read() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("add");
        tree.add_attester(addr(2)).expect("add");
        let before = tree.root();
        // Reads: contains() and revoked_at_epoch_of() take &self and mutate nothing.
        let _ = tree.contains(addr(2));
        let _ = tree.revoked_at_epoch_of(addr(2)).unwrap();
        assert_eq!(before, tree.root());
    }

    #[test]
    fn empty_tree_root_is_all_empty_leaves() {
        let tree = RevocationTree::new(SCHEME);
        assert_eq!(tree.root(), compute_root(SCHEME, &[]));
    }

    #[test]
    fn remove_frees_the_slot_so_a_later_add_reuses_the_root_shape() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("add");
        let single = tree.root();
        tree.remove_attester(addr(1)).expect("remove");
        assert_eq!(tree.root(), RevocationTree::new(SCHEME).root());
        tree.add_attester(addr(1)).expect("re-add");
        assert_eq!(tree.root(), single);
    }

    #[test]
    fn remove_then_re_add_preserves_the_revocation_floor() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("add");
        tree.lower_revocation(addr(1), 7).expect("lower");
        tree.remove_attester(addr(1)).expect("remove");
        tree.add_attester(addr(1)).expect("re-add");

        assert_eq!(tree.revoked_at_epoch_of(addr(1)).unwrap(), 7);
        assert_eq!(tree.root(), compute_root(SCHEME, &[(addr(1), 7)]));
    }

    #[test]
    fn revocation_tree_full_when_capacity_exceeded() {
        let mut tree = RevocationTree::new(SCHEME);
        for i in 0..ATTESTER_TREE_CAPACITY as u8 {
            tree.add_attester(addr(i)).expect("add within capacity");
        }
        assert!(matches!(
            tree.add_attester(addr(255)),
            Err(MerkleError::RevocationTreeFull)
        ));
    }

    #[test]
    fn proof_verifies_against_the_tree_root() {
        let mut tree = RevocationTree::new(SCHEME);
        tree.add_attester(addr(1)).expect("add");
        tree.add_attester(addr(2)).expect("add");
        tree.add_attester(addr(3)).expect("add");

        let leaf = poseidon2(Fr::from(addr(2)), Fr::from(u64::MAX));
        let proof = tree.proof(addr(2)).expect("proof");

        let mut node = leaf;
        for step in proof.steps() {
            let sibling = Fr::try_from(step.sibling).expect("canonical sibling");
            node = match step.side {
                Side::Left => poseidon2(node, sibling),
                Side::Right => poseidon2(sibling, node),
            };
        }
        assert_eq!(Bytes32::from(node), tree.root());
    }

    /// shielded-pool-pq SPEC "Trees": depth 5 under `node`, empty slot
    /// `K(TAG_REV ‖ aw(0) ‖ le8(0))`, and a path of exactly 5 siblings.
    #[test]
    fn keccak_tree_uses_the_spec_empty_leaf_and_five_siblings() {
        use crate::hash::{
            spec_keccak,
            tags,
        };
        const KECCAK: HashScheme = HashScheme::KeccakPqspV1;
        let node = |l: Bytes32, r: Bytes32| {
            spec_keccak(&[&tags::NODE, l.as_ref(), r.as_ref()], 96)
        };

        let empty = spec_keccak(&[&tags::REV, &[0u8; 32], &[0u8; 8]], 56);
        let mut empty_root = empty;
        for _ in 0..ATTESTER_TREE_DEPTH {
            empty_root = node(empty_root, empty_root);
        }
        let mut tree = RevocationTree::new(KECCAK);
        assert_eq!(tree.root(), empty_root);

        tree.add_attester(addr(1)).expect("add");
        tree.add_attester(addr(2)).expect("add");
        tree.lower_revocation(addr(2), 9).expect("lower");
        let proof = tree.proof(addr(2)).expect("proof");
        assert_eq!(proof.steps().len(), ATTESTER_TREE_DEPTH);

        let aw = Bytes32::from(addr(2));
        let mut acc = spec_keccak(&[&tags::REV, aw.as_ref(), &9u64.to_le_bytes()], 56);
        for step in proof.steps() {
            acc = match step.side {
                Side::Left => node(acc, step.sibling),
                Side::Right => node(step.sibling, acc),
            };
        }
        assert_eq!(acc, tree.root());
    }

    #[test]
    fn proof_for_unknown_attester_fails() {
        let tree = RevocationTree::new(SCHEME);
        assert!(matches!(
            tree.proof(addr(9)),
            Err(MerkleError::AttesterNotFound(_))
        ));
    }
}
