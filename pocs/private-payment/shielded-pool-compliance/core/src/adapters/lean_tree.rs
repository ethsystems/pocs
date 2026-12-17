//! The in-memory `MerkleStore`, over `rotortree::LeanIMT`, which builds for wasm32. It
//! holds its leaves too, so a wallet that holds it can be cloned. Also home of the
//! `HashScheme` node hash every tree in this PoC uses, persistent or not.

use std::sync::Mutex;

use rotortree::{
    Hash as RotorHash,
    HashState,
    Hasher,
    LeanIMT,
    NaryProof,
    TreeError,
};

use crate::{
    error::MerkleError,
    hash::HashScheme,
    ports::merkle::{
        LeafIndex,
        MerklePath,
        MerkleStore,
        PathStep,
        Side,
        TreeCap,
    },
    types::Bytes32,
};

/// A `LeanIMT` node hash, `HashScheme::hash_node(left, right)`. Under
/// `PoseidonBn254V1` this is `Poseidon1(left, right)`, matching zk-kit's canonical
/// two-child node hash bit for bit.
#[derive(Clone)]
pub struct NodeHasher(pub HashScheme);

/// Buffers bytes and finalizes by folding 32-byte chunks with `hash_node`, so the
/// streaming path stays consistent with `hash_children` for any caller that reaches it
/// through `Hasher::new_state`/`HashState::update` instead of the overridden
/// `hash_children` below. `hash_children` is what `RotorTree`/`TreeSnapshot` actually
/// call for this `N = 2` tree, so this path is exercised only by direct tests of
/// `NodeHashState` itself.
pub struct NodeHashState {
    scheme: HashScheme,
    buf: Vec<u8>,
}

impl HashState for NodeHashState {
    fn update(&mut self, data: &[u8]) {
        self.buf.extend_from_slice(data);
    }

    fn finalize(self) -> RotorHash {
        let mut acc = Bytes32::from([0u8; 32]);
        for chunk in self.buf.chunks(32) {
            let mut padded = [0u8; 32];
            padded[32 - chunk.len()..].copy_from_slice(chunk);
            acc = self.scheme.hash_node(acc, Bytes32::from(padded));
        }
        acc.into()
    }
}

impl Hasher for NodeHasher {
    type State = NodeHashState;

    fn new_state(&self) -> Self::State {
        NodeHashState {
            scheme: self.0,
            buf: Vec::new(),
        }
    }

    fn hash_children(&self, children: &[RotorHash]) -> RotorHash {
        // N = 2 is a const generic on every tree this hasher opens, so this is
        // unreachable in normal operation; a live check is cheap insurance given the
        // tree root feeds every proof and every on-chain comparison (audit B3).
        let [l, r] = children else {
            panic!("binary LeanIMT hashes exactly two children")
        };
        self.0
            .hash_node(Bytes32::from(*l), Bytes32::from(*r))
            .into()
    }
}

/// Drops levels the tree promoted (`sibling_count == 0`) and reads the direction bit
/// from `position`: `position == 1` means our node is the right child, matching
/// `Side::Right` / `indices[i] == true` in the vendored Noir `binary_merkle_root`.
pub fn flatten_proof<const N: usize, const D: usize>(
    proof: &NaryProof<N, D>,
) -> MerklePath {
    let steps = proof.levels[..proof.level_count]
        .iter()
        .filter(|level| level.sibling_count > 0)
        .map(|level| PathStep {
            sibling: Bytes32::from(level.siblings[0]),
            side: if level.position == 1 {
                Side::Right
            } else {
                Side::Left
            },
        })
        .collect();
    MerklePath::new(steps)
}

/// A `LeanIMT` behind a lock, since `MerkleStore` inserts through `&self`. Boxed:
/// rotortree keeps a tail chunk per level inline, which a few depth-32 trees held by
/// value would push past the 1 MiB wasm stack.
pub struct LeanTree<const D: usize> {
    scheme: HashScheme,
    cap: TreeCap,
    tree: Mutex<Box<LeanIMT<NodeHasher, 2, D>>>,
    leaves: Mutex<Vec<RotorHash>>,
}

pub type CommitmentTree = LeanTree<{ crate::MAX_COMMITMENT_TREE_DEPTH as usize }>;
pub type AttestationTree = LeanTree<{ crate::MAX_ATTESTATION_TREE_DEPTH as usize }>;

impl<const D: usize> LeanTree<D> {
    /// An empty tree hashing nodes with `scheme` and holding at most what `cap` lets
    /// it.
    pub fn new(scheme: HashScheme, cap: TreeCap) -> Self {
        Self {
            scheme,
            cap,
            tree: Mutex::new(Box::new(LeanIMT::new(NodeHasher(scheme)))),
            leaves: Mutex::new(Vec::new()),
        }
    }
}

impl<const D: usize> Clone for LeanTree<D> {
    fn clone(&self) -> Self {
        let tree = Self::new(self.scheme, self.cap);
        for leaf in self.leaves.lock().expect("tree lock").iter() {
            tree.insert(Bytes32::from(*leaf))
                .expect("a leaf the tree took once");
        }
        tree
    }
}

impl<const D: usize> MerkleStore for LeanTree<D> {
    fn scheme(&self) -> HashScheme {
        self.scheme
    }

    fn root(&self) -> Option<Bytes32> {
        self.tree
            .lock()
            .expect("tree lock")
            .root()
            .map(Bytes32::from)
    }

    fn size(&self) -> u64 {
        self.tree.lock().expect("tree lock").size()
    }

    fn get_proof(&self, index: LeafIndex) -> Result<MerklePath, MerkleError> {
        let snapshot = self.tree.lock().expect("tree lock").snapshot();
        let proof = snapshot.generate_proof(index.0).map_err(proof_error)?;
        Ok(flatten_proof(&proof))
    }

    fn insert(&self, leaf: Bytes32) -> Result<LeafIndex, MerkleError> {
        let mut tree = self.tree.lock().expect("tree lock");
        let index = tree.size();
        let max_leaves = self.cap.max_leaves(D as u32);
        if index >= max_leaves {
            return Err(MerkleError::TreeFull { max_leaves });
        }
        tree.insert(leaf.into())
            .map_err(|e| MerkleError::Storage(Box::new(e)))?;
        self.leaves.lock().expect("tree lock").push(leaf.into());
        Ok(LeafIndex(index))
    }
}

/// A proof failure in the port's terms, shared with the persistent tree.
pub fn proof_error(e: TreeError) -> MerkleError {
    match e {
        TreeError::IndexOutOfRange { index, size } => {
            MerkleError::IndexOutOfRange { index, size }
        }
        TreeError::MaxDepthExceeded { max_depth } => MerkleError::DepthExceeded {
            max_depth: max_depth as u64,
        },
        other => MerkleError::Storage(Box::new(other)),
    }
}

#[cfg(test)]
mod tests {
    use ark_bn254::Fr;

    use super::*;
    use crate::poseidon::poseidon2 as fr_poseidon2;

    const SCHEME: HashScheme = HashScheme::PoseidonBn254V1;

    fn temp_tree<const D: usize>() -> ((), LeanTree<D>) {
        ((), LeanTree::new(SCHEME, TreeCap::CircuitDepthV1))
    }

    fn leaf(n: u8) -> Bytes32 {
        let hash = fr_poseidon2(Fr::from(0u64), Fr::from(n as u64));
        Bytes32::from(hash)
    }

    /// Hand-rolled zk-kit-style LeanIMT reference: a node with no right sibling is
    /// promoted verbatim (bit-identical to zk-kit's promotion rule), everything else
    /// pairs left-to-right with `Poseidon1(left, right)`.
    fn reference_root(leaves: &[Fr]) -> Fr {
        let mut level: Vec<Fr> = leaves.to_vec();
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut i = 0;
            while i < level.len() {
                if i + 1 < level.len() {
                    next.push(fr_poseidon2(level[i], level[i + 1]));
                } else {
                    next.push(level[i]); // promoted: no right sibling
                }
                i += 2;
            }
            level = next;
        }
        level[0]
    }

    #[test]
    fn root_matches_reference_leanimt_for_an_even_leaf_count() {
        let (_dir, tree) = temp_tree::<10>();
        let leaves: Vec<Bytes32> = (0..4).map(leaf).collect();
        for l in &leaves {
            tree.insert(*l).expect("insert");
        }
        let fr_leaves: Vec<Fr> = leaves
            .iter()
            .map(|b| Fr::try_from(*b).expect("canonical"))
            .collect();
        let expected = Bytes32::from(reference_root(&fr_leaves));
        assert_eq!(tree.root(), Some(expected));
    }

    #[test]
    fn root_matches_reference_leanimt_at_the_promotion_case() {
        // Odd leaf count: the last leaf at every level with no sibling is promoted
        // rather than rehashed. Sizes 1, 3, 5, 7 all exercise a promotion.
        for size in [1usize, 3, 5, 7] {
            let (_dir, tree) = temp_tree::<10>();
            let leaves: Vec<Bytes32> = (0..size as u8).map(leaf).collect();
            for l in &leaves {
                tree.insert(*l).expect("insert");
            }
            let fr_leaves: Vec<Fr> = leaves
                .iter()
                .map(|b| Fr::try_from(*b).expect("canonical"))
                .collect();
            let expected = Bytes32::from(reference_root(&fr_leaves));
            assert_eq!(tree.root(), Some(expected), "size = {size}");
        }
    }

    #[test]
    fn nary_proof_verify_passes_for_every_inserted_leaf() {
        let (_dir, tree) = temp_tree::<10>();
        let leaves: Vec<Bytes32> = (0..5).map(leaf).collect();
        for l in &leaves {
            tree.insert(*l).expect("insert");
        }
        let snapshot = tree.tree.lock().unwrap().snapshot();
        for i in 0..leaves.len() as u64 {
            let proof = snapshot.generate_proof(i).expect("generate proof");
            assert!(proof.verify(&NodeHasher(SCHEME)).expect("verify runs"));
        }
    }

    #[test]
    fn merkle_path_extraction_drops_promotion_levels() {
        let (_dir, tree) = temp_tree::<10>();
        // 3 leaves: leaf index 2 is promoted at level 0 (no sibling), so its
        // MerklePath has fewer steps than the tree's structural depth.
        for l in (0..3).map(leaf) {
            tree.insert(l).expect("insert");
        }
        let promoted = tree
            .get_proof(LeafIndex(2))
            .expect("proof for promoted leaf");
        let paired = tree.get_proof(LeafIndex(0)).expect("proof for paired leaf");
        assert!(promoted.len() < paired.len());
    }

    #[test]
    fn get_proof_rejects_an_out_of_range_index() {
        let (_dir, tree) = temp_tree::<10>();
        tree.insert(leaf(0)).expect("insert");
        assert!(matches!(
            tree.get_proof(LeafIndex(5)),
            Err(MerkleError::IndexOutOfRange { index: 5, size: 1 })
        ));
    }

    #[test]
    fn insert_returns_sequential_leaf_indices() {
        let (_dir, tree) = temp_tree::<10>();
        assert_eq!(tree.insert(leaf(0)).unwrap(), LeafIndex(0));
        assert_eq!(tree.insert(leaf(1)).unwrap(), LeafIndex(1));
        assert_eq!(tree.insert(leaf(2)).unwrap(), LeafIndex(2));
    }

    /// `TreeCap::CircuitDepthV1` takes the `2^D`-th leaf and refuses the next, as the
    /// pool and the registry do at `2^32` and `2^20`.
    #[test]
    fn circuit_depth_cap_refuses_the_leaf_past_two_to_the_depth() {
        let tree = LeanTree::<2>::new(SCHEME, TreeCap::CircuitDepthV1);
        for n in 0..4 {
            tree.insert(leaf(n)).expect("within the cap");
        }
        assert!(matches!(
            tree.insert(leaf(4)),
            Err(MerkleError::TreeFull { max_leaves: 4 })
        ));
        assert_eq!(tree.size(), 4);
    }

    #[test]
    fn tree_caps_match_the_contract_constants() {
        assert_eq!(
            TreeCap::CircuitDepthV1.max_leaves(crate::MAX_COMMITMENT_TREE_DEPTH as u32),
            1 << 32
        );
        assert_eq!(
            TreeCap::CircuitDepthV1.max_leaves(crate::MAX_ATTESTATION_TREE_DEPTH as u32),
            1 << 20
        );
    }

    /// The same LeanIMT rule with `node` (shielded-pool-pq SPEC "Trees"), over leaves
    /// above the BN254 modulus, which the Keccak tree MUST NOT reject.
    #[test]
    fn keccak_root_matches_reference_leanimt_with_high_leaves() {
        const KECCAK: HashScheme = HashScheme::KeccakPqspV1;
        let node = |l: Bytes32, r: Bytes32| {
            crate::hash::spec_keccak(
                &[&crate::hash::tags::NODE, l.as_ref(), r.as_ref()],
                96,
            )
        };
        for size in 1..=7u8 {
            let tree = LeanTree::<10>::new(KECCAK, TreeCap::CircuitDepthV1);
            let leaves: Vec<Bytes32> =
                (0..size).map(|i| Bytes32::from([0xf0 | i; 32])).collect();
            for l in &leaves {
                tree.insert(*l).expect("insert");
            }
            let mut level = leaves;
            while level.len() > 1 {
                level = level
                    .chunks(2)
                    .map(|pair| match pair {
                        [l, r] => node(*l, *r),
                        [promoted] => *promoted,
                        _ => unreachable!("chunks(2) yields one or two elements"),
                    })
                    .collect();
            }
            assert_eq!(tree.root(), Some(level[0]), "size = {size}");
        }
    }

    #[test]
    fn empty_tree_has_no_root() {
        let (_dir, tree) = temp_tree::<10>();
        assert_eq!(tree.root(), None);
        assert_eq!(tree.size(), 0);
    }
}
