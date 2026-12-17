//! Rust-to-circuit Merkle parity under `KeccakPqspV1`. The wallet's trees (SPC's
//! `RotorMerkleTree`, `LeanTree` and `RevocationTree`) give the roots and openings a proof
//! request carries; the Binius64 circuits recompute them with `pq-gated-circuit`'s rules. A
//! divergence would fail every gated proof with no diagnostic naming the cause. SPC's own
//! `tree_parity` covers the Rust-to-Solidity side of the same Keccak trees.

use pq_gated_circuit::{
    ATT_DEPTH,
    MAX_DEPTH,
    REV_DEPTH,
    reference::{
        self,
        LeanImt,
    },
};
use sha3::{
    Digest,
    Keccak256,
};
use shielded_pool_compliance::{
    adapters::{
        commitment_tree::RotorMerkleTree,
        lean_tree::LeanTree,
        revocation_tree::RevocationTree,
    },
    domain::{
        attestation::{
            AttestationLeaf,
            AttesterRevocationLeaf,
            Generation,
        },
        keys::OwnerPubkey,
    },
    hash::HashScheme,
    ports::merkle::{
        LeafIndex,
        MerkleStore,
    },
    profile::{
        DeploymentProfile,
        Profile,
    },
    types::{
        Address,
        Bytes32,
    },
};
use shielded_pool_pq::{
    TreeKind,
    witness::opening,
};

/// This PoC's profile: `KeccakPqspV1` hashes, trees capped at their circuit depth.
const PROFILE: Profile = DeploymentProfile::Binius64KeccakV1.profile();
const KECCAK: HashScheme = PROFILE.hash;
/// Nine leaves give every shape of a LeanIMT level: full pairs, a promoted last node, and a
/// root over an odd level.
const LEAF_COUNT: u8 = 9;

/// A leaf with its top byte set, above the BN254 modulus, which only `KeccakPqspV1` accepts.
fn high_word(n: u8) -> Bytes32 {
    let mut word: [u8; 32] = Keccak256::digest([n]).into();
    word[0] = 0xff;
    word.into()
}

fn address(byte: u8) -> Address {
    Address::from([byte; 20])
}

/// Every root of `tree` after each insert, and every opening it gives, against the circuit's
/// LeanIMT and its `MerkleRoot`.
fn assert_lean_imt_parity<const D: usize>(
    tree: &dyn MerkleStore,
    kind: TreeKind,
    name: &str,
) {
    let leaves: Vec<Bytes32> = (0..LEAF_COUNT).map(high_word).collect();
    for n in 1..=leaves.len() {
        tree.insert(leaves[n - 1]).expect("insert");
        let reference = LeanImt::new(&leaves[..n]);
        let root = tree.root().expect("a root after an insert");
        assert_eq!(root, reference.root(), "{name} root, {n} leaves");

        for (index, leaf) in leaves[..n].iter().enumerate() {
            let path = tree.get_proof(LeafIndex(index as u64)).expect("a proof");
            let ours = opening::<D>(&path, kind).expect("within the depth");
            assert_eq!(
                ours,
                reference.opening::<D>(index),
                "{name} opening of leaf {index} of {n}"
            );
            assert_eq!(
                ours.root(*leaf),
                reference.root(),
                "{name} opening of leaf {index} of {n} recomputes the root"
            );
        }
    }
}

#[test]
fn the_commitment_tree_agrees_with_the_circuit() {
    let dir = tempfile::tempdir().expect("tempdir");
    let tree = RotorMerkleTree::<32>::open(KECCAK, PROFILE.tree_cap, dir.path())
        .expect("open the tree");
    assert_lean_imt_parity::<MAX_DEPTH>(&tree, TreeKind::Commitment, "commitment");
}

#[test]
fn the_in_memory_tree_agrees_with_the_circuit() {
    assert_lean_imt_parity::<ATT_DEPTH>(
        &LeanTree::<20>::new(KECCAK, PROFILE.tree_cap),
        TreeKind::Attestation,
        "attestation",
    );
}

#[test]
fn the_attestation_leaf_agrees_with_the_circuit() {
    let owner = high_word(10);
    let attester = address(7);
    let leaf = AttestationLeaf {
        owner_pubkey: OwnerPubkey::from_bytes32(owner),
        attester,
        generation: Generation(3),
        issued_at: 1_765_000_000,
        expires_at: 1_790_000_000,
    };
    assert_eq!(
        leaf.hash(KECCAK).expect("Keccak never rejects a leaf"),
        reference::att_leaf(&owner, &attester, 3, 1_765_000_000, 1_790_000_000)
    );
}

#[test]
fn the_revocation_tree_agrees_with_the_circuit_after_a_removal_and_a_lowering() {
    let mut tree = RevocationTree::new(KECCAK);
    for byte in 1..=4 {
        tree.add_attester(address(byte)).expect("add");
    }
    tree.lower_revocation(address(4), 7).expect("lower");
    // The removal relocates a survivor into the freed slot.
    tree.remove_attester(address(2)).expect("remove");

    // Each survivor's leaf, at the slot its own opening names.
    let mut slots = vec![Bytes32::from([0u8; 32]); 3];
    let mut openings = Vec::new();
    for attester in [1, 3, 4].map(address) {
        let revoked_at = tree.revoked_at_epoch_of(attester).expect("a survivor");
        let ours = AttesterRevocationLeaf {
            attester,
            revoked_at_epoch: revoked_at,
        }
        .hash(KECCAK);
        let leaf = reference::rev_leaf(&attester, revoked_at);
        assert_eq!(ours, leaf, "the revocation leaf of {attester:?}");

        let path = tree.proof(attester).expect("a proof");
        let ours =
            opening::<REV_DEPTH>(&path, TreeKind::Revocation).expect("within the depth");
        assert_eq!(
            usize::try_from(ours.length),
            Ok(REV_DEPTH),
            "a revocation opening has every level"
        );
        assert_eq!(tree.root(), ours.root(leaf));
        let slot = usize::try_from(ours.index_bits).expect("a small slot");
        let siblings = ours.siblings;
        slots[slot] = leaf;
        openings.push((slot, siblings));
    }

    let reference::RevocationTree { root, paths } = reference::revocation_tree(&slots);
    assert_eq!(tree.root(), root, "the revocation root");
    for (slot, siblings) in openings {
        assert_eq!(siblings, paths[slot], "the revocation path of slot {slot}");
    }
}
