//! The hashes and trees of shielded-pool-pq `SPEC.md` (Hashes, Trees) off-circuit, for the
//! witness builders' statements and the KATs. Every derivation SPC core implements under
//! `HashScheme::KeccakPqspV1` is SPC core's, so the statement a witness gives is the statement the
//! pool's Rust side computes. Only what SPC core takes no bytes for is here: the policy source
//! hash of a policy source compiled into the circuit (SPC core hashes a file at a path), and the
//! LeanIMT and revocation tree openings in the circuit's form. The KAT checks both, and the
//! layouts of the vectors SPC core cannot express, against the spec's vectors
//! (`shielded-pool-compliance/vectors/encodings-v1.json`).

use sha3::{
    Digest as _,
    Keccak256,
};
use shielded_pool_compliance_core::{
    domain::{
        attestation::{
            AttestationLeaf,
            AttesterRevocationLeaf,
            Generation,
        },
        compliance_note::{
            ComplianceNote,
            VelocityNullifier,
        },
        keys::{
            OwnerPubkey,
            SpendingKey,
        },
        note::Note,
    },
    hash::HashScheme,
    policy::{
        Policy,
        commit,
    },
    types::{
        Address,
        Bytes32,
        Epoch,
        Seq,
    },
};

use crate::TAG_POLSRC;

const KECCAK: HashScheme = HashScheme::KeccakPqspV1;

/// `K(parts[0] ‖ parts[1] ‖ …)`.
pub fn k(parts: &[&dyn AsRef<[u8]>]) -> Bytes32 {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part.as_ref());
    }
    <[u8; 32]>::from(hasher.finalize()).into()
}

/// `aw(a)`: 12 zero bytes, then the 20 address bytes.
pub fn aw(a: &Address) -> Bytes32 {
    (*a).into()
}

/// `be32(v)`.
pub fn be32(v: u64) -> Bytes32 {
    v.into()
}

fn spending_key(bytes: &Bytes32) -> SpendingKey {
    SpendingKey::from_bytes(KECCAK, (*bytes).into())
        .expect("Keccak takes every 32-byte key")
}

pub fn owner_pubkey(spending_key: &Bytes32) -> Bytes32 {
    self::spending_key(spending_key)
        .derive_owner_pubkey(KECCAK)
        .expect("Keccak takes every 32-byte key")
        .as_bytes32()
}

/// A value note. Its amount is a u64, as in the circuits, which fix the high 8 bytes of
/// `le16(amount)` to zero.
pub fn note(token: &Address, amount: u64, owner: &Bytes32, salt: &Bytes32) -> Note {
    Note::with_salt(*token, amount, OwnerPubkey::from_bytes32(*owner), *salt)
}

pub fn commitment(note: &Note) -> Bytes32 {
    note.commitment(KECCAK).expect("Keccak takes every word")
}

pub fn nullifier(note: &Note, spending_key: &Bytes32) -> Bytes32 {
    note.nullifier(KECCAK, &self::spending_key(spending_key))
        .expect("Keccak takes every word")
}

pub fn node(l: &Bytes32, r: &Bytes32) -> Bytes32 {
    KECCAK.hash_node(*l, *r)
}

pub fn att_leaf(
    owner: &Bytes32,
    attester: &Address,
    generation: u64,
    issued_at: u64,
    expires_at: u64,
) -> Bytes32 {
    AttestationLeaf {
        owner_pubkey: OwnerPubkey::from_bytes32(*owner),
        attester: *attester,
        generation: Generation(generation),
        issued_at,
        expires_at,
    }
    .hash(KECCAK)
    .expect("Keccak takes every word")
}

pub fn rev_leaf(attester: &Address, revoked_at: u64) -> Bytes32 {
    AttesterRevocationLeaf {
        attester: *attester,
        revoked_at_epoch: revoked_at,
    }
    .hash(KECCAK)
}

/// `STATE_TAG` of a policy with `P`'s slot count and the source hash `policy_source_hash`.
pub fn state_tag<P: Policy>(policy_source_hash: &Bytes32) -> Bytes32 {
    commit::state_tag::<P>(KECCAK, *policy_source_hash).expect("Keccak takes every word")
}

/// `cn(owner, state(epoch, seq, commit(slots), flags, facts), salt)` of `note` under
/// `state_tag`.
pub fn cn<P: Policy>(note: &ComplianceNote<P>, state_tag: &Bytes32) -> Bytes32 {
    note.commitment(KECCAK, *state_tag)
        .expect("Keccak takes every word")
}

pub fn vn(spending_key: &Bytes32, epoch: u64, seq: u64) -> Bytes32 {
    VelocityNullifier::derive(
        KECCAK,
        &self::spending_key(spending_key),
        Epoch(epoch),
        Seq(seq),
    )
    .expect("Keccak takes every 32-byte key")
    .0
}

/// `canonical_source` of Off-circuit hashes, or `None` for an empty one (the single byte `0x0a`).
pub fn canonical_source(source: &[u8]) -> Option<Vec<u8>> {
    let source: Vec<u8> = source.iter().copied().filter(|&c| c != b'\r').collect();
    let mut lines: Vec<&[u8]> =
        source.split(|&c| c == b'\n').map(trim_blanks_end).collect();
    while lines.last().is_some_and(|line| line.is_empty()) {
        lines.pop();
    }
    if lines.is_empty() {
        return None;
    }
    let mut out = lines.join(&b'\n');
    out.push(b'\n');
    Some(out)
}

/// `line` without its trailing `0x20` and `0x09` bytes (only those, unlike `trim_ascii_end`).
fn trim_blanks_end(line: &[u8]) -> &[u8] {
    let end = line
        .iter()
        .rposition(|&c| c != b' ' && c != b'\t')
        .map_or(0, |i| i + 1);
    &line[..end]
}

/// `K(TAG_POLSRC ‖ canonical_source)`, or `None` for an empty source.
pub fn policy_source_hash(source: &[u8]) -> Option<Bytes32> {
    canonical_source(source).map(|canonical| k(&[&TAG_POLSRC, &canonical]))
}

/// A LeanIMT opening as the circuit takes it, siblings `0` past `length`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Opening<const D: usize> {
    /// The step count.
    pub length: u64,
    /// Bit `i` is 1 when the node at step `i` is a right child.
    pub index_bits: u64,
    pub siblings: [Bytes32; D],
}

impl<const D: usize> Opening<D> {
    /// `MerkleRoot(leaf, length, index_bits, siblings)`.
    pub fn root(&self, leaf: Bytes32) -> Bytes32 {
        merkle_root(leaf, self.length, self.index_bits, &self.siblings)
    }
}

/// `MerkleRoot(leaf, len, index_bits, path)`: what the circuit's `merkle_root` computes.
pub fn merkle_root(
    leaf: Bytes32,
    len: u64,
    index_bits: u64,
    path: &[Bytes32],
) -> Bytes32 {
    let mut acc = leaf;
    for (i, sibling) in (0..len).zip(path) {
        acc = if (index_bits >> i) & 1 == 1 {
            node(sibling, &acc)
        } else {
            node(&acc, sibling)
        };
    }
    acc
}

/// A zk-kit LeanIMT with `node` (Trees): a node with no right sibling is promoted.
pub struct LeanImt {
    levels: Vec<Vec<Bytes32>>,
}

impl LeanImt {
    pub fn new(leaves: &[Bytes32]) -> Self {
        let mut levels = vec![leaves.to_vec()];
        while levels.last().expect("a level").len() > 1 {
            let next = levels
                .last()
                .expect("a level")
                .chunks(2)
                .map(|pair| match pair {
                    [l, r] => node(l, r),
                    [only] => *only,
                    _ => unreachable!("chunks of 2"),
                })
                .collect();
            levels.push(next);
        }
        Self { levels }
    }

    /// The root; 32 zero bytes for the empty tree.
    pub fn root(&self) -> Bytes32 {
        self.levels
            .last()
            .and_then(|l| l.first())
            .copied()
            .unwrap_or([0; 32].into())
    }

    /// The opening of leaf `index` (zk-kit `generateProof`: a level with no sibling adds none).
    pub fn opening<const D: usize>(&self, mut index: usize) -> Opening<D> {
        let (mut len, mut index_bits, mut siblings) =
            (0usize, 0u64, [Bytes32::from([0; 32]); D]);
        for level in &self.levels[..self.levels.len() - 1] {
            if let Some(sibling) = level.get(index ^ 1) {
                index_bits |= u64::from(index & 1 == 1) << len;
                siblings[len] = *sibling;
                len += 1;
            }
            index >>= 1;
        }
        Opening {
            length: u64::try_from(len).expect("a depth fits u64"),
            index_bits,
            siblings,
        }
    }
}

/// The revocation tree's depth (Trees).
pub const REV_DEPTH: usize = 5;

/// The revocation tree (Trees): its root and the siblings of every slot, level 0 first.
pub struct RevocationTree {
    pub root: Bytes32,
    pub paths: Vec<[Bytes32; REV_DEPTH]>,
}

/// The revocation tree over `leaves` in slots `0..`, every other slot the empty leaf.
pub fn revocation_tree(leaves: &[Bytes32]) -> RevocationTree {
    let mut level = vec![rev_leaf(&[0; 20].into(), 0); 1 << REV_DEPTH];
    level[..leaves.len()].copy_from_slice(leaves);
    let mut paths = vec![[Bytes32::from([0; 32]); REV_DEPTH]; 1 << REV_DEPTH];
    for depth in 0..REV_DEPTH {
        for (slot, path) in paths.iter_mut().enumerate() {
            path[depth] = level[(slot >> depth) ^ 1];
        }
        level = level
            .as_chunks::<2>()
            .0
            .iter()
            .map(|[l, r]| node(l, r))
            .collect();
    }
    RevocationTree {
        root: level[0],
        paths,
    }
}
