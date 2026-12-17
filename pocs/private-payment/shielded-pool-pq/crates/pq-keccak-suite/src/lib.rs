//! Keccak-256 hash suite and Fiat-Shamir hash for the pq-binius64 verifier (SPEC.md Hash suite).
//!
//! K256 is Keccak-256 with 0x01 padding, the EVM `KECCAK256`. Every use has its own tag byte,
//! except that salted and unsalted leaves share `0x00` (SPEC.md Hash suite).
//! Tree digests are the first 26 bytes of the K256 output (`pq_calldata::DIGEST_LEN`).
//!
//! Leaf hashes take whole 16-byte field elements and fail on a partial element or an incomplete
//! salt at finalization (`assert!`), because `Digest` cannot return an error.

use std::cmp::min;

use binius_hash::{
    CompressionFunction,
    HashSuite,
};
use binius_hash_prover::{
    ParallelCompressionAdaptor,
    ParallelDigestAdapter,
    ParallelHashSuite,
};
use digest::{
    Digest,
    FixedOutput,
    FixedOutputReset,
    HashMarker,
    Output,
    OutputSizeUser,
    Reset,
    Update,
    block_api::BlockSizeUser,
    typenum::consts::U136,
};
use sha3::Keccak256;

type TreeLen = digest::typenum::consts::U26;
type FsLen = digest::typenum::consts::U32;

const LEAF_TAG: u8 = 0x00;
const NODE_TAG: u8 = 0x01;
const FS_TAG: u8 = 0x02;
const VK_TAG: u8 = 0x05;

/// Domain string of [`vk_digest`].
pub const VK_DOMAIN: &[u8] = b"pq-binius64-vk-v1";

/// A K256 sponge that has absorbed its tag byte.
#[derive(Clone)]
struct Tagged {
    hasher: Keccak256,
    tag: u8,
}

impl Tagged {
    fn new(tag: u8) -> Self {
        let mut hasher = Keccak256::default();
        Digest::update(&mut hasher, [tag]);
        Self { hasher, tag }
    }

    fn reset(&mut self) {
        Digest::reset(&mut self.hasher);
        Digest::update(&mut self.hasher, [self.tag]);
    }

    fn update(&mut self, data: &[u8]) {
        Digest::update(&mut self.hasher, data);
    }

    /// Writes the digest truncated to `out.len() <= 32`, and resets.
    fn finish_reset(&mut self, out: &mut [u8]) {
        let full = Digest::finalize_reset(&mut self.hasher);
        Digest::update(&mut self.hasher, [self.tag]);
        out.copy_from_slice(&full[..out.len()]);
    }
}

/// Leaf hash: K256(tag || [salt ||] rev16(v)), truncated. With `SALTED`, the first 16 bytes
/// passed to `update` are the salt and are absorbed unreversed.
#[derive(Clone)]
pub struct LeafHasher<const SALTED: bool> {
    sponge: Tagged,
    block: [u8; 16],
    filled: usize,
    salt_left: usize,
}

/// Unsalted leaf hash (F1..F4, setup).
pub type Keccak26Leaf = LeafHasher<false>;
/// Salted leaf hash (T0, T1).
pub type Keccak26SaltedLeaf = LeafHasher<true>;

impl<const SALTED: bool> LeafHasher<SALTED> {
    const SALT_LEN: usize = if SALTED { 16 } else { 0 };

    fn push_reversed(&mut self, mut element: [u8; 16]) {
        element.reverse();
        self.sponge.update(&element);
    }

    fn finish_reset(&mut self, out: &mut Output<Self>) {
        assert!(
            self.salt_left == 0 && self.filled == 0,
            "leaf input must be [16-byte salt] and whole 16-byte elements"
        );
        self.sponge.finish_reset(out.as_mut_slice());
        self.salt_left = Self::SALT_LEN;
    }
}

impl<const SALTED: bool> Default for LeafHasher<SALTED> {
    fn default() -> Self {
        Self {
            sponge: Tagged::new(LEAF_TAG),
            block: [0; 16],
            filled: 0,
            salt_left: Self::SALT_LEN,
        }
    }
}

impl<const SALTED: bool> HashMarker for LeafHasher<SALTED> {}

impl<const SALTED: bool> OutputSizeUser for LeafHasher<SALTED> {
    type OutputSize = TreeLen;
}

impl<const SALTED: bool> BlockSizeUser for LeafHasher<SALTED> {
    type BlockSize = U136;
}

impl<const SALTED: bool> Update for LeafHasher<SALTED> {
    fn update(&mut self, mut data: &[u8]) {
        let salt_bytes = min(self.salt_left, data.len());
        self.sponge.update(&data[..salt_bytes]);
        self.salt_left -= salt_bytes;
        data = &data[salt_bytes..];

        if self.filled > 0 {
            let take = min(16 - self.filled, data.len());
            self.block[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
            if self.filled < 16 {
                return;
            }
            self.push_reversed(self.block);
            self.filled = 0;
        }

        let (elements, rest) = data.as_chunks::<16>();
        for element in elements {
            self.push_reversed(*element);
        }
        self.block[..rest.len()].copy_from_slice(rest);
        self.filled = rest.len();
    }
}

impl<const SALTED: bool> Reset for LeafHasher<SALTED> {
    fn reset(&mut self) {
        self.sponge.reset();
        self.filled = 0;
        self.salt_left = Self::SALT_LEN;
    }
}

impl<const SALTED: bool> FixedOutput for LeafHasher<SALTED> {
    fn finalize_into(mut self, out: &mut Output<Self>) {
        self.finish_reset(out);
    }
}

impl<const SALTED: bool> FixedOutputReset for LeafHasher<SALTED> {
    fn finalize_into_reset(&mut self, out: &mut Output<Self>) {
        self.finish_reset(out);
    }
}

/// Inner node: K256(0x01 || L || R), truncated.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keccak26Node;

impl CompressionFunction<Output<Keccak26Leaf>, 2> for Keccak26Node {
    fn compress(&self, [left, right]: [Output<Keccak26Leaf>; 2]) -> Output<Keccak26Leaf> {
        let mut sponge = Tagged::new(NODE_TAG);
        sponge.update(&left);
        sponge.update(&right);
        let mut out = Output::<Keccak26Leaf>::default();
        sponge.finish_reset(out.as_mut_slice());
        out
    }
}

/// Suite with unsalted leaves.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keccak26Suite;

/// Suite with salted leaves.
#[derive(Clone, Copy, Debug, Default)]
pub struct Keccak26SaltedSuite;

impl HashSuite for Keccak26Suite {
    type LeafHash = Keccak26Leaf;
    type Compression = Keccak26Node;
}

impl HashSuite for Keccak26SaltedSuite {
    type LeafHash = Keccak26SaltedLeaf;
    type Compression = Keccak26Node;
}

impl ParallelHashSuite for Keccak26Suite {
    type ParLeafHash = ParallelDigestAdapter<Keccak26Leaf>;
    type ParCompression = ParallelCompressionAdaptor<Keccak26Node>;
}

impl ParallelHashSuite for Keccak26SaltedSuite {
    type ParLeafHash = ParallelDigestAdapter<Keccak26SaltedLeaf>;
    type ParCompression = ParallelCompressionAdaptor<Keccak26Node>;
}

/// The hash `H` of `HasherChallenger<H>`: K256(0x02 || x). A fresh or reset state has already
/// absorbed the tag.
#[derive(Clone)]
pub struct KeccakFs {
    sponge: Tagged,
}

impl Default for KeccakFs {
    fn default() -> Self {
        Self {
            sponge: Tagged::new(FS_TAG),
        }
    }
}

impl HashMarker for KeccakFs {}

impl OutputSizeUser for KeccakFs {
    type OutputSize = FsLen;
}

impl BlockSizeUser for KeccakFs {
    type BlockSize = U136;
}

impl Update for KeccakFs {
    fn update(&mut self, data: &[u8]) {
        self.sponge.update(data);
    }
}

impl Reset for KeccakFs {
    fn reset(&mut self) {
        self.sponge.reset();
    }
}

impl FixedOutput for KeccakFs {
    fn finalize_into(mut self, out: &mut Output<Self>) {
        self.sponge.finish_reset(out.as_mut_slice());
    }
}

impl FixedOutputReset for KeccakFs {
    fn finalize_into_reset(&mut self, out: &mut Output<Self>) {
        self.sponge.finish_reset(out.as_mut_slice());
    }
}

/// K256(0x05 || "pq-binius64-vk-v1" || vk_bytes).
pub fn vk_digest(vk_bytes: &[u8]) -> [u8; 32] {
    let mut hasher = Keccak256::default();
    Digest::update(&mut hasher, [VK_TAG]);
    Digest::update(&mut hasher, VK_DOMAIN);
    Digest::update(&mut hasher, vk_bytes);
    Digest::finalize(hasher).into()
}
