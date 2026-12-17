//! The word packing and the value-note gadgets every circuit shares: `tagged`, the note
//! `commitment` and the LeanIMT `merkle_root` (SPEC.md Hashes, Trees).

use std::array;

#[cfg(test)]
use binius_circuits::keccak::RATE_BYTES;
use binius_circuits::keccak::fixed_length::keccak256;
use binius_core::word::Word;
use binius_frontend::{
    CircuitBuilder,
    Wire,
    WitnessFiller,
};

use crate::{
    TAG_CM,
    TAG_NODE,
};

/// `MAX_DEPTH` of the commitment tree (SPEC.md Trees): the LeanIMT holds at most 2^32 leaves.
pub const MAX_DEPTH: usize = 32;

pub(crate) fn u64_le(bytes: &[u8]) -> u64 {
    u64::from_le_bytes(bytes[..8].try_into().expect("8 bytes"))
}

/// A 32-byte value as its 4 little-endian words.
pub(crate) fn words4(bytes: impl AsRef<[u8]>) -> [Word; 4] {
    let bytes = bytes.as_ref();
    array::from_fn(|j| Word(u64_le(&bytes[8 * j..])))
}

pub(crate) fn set(filler: &mut WitnessFiller<'_>, wires: &[Wire], words: &[Word]) {
    assert_eq!(wires.len(), words.len());
    for (&wire, &word) in wires.iter().zip(words) {
        filler[wire] = word;
    }
}

/// `K` of the first `len_bytes` bytes of `message`: the one Keccak-256 call of every circuit.
/// Unit tests count the Keccak-f[1600] permutations it adds.
pub(crate) fn keccak(
    b: &CircuitBuilder,
    message: &[Wire],
    len_bytes: usize,
) -> [Wire; 4] {
    #[cfg(test)]
    tests::PERMUTATIONS.with(|n| n.set(n.get() + (len_bytes + 1).div_ceil(RATE_BYTES)));
    keccak256(b, message, len_bytes)
}

/// `K(tag ‖ parts)` with a 32-byte tag.
pub(crate) fn tagged(
    b: &CircuitBuilder,
    tag: &[u8; 32],
    parts: &[[Wire; 4]],
) -> [Wire; 4] {
    let mut message = words4(tag).map(|word| b.add_constant(word)).to_vec();
    message.extend(parts.iter().flatten());
    keccak(b, &message, 32 * (1 + parts.len()))
}

/// `K(TAG_CM ‖ token ‖ le16(amount) ‖ owner ‖ salt)` (SPEC.md Hashes, `commitment`): 14 words.
pub(crate) fn commitment(
    b: &CircuitBuilder,
    token: &[Wire; 3],
    amount: &[Wire; 2],
    owner: &[Wire; 4],
    salt: &[Wire; 4],
) -> [Wire; 4] {
    let tag_lo = u64_le(&TAG_CM);
    let tag_hi = u64::from(u32::from_le_bytes(TAG_CM[8..].try_into().expect("4 bytes")));
    let mut message = vec![
        b.add_constant_64(tag_lo),
        b.bxor(b.add_constant_64(tag_hi), b.shl(token[0], 32)),
        token[1],
        token[2],
    ];
    message.extend(amount.iter().chain(owner).chain(salt));
    keccak(b, &message, 112)
}

/// `MerkleRoot(leaf, len, index_bits, path)` of a LeanIMT: every level of `path` is hashed and
/// level `i` is kept only if `i < len`. With `len` `None` every level is kept (a complete tree of
/// depth `path.len()`).
pub(crate) fn merkle_root(
    b: &CircuitBuilder,
    leaf: [Wire; 4],
    len: Option<Wire>,
    index_bits: Wire,
    path: &[[Wire; 4]],
) -> [Wire; 4] {
    assert!(path.len() <= 64, "index_bits holds 64 levels");
    let mut node = leaf;
    for (i, sibling) in (0u32..).zip(path) {
        // Bit i of index_bits at the MSB, which `select` reads: 1 = the node is the right child.
        let right = b.shl(index_bits, 63 - i);
        let active = len.map(|len| b.icmp_ult(b.add_constant_64(u64::from(i)), len));
        let l = array::from_fn(|j| b.select(right, sibling[j], node[j]));
        let r = array::from_fn(|j| b.select(right, node[j], sibling[j]));
        let parent = tagged(b, &TAG_NODE, &[l, r]);
        node = match active {
            Some(active) => array::from_fn(|j| b.select(active, parent[j], node[j])),
            None => parent,
        };
    }
    node
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;
    use crate::{
        GatedTransfer,
        V1,
        V2,
        deposit::GatedDeposit,
        ungated::UngatedWithdraw,
        withdraw::GatedWithdraw,
    };

    thread_local! {
        /// The Keccak-f[1600] permutations `keccak` has added on this thread.
        pub(super) static PERMUTATIONS: Cell<usize> = const { Cell::new(0) };
    }

    /// The permutations `build` adds to its circuit.
    fn permutations<T>(build: fn() -> T) -> usize {
        PERMUTATIONS.with(|n| n.set(0));
        drop(build());
        PERMUTATIONS.with(Cell::get)
    }

    #[test]
    fn each_build_runs_its_keccak_permutations() {
        assert_eq!(
            permutations(GatedTransfer::build::<V1>),
            194,
            "gated transfer v1"
        );
        assert_eq!(
            permutations(GatedTransfer::build::<V2>),
            194,
            "gated transfer v2"
        );
        assert_eq!(
            permutations(GatedDeposit::build::<V1>),
            71,
            "gated deposit v1"
        );
        assert_eq!(
            permutations(GatedDeposit::build::<V2>),
            71,
            "gated deposit v2"
        );
        assert_eq!(
            permutations(GatedWithdraw::build::<V1>),
            104,
            "gated withdraw v1"
        );
        assert_eq!(
            permutations(GatedWithdraw::build::<V2>),
            104,
            "gated withdraw v2"
        );
        assert_eq!(permutations(UngatedWithdraw::build), 35, "ungated withdraw");
    }

    #[test]
    fn a_32_byte_value_is_four_little_endian_words_in_order() {
        let bytes: [u8; 32] = array::from_fn(|i| u8::try_from(i).expect("i < 32"));
        let words = words4(bytes);
        for (j, word) in words.iter().enumerate() {
            assert_eq!(*word, Word(u64_le(&bytes[8 * j..8 * j + 8])));
        }
        assert_eq!(words[0], Word(0x0706_0504_0302_0100));
    }
}
