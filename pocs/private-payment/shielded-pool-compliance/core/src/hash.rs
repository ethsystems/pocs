//! Which hash the SPEC-defined derivations use. Every derivation (note commitment and
//! nullifier, owner pubkey, attestation and revocation leaves, `facts`, `state`, `CN`,
//! `vn`, `STATE_TAG`, the policy commit and source hash, tree nodes, the payload
//! commitment) takes a `HashScheme` and `match`es on it, so a second scheme is one new
//! arm per derivation. Each scheme fixes its own preimage layout and domain tags; they
//! share only the `Bytes32` word that crosses module boundaries.

use alloy_primitives::Keccak256;
use ark_bn254::Fr;

use crate::{
    error::CryptoError,
    poseidon::{
        fr_from_be_bytes,
        fr_to_be_bytes,
        poseidon2,
    },
    types::{
        Address,
        Bytes32,
    },
};

/// The discriminants are the codes of the shielded-pool-pq SPEC "Versioned enums";
/// code 0 is invalid there, and a code is never reassigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum HashScheme {
    /// circom Poseidon over the BN254 scalar field, the hash the Noir circuits and
    /// `poseidon-solidity` compute. A word is a canonical field element, big-endian.
    PoseidonBn254V1 = 1,
    /// Tagged Keccak-256 of the shielded-pool-pq SPEC "Hashes". A word is any 32
    /// bytes.
    KeccakPqspV1 = 2,
}

impl HashScheme {
    /// Rejects a word this scheme cannot take as a hash input: under Poseidon, a value
    /// at or above the BN254 modulus, which would otherwise alias `x - p`. Under Keccak
    /// every 32-byte string is a distinct input.
    pub fn check_word(self, word: Bytes32) -> Result<Bytes32, CryptoError> {
        match self {
            Self::PoseidonBn254V1 => {
                Fr::try_from(word)?;
                Ok(word)
            }
            Self::KeccakPqspV1 => Ok(word),
        }
    }

    /// A tree node, `H(left, right)`, for both the LeanIMT trees and the fixed-depth
    /// revocation tree. Children are leaves or earlier outputs of this scheme, so the
    /// Poseidon arm reads them without a canonicality check, as the tree adapters did.
    pub fn hash_node(self, left: Bytes32, right: Bytes32) -> Bytes32 {
        match self {
            Self::PoseidonBn254V1 => {
                let l = fr_from_be_bytes(&left.into());
                let r = fr_from_be_bytes(&right.into());
                Bytes32::from(fr_to_be_bytes(&poseidon2(l, r)))
            }
            Self::KeccakPqspV1 => {
                keccak_tagged(&tags::NODE, &[left.as_ref(), right.as_ref()])
            }
        }
    }
}

/// The `KeccakPqspV1` domain tags of the shielded-pool-pq SPEC "Tags": ASCII,
/// right-padded with zero bytes to the length the SPEC fixes. The set is prefix-free,
/// so a preimage of one derivation never parses as another's.
pub(crate) mod tags {
    const fn pad<const N: usize>(ascii: &[u8]) -> [u8; N] {
        let mut out = [0u8; N];
        let mut i = 0;
        while i < ascii.len() {
            out[i] = ascii[i];
            i += 1;
        }
        out
    }

    pub(crate) const PK: [u8; 32] = pad(b"pqsp/v1/spending-pubkey");
    pub(crate) const CM: [u8; 12] = pad(b"pqsp/v1/note");
    pub(crate) const NF: [u8; 32] = pad(b"pqsp/v1/nullifier");
    pub(crate) const NODE: [u8; 32] = pad(b"pqsp/v1/leanimt-node");
    pub(crate) const ATT: [u8; 16] = pad(b"pqsp/v1/att-leaf");
    pub(crate) const REV: [u8; 16] = pad(b"pqsp/v1/att-rev");
    pub(crate) const FACTS: [u8; 16] = pad(b"pqsp/v1/cn-facts");
    pub(crate) const STATE: [u8; 16] = pad(b"pqsp/v1/cn-state");
    pub(crate) const CN: [u8; 16] = pad(b"pqsp/v1/cn-note");
    pub(crate) const SDOM: [u8; 16] = pad(b"pqsp/v1/cn-sdom");
    pub(crate) const SLOTS: [u8; 16] = pad(b"pqsp/v1/cn-slots");
    pub(crate) const VN: [u8; 16] = pad(b"pqsp/v1/velocity");
    pub(crate) const POLSRC: [u8; 32] = pad(b"pqsp/v1/policy-source");
    pub(crate) const ENC_PAYLOAD: [u8; 32] = pad(b"pqsp/v1/enc-payload");
}

/// `K(tag ‖ parts…)`, Keccak-256 with the EVM's `0x01` padding (not SHA3-256).
/// pub(crate) for the same reason as `poseidon.rs`: code outside this crate must not be
/// able to drop the tag.
pub(crate) fn keccak_tagged(tag: &[u8], parts: &[&[u8]]) -> Bytes32 {
    let mut hasher = Keccak256::new();
    hasher.update(tag);
    for part in parts {
        hasher.update(part);
    }
    Bytes32::from(hasher.finalize().0)
}

/// `aw(a)`: 12 zero bytes, then the address. The Keccak preimage form of every address
/// except the note commitment's `token`, which is the 20 raw bytes.
pub(crate) fn address_word(address: Address) -> [u8; 32] {
    Bytes32::from(address).into()
}

/// The Keccak derivation tests rebuild each preimage by hand from the shielded-pool-pq
/// SPEC "Hashes" table and hash it here, apart from `keccak_tagged`.
#[cfg(test)]
pub(crate) fn spec_keccak(parts: &[&[u8]], spec_len: usize) -> Bytes32 {
    let preimage = parts.concat();
    assert_eq!(
        preimage.len(),
        spec_len,
        "preimage length per the SPEC table"
    );
    Bytes32::from(alloy_primitives::keccak256(&preimage).0)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Pins `PoseidonBn254V1`'s node of the words 1 and 2: circomlib's two-input Poseidon.
    #[test]
    fn poseidon_node_of_one_and_two_is_the_circomlib_value() {
        let node = HashScheme::PoseidonBn254V1
            .hash_node(Bytes32::from(1u64), Bytes32::from(2u64));
        assert_eq!(
            hex::encode(node),
            "115cc0f5e7d690413df64c6b9662e9cf2a3617f2743245519e19607a4417189a"
        );
    }

    /// The hex column of the shielded-pool-pq SPEC "Tags" table, byte for byte.
    #[test]
    fn keccak_tags_match_the_spec_table() {
        let table: [(&[u8], &str); 14] = [
            (
                &tags::PK,
                "707173702f76312f7370656e64696e672d7075626b6579000000000000000000",
            ),
            (&tags::CM, "707173702f76312f6e6f7465"),
            (
                &tags::NF,
                "707173702f76312f6e756c6c6966696572000000000000000000000000000000",
            ),
            (
                &tags::NODE,
                "707173702f76312f6c65616e696d742d6e6f6465000000000000000000000000",
            ),
            (&tags::ATT, "707173702f76312f6174742d6c656166"),
            (&tags::REV, "707173702f76312f6174742d72657600"),
            (&tags::FACTS, "707173702f76312f636e2d6661637473"),
            (&tags::STATE, "707173702f76312f636e2d7374617465"),
            (&tags::CN, "707173702f76312f636e2d6e6f746500"),
            (&tags::SDOM, "707173702f76312f636e2d73646f6d00"),
            (&tags::SLOTS, "707173702f76312f636e2d736c6f7473"),
            (&tags::VN, "707173702f76312f76656c6f63697479"),
            (
                &tags::POLSRC,
                "707173702f76312f706f6c6963792d736f757263650000000000000000000000",
            ),
            (
                &tags::ENC_PAYLOAD,
                "707173702f76312f656e632d7061796c6f616400000000000000000000000000",
            ),
        ];
        for (tag, hex_bytes) in table {
            assert_eq!(hex::encode(tag), hex_bytes);
        }
    }

    /// SPEC "Tags": any two tags differ below the shorter one's length.
    #[test]
    fn keccak_tags_are_prefix_free() {
        let all: [&[u8]; 14] = [
            &tags::PK,
            &tags::CM,
            &tags::NF,
            &tags::NODE,
            &tags::ATT,
            &tags::REV,
            &tags::FACTS,
            &tags::STATE,
            &tags::CN,
            &tags::SDOM,
            &tags::SLOTS,
            &tags::VN,
            &tags::POLSRC,
            &tags::ENC_PAYLOAD,
        ];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                let n = a.len().min(b.len());
                assert_ne!(a[..n], b[..n], "{} / {}", hex::encode(a), hex::encode(b));
            }
        }
    }

    #[test]
    fn keccak_node_is_keccak_of_the_tagged_children() {
        let (l, r) = (Bytes32::from([0x11; 32]), Bytes32::from([0xff; 32]));
        assert_eq!(
            HashScheme::KeccakPqspV1.hash_node(l, r),
            spec_keccak(&[&tags::NODE, l.as_ref(), r.as_ref()], 96)
        );
    }

    #[test]
    fn keccak_accepts_every_word() {
        let top = Bytes32::from([0xff; 32]);
        assert!(HashScheme::KeccakPqspV1.check_word(top).is_ok());
        assert!(HashScheme::PoseidonBn254V1.check_word(top).is_err());
    }
}
