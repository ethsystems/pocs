//! Which hash the SPEC-defined derivations use. Every derivation (note commitment and
//! nullifier, owner pubkey, attestation and revocation leaves, `facts`, `state`, `CN`,
//! `vn`, `STATE_TAG`, the policy commit and source hash, tree nodes, the payload
//! commitment) takes a `HashScheme` and `match`es on it, so a second scheme is one new
//! arm per derivation. Each scheme fixes its own preimage layout and domain tags; they
//! share only the `Bytes32` word that crosses module boundaries.

use ark_bn254::Fr;

use crate::{
    error::CryptoError,
    poseidon::{
        fr_from_be_bytes,
        fr_to_be_bytes,
        poseidon2,
    },
    types::Bytes32,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HashScheme {
    /// circom Poseidon over the BN254 scalar field, the hash the Noir circuits and
    /// `poseidon-solidity` compute. A word is a canonical field element, big-endian.
    PoseidonBn254V1,
}

impl HashScheme {
    /// Rejects a word this scheme cannot take as a hash input: under Poseidon, a value
    /// at or above the BN254 modulus, which would otherwise alias `x - p`.
    pub fn check_word(self, word: Bytes32) -> Result<Bytes32, CryptoError> {
        match self {
            Self::PoseidonBn254V1 => {
                Fr::try_from(word)?;
                Ok(word)
            }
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
        }
    }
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
}
