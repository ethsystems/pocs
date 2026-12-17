// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PoseidonT3} from "poseidon-solidity/PoseidonT3.sol";
import {PublicInputs} from "./PublicInputs.sol";

/// @notice Mirrors the Rust `hash::HashScheme`. Code 0 is invalid, and a new scheme is
///         appended, so a deployed scheme keeps its code.
enum HashScheme {
    Invalid,
    PoseidonBn254V1
}

/// @notice The hashes the contracts recompute, dispatched on the deployment's scheme.
///         `AttesterRevocationTree` and the attestation leaf in `AttestationRegistry`
///         still call Poseidon directly: dispatching them per hash cost gas on every
///         attester write and every issued leaf.
library SchemeHash {
    error UnknownHashScheme();

    /// @notice A value a tree may hold as a leaf or a sibling: under
    ///         `PoseidonBn254V1`, a canonical BN254 scalar.
    function isWord(HashScheme scheme, uint256 value) internal pure returns (bool) {
        if (scheme == HashScheme.PoseidonBn254V1) return value < PublicInputs.BN254_MODULUS;
        revert UnknownHashScheme();
    }

    /// @notice A LeanIMT node, `H(left, right)`.
    function hash2(HashScheme scheme, uint256 left, uint256 right) internal pure returns (uint256) {
        if (scheme == HashScheme.PoseidonBn254V1) return PoseidonT3.hash([left, right]);
        revert UnknownHashScheme();
    }

    /// @notice The public input that binds `encryptedNotes`, the twin of the Rust
    ///         `Payload::commitment`. Under `PoseidonBn254V1` it is
    ///         `keccak256(notes) mod p`, reduced so it fits one field element.
    function payloadCommitment(HashScheme scheme, bytes calldata notes) internal pure returns (bytes32) {
        if (scheme == HashScheme.PoseidonBn254V1) {
            return bytes32(uint256(keccak256(notes)) % PublicInputs.BN254_MODULUS);
        }
        revert UnknownHashScheme();
    }
}
