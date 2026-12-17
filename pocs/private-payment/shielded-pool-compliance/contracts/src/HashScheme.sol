// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PoseidonT3} from "poseidon-solidity/PoseidonT3.sol";
import {PublicInputs} from "./PublicInputs.sol";

/// @notice Mirrors the Rust `hash::HashScheme`. Code 0 is invalid, and a new scheme is
///         appended, so a deployed scheme keeps its code.
enum HashScheme {
    Invalid,
    PoseidonBn254V1,
    KeccakPqspV1
}

/// @notice The hashes the contracts recompute, dispatched on the deployment's scheme.
///         Each dispatcher tests Poseidon first, so the Poseidon deployment pays one
///         comparison per call. The `keccak*` functions are the `KeccakPqspV1` arms of
///         the shielded-pool-pq SPEC "Hashes", for callers that dispatch once per
///         call or rebuild rather than once per hash.
library SchemeHash {
    error UnknownHashScheme();

    /// @dev The tags of the shielded-pool-pq SPEC "Tags", ASCII padded with zero bytes.
    bytes32 internal constant TAG_NODE = "pqsp/v1/leanimt-node";
    bytes32 internal constant TAG_ENC_PAYLOAD = "pqsp/v1/enc-payload";
    bytes16 internal constant TAG_ATT = "pqsp/v1/att-leaf";
    bytes16 internal constant TAG_REV = "pqsp/v1/att-rev";

    /// @notice A value a tree may hold as a leaf or a sibling: under
    ///         `PoseidonBn254V1`, a canonical BN254 scalar; under `KeccakPqspV1`, any
    ///         32 bytes (the SPEC forbids rejecting a leaf for its value).
    function isWord(HashScheme scheme, uint256 value) internal pure returns (bool) {
        if (scheme == HashScheme.PoseidonBn254V1) return value < PublicInputs.BN254_MODULUS;
        if (scheme == HashScheme.KeccakPqspV1) return true;
        revert UnknownHashScheme();
    }

    /// @notice A LeanIMT node, `H(left, right)`.
    function hash2(HashScheme scheme, uint256 left, uint256 right) internal pure returns (uint256) {
        if (scheme == HashScheme.PoseidonBn254V1) return PoseidonT3.hash([left, right]);
        if (scheme == HashScheme.KeccakPqspV1) return keccakNode(left, right);
        revert UnknownHashScheme();
    }

    /// @notice The public input that binds `encryptedNotes`, the twin of the Rust
    ///         `payload::commitment_of_bytes`. Under `PoseidonBn254V1` it is
    ///         `keccak256(notes) mod p`, reduced so it fits one field element; under
    ///         `KeccakPqspV1` the full `K(TAG_ENC_PAYLOAD ‖ notes)`.
    function payloadCommitment(HashScheme scheme, bytes calldata notes) internal pure returns (bytes32) {
        if (scheme == HashScheme.PoseidonBn254V1) {
            return bytes32(uint256(keccak256(notes)) % PublicInputs.BN254_MODULUS);
        }
        if (scheme == HashScheme.KeccakPqspV1) return keccak256(abi.encodePacked(TAG_ENC_PAYLOAD, notes));
        revert UnknownHashScheme();
    }

    /// @notice `node(l, r) = K(TAG_NODE ‖ l ‖ r)`, 96 bytes.
    /// @dev Hashes in the free memory past the free-memory pointer without moving it,
    ///      so the revocation tree's 31-node rebuild does not grow memory by 31 copies of
    ///      the preimage.
    function keccakNode(uint256 left, uint256 right) internal pure returns (uint256 digest) {
        bytes32 tag = TAG_NODE;
        assembly ("memory-safe") {
            let ptr := mload(0x40)
            mstore(ptr, tag)
            mstore(add(ptr, 0x20), left)
            mstore(add(ptr, 0x40), right)
            digest := keccak256(ptr, 0x60)
        }
    }

    /// @notice `rev_leaf = K(TAG_REV ‖ aw(attester) ‖ le8(revokedAt))`, 56 bytes.
    function keccakRevocationLeaf(address attester, uint64 revokedAt) internal pure returns (uint256) {
        return uint256(keccak256(abi.encodePacked(TAG_REV, uint256(uint160(attester)), le8(revokedAt))));
    }

    /// @notice `att_leaf = K(TAG_ATT ‖ owner_pubkey ‖ aw(attester) ‖ le8(generation) ‖
    ///         le8(issued_at) ‖ le8(expires_at))`, 104 bytes.
    function keccakAttestationLeaf(
        bytes32 ownerPubkey,
        address attester,
        uint64 generation,
        uint64 issuedAt,
        uint64 expiresAt
    ) internal pure returns (bytes32) {
        return keccak256(
            abi.encodePacked(
                TAG_ATT, ownerPubkey, uint256(uint160(attester)), le8(generation), le8(issuedAt), le8(expiresAt)
            )
        );
    }

    /// @notice `le8(v)`: the 8 bytes of `v`, least significant first.
    function le8(uint64 v) internal pure returns (bytes8) {
        v = ((v & 0xFF00FF00FF00FF00) >> 8) | ((v & 0x00FF00FF00FF00FF) << 8);
        v = ((v & 0xFFFF0000FFFF0000) >> 16) | ((v & 0x0000FFFF0000FFFF) << 16);
        v = (v >> 32) | (v << 32);
        return bytes8(v);
    }
}
