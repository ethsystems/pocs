// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {PoseidonT3} from "poseidon-solidity/PoseidonT3.sol";
import {LeanIMT, LeanIMTData} from "@zk-kit/packages/lean-imt/contracts/LeanIMT.sol";
import {HashScheme, SchemeHash} from "../src/HashScheme.sol";
import {PublicInputEncoding, PublicInputs} from "../src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "../src/DeploymentProfile.sol";

/// @notice The deployment profile a suite runs under, and the hashes its expected
///         values need, computed here rather than through the contracts under test.
///         The suites default to this PoC's `UltraHonkPoseidonV1`; shielded-pool-pq
///         reruns them under `Binius64KeccakV1` by calling `_useProfile` in a
///         constructor.
abstract contract SchemeProfile {
    using LeanIMT for LeanIMTData;

    HashScheme internal scheme = HashScheme.PoseidonBn254V1;
    PublicInputEncoding internal encoding = PublicInputEncoding.Bn254FieldV1;
    ProofSystem internal proofSystem = ProofSystem.UltraHonkV1;
    TreeCap internal treeCap = TreeCap.CircuitDepthV1;
    DeploymentProfile internal profile = DeploymentProfile.UltraHonkPoseidonV1;

    error UnknownProfile();

    /// @dev The codes `ShieldedPool` checks `p` against.
    function _useProfile(DeploymentProfile p) internal {
        profile = p;
        if (p == DeploymentProfile.UltraHonkPoseidonV1) {
            (scheme, encoding, proofSystem, treeCap) =
            (
                HashScheme.PoseidonBn254V1,
                PublicInputEncoding.Bn254FieldV1,
                ProofSystem.UltraHonkV1,
                TreeCap.CircuitDepthV1
            );
        } else if (p == DeploymentProfile.Binius64KeccakV1) {
            (scheme, encoding, proofSystem, treeCap) =
            (
                HashScheme.KeccakPqspV1,
                PublicInputEncoding.Bytes32WordsV1,
                ProofSystem.Binius64R10V1,
                TreeCap.CircuitDepthV1
            );
        } else {
            revert UnknownProfile();
        }
    }

    /// @dev shielded-pool-pq SPEC "Tags".
    bytes32 private constant TAG_NODE = "pqsp/v1/leanimt-node";
    bytes32 private constant TAG_ENC_PAYLOAD = "pqsp/v1/enc-payload";
    bytes16 private constant TAG_REV = "pqsp/v1/att-rev";

    function _payloadCommitment(bytes memory notes) internal view returns (bytes32) {
        if (scheme == HashScheme.PoseidonBn254V1) {
            return bytes32(uint256(keccak256(notes)) % PublicInputs.BN254_MODULUS);
        }
        if (scheme == HashScheme.KeccakPqspV1) return keccak256(abi.encodePacked(TAG_ENC_PAYLOAD, notes));
        revert SchemeHash.UnknownHashScheme();
    }

    function _node(uint256 left, uint256 right) internal view returns (uint256) {
        if (scheme == HashScheme.PoseidonBn254V1) return PoseidonT3.hash([left, right]);
        if (scheme == HashScheme.KeccakPqspV1) return uint256(keccak256(abi.encodePacked(TAG_NODE, left, right)));
        revert SchemeHash.UnknownHashScheme();
    }

    function _revocationLeaf(address attester, uint64 revokedAt) internal view returns (uint256) {
        if (scheme == HashScheme.PoseidonBn254V1) {
            return PoseidonT3.hash([uint256(uint160(attester)), uint256(revokedAt)]);
        }
        if (scheme == HashScheme.KeccakPqspV1) {
            return uint256(keccak256(abi.encodePacked(TAG_REV, uint256(uint160(attester)), SchemeHash.le8(revokedAt))));
        }
        revert SchemeHash.UnknownHashScheme();
    }

    /// @dev The root of a zk-kit LeanIMT over `leaves`: a node without a right
    ///      sibling is promoted unhashed.
    function _leanRoot(uint256[] memory leaves) internal view returns (uint256) {
        uint256 n = leaves.length;
        while (n > 1) {
            for (uint256 i = 0; i < n / 2; i++) {
                leaves[i] = _node(leaves[2 * i], leaves[2 * i + 1]);
            }
            if (n % 2 == 1) leaves[n / 2] = leaves[n - 1];
            n = (n + 1) / 2;
        }
        return n == 0 ? 0 : leaves[0];
    }

    /// @dev A scratch commitment tree for expected roots. Upstream zk-kit's `LeanIMT` is
    ///      the oracle under `PoseidonBn254V1`, the scheme it hashes with; under any
    ///      other scheme, `_leanRoot`.
    LeanIMTData private _scratchTree;
    uint256[] private _scratchLeaves;

    function _scratchInsert(uint256 leaf) internal {
        if (scheme == HashScheme.PoseidonBn254V1) _scratchTree.insert(leaf);
        else _scratchLeaves.push(leaf);
    }

    function _scratchRoot() internal view returns (bytes32) {
        if (scheme == HashScheme.PoseidonBn254V1) return bytes32(_scratchTree.root());
        return bytes32(_leanRoot(_scratchLeaves));
    }
}
