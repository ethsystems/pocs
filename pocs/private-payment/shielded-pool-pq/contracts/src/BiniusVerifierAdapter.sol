// SPDX-License-Identifier: MIT OR Apache-2.0
pragma solidity 0.8.36;

// The pool's verifier interface, from SPC.
import {IUltraVerifier} from "spc/src/interfaces/IUltraVerifier.sol";
import {ProofSystem, IProofSystem} from "spc/src/DeploymentProfile.sol";

/// @title `IUltraVerifier` adapter in front of one Binius64 circuit build's split verifier
/// (shielded-pool-pq SPEC.md, Public inputs: Adapter). One deployment per circuit build.
/// @dev `proof` is the version byte, then the verifier's calldata: the statement words
/// (`abi.encodePacked(publicInputs)` under `Bytes32WordsV1`) at offset 0 and the proof body after
/// them, with no trailing byte.
contract BiniusVerifierAdapter is IUltraVerifier, IProofSystem {
    /// The proof system of this verifier, also the version byte of `proof` (SPEC.md,
    /// Versioned enums). The pool's `setPolicy` and `setUngatedWithdrawVerifier` check it.
    ProofSystem public constant PROOF_SYSTEM = ProofSystem.Binius64R10V1;

    /// The split `Verifier` (the contract that STATICCALLs `VerifierFE`) of this circuit build.
    address public immutable verifier;
    /// The code hash published for that verifier deployment.
    bytes32 public immutable verifierCodeHash;
    /// The circuit's public input count `n`.
    uint256 public immutable inputCount;

    error VerifierCodeHashMismatch();

    // The code length check below refuses the zero address, which has no code.
    // forge-lint: disable-next-line(missing-zero-check)
    constructor(address verifier_, bytes32 verifierCodeHash_, uint256 inputCount_) {
        // An account without code has the hash 0 or keccak256(""), and runs nothing.
        if (verifier_.code.length == 0 || verifier_.codehash != verifierCodeHash_) {
            revert VerifierCodeHashMismatch();
        }
        verifier = verifier_;
        verifierCodeHash = verifierCodeHash_;
        inputCount = inputCount_;
    }

    /// True iff all four SPEC.md rules hold; false otherwise, a verifier revert included.
    function verify(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool) {
        uint256 n = inputCount;
        // 1. The input count.
        if (publicInputs.length != n) return false;
        // 2. The length and the version byte.
        if (proof.length < 1 + 32 * n || uint8(proof[0]) != uint8(PROOF_SYSTEM)) return false;
        // 3. The statement words are the inputs, byte for byte.
        for (uint256 i; i < n; ++i) {
            if (bytes32(proof[1 + 32 * i:33 + 32 * i]) != publicInputs[i]) return false;
        }
        // 4. The verifier accepts with exactly one word, 1.
        (bool ok, bytes memory ret) = verifier.staticcall(proof[1:]);
        return ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1;
    }
}
