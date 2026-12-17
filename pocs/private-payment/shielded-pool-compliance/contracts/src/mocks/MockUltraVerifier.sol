// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IUltraVerifier} from "../interfaces/IUltraVerifier.sol";
import {ProofSystem, IProofSystem} from "../DeploymentProfile.sol";

/// @title MockUltraVerifier
/// @notice Configurable stand-in for one circuit verifier of `PROOF_SYSTEM`.
///         Defaults to accepting.
contract MockUltraVerifier is IUltraVerifier, IProofSystem {
    ProofSystem public immutable PROOF_SYSTEM;
    bool public result = true;

    constructor(ProofSystem proofSystem) {
        PROOF_SYSTEM = proofSystem;
    }

    function setResult(bool newResult) external {
        result = newResult;
    }

    function verify(bytes calldata, bytes32[] calldata) external view override returns (bool) {
        return result;
    }
}
