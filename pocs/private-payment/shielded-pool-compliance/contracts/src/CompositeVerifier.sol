// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IVerifier} from "./interfaces/IVerifier.sol";
import {IUltraVerifier} from "./interfaces/IUltraVerifier.sol";
import {ProofSystem, IProofSystem, servesProofSystem} from "./DeploymentProfile.sol";

/// @title CompositeVerifier
/// @notice Routes the three gated-circuit verification calls to their own
///         `bb`-generated verifiers. One `CompositeVerifier` deployment is one
///         policy version: its three slots are immutable, so a policy change
///         is a new deployment routed through `ShieldedPool.setPolicy`.
/// @dev The ungated withdraw verifier is deliberately absent. It lives in
///      `ShieldedPool.ungatedWithdrawVerifier`, timelocked in its own slot
///      outside this composite.
contract CompositeVerifier is IVerifier, IProofSystem {
    /// @notice The proof system of the three slots. The constructor refuses a slot that
    ///         does not serve it, and `ShieldedPool.setPolicy` a composite whose system is not
    ///         the pool's.
    ProofSystem public immutable PROOF_SYSTEM;
    IUltraVerifier public immutable DEPOSIT_VERIFIER;
    IUltraVerifier public immutable TRANSFER_VERIFIER;
    IUltraVerifier public immutable WITHDRAW_VERIFIER;

    error ZeroAddress();
    error UnknownProofSystem();
    error WrongProofSystem();

    constructor(
        address depositVerifier_,
        address transferVerifier_,
        address withdrawVerifier_,
        ProofSystem proofSystem_
    ) {
        if (depositVerifier_ == address(0) || transferVerifier_ == address(0) || withdrawVerifier_ == address(0)) {
            revert ZeroAddress();
        }
        if (proofSystem_ == ProofSystem.Invalid) revert UnknownProofSystem();
        if (
            !servesProofSystem(depositVerifier_, proofSystem_) || !servesProofSystem(transferVerifier_, proofSystem_)
                || !servesProofSystem(withdrawVerifier_, proofSystem_)
        ) revert WrongProofSystem();
        PROOF_SYSTEM = proofSystem_;
        DEPOSIT_VERIFIER = IUltraVerifier(depositVerifier_);
        TRANSFER_VERIFIER = IUltraVerifier(transferVerifier_);
        WITHDRAW_VERIFIER = IUltraVerifier(withdrawVerifier_);
    }

    function verifyDeposit(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool) {
        return DEPOSIT_VERIFIER.verify(proof, publicInputs);
    }

    function verifyTransfer(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool) {
        return TRANSFER_VERIFIER.verify(proof, publicInputs);
    }

    function verifyWithdraw(bytes calldata proof, bytes32[] calldata publicInputs) external view returns (bool) {
        return WITHDRAW_VERIFIER.verify(proof, publicInputs);
    }
}
