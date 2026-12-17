// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {DeploymentProfile} from "spc/src/DeploymentProfile.sol";
import {ShieldedPool} from "spc/src/ShieldedPool.sol";
import {LeafCannotBeZero, LeafAlreadyExists} from "spc/src/LeanIMT.sol";
import {SchemeProfile} from "spc/test/SchemeProfile.sol";
import {AttestationRegistryTest} from "spc/test/AttestationRegistry.t.sol";
import {AttesterRevocationTreeTest} from "spc/test/AttesterRevocationTree.t.sol";
import {BlockedFundsTest} from "spc/test/BlockedFunds.t.sol";
import {GovernanceTest} from "spc/test/Governance.t.sol";
import {KeccakDeploymentTest} from "spc/test/KeccakDeployment.t.sol";
import {PauseTest} from "spc/test/Pause.t.sol";
import {ReentrancyTest} from "spc/test/Reentrancy.t.sol";
import {ShieldedPoolTest} from "spc/test/ShieldedPool.t.sol";

/// @notice SPC's suites, rerun on the contracts SPC and this PoC share, under this PoC's
///         profile. Each suite's expected values come from `SchemeProfile`, so a suite here
///         is its SPC twin with the profile switched.
abstract contract KeccakProfile is SchemeProfile {
    constructor() {
        _useProfile(DeploymentProfile.Binius64KeccakV1);
    }
}

contract ShieldedPoolKeccakTest is ShieldedPoolTest, KeccakProfile {}

contract BlockedFundsKeccakTest is BlockedFundsTest, KeccakProfile {}

contract GovernanceKeccakTest is GovernanceTest, KeccakProfile {}

contract PauseKeccakTest is PauseTest, KeccakProfile {}

contract ReentrancyKeccakTest is ReentrancyTest, KeccakProfile {}

contract AttestationRegistryKeccakTest is AttestationRegistryTest, KeccakProfile {}

contract AttesterRevocationTreeKeccakTest is AttesterRevocationTreeTest, KeccakProfile {}

/// @notice Already a `KeccakPqspV1` / `Bytes32WordsV1` suite in SPC: the typed-input widths,
///         the insertion caps and the sentinel subjects. Added here, SPEC.md Trees under
///         Keccak: the empty root stays out of both root rings, and a zero or duplicate leaf is
///         rejected. A Keccak attestation leaf is a hash output, so the registry's zero-leaf
///         rejection has no reachable input; its duplicate rejection is tested.
contract KeccakDeploymentPqTest is KeccakDeploymentTest {
    function testEmptyCommitmentRootIsKnownOnlyWhileTheTreeIsEmpty() public {
        assertEq(pool.commitmentRoot(), bytes32(0));
        assertTrue(pool.isKnownRoot(bytes32(0)), "the empty tree's root");
        _deposit(_baseDeposit());

        assertFalse(pool.isKnownRoot(bytes32(0)), "the empty root after an insert");
        assertEq(pool.historicalRootIndex(), 1, "one root recorded");
        assertEq(pool.historicalRoots(0), pool.commitmentRoot(), "and it is the current root");

        ShieldedPool.DepositParams memory p = _baseDeposit();
        p.commitment = bytes32(uint256(7));
        p.velocityNullifier = bytes32(uint256(8));
        p.complianceCommitmentOut = bytes32(uint256(9));
        p.commitmentRoot = bytes32(0);
        vm.expectRevert(ShieldedPool.UnknownRoot.selector);
        _deposit(p);
    }

    function testEmptyAttestationRootIsKnownOnlyWhileTheTreeIsEmpty() public {
        assertEq(registry.attestationRoot(), bytes32(0));
        assertTrue(registry.isKnownAttestationRoot(bytes32(0)), "the empty tree's root");
        bytes32[] memory subjects = new bytes32[](1);
        subjects[0] = bytes32(uint256(1));
        registry.addAttestations(subjects, _expiresAt(), 0);

        assertFalse(registry.isKnownAttestationRoot(bytes32(0)), "the empty root after an insert");
        assertEq(registry.historicalAttestationRootIndex(), 0, "the empty root was not recorded");
    }

    function testPoolRejectsAZeroLeaf() public {
        ShieldedPool.DepositParams memory p = _baseDeposit();
        p.commitment = bytes32(0);
        vm.expectRevert(LeafCannotBeZero.selector);
        _deposit(p);

        p = _baseDeposit();
        p.complianceCommitmentOut = bytes32(0);
        vm.expectRevert(LeafCannotBeZero.selector);
        _deposit(p);
    }

    function testPoolRejectsADuplicateLeaf() public {
        ShieldedPool.DepositParams memory p = _baseDeposit();
        p.complianceCommitmentOut = p.commitment;
        vm.expectRevert(LeafAlreadyExists.selector);
        _deposit(p);

        _deposit(_baseDeposit());
        p = _baseDeposit();
        p.velocityNullifier = bytes32(uint256(8));
        p.complianceCommitmentOut = bytes32(uint256(9));
        vm.expectRevert(LeafAlreadyExists.selector);
        _deposit(p);
    }

    /// @dev One subject twice in a batch gives one leaf twice.
    function testRegistryRejectsADuplicateLeaf() public {
        bytes32[] memory subjects = new bytes32[](2);
        subjects[0] = bytes32(uint256(1));
        subjects[1] = bytes32(uint256(1));
        uint64 expiresAt = _expiresAt();
        vm.expectRevert(LeafAlreadyExists.selector);
        registry.addAttestations(subjects, expiresAt, 0);
    }
}
