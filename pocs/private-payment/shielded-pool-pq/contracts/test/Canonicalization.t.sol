// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {ShieldedPool} from "spc/src/ShieldedPool.sol";
import {AttestationRegistry} from "spc/src/AttestationRegistry.sol";
import {HashScheme} from "spc/src/HashScheme.sol";
import {PublicInputs, PublicInputEncoding} from "spc/src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "spc/src/DeploymentProfile.sol";
import {MockERC20} from "spc/src/mocks/MockERC20.sol";
import {MockCompositeVerifier} from "spc/src/mocks/MockCompositeVerifier.sol";
import {MockUltraVerifier} from "spc/src/mocks/MockUltraVerifier.sol";

/// @notice SPEC.md Canonicalization, the no-modulus meaning: on all four entry points the pool
///         never rejects a `Bytes32` input for its value, and rejects with `NonCanonicalInput` an
///         `Address` input with a nonzero byte in `P[0..12]` and a `U64` input with one in
///         `P[0..24]`, before any other check and before the adapter. Every call here has a
///         verifier that rejects, so `InvalidProof` shows that a call passed every check before
///         the verifier, and `NonCanonicalInput` that the width check ran first. `recipient` is an
///         ABI `address`, so the decoder already rejects its high bytes.
/// @dev The deposit's `Bytes32` side is `KeccakDeploymentPqTest`.
contract CanonicalizationTest is Test {
    ShieldedPool public pool;
    AttestationRegistry public registry;
    MockERC20 public token;
    MockCompositeVerifier public verifier;
    MockUltraVerifier public ungatedVerifier;

    uint256 constant EPOCH_SECONDS = 86400;
    uint256 constant BN254_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    /// @dev The lowest bit of `P[0]`, the top byte.
    uint256 constant TOP_BYTE = 1 << 248;
    /// @dev The lowest bit of `P[11]`, the last byte an `Address` must keep zero.
    uint256 constant ADDRESS_LAST_ZERO_BYTE = 1 << 160;
    /// @dev The lowest bit of `P[23]`, the last byte a `U64` must keep zero.
    uint256 constant U64_LAST_ZERO_BYTE = 1 << 64;
    bytes32 constant TAG_ENC_PAYLOAD = "pqsp/v1/enc-payload";

    address public alice = address(0xA11CE);
    bytes public notes = hex"c0ffee";

    function setUp() public {
        vm.warp(1000 * EPOCH_SECONDS);
        token = new MockERC20("Test Token", "TT", 6);
        registry = new AttestationRegistry(
            EPOCH_SECONDS, 7, 1, address(this), address(this), 2, HashScheme.KeccakPqspV1, TreeCap.CircuitDepthV1
        );
        verifier = new MockCompositeVerifier(ProofSystem.Binius64R10V1);
        ungatedVerifier = new MockUltraVerifier(ProofSystem.Binius64R10V1);
        verifier.setDepositResult(false);
        verifier.setTransferResult(false);
        verifier.setWithdrawResult(false);
        ungatedVerifier.setResult(false);
        pool = new ShieldedPool(
            ShieldedPool.ConstructorParams({
                token: address(token),
                attestationRegistry: address(registry),
                initialVerifier: address(verifier),
                initialPolicySourceHash: bytes32(type(uint256).max),
                ungatedWithdrawVerifier: address(ungatedVerifier),
                blockedFundsAccount: address(0x65),
                singleTxThreshold: 10_000_000_000,
                epochSeconds: EPOCH_SECONDS,
                timelockDelaySeconds: 172_800,
                maxPauseEpochs: 14,
                maxBlockedExitPauseEpochs: 7,
                pauseBudgetEpochs: 30,
                pauseWindowEpochs: 90,
                timelockController: address(0x71),
                guardian: address(0x62),
                curator: address(0x63),
                committee: address(0x64),
                hashScheme: HashScheme.KeccakPqspV1,
                publicInputEncoding: PublicInputEncoding.Bytes32WordsV1,
                proofSystem: ProofSystem.Binius64R10V1,
                deploymentProfile: DeploymentProfile.Binius64KeccakV1
            })
        );
        token.mint(alice, 1_000_000_000_000);
        vm.prank(alice);
        token.approve(address(pool), type(uint256).max);
    }

    function _payload() internal view returns (bytes32) {
        return keccak256(abi.encodePacked(TAG_ENC_PAYLOAD, notes));
    }

    function _deposit() internal view returns (ShieldedPool.DepositParams memory) {
        return ShieldedPool.DepositParams({
            proof: "",
            commitment: bytes32(uint256(1)),
            token: uint256(uint160(address(token))),
            amount: 500,
            attestationRoot: registry.attestationRoot(),
            velocityNullifier: bytes32(uint256(2)),
            complianceCommitmentOut: bytes32(uint256(3)),
            epoch: pool.currentEpoch(),
            epochSeconds: EPOCH_SECONDS,
            policySourceHash: pool.activePolicySourceHash(),
            commitmentRoot: pool.commitmentRoot(),
            attesterRevocationRoot: registry.attesterRevocationRoot(),
            minAcceptedGeneration: registry.minAcceptedGeneration(),
            payloadCommitment: _payload(),
            encryptedNotes: notes
        });
    }

    /// @dev Every free `Bytes32` input at or above the BN254 modulus.
    function _transfer() internal view returns (ShieldedPool.TransferParams memory) {
        return ShieldedPool.TransferParams({
            proof: "",
            nullifier0: bytes32(type(uint256).max),
            nullifier1: bytes32(BN254_MODULUS),
            commitmentOut0: bytes32(type(uint256).max - 1),
            commitmentOut1: bytes32(BN254_MODULUS + 1),
            commitmentRoot: pool.commitmentRoot(),
            velocityNullifier: bytes32(type(uint256).max - 2),
            complianceCommitmentOut: bytes32(type(uint256).max - 3),
            epoch: pool.currentEpoch(),
            epochSeconds: EPOCH_SECONDS,
            policySourceHash: pool.activePolicySourceHash(),
            attestationRoot: registry.attestationRoot(),
            attesterRevocationRoot: registry.attesterRevocationRoot(),
            minAcceptedGeneration: registry.minAcceptedGeneration(),
            payloadCommitment: _payload(),
            encryptedNotes: notes
        });
    }

    function _withdraw() internal view returns (ShieldedPool.WithdrawParams memory) {
        return ShieldedPool.WithdrawParams({
            proof: "",
            nullifier: bytes32(type(uint256).max),
            token: uint256(uint160(address(token))),
            amount: 500,
            recipient: alice,
            commitmentRoot: pool.commitmentRoot(),
            velocityNullifier: bytes32(BN254_MODULUS),
            complianceCommitmentOut: bytes32(type(uint256).max - 1),
            epoch: pool.currentEpoch(),
            epochSeconds: EPOCH_SECONDS,
            policySourceHash: pool.activePolicySourceHash(),
            attestationRoot: registry.attestationRoot(),
            attesterRevocationRoot: registry.attesterRevocationRoot(),
            minAcceptedGeneration: registry.minAcceptedGeneration(),
            payloadCommitment: _payload(),
            encryptedNotes: notes
        });
    }

    function _withdrawBlocked() internal view returns (ShieldedPool.WithdrawBlockedParams memory) {
        return ShieldedPool.WithdrawBlockedParams({
            proof: "",
            nullifier: bytes32(type(uint256).max),
            token: uint256(uint160(address(token))),
            amount: 500,
            recipient: alice,
            commitmentRoot: pool.commitmentRoot()
        });
    }

    function _expectNonCanonical() internal {
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
    }

    // ========== Bytes32 inputs are not checked for their value ==========

    function testTransferReachesTheVerifierWithBytes32AboveTheModulus() public {
        ShieldedPool.TransferParams memory p = _transfer();
        vm.expectRevert(ShieldedPool.InvalidProof.selector);
        pool.transfer(p);
    }

    function testWithdrawReachesTheVerifierWithBytes32AboveTheModulus() public {
        ShieldedPool.WithdrawParams memory p = _withdraw();
        vm.expectRevert(ShieldedPool.InvalidProof.selector);
        pool.withdraw(p);
    }

    function testWithdrawBlockedReachesTheVerifierWithBytes32AboveTheModulus() public {
        ShieldedPool.WithdrawBlockedParams memory p = _withdrawBlocked();
        vm.expectRevert(ShieldedPool.InvalidProof.selector);
        pool.withdrawBlocked(p);
    }

    // ========== Address and U64 widths, both ends of the zero bytes ==========

    function testDepositRejectsWideInputs() public {
        uint256[2] memory addressBits = [TOP_BYTE, ADDRESS_LAST_ZERO_BYTE];
        uint256[2] memory u64Bits = [TOP_BYTE, U64_LAST_ZERO_BYTE];
        for (uint256 i = 0; i < 2; i++) {
            ShieldedPool.DepositParams memory p = _deposit();
            p.token |= addressBits[i];
            _expectNonCanonical();
            pool.deposit(p);
            for (uint256 field = 0; field < 4; field++) {
                p = _deposit();
                if (field == 0) p.amount |= u64Bits[i];
                if (field == 1) p.epoch |= u64Bits[i];
                if (field == 2) p.epochSeconds |= u64Bits[i];
                if (field == 3) p.minAcceptedGeneration |= u64Bits[i];
                _expectNonCanonical();
                pool.deposit(p);
            }
        }
    }

    function testTransferRejectsWideInputs() public {
        uint256[2] memory u64Bits = [TOP_BYTE, U64_LAST_ZERO_BYTE];
        for (uint256 i = 0; i < 2; i++) {
            for (uint256 field = 0; field < 3; field++) {
                ShieldedPool.TransferParams memory p = _transfer();
                if (field == 0) p.epoch |= u64Bits[i];
                if (field == 1) p.epochSeconds |= u64Bits[i];
                if (field == 2) p.minAcceptedGeneration |= u64Bits[i];
                _expectNonCanonical();
                pool.transfer(p);
            }
        }
    }

    function testWithdrawRejectsWideInputs() public {
        uint256[2] memory addressBits = [TOP_BYTE, ADDRESS_LAST_ZERO_BYTE];
        uint256[2] memory u64Bits = [TOP_BYTE, U64_LAST_ZERO_BYTE];
        for (uint256 i = 0; i < 2; i++) {
            ShieldedPool.WithdrawParams memory p = _withdraw();
            p.token |= addressBits[i];
            _expectNonCanonical();
            pool.withdraw(p);
            for (uint256 field = 0; field < 4; field++) {
                p = _withdraw();
                if (field == 0) p.amount |= u64Bits[i];
                if (field == 1) p.epoch |= u64Bits[i];
                if (field == 2) p.epochSeconds |= u64Bits[i];
                if (field == 3) p.minAcceptedGeneration |= u64Bits[i];
                _expectNonCanonical();
                pool.withdraw(p);
            }
        }
    }

    function testWithdrawBlockedRejectsWideInputs() public {
        uint256[2] memory addressBits = [TOP_BYTE, ADDRESS_LAST_ZERO_BYTE];
        uint256[2] memory u64Bits = [TOP_BYTE, U64_LAST_ZERO_BYTE];
        for (uint256 i = 0; i < 2; i++) {
            ShieldedPool.WithdrawBlockedParams memory p = _withdrawBlocked();
            p.token |= addressBits[i];
            _expectNonCanonical();
            pool.withdrawBlocked(p);
            p = _withdrawBlocked();
            p.amount |= u64Bits[i];
            _expectNonCanonical();
            pool.withdrawBlocked(p);
        }
    }

    // ========== The pause check runs first ==========

    /// @dev A paused pool reverts with `ContractPaused` on wide inputs: the width check comes
    ///      after the pause check, on all four entry points.
    function testPausedPoolRevertsWithThePauseErrorOnWideInputs() public {
        uint256 epoch = pool.currentEpoch();
        vm.startPrank(address(0x62));
        pool.pause(epoch + 5, false);
        pool.pause(epoch + 3, true);
        vm.stopPrank();

        ShieldedPool.DepositParams memory d = _deposit();
        d.token |= TOP_BYTE;
        vm.expectRevert(ShieldedPool.ContractPaused.selector);
        pool.deposit(d);

        ShieldedPool.TransferParams memory t = _transfer();
        t.epoch |= TOP_BYTE;
        vm.expectRevert(ShieldedPool.ContractPaused.selector);
        pool.transfer(t);

        ShieldedPool.WithdrawParams memory w = _withdraw();
        w.token |= TOP_BYTE;
        vm.expectRevert(ShieldedPool.ContractPaused.selector);
        pool.withdraw(w);

        ShieldedPool.WithdrawBlockedParams memory b = _withdrawBlocked();
        b.token |= TOP_BYTE;
        vm.expectRevert(ShieldedPool.ContractPaused.selector);
        pool.withdrawBlocked(b);
    }

    /// @dev The largest values that fit: `2^160 - 1` and `2^64 - 1` pass the width check. The
    ///      widest recipient and amount reach the verifier; the widest token reaches the token
    ///      check, after the width check.
    function testWithdrawReachesTheVerifierWithTheWidestValues() public {
        token.mint(address(pool), type(uint64).max);
        ShieldedPool.WithdrawParams memory p = _withdraw();
        p.amount = type(uint64).max;
        p.recipient = address(type(uint160).max);
        vm.expectRevert(ShieldedPool.InvalidProof.selector);
        pool.withdraw(p);

        p.token = type(uint160).max;
        vm.expectRevert(ShieldedPool.WrongToken.selector);
        pool.withdraw(p);
    }
}
