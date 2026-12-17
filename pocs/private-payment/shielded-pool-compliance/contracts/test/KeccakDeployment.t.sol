// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {ShieldedPool} from "../src/ShieldedPool.sol";
import {AttestationRegistry} from "../src/AttestationRegistry.sol";
import {HashScheme, SchemeHash} from "../src/HashScheme.sol";
import {PublicInputs, PublicInputEncoding} from "../src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "../src/DeploymentProfile.sol";
import {CompositeVerifier} from "../src/CompositeVerifier.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";
import {MockCompositeVerifier} from "../src/mocks/MockCompositeVerifier.sol";
import {MockUltraVerifier} from "../src/mocks/MockUltraVerifier.sol";

/// @notice A `KeccakPqspV1` / `Bytes32WordsV1` deployment (shielded-pool-pq SPEC):
///         typed-input canonicality, words at or above the BN254 modulus, the
///         insertion caps and the sentinel subjects. Root parity with the Rust trees
///         is `KeccakDeploymentParity`, driven by `tests/tree_parity.rs`.
contract KeccakDeploymentTest is Test {
    ShieldedPool public pool;
    AttestationRegistry public registry;
    MockERC20 public token;

    uint256 constant EPOCH_SECONDS = 86400;
    uint256 constant MAX_ATTESTATION_EPOCHS = 7;
    uint256 constant BN254_MODULUS = 21888242871839275222246405745257275088548364400416034343698204186575808495617;
    uint256 constant TWO_64 = 2 ** 64;
    uint256 constant TWO_160 = 2 ** 160;

    /// @dev `LeanIMTData.size` is the first word of the struct, which sits at
    ///      slot 1 in both contracts (`forge inspect ... storageLayout`).
    bytes32 constant TREE_SIZE_SLOT = bytes32(uint256(1));

    address public alice = address(0xA11CE);
    bytes public notes = hex"c0ffee";

    function setUp() public {
        vm.warp(1000 * EPOCH_SECONDS);

        token = new MockERC20("Test Token", "TT", 6);
        registry = new AttestationRegistry(
            EPOCH_SECONDS,
            MAX_ATTESTATION_EPOCHS,
            1,
            address(this),
            address(this),
            2,
            HashScheme.KeccakPqspV1,
            TreeCap.CircuitDepthV1
        );
        registry.addAttester(address(this));
        pool = new ShieldedPool(_params(HashScheme.KeccakPqspV1, PublicInputEncoding.Bytes32WordsV1));

        token.mint(alice, 1_000_000_000_000);
        vm.prank(alice);
        token.approve(address(pool), type(uint256).max);
    }

    function _params(HashScheme scheme, PublicInputEncoding encoding)
        internal
        returns (ShieldedPool.ConstructorParams memory)
    {
        return ShieldedPool.ConstructorParams({
            token: address(token),
            attestationRegistry: address(registry),
            initialVerifier: address(new MockCompositeVerifier(ProofSystem.Binius64R10V1)),
            initialPolicySourceHash: bytes32(type(uint256).max),
            ungatedWithdrawVerifier: address(new MockUltraVerifier(ProofSystem.Binius64R10V1)),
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
            hashScheme: scheme,
            publicInputEncoding: encoding,
            proofSystem: ProofSystem.Binius64R10V1,
            deploymentProfile: DeploymentProfile.Binius64KeccakV1
        });
    }

    function _expiresAt() internal view returns (uint64) {
        return uint64(((registry.currentEpoch() / MAX_ATTESTATION_EPOCHS) + 1) * MAX_ATTESTATION_EPOCHS * EPOCH_SECONDS);
    }

    /// @dev Every `Bytes32` input at or above the BN254 modulus.
    function _baseDeposit() internal view returns (ShieldedPool.DepositParams memory) {
        return ShieldedPool.DepositParams({
            proof: "",
            commitment: bytes32(type(uint256).max),
            token: uint256(uint160(address(token))),
            amount: 500,
            attestationRoot: registry.attestationRoot(),
            velocityNullifier: bytes32(BN254_MODULUS),
            complianceCommitmentOut: bytes32(type(uint256).max - 1),
            epoch: pool.currentEpoch(),
            epochSeconds: EPOCH_SECONDS,
            policySourceHash: pool.activePolicySourceHash(),
            commitmentRoot: pool.commitmentRoot(),
            attesterRevocationRoot: registry.attesterRevocationRoot(),
            minAcceptedGeneration: registry.minAcceptedGeneration(),
            payloadCommitment: keccak256(abi.encodePacked(SchemeHash.TAG_ENC_PAYLOAD, notes)),
            encryptedNotes: notes
        });
    }

    function _baseTransfer() internal view returns (ShieldedPool.TransferParams memory) {
        return ShieldedPool.TransferParams({
            proof: "",
            nullifier0: bytes32(uint256(1)),
            nullifier1: bytes32(uint256(2)),
            commitmentOut0: bytes32(uint256(3)),
            commitmentOut1: bytes32(uint256(4)),
            commitmentRoot: pool.commitmentRoot(),
            velocityNullifier: bytes32(uint256(5)),
            complianceCommitmentOut: bytes32(uint256(6)),
            epoch: pool.currentEpoch(),
            epochSeconds: EPOCH_SECONDS,
            policySourceHash: pool.activePolicySourceHash(),
            attestationRoot: registry.attestationRoot(),
            attesterRevocationRoot: registry.attesterRevocationRoot(),
            minAcceptedGeneration: registry.minAcceptedGeneration(),
            payloadCommitment: keccak256(abi.encodePacked(SchemeHash.TAG_ENC_PAYLOAD, notes)),
            encryptedNotes: notes
        });
    }

    function _baseWithdraw() internal view returns (ShieldedPool.WithdrawParams memory) {
        return ShieldedPool.WithdrawParams({
            proof: "",
            nullifier: bytes32(uint256(1)),
            token: uint256(uint160(address(token))),
            amount: 500,
            recipient: alice,
            commitmentRoot: pool.commitmentRoot(),
            velocityNullifier: bytes32(uint256(2)),
            complianceCommitmentOut: bytes32(uint256(3)),
            epoch: pool.currentEpoch(),
            epochSeconds: EPOCH_SECONDS,
            policySourceHash: pool.activePolicySourceHash(),
            attestationRoot: registry.attestationRoot(),
            attesterRevocationRoot: registry.attesterRevocationRoot(),
            minAcceptedGeneration: registry.minAcceptedGeneration(),
            payloadCommitment: keccak256(abi.encodePacked(SchemeHash.TAG_ENC_PAYLOAD, notes)),
            encryptedNotes: notes
        });
    }

    function _baseWithdrawBlocked() internal view returns (ShieldedPool.WithdrawBlockedParams memory) {
        return ShieldedPool.WithdrawBlockedParams({
            proof: "",
            nullifier: bytes32(type(uint256).max),
            token: uint256(uint160(address(token))),
            amount: 500,
            recipient: alice,
            commitmentRoot: pool.commitmentRoot()
        });
    }

    function _deposit(ShieldedPool.DepositParams memory p) internal {
        vm.prank(alice);
        pool.deposit(p);
    }

    // ========== Construction ==========

    /// @dev The `Binius64KeccakV1` codes, byte for byte.
    function testConstructorsRecordTheSchemes() public view {
        assertEq(uint8(pool.DEPLOYMENT_PROFILE()), 2);
        assertEq(uint8(pool.HASH_SCHEME()), 2);
        assertEq(uint8(pool.PUBLIC_INPUT_ENCODING()), 2);
        assertEq(uint8(pool.PROOF_SYSTEM()), 2);
        assertEq(uint8(pool.TREE_CAP()), 1);
        assertEq(uint8(registry.HASH_SCHEME()), 2);
        assertEq(uint8(registry.TREE_CAP()), 1);
    }

    function testConstructorsRejectTheInvalidCode() public {
        vm.expectRevert(SchemeHash.UnknownHashScheme.selector);
        new AttestationRegistry(
            EPOCH_SECONDS,
            MAX_ATTESTATION_EPOCHS,
            1,
            address(this),
            address(this),
            2,
            HashScheme.Invalid,
            TreeCap.CircuitDepthV1
        );

        ShieldedPool.ConstructorParams memory p = _params(HashScheme.Invalid, PublicInputEncoding.Bytes32WordsV1);
        vm.expectRevert(SchemeHash.UnknownHashScheme.selector);
        new ShieldedPool(p);

        p = _params(HashScheme.KeccakPqspV1, PublicInputEncoding.Invalid);
        vm.expectRevert(PublicInputs.UnknownPublicInputEncoding.selector);
        new ShieldedPool(p);

        p = _params(HashScheme.KeccakPqspV1, PublicInputEncoding.Bytes32WordsV1);
        p.deploymentProfile = DeploymentProfile.Invalid;
        vm.expectRevert(ShieldedPool.UnknownDeploymentProfile.selector);
        new ShieldedPool(p);

        vm.expectRevert(AttestationRegistry.UnknownTreeCap.selector);
        new AttestationRegistry(
            EPOCH_SECONDS,
            MAX_ATTESTATION_EPOCHS,
            1,
            address(this),
            address(this),
            2,
            HashScheme.KeccakPqspV1,
            TreeCap.Invalid
        );
    }

    function testPoolRejectsCodesThatDisagreeWithItsProfile() public {
        ShieldedPool.ConstructorParams memory p =
            _params(HashScheme.PoseidonBn254V1, PublicInputEncoding.Bytes32WordsV1);
        vm.expectRevert(ShieldedPool.ProfileMismatch.selector);
        new ShieldedPool(p);

        p = _params(HashScheme.KeccakPqspV1, PublicInputEncoding.Bn254FieldV1);
        vm.expectRevert(ShieldedPool.ProfileMismatch.selector);
        new ShieldedPool(p);

        p = _params(HashScheme.KeccakPqspV1, PublicInputEncoding.Bytes32WordsV1);
        p.proofSystem = ProofSystem.UltraHonkV1;
        vm.expectRevert(ShieldedPool.ProfileMismatch.selector);
        new ShieldedPool(p);

        p = _params(HashScheme.KeccakPqspV1, PublicInputEncoding.Bytes32WordsV1);
        p.deploymentProfile = DeploymentProfile.UltraHonkPoseidonV1;
        vm.expectRevert(ShieldedPool.ProfileMismatch.selector);
        new ShieldedPool(p);
    }

    function testPoolRejectsARegistryThatDisagreesWithItsProfile() public {
        ShieldedPool.ConstructorParams memory p = _params(HashScheme.KeccakPqspV1, PublicInputEncoding.Bytes32WordsV1);
        p.attestationRegistry = address(
            new AttestationRegistry(
                EPOCH_SECONDS,
                MAX_ATTESTATION_EPOCHS,
                1,
                address(this),
                address(this),
                2,
                HashScheme.PoseidonBn254V1,
                TreeCap.CircuitDepthV1
            )
        );
        vm.expectRevert(ShieldedPool.ProfileMismatch.selector);
        new ShieldedPool(p);
    }

    // ========== Verifier proof system ==========

    function _composite(ProofSystem proofSystem) internal returns (address) {
        address slot = address(new MockUltraVerifier(proofSystem));
        return address(new CompositeVerifier(slot, slot, slot, proofSystem));
    }

    function testSetPolicyRejectsAVerifierOfAnotherProofSystem() public {
        address honk = _composite(ProofSystem.UltraHonkV1);
        uint256 activation = pool.currentEpoch() + 3;
        vm.prank(address(0x71));
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        pool.setPolicy(honk, bytes32(uint256(1)), activation, "", bytes32(0));
    }

    function testSetPolicyAcceptsAVerifierOfItsProofSystem() public {
        address binius = _composite(ProofSystem.Binius64R10V1);
        uint256 activation = pool.currentEpoch() + 3;
        vm.prank(address(0x71));
        pool.setPolicy(binius, bytes32(uint256(1)), activation, "", bytes32(0));
        assertEq(pool.pendingVerifier(), binius);
    }

    function testSetUngatedWithdrawVerifierRejectsAVerifierOfAnotherProofSystem() public {
        address honk = _composite(ProofSystem.UltraHonkV1);
        vm.prank(address(0x71));
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        pool.setUngatedWithdrawVerifier(honk);
    }

    // ========== Bytes32WordsV1 canonicality ==========

    function testDepositAcceptsBytes32InputsAboveTheModulus() public {
        bytes32 rootBefore = pool.commitmentRoot();
        _deposit(_baseDeposit());
        assertTrue(pool.commitmentRoot() != rootBefore);
        assertTrue(pool.nullifiers(bytes32(BN254_MODULUS)));
    }

    function testDepositRejectsTokenWithHighBytes() public {
        ShieldedPool.DepositParams memory p = _baseDeposit();
        p.token += TWO_160;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        _deposit(p);
    }

    function testDepositRejectsU64InputsAtTwoTo64() public {
        ShieldedPool.DepositParams memory p = _baseDeposit();
        p.amount = TWO_64;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        _deposit(p);

        p = _baseDeposit();
        p.epoch += TWO_64;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        _deposit(p);

        p = _baseDeposit();
        p.epochSeconds += TWO_64;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        _deposit(p);

        p = _baseDeposit();
        p.minAcceptedGeneration += TWO_64;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        _deposit(p);
    }

    function testDepositAcceptsTheLargestU64Amount() public {
        token.mint(alice, type(uint64).max);
        ShieldedPool.DepositParams memory p = _baseDeposit();
        p.amount = type(uint64).max;
        _deposit(p);
    }

    /// @dev Under `Bn254FieldV1` the ungated `amount` is a field element, so
    ///      `2^64` passes canonicality there; under `Bytes32WordsV1` it is a `U64`.
    function testWithdrawBlockedRejectsU64AmountAndAddressToken() public {
        ShieldedPool.WithdrawBlockedParams memory p = _baseWithdrawBlocked();
        p.amount = TWO_64;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        pool.withdrawBlocked(p);

        p = _baseWithdrawBlocked();
        p.token += TWO_160;
        vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
        pool.withdrawBlocked(p);
    }

    // ========== Insertion caps ==========

    function testPoolRejectsADepositPastTwoTo32Leaves() public {
        vm.store(address(pool), TREE_SIZE_SLOT, bytes32(uint256(2 ** 32 - 1)));
        ShieldedPool.DepositParams memory p = _baseDeposit();
        vm.expectRevert(ShieldedPool.CommitmentTreeFull.selector);
        _deposit(p);
    }

    function testPoolAcceptsADepositThatFillsTwoTo32Leaves() public {
        vm.store(address(pool), TREE_SIZE_SLOT, bytes32(uint256(2 ** 32 - 2)));
        _deposit(_baseDeposit());
        assertEq(uint256(vm.load(address(pool), TREE_SIZE_SLOT)), 2 ** 32);
    }

    function testPoolRejectsATransferPastTwoTo32Leaves() public {
        vm.store(address(pool), TREE_SIZE_SLOT, bytes32(uint256(2 ** 32 - 2)));
        ShieldedPool.TransferParams memory p = _baseTransfer();
        vm.expectRevert(ShieldedPool.CommitmentTreeFull.selector);
        pool.transfer(p);
    }

    function testPoolAcceptsATransferThatFillsTwoTo32Leaves() public {
        vm.store(address(pool), TREE_SIZE_SLOT, bytes32(uint256(2 ** 32 - 3)));
        pool.transfer(_baseTransfer());
        assertEq(uint256(vm.load(address(pool), TREE_SIZE_SLOT)), 2 ** 32);
    }

    /// @dev The deposit funds the pool for the withdrawal.
    function testPoolRejectsAWithdrawPastTwoTo32Leaves() public {
        _deposit(_baseDeposit());
        vm.store(address(pool), TREE_SIZE_SLOT, bytes32(uint256(2 ** 32)));
        ShieldedPool.WithdrawParams memory p = _baseWithdraw();
        vm.expectRevert(ShieldedPool.CommitmentTreeFull.selector);
        pool.withdraw(p);
    }

    function testPoolAcceptsAWithdrawThatFillsTwoTo32Leaves() public {
        _deposit(_baseDeposit());
        vm.store(address(pool), TREE_SIZE_SLOT, bytes32(uint256(2 ** 32 - 1)));
        pool.withdraw(_baseWithdraw());
        assertEq(uint256(vm.load(address(pool), TREE_SIZE_SLOT)), 2 ** 32);
    }

    function testRegistryRejectsABatchPastTwoTo20Leaves() public {
        bytes32[] memory subjects = new bytes32[](2);
        subjects[0] = bytes32(uint256(1));
        subjects[1] = bytes32(uint256(2));
        vm.store(address(registry), TREE_SIZE_SLOT, bytes32(uint256(2 ** 20 - 1)));
        uint64 expiresAt = _expiresAt();

        vm.expectRevert(AttestationRegistry.AttestationTreeFull.selector);
        registry.addAttestations(subjects, expiresAt, 0);

        vm.store(address(registry), TREE_SIZE_SLOT, bytes32(uint256(2 ** 20 - 2)));
        registry.addAttestations(subjects, expiresAt, 0);
        assertEq(uint256(vm.load(address(registry), TREE_SIZE_SLOT)), 2 ** 20);
    }

    // ========== Registry ==========

    function testRegistryRejectsTheSentinelSubjects() public {
        bytes32[] memory subjects = new bytes32[](1);
        uint64 expiresAt = _expiresAt();

        subjects[0] = bytes32(TWO_160 + 4);
        vm.expectRevert(AttestationRegistry.SentinelSubject.selector);
        registry.addAttestations(subjects, expiresAt, 0);

        subjects[0] = bytes32(TWO_160 + 5);
        vm.expectRevert(AttestationRegistry.SentinelSubject.selector);
        registry.addAttestations(subjects, expiresAt, 0);
    }

    function testRegistryAcceptsASubjectAboveTheModulus() public {
        bytes32[] memory subjects = new bytes32[](1);
        subjects[0] = bytes32(type(uint256).max);
        bytes32 rootBefore = registry.attestationRoot();
        registry.addAttestations(subjects, _expiresAt(), 0);
        assertTrue(registry.attestationRoot() != rootBefore);
    }

    function testLe8ReversesTheBytes() public pure {
        assertEq(SchemeHash.le8(0x0102030405060708), bytes8(0x0807060504030201));
        assertEq(SchemeHash.le8(type(uint64).max), bytes8(type(uint64).max));
        assertEq(SchemeHash.le8(1), bytes8(0x0100000000000000));
    }
}
