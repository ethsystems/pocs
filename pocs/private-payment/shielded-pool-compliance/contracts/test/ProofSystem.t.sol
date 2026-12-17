// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {ShieldedPool} from "../src/ShieldedPool.sol";
import {AttestationRegistry} from "../src/AttestationRegistry.sol";
import {CompositeVerifier} from "../src/CompositeVerifier.sol";
import {HashScheme} from "../src/HashScheme.sol";
import {PublicInputEncoding} from "../src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "../src/DeploymentProfile.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";
import {HonkVerifier} from "../src/verifiers/DepositVerifier.sol";

/// @notice A verifier whose `PROOF_SYSTEM()` reverts or returns `answer` verbatim.
contract ProofSystemView {
    bool internal immutable REVERTS;
    bytes internal answer;

    constructor(bool reverts_, bytes memory answer_) {
        REVERTS = reverts_;
        answer = answer_;
    }

    function PROOF_SYSTEM() external view returns (ProofSystem) {
        if (REVERTS) revert();
        bytes memory a = answer;
        assembly {
            return(add(a, 32), mload(a))
        }
    }
}

/// @notice The `PROOF_SYSTEM()` check on every verifier the pool or a composite takes.
contract ProofSystemTest is Test {
    uint256 constant EPOCH_SECONDS = 86400;
    address constant OWNER = address(0x71);

    function setUp() public {
        vm.warp(1000 * EPOCH_SECONDS);
    }

    function _named(ProofSystem system) internal returns (address) {
        return address(new ProofSystemView(false, abi.encode(system)));
    }

    /// @dev Verifiers a Binius pool refuses: the view reverts, returns short data,
    ///      returns long data, names another system.
    function _refusedOnBinius() internal returns (address[4] memory v) {
        v[0] = address(new ProofSystemView(true, ""));
        v[1] = address(new ProofSystemView(false, hex"02"));
        v[2] = address(new ProofSystemView(false, abi.encode(ProofSystem.Binius64R10V1, uint256(0))));
        v[3] = _named(ProofSystem.UltraHonkV1);
    }

    function _params(DeploymentProfile profile, address initialVerifier, address ungatedVerifier)
        internal
        returns (ShieldedPool.ConstructorParams memory p)
    {
        bool binius = profile == DeploymentProfile.Binius64KeccakV1;
        HashScheme scheme = binius ? HashScheme.KeccakPqspV1 : HashScheme.PoseidonBn254V1;
        TreeCap treeCap = TreeCap.CircuitDepthV1;
        AttestationRegistry registry =
            new AttestationRegistry(EPOCH_SECONDS, 7, 1, address(this), address(this), 2, scheme, treeCap);
        p = ShieldedPool.ConstructorParams({
            token: address(new MockERC20("Test Token", "TT", 6)),
            attestationRegistry: address(registry),
            initialVerifier: initialVerifier,
            initialPolicySourceHash: bytes32(uint256(1)),
            ungatedWithdrawVerifier: ungatedVerifier,
            blockedFundsAccount: address(0x65),
            singleTxThreshold: 10_000_000_000,
            epochSeconds: EPOCH_SECONDS,
            timelockDelaySeconds: 172_800,
            maxPauseEpochs: 14,
            maxBlockedExitPauseEpochs: 7,
            pauseBudgetEpochs: 30,
            pauseWindowEpochs: 90,
            timelockController: OWNER,
            guardian: address(0x62),
            curator: address(0x63),
            committee: address(0x64),
            hashScheme: scheme,
            publicInputEncoding: binius ? PublicInputEncoding.Bytes32WordsV1 : PublicInputEncoding.Bn254FieldV1,
            proofSystem: binius ? ProofSystem.Binius64R10V1 : ProofSystem.UltraHonkV1,
            deploymentProfile: profile
        });
    }

    function _biniusPool() internal returns (ShieldedPool) {
        address b = _named(ProofSystem.Binius64R10V1);
        return new ShieldedPool(_params(DeploymentProfile.Binius64KeccakV1, b, b));
    }

    // ========== Binius64R10V1 pool: the view is required ==========

    function testBiniusSetPolicyRefusesAVerifierWithoutItsCode() public {
        ShieldedPool pool = _biniusPool();
        address[4] memory refused = _refusedOnBinius();
        uint256 activation = pool.currentEpoch() + 3;
        for (uint256 i = 0; i < refused.length; i++) {
            vm.prank(OWNER);
            vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
            pool.setPolicy(refused[i], bytes32(uint256(2)), activation, "", bytes32(0));
        }
    }

    function testBiniusSetUngatedWithdrawVerifierRefusesAVerifierWithoutItsCode() public {
        ShieldedPool pool = _biniusPool();
        address[4] memory refused = _refusedOnBinius();
        for (uint256 i = 0; i < refused.length; i++) {
            vm.prank(OWNER);
            vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
            pool.setUngatedWithdrawVerifier(refused[i]);
        }
    }

    function testBiniusConstructorRefusesAnInitialVerifierWithoutItsCode() public {
        address good = _named(ProofSystem.Binius64R10V1);
        address[4] memory refused = _refusedOnBinius();
        for (uint256 i = 0; i < refused.length; i++) {
            ShieldedPool.ConstructorParams memory p = _params(DeploymentProfile.Binius64KeccakV1, refused[i], good);
            vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
            new ShieldedPool(p);
        }
    }

    function testBiniusConstructorRefusesAnUngatedVerifierWithoutItsCode() public {
        address good = _named(ProofSystem.Binius64R10V1);
        address[4] memory refused = _refusedOnBinius();
        for (uint256 i = 0; i < refused.length; i++) {
            ShieldedPool.ConstructorParams memory p = _params(DeploymentProfile.Binius64KeccakV1, good, refused[i]);
            vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
            new ShieldedPool(p);
        }
    }

    function testBiniusAcceptsAVerifierNamingItsCode() public {
        ShieldedPool pool = _biniusPool();
        address b = _named(ProofSystem.Binius64R10V1);
        uint256 activation = pool.currentEpoch() + 3;
        vm.startPrank(OWNER);
        pool.setPolicy(b, bytes32(uint256(2)), activation, "", bytes32(0));
        pool.setUngatedWithdrawVerifier(b);
        vm.stopPrank();
        assertEq(pool.pendingVerifier(), b);
        assertEq(pool.ungatedWithdrawVerifier(), b);
    }

    // ========== UltraHonkV1 pool: a verifier without the view is tolerated ==========

    /// @dev The `bb`-generated verifiers lack the view, and so do views that revert or
    ///      return other than 32 bytes.
    function testUltraHonkToleratesVerifiersWithoutTheView() public {
        address bb = address(new HonkVerifier());
        address composite = address(new CompositeVerifier(bb, bb, bb, ProofSystem.UltraHonkV1));
        ShieldedPool pool = new ShieldedPool(_params(DeploymentProfile.UltraHonkPoseidonV1, composite, bb));

        address[4] memory tolerated = [
            bb,
            address(new ProofSystemView(true, "")),
            address(new ProofSystemView(false, hex"01")),
            address(new ProofSystemView(false, abi.encode(ProofSystem.UltraHonkV1, uint256(0))))
        ];
        uint256 activation = pool.currentEpoch() + 3;
        vm.startPrank(OWNER);
        for (uint256 i = 0; i < tolerated.length; i++) {
            pool.setPolicy(tolerated[i], bytes32(uint256(2)), activation, "", bytes32(0));
            pool.setUngatedWithdrawVerifier(tolerated[i]);
        }
        vm.stopPrank();
    }

    function testUltraHonkRefusesAVerifierNamingAnotherSystem() public {
        address bb = address(new HonkVerifier());
        address binius = _named(ProofSystem.Binius64R10V1);
        ShieldedPool pool = new ShieldedPool(_params(DeploymentProfile.UltraHonkPoseidonV1, bb, bb));
        uint256 activation = pool.currentEpoch() + 3;
        vm.startPrank(OWNER);
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        pool.setPolicy(binius, bytes32(uint256(2)), activation, "", bytes32(0));
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        pool.setUngatedWithdrawVerifier(binius);
        vm.stopPrank();
    }

    function testUltraHonkConstructorRefusesVerifiersNamingAnotherSystem() public {
        address bb = address(new HonkVerifier());
        address binius = _named(ProofSystem.Binius64R10V1);
        ShieldedPool.ConstructorParams memory p = _params(DeploymentProfile.UltraHonkPoseidonV1, binius, bb);
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        new ShieldedPool(p);
        p = _params(DeploymentProfile.UltraHonkPoseidonV1, bb, binius);
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        new ShieldedPool(p);
    }

    /// @dev A call to an account without code succeeds and returns no data, which the
    ///      `UltraHonkV1` tolerance for a missing view would otherwise accept.
    function testUltraHonkConstructorRefusesVerifiersWithoutCode() public {
        address bb = address(new HonkVerifier());
        address eoa = address(0xE0A);
        ShieldedPool.ConstructorParams memory p = _params(DeploymentProfile.UltraHonkPoseidonV1, eoa, bb);
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        new ShieldedPool(p);
        p = _params(DeploymentProfile.UltraHonkPoseidonV1, bb, eoa);
        vm.expectRevert(ShieldedPool.WrongProofSystem.selector);
        new ShieldedPool(p);
        vm.expectRevert(CompositeVerifier.WrongProofSystem.selector);
        new CompositeVerifier(eoa, bb, bb, ProofSystem.UltraHonkV1);
    }

    // ========== CompositeVerifier slots ==========

    function testCompositeRefusesBbSlotsUnderBinius() public {
        address bb = address(new HonkVerifier());
        vm.expectRevert(CompositeVerifier.WrongProofSystem.selector);
        new CompositeVerifier(bb, bb, bb, ProofSystem.Binius64R10V1);
    }

    function testCompositeRefusesTheInvalidProofSystem() public {
        address honk = _named(ProofSystem.UltraHonkV1);
        vm.expectRevert(CompositeVerifier.UnknownProofSystem.selector);
        new CompositeVerifier(honk, honk, honk, ProofSystem.Invalid);
    }

    function testCompositeRefusesMixedSlots() public {
        address honk = _named(ProofSystem.UltraHonkV1);
        address binius = _named(ProofSystem.Binius64R10V1);
        vm.expectRevert(CompositeVerifier.WrongProofSystem.selector);
        new CompositeVerifier(binius, binius, honk, ProofSystem.Binius64R10V1);
        vm.expectRevert(CompositeVerifier.WrongProofSystem.selector);
        new CompositeVerifier(honk, binius, honk, ProofSystem.UltraHonkV1);
    }

    function testCompositeAcceptsSlotsOfItsSystem() public {
        address bb = address(new HonkVerifier());
        address honk = _named(ProofSystem.UltraHonkV1);
        address binius = _named(ProofSystem.Binius64R10V1);
        new CompositeVerifier(bb, honk, bb, ProofSystem.UltraHonkV1);
        new CompositeVerifier(binius, binius, binius, ProofSystem.Binius64R10V1);
    }
}
