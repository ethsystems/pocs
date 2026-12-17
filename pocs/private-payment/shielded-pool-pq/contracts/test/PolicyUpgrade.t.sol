// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {AttestationRegistry} from "spc/src/AttestationRegistry.sol";
import {CompositeVerifier} from "spc/src/CompositeVerifier.sol";
import {HashScheme} from "spc/src/HashScheme.sol";
import {
    PublicInputEncoding,
    DepositPublicInputs,
    TransferPublicInputs,
    WithdrawPublicInputs
} from "spc/src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "spc/src/DeploymentProfile.sol";
import {ShieldedPool} from "spc/src/ShieldedPool.sol";
import {MockERC20} from "spc/src/mocks/MockERC20.sol";
import {MockUltraVerifier} from "spc/src/mocks/MockUltraVerifier.sol";
import {BiniusDeployer} from "../script/BiniusDeployer.sol";

/// @title PolicyUpgradeTest
/// @notice A policy upgrade on the real verifiers. The pool starts on the policy v1 composite of
///         the committed builds, governance queues the policy v2 composite with `setPolicy`, and
///         after activation the verifier the pool calls refuses every committed v1 proof and
///         accepts every committed v2 proof. Before activation it is the other way round.
/// @dev Checked at the verifier `effectivePolicy` names, not through `transfer`: the committed
///      proofs are KAT proofs whose statements hold a KAT tree's roots and a placeholder payload
///      commitment, so the pool would revert (`UnknownRoot`, `PayloadMismatch`) before calling
///      the verifier. The pool's own `WrongPolicySourceHash` check runs before the verifier too,
///      so this test is about the verifier the upgrade swaps in.
contract PolicyUpgradeTest is Test, BiniusDeployer {
    uint256 constant EPOCH_SECONDS = 86_400;
    uint256 constant TIMELOCK_DELAY_SECONDS = 172_800;
    /// @dev The public-input index of `policy_source_hash` (SPEC.md Public inputs): 9 in
    ///      transfer and gated withdraw, 8 in deposit.
    uint256 constant POLICY_WORD = 9;
    uint256 constant DEPOSIT_POLICY_WORD = 8;

    address constant TIMELOCK = address(0x71);

    ShieldedPool internal pool;
    CompositeVerifier internal v1;
    CompositeVerifier internal v2;

    enum Kind {
        Deposit,
        Transfer,
        Withdraw
    }

    function setUp() public {
        vm.warp(1000 * EPOCH_SECONDS);
        // Six split verifiers are about 30M gas to create, over the per-call test limit.
        vm.pauseGasMetering();
        v1 = _composite("");
        v2 = _composite("-v2");
        vm.resumeGasMetering();

        MockERC20 token = new MockERC20("Mock USDC", "mUSDC", 6);
        AttestationRegistry registry = new AttestationRegistry(
            EPOCH_SECONDS, 7, 1, address(this), address(this), 2, HashScheme.KeccakPqspV1, TreeCap.CircuitDepthV1
        );
        pool = new ShieldedPool(
            ShieldedPool.ConstructorParams({
                token: address(token),
                attestationRegistry: address(registry),
                initialVerifier: address(v1),
                initialPolicySourceHash: _policySourceHash(""),
                ungatedWithdrawVerifier: address(new MockUltraVerifier(ProofSystem.Binius64R10V1)),
                blockedFundsAccount: address(0x65),
                singleTxThreshold: 10_000_000_000,
                epochSeconds: EPOCH_SECONDS,
                timelockDelaySeconds: TIMELOCK_DELAY_SECONDS,
                maxPauseEpochs: 14,
                maxBlockedExitPauseEpochs: 7,
                pauseBudgetEpochs: 30,
                pauseWindowEpochs: 90,
                timelockController: TIMELOCK,
                guardian: address(0x62),
                curator: address(0x63),
                committee: address(0x64),
                hashScheme: HashScheme.KeccakPqspV1,
                publicInputEncoding: PublicInputEncoding.Bytes32WordsV1,
                proofSystem: ProofSystem.Binius64R10V1,
                deploymentProfile: DeploymentProfile.Binius64KeccakV1
            })
        );
    }

    // One test per circuit and side of the activation: each verify call is about 5M gas, and a
    // test call is capped at 30M.

    function testBeforeActivationDepositAcceptsV1AndRefusesV2() public {
        _beforeActivation(Kind.Deposit);
    }

    function testBeforeActivationTransferAcceptsV1AndRefusesV2() public {
        _beforeActivation(Kind.Transfer);
    }

    function testBeforeActivationWithdrawAcceptsV1AndRefusesV2() public {
        _beforeActivation(Kind.Withdraw);
    }

    function testAfterActivationDepositAcceptsV2AndRefusesV1() public {
        _afterActivation(Kind.Deposit);
    }

    function testAfterActivationTransferAcceptsV2AndRefusesV1() public {
        _afterActivation(Kind.Transfer);
    }

    function testAfterActivationWithdrawAcceptsV2AndRefusesV1() public {
        _afterActivation(Kind.Withdraw);
    }

    /// @dev v2 is queued but not active: the pool still calls v1.
    function _beforeActivation(Kind kind) internal {
        _schedule();
        (address verifier, bytes32 sourceHash) = pool.effectivePolicy();
        assertEq(verifier, address(v1), "v1 is still effective");
        assertEq(sourceHash, _policySourceHash(""));
        _assertAccepts(CompositeVerifier(verifier), kind, "", "-v2");
    }

    function _afterActivation(Kind kind) internal {
        uint256 activation = _schedule();
        vm.warp(activation * EPOCH_SECONDS);
        (address verifier, bytes32 sourceHash) = pool.effectivePolicy();
        assertEq(verifier, address(v2), "v2 is effective");
        assertEq(sourceHash, _policySourceHash("-v2"));
        _assertAccepts(CompositeVerifier(verifier), kind, "-v2", "");
    }

    /// @dev The two policies' statements differ in `policySourceHash`, and the three gated
    ///      statements of one policy name the same one.
    function testEachPolicysProofsNameItsSourceHash() public view {
        assertTrue(_policySourceHash("") != _policySourceHash("-v2"));
        for (uint256 i = 0; i < 2; i++) {
            string memory suffix = i == 0 ? "" : "-v2";
            bytes32 hash = _policySourceHash(suffix);
            assertEq(_inputs(string.concat("gated-deposit", suffix))[DEPOSIT_POLICY_WORD], hash);
            assertEq(_inputs(string.concat("gated-withdraw", suffix))[POLICY_WORD], hash);
        }
    }

    /// @dev Queues v2 at the earliest activation the pool allows; returns that epoch.
    function _schedule() internal returns (uint256 activation) {
        uint256 minDelayEpochs = (TIMELOCK_DELAY_SECONDS + EPOCH_SECONDS - 1) / EPOCH_SECONDS;
        activation = pool.currentEpoch() + minDelayEpochs + 1;
        vm.prank(TIMELOCK);
        pool.setPolicy(address(v2), _policySourceHash("-v2"), activation, "ipfs://v2", bytes32(uint256(2)));
    }

    /// @dev `composite` accepts the circuit's committed proof under `accepted` and refuses the
    ///      one under `refused`.
    function _assertAccepts(CompositeVerifier composite, Kind kind, string memory accepted, string memory refused)
        internal
        view
    {
        string[3] memory stems = ["gated-deposit", "gated-transfer", "gated-withdraw"];
        string memory yes = string.concat(stems[uint256(kind)], accepted);
        string memory no = string.concat(stems[uint256(kind)], refused);
        assertTrue(_verify(composite, kind, yes), yes);
        assertFalse(_verify(composite, kind, no), no);
    }

    function _verify(CompositeVerifier composite, Kind kind, string memory stem) internal view returns (bool) {
        bytes memory proof = _hexFile(stem, "proof.hex");
        bytes32[] memory inputs = _inputs(stem);
        if (kind == Kind.Deposit) return composite.verifyDeposit(proof, inputs);
        if (kind == Kind.Transfer) return composite.verifyTransfer(proof, inputs);
        return composite.verifyWithdraw(proof, inputs);
    }

    function _composite(string memory suffix) internal returns (CompositeVerifier) {
        return new CompositeVerifier(
            _deployBinius(string.concat("gated-deposit", suffix), DepositPublicInputs.LENGTH).adapter,
            _deployBinius(string.concat("gated-transfer", suffix), TransferPublicInputs.LENGTH).adapter,
            _deployBinius(string.concat("gated-withdraw", suffix), WithdrawPublicInputs.LENGTH).adapter,
            ProofSystem.Binius64R10V1
        );
    }

    function _policySourceHash(string memory suffix) internal view returns (bytes32) {
        return _inputs(string.concat("gated-transfer", suffix))[POLICY_WORD];
    }

    function _inputs(string memory stem) internal view returns (bytes32[] memory words) {
        bytes memory packed = _hexFile(stem, "inputs.hex");
        words = new bytes32[](packed.length / 32);
        for (uint256 i = 0; i < words.length; i++) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(packed, 0x20), mul(i, 0x20)))
            }
            words[i] = word;
        }
    }
}
