// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/src/Script.sol";
import {Config} from "forge-std/src/Config.sol";
import {AttestationRegistry} from "spc/src/AttestationRegistry.sol";
import {CompositeVerifier} from "spc/src/CompositeVerifier.sol";
import {ShieldedPool} from "spc/src/ShieldedPool.sol";
import {HashScheme} from "spc/src/HashScheme.sol";
import {
    PublicInputEncoding,
    DepositPublicInputs,
    TransferPublicInputs,
    WithdrawPublicInputs,
    UngatedWithdrawPublicInputs
} from "spc/src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "spc/src/DeploymentProfile.sol";
import {MockERC20} from "spc/src/mocks/MockERC20.sol";
import {MockUltraVerifier} from "spc/src/mocks/MockUltraVerifier.sol";
import {BiniusDeployer} from "./BiniusDeployer.sol";

/// @title Deploy
/// @notice SPC's stack under the Keccak profile: the registry and the pool with
///         `KeccakPqspV1` and `Bytes32WordsV1`, and per circuit a Binius64 split verifier
///         behind its adapter, wired into `CompositeVerifier` and `ungatedWithdrawVerifier`
///         as SPC wires its UltraHonk verifiers.
/// @dev `use_mock_verifier` deploys accepting mocks for every circuit, on the local chain 31337
///      only; otherwise each circuit gets its committed build: policy v1 behind the pool's
///      `CompositeVerifier`, and policy v2 behind a second composite for the upgrade. Each
///      build's log names its `Verifier`'s runtime code hash, which the adapter binds (SPEC.md
///      Adapter). The token is `MockERC20` on every chain. The `console.log` labels are SPC's,
///      parsed by its Rust harness: do not reword them.
contract Deploy is Script, Config, BiniusDeployer {
    struct Verifiers {
        address deposit;
        address transfer;
        address withdraw;
        address withdrawUngated;
    }

    function run() public {
        _loadConfig("./deployments.toml", true);
        bool useMock = config.get("use_mock_verifier").toBool();
        require(!useMock || block.chainid == 31337, "shielded-pool-pq: mock verifiers deploy only on chain 31337");

        vm.startBroadcast();

        MockERC20 token = new MockERC20("Mock USDC", "mUSDC", 6);
        console.log("MockERC20:", address(token));

        AttestationRegistry registry = new AttestationRegistry(
            config.get("epoch_seconds").toUint256(),
            config.get("max_attestation_epochs").toUint256(),
            config.get("min_cohort_size").toUint256(),
            config.get("governance").toAddress(),
            config.get("timelock_controller").toAddress(),
            config.get("overlap_epochs").toUint256(),
            HashScheme.KeccakPqspV1,
            TreeCap.CircuitDepthV1
        );
        console.log("AttestationRegistry:", address(registry));

        Verifiers memory v;
        v.deposit = _verifier("DepositVerifier", "gated-deposit", DepositPublicInputs.LENGTH, useMock);
        v.transfer = _verifier("TransferVerifier", "gated-transfer", TransferPublicInputs.LENGTH, useMock);
        v.withdraw = _verifier("WithdrawVerifier", "gated-withdraw", WithdrawPublicInputs.LENGTH, useMock);
        v.withdrawUngated =
            _verifier("WithdrawUngatedVerifier", "withdraw-ungated", UngatedWithdrawPublicInputs.LENGTH, useMock);

        CompositeVerifier composite =
            new CompositeVerifier(v.deposit, v.transfer, v.withdraw, ProofSystem.Binius64R10V1);
        console.log("CompositeVerifier:", address(composite));

        // The policy v2 composite a policy upgrade queues with `setPolicy`.
        Verifiers memory v2;
        v2.deposit = _verifier("DepositVerifierV2", "gated-deposit-v2", DepositPublicInputs.LENGTH, useMock);
        v2.transfer = _verifier("TransferVerifierV2", "gated-transfer-v2", TransferPublicInputs.LENGTH, useMock);
        v2.withdraw = _verifier("WithdrawVerifierV2", "gated-withdraw-v2", WithdrawPublicInputs.LENGTH, useMock);
        CompositeVerifier compositeV2 =
            new CompositeVerifier(v2.deposit, v2.transfer, v2.withdraw, ProofSystem.Binius64R10V1);
        console.log("CompositeVerifierV2:", address(compositeV2));

        ShieldedPool pool = new ShieldedPool(_poolParams(address(token), address(registry), address(composite), v));
        console.log("ShieldedPool:", address(pool));

        vm.stopBroadcast();

        config.set("mock_token_address", address(token));
        config.set("attestation_registry_address", address(registry));
        config.set("composite_verifier_address", address(composite));
        config.set("composite_verifier_v2_address", address(compositeV2));
        config.set("shielded_pool_address", address(pool));
    }

    /// @dev A mock, or the build's split verifier; the label names what the pool calls
    ///      (the adapter), and the parts follow it.
    function _verifier(string memory label, string memory stem, uint256 inputCount, bool mock)
        internal
        returns (address)
    {
        if (mock) {
            address m = address(new MockUltraVerifier(ProofSystem.Binius64R10V1));
            console.log(string.concat(label, ":"), m);
            console.log(string.concat(label, "Kind: mock"));
            return m;
        }
        BiniusBuild memory b = _deployBinius(stem, inputCount);
        console.log(string.concat(label, ":"), b.adapter);
        console.log(string.concat(label, "Kind: binius64 ", stem));
        console.log(string.concat(label, "FE:"), b.fe);
        console.log(string.concat(label, "Gm0:"), b.gm0);
        console.log(string.concat(label, "Gm1:"), b.gm1);
        console.log(string.concat(label, "Cap:"), b.cap);
        console.log(string.concat(label, "Split:"), b.verifier);
        console.log(string.concat(label, "SplitCodeHash: ", vm.toString(b.verifier.codehash)));
        return b.adapter;
    }

    function _poolParams(address token, address registry, address composite, Verifiers memory v)
        internal
        view
        returns (ShieldedPool.ConstructorParams memory)
    {
        return ShieldedPool.ConstructorParams({
            token: token,
            attestationRegistry: registry,
            initialVerifier: composite,
            initialPolicySourceHash: config.get("initial_policy_source_hash").toBytes32(),
            ungatedWithdrawVerifier: v.withdrawUngated,
            blockedFundsAccount: config.get("blocked_funds_account").toAddress(),
            singleTxThreshold: config.get("single_tx_threshold").toUint256(),
            epochSeconds: config.get("epoch_seconds").toUint256(),
            timelockDelaySeconds: config.get("timelock_delay_seconds").toUint256(),
            maxPauseEpochs: config.get("max_pause_epochs").toUint256(),
            maxBlockedExitPauseEpochs: config.get("max_blocked_exit_pause_epochs").toUint256(),
            pauseBudgetEpochs: config.get("pause_budget_epochs").toUint256(),
            pauseWindowEpochs: config.get("pause_window_epochs").toUint256(),
            timelockController: config.get("timelock_controller").toAddress(),
            guardian: config.get("guardian").toAddress(),
            curator: config.get("curator").toAddress(),
            committee: config.get("committee").toAddress(),
            hashScheme: HashScheme.KeccakPqspV1,
            publicInputEncoding: PublicInputEncoding.Bytes32WordsV1,
            proofSystem: ProofSystem.Binius64R10V1,
            deploymentProfile: DeploymentProfile.Binius64KeccakV1
        });
    }
}
