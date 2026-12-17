// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script} from "forge-std/src/Script.sol";
import {console} from "forge-std/src/console.sol";
import {LeanIMT, LeanIMTData} from "../src/LeanIMT.sol";
import {HashScheme, SchemeHash} from "../src/HashScheme.sol";
import {AttestationRegistry} from "../src/AttestationRegistry.sol";
import {ShieldedPool} from "../src/ShieldedPool.sol";
import {PublicInputEncoding} from "../src/PublicInputs.sol";
import {ProofSystem, TreeCap, DeploymentProfile} from "../src/DeploymentProfile.sol";
import {MockERC20} from "../src/mocks/MockERC20.sol";
import {MockCompositeVerifier} from "../src/mocks/MockCompositeVerifier.sol";
import {MockUltraVerifier} from "../src/mocks/MockUltraVerifier.sol";
import {AttesterRevocationTreeHarness} from "../test/AttesterRevocationTree.t.sol";

/// @notice Storage host for the LeanIMT, using the same public library
///         `ShieldedPool` uses so the parity run exercises the deployed code path.
contract LeanIMTHost {
    using LeanIMT for LeanIMTData;

    LeanIMTData internal _tree;
    HashScheme internal immutable SCHEME;

    constructor(HashScheme scheme) {
        SCHEME = scheme;
    }

    function insert(uint256 leaf) external returns (uint256) {
        return _tree.insert(SCHEME, leaf);
    }

    function root() external view returns (uint256) {
        return _tree.root();
    }
}

abstract contract ParityScript is Script {
    /// @dev `PARITY_SCHEME` is a `HashScheme` code; unset means `PoseidonBn254V1`.
    function _scheme() internal view returns (HashScheme) {
        return HashScheme(vm.envOr("PARITY_SCHEME", uint256(uint8(HashScheme.PoseidonBn254V1))));
    }
}

/// @notice Inserts `PARITY_LEAVES` one at a time and logs the root after each
///         insert, so a single run covers every leaf-count prefix including the
///         odd counts where LeanIMT promotes an unpaired node.
contract CommitmentTreeParity is ParityScript {
    function run() external {
        uint256[] memory leaves = vm.envUint("PARITY_LEAVES", ",");
        LeanIMTHost host = new LeanIMTHost(_scheme());

        for (uint256 i = 0; i < leaves.length; i++) {
            host.insert(leaves[i]);
            console.log(string.concat("COMMITMENT_ROOT_", vm.toString(i + 1), "=", vm.toString(bytes32(host.root()))));
        }
    }
}

/// @notice Replays an attester operation list against the on-chain revocation
///         tree, then folds a Rust-produced inclusion path with the on-chain
///         node hash so a path that disagrees fails even when the roots agree.
contract RevocationTreeParity is ParityScript {
    uint256 private constant OP_ADD = 0;
    uint256 private constant OP_REMOVE = 1;
    uint256 private constant OP_LOWER = 2;

    function run() external {
        HashScheme scheme = _scheme();
        // Op word: kind << 224 | revokedAtEpoch << 160 | uint160(attester).
        uint256[] memory ops = vm.envUint("REVOCATION_OPS", ",");
        AttesterRevocationTreeHarness harness = new AttesterRevocationTreeHarness(scheme);

        for (uint256 i = 0; i < ops.length; i++) {
            address attester = address(uint160(ops[i]));
            uint256 kind = ops[i] >> 224;
            if (kind == OP_ADD) {
                harness.insert(attester);
            } else if (kind == OP_REMOVE) {
                harness.remove(attester);
            } else if (kind == OP_LOWER) {
                harness.lower(attester, uint64(ops[i] >> 160));
            } else {
                revert("unknown revocation op kind");
            }
        }

        console.log(string.concat("REVOCATION_ROOT=", vm.toString(harness.root())));

        address subject = vm.envAddress("REVOCATION_SUBJECT");
        console.log(string.concat("REVOCATION_SUBJECT_EPOCH=", vm.toString(uint256(harness.revokedAtEpochOf(subject)))));

        uint256 node = vm.envUint("REVOCATION_PATH_LEAF");
        uint256[] memory siblings = vm.envUint("REVOCATION_PATH_SIBLINGS", ",");
        // Side 0 means the proved node is the left child, matching `Side::Left`.
        uint256[] memory sides = vm.envUint("REVOCATION_PATH_SIDES", ",");
        require(siblings.length == sides.length, "path sibling/side length mismatch");

        for (uint256 i = 0; i < siblings.length; i++) {
            node = sides[i] == 0
                ? SchemeHash.hash2(scheme, node, siblings[i])
                : SchemeHash.hash2(scheme, siblings[i], node);
        }

        console.log(string.concat("REVOCATION_PATH_ROOT=", vm.toString(bytes32(node))));
    }
}

/// @notice A `KeccakPqspV1` / `Bytes32WordsV1` deployment of the registry and the
///         pool on mock verifiers. Issues `PARITY_SUBJECTS`, adds a second attester
///         and lowers it, then runs one deposit and one transfer with the
///         Rust-derived leaves and payload commitment, logging every root. The pool
///         recomputes the payload commitment, so an accepted deposit is itself the
///         Solidity-Rust check of it.
contract KeccakDeploymentParity is Script {
    uint256 private constant EPOCH_SECONDS = 86400;
    uint256 private constant MAX_ATTESTATION_EPOCHS = 7;
    uint64 private constant GENERATION = 1;
    uint256 private constant AMOUNT = 500;
    /// @dev Every role and the depositor. Forge refuses `address(this)` in a script.
    address private constant ADMIN = address(0xA1);
    address private constant SECOND_ATTESTER = address(0xA2);

    AttestationRegistry private registry;
    ShieldedPool private pool;
    MockERC20 private token;

    function run() external {
        vm.warp(1000 * EPOCH_SECONDS);
        vm.startPrank(ADMIN);
        _deploy();

        registry.addAttester(ADMIN);
        registry.addAttester(SECOND_ATTESTER);
        uint64 lowered = uint64(registry.currentEpoch() + 5);
        registry.lowerRevocation(SECOND_ATTESTER, lowered);

        uint256 epoch = registry.currentEpoch();
        uint64 expiresAt = uint64(((epoch / MAX_ATTESTATION_EPOCHS) + 1) * MAX_ATTESTATION_EPOCHS * EPOCH_SECONDS);
        registry.addAttestations(vm.envBytes32("PARITY_SUBJECTS", ","), expiresAt, GENERATION);

        console.log(string.concat("HASH_SCHEME=", vm.toString(uint256(uint8(pool.HASH_SCHEME())))));
        console.log(string.concat("DEPLOYMENT_PROFILE=", vm.toString(uint256(uint8(pool.DEPLOYMENT_PROFILE())))));
        console.log(string.concat("TREE_CAP=", vm.toString(uint256(uint8(pool.TREE_CAP())))));
        console.log(string.concat("REGISTRY_TREE_CAP=", vm.toString(uint256(uint8(registry.TREE_CAP())))));
        console.log(string.concat("MAX_COMMITMENT_LEAVES=", vm.toString(pool.MAX_COMMITMENT_LEAVES())));
        console.log(string.concat("MAX_ATTESTATION_LEAVES=", vm.toString(registry.MAX_ATTESTATION_LEAVES())));
        console.log(string.concat("ATTESTER=", vm.toString(ADMIN)));
        console.log(string.concat("SECOND_ATTESTER=", vm.toString(SECOND_ATTESTER)));
        console.log(string.concat("LOWERED_EPOCH=", vm.toString(uint256(lowered))));
        console.log(string.concat("ISSUED_AT=", vm.toString(block.timestamp)));
        console.log(string.concat("EXPIRES_AT=", vm.toString(uint256(expiresAt))));
        console.log(string.concat("GENERATION=", vm.toString(uint256(GENERATION))));
        console.log(string.concat("ATTESTATION_ROOT=", vm.toString(registry.attestationRoot())));
        console.log(string.concat("REVOCATION_ROOT=", vm.toString(registry.attesterRevocationRoot())));

        _deposit();
        console.log(string.concat("COMMITMENT_ROOT_DEPOSIT=", vm.toString(pool.commitmentRoot())));
        _transfer();
        console.log(string.concat("COMMITMENT_ROOT_TRANSFER=", vm.toString(pool.commitmentRoot())));
    }

    function _deploy() private {
        token = new MockERC20("Test Token", "TT", 6);
        registry = new AttestationRegistry(
            EPOCH_SECONDS, MAX_ATTESTATION_EPOCHS, 1, ADMIN, ADMIN, 2, HashScheme.KeccakPqspV1, TreeCap.CircuitDepthV1
        );
        pool = new ShieldedPool(
            ShieldedPool.ConstructorParams({
                token: address(token),
                attestationRegistry: address(registry),
                initialVerifier: address(new MockCompositeVerifier(ProofSystem.Binius64R10V1)),
                initialPolicySourceHash: vm.envBytes32("POLICY_SOURCE_HASH"),
                ungatedWithdrawVerifier: address(new MockUltraVerifier(ProofSystem.Binius64R10V1)),
                blockedFundsAccount: address(0xB0),
                singleTxThreshold: type(uint256).max,
                epochSeconds: EPOCH_SECONDS,
                timelockDelaySeconds: 172_800,
                maxPauseEpochs: 14,
                maxBlockedExitPauseEpochs: 7,
                pauseBudgetEpochs: 30,
                pauseWindowEpochs: 90,
                timelockController: ADMIN,
                guardian: ADMIN,
                curator: ADMIN,
                committee: ADMIN,
                hashScheme: HashScheme.KeccakPqspV1,
                publicInputEncoding: PublicInputEncoding.Bytes32WordsV1,
                proofSystem: ProofSystem.Binius64R10V1,
                deploymentProfile: DeploymentProfile.Binius64KeccakV1
            })
        );
        token.mint(ADMIN, AMOUNT);
        token.approve(address(pool), AMOUNT);
    }

    function _deposit() private {
        pool.deposit(
            ShieldedPool.DepositParams({
                proof: "",
                commitment: vm.envBytes32("DEPOSIT_COMMITMENT"),
                token: uint256(uint160(address(token))),
                amount: AMOUNT,
                attestationRoot: registry.attestationRoot(),
                velocityNullifier: vm.envBytes32("DEPOSIT_VN"),
                complianceCommitmentOut: vm.envBytes32("DEPOSIT_CN"),
                epoch: pool.currentEpoch(),
                epochSeconds: EPOCH_SECONDS,
                policySourceHash: pool.activePolicySourceHash(),
                commitmentRoot: pool.commitmentRoot(),
                attesterRevocationRoot: registry.attesterRevocationRoot(),
                minAcceptedGeneration: registry.minAcceptedGeneration(),
                payloadCommitment: vm.envBytes32("PAYLOAD_COMMITMENT"),
                encryptedNotes: vm.envBytes("PAYLOAD")
            })
        );
    }

    function _transfer() private {
        pool.transfer(
            ShieldedPool.TransferParams({
                proof: "",
                nullifier0: vm.envBytes32("TRANSFER_NF0"),
                nullifier1: vm.envBytes32("TRANSFER_NF1"),
                commitmentOut0: vm.envBytes32("TRANSFER_OUT0"),
                commitmentOut1: vm.envBytes32("TRANSFER_OUT1"),
                commitmentRoot: pool.commitmentRoot(),
                velocityNullifier: vm.envBytes32("TRANSFER_VN"),
                complianceCommitmentOut: vm.envBytes32("TRANSFER_CN"),
                epoch: pool.currentEpoch(),
                epochSeconds: EPOCH_SECONDS,
                policySourceHash: pool.activePolicySourceHash(),
                attestationRoot: registry.attestationRoot(),
                attesterRevocationRoot: registry.attesterRevocationRoot(),
                minAcceptedGeneration: registry.minAcceptedGeneration(),
                payloadCommitment: vm.envBytes32("PAYLOAD_COMMITMENT"),
                encryptedNotes: vm.envBytes("PAYLOAD")
            })
        );
    }
}
