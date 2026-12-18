// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {CompositeVerifier} from "spc/src/CompositeVerifier.sol";
import {MockUltraVerifier} from "spc/src/mocks/MockUltraVerifier.sol";
import {ProofSystem} from "spc/src/DeploymentProfile.sol";
import {
    DepositPublicInputs,
    TransferPublicInputs,
    WithdrawPublicInputs,
    UngatedWithdrawPublicInputs
} from "spc/src/PublicInputs.sol";
import {BiniusVerifierAdapter} from "../src/BiniusVerifierAdapter.sol";
import {BiniusDeployer} from "../script/BiniusDeployer.sol";
import {BiniusBuildPins} from "../script/BiniusBuildPins.sol";

/// @title RealVerifierTest
/// @notice Each circuit build's committed Binius64 proof, policy v1 and v2, against its split
///         verifier, deployed as `Deploy.s.sol` deploys it (generated creation code, EIP-170
///         limit) behind the adapter, called as `ShieldedPool` calls it: through SPC's `CompositeVerifier` for
///         the gated circuits, and the adapter itself for the ungated withdraw.
/// @dev The committed proofs are pq-gated-circuit's KAT proofs: their statements hold the roots
///      of a KAT tree and a placeholder payload commitment, which no `encryptedNotes` give, so
///      they cannot pass the pool's own checks; a pool move with a live proof is the Rust E2E
///      (`tests/e2e_anvil.rs`). The files are written by `tests/verifier_artifacts.rs`.
abstract contract RealVerifierTest is Test, BiniusDeployer {
    uint256 constant EIP170 = 24_576;
    BiniusBuild internal build;
    CompositeVerifier internal composite;
    bytes32[] internal inputs;

    function setUp() public {
        build = _deployBinius(_stem(), _inputCount());
        address mock = address(new MockUltraVerifier(ProofSystem.Binius64R10V1));
        composite = new CompositeVerifier(
            _slot(Slot.Deposit, mock), _slot(Slot.Transfer, mock), _slot(Slot.Withdraw, mock), ProofSystem.Binius64R10V1
        );
        bytes memory packed = _hexFile(_stem(), "inputs.hex");
        for (uint256 i = 0; i < packed.length / 32; i++) {
            bytes32 word;
            assembly ("memory-safe") {
                word := mload(add(add(packed, 0x20), mul(i, 0x20)))
            }
            inputs.push(word);
        }
    }

    function testBothPartsFitEip170() public {
        assertLe(build.fe.code.length, EIP170, "VerifierFE");
        assertLe(build.verifier.code.length, EIP170, "Verifier");
        emit log_named_uint(string.concat(_stem(), ": VerifierFE runtime bytes"), build.fe.code.length);
        emit log_named_uint(string.concat(_stem(), ": Verifier runtime bytes"), build.verifier.code.length);
    }

    function testCommittedProofVerifiesAsThePoolCallsIt() public {
        bytes memory proof = _proof();
        bool ok = _verify(proof, inputs);
        uint256 gas = vm.lastCallGas().gasTotalUsed;
        assertTrue(ok, "the committed proof must verify");
        emit log_named_uint(string.concat(_stem(), ": pool's verify call gas"), gas);
    }

    function testBareVerifierReturnsOne() public view {
        (bool ok, bytes memory ret) = build.verifier.staticcall(_slice(_proof(), 1));
        assertTrue(ok, "the bare verifier accepts the calldata");
        assertEq(abi.decode(ret, (uint256)), 1);
    }

    /// @dev Without these the tests above show only that the verifier accepts.
    function testTamperedProofDoesNotVerify() public view {
        bytes memory tampered = _proof();
        tampered[tampered.length - 1] ^= 0x01;
        assertFalse(_verify(tampered, inputs), "last proof byte");
        tampered = _proof();
        tampered[1 + 32 * inputs.length + 100] ^= 0x01;
        assertFalse(_verify(tampered, inputs), "a byte of the front end's part");
    }

    function testTamperedPublicInputDoesNotVerify() public view {
        bytes32[] memory tampered = inputs;
        tampered[0] = bytes32(uint256(tampered[0]) ^ 1);
        assertFalse(_verify(_proof(), tampered), "an input");
    }

    function testUltraHonkVersionByteDoesNotVerify() public view {
        bytes memory tampered = _proof();
        tampered[0] = 0x01;
        assertFalse(_verify(tampered, inputs));
    }

    /// @dev The pool's `setPolicy` and `setUngatedWithdrawVerifier` read this view.
    function testAdapterNamesItsProofSystemInTheVersionByte() public view {
        ProofSystem system = BiniusVerifierAdapter(build.adapter).PROOF_SYSTEM();
        assertEq(uint8(system), uint8(ProofSystem.Binius64R10V1));
        assertEq(uint8(_proof()[0]), uint8(system));
    }

    function testAdapterRejectsAnotherVerifierCodeHash() public {
        vm.expectRevert(BiniusVerifierAdapter.VerifierCodeHashMismatch.selector);
        new BiniusVerifierAdapter(build.verifier, build.fe.codehash, _inputCount());
    }

    /// @dev Driven by `tests/verify_agrees_with_chain.rs`, which sets `VERIFY_CORPUS` to a directory
    ///      holding `<stem>.cases`, one hex line per mutated proof field: the field length (u32),
    ///      the edit count (u16), then per edit its offset (u32), its length (u32) and its bytes,
    ///      all big-endian, applied to the generated field after it is cut or zero-extended to
    ///      that length. Writes `<stem>.results`, a line `1` (accept) or `0` per case. Without
    ///      the variable or the file it is skipped.
    function testVerifyCorpus() public {
        string memory dir = vm.envOr("VERIFY_CORPUS", string(""));
        string memory cases = string.concat(dir, "/", _stem(), ".cases");
        if (bytes(dir).length == 0 || !vm.exists(cases)) {
            vm.skip(true);
            return;
        }
        string memory results = string.concat(dir, "/", _stem(), ".results");
        vm.pauseGasMetering();
        bytes memory base = _proof();
        for (string memory line = vm.readLine(cases); bytes(line).length != 0; line = vm.readLine(cases)) {
            uint256 fmp;
            assembly {
                fmp := mload(0x40)
            }
            bytes memory c = vm.parseBytes(line);
            bytes memory p = new bytes(_be(c, 0, 4));
            for (uint256 i; i < p.length && i < base.length; ++i) {
                p[i] = base[i];
            }
            uint256 pos = 6;
            for (uint256 e = _be(c, 4, 2); e != 0; --e) {
                (uint256 off, uint256 len) = (_be(c, pos, 4), _be(c, pos + 4, 4));
                pos += 8;
                for (uint256 i; i < len; ++i) {
                    p[off + i] = c[pos + i];
                }
                pos += len;
            }
            vm.writeLine(results, _verify(p, inputs) ? "1" : "0");
            // Each case's memory is garbage after it; reuse it so memory stays one case wide.
            assembly {
                mstore(0x40, fmp)
            }
        }
    }

    function _be(bytes memory b, uint256 pos, uint256 n) internal pure returns (uint256 v) {
        for (uint256 i; i < n; ++i) {
            v = (v << 8) | uint8(b[pos + i]);
        }
    }

    /// @dev Read per test: the 96 KB field in storage would cost more than a block.
    function _proof() internal view returns (bytes memory) {
        return _hexFile(_stem(), "proof.hex");
    }

    function _slice(bytes memory b, uint256 from) internal pure returns (bytes memory out) {
        out = new bytes(b.length - from);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(add(b, 0x20), from), mload(out))
        }
    }

    enum Slot {
        Deposit,
        Transfer,
        Withdraw,
        None
    }

    /// @dev The adapter in this build's slot of the composite, the mock elsewhere.
    function _slot(Slot s, address mock) internal view returns (address) {
        return s == _compositeSlot() ? build.adapter : mock;
    }

    function _stem() internal pure virtual returns (string memory);
    function _inputCount() internal pure virtual returns (uint256);
    /// @dev The composite slot the pool reaches this build through; `None` when the pool calls
    ///      the adapter itself.
    function _compositeSlot() internal pure virtual returns (Slot);

    /// @dev The exact verify call the pool makes for this circuit.
    function _verify(bytes memory proof, bytes32[] memory publicInputs) internal view returns (bool) {
        Slot s = _compositeSlot();
        if (s == Slot.Deposit) return composite.verifyDeposit(proof, publicInputs);
        if (s == Slot.Transfer) return composite.verifyTransfer(proof, publicInputs);
        if (s == Slot.Withdraw) return composite.verifyWithdraw(proof, publicInputs);
        return BiniusVerifierAdapter(build.adapter).verify(proof, publicInputs);
    }
}

contract RealDepositVerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "gated-deposit";
    }

    function _inputCount() internal pure override returns (uint256) {
        return DepositPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.Deposit;
    }
}

contract RealTransferVerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "gated-transfer";
    }

    function _inputCount() internal pure override returns (uint256) {
        return TransferPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.Transfer;
    }

    /// @dev The bytes of `a_value_split_does_not_verify` (`tests/verify_agrees_with_chain.rs`):
    ///      F_1's counts `v = 210, n = 286` rewritten to `197, 294`, its last 13 values (208 bytes)
    ///      read as its first 8 siblings, each 16-byte chunk byte-reversed. The bytes decode to the
    ///      committed Rust transcript; the verifier rejects at check 1b.
    function testNonCanonicalCountSplitFailsCheck1b() public view {
        bytes memory p = _proof();
        uint256 f1 = 30_253; // the field offset of F_1's A2 entry (m, v, n)
        uint256 leavesEnd = 53_209; // the field offset of the end of F_1's leaves
        assertEq(_be(p, f1 + 1, 4), (210 << 16) | 286, "F_1's committed v and n");
        p[f1 + 2] = bytes1(uint8(197));
        p[f1 + 4] = bytes1(uint8(38)); // 294 = 0x0126
        for (uint256 c = leavesEnd - 208; c < leavesEnd; c += 16) {
            for (uint256 i; i < 8; ++i) {
                (p[c + i], p[c + 15 - i]) = (p[c + 15 - i], p[c + i]);
            }
        }
        (bool ok, bytes memory ret) = build.verifier.staticcall(_slice(p, 1));
        assertFalse(ok, "the bare verifier reverts");
        assertEq(ret, abi.encodePacked(bytes4("1b")), "at check 1b");
        assertFalse(_verify(p, inputs), "through the pool's call");
    }
}

contract RealWithdrawVerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "gated-withdraw";
    }

    function _inputCount() internal pure override returns (uint256) {
        return WithdrawPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.Withdraw;
    }
}

contract RealDepositV2VerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "gated-deposit-v2";
    }

    function _inputCount() internal pure override returns (uint256) {
        return DepositPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.Deposit;
    }
}

contract RealTransferV2VerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "gated-transfer-v2";
    }

    function _inputCount() internal pure override returns (uint256) {
        return TransferPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.Transfer;
    }
}

contract RealWithdrawV2VerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "gated-withdraw-v2";
    }

    function _inputCount() internal pure override returns (uint256) {
        return WithdrawPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.Withdraw;
    }
}

/// @dev `ShieldedPool.withdrawBlocked` calls `ungatedWithdrawVerifier` directly.
contract RealUngatedWithdrawVerifierTest is RealVerifierTest {
    function _stem() internal pure override returns (string memory) {
        return "withdraw-ungated";
    }

    function _inputCount() internal pure override returns (uint256) {
        return UngatedWithdrawPublicInputs.LENGTH;
    }

    function _compositeSlot() internal pure override returns (Slot) {
        return Slot.None;
    }
}

/// @notice The deployer's `build.toml` pins and SPEC.md Verifier split: each `Verifier`
///         constructor check, with the generated parts of one build and one constructor input
///         replaced by a copy of its part with one change (placed with `vm.etch`), and the
///         `VerifierFE` call failing at run time.
/// @dev The constructor reverts with no data on every check, so each case changes one input
///      and the control deploys with the genuine parts.
contract SplitVerifierTest is Test, BiniusDeployer {
    string constant STEM = "gated-deposit";
    BiniusBuild internal build;
    uint256 internal etched;

    function setUp() public {
        build = _deployBinius(STEM, DepositPublicInputs.LENGTH);
    }

    /// @dev External, so that `expectRevert` sees the deployer's revert.
    function deployWith(BiniusPins memory pins, uint256 inputCount) external returns (BiniusBuild memory) {
        return _deployBinius(STEM, inputCount, pins);
    }

    function testDeployerRefusesFilesThatAreNotTheBuildPins() public {
        BiniusPins memory pins = _pins(STEM);
        assertEq(pins.inputs, DepositPublicInputs.LENGTH);
        assertEq(pins.feCreation, keccak256(_hexFile(STEM, "fe.hex")));
        assertEq(pins.verifierCreation, keccak256(_hexFile(STEM, "verifier.hex")));

        vm.expectRevert(bytes("shielded-pool-pq: the input count is not the build.toml pin"));
        this.deployWith(pins, TransferPublicInputs.LENGTH);

        pins.feCreation = keccak256("another VerifierFE");
        vm.expectRevert(bytes("shielded-pool-pq: fe.hex is not the build.toml pin"));
        this.deployWith(pins, DepositPublicInputs.LENGTH);

        pins = _pins(STEM);
        pins.verifierCreation = keccak256("another Verifier");
        vm.expectRevert(bytes("shielded-pool-pq: verifier.hex is not the build.toml pin"));
        this.deployWith(pins, DepositPublicInputs.LENGTH);
    }

    function testConstructorAcceptsTheGenuineParts() public {
        assertTrue(_verifier(build.gm0, build.gm1, build.cap, build.fe) != address(0));
    }

    /// @dev Check 1.
    function testConstructorRejectsAnotherGmTablesCodeHash() public {
        assertEq(_verifier(_flipLast(build.gm0), build.gm1, build.cap, build.fe), address(0), "GMTables_0");
        assertEq(_verifier(build.gm0, _flipLast(build.gm1), build.cap, build.fe), address(0), "GMTables_1");
        assertEq(_verifier(build.gm1, build.gm0, build.cap, build.fe), address(0), "swapped");
    }

    /// @dev Check 2: 13,313 bytes, then the leading `0x00`. The leading byte is outside the
    ///      digest, so the third case fails on it alone.
    function testConstructorRejectsASetupCapOfAnotherSizeOrLeadingByte() public {
        bytes memory cap = build.cap.code;
        assertEq(cap.length, 13_313);
        bytes memory shorter = new bytes(cap.length - 1);
        for (uint256 i; i < shorter.length; ++i) {
            shorter[i] = cap[i];
        }
        assertEq(_verifier(build.gm0, build.gm1, _etch(shorter), build.fe), address(0), "13,312 bytes");
        assertEq(
            _verifier(build.gm0, build.gm1, _etch(abi.encodePacked(cap, hex"00")), build.fe), address(0), "13,314 bytes"
        );
        bytes memory lead = build.cap.code;
        lead[0] = 0x01;
        assertEq(_verifier(build.gm0, build.gm1, _etch(lead), build.fe), address(0), "leading 0x01");
    }

    /// @dev Check 3: one cap digest byte changes `vk_digest`.
    function testConstructorRejectsAnotherVkDigest() public {
        bytes memory cap = build.cap.code;
        cap[1] ^= 0x01;
        assertEq(_verifier(build.gm0, build.gm1, _etch(cap), build.fe), address(0));
    }

    /// @dev The `VerifierFE` check of SPEC.md Adapter.
    function testConstructorRejectsAnotherVerifierFeCodeHash() public {
        assertEq(_verifier(build.gm0, build.gm1, build.cap, _flipLast(build.fe)), address(0), "one byte");
        assertEq(_verifier(build.gm0, build.gm1, build.cap, build.gm0), address(0), "another contract");
    }

    function testVerifierRevertsWhenTheVerifierFeCallFails() public {
        bytes memory calldata_ = _proofCalldata();
        (bool ok,) = build.verifier.staticcall(calldata_);
        assertTrue(ok, "the control");
        vm.etch(build.fe, hex"5f5ffd"); // PUSH0 PUSH0 REVERT
        (ok,) = build.verifier.staticcall(calldata_);
        assertFalse(ok, "Verifier must revert");
        bytes memory proof = _hexFile(STEM, "proof.hex");
        bytes memory packed = _hexFile(STEM, "inputs.hex");
        bytes32[] memory ins = new bytes32[](packed.length / 32);
        for (uint256 i; i < ins.length; ++i) {
            ins[i] = bytes32(_word(packed, i));
        }
        assertFalse(BiniusVerifierAdapter(build.adapter).verify(proof, ins), "the adapter answers false");
    }

    function _proofCalldata() internal view returns (bytes memory out) {
        bytes memory proof = _hexFile(STEM, "proof.hex");
        out = new bytes(proof.length - 1);
        assembly ("memory-safe") {
            mcopy(add(out, 0x20), add(proof, 0x21), mload(out))
        }
    }

    function _word(bytes memory b, uint256 i) internal pure returns (uint256 w) {
        assembly ("memory-safe") {
            w := mload(add(add(b, 0x20), mul(i, 0x20)))
        }
    }

    /// @dev The generated `Verifier` creation code with these parts, or 0 when it reverts.
    function _verifier(address gm0, address gm1, address cap, address fe) internal returns (address deployed) {
        bytes memory code = abi.encodePacked(_hexFile(STEM, "verifier.hex"), abi.encode(gm0, gm1, cap, fe));
        assembly ("memory-safe") {
            deployed := create(0, add(code, 0x20), mload(code))
        }
    }

    function _etch(bytes memory code) internal returns (address at) {
        at = address(uint160(uint256(keccak256(abi.encode("etched part", ++etched)))));
        vm.etch(at, code);
    }

    function _flipLast(address part) internal returns (address) {
        bytes memory code = part.code;
        code[code.length - 1] ^= 0x01;
        return _etch(code);
    }
}

/// @notice `BiniusDeployer`'s anchor (`BiniusBuildPins`): a build's directory deploys only when its
///         `build.toml` names the build and pins the creation code that the anchor pins for it.
contract BuildPinsTest is Test, BiniusDeployer {
    string constant SCRATCH = "/contracts/cache/build-pins-test/";
    /// A directory, under the project root, that a build's files are read from in place of its
    /// committed directory.
    mapping(string => string) internal redirect;

    function _buildFile(string memory stem, string memory file) internal view override returns (string memory) {
        string memory dir = redirect[stem];
        if (bytes(dir).length == 0) return super._buildFile(stem, file);
        return string.concat(vm.projectRoot(), dir, file);
    }

    /// @dev External, so that `expectRevert` sees the deployer's revert.
    function deploy(string memory stem, uint256 inputCount) external returns (BiniusBuild memory) {
        return _deployBinius(stem, inputCount);
    }

    function testEveryCommittedBuildTomlIsItsAnchorPin() public view {
        string[7] memory stems = [
            "gated-deposit",
            "gated-transfer",
            "gated-withdraw",
            "gated-deposit-v2",
            "gated-transfer-v2",
            "gated-withdraw-v2",
            "withdraw-ungated"
        ];
        for (uint256 i; i < stems.length; ++i) {
            BiniusPins memory pins = _pins(stems[i]);
            (bytes32 fe, bytes32 verifier) = BiniusBuildPins.creation(stems[i]);
            assertEq(pins.circuit, stems[i]);
            assertEq(pins.feCreation, fe, stems[i]);
            assertEq(pins.verifierCreation, verifier, stems[i]);
        }
    }

    function testAnotherBuildsDirectoryDoesNotDeploy() public {
        redirect["gated-deposit"] = "/contracts/verifiers/gated-transfer/";
        vm.expectRevert(bytes("shielded-pool-pq: build.toml names another build"));
        this.deploy("gated-deposit", DepositPublicInputs.LENGTH);
    }

    /// @dev Another build's files under a `build.toml` that names this build.
    function testABuildTomlThatPinsAnotherBuildDoesNotDeploy() public {
        string memory dir = string.concat(vm.projectRoot(), SCRATCH);
        vm.createDir(dir, true);
        string memory transfer = vm.readFile(super._buildFile("gated-transfer", "build.toml"));
        vm.writeFile(
            string.concat(dir, "build.toml"),
            string.concat(
                "circuit = \"gated-deposit\"\ninputs = 13\nverifier_fe_creation_keccak = \"",
                vm.parseTomlString(transfer, ".verifier_fe_creation_keccak"),
                "\"\nverifier_creation_keccak = \"",
                vm.parseTomlString(transfer, ".verifier_creation_keccak"),
                "\"\n"
            )
        );
        vm.copyFile(super._buildFile("gated-transfer", "verifier.hex"), string.concat(dir, "verifier.hex"));
        redirect["gated-deposit"] = SCRATCH;
        vm.expectRevert(bytes("shielded-pool-pq: build.toml is not the BiniusBuildPins pin"));
        this.deploy("gated-deposit", DepositPublicInputs.LENGTH);
    }

    function testAnUnpinnedBuildDoesNotDeploy() public {
        redirect["gated-deposit-v3"] = "/contracts/verifiers/gated-deposit/";
        vm.expectRevert(bytes("shielded-pool-pq: build.toml names another build"));
        this.deploy("gated-deposit-v3", DepositPublicInputs.LENGTH);
        vm.expectRevert(bytes("shielded-pool-pq: no pinned Binius64 build gated-deposit-v3"));
        this.pinsOf("gated-deposit-v3");
    }

    function pinsOf(string memory circuit) external pure returns (bytes32, bytes32) {
        return BiniusBuildPins.creation(circuit);
    }

    function testEveryBuildSharesTheFirstBuildsGmTables() public {
        BiniusBuild memory deposit = _deployBinius("gated-deposit", DepositPublicInputs.LENGTH);
        BiniusBuild memory transfer = _deployBinius("gated-transfer", TransferPublicInputs.LENGTH);
        assertEq(transfer.gm0, deposit.gm0);
        assertEq(transfer.gm1, deposit.gm1);
    }
}

/// @notice The pool owner's check of a deployed adapter (SPEC.md Verifier split), which
///         `CheckBiniusAdapter.s.sol` runs against a chain, on a build deployed as `Deploy.s.sol`
///         deploys it.
contract AdapterCheckTest is Test, BiniusDeployer {
    string constant STEM = "gated-deposit";
    BiniusBuild internal build;

    function setUp() public {
        build = _deployBinius(STEM, DepositPublicInputs.LENGTH);
    }

    /// @dev External, so that `expectRevert` sees the check's revert.
    function check(address adapter, BiniusBuild memory parts) external {
        _checkBinius(STEM, adapter, parts.gm0, parts.gm1, parts.cap, parts.fe);
    }

    function testAcceptsTheDeployedAdapter() public {
        this.check(build.adapter, build);
    }

    function testRejectsAnAdapterWithAnotherInputCount() public {
        address other =
            address(new BiniusVerifierAdapter(build.verifier, build.verifier.codehash, DepositPublicInputs.LENGTH + 1));
        vm.expectRevert(
            bytes("shielded-pool-pq: the adapter is not BiniusVerifierAdapter with the build's input count")
        );
        this.check(other, build);
    }

    /// @dev The same build deployed again: its `Verifier` embeds another `VerifierFE` and
    ///      `SetupCap`, so it passes only with its own parts.
    function testRejectsAVerifierBuiltWithOtherParts() public {
        BiniusBuild memory other = _deployBinius(STEM, DepositPublicInputs.LENGTH);
        vm.expectRevert(bytes("shielded-pool-pq: the adapter's verifier is not the build's Verifier with these parts"));
        this.check(other.adapter, build);
        this.check(other.adapter, other);
    }
}
