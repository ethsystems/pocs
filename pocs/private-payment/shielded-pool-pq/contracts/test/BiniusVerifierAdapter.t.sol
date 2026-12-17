// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {ProofSystem} from "spc/src/DeploymentProfile.sol";
import {BiniusVerifierAdapter} from "../src/BiniusVerifierAdapter.sol";

/// @dev A verifier that returns `ret` as raw returndata, or reverts when `fail` is set.
contract ScriptedVerifier {
    bytes public ret = abi.encode(uint256(1));
    bool public fail;

    function script(bytes calldata ret_, bool fail_) external {
        ret = ret_;
        fail = fail_;
    }

    fallback(bytes calldata) external returns (bytes memory) {
        if (fail) revert();
        return ret;
    }
}

/// @notice SPEC.md Adapter, each rule on its own: the constructor's binding, rule 1, the length
///         half of rule 2 and rule 4 of `verify`, against a verifier that accepts unless told
///         otherwise, so each `false` comes from the adapter's own check. The version byte half
///         of rule 2 is `RealVerifier.t.sol`'s `testUltraHonkVersionByteDoesNotVerify`, and rule 3
///         is its `testTamperedPublicInputDoesNotVerify`.
contract BiniusVerifierAdapterTest is Test {
    uint256 constant N = 2;
    ScriptedVerifier internal verifier;
    BiniusVerifierAdapter internal adapter;
    bytes32[] internal inputs;

    function setUp() public {
        verifier = new ScriptedVerifier();
        adapter = new BiniusVerifierAdapter(address(verifier), address(verifier).codehash, N);
        inputs.push(bytes32(uint256(0xaa)));
        inputs.push(bytes32(uint256(0xbb)));
    }

    /// @dev The version byte, the statement words of `ins`, then a proof body.
    function _proof(bytes32[] memory ins) internal pure returns (bytes memory) {
        return abi.encodePacked(uint8(ProofSystem.Binius64R10V1), ins, hex"c0ffee");
    }

    function testAcceptsWhenEveryRuleHolds() public view {
        assertTrue(adapter.verify(_proof(inputs), inputs));
    }

    // ========== Constructor ==========

    /// @dev `EXTCODEHASH` of an account without code is 0 (none) or `keccak256("")` (an EOA),
    ///      so either hash would bind an address that runs nothing.
    function testConstructorRejectsAnAddressWithoutCode() public {
        address empty = address(0xdead);
        vm.expectRevert(BiniusVerifierAdapter.VerifierCodeHashMismatch.selector);
        new BiniusVerifierAdapter(empty, empty.codehash, N);

        vm.deal(empty, 1 ether);
        assertEq(empty.codehash, keccak256(""));
        vm.expectRevert(BiniusVerifierAdapter.VerifierCodeHashMismatch.selector);
        new BiniusVerifierAdapter(empty, empty.codehash, N);
    }

    // ========== Rule 1: the input count ==========

    function testRejectsAnotherInputCount() public view {
        bytes32[] memory more = new bytes32[](N + 1);
        more[0] = inputs[0];
        more[1] = inputs[1];
        more[2] = bytes32(uint256(0xcc));
        assertFalse(adapter.verify(_proof(more), more), "n + 1 inputs");

        bytes32[] memory fewer = new bytes32[](N - 1);
        fewer[0] = inputs[0];
        assertFalse(adapter.verify(_proof(inputs), fewer), "n - 1 inputs");
    }

    // ========== Rule 2: the length ==========

    function testRejectsAProofShorterThanTheStatement() public view {
        bytes memory full = abi.encodePacked(uint8(ProofSystem.Binius64R10V1), inputs);
        bytes memory short = new bytes(full.length - 1);
        for (uint256 i; i < short.length; ++i) {
            short[i] = full[i];
        }
        assertFalse(adapter.verify(short, inputs), "1 + 32n - 1 bytes");
        assertFalse(adapter.verify("", inputs), "no byte");
        assertTrue(adapter.verify(full, inputs), "exactly 1 + 32n bytes reach the verifier");
    }

    // ========== Rule 4: exactly one word, 1 ==========

    function testRejectsAnyReturnOtherThanTheWordOne() public {
        bytes[5] memory rets = [
            bytes(""),
            abi.encodePacked(bytes31(0)),
            abi.encode(uint256(1), uint256(0)),
            abi.encode(uint256(0)),
            abi.encode(uint256(2))
        ];
        string[5] memory what = ["no bytes", "31 bytes", "64 bytes", "the word 0", "the word 2"];
        for (uint256 i; i < rets.length; ++i) {
            verifier.script(rets[i], false);
            assertFalse(adapter.verify(_proof(inputs), inputs), what[i]);
        }
        verifier.script(abi.encode(uint256(1)), true);
        assertFalse(adapter.verify(_proof(inputs), inputs), "a revert");
    }
}
