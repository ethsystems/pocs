// SPDX-License-Identifier: MIT
pragma solidity 0.8.34;

/// Tests of the proof adapter (SPEC 5.5). The verifier is RISC Zero's mock verifier, so every
/// seal is a mock seal: these tests check the adapter's own logic (which key and which journal
/// digest it passes to which verifier, and how it reports a failure), not proof soundness.
/// The 2-of-3 approval flow runs in the policy contract and is tested in PolicyContract.t.sol.

import {Test} from "forge-std/Test.sol";
import {IRiscZeroVerifier, VerificationFailed} from "risc0/IRiscZeroVerifier.sol";
import {RiscZeroMockVerifier} from "risc0/test/RiscZeroMockVerifier.sol";
import {ProofAdapter} from "../src/ProofAdapter.sol";

contract ProofAdapterTest is Test {
    bytes4 constant SELECTOR = 0xffffffff;
    bytes32 constant BATCH_KEY = keccak256("batch program");
    bytes32 constant LEG_KEY = keccak256("leg program");
    bytes32 constant INPUTS_HASH = keccak256("public inputs");
    address constant A1 = address(0xa1);
    address constant A2 = address(0xa2);
    address constant A3 = address(0xa3);

    RiscZeroMockVerifier verifier;
    ProofAdapter adapter;
    bytes legData;

    function setUp() public {
        verifier = new RiscZeroMockVerifier(SELECTOR);
        adapter = new ProofAdapter(verifier, BATCH_KEY, LEG_KEY, [A1, A2, A3]);
        legData = new bytes(5077);
        legData[0] = 0x01;
    }

    function _seal(bytes32 key, bytes32 journalDigest) internal view returns (bytes memory) {
        return verifier.mockProve(key, journalDigest).seal;
    }

    function _batchDigest(bytes32 inputsHash) internal pure returns (bytes32) {
        return sha256(abi.encodePacked(inputsHash));
    }

    function test_constructor_pinsVerifierAndProgramKeys() public view {
        assertEq(address(adapter.verifier()), address(verifier));
        assertEq(adapter.batchKey(), BATCH_KEY);
        assertEq(adapter.legKey(), LEG_KEY);
    }

    function test_approvalAddresses_returnsTheThreePartiesInOrder() public view {
        address[3] memory a = adapter.approvalAddresses();
        assertEq(a[0], A1);
        assertEq(a[1], A2);
        assertEq(a[2], A3);
    }

    function test_verify_returnsTrueForSealUnderBatchKey() public view {
        assertTrue(adapter.verify(_seal(BATCH_KEY, _batchDigest(INPUTS_HASH)), INPUTS_HASH));
    }

    function test_verify_callsPinnedVerifierWithBatchKeyAndSha256OfInputsHash() public {
        bytes memory seal = _seal(BATCH_KEY, _batchDigest(INPUTS_HASH));
        vm.expectCall(
            address(verifier), abi.encodeCall(IRiscZeroVerifier.verify, (seal, BATCH_KEY, _batchDigest(INPUTS_HASH)))
        );
        adapter.verify(seal, INPUTS_HASH);
    }

    function test_verify_returnsFalseForSealUnderLegKey() public view {
        assertFalse(adapter.verify(_seal(LEG_KEY, _batchDigest(INPUTS_HASH)), INPUTS_HASH));
    }

    function test_verify_returnsFalseForSealOverOtherInputsHash() public view {
        assertFalse(adapter.verify(_seal(BATCH_KEY, _batchDigest(keccak256("other"))), INPUTS_HASH));
    }

    function test_verify_returnsFalseForSealOverUnhashedInputsHash() public view {
        assertFalse(adapter.verify(_seal(BATCH_KEY, INPUTS_HASH), INPUTS_HASH));
    }

    function test_verify_returnsFalseForSealOfOtherVerifierSelector() public {
        RiscZeroMockVerifier other = new RiscZeroMockVerifier(0x12345678);
        bytes memory seal = other.mockProve(BATCH_KEY, _batchDigest(INPUTS_HASH)).seal;
        assertFalse(adapter.verify(seal, INPUTS_HASH));
    }

    function test_verify_returnsFalseForEmptyProof() public view {
        assertFalse(adapter.verify("", INPUTS_HASH));
    }

    function test_verifyLeg_acceptsSealUnderLegKey() public view {
        adapter.verifyLeg(_seal(LEG_KEY, sha256(legData)), legData);
    }

    function test_verifyLeg_callsPinnedVerifierWithLegKeyAndSha256OfLegData() public {
        bytes memory seal = _seal(LEG_KEY, sha256(legData));
        vm.expectCall(address(verifier), abi.encodeCall(IRiscZeroVerifier.verify, (seal, LEG_KEY, sha256(legData))));
        adapter.verifyLeg(seal, legData);
    }

    function test_verifyLeg_revertsForSealUnderBatchKey() public {
        bytes memory seal = _seal(BATCH_KEY, sha256(legData));
        vm.expectRevert(VerificationFailed.selector);
        adapter.verifyLeg(seal, legData);
    }

    function test_verifyLeg_revertsForSealOverOtherLegData() public {
        bytes memory other = new bytes(5077);
        other[0] = 0x02;
        bytes memory seal = _seal(LEG_KEY, sha256(other));
        vm.expectRevert(VerificationFailed.selector);
        adapter.verifyLeg(seal, legData);
    }
}
