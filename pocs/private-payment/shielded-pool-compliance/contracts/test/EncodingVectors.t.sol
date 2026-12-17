// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Test} from "forge-std/src/Test.sol";
import {HashScheme, SchemeHash} from "../src/HashScheme.sol";
import {LeanIMT, LeanIMTData} from "../src/LeanIMT.sol";
import {AttesterRevocationTree, AttesterRevocationTreeData} from "../src/AttesterRevocationTree.sol";
import {PublicInputs, PublicInputEncoding} from "../src/PublicInputs.sol";

/// @notice Checks the contracts' `KeccakPqspV1` and `Bytes32WordsV1` code against
///         `vectors/encodings-v1.json`, from the inputs each case gives. Each section's
///         case count is pinned, so a dropped case fails. The circuit-side cases have no
///         Solidity counterpart and are counted, not checked: `owner_pubkey`,
///         `commitment`, `nullifier`, `facts`, `policy_source_hash`, `state_tag`, `commit`,
///         `state`, `cn` and `vn`; so are the circuits' `public_inputs` statements and
///         their word examples.
contract EncodingVectorsTest is Test {
    using LeanIMT for LeanIMTData;
    using AttesterRevocationTree for AttesterRevocationTreeData;

    HashScheme constant KECCAK = HashScheme.KeccakPqspV1;

    mapping(uint256 => LeanIMTData) internal trees;
    AttesterRevocationTreeData internal revocation;

    function _json() internal view returns (string memory) {
        return vm.readFile("vectors/encodings-v1.json");
    }

    function _key(string memory section, uint256 i, string memory field) internal pure returns (string memory) {
        return string.concat(".", section, "[", vm.toString(i), "].", field);
    }

    function _hex(string memory json, string memory key) internal pure returns (string memory) {
        return string.concat("0x", vm.parseJsonString(json, key));
    }

    function _b32(string memory json, string memory key) internal pure returns (bytes32) {
        return vm.parseBytes32(_hex(json, key));
    }

    function _count(string memory json, string memory section) internal view returns (uint256 n) {
        while (vm.keyExistsJson(json, string.concat(".", section, "[", vm.toString(n), "]"))) n++;
    }

    function payloadCommitment(bytes calldata notes) external pure returns (bytes32) {
        return SchemeHash.payloadCommitment(KECCAK, notes);
    }

    function requireCanonical(bytes32 word, uint256 addressMask, uint256 u64Mask) external pure {
        bytes32[] memory inputs = new bytes32[](1);
        inputs[0] = word;
        PublicInputs.requireCanonical(PublicInputEncoding.Bytes32WordsV1, inputs, addressMask, u64Mask);
    }

    function testHashesMatchTheVectors() public view {
        string memory json = _json();
        uint256 n = _count(json, "node");
        assertEq(n, 4);
        for (uint256 i = 0; i < n; i++) {
            uint256 l = uint256(_b32(json, _key("node", i, "l")));
            uint256 r = uint256(_b32(json, _key("node", i, "r")));
            assertEq(bytes32(SchemeHash.hash2(KECCAK, l, r)), _b32(json, _key("node", i, "digest")), "node");
        }

        n = _count(json, "att_leaf");
        assertEq(n, 4);
        for (uint256 i = 0; i < n; i++) {
            bytes32 leaf = SchemeHash.keccakAttestationLeaf(
                _b32(json, _key("att_leaf", i, "owner_pubkey")),
                vm.parseAddress(_hex(json, _key("att_leaf", i, "attester"))),
                uint64(vm.parseJsonUint(json, _key("att_leaf", i, "generation"))),
                uint64(vm.parseJsonUint(json, _key("att_leaf", i, "issued_at"))),
                uint64(vm.parseJsonUint(json, _key("att_leaf", i, "expires_at")))
            );
            assertEq(leaf, _b32(json, _key("att_leaf", i, "digest")), "att_leaf");
        }

        n = _count(json, "rev_leaf");
        assertEq(n, 3);
        for (uint256 i = 0; i < n; i++) {
            uint256 leaf = SchemeHash.keccakRevocationLeaf(
                vm.parseAddress(_hex(json, _key("rev_leaf", i, "attester"))),
                uint64(vm.parseJsonUint(json, _key("rev_leaf", i, "revoked_at")))
            );
            assertEq(bytes32(leaf), _b32(json, _key("rev_leaf", i, "digest")), "rev_leaf");
        }

        n = _count(json, "payload_commitment");
        assertEq(n, 3);
        for (uint256 i = 0; i < n; i++) {
            bytes memory notes = vm.parseBytes(_hex(json, _key("payload_commitment", i, "encrypted_notes")));
            assertEq(this.payloadCommitment(notes), _b32(json, _key("payload_commitment", i, "digest")), "payload");
        }

        string[10] memory circuitOnly = [
            "owner_pubkey",
            "commitment",
            "nullifier",
            "facts",
            "policy_source_hash",
            "state_tag",
            "commit",
            "state",
            "cn",
            "vn"
        ];
        uint256 skipped;
        for (uint256 i = 0; i < circuitOnly.length; i++) {
            skipped += _count(json, circuitOnly[i]);
        }
        assertEq(skipped, 41);
    }

    function testLeanImtRootsMatchTheVectors() public {
        string memory json = _json();
        uint256 n = _count(json, "lean_imt");
        assertEq(n, 10);
        for (uint256 i = 0; i < n; i++) {
            bytes32[] memory leaves = vm.parseJsonBytes32Array(json, _key("lean_imt", i, "leaves"));
            for (uint256 j = 0; j < leaves.length; j++) {
                trees[i].insert(KECCAK, uint256(leaves[j]));
            }
            assertEq(bytes32(trees[i].root()), _b32(json, _key("lean_imt", i, "root")), "lean_imt");
        }
    }

    function testRevocationTreeMatchesTheVectors() public {
        string memory json = _json();
        revocation.init(KECCAK);
        assertEq(revocation.root(), _b32(json, ".revocation_tree.empty_tree_root"));
        uint256 n = _count(json, "revocation_tree.attesters");
        assertEq(n, 3);
        for (uint256 i = 0; i < n; i++) {
            address attester = vm.parseAddress(_hex(json, _key("revocation_tree.attesters", i, "attester")));
            uint64 revokedAt = uint64(vm.parseJsonUint(json, _key("revocation_tree.attesters", i, "revoked_at")));
            revocation.insert(KECCAK, attester);
            if (revokedAt != type(uint64).max) revocation.lower(KECCAK, attester, revokedAt);
        }
        assertEq(revocation.root(), _b32(json, ".revocation_tree.root"));
    }

    function testCanonicalityMatchesTheVectors() public {
        string memory json = _json();
        uint256 n = _count(json, "public_input_canonicality");
        assertEq(n, 12);
        for (uint256 i = 0; i < n; i++) {
            bytes32 word = _b32(json, _key("public_input_canonicality", i, "P"));
            bytes32 kind = keccak256(bytes(vm.parseJsonString(json, _key("public_input_canonicality", i, "type"))));
            uint256 addressMask = kind == keccak256("Address") ? 1 : 0;
            uint256 u64Mask = kind == keccak256("U64") ? 1 : 0;
            bool accept = keccak256(bytes(vm.parseJsonString(json, _key("public_input_canonicality", i, "expect"))))
                == keccak256("accept");
            if (!accept) vm.expectRevert(PublicInputs.NonCanonicalInput.selector);
            this.requireCanonical(word, addressMask, u64Mask);
        }
    }
}
