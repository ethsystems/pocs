// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {CommonBase} from "forge-std/src/Base.sol";
import {BiniusVerifierAdapter} from "../src/BiniusVerifierAdapter.sol";
import {BiniusBuildPins} from "./BiniusBuildPins.sol";

/// @notice Deploys one Binius64 circuit build from its generated creation code in
///         `contracts/verifiers/<stem>/` (written by `tests/verifier_artifacts.rs`), in the
///         order the split verifier needs: `VerifierFE`, the data contracts, then
///         `Verifier(gm0, gm1, cap, fe)`, whose constructor checks the code hashes of
///         `GMTables_0`, `GMTables_1` and `VerifierFE`, and the size, leading byte and
///         `vk_digest` of `SetupCap` (SPEC.md Verifier split); then the `IUltraVerifier` adapter,
///         bound to the `Verifier`'s runtime code hash. The two `GMTables` are the same for
///         every build, so one pair is deployed and every build's `Verifier` takes it.
///         Before it deploys, it checks that the build's committed `build.toml` names the build
///         and pins the creation code that `BiniusBuildPins` pins for it, and checks the
///         creation code of `VerifierFE` and of `Verifier` and the input count against those
///         pins.
/// @dev Forge deploys bytes rather than compiling the Yul, which uses `verbatim`. The
///      `Verifier` runtime embeds the addresses of its parts, so `build.toml` cannot pin its
///      code hash (SPEC.md Adapter): the adapter binds the hash of the `Verifier` deployed here
///      from the pinned creation code.
abstract contract BiniusDeployer is CommonBase {
    struct BiniusBuild {
        address fe;
        address gm0;
        address gm1;
        address cap;
        address verifier;
        address adapter;
    }

    /// The pins of one build's `build.toml`.
    struct BiniusPins {
        string circuit;
        uint256 inputs;
        bytes32 feCreation;
        bytes32 verifierCreation;
    }

    /// The `GMTables` pair every build's `Verifier` takes, deployed with the first build.
    address private gmTables0;
    address private gmTables1;

    function _buildFile(string memory stem, string memory file) internal view virtual returns (string memory) {
        return string.concat(vm.projectRoot(), "/contracts/verifiers/", stem, "/", file);
    }

    function _hasBuild(string memory stem) internal view returns (bool) {
        return vm.exists(_buildFile(stem, "verifier.hex"));
    }

    function _hexFile(string memory stem, string memory file) internal view returns (bytes memory) {
        return vm.parseBytes(vm.readFile(_buildFile(stem, file)));
    }

    function _pins(string memory stem) internal view returns (BiniusPins memory p) {
        string memory toml = vm.readFile(_buildFile(stem, "build.toml"));
        p.circuit = vm.parseTomlString(toml, ".circuit");
        p.inputs = vm.parseTomlUint(toml, ".inputs");
        p.feCreation = vm.parseBytes32(string.concat("0x", vm.parseTomlString(toml, ".verifier_fe_creation_keccak")));
        p.verifierCreation = vm.parseBytes32(string.concat("0x", vm.parseTomlString(toml, ".verifier_creation_keccak")));
    }

    function _create(bytes memory code) internal returns (address deployed) {
        assembly ("memory-safe") {
            deployed := create(0, add(code, 0x20), mload(code))
        }
        require(deployed != address(0), "shielded-pool-pq: a verifier part's constructor reverted");
    }

    function _deployBinius(string memory stem, uint256 inputCount) internal returns (BiniusBuild memory b) {
        require(
            _hasBuild(stem),
            string.concat(
                "shielded-pool-pq: no generated Binius64 verifier for ",
                stem,
                " (tests/verifier_artifacts.rs writes contracts/verifiers/",
                stem,
                "/ from the build's committed VK)"
            )
        );
        return _deployBinius(stem, inputCount, _anchoredPins(stem));
    }

    /// The pins of build `stem`'s `build.toml`, required to name the build and to equal its
    /// `BiniusBuildPins` pins.
    function _anchoredPins(string memory stem) internal view returns (BiniusPins memory pins) {
        pins = _pins(stem);
        require(
            keccak256(bytes(pins.circuit)) == keccak256(bytes(stem)), "shielded-pool-pq: build.toml names another build"
        );
        (bytes32 fe, bytes32 verifier) = BiniusBuildPins.creation(stem);
        require(
            pins.feCreation == fe && pins.verifierCreation == verifier,
            "shielded-pool-pq: build.toml is not the BiniusBuildPins pin"
        );
    }

    /// The creation code of `VerifierFE` and of `Verifier` of build `stem`, required to equal
    /// `pins`, with `inputCount` required to equal the pinned input count.
    function _pinnedCreation(string memory stem, uint256 inputCount, BiniusPins memory pins)
        internal
        view
        returns (bytes memory fe, bytes memory verifier)
    {
        require(inputCount == pins.inputs, "shielded-pool-pq: the input count is not the build.toml pin");
        fe = _hexFile(stem, "fe.hex");
        require(keccak256(fe) == pins.feCreation, "shielded-pool-pq: fe.hex is not the build.toml pin");
        verifier = _hexFile(stem, "verifier.hex");
        require(
            keccak256(verifier) == pins.verifierCreation, "shielded-pool-pq: verifier.hex is not the build.toml pin"
        );
    }

    function _deployBinius(string memory stem, uint256 inputCount, BiniusPins memory pins)
        internal
        returns (BiniusBuild memory b)
    {
        (bytes memory fe, bytes memory verifier) = _pinnedCreation(stem, inputCount, pins);
        b.fe = _create(fe);
        if (gmTables0 == address(0)) {
            gmTables0 = _create(_hexFile(stem, "gm0.hex"));
            gmTables1 = _create(_hexFile(stem, "gm1.hex"));
        }
        (b.gm0, b.gm1) = (gmTables0, gmTables1);
        b.cap = _create(_hexFile(stem, "cap.hex"));
        b.verifier = _create(abi.encodePacked(verifier, abi.encode(b.gm0, b.gm1, b.cap, b.fe)));
        b.adapter = address(new BiniusVerifierAdapter(b.verifier, b.verifier.codehash, inputCount));
    }

    /// The pool owner's check of a deployed adapter against build `stem` (SPEC.md Verifier
    /// split): (a) the creation code of `VerifierFE` and of `Verifier` against
    /// `BiniusBuildPins`; (b) the `Verifier` rebuilt from that code with the logged parts
    /// `gm0`, `gm1`, `cap` and `fe` against the adapter's verifier, and an adapter built with the
    /// same arguments and the pinned input count against the adapter's own code. It creates
    /// both, so a script runs it against a chain without broadcasting.
    function _checkBinius(string memory stem, address adapter, address gm0, address gm1, address cap, address fe)
        internal
    {
        BiniusPins memory pins = _anchoredPins(stem);
        (, bytes memory verifier) = _pinnedCreation(stem, pins.inputs, pins);
        bytes32 rebuilt = _create(abi.encodePacked(verifier, abi.encode(gm0, gm1, cap, fe))).codehash;
        BiniusVerifierAdapter a = BiniusVerifierAdapter(adapter);
        address deployed = a.verifier();
        require(
            a.verifierCodeHash() == rebuilt && deployed.codehash == rebuilt,
            "shielded-pool-pq: the adapter's verifier is not the build's Verifier with these parts"
        );
        require(
            address(new BiniusVerifierAdapter(deployed, rebuilt, pins.inputs)).codehash == adapter.codehash,
            "shielded-pool-pq: the adapter is not BiniusVerifierAdapter with the build's input count"
        );
    }
}
