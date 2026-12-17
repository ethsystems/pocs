// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Mirrors the Rust `ports::prover::ProofSystem`: the proof system the pool's
///         verifiers speak. Code 0 is invalid, and a new system is appended, so a
///         deployed system keeps its code.
enum ProofSystem {
    Invalid,
    UltraHonkV1,
    Binius64R10V1
}

/// @notice Mirrors the Rust `ports::merkle::TreeCap`: how many leaves the pool and the
///         registry let their LeanIMT trees hold. Code 0 is invalid, and a new cap is
///         appended, so a deployed cap keeps its code.
enum TreeCap {
    Invalid,
    // At most `2^depth` leaves, the depth the circuits prove membership at: 2^32
    // commitments, 2^20 attestations.
    CircuitDepthV1
}

/// @notice Mirrors the Rust `profile::DeploymentProfile`: one code for the deployment's
///         choice at every swap point. Code 0 is invalid, and a new profile is
///         appended, so a deployed profile keeps its code.
enum DeploymentProfile {
    Invalid,
    UltraHonkPoseidonV1,
    Binius64KeccakV1
}

/// @notice The view a verifier exposes to name its proof system. `IUltraVerifier` stays
///         unchanged, so a generated UltraHonk verifier without it is still accepted.
interface IProofSystem {
    function PROOF_SYSTEM() external view returns (ProofSystem);
}

/// @dev Whether `verifier` may serve `system`: it has code, and its `PROOF_SYSTEM()`
///      returns exactly 32 bytes equal to `system`. One without the view (the call
///      reverts or returns other than 32 bytes) passes only under `UltraHonkV1`, as the
///      `bb`-generated verifiers lack it. The code check comes first, because a call to
///      an account without code succeeds and returns no data.
function servesProofSystem(address verifier, ProofSystem system) view returns (bool) {
    if (verifier.code.length == 0) return false;
    (bool ok, bytes memory ret) = verifier.staticcall(abi.encodeCall(IProofSystem.PROOF_SYSTEM, ()));
    if (ok && ret.length == 32) return abi.decode(ret, (uint256)) == uint256(system);
    return system == ProofSystem.UltraHonkV1;
}
