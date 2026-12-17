// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice Mirrors the Rust `ports::prover::ProofSystem`: the proof system the pool's
///         verifiers speak. Code 0 is invalid, and a new system is appended, so a
///         deployed system keeps its code.
enum ProofSystem {
    Invalid,
    UltraHonkV1
}

/// @notice Mirrors the Rust `profile::DeploymentProfile`: one code for the deployment's
///         choice at every swap point. Code 0 is invalid, and a new profile is
///         appended, so a deployed profile keeps its code.
enum DeploymentProfile {
    Invalid,
    UltraHonkPoseidonV1
}
