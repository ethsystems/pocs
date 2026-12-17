// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

/// @notice The creation code of each committed Binius64 build's split verifier: keccak-256 of the
///         creation code of `VerifierFE` and of `Verifier`, by build name. `BiniusDeployer` checks
///         a build's directory against these pins, which do not live in that directory, so a
///         directory holding another build's files does not deploy. `tests/verifier_artifacts.rs`
///         checks that they equal its own pins.
library BiniusBuildPins {
    /// @return fe The `VerifierFE` creation code hash of build `circuit`.
    /// @return verifier The `Verifier` creation code hash of build `circuit`.
    function creation(string memory circuit) internal pure returns (bytes32 fe, bytes32 verifier) {
        bytes32 name = keccak256(bytes(circuit));
        if (name == keccak256("gated-deposit")) {
            return (
                0x2a606d0c5dcbe2cd516c54afd0e35a7acdc32bbd6dddbbca41515e6c934e6eee,
                0xa00220d21ccfe550370c2449dc33857e34b98dd2d81a99a8d1a2a306cbd1e8e3
            );
        }
        if (name == keccak256("gated-transfer")) {
            return (
                0x1a5a7f8742e4b0af6fd29fed5460c47383b9123a9d72bf054a14f336acee4a36,
                0x090c138662a897ac762cc216802f1eb063e59c74a583c564ab4294b1fe123b9d
            );
        }
        if (name == keccak256("gated-withdraw")) {
            return (
                0x597278c8fa4440003a310fdbf1d1c16cdbc0ef374dd702e7f5f98221cdf60276,
                0x57d56f40a4516585a8217d45b4043c7630b4eea046ccad4b585ee04745f336f4
            );
        }
        if (name == keccak256("gated-deposit-v2")) {
            return (
                0x0da8741d40d95dbc5570372ae17c1c27172554a789a1150b7cded720fb35e55d,
                0xf2930ce7f19fb3281921e12d7d4f167814e7616ee8d2bb8959bc25189d2d25f1
            );
        }
        if (name == keccak256("gated-transfer-v2")) {
            return (
                0x0dfbf382b953a42c2b8de648b950b78461e6fca22f307f2dd927c635aa745388,
                0x876125229e5b49d007d42784f545a345ccc5a2d4df9915507820dbf6b59f4b8b
            );
        }
        if (name == keccak256("gated-withdraw-v2")) {
            return (
                0xd90fcf63a025c40725f58b31209475e937663e585c007a5bac6d3af4c10603bf,
                0x662c5ba45e1afe2d502633d5035bfe74c2b6a372baeab1bc6dde045c94457e6a
            );
        }
        if (name == keccak256("withdraw-ungated")) {
            return (
                0x92591fb5f9ee5efdf5b698d2414343d53c9de552e68b6e960a792f7da36a694b,
                0xf101eec4e8d52cb054d20e541ece3901598c99a5c39895de43393b3843b3e94c
            );
        }
        revert(string.concat("shielded-pool-pq: no pinned Binius64 build ", circuit));
    }
}
