// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Script, console} from "forge-std/src/Script.sol";
import {BiniusDeployer} from "./BiniusDeployer.sol";

/// @title CheckBiniusAdapter
/// @notice The pool owner's check of a deployed adapter before `setPolicy` or
///         `setUngatedWithdrawVerifier` names it (SPEC.md Verifier split), run against a chain
///         without `--broadcast`. It reads the build's generated `.hex` files.
/// @dev `forge script contracts/script/CheckBiniusAdapter.s.sol --rpc-url <url> --sig
///      "run(address,string,address,address,address,address)" <adapter> <build> <gm0> <gm1> <cap> <fe>`,
///      with the part addresses that `Deploy.s.sol` logged for the adapter (`Gm0`, `Gm1`, `Cap`, `FE`).
contract CheckBiniusAdapter is Script, BiniusDeployer {
    function run(address adapter, string calldata build, address gm0, address gm1, address cap, address fe) external {
        _checkBinius(build, adapter, gm0, gm1, cap, fe);
        console.log(string.concat("BiniusVerifierAdapter matches build ", build));
    }
}
