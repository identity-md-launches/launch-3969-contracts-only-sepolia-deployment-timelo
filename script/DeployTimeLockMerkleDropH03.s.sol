// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Script} from "forge-std/Script.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";

/// @notice Reviewable deployment of TimeLockMerkleDropH03 for rehearsals on a local or test chain.
/// @dev The contract has no constructor arguments and this script reads no environment variables, so
/// there is nothing to configure. The IMD launch deploys the same creation code through its factory;
/// this script is not part of that launch and signs nothing unless an operator runs it with a key.
contract DeployTimeLockMerkleDropH03 is Script {
    function run() external returns (TimeLockMerkleDropH03 drop) {
        vm.startBroadcast();
        drop = deploy();
        vm.stopBroadcast();
    }

    /// @notice Deploys the drop. Tests call this directly.
    function deploy() public returns (TimeLockMerkleDropH03) {
        return new TimeLockMerkleDropH03();
    }
}
