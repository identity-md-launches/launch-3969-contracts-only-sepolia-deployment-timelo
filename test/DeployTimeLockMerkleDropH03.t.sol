// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {DeployTimeLockMerkleDropH03} from "../script/DeployTimeLockMerkleDropH03.s.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";

/// @notice The deploy script deploys the contract as built, with nothing to configure.
contract DeployTimeLockMerkleDropH03Test is Test {
    function test_Deploy_ProducesTheContractAsBuilt() public {
        DeployTimeLockMerkleDropH03 script = new DeployTimeLockMerkleDropH03();
        TimeLockMerkleDropH03 drop = script.deploy();

        assertEq(keccak256(address(drop).code), keccak256(type(TimeLockMerkleDropH03).runtimeCode));
        assertEq(drop.symbol(), "TLMD03");
        assertEq(drop.totalSupply(), 0);
        assertEq(drop.DROP_HOUR(), 3);
        assertEq(drop.UNLOCK_AT(), 1_798_660_800);
        assertEq(drop.EXPIRES_AT(), 1_798_747_200);
        assertEq(drop.MERKLE_ROOT(), 0x9c378e0f6ea13323832f25efa09a44f24ff102f248d421af6697ce35d272e8f1);
        assertEq(drop.owner(), 0x293a101C65A367263141E0F354f1c6fCD190CEf3);
        assertTrue(drop.owner() != address(script));
        assertEq(address(drop).balance, 0);
    }

    function testFuzz_Deploy_WorksAtAnyTimestamp(uint64 timestamp) public {
        vm.warp(timestamp);
        TimeLockMerkleDropH03 drop = new DeployTimeLockMerkleDropH03().deploy();
        assertGt(address(drop).code.length, 0);
    }
}
