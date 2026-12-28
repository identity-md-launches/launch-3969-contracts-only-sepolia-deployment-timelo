// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";
import {DropTestBase} from "./utils/DropTestBase.sol";

/// @dev A recipient that cannot receive ETH.
contract RejectingRecipient {}

/// @dev A contract that pays with `transfer`, which forwards only the 2300 gas stipend.
contract StipendSender {
    function pay(address payable to) external payable {
        to.transfer(msg.value);
    }
}

/// @dev Stands in for the owner (its code is etched at the owner's address) and re-enters the sweep
/// from its receive hook, keeping the reason the inner call was refused.
contract ReentrantOwner {
    TimeLockMerkleDropH03 private immutable DROP;
    bool public reentered;
    bytes4 public innerRevertSelector;

    constructor(TimeLockMerkleDropH03 drop_) {
        DROP = drop_;
    }

    function sweep() external {
        DROP.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {
        if (reentered) return;
        reentered = true;
        try DROP.sweepAfterExpiry(payable(address(this))) {}
        catch (bytes memory reason) {
            innerRevertSelector = bytes4(reason);
        }
    }
}

/// @notice Unit, fuzz and vm.warp tests for native funding and `sweepAfterExpiry` gating.
contract TimeLockMerkleDropH03SweepTest is DropTestBase {
    address internal funder = makeAddr("funder");
    address payable internal recipient = payable(makeAddr("recipient"));
    address internal stranger = makeAddr("stranger");

    function setUp() public {
        _setUpDrops();
        vm.deal(funder, 100 ether);
    }

    function _fund(uint256 amount) internal {
        vm.prank(funder);
        (bool ok,) = address(drop).call{value: amount}("");
        assertTrue(ok, "funding failed");
    }

    /*//////////////////////////////////////////////////////////////
                                 FUNDING
    //////////////////////////////////////////////////////////////*/

    function test_Receive_AcceptsEthBeforeDuringAndAfterTheWindow() public {
        uint256[4] memory times = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.expectEmit(true, true, true, true, address(drop));
            emit TimeLockMerkleDropH03.NativeReceived(funder, 1 ether);
            _fund(1 ether);
        }
        assertEq(address(drop).balance, 4 ether);
    }

    function test_Receive_WorksWithinTheTransferStipend() public {
        StipendSender sender = new StipendSender();
        vm.prank(funder);
        sender.pay{value: 1 ether}(payable(address(drop)));
        assertEq(address(drop).balance, 1 ether);
    }

    function test_ClaimsNeverMoveEth() public {
        vm.prank(funder);
        (bool ok,) = address(patched).call{value: 3 ether}("");
        assertTrue(ok);

        vm.warp(UNLOCK_AT);
        for (uint256 i; i < TREE_SIZE; ++i) {
            address claimant = vm.addr(i + 1);
            vm.prank(claimant);
            patched.claim(i, leaves[i], _proof(i));
            assertEq(claimant.balance, 0);
        }
        assertEq(address(patched).balance, 3 ether);
    }

    /*//////////////////////////////////////////////////////////////
                             SWEEP: TIME GATE
    //////////////////////////////////////////////////////////////*/

    function test_Sweep_RevertsForOwnerBeforeExpiry() public {
        _fund(1 ether);
        uint256[4] memory times = [uint256(1), UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            vm.expectRevert(TimeLockMerkleDropH03.NotYetExpired.selector);
            vm.prank(OWNER);
            drop.sweepAfterExpiry(recipient);
        }
        assertEq(address(drop).balance, 1 ether);
        assertEq(recipient.balance, 0);
    }

    function testFuzz_Sweep_RevertsForOwnerBeforeExpiry(uint256 timestamp, uint96 amount) public {
        timestamp = bound(timestamp, 0, EXPIRES_AT - 1);
        vm.deal(address(drop), amount);
        vm.warp(timestamp);

        vm.expectRevert(TimeLockMerkleDropH03.NotYetExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
        assertEq(address(drop).balance, amount);
    }

    function test_Sweep_SucceedsForOwnerExactlyAtExpiry() public {
        _fund(2 ether);
        vm.warp(EXPIRES_AT);

        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH03.SweptAfterExpiry(recipient, 2 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);

        assertEq(address(drop).balance, 0);
        assertEq(recipient.balance, 2 ether);
    }

    function testFuzz_Sweep_MovesTheWholeBalance(uint256 timestamp, uint96 amount, uint256 recipientKey) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint64).max);
        amount = uint96(bound(amount, 1, type(uint96).max));
        // A fresh key's address: no code, not a precompile.
        address payable to = payable(vm.addr(bound(recipientKey, 1, type(uint128).max)));
        uint256 before = to.balance;
        vm.deal(address(drop), amount);
        vm.warp(timestamp);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(to);

        assertEq(address(drop).balance, 0);
        assertEq(to.balance, before + amount);
    }

    /*//////////////////////////////////////////////////////////////
                            SWEEP: OWNER GATE
    //////////////////////////////////////////////////////////////*/

    function test_Sweep_RevertsForNonOwner() public {
        _fund(1 ether);

        // Before expiry and after it, a stranger is refused as a stranger.
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        vm.prank(stranger);
        drop.sweepAfterExpiry(payable(stranger));

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        vm.prank(stranger);
        drop.sweepAfterExpiry(payable(stranger));

        // Neither the deployer nor the funder has any right to the balance.
        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        drop.sweepAfterExpiry(payable(address(this)));
        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        vm.prank(funder);
        drop.sweepAfterExpiry(payable(funder));

        assertEq(address(drop).balance, 1 ether);
    }

    function testFuzz_Sweep_OnlyOwner(address caller, uint256 timestamp, uint96 amount) public {
        vm.assume(caller != OWNER);
        timestamp = bound(timestamp, 0, type(uint64).max);
        vm.deal(address(drop), amount);
        vm.warp(timestamp);

        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        vm.prank(caller);
        drop.sweepAfterExpiry(recipient);
        assertEq(address(drop).balance, amount);
    }

    /*//////////////////////////////////////////////////////////////
                          SWEEP: OTHER FAILURES
    //////////////////////////////////////////////////////////////*/

    function test_Sweep_RevertsForInvalidRecipient() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT);

        vm.expectRevert(TimeLockMerkleDropH03.InvalidRecipient.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(0)));

        vm.expectRevert(TimeLockMerkleDropH03.InvalidRecipient.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(drop)));

        assertEq(address(drop).balance, 1 ether);
    }

    function test_Sweep_RevertsWhenThereIsNothingToSweep() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH03.NothingToSweep.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
    }

    function test_Sweep_CanRunAgainForEthThatArrivesLater() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);

        vm.expectRevert(TimeLockMerkleDropH03.NothingToSweep.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);

        _fund(0.5 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 1.5 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_Sweep_RevertsWhenRecipientRejectsAndFundsStayRecoverable() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT);
        address payable rejecting = payable(address(new RejectingRecipient()));

        vm.expectRevert(TimeLockMerkleDropH03.SweepFailed.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(rejecting);
        assertEq(address(drop).balance, 1 ether);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 1 ether);
    }

    function test_Sweep_SendsToTheOwnerItself() public {
        _fund(1 ether);
        vm.warp(EXPIRES_AT + 30 days);
        uint256 before = OWNER.balance;
        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(OWNER));
        assertEq(OWNER.balance, before + 1 ether);
    }

    /*//////////////////////////////////////////////////////////////
                            SWEEP: REENTRANCY
    //////////////////////////////////////////////////////////////*/

    function test_Sweep_ReentrantCallByTheOwnerIsRefused() public {
        // Give the owner's address code that re-enters from its receive hook.
        ReentrantOwner implementation = new ReentrantOwner(drop);
        vm.etch(OWNER, address(implementation).code);
        ReentrantOwner reentrantOwner = ReentrantOwner(payable(OWNER));
        uint256 before = OWNER.balance;

        _fund(1 ether);
        vm.warp(EXPIRES_AT);
        reentrantOwner.sweep();

        assertTrue(reentrantOwner.reentered(), "receive hook did not run");
        assertEq(reentrantOwner.innerRevertSelector(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(address(drop).balance, 0);
        assertEq(OWNER.balance, before + 1 ether);

        // The guard is released afterwards: a later sweep of new funds works.
        _fund(1 ether);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 1 ether);
    }

    function test_Sweep_DoesNotTouchClaimRecords() public {
        vm.warp(UNLOCK_AT);
        patched.claim(9, leaves[0], _proof(0));
        vm.deal(address(patched), 1 ether);

        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        patched.sweepAfterExpiry(recipient);

        _assertClaimed(patched, 9, address(this), leaves[0], UNLOCK_AT);
        assertEq(recipient.balance, 1 ether);
    }
}
