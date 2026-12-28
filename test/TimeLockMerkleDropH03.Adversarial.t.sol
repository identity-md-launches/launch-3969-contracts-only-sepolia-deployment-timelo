// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Vm} from "forge-std/Vm.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";
import {DropTestBase, MerkleTreeHelper} from "./utils/DropTestBase.sol";

/// @dev The interface as the brief words it, written from the brief and not from the source.
interface IBriefH03 {
    function symbol() external view returns (string memory);
    function totalSupply() external view returns (uint256);
    function isWindowOpen() external view returns (bool);
    function isClaimed(uint256 index) external view returns (bool);
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt);
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) external view returns (bool);
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external;
    function sweepAfterExpiry(address payable to) external;
}

/// @dev Deploys with CREATE2 and tries to use the rights of a deployer, as a launch factory could.
contract Create2Factory {
    function predict(bytes32 salt) public view returns (address) {
        bytes32 codeHash = keccak256(type(TimeLockMerkleDropH03).creationCode);
        return address(uint160(uint256(keccak256(abi.encodePacked(bytes1(0xff), address(this), salt, codeHash)))));
    }

    function deploy(bytes32 salt) external returns (TimeLockMerkleDropH03) {
        return new TimeLockMerkleDropH03{salt: salt}();
    }

    function sweep(TimeLockMerkleDropH03 target) external {
        target.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {}
}

/// @dev Asks a victim to call it, then forwards the call to the vault.
contract Phisher {
    TimeLockMerkleDropH03 private immutable TARGET;

    constructor(TimeLockMerkleDropH03 target) {
        TARGET = target;
    }

    function freeMint() external {
        TARGET.sweepAfterExpiry(payable(address(this)));
    }

    receive() external payable {}
}

/// @dev Forces ETH into an account without calling it.
contract ForceSender {
    constructor(address payable target) payable {
        selfdestruct(target);
    }
}

/// @dev Sends several claims in one transaction.
contract BatchClaimer {
    function claimAll(TimeLockMerkleDropH03 target, uint256[] calldata indexes, bytes32 leaf, bytes32[] calldata proof)
        external
    {
        for (uint256 i; i < indexes.length; ++i) {
            target.claim(indexes[i], leaf, proof);
        }
    }
}

/// @dev A sweep recipient, not the owner, that attacks from its receive hook.
contract HostileRecipient {
    TimeLockMerkleDropH03 private immutable TARGET;
    bytes32 private immutable LEAF;
    bytes32[] private _proof;

    uint256 public received;
    bytes4 public sweepError;
    bytes4 public claimError;
    uint256 public balanceSeenDuringHook = type(uint256).max;

    constructor(TimeLockMerkleDropH03 target, bytes32 leaf, bytes32[] memory proof) {
        TARGET = target;
        LEAF = leaf;
        _proof = proof;
    }

    receive() external payable {
        received += msg.value;
        balanceSeenDuringHook = address(TARGET).balance;
        try TARGET.sweepAfterExpiry(payable(address(this))) {}
        catch (bytes memory reason) {
            sweepError = bytes4(reason);
        }
        try TARGET.claim(77, LEAF, _proof) {}
        catch (bytes memory reason) {
            claimError = bytes4(reason);
        }
    }
}

/// @dev Sends half of what it receives straight back.
contract BouncingRecipient {
    receive() external payable {
        (bool ok,) = msg.sender.call{value: msg.value / 2}("");
        require(ok, "bounce failed");
    }
}

/// @notice Inputs and callers the unit suites do not try: raw logs and return data, storage packing,
/// deployers and phishing, forced ETH, hostile recipients, malformed calldata, extreme proofs and clocks.
contract TimeLockMerkleDropH03AdversarialTest is DropTestBase {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");
    address payable internal recipient = payable(makeAddr("recipient"));

    function setUp() public {
        _setUpDrops();
    }

    /*//////////////////////////////////////////////////////////////
                         THE BRIEF, INDEPENDENTLY
    //////////////////////////////////////////////////////////////*/

    /// @dev 2026-12-30T20:00:00Z from the calendar: 14 leap days between 1970 and 2026, and 30 December
    /// is day 364 of a common year.
    function test_Brief_WindowMatchesTheCalendar() public view {
        uint256 daysTo2026 = (2026 - 1970) * 365 + 14;
        uint256 unlock = (daysTo2026 + 363) * 1 days + 20 hours;
        assertEq(drop.UNLOCK_AT(), unlock);
        assertEq(drop.EXPIRES_AT(), unlock + 1 days);
    }

    function test_Brief_ViewsAnswerThroughTheBriefsInterface() public {
        IBriefH03 vault = IBriefH03(address(patched));
        assertEq(vault.symbol(), "TLMD03");
        assertEq(vault.totalSupply(), 0);
        assertTrue(vault.verifyLeaf(leaves[1], _proof(1)));

        vm.warp(UNLOCK_AT);
        assertTrue(vault.isWindowOpen());
        vm.prank(alice);
        vault.claim(300, leaves[1], _proof(1));
        assertTrue(vault.isClaimed(300));

        // Raw words: the record comes back as (claimant, leaf, claimedAt), in that order.
        (bool ok, bytes memory data) = address(vault).staticcall(abi.encodeCall(IBriefH03.claimRecord, (300)));
        assertTrue(ok);
        assertEq(data, abi.encode(alice, leaves[1], UNLOCK_AT));
        assertEq(vault.totalSupply(), 0, "a claim must mint nothing");
    }

    /// @dev The log as an indexer sees it: one log, the brief's signature, three indexed arguments.
    function test_Brief_DropClaimedRawLog() public {
        vm.warp(EXPIRES_AT - 1);
        vm.recordLogs();
        vm.prank(alice);
        patched.claim(type(uint256).max, leaves[3], _proof(3));
        Vm.Log[] memory logs = vm.getRecordedLogs();

        assertEq(logs.length, 1);
        assertEq(logs[0].emitter, address(patched));
        assertEq(logs[0].topics.length, 4);
        assertEq(logs[0].topics[0], keccak256("DropClaimed(uint8,uint256,address,bytes32,uint64)"));
        assertEq(logs[0].topics[1], bytes32(uint256(3)));
        assertEq(logs[0].topics[2], bytes32(type(uint256).max));
        assertEq(logs[0].topics[3], bytes32(uint256(uint160(alice))));
        assertEq(logs[0].data, abi.encode(leaves[3], EXPIRES_AT - 1));
    }

    /// @dev The bitmap is packed: two indexes share a written slot exactly when they are in the same
    /// group of 256. Read from the storage writes themselves, without assuming a layout.
    function testFuzz_Brief_BitmapIsPacked(uint256 a, uint256 b, bool sameWord) public {
        if (sameWord) b = (a & ~uint256(0xff)) | (b & 0xff);
        vm.assume(a != b);
        vm.warp(UNLOCK_AT);

        bytes32[] memory first = _slotsWrittenByClaim(a);
        bytes32[] memory second = _slotsWrittenByClaim(b);
        assertEq(first.length, 3, "bitmap word, claimant with time, leaf");
        assertEq(second.length, 3, "bitmap word, claimant with time, leaf");

        uint256 shared;
        for (uint256 i; i < first.length; ++i) {
            for (uint256 j; j < second.length; ++j) {
                if (first[i] == second[j]) ++shared;
            }
        }
        assertEq(shared, a >> 8 == b >> 8 ? 1 : 0);
    }

    /// @dev Distinct slots: a slot that holds two fields may be written twice.
    function _slotsWrittenByClaim(uint256 index) internal returns (bytes32[] memory slots) {
        bytes32[] memory proof = _proof(0);
        vm.record();
        patched.claim(index, leaves[0], proof);
        (, bytes32[] memory writes) = vm.accesses(address(patched));

        slots = new bytes32[](writes.length);
        uint256 count;
        for (uint256 i; i < writes.length; ++i) {
            bool known;
            for (uint256 j; j < count; ++j) {
                if (slots[j] == writes[i]) known = true;
            }
            if (!known) slots[count++] = writes[i];
        }
        assembly ("memory-safe") {
            mstore(slots, count)
        }
    }

    /*//////////////////////////////////////////////////////////////
                       DEPLOYER, ORIGIN AND PHISHING
    //////////////////////////////////////////////////////////////*/

    function test_Deployer_FactoryGetsNoRights() public {
        Create2Factory factory = new Create2Factory();
        TimeLockMerkleDropH03 vault = factory.deploy("salt");
        vm.deal(address(vault), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        factory.sweep(vault);

        vm.prank(OWNER);
        vault.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 1 ether);
    }

    /// @dev ETH sent to the predicted address before deployment neither blocks the constructor nor is lost.
    function test_Deployer_PrefundedAddressStillDeploysAndSweeps() public {
        Create2Factory factory = new Create2Factory();
        address predicted = factory.predict("prefunded");
        vm.deal(predicted, 3 ether);

        TimeLockMerkleDropH03 vault = factory.deploy("prefunded");
        assertEq(address(vault), predicted);
        assertEq(address(vault).balance, 3 ether);

        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        vault.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 3 ether);
    }

    /// @dev The owner signs a transaction to a hostile contract: `tx.origin` is the owner, the caller is not.
    function test_Phishing_OwnerAsOriginIsNotEnough() public {
        Phisher phisher = new Phisher(drop);
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.expectRevert(TimeLockMerkleDropH03.NotOwner.selector);
        vm.prank(OWNER, OWNER);
        phisher.freeMint();
        assertEq(address(drop).balance, 1 ether);
    }

    /// @dev Being the owner gives no claim privilege: no early, late, unproven or second claim.
    function test_Owner_HasNoPowerOverClaims() public {
        vm.startPrank(OWNER);
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH03.NotYetUnlocked.selector);
        patched.claim(0, leaves[0], _proof(0));

        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(0, leaves[0], _proof(1));
        vm.stopPrank();

        vm.prank(alice);
        patched.claim(0, leaves[0], _proof(0));

        vm.startPrank(OWNER);
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        patched.claim(0, leaves[0], _proof(0));
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        patched.claim(1, leaves[1], _proof(1));
        vm.stopPrank();
        _assertClaimed(patched, 0, alice, leaves[0], UNLOCK_AT);
    }

    /*//////////////////////////////////////////////////////////////
                             ETH IN AND OUT
    //////////////////////////////////////////////////////////////*/

    /// @dev Forced ETH skips `receive`, and is still counted, gated and swept.
    function test_ForcedEth_IsGatedAndSweptLikeAnyOther() public {
        vm.deal(address(this), 2 ether);
        new ForceSender{value: 2 ether}(payable(address(drop)));
        assertEq(address(drop).balance, 2 ether);

        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH03.NotYetExpired.selector);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);

        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 2 ether);
    }

    /// @dev One wei and the most ETH an account could hold both move whole.
    function test_Sweep_ExtremeAmounts() public {
        vm.warp(EXPIRES_AT);
        uint256[2] memory amounts = [uint256(1), type(uint128).max];
        for (uint256 i; i < amounts.length; ++i) {
            address payable to = payable(vm.addr(100 + i));
            vm.deal(address(drop), amounts[i]);
            vm.prank(OWNER);
            drop.sweepAfterExpiry(to);
            assertEq(to.balance, amounts[i]);
            assertEq(address(drop).balance, 0);
        }
    }

    /// @dev A recipient that is not the owner re-enters both state-changing functions and gains nothing.
    function test_Sweep_HostileRecipientGainsNothing() public {
        HostileRecipient hostile = new HostileRecipient(patched, leaves[0], _proof(0));
        vm.deal(address(patched), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.prank(OWNER);
        patched.sweepAfterExpiry(payable(address(hostile)));

        assertEq(hostile.received(), 1 ether, "paid once");
        assertEq(hostile.balanceSeenDuringHook(), 0, "nothing left to take during the hook");
        assertEq(hostile.sweepError(), ReentrancyGuard.ReentrancyGuardReentrantCall.selector);
        assertEq(hostile.claimError(), TimeLockMerkleDropH03.DropExpired.selector);
        _assertUnclaimed(patched, 77);
    }

    /// @dev ETH sent back during the sweep stays accounted for and can be swept again.
    function test_Sweep_BouncedEthStaysRecoverable() public {
        BouncingRecipient bouncer = new BouncingRecipient();
        vm.deal(address(drop), 4 ether);
        vm.warp(EXPIRES_AT);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(payable(address(bouncer)));
        assertEq(address(bouncer).balance, 2 ether);
        assertEq(address(drop).balance, 2 ether);

        vm.prank(OWNER);
        drop.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 2 ether);
        assertEq(address(drop).balance, 0);
    }

    function test_Sweep_RefusesValue() public {
        vm.deal(address(drop), 1 ether);
        vm.deal(OWNER, 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (bool ok,) =
            address(drop).call{value: 1 wei}(abi.encodeCall(TimeLockMerkleDropH03.sweepAfterExpiry, (recipient)));
        assertFalse(ok);
        assertEq(address(drop).balance, 1 ether);
    }

    /*//////////////////////////////////////////////////////////////
                          CLAIM: ODD SEQUENCES
    //////////////////////////////////////////////////////////////*/

    /// @dev A claim refused as early or as unproven burns nothing: the same claim works afterwards.
    function test_Claim_RefusedAttemptsDoNotBurnTheIndex() public {
        vm.startPrank(alice);
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH03.NotYetUnlocked.selector);
        patched.claim(12, leaves[4], _proof(4));

        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(12, leaves[4], _proof(0));

        patched.claim(12, leaves[4], _proof(4));
        vm.stopPrank();
        _assertClaimed(patched, 12, alice, leaves[4], UNLOCK_AT);
    }

    /// @dev Several claims in one transaction are recorded for the contract that called; a batch with a
    /// repeated index fails as a whole.
    function test_Claim_BatchInOneTransaction() public {
        BatchClaimer batch = new BatchClaimer();
        bytes32[] memory proof = _proof(0);
        vm.warp(UNLOCK_AT);

        uint256[] memory repeated = new uint256[](3);
        (repeated[0], repeated[1], repeated[2]) = (255, 256, 255);
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(alice);
        batch.claimAll(patched, repeated, leaves[0], proof);
        _assertUnclaimed(patched, 255);
        _assertUnclaimed(patched, 256);

        uint256[] memory distinct = new uint256[](2);
        (distinct[0], distinct[1]) = (255, 256);
        vm.prank(alice);
        batch.claimAll(patched, distinct, leaves[0], proof);
        _assertClaimed(patched, 255, address(batch), leaves[0], UNLOCK_AT);
        _assertClaimed(patched, 256, address(batch), leaves[0], UNLOCK_AT);
    }

    /// @dev The clock is compared at full width. A timestamp whose low 64 bits fall inside the window is
    /// still long expired.
    function test_Clock_IsNotTruncatedBeforeTheChecks() public {
        vm.deal(address(patched), 1 ether);
        vm.warp((uint256(1) << 64) + UNLOCK_AT);
        assertEq(block.timestamp, (uint256(1) << 64) + UNLOCK_AT);
        assertFalse(patched.isWindowOpen());
        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        patched.claim(0, leaves[0], _proof(0));
        vm.prank(OWNER);
        patched.sweepAfterExpiry(recipient);
        assertEq(recipient.balance, 1 ether);
    }

    /*//////////////////////////////////////////////////////////////
                        CLAIM: PROOFS AT THE EDGES
    //////////////////////////////////////////////////////////////*/

    /// @dev The zero leaf, what an unset record holds, proves nothing, with or without siblings.
    function testFuzz_Proof_ZeroLeafIsRefused(uint256 index, uint8 length) public {
        bytes32[] memory zeros = new bytes32[](length % 65);
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        drop.claim(index, bytes32(0), zeros);
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(index, bytes32(0), zeros);
    }

    /// @dev Proofs far deeper than any real tree work when right and fail cleanly when one bit is wrong.
    function testFuzz_Proof_DeepTrees(uint256 seed, uint256 depth, uint256 flip) public {
        depth = bound(depth, 1, 256);
        bytes32 leaf = keccak256(abi.encode(seed, "leaf"));
        bytes32[] memory proof = new bytes32[](depth);
        bytes32 node = leaf;
        for (uint256 i; i < depth; ++i) {
            proof[i] = keccak256(abi.encode(seed, i));
            node = MerkleTreeHelper.hashPair(node, proof[i]);
        }
        TimeLockMerkleDropH03 vault = _deployPatched(node);
        vm.warp(UNLOCK_AT);

        uint256 at = flip % depth;
        proof[at] ^= bytes32(uint256(1) << (seed % 256));
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        vault.claim(1, leaf, proof);
        proof[at] ^= bytes32(uint256(1) << (seed % 256));

        vm.prank(bob);
        vault.claim(1, leaf, proof);
        _assertClaimed(vault, 1, bob, leaf, UNLOCK_AT);
    }

    /// @dev Reordering the siblings of a real proof breaks it.
    function test_Proof_ReorderedSiblingsAreRefused() public {
        bytes32[] memory proof = _proof(0);
        (proof[0], proof[1]) = (proof[1], proof[0]);
        assertFalse(patched.verifyLeaf(leaves[0], proof));
        vm.warp(UNLOCK_AT);
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(0, leaves[0], proof);
    }

    /// @dev Calldata cut short anywhere, a proof length or offset that points outside it, and a recipient
    /// with dirty upper bits are all refused with nothing recorded.
    function test_Calldata_MalformedIsRefused() public {
        vm.warp(UNLOCK_AT);
        bytes memory good = abi.encodeCall(TimeLockMerkleDropH03.claim, (5, leaves[0], _proof(0)));
        for (uint256 length; length < good.length; ++length) {
            bytes memory cut = new bytes(length);
            for (uint256 i; i < length; ++i) {
                cut[i] = good[i];
            }
            (bool accepted,) = address(patched).call(cut);
            // Empty calldata is a plain (zero value) transfer, which `receive` accepts.
            assertEq(accepted, length == 0, "cut calldata");
        }
        bytes4 selector = TimeLockMerkleDropH03.claim.selector;
        (bool ok,) =
            address(patched).call(abi.encodePacked(selector, uint256(5), leaves[0], uint256(96), type(uint256).max));
        assertFalse(ok, "endless proof");
        (ok,) = address(patched).call(abi.encodePacked(selector, uint256(5), leaves[0], type(uint256).max, uint256(0)));
        assertFalse(ok, "offset outside calldata");
        _assertUnclaimed(patched, 5);

        // The untouched calldata is the control: it is the cutting that was refused.
        (ok,) = address(patched).call(good);
        assertTrue(ok, "control");
        assertTrue(patched.isClaimed(5));

        vm.deal(address(patched), 1 ether);
        vm.warp(EXPIRES_AT);
        vm.prank(OWNER);
        (ok,) = address(patched)
            .call(
                abi.encodePacked(
                    TimeLockMerkleDropH03.sweepAfterExpiry.selector,
                    (uint256(1) << 160) | uint256(uint160(address(recipient)))
                )
            );
        assertFalse(ok, "dirty recipient");
        assertEq(address(patched).balance, 1 ether);
    }
}
