// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";
import {DropTestBase, MerkleTreeHelper} from "./utils/DropTestBase.sol";

/// @notice Unit, fuzz and vm.warp tests for metadata, the claim window, claims, the bitmap and proofs.
contract TimeLockMerkleDropH03Test is DropTestBase {
    address internal alice = makeAddr("alice");
    address internal bob = makeAddr("bob");

    function setUp() public {
        _setUpDrops();
    }

    /*//////////////////////////////////////////////////////////////
                         CONSTANTS AND METADATA
    //////////////////////////////////////////////////////////////*/

    function test_Constants() public view {
        assertEq(drop.DROP_HOUR(), 3);
        assertEq(drop.UNLOCK_AT(), 1_798_660_800);
        assertEq(drop.EXPIRES_AT(), 1_798_747_200);
        assertEq(drop.EXPIRES_AT() - drop.UNLOCK_AT(), 86_400);
        assertEq(drop.EXPIRES_AT() - drop.UNLOCK_AT(), 24 hours);
        assertEq(drop.MERKLE_ROOT(), 0x9c378e0f6ea13323832f25efa09a44f24ff102f248d421af6697ce35d272e8f1);
        assertEq(drop.OWNER(), 0x293a101C65A367263141E0F354f1c6fCD190CEf3);
        assertEq(drop.owner(), drop.OWNER());
    }

    function test_Metadata() public view {
        assertEq(drop.symbol(), "TLMD03");
        assertEq(drop.name(), "TimeLockMerkleDropH03");
        assertEq(drop.totalSupply(), 0);
    }

    function test_OwnerIsNeverTheDeployer() public view {
        // The test contract deployed `drop`; a launch factory would be in the same position.
        assertTrue(drop.owner() != address(this));
        assertTrue(drop.owner() != tx.origin);
        assertEq(drop.owner(), OWNER);
    }

    function test_PatchedFixtureDiffersOnlyInRoot() public view {
        assertEq(patched.MERKLE_ROOT(), treeRoot);
        assertTrue(treeRoot != PRODUCTION_ROOT);
        assertEq(address(patched).code.length, address(drop).code.length);
        assertEq(patched.DROP_HOUR(), drop.DROP_HOUR());
        assertEq(patched.UNLOCK_AT(), drop.UNLOCK_AT());
        assertEq(patched.EXPIRES_AT(), drop.EXPIRES_AT());
        assertEq(patched.owner(), drop.owner());
    }

    function test_RuntimeFitsEip170() public view {
        assertGt(address(drop).code.length, 0);
        assertLe(address(drop).code.length, 24_576);
    }

    /*//////////////////////////////////////////////////////////////
                               CONSTRUCTOR
    //////////////////////////////////////////////////////////////*/

    function test_Constructor_DeploysBeforeDuringAndAfterTheWindow() public {
        uint256[6] memory times =
            [uint256(1), UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT, uint256(type(uint64).max)];
        for (uint256 i; i < times.length; ++i) {
            vm.warp(times[i]);
            TimeLockMerkleDropH03 fresh = new TimeLockMerkleDropH03();
            assertGt(address(fresh).code.length, 0);
            assertEq(fresh.isWindowOpen(), times[i] >= UNLOCK_AT && times[i] < EXPIRES_AT);
            assertEq(address(fresh).balance, 0);
        }
    }

    function testFuzz_Constructor_NeverRevertsOnTimestamp(uint64 timestamp) public {
        vm.warp(timestamp);
        TimeLockMerkleDropH03 fresh = new TimeLockMerkleDropH03();
        assertGt(address(fresh).code.length, 0);
        assertEq(fresh.totalSupply(), 0);
        assertEq(fresh.owner(), OWNER);
        assertEq(fresh.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    function test_Constructor_IsNotPayable() public {
        vm.deal(address(this), 1 ether);
        bytes memory initCode = type(TimeLockMerkleDropH03).creationCode;
        address created;
        assembly ("memory-safe") {
            created := create(1, add(initCode, 32), mload(initCode))
        }
        assertEq(created, address(0));
    }

    /*//////////////////////////////////////////////////////////////
                                 WINDOW
    //////////////////////////////////////////////////////////////*/

    function test_IsWindowOpen_Boundaries() public {
        vm.warp(UNLOCK_AT - 1);
        assertFalse(drop.isWindowOpen());
        vm.warp(UNLOCK_AT);
        assertTrue(drop.isWindowOpen());
        vm.warp(EXPIRES_AT - 1);
        assertTrue(drop.isWindowOpen());
        vm.warp(EXPIRES_AT);
        assertFalse(drop.isWindowOpen());
    }

    function testFuzz_IsWindowOpen(uint64 timestamp) public {
        vm.warp(timestamp);
        assertEq(drop.isWindowOpen(), timestamp >= UNLOCK_AT && timestamp < EXPIRES_AT);
    }

    /*//////////////////////////////////////////////////////////////
                           CLAIM: BEFORE UNLOCK
    //////////////////////////////////////////////////////////////*/

    function test_Claim_RevertsOneSecondBeforeUnlock() public {
        vm.warp(UNLOCK_AT - 1);

        vm.expectRevert(TimeLockMerkleDropH03.NotYetUnlocked.selector);
        vm.prank(alice);
        patched.claim(0, leaves[0], _proof(0));
        _assertUnclaimed(patched, 0);

        // The contract exactly as built, with the only proof constructible without the leaf set.
        vm.expectRevert(TimeLockMerkleDropH03.NotYetUnlocked.selector);
        vm.prank(alice);
        drop.claim(0, PRODUCTION_ROOT, _noProof());
        _assertUnclaimed(drop, 0);
    }

    function testFuzz_Claim_RevertsBeforeUnlock(uint256 timestamp, uint256 index, uint256 position) public {
        timestamp = bound(timestamp, 0, UNLOCK_AT - 1);
        position = bound(position, 0, TREE_SIZE - 1);
        vm.warp(timestamp);

        vm.expectRevert(TimeLockMerkleDropH03.NotYetUnlocked.selector);
        vm.prank(alice);
        patched.claim(index, leaves[position], _proof(position));
        _assertUnclaimed(patched, index);
    }

    /*//////////////////////////////////////////////////////////////
                          CLAIM: INSIDE THE WINDOW
    //////////////////////////////////////////////////////////////*/

    function test_Claim_SucceedsAtUnlock() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(2);

        vm.expectEmit(true, true, true, true, address(patched));
        emit TimeLockMerkleDropH03.DropClaimed(DROP_HOUR, 7, alice, leaves[2], uint64(UNLOCK_AT));
        vm.prank(alice);
        patched.claim(7, leaves[2], proof);

        _assertClaimed(patched, 7, alice, leaves[2], UNLOCK_AT);
    }

    function test_Claim_SucceedsAtLastSecondOfWindow() public {
        vm.warp(EXPIRES_AT - 1);
        bytes32[] memory proof = _proof(4);

        vm.expectEmit(true, true, true, true, address(patched));
        emit TimeLockMerkleDropH03.DropClaimed(DROP_HOUR, 4, bob, leaves[4], uint64(EXPIRES_AT - 1));
        vm.prank(bob);
        patched.claim(4, leaves[4], proof);

        _assertClaimed(patched, 4, bob, leaves[4], EXPIRES_AT - 1);
    }

    /// @dev Same boundaries on the bytecode exactly as built (unpatched production root).
    function test_Claim_AsBuilt_SucceedsAtUnlockAndAtLastSecond() public {
        vm.warp(UNLOCK_AT);
        vm.expectEmit(true, true, true, true, address(drop));
        emit TimeLockMerkleDropH03.DropClaimed(DROP_HOUR, 0, alice, PRODUCTION_ROOT, uint64(UNLOCK_AT));
        vm.prank(alice);
        drop.claim(0, PRODUCTION_ROOT, _noProof());
        _assertClaimed(drop, 0, alice, PRODUCTION_ROOT, UNLOCK_AT);

        vm.warp(EXPIRES_AT - 1);
        vm.prank(bob);
        drop.claim(1, PRODUCTION_ROOT, _noProof());
        _assertClaimed(drop, 1, bob, PRODUCTION_ROOT, EXPIRES_AT - 1);

        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(bob);
        drop.claim(0, PRODUCTION_ROOT, _noProof());

        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        vm.prank(bob);
        drop.claim(2, PRODUCTION_ROOT, _noProof());
    }

    function test_Claim_EveryLeafOfTheTree() public {
        vm.warp(UNLOCK_AT + 1 hours);
        for (uint256 i; i < TREE_SIZE; ++i) {
            address claimant = vm.addr(i + 1);
            vm.prank(claimant);
            patched.claim(i, leaves[i], _proof(i));
            _assertClaimed(patched, i, claimant, leaves[i], UNLOCK_AT + 1 hours);
        }
        _assertUnclaimed(patched, TREE_SIZE);
        assertEq(patched.totalSupply(), 0);
    }

    function testFuzz_Claim_SucceedsInsideWindow(uint256 timestamp, uint256 index, uint256 position, address claimant)
        public
    {
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        position = bound(position, 0, TREE_SIZE - 1);
        vm.warp(timestamp);
        bytes32[] memory proof = _proof(position);

        vm.expectEmit(true, true, true, true, address(patched));
        emit TimeLockMerkleDropH03.DropClaimed(DROP_HOUR, index, claimant, leaves[position], uint64(timestamp));
        vm.prank(claimant);
        patched.claim(index, leaves[position], proof);

        _assertClaimed(patched, index, claimant, leaves[position], timestamp);
        assertEq(patched.totalSupply(), 0);
    }

    function test_Claim_RejectsEth() public {
        vm.warp(UNLOCK_AT);
        vm.deal(alice, 1 ether);
        bytes memory data = abi.encodeCall(TimeLockMerkleDropH03.claim, (0, leaves[0], _proof(0)));
        vm.prank(alice);
        (bool ok,) = address(patched).call{value: 1 wei}(data);
        assertFalse(ok);
        _assertUnclaimed(patched, 0);
        assertEq(address(patched).balance, 0);
    }

    /*//////////////////////////////////////////////////////////////
                             CLAIM: DUPLICATES
    //////////////////////////////////////////////////////////////*/

    function test_Claim_DuplicateReverts() public {
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        patched.claim(3, leaves[3], _proof(3));

        // Same caller, same leaf.
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(alice);
        patched.claim(3, leaves[3], _proof(3));

        // Another caller, same leaf.
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(bob);
        patched.claim(3, leaves[3], _proof(3));

        // Another caller, another valid leaf, same index.
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(bob);
        patched.claim(3, leaves[1], _proof(1));

        // Later in the window, up to its last second.
        vm.warp(EXPIRES_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(alice);
        patched.claim(3, leaves[3], _proof(3));

        // The first record is untouched by the failed attempts.
        _assertClaimed(patched, 3, alice, leaves[3], UNLOCK_AT);
    }

    function testFuzz_Claim_DuplicateReverts(uint256 index, uint256 first, uint256 second, uint256 gap) public {
        first = bound(first, 0, TREE_SIZE - 1);
        second = bound(second, 0, TREE_SIZE - 1);
        gap = bound(gap, 0, 24 hours - 1);

        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        patched.claim(index, leaves[first], _proof(first));

        vm.warp(UNLOCK_AT + gap);
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        vm.prank(bob);
        patched.claim(index, leaves[second], _proof(second));

        _assertClaimed(patched, index, alice, leaves[first], UNLOCK_AT);
    }

    /*//////////////////////////////////////////////////////////////
                           CLAIM: AFTER EXPIRY
    //////////////////////////////////////////////////////////////*/

    function test_Claim_RevertsAtExpiry() public {
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        vm.prank(alice);
        patched.claim(0, leaves[0], _proof(0));
        _assertUnclaimed(patched, 0);
    }

    function testFuzz_Claim_RevertsAtOrAfterExpiry(uint256 timestamp, uint256 index, uint256 position) public {
        timestamp = bound(timestamp, EXPIRES_AT, type(uint64).max);
        position = bound(position, 0, TREE_SIZE - 1);
        vm.warp(timestamp);

        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        vm.prank(alice);
        patched.claim(index, leaves[position], _proof(position));
        _assertUnclaimed(patched, index);
    }

    function test_ClaimRecordsSurviveExpiry() public {
        vm.warp(EXPIRES_AT - 1);
        vm.prank(alice);
        patched.claim(11, leaves[0], _proof(0));

        vm.warp(EXPIRES_AT + 365 days);
        _assertClaimed(patched, 11, alice, leaves[0], EXPIRES_AT - 1);
    }

    /*//////////////////////////////////////////////////////////////
                           CLAIM: INVALID PROOFS
    //////////////////////////////////////////////////////////////*/

    function test_Claim_InvalidProofReverts() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(1);

        // A leaf that is not in the tree.
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, keccak256("not a leaf"), proof);

        // A leaf of the tree with another leaf's proof.
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, leaves[4], proof);

        // A leaf of the tree with no proof.
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, leaves[1], _noProof());

        // A corrupted sibling.
        bytes32[] memory corrupted = _proof(1);
        corrupted[0] = bytes32(uint256(corrupted[0]) ^ 1);
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, leaves[1], corrupted);

        // A truncated proof.
        bytes32[] memory truncated = new bytes32[](proof.length - 1);
        for (uint256 i; i < truncated.length; ++i) {
            truncated[i] = proof[i];
        }
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, leaves[1], truncated);

        // A proof with one element too many.
        bytes32[] memory extended = new bytes32[](proof.length + 1);
        for (uint256 i; i < proof.length; ++i) {
            extended[i] = proof[i];
        }
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, leaves[1], extended);

        // The production root means nothing to the patched fixture, and the test root nothing as built.
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(1, PRODUCTION_ROOT, _noProof());
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        drop.claim(1, leaves[1], proof);

        // None of it left a trace, and the honest claim still goes through.
        _assertUnclaimed(patched, 1);
        _assertUnclaimed(drop, 1);
        patched.claim(1, leaves[1], proof);
        _assertClaimed(patched, 1, address(this), leaves[1], UNLOCK_AT);
    }

    function testFuzz_Claim_InvalidProofReverts_AsBuilt(
        uint256 timestamp,
        uint256 index,
        bytes32 leaf,
        bytes32[] memory proof
    ) public {
        vm.assume(!MerkleProof.verify(proof, PRODUCTION_ROOT, leaf));
        timestamp = bound(timestamp, UNLOCK_AT, EXPIRES_AT - 1);
        vm.warp(timestamp);

        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        vm.prank(alice);
        drop.claim(index, leaf, proof);
        _assertUnclaimed(drop, index);
    }

    function testFuzz_Claim_InvalidProofReverts_Patched(uint256 index, uint256 position, bytes32 leaf, uint256 flip)
        public
    {
        position = bound(position, 0, TREE_SIZE - 1);
        bytes32[] memory proof = _proof(position);
        vm.warp(UNLOCK_AT);

        // A wrong leaf with a real proof.
        vm.assume(!MerkleProof.verify(proof, treeRoot, leaf));
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(index, leaf, proof);

        // The real leaf with one flipped bit in one sibling.
        uint256 at = bound(flip, 0, proof.length - 1);
        proof[at] = bytes32(uint256(proof[at]) ^ (1 << (flip % 256)));
        vm.expectRevert(TimeLockMerkleDropH03.InvalidProof.selector);
        patched.claim(index, leaves[position], proof);

        _assertUnclaimed(patched, index);
    }

    /*//////////////////////////////////////////////////////////////
                          CLAIM: ORDER OF CHECKS
    //////////////////////////////////////////////////////////////*/

    function test_Claim_OrderOfChecks() public {
        bytes32 bogus = keccak256("bogus");

        // Before unlock, the clock is checked before the proof.
        vm.warp(UNLOCK_AT - 1);
        vm.expectRevert(TimeLockMerkleDropH03.NotYetUnlocked.selector);
        patched.claim(0, bogus, _noProof());

        // Inside the window, a claimed index is reported before a bad proof.
        vm.warp(UNLOCK_AT);
        patched.claim(0, leaves[0], _proof(0));
        vm.expectRevert(TimeLockMerkleDropH03.AlreadyClaimed.selector);
        patched.claim(0, bogus, _noProof());

        // After expiry, the clock is checked before the claimed bit and before the proof.
        vm.warp(EXPIRES_AT);
        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        patched.claim(0, leaves[0], _proof(0));
        vm.expectRevert(TimeLockMerkleDropH03.DropExpired.selector);
        patched.claim(1, bogus, _noProof());
    }

    /*//////////////////////////////////////////////////////////////
                                 BITMAP
    //////////////////////////////////////////////////////////////*/

    function test_Bitmap_WordBoundaries() public {
        vm.warp(UNLOCK_AT);
        uint256[7] memory indexes = [uint256(0), 255, 256, 511, 512, type(uint256).max - 1, type(uint256).max];
        bytes32[] memory proof = _proof(0);

        for (uint256 i; i < indexes.length; ++i) {
            for (uint256 j = i; j < indexes.length; ++j) {
                assertFalse(patched.isClaimed(indexes[j]));
            }
            patched.claim(indexes[i], leaves[0], proof);
            for (uint256 j; j <= i; ++j) {
                assertTrue(patched.isClaimed(indexes[j]));
            }
        }

        // Neighbours of the claimed indexes are untouched.
        _assertUnclaimed(patched, 1);
        _assertUnclaimed(patched, 254);
        _assertUnclaimed(patched, 257);
        _assertUnclaimed(patched, 510);
        _assertUnclaimed(patched, 513);
        _assertUnclaimed(patched, type(uint256).max - 2);
    }

    function test_Bitmap_FillsOneWholeWord() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(0);
        for (uint256 index = 256; index < 512; ++index) {
            patched.claim(index, leaves[0], proof);
        }
        for (uint256 index = 256; index < 512; ++index) {
            assertTrue(patched.isClaimed(index));
        }
        _assertUnclaimed(patched, 255);
        _assertUnclaimed(patched, 512);
    }

    function testFuzz_Bitmap_ClaimMarksOnlyItsIndex(uint256 index, uint256 other) public {
        vm.assume(index != other);
        vm.warp(UNLOCK_AT);

        vm.prank(alice);
        patched.claim(index, leaves[0], _proof(0));

        _assertClaimed(patched, index, alice, leaves[0], UNLOCK_AT);
        _assertUnclaimed(patched, other);

        // The other index is still claimable and does not disturb the first.
        vm.prank(bob);
        patched.claim(other, leaves[1], _proof(1));
        _assertClaimed(patched, other, bob, leaves[1], UNLOCK_AT);
        _assertClaimed(patched, index, alice, leaves[0], UNLOCK_AT);
    }

    function testFuzz_Bitmap_NeighbouringBitsInOneWord(uint256 word, uint8 bitA, uint8 bitB) public {
        vm.assume(bitA != bitB);
        word = bound(word, 0, type(uint256).max >> 8);
        uint256 a = (word << 8) | bitA;
        uint256 b = (word << 8) | bitB;
        vm.warp(UNLOCK_AT);

        patched.claim(a, leaves[2], _proof(2));
        assertTrue(patched.isClaimed(a));
        assertFalse(patched.isClaimed(b));

        patched.claim(b, leaves[2], _proof(2));
        assertTrue(patched.isClaimed(a));
        assertTrue(patched.isClaimed(b));
    }

    function test_ClaimRecord_UnclaimedIsZero() public view {
        _assertUnclaimed(drop, 0);
        _assertUnclaimed(drop, 3);
        _assertUnclaimed(drop, type(uint256).max);
    }

    /*//////////////////////////////////////////////////////////////
                               VERIFY LEAF
    //////////////////////////////////////////////////////////////*/

    function test_VerifyLeaf_EveryLeafOfTheTree() public view {
        for (uint256 i; i < TREE_SIZE; ++i) {
            assertTrue(patched.verifyLeaf(leaves[i], _proof(i)));
            assertFalse(patched.verifyLeaf(leaves[i], _proof((i + 1) % TREE_SIZE)));
            assertFalse(drop.verifyLeaf(leaves[i], _proof(i)));
        }
    }

    function test_VerifyLeaf_IgnoresTimeAndClaimState() public {
        bytes32[] memory proof = _proof(0);
        vm.warp(1);
        assertTrue(patched.verifyLeaf(leaves[0], proof));
        vm.warp(UNLOCK_AT);
        patched.claim(0, leaves[0], proof);
        assertTrue(patched.verifyLeaf(leaves[0], proof));
        vm.warp(EXPIRES_AT + 1);
        assertTrue(patched.verifyLeaf(leaves[0], proof));
        assertFalse(patched.verifyLeaf(keccak256("not a leaf"), proof));
    }

    function testFuzz_VerifyLeaf_MatchesOpenZeppelin_AsBuilt(bytes32 leaf, bytes32[] memory proof) public view {
        assertEq(drop.verifyLeaf(leaf, proof), MerkleProof.verify(proof, PRODUCTION_ROOT, leaf));
    }

    function testFuzz_VerifyLeaf_GeneratedTrees(uint256 size, uint256 salt, uint256 position, bytes32 stranger) public {
        size = bound(size, 1, 33);
        position = bound(position, 0, size - 1);
        bytes32[] memory generated = _sampleLeaves(size, salt);
        bytes32 generatedRoot = MerkleTreeHelper.root(generated);
        TimeLockMerkleDropH03 instance = _deployPatched(generatedRoot);
        bytes32[] memory proof = MerkleTreeHelper.proof(generated, position);

        assertEq(instance.MERKLE_ROOT(), generatedRoot);
        assertTrue(instance.verifyLeaf(generated[position], proof));
        assertTrue(MerkleProof.verify(proof, generatedRoot, generated[position]));
        assertEq(instance.verifyLeaf(stranger, proof), MerkleProof.verify(proof, generatedRoot, stranger));

        // claim() and verifyLeaf() agree.
        vm.warp(UNLOCK_AT);
        vm.prank(alice);
        instance.claim(position, generated[position], proof);
        _assertClaimed(instance, position, alice, generated[position], UNLOCK_AT);
    }

    /*//////////////////////////////////////////////////////////////
                  SPECIFIED PROPERTIES WORTH KNOWING ABOUT
    //////////////////////////////////////////////////////////////*/

    /// @dev The brief makes the leaf an opaque bytes32 checked only against the root. These two tests pin
    /// down what follows from that, so nobody reading a claim record assumes more than the contract
    /// checks. Both are documented in the README under "Security notes".
    function test_Property_LeafIsNotBoundToIndexOrCaller() public {
        vm.warp(UNLOCK_AT);
        bytes32[] memory proof = _proof(0);

        vm.prank(alice);
        patched.claim(0, leaves[0], proof);
        // The same leaf and proof, replayed by someone else at another index.
        vm.prank(bob);
        patched.claim(42, leaves[0], proof);

        _assertClaimed(patched, 0, alice, leaves[0], UNLOCK_AT);
        _assertClaimed(patched, 42, bob, leaves[0], UNLOCK_AT);
    }

    function test_Property_RootWithEmptyProofVerifies() public view {
        // OpenZeppelin's MerkleProof.verify folds the proof over the leaf; with no proof the leaf is
        // compared to the root directly, so the root itself always verifies.
        assertTrue(drop.verifyLeaf(PRODUCTION_ROOT, _noProof()));
        assertTrue(patched.verifyLeaf(treeRoot, _noProof()));
        assertTrue(MerkleProof.verify(_noProof(), PRODUCTION_ROOT, PRODUCTION_ROOT));
    }

    /*//////////////////////////////////////////////////////////////
                             NO ADMIN SURFACE
    //////////////////////////////////////////////////////////////*/

    function test_NoPauseUpgradeMintOrOwnershipFunctions() public {
        bytes[10] memory calls = [
            abi.encodeWithSignature("pause()"),
            abi.encodeWithSignature("unpause()"),
            abi.encodeWithSignature("paused()"),
            abi.encodeWithSignature("transferOwnership(address)", alice),
            abi.encodeWithSignature("renounceOwnership()"),
            abi.encodeWithSignature("upgradeTo(address)", alice),
            abi.encodeWithSignature("upgradeToAndCall(address,bytes)", alice, ""),
            abi.encodeWithSignature("mint(address,uint256)", alice, 1),
            abi.encodeWithSignature("setMerkleRoot(bytes32)", bytes32(uint256(1))),
            abi.encodeWithSignature("initialize()")
        ];
        for (uint256 i; i < calls.length; ++i) {
            vm.prank(OWNER);
            (bool ok,) = address(drop).call(calls[i]);
            assertFalse(ok, "unexpected function");
        }
        // Unknown calldata with value is refused too: only a plain transfer is accepted.
        vm.deal(address(this), 1 ether);
        (bool paid,) = address(drop).call{value: 1 wei}(hex"deadbeef");
        assertFalse(paid);
    }
}
