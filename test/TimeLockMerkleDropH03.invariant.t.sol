// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";
import {DropTestBase, MerkleTreeHelper} from "./utils/DropTestBase.sol";

/// @dev Drives the drop through time with valid and invalid claims, funding and sweeps, and keeps a
/// ledger of what should be true afterwards.
contract DropHandler is Test {
    uint256 internal constant UNLOCK_AT = 1_798_660_800;
    uint256 internal constant EXPIRES_AT = 1_798_747_200;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    TimeLockMerkleDropH03 public immutable DROP;
    address payable public immutable SINK;
    bytes32[] internal leaves;

    uint256 public currentTime;
    uint256 public totalFunded;
    uint256 public totalSwept;
    uint256 public earliestSweep = type(uint256).max;
    uint256 public claimsOutsideWindow;
    uint256 public invalidClaimsAccepted;
    uint256 public duplicateClaimsAccepted;
    uint256 public strangerSweeps;

    uint256[] public claimedIndexes;
    mapping(uint256 index => bool) public ghostClaimed;
    mapping(uint256 index => address) public ghostClaimant;
    mapping(uint256 index => bytes32) public ghostLeaf;
    mapping(uint256 index => uint256) public ghostClaimedAt;

    constructor(TimeLockMerkleDropH03 drop_, bytes32[] memory leaves_, uint256 startTime) {
        DROP = drop_;
        leaves = leaves_;
        currentTime = startTime;
        SINK = payable(address(uint160(uint256(keccak256("drop handler sink")))));
    }

    function claimedCount() external view returns (uint256) {
        return claimedIndexes.length;
    }

    function _syncClock() internal {
        vm.warp(currentTime);
    }

    function _inWindow() internal view returns (bool) {
        return currentTime >= UNLOCK_AT && currentTime < EXPIRES_AT;
    }

    function advanceTime(uint256 step) external {
        currentTime += bound(step, 0, 6 hours);
        _syncClock();
    }

    function jumpToBoundary(uint256 which) external {
        uint256[4] memory boundaries = [UNLOCK_AT - 1, UNLOCK_AT, EXPIRES_AT - 1, EXPIRES_AT];
        uint256 target = boundaries[which % 4];
        if (target > currentTime) currentTime = target;
        _syncClock();
    }

    function claimValid(uint256 index, uint256 position, uint256 callerKey) external {
        _syncClock();
        index = bound(index, 0, 600);
        position = bound(position, 0, leaves.length - 1);
        address caller = vm.addr(bound(callerKey, 1, 1000));
        bytes32[] memory proof = MerkleTreeHelper.proof(leaves, position);

        vm.prank(caller);
        try DROP.claim(index, leaves[position], proof) {
            if (!_inWindow()) ++claimsOutsideWindow;
            if (ghostClaimed[index]) ++duplicateClaimsAccepted;
            ghostClaimed[index] = true;
            ghostClaimant[index] = caller;
            ghostLeaf[index] = leaves[position];
            ghostClaimedAt[index] = currentTime;
            claimedIndexes.push(index);
        } catch {}
    }

    function claimInvalid(uint256 index, bytes32 leaf, bytes32 sibling) external {
        _syncClock();
        index = bound(index, 0, 600);
        bytes32[] memory proof = new bytes32[](1);
        proof[0] = sibling;
        if (DROP.verifyLeaf(leaf, proof)) return;

        try DROP.claim(index, leaf, proof) {
            ++invalidClaimsAccepted;
        } catch {}
    }

    function fund(uint256 amount) external {
        _syncClock();
        amount = bound(amount, 0, 10 ether);
        vm.deal(address(this), amount);
        (bool ok,) = address(DROP).call{value: amount}("");
        if (ok) totalFunded += amount;
    }

    function sweepAsOwner() external {
        _syncClock();
        uint256 balance = address(DROP).balance;
        vm.prank(OWNER);
        try DROP.sweepAfterExpiry(SINK) {
            totalSwept += balance;
            if (currentTime < earliestSweep) earliestSweep = currentTime;
        } catch {}
    }

    function sweepAsStranger(uint256 callerKey) external {
        _syncClock();
        address caller = vm.addr(bound(callerKey, 1, 1000));
        vm.prank(caller);
        try DROP.sweepAfterExpiry(payable(caller)) {
            ++strangerSweeps;
        } catch {}
    }
}

/// @notice Stateful fuzzing: whatever order time, claims, funding and sweeps come in, the window, the
/// claim records and the ETH accounting hold.
contract TimeLockMerkleDropH03InvariantTest is DropTestBase {
    DropHandler internal handler;

    function setUp() public {
        _setUpDrops();
        uint256 startTime = UNLOCK_AT - 3 hours;
        vm.warp(startTime);
        handler = new DropHandler(patched, leaves, startTime);
        targetContract(address(handler));
    }

    /// @dev The handler really does claim, fund and sweep: the invariants below are not vacuous.
    function test_Handler_ReachesClaimsFundingAndSweeps() public {
        handler.claimValid(5, 0, 1);
        assertEq(handler.claimedCount(), 0, "claimed before unlock");

        handler.jumpToBoundary(1);
        handler.claimValid(5, 0, 1);
        handler.claimValid(5, 1, 2);
        handler.claimInvalid(6, keccak256("leaf"), keccak256("sibling"));
        assertEq(handler.claimedCount(), 1);
        assertTrue(patched.isClaimed(5));
        assertFalse(patched.isClaimed(6));

        handler.fund(2 ether);
        handler.sweepAsOwner();
        handler.sweepAsStranger(7);
        assertEq(handler.totalSwept(), 0, "swept before expiry");
        assertEq(address(patched).balance, 2 ether);

        handler.jumpToBoundary(3);
        handler.claimValid(8, 2, 3);
        assertEq(handler.claimedCount(), 1, "claimed after expiry");
        handler.sweepAsStranger(7);
        assertEq(handler.totalSwept(), 0, "swept by a stranger");
        handler.sweepAsOwner();
        assertEq(handler.totalSwept(), 2 ether);
        assertEq(handler.earliestSweep(), EXPIRES_AT);

        invariant_EthIsConserved();
        invariant_NoSweepBeforeExpiryAndNoneByStrangers();
        invariant_ClaimsOnlyInsideWindowWithValidProofOncePerIndex();
        invariant_ClaimRecordsArePermanent();
    }

    function invariant_EthIsConserved() public view {
        assertEq(address(patched).balance, handler.totalFunded() - handler.totalSwept());
        assertEq(handler.SINK().balance, handler.totalSwept());
    }

    function invariant_NoSweepBeforeExpiryAndNoneByStrangers() public view {
        assertEq(handler.strangerSweeps(), 0);
        if (handler.totalSwept() > 0) assertGe(handler.earliestSweep(), EXPIRES_AT);
        if (handler.currentTime() < EXPIRES_AT) assertEq(handler.totalSwept(), 0);
    }

    function invariant_ClaimsOnlyInsideWindowWithValidProofOncePerIndex() public view {
        assertEq(handler.claimsOutsideWindow(), 0);
        assertEq(handler.invalidClaimsAccepted(), 0);
        assertEq(handler.duplicateClaimsAccepted(), 0);
    }

    function invariant_ClaimRecordsArePermanent() public view {
        uint256 count = handler.claimedCount();
        for (uint256 i; i < count; ++i) {
            uint256 index = handler.claimedIndexes(i);
            uint256 claimedAt = handler.ghostClaimedAt(index);
            _assertClaimed(patched, index, handler.ghostClaimant(index), handler.ghostLeaf(index), claimedAt);
            assertGe(claimedAt, UNLOCK_AT);
            assertLt(claimedAt, EXPIRES_AT);
        }
    }

    function invariant_ConstantsNeverChange() public view {
        assertEq(patched.totalSupply(), 0);
        assertEq(patched.owner(), OWNER);
        assertEq(patched.MERKLE_ROOT(), treeRoot);
        assertEq(patched.UNLOCK_AT(), UNLOCK_AT);
        assertEq(patched.EXPIRES_AT(), EXPIRES_AT);
    }
}
