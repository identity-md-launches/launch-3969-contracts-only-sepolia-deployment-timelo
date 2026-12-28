// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";
import {DropTestBase, MerkleTreeHelper} from "./utils/DropTestBase.sol";

/// @dev A recipient that refuses ETH.
contract RefusingSink {
    receive() external payable {
        revert("no thanks");
    }
}

/// @dev Sends random calls to the vault and predicts the outcome of each from a small model of the brief:
/// which error, or success. A call that succeeds when it should fail, fails when it should succeed, or
/// fails for another reason is counted in `mismatches`, which must stay at zero. Unlike a handler that
/// ignores reverts, this one also notices a vault that refuses honest claims or sweeps.
contract ModelHandler is Test {
    uint256 internal constant UNLOCK_AT = 1_798_660_800;
    uint256 internal constant EXPIRES_AT = 1_798_747_200;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;
    bytes4 internal constant SUCCESS = bytes4(0);

    struct Record {
        bool claimed;
        address claimant;
        bytes32 leaf;
        uint256 claimedAt;
    }

    TimeLockMerkleDropH03 internal immutable VAULT;
    address public immutable REFUSING = address(new RefusingSink());
    address payable public immutable SINK = payable(address(uint160(uint256(keccak256("model sink")))));
    bytes32[] internal leaves;
    uint256[] internal pool;

    uint256 public clock;
    uint256 public ethIn;
    uint256 public ethOut;

    uint256 public mismatches;
    bytes4 public mismatchExpected;
    bytes4 public mismatchActual;

    /// @dev How often each outcome (an error selector, or zero for success) was predicted, per function.
    mapping(bytes4 func => mapping(bytes4 outcome => uint256)) public seen;
    mapping(uint256 index => Record) internal records;

    constructor(TimeLockMerkleDropH03 vault, bytes32[] memory leaves_, uint256 startTime) {
        VAULT = vault;
        leaves = leaves_;
        clock = startTime;
        // Few enough indexes to collide often, chosen at the edges of bitmap words.
        pool = [0, 1, 2, 254, 255, 256, 257, 511, 512, 1 << 255, type(uint256).max - 1, type(uint256).max];
    }

    function poolSize() external view returns (uint256) {
        return pool.length;
    }

    function poolAt(uint256 i) external view returns (uint256) {
        return pool[i];
    }

    function record(uint256 index) external view returns (Record memory) {
        return records[index];
    }

    /*//////////////////////////////////////////////////////////////
                                 ACTIONS
    //////////////////////////////////////////////////////////////*/

    function advance(uint256 step) external {
        clock += bound(step, 0, 5 hours);
        vm.warp(clock);
    }

    /// @dev Moves to one second either side of the next boundary, or onto it.
    function approachBoundary(uint256 offset) external {
        uint256 next = clock < UNLOCK_AT ? UNLOCK_AT : EXPIRES_AT;
        uint256 target = next - 1 + offset % 3;
        if (target > clock) clock = target;
        vm.warp(clock);
    }

    function claimWithProof(uint256 indexSeed, uint256 leafSeed, uint256 callerSeed) public {
        uint256 position = leafSeed % leaves.length;
        bytes32[] memory proof = MerkleTreeHelper.proof(leaves, position);
        _claim(pool[indexSeed % pool.length], leaves[position], proof, true, callerSeed);
    }

    function claimWithBrokenProof(uint256 indexSeed, uint256 leafSeed, uint256 breakage, uint256 callerSeed) public {
        uint256 position = leafSeed % leaves.length;
        bytes32 leaf = leaves[position];
        bytes32[] memory proof = MerkleTreeHelper.proof(leaves, position);
        uint256 kind = breakage % 3;
        if (kind == 0) proof[breakage % proof.length] ^= bytes32(uint256(1) << (breakage % 256));
        else if (kind == 1) leaf = ~leaf;
        else proof = new bytes32[](0);
        _claim(pool[indexSeed % pool.length], leaf, proof, false, callerSeed);
    }

    function fund(uint256 amount) external {
        vm.warp(clock);
        amount = bound(amount, 0, 10 ether);
        vm.deal(address(this), amount);
        (bool ok,) = address(VAULT).call{value: amount}("");
        _compare(bytes4(0), SUCCESS, ok, "");
        if (ok) ethIn += amount;
    }

    /// @dev ETH that arrives without a call, as from a block reward or a selfdestruct.
    function forceEth(uint256 amount) external {
        amount = bound(amount, 1, 1 ether);
        vm.deal(address(VAULT), address(VAULT).balance + amount);
        ethIn += amount;
    }

    function sweep(uint256 callerSeed, uint256 recipientSeed) public {
        vm.warp(clock);
        // Half the calls come from the owner, half of all recipients can be paid.
        address caller = callerSeed % 2 == 0 ? OWNER : _caller(callerSeed);
        address[6] memory recipients = [SINK, SINK, SINK, address(0), address(VAULT), REFUSING];
        address to = recipients[recipientSeed % 6];
        uint256 owed = ethIn - ethOut;

        // The brief gates by owner and by time; the order among these checks is the README's.
        bytes4 expected = SUCCESS;
        if (caller != OWNER) expected = TimeLockMerkleDropH03.NotOwner.selector;
        else if (clock < EXPIRES_AT) expected = TimeLockMerkleDropH03.NotYetExpired.selector;
        else if (to == address(0) || to == address(VAULT)) expected = TimeLockMerkleDropH03.InvalidRecipient.selector;
        else if (owed == 0) expected = TimeLockMerkleDropH03.NothingToSweep.selector;
        else if (to == REFUSING) expected = TimeLockMerkleDropH03.SweepFailed.selector;

        vm.prank(caller);
        (bool ok, bytes memory data) =
            address(VAULT).call(abi.encodeCall(TimeLockMerkleDropH03.sweepAfterExpiry, (payable(to))));
        _compare(TimeLockMerkleDropH03.sweepAfterExpiry.selector, expected, ok, data);
        if (expected == SUCCESS) ethOut += owed;
    }

    /*//////////////////////////////////////////////////////////////
                                  MODEL
    //////////////////////////////////////////////////////////////*/

    function _claim(uint256 index, bytes32 leaf, bytes32[] memory proof, bool proven, uint256 callerSeed) private {
        vm.warp(clock);
        address caller = _caller(callerSeed);

        bytes4 expected = SUCCESS;
        if (clock < UNLOCK_AT) expected = TimeLockMerkleDropH03.NotYetUnlocked.selector;
        else if (clock >= EXPIRES_AT) expected = TimeLockMerkleDropH03.DropExpired.selector;
        else if (records[index].claimed) expected = TimeLockMerkleDropH03.AlreadyClaimed.selector;
        else if (!proven) expected = TimeLockMerkleDropH03.InvalidProof.selector;

        vm.prank(caller);
        (bool ok, bytes memory data) =
            address(VAULT).call(abi.encodeCall(TimeLockMerkleDropH03.claim, (index, leaf, proof)));
        _compare(TimeLockMerkleDropH03.claim.selector, expected, ok, data);
        if (expected == SUCCESS) records[index] = Record(true, caller, leaf, clock);
    }

    function _compare(bytes4 func, bytes4 expected, bool ok, bytes memory data) private {
        // A failure with no selector at all is reported as 0xffffffff, never as success.
        bytes4 actual = ok ? SUCCESS : data.length == 4 ? bytes4(data) : bytes4(0xffffffff);
        ++seen[func][expected];
        if (actual != expected) {
            ++mismatches;
            mismatchExpected = expected;
            mismatchActual = actual;
        }
    }

    function _caller(uint256 seed) private pure returns (address) {
        return vm.addr(1 + seed % 8);
    }
}

/// @notice Random call sequences against a model of the brief: every outcome, every record in the pool,
/// and every wei must match after every call.
contract TimeLockMerkleDropH03ModelInvariantTest is DropTestBase {
    ModelHandler internal handler;

    function setUp() public {
        _setUpDrops();
        uint256 startTime = UNLOCK_AT - 2 hours;
        vm.warp(startTime);
        handler = new ModelHandler(patched, leaves, startTime);
        targetContract(address(handler));
    }

    /// @dev No call ever ends differently from the model: nothing forbidden succeeds, nothing allowed is
    /// refused, and each refusal gives the specified error.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 80
    function invariant_EveryOutcomeMatchesTheModel() public view {
        assertEq(
            handler.mismatches(),
            0,
            string.concat(
                "expected ",
                vm.toString(abi.encodePacked(handler.mismatchExpected())),
                ", got ",
                vm.toString(abi.encodePacked(handler.mismatchActual()))
            )
        );
    }

    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 80
    function invariant_VaultHoldsExactlyWhatWasNotSwept() public view {
        assertEq(address(patched).balance, handler.ethIn() - handler.ethOut());
        assertEq(handler.SINK().balance, handler.ethOut());
        assertEq(handler.REFUSING().balance, 0);
        if (handler.clock() < EXPIRES_AT) assertEq(handler.ethOut(), 0);
    }

    /// @dev Claimed and unclaimed alike: bit and record agree with the model for every index in the pool,
    /// so a claim never leaks into a neighbour and never changes once made.
    /// forge-config: default.invariant.runs = 256
    /// forge-config: default.invariant.depth = 80
    function invariant_BitAndRecordAgreeForEveryIndex() public view {
        uint256 size = handler.poolSize();
        for (uint256 i; i < size; ++i) {
            uint256 index = handler.poolAt(i);
            ModelHandler.Record memory expected = handler.record(index);
            if (expected.claimed) {
                _assertClaimed(patched, index, expected.claimant, expected.leaf, expected.claimedAt);
            } else {
                _assertUnclaimed(patched, index);
            }
        }
    }

    /// @dev The handler reaches every outcome of both functions, so the invariants above are not vacuous.
    function test_Handler_ReachesEveryOutcome() public {
        bytes4 claim = TimeLockMerkleDropH03.claim.selector;
        bytes4 sweep = TimeLockMerkleDropH03.sweepAfterExpiry.selector;

        handler.claimWithProof(0, 0, 0);
        handler.approachBoundary(0);
        assertEq(handler.clock(), UNLOCK_AT - 1);
        handler.claimWithProof(0, 0, 0);
        handler.approachBoundary(1);
        assertEq(handler.clock(), UNLOCK_AT);
        for (uint256 breakage; breakage < 3; ++breakage) {
            handler.claimWithBrokenProof(0, 0, breakage, 0);
        }
        handler.claimWithProof(0, 0, 0);
        handler.claimWithProof(0, 1, 1);
        handler.fund(1 ether);
        handler.forceEth(1 ether);
        handler.sweep(0, 0);
        handler.approachBoundary(0);
        assertEq(handler.clock(), EXPIRES_AT - 1);
        handler.claimWithProof(11, 4, 2);
        handler.sweep(0, 0);
        handler.approachBoundary(1);
        assertEq(handler.clock(), EXPIRES_AT);
        handler.claimWithProof(3, 0, 0);
        handler.sweep(1, 0);
        handler.sweep(0, 3);
        handler.sweep(0, 4);
        handler.sweep(0, 5);
        handler.sweep(0, 0);
        handler.sweep(0, 0);

        assertEq(handler.seen(claim, TimeLockMerkleDropH03.NotYetUnlocked.selector), 2);
        assertEq(handler.seen(claim, TimeLockMerkleDropH03.InvalidProof.selector), 3);
        assertEq(handler.seen(claim, TimeLockMerkleDropH03.AlreadyClaimed.selector), 1);
        assertEq(handler.seen(claim, TimeLockMerkleDropH03.DropExpired.selector), 1);
        assertEq(handler.seen(claim, bytes4(0)), 2);
        assertEq(handler.seen(sweep, TimeLockMerkleDropH03.NotYetExpired.selector), 2);
        assertEq(handler.seen(sweep, TimeLockMerkleDropH03.NotOwner.selector), 1);
        assertEq(handler.seen(sweep, TimeLockMerkleDropH03.InvalidRecipient.selector), 2);
        assertEq(handler.seen(sweep, TimeLockMerkleDropH03.SweepFailed.selector), 1);
        assertEq(handler.seen(sweep, TimeLockMerkleDropH03.NothingToSweep.selector), 1);
        assertEq(handler.seen(sweep, bytes4(0)), 1);
        assertEq(handler.ethOut(), 2 ether);

        invariant_EveryOutcomeMatchesTheModel();
        invariant_VaultHoldsExactlyWhatWasNotSwept();
        invariant_BitAndRecordAgreeForEveryIndex();
    }
}
