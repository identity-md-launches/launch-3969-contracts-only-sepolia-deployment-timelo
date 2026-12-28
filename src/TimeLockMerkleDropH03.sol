// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {MerkleProof} from "@openzeppelin/contracts/utils/cryptography/MerkleProof.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

/// @title TimeLockMerkleDropH03 (TLMD03)
/// @notice Hour 03 of 24 in the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
/// "Hour 03 - Telegraph Key: Dot, Dash, and Pairwise Distinct Signals".
///
/// A non-token, time-locked Merkle claim vault. A claim records, for one `index`, who presented a leaf
/// of the published Merkle tree and when. Claims are accepted only inside a fixed 24-hour window,
/// `UNLOCK_AT <= block.timestamp < EXPIRES_AT`.
///
/// @dev Design facts a reader should not have to infer:
/// - Standalone and final: no proxy, no delegatecall, no selfdestruct, no pause, no upgrade path.
/// - No protocol token and no fees: `totalSupply()` is always 0 and `claim` moves no value.
/// - Every parameter is a compile-time constant. The constructor takes no arguments, reads no clock and
///   calls no other contract, so it cannot revert on `block.timestamp` (or on anything else but running
///   out of gas or being sent value).
/// - The only privileged function is `sweepAfterExpiry`, which lets `OWNER` move whatever native ETH the
///   contract holds, and only once `block.timestamp >= EXPIRES_AT`. `OWNER` is fixed: it cannot be
///   transferred or renounced, and it has no power over claims.
/// - A leaf is an opaque `bytes32` the caller supplies. The contract checks it against `MERKLE_ROOT` with
///   OpenZeppelin's `MerkleProof.verify` and nothing more: it does not bind the leaf to `index` or to
///   `msg.sender`. See the README ("Security notes") for what that means for consumers of claim records.
contract TimeLockMerkleDropH03 is ReentrancyGuard {
    /*//////////////////////////////////////////////////////////////
                                CONSTANTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Which hour of the 24-hour series this drop is.
    uint8 public constant DROP_HOUR = 3;

    /// @notice First second at which `claim` is accepted: 2026-12-30T20:00:00Z.
    uint256 public constant UNLOCK_AT = 1_798_660_800;

    /// @notice First second at which `claim` is refused again and the sweep opens: 2026-12-31T20:00:00Z.
    /// @dev Exactly `UNLOCK_AT + 86_400`, a 24-hour validity window.
    uint256 public constant EXPIRES_AT = 1_798_747_200;

    /// @notice Root of the Merkle tree of claimable leaves for this hour.
    bytes32 public constant MERKLE_ROOT = 0x9c378e0f6ea13323832f25efa09a44f24ff102f248d421af6697ce35d272e8f1;

    /// @notice The launch owner: the only account allowed to call `sweepAfterExpiry`.
    /// @dev Baked in because the brief fixes a zero-argument constructor. The launch factory is
    /// `msg.sender` of the constructor and must never become the owner, so the address is a constant.
    address public constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    string private constant NAME = "TimeLockMerkleDropH03";
    string private constant SYMBOL = "TLMD03";

    /*//////////////////////////////////////////////////////////////
                                 STORAGE
    //////////////////////////////////////////////////////////////*/

    /// @dev What `claimRecord` returns for a claimed index. `claimant` and `claimedAt` share one slot.
    struct ClaimRecord {
        address claimant;
        uint64 claimedAt;
        bytes32 leaf;
    }

    /// @dev Packed claim bitmap: bit `index % 256` of word `index / 256` is set once `index` is claimed.
    mapping(uint256 word => uint256 bits) private _claimedBitMap;

    /// @dev Claim record per claimed index.
    mapping(uint256 index => ClaimRecord record) private _claimRecords;

    /*//////////////////////////////////////////////////////////////
                                 EVENTS
    //////////////////////////////////////////////////////////////*/

    /// @notice Emitted once per successfully claimed index.
    event DropClaimed(
        uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt
    );

    /// @notice Emitted when the contract receives native ETH through a plain transfer.
    event NativeReceived(address indexed from, uint256 amount);

    /// @notice Emitted when the owner sweeps the native ETH balance after expiry.
    event SweptAfterExpiry(address indexed to, uint256 amount);

    /*//////////////////////////////////////////////////////////////
                                 ERRORS
    //////////////////////////////////////////////////////////////*/

    /// @notice `claim` was called before `UNLOCK_AT`.
    error NotYetUnlocked();

    /// @notice `claim` was called at or after `EXPIRES_AT`.
    error DropExpired();

    /// @notice `claim` was called for an index that is already claimed.
    error AlreadyClaimed();

    /// @notice The proof does not connect the leaf to `MERKLE_ROOT`.
    error InvalidProof();

    /// @notice A caller other than `OWNER` called an owner-only function.
    error NotOwner();

    /// @notice `sweepAfterExpiry` was called before `EXPIRES_AT`.
    error NotYetExpired();

    /// @notice The sweep recipient is the zero address or this contract.
    error InvalidRecipient();

    /// @notice There is no native ETH to sweep.
    error NothingToSweep();

    /// @notice The recipient refused the swept ETH.
    error SweepFailed();

    /*//////////////////////////////////////////////////////////////
                                MODIFIERS
    //////////////////////////////////////////////////////////////*/

    modifier onlyOwner() {
        if (msg.sender != OWNER) revert NotOwner();
        _;
    }

    /*//////////////////////////////////////////////////////////////
                              NATIVE FUNDING
    //////////////////////////////////////////////////////////////*/

    /// @notice Accepts optional native ETH. It stays here until `OWNER` sweeps it after expiry.
    /// @dev Claims never pay out, so ETH sent here is not claimable by anyone; it is only sweepable.
    receive() external payable {
        emit NativeReceived(msg.sender, msg.value);
    }

    /*//////////////////////////////////////////////////////////////
                                  CLAIM
    //////////////////////////////////////////////////////////////*/

    /// @notice Records a claim for `index` by presenting a leaf of the tree and its Merkle proof.
    /// @dev Checks run in this order: `NotYetUnlocked`, `DropExpired`, `AlreadyClaimed`, `InvalidProof`.
    /// No value moves and no external contract is called.
    /// @param index The claim slot to mark; each index can be claimed once.
    /// @param leaf The (already hashed) leaf, as it appears in the Merkle tree.
    /// @param proof Sibling hashes from the leaf up to `MERKLE_ROOT` (sorted-pair hashing).
    function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external {
        if (block.timestamp < UNLOCK_AT) revert NotYetUnlocked();
        if (block.timestamp >= EXPIRES_AT) revert DropExpired();

        uint256 word = index >> 8;
        uint256 mask = 1 << (index & 0xff);
        uint256 bits = _claimedBitMap[word];
        if (bits & mask != 0) revert AlreadyClaimed();

        if (!MerkleProof.verify(proof, MERKLE_ROOT, leaf)) revert InvalidProof();

        // casting to 'uint64' is safe because inside the window block.timestamp < EXPIRES_AT < 2**64.
        // forge-lint: disable-next-line(unsafe-typecast)
        uint64 claimedAt = uint64(block.timestamp);
        _claimedBitMap[word] = bits | mask;
        _claimRecords[index] = ClaimRecord({claimant: msg.sender, claimedAt: claimedAt, leaf: leaf});

        emit DropClaimed(DROP_HOUR, index, msg.sender, leaf, claimedAt);
    }

    /*//////////////////////////////////////////////////////////////
                              OWNER: SWEEP
    //////////////////////////////////////////////////////////////*/

    /// @notice Sends the contract's whole native ETH balance to `to`. Owner only, and only once
    /// `block.timestamp >= EXPIRES_AT`.
    /// @param to Recipient of the balance; not the zero address and not this contract.
    function sweepAfterExpiry(address payable to) external nonReentrant onlyOwner {
        if (block.timestamp < EXPIRES_AT) revert NotYetExpired();
        if (to == address(0) || to == address(this)) revert InvalidRecipient();

        uint256 amount = address(this).balance;
        if (amount == 0) revert NothingToSweep();

        emit SweptAfterExpiry(to, amount);

        (bool ok,) = to.call{value: amount}("");
        if (!ok) revert SweepFailed();
    }

    /*//////////////////////////////////////////////////////////////
                                  VIEWS
    //////////////////////////////////////////////////////////////*/

    /// @notice Human-readable name of this drop.
    function name() external pure returns (string memory) {
        return NAME;
    }

    /// @notice Short identifier of this drop: "TLMD03". This is a label, not a token symbol.
    function symbol() external pure returns (string memory) {
        return SYMBOL;
    }

    /// @notice Always 0: this contract mints and holds no token.
    function totalSupply() external pure returns (uint256) {
        return 0;
    }

    /// @notice The account allowed to call `sweepAfterExpiry`. Fixed for the life of the contract.
    function owner() external pure returns (address) {
        return OWNER;
    }

    /// @notice True while claims are accepted: `UNLOCK_AT <= block.timestamp < EXPIRES_AT`.
    function isWindowOpen() external view returns (bool) {
        return block.timestamp >= UNLOCK_AT && block.timestamp < EXPIRES_AT;
    }

    /// @notice Whether `index` has been claimed.
    function isClaimed(uint256 index) public view returns (bool) {
        return _claimedBitMap[index >> 8] & (1 << (index & 0xff)) != 0;
    }

    /// @notice The stored record of a claim; all zero for an index that is not claimed.
    /// @return claimant The account that called `claim` for `index`.
    /// @return leaf The leaf it presented.
    /// @return claimedAt The block timestamp of the claim.
    function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt) {
        ClaimRecord storage record = _claimRecords[index];
        return (record.claimant, record.leaf, record.claimedAt);
    }

    /// @notice Whether `proof` connects `leaf` to `MERKLE_ROOT`. Independent of time and of claim state.
    function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) external pure returns (bool) {
        return MerkleProof.verify(proof, MERKLE_ROOT, leaf);
    }
}
