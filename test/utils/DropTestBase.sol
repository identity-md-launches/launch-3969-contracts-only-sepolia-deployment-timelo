// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {Test} from "forge-std/Test.sol";
import {TimeLockMerkleDropH03} from "../../src/TimeLockMerkleDropH03.sol";

/// @notice Sorted-pair Merkle tree builder matching OpenZeppelin's `MerkleProof` hashing. Test only.
library MerkleTreeHelper {
    function hashPair(bytes32 a, bytes32 b) internal pure returns (bytes32) {
        return a < b ? keccak256(abi.encode(a, b)) : keccak256(abi.encode(b, a));
    }

    /// @dev An unpaired last node is carried up to the next layer unchanged.
    function nextLayer(bytes32[] memory layer) internal pure returns (bytes32[] memory next) {
        uint256 n = layer.length;
        next = new bytes32[]((n + 1) / 2);
        for (uint256 i; i < n; i += 2) {
            next[i / 2] = i + 1 < n ? hashPair(layer[i], layer[i + 1]) : layer[i];
        }
    }

    function root(bytes32[] memory leaves) internal pure returns (bytes32) {
        require(leaves.length > 0, "no leaves");
        bytes32[] memory layer = leaves;
        while (layer.length > 1) {
            layer = nextLayer(layer);
        }
        return layer[0];
    }

    function proof(bytes32[] memory leaves, uint256 position) internal pure returns (bytes32[] memory out) {
        require(position < leaves.length, "no such leaf");
        bytes32[] memory buffer = new bytes32[](256);
        uint256 count;
        bytes32[] memory layer = leaves;
        while (layer.length > 1) {
            uint256 sibling = position ^ 1;
            if (sibling < layer.length) buffer[count++] = layer[sibling];
            layer = nextLayer(layer);
            position >>= 1;
        }
        out = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            out[i] = buffer[i];
        }
    }
}

/// @notice Shared fixtures for the TimeLockMerkleDropH03 tests.
/// @dev The production `MERKLE_ROOT` is a constant and its leaves are the requester's, not ours, so no
/// multi-level proof against it can be built here. Two fixtures cover that:
/// - `drop`: the contract exactly as built. The only proof constructible against its root without the
///   leaf set is the degenerate one OpenZeppelin's `MerkleProof.verify` accepts: leaf == root with an
///   empty proof.
/// - `patched`: the same runtime bytecode with every occurrence of the 32-byte production root replaced
///   by the root of a known test tree (`vm.etch`). Everything but the root is the production code, so
///   real multi-level proofs exercise the real claim logic.
abstract contract DropTestBase is Test {
    uint8 internal constant DROP_HOUR = 3;
    uint256 internal constant UNLOCK_AT = 1_798_660_800;
    uint256 internal constant EXPIRES_AT = 1_798_747_200;
    bytes32 internal constant PRODUCTION_ROOT = 0x9c378e0f6ea13323832f25efa09a44f24ff102f248d421af6697ce35d272e8f1;
    address internal constant OWNER = 0x293a101C65A367263141E0F354f1c6fCD190CEf3;

    uint256 internal constant TREE_SIZE = 5;

    TimeLockMerkleDropH03 internal drop;
    TimeLockMerkleDropH03 internal patched;
    bytes32[] internal leaves;
    bytes32 internal treeRoot;

    function _setUpDrops() internal {
        drop = new TimeLockMerkleDropH03();
        leaves = _sampleLeaves(TREE_SIZE, 0);
        treeRoot = MerkleTreeHelper.root(leaves);
        patched = _deployPatched(treeRoot);
    }

    /// @dev A sample leaf encoding (double-hashed index and salt). The contract treats leaves as opaque.
    function _sampleLeaves(uint256 count, uint256 salt) internal pure returns (bytes32[] memory out) {
        out = new bytes32[](count);
        for (uint256 i; i < count; ++i) {
            out[i] = keccak256(bytes.concat(keccak256(abi.encode(i, salt))));
        }
    }

    function _proof(uint256 position) internal view returns (bytes32[] memory) {
        return MerkleTreeHelper.proof(leaves, position);
    }

    function _noProof() internal pure returns (bytes32[] memory) {
        return new bytes32[](0);
    }

    function _deployPatched(bytes32 newRoot) internal returns (TimeLockMerkleDropH03 instance) {
        instance = new TimeLockMerkleDropH03();
        _patchRoot(address(instance), newRoot);
    }

    /// @dev Replaces every occurrence of the production root in `target`'s runtime code with `newRoot`.
    function _patchRoot(address target, bytes32 newRoot) internal {
        bytes memory code = target.code;
        bytes32 oldRoot = PRODUCTION_ROOT;
        uint256 replaced;
        for (uint256 i; i + 32 <= code.length; ++i) {
            bytes32 chunk;
            assembly ("memory-safe") {
                chunk := mload(add(add(code, 32), i))
            }
            if (chunk == oldRoot) {
                assembly ("memory-safe") {
                    mstore(add(add(code, 32), i), newRoot)
                }
                ++replaced;
                i += 31;
            }
        }
        require(replaced > 0, "root not found in runtime code");
        vm.etch(target, code);
    }

    function _assertUnclaimed(TimeLockMerkleDropH03 instance, uint256 index) internal view {
        assertFalse(instance.isClaimed(index), "index should be unclaimed");
        (address claimant, bytes32 leaf, uint64 claimedAt) = instance.claimRecord(index);
        assertEq(claimant, address(0), "unclaimed claimant");
        assertEq(leaf, bytes32(0), "unclaimed leaf");
        assertEq(claimedAt, 0, "unclaimed claimedAt");
    }

    function _assertClaimed(
        TimeLockMerkleDropH03 instance,
        uint256 index,
        address expectedClaimant,
        bytes32 expectedLeaf,
        uint256 expectedAt
    ) internal view {
        assertTrue(instance.isClaimed(index), "index should be claimed");
        (address claimant, bytes32 leaf, uint64 claimedAt) = instance.claimRecord(index);
        assertEq(claimant, expectedClaimant, "claimant");
        assertEq(leaf, expectedLeaf, "leaf");
        assertEq(uint256(claimedAt), expectedAt, "claimedAt");
    }
}
