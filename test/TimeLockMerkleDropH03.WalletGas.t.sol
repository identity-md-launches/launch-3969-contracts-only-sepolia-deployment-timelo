// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {TimeLockMerkleDropH03} from "../src/TimeLockMerkleDropH03.sol";
import {DropTestBase} from "./utils/DropTestBase.sol";
import {WalletGas} from "./utils/WalletGas.sol";

/// @dev A recipient that does storage work and emits when it is paid, as a contract wallet or treasury
/// does. If the vault swallowed its out-of-gas failure, its event would be missing at a wallet's gas. It
/// writes enough slots that the 1/64 of the gas the vault keeps back is enough to finish the sweep, so
/// a swallowed failure would really go unnoticed.
contract BookkeepingRecipient {
    uint256 public payments;
    uint256 public constant SLOTS = 20;
    mapping(uint256 slot => uint256 amount) public amounts;

    event Booked(uint256 indexed id, uint256 amount);

    receive() external payable {
        uint256 id = ++payments;
        for (uint256 i; i < SLOTS; ++i) {
            amounts[id * 100 + i] = msg.value;
        }
        emit Booked(id, msg.value);
    }
}

/// @notice Every state-changing entry point does the same work at the lowest gas limit that does not
/// revert (what `eth_estimateGas` returns) as with gas to spare. `sweepAfterExpiry` is the one that
/// catches a failed call; `claim` and `receive` are checked with it because people send them too.
contract TimeLockMerkleDropH03WalletGasTest is DropTestBase, WalletGas {
    address internal alice = makeAddr("alice");

    function setUp() public {
        _setUpDrops();
    }

    function _sweepData(address to) internal pure returns (bytes memory) {
        return abi.encodeCall(TimeLockMerkleDropH03.sweepAfterExpiry, (payable(to)));
    }

    function test_WalletGas_SweepToFreshAccount() public {
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(makeAddr("fresh recipient")));
        assertEq(address(drop).balance, 1 ether, "the check must leave nothing changed");
    }

    function test_WalletGas_SweepToExistingAccount() public {
        address recipient = makeAddr("existing recipient");
        vm.deal(recipient, 1 wei);
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(recipient));
    }

    function test_WalletGas_SweepToContractThatDoesWork() public {
        BookkeepingRecipient recipient = new BookkeepingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);
        assertSameAtWalletGas(OWNER, address(drop), _sweepData(address(recipient)));
    }

    /// @dev At any gas limit the sweep either pays the recipient in full, with the recipient's own work
    /// done, or reverts with everything as it was. There is no in-between.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_Sweep_IsAllOrNothingAtAnyGas(uint256 gasLimit) public {
        gasLimit = bound(gasLimit, 1000, 800_000);
        BookkeepingRecipient recipient = new BookkeepingRecipient();
        vm.deal(address(drop), 1 ether);
        vm.warp(EXPIRES_AT);

        vm.prank(OWNER);
        (bool ok,) = address(drop).call{gas: gasLimit}(_sweepData(address(recipient)));

        assertEq(address(recipient).balance, ok ? 1 ether : 0, "recipient balance");
        assertEq(address(drop).balance, ok ? 0 : 1 ether, "vault balance");
        assertEq(recipient.payments(), ok ? 1 : 0, "recipient's own work");
        assertEq(recipient.amounts(119), ok ? 1 ether : 0, "last write of the recipient's own work");
    }

    function test_WalletGas_ClaimInFreshBitmapWord() public {
        vm.warp(UNLOCK_AT);
        bytes memory data = abi.encodeCall(TimeLockMerkleDropH03.claim, (7, leaves[2], _proof(2)));
        assertSameAtWalletGas(alice, address(patched), data);
        _assertUnclaimed(patched, 7);
    }

    function test_WalletGas_ClaimInUsedBitmapWord() public {
        vm.warp(EXPIRES_AT - 1);
        patched.claim(6, leaves[0], _proof(0));
        bytes memory data = abi.encodeCall(TimeLockMerkleDropH03.claim, (7, leaves[2], _proof(2)));
        assertSameAtWalletGas(alice, address(patched), data);
    }

    /// @dev At any gas limit a claim is either complete (bit and record) or absent.
    /// forge-config: default.fuzz.runs = 1000
    function testFuzz_Claim_IsAllOrNothingAtAnyGas(uint256 gasLimit) public {
        gasLimit = bound(gasLimit, 1000, 200_000);
        vm.warp(UNLOCK_AT);
        bytes memory data = abi.encodeCall(TimeLockMerkleDropH03.claim, (7, leaves[2], _proof(2)));

        vm.prank(alice);
        (bool ok,) = address(patched).call{gas: gasLimit}(data);

        if (ok) _assertClaimed(patched, 7, alice, leaves[2], UNLOCK_AT);
        else _assertUnclaimed(patched, 7);
    }

    function test_WalletGas_PlainFunding() public {
        vm.deal(alice, 1 ether);
        assertSameAtWalletGas(alice, address(drop), 1 ether, "");
    }
}
