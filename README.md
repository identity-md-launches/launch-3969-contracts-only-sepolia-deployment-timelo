# TimeLockMerkleDropH03 (TLMD03)

Hour 03 of 24 in the Secret Santa (#simsanta) hourly Time-Lock Merkle Drop for cee.wtf:
**"Hour 03 — Telegraph Key: Dot, Dash, and Pairwise Distinct Signals"**.

A single standalone Solidity 0.8.24 contract for Sepolia (chain id 11155111). It is a non-token,
time-locked Merkle claim vault: inside one fixed 24-hour window, anyone who presents a leaf of the
published Merkle tree with a valid proof records a claim for an index. Nothing is minted, nothing is
paid out, and no fee is taken.

| | |
|---|---|
| Contract | `TimeLockMerkleDropH03` (`src/TimeLockMerkleDropH03.sol`) |
| Constructor arguments | none |
| Pausable / upgradeable / proxy | no / no / no |
| Protocol token, fees | none (`totalSupply()` is always 0) |
| Privileged functions | one: `sweepAfterExpiry`, owner only, only after expiry |

## Deployment parameters

All of them are compile-time constants. The constructor takes no arguments, reads no clock and calls
no other contract, so it cannot revert on `block.timestamp`; it is not payable.

| Constant | Value | Meaning |
|---|---|---|
| `DROP_HOUR` | `3` | Hour of the series, first topic of every `DropClaimed` event |
| `UNLOCK_AT` | `1798660800` | 2026-12-30T20:00:00Z, first second a claim is accepted |
| `EXPIRES_AT` | `1798747200` | 2026-12-31T20:00:00Z, first second a claim is refused again |
| window | `86400` s | `EXPIRES_AT - UNLOCK_AT`, exactly 24 hours |
| `MERKLE_ROOT` | `0x9c378e0f6ea13323832f25efa09a44f24ff102f248d421af6697ce35d272e8f1` | Root of this hour's tree |
| `OWNER` | `0x293a101C65A367263141E0F354f1c6fCD190CEf3` | The launch owner; the only caller of `sweepAfterExpiry` |
| `symbol()` / `name()` | `"TLMD03"` / `"TimeLockMerkleDropH03"` | Labels, not a token |

Build settings (`foundry.toml`): solc `0.8.24`, EVM version `shanghai`, optimizer on with 200 runs,
`bytecode_hash = "none"`, no `ffi`, no filesystem permissions. The bytecode has no library link
references, no `DELEGATECALL`, no `CALLCODE` and no `SELFDESTRUCT`. Runtime size is about 2.6 kB.

## Interface

```solidity
// claim
function claim(uint256 index, bytes32 leaf, bytes32[] calldata proof) external;

// views
function symbol() external pure returns (string memory);            // "TLMD03"
function name() external pure returns (string memory);              // "TimeLockMerkleDropH03"
function totalSupply() external pure returns (uint256);             // 0
function owner() external pure returns (address);                   // OWNER
function isWindowOpen() external view returns (bool);               // UNLOCK_AT <= now < EXPIRES_AT
function isClaimed(uint256 index) external view returns (bool);
function claimRecord(uint256 index) external view returns (address claimant, bytes32 leaf, uint64 claimedAt);
function verifyLeaf(bytes32 leaf, bytes32[] calldata proof) external pure returns (bool);

// owner, after expiry
function sweepAfterExpiry(address payable to) external;

// optional native funding
receive() external payable;

event DropClaimed(uint8 indexed dropHour, uint256 indexed index, address indexed claimant, bytes32 leaf, uint64 claimedAt);
event NativeReceived(address indexed from, uint256 amount);
event SweptAfterExpiry(address indexed to, uint256 amount);
```

### `claim`

Checks run in this order, and the first that fails decides the error:

1. `block.timestamp < UNLOCK_AT` → `NotYetUnlocked()`
2. `block.timestamp >= EXPIRES_AT` → `DropExpired()`
3. `index` already claimed → `AlreadyClaimed()`
4. `MerkleProof.verify(proof, MERKLE_ROOT, leaf)` is false → `InvalidProof()`

On success the contract sets the index's bit in a packed bitmap (256 indexes per storage word),
stores `claimant = msg.sender`, `leaf` and `claimedAt = uint64(block.timestamp)`, and emits
`DropClaimed(3, index, msg.sender, leaf, claimedAt)`. It moves no value and calls no other contract.

`verifyLeaf` runs the same OpenZeppelin `MerkleProof.verify` (sorted-pair keccak256 hashing) and does
not depend on time or on claim state.

### `sweepAfterExpiry`

Sends the contract's whole native ETH balance to `to`. Checks, in order: no re-entry (OpenZeppelin
`ReentrancyGuard`), caller is `OWNER` (`NotOwner()`), `block.timestamp >= EXPIRES_AT`
(`NotYetExpired()`), `to` is neither the zero address nor the contract itself (`InvalidRecipient()`),
balance is non-zero (`NothingToSweep()`), and the transfer succeeds (`SweepFailed()`). It can be
called again for ETH that arrives later.

## Assumptions

- **Leaves are the requester's.** The brief gives the root, not the leaf set or its encoding. The
  contract therefore treats a leaf as an opaque `bytes32` and checks only that it belongs to the tree.
  The tree must be built for OpenZeppelin `MerkleProof` (sorted pairs, keccak256), for example with
  `@openzeppelin/merkle-tree`.
- **The owner is the launch owner.** The brief fixes a zero-argument constructor and an owner-only
  sweep, so the launch's owner address is a constant. The factory that deploys the contract
  (`msg.sender` of the constructor) and the wallet that sends the launch transaction (`tx.origin`)
  get no rights. Ownership cannot be transferred or renounced: the brief asks for no admin beyond the
  sweep.
- **Native ETH is optional.** The drop works with a zero balance. A plain ETH transfer is accepted
  at any time (`receive()`), is not claimable by anyone, and can only leave through
  `sweepAfterExpiry`.
- **`name()` and `NativeReceived` / `SweptAfterExpiry`** are additions the brief does not list; they
  only describe the contract and make funding and sweeps visible to indexers.
- **Numbers this work chose:** none that affect behaviour. Every time, root and hour comes from the
  brief; the owner comes from the launch.

## Security notes

Read these before relying on a claim record.

1. **A leaf is not bound to an index or to a caller on chain.** As specified, `claim` takes the leaf
   from the caller and verifies it only against the root. Whoever holds any valid `(leaf, proof)`
   pair can claim any unclaimed index, and the same leaf can be recorded at several indexes. A pair
   becomes public the moment its first claim transaction is broadcast, so a claim can be front-run
   and its index taken by someone else. A consumer that needs "this recipient claimed this slot"
   must check the stored `leaf` (and `claimant`, if the leaf commits to one) of `claimRecord(index)`
   against the published leaf set off chain, and ignore records that do not match.
   (`test_Property_LeafIsNotBoundToIndexOrCaller`)
2. **The root itself verifies with an empty proof.** `MerkleProof.verify([], MERKLE_ROOT, MERKLE_ROOT)`
   is true by construction in OpenZeppelin, and likewise any internal node of the tree verifies with
   the tail of a real proof. So an index can be claimed with `leaf = MERKLE_ROOT` and no proof by
   anyone, without knowing a real leaf. The contract does not reject this: with a one-leaf tree the
   root is the leaf, and the brief defines validity as `MerkleProof.verify` and nothing else. The
   off-chain check in note 1 is what filters such records out.
   (`test_Property_RootWithEmptyProofVerifies`)
3. **No value is at stake in a claim.** Claims pay nothing, so notes 1 and 2 affect only the meaning
   of the record, never funds. They would matter if another system paid out from these records
   without the off-chain check.
4. **Timestamps.** The window is judged by `block.timestamp`, which a block proposer can shift by a
   few seconds. Claims sent in the last seconds before `EXPIRES_AT` may land after it and revert.
5. **ETH is locked until expiry.** Anything sent to the contract, on purpose or by mistake, stays
   until `EXPIRES_AT` and then goes wherever the owner sends it. ETH can also be forced into any
   contract without calling it; that is swept the same way.
6. **The owner is fixed.** If the owner key is lost, ETH held by the contract is unrecoverable.
   Claims and views are unaffected, because the owner has no power over them.
7. **Reentrancy.** `claim` makes no external call. `sweepAfterExpiry` emits its event before the
   transfer and is `nonReentrant`; a re-entrant call from the recipient is refused
   (`test_Sweep_ReentrantCallByTheOwnerIsRefused`).

## Operational responsibilities

- **Requester (before the window):** publish the leaf set and each recipient's proof for the root
  above; the contract cannot be given a different root after deployment.
- **Claimants:** claim between 2026-12-30T20:00:00Z and 2026-12-31T19:59:59Z. Use `verifyLeaf` and
  `isClaimed` to pre-check, and `isWindowOpen` to check the clock.
- **Consumers of claim records:** apply the off-chain check in security note 1.
- **Owner (`0x293a…CEf3`):** nothing is required for the drop to work. If the contract holds ETH after
  `EXPIRES_AT`, call `sweepAfterExpiry(to)` to recover it.

## After launch

There is nothing to configure: the contract has no setters and no owner-settable values. The only
post-launch action is the optional sweep above. Open items that belong to the launch, not to this
repository: explorer verification of the deployed contract (settings above), and an independent
adversarial review before anything of value depends on the claim records.

## Tests

```sh
forge build
forge test
forge fmt --check
```

The tests read no environment variables, use no `ffi` and no fork, and pass in any order.

| File | What it proves |
|---|---|
| `test/TimeLockMerkleDropH03.t.sol` | Constants and metadata; constructor succeeds at any timestamp and refuses value; `isWindowOpen` at every boundary; claim reverts at `UNLOCK_AT - 1`, succeeds at `UNLOCK_AT` and `EXPIRES_AT - 1`, reverts at `EXPIRES_AT`; duplicate claims revert; invalid proofs revert and leave no trace; order of checks; bitmap isolation across and within words; `verifyLeaf` equals OpenZeppelin on arbitrary input and on generated trees of 1–33 leaves; no pause, upgrade, mint or ownership functions exist |
| `test/TimeLockMerkleDropH03.Sweep.t.sol` | Funding; sweep refused for the owner before `EXPIRES_AT` (including `EXPIRES_AT - 1`), refused for everyone else at any time, allowed for the owner from `EXPIRES_AT`; invalid recipient, empty balance, rejecting recipient; re-entrant sweep refused; claims never move ETH |
| `test/TimeLockMerkleDropH03.invariant.t.sol` | Stateful fuzzing over time, valid and invalid claims, funding and sweeps: ETH is conserved, no sweep before expiry or by a stranger, claims only inside the window with a valid proof and once per index, claim records never change |
| `test/DeployTimeLockMerkleDropH03.t.sol` | The deploy script produces the contract as built |

**How the proofs are tested.** The production root's leaves are not in this repository, so no
multi-level proof against it can be built here. The tests use two fixtures: the contract exactly as
built (where the only constructible proof is the root with an empty proof, see security note 2), and
the same runtime bytecode with the 32-byte root replaced by the root of a known test tree via
`vm.etch`. The second runs the production claim logic against real multi-level proofs. No test
exercises a real leaf of the production tree; the requester should check one real `(leaf, proof)`
with `verifyLeaf` after launch.

Not run here: Slither, Mythril or any other external analyser. Passing tests are not an audit.

`forge build` prints forge-lint notes that are expected for this design and are not errors:
`block-timestamp` (the brief defines the window by `block.timestamp`), `reentrancy-events` on `claim`
(the "external call" it sees is the internal `MerkleProof.verify` library call; `claim` calls no other
contract) and `reentrancy-eth` on the sweep (the transfer runs inside OpenZeppelin's `nonReentrant`
guard, after the event, with no state of this contract left to update).

## Layout and dependencies

```
src/TimeLockMerkleDropH03.sol            the contract
script/DeployTimeLockMerkleDropH03.s.sol rehearsal deploy script (reads no environment, no arguments)
test/                                    tests and fixtures
lib/forge-std                            forge-std v1.9.7, vendored as plain files
lib/openzeppelin-contracts               OpenZeppelin Contracts v5.4.0 (contracts/ only), vendored as plain files
```

The contract imports `MerkleProof` and `ReentrancyGuard` from OpenZeppelin; both are used through
internal functions only, so the bytecode needs no linking. The launch deploys the creation code
through its factory; the script is only for rehearsals on a local or test chain and broadcasts
nothing unless an operator runs it with their own key.
