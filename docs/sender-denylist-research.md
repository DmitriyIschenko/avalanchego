# `sender-denylist` in subnet-evm: research report

A check of a local node setting on a network of five validators (V1–V5) and two read-only nodes (R1, R2).
Base: `v1.15.4`. Runs were made on 2026-12-26 and 2026-12-27.

This report describes the first version, with the list in the chain config (commit `31768cb9b`). Since then the list can also come from a service, the filter in the miner has moved into the mempool, and the linear search is a map lookup. See [sender-denylist-service.md](sender-denylist-service.md).

## 1. Summary

The setting works if all of these conditions hold:

- **every** validator of the chain has the patch and the list;
- when it is enabled, **all** nodes are stopped, including read-only ones, or the network has no unaccepted block with a transaction from a listed address;
- the chain is not brand new: the P-Chain height of the last block already includes its validators.

Transactions from a listed address then stay out of blocks, even if the read-only nodes run without the patch. The network does not diverge.

The setting does **not** work in these cases:

| Case | What happens | Evidence |
|---|---|---|
| At least one validator has no patch | It includes the transaction and the others accept the block. In the test this took 1–11 blocks | test |
| An old validator had already built a block and a read-only node was not stopped | The patched validators receive that block and accept it | test |
| The chain has just been created | A read-only node without the patch can build a block | test |
| The address was removed from the list | The old transaction in R1's mempool is included by itself, without being sent again | test |
| Another sender moves the funds (`transferFrom`, `permit`, a contract) | Only the transaction's sender is checked, so the transfer goes through | code |

This is a mempool and block building filter, not a consensus-level ban.

**Recommended way to enable it:** stop all nodes, including read-only and RPC nodes; upgrade all validators; start; check the log of every validator for a `sender denylist` line with the expected `count`.

## 2. Answers to the questions

**1. Will a transaction sent through a read-only node without the patch get into a block?**
No, if all validators have the patch. R1 accepts the transaction and returns its hash. All five validators receive it by gossip and refuse it. It is absent from 30 blocks, of which every validator built at least one. The exceptions are listed in the table above.
*Confirmed by test (scenario 1, six passes with no exceptions).*

**2. What happens to it next?**

- *Lifetime.* A minute later it is still waiting on R1 (test). It has no time limit: `tx-pool-lifetime` (10 minutes) only clears the non-executable `pool.queue` (`legacypool.go:419`), and this transaction is executable. It disappears when R1 restarts, when its nonce is replaced or used, when the balance is too low or when the pool overflows (code). We did not observe it for much longer than a minute.
- *Regossip.* Yes, every 30 seconds. The refusals in the validators' logs are spaced exactly like that: 23:51:10, 23:51:40, 23:52:10 (test).
- *Visibility.* On R1, `eth_getTransactionByHash` shows it as pending, and the `pending` nonce is one higher than `latest`. A wallet will show it as pending forever, and the address's next transactions will queue behind it. R2 does not know about it: push gossip goes to validators, and only validators pull (`network/p2p/gossip/system.go`, test).

**3. Do read-only nodes without the patch stay in sync?**
Yes. The hashes of all blocks after the upgrade matched on seven nodes in every scenario.
*Confirmed by test.*

**4. What if one validator out of five has no patch?**
The transaction gets into a block. Three series of ten attempts took 2, 3, 3, 5, 4, 3, 5, 3, 4, 1, then 2, 2, 5, 9, 5, 4, 2, 1, 6, 1, then 2, 4, 8, 1, 5, 1, 6, 2, 1, 11 blocks. V5 built all of those blocks and the other nodes accepted them. With equal weight V5 gets a turn every five blocks on average, so longer waits are possible.
*Confirmed by test (scenario 2).*

**5. Is there a way around the two checks?**
We found none within a single patched node (code, `graft/subnet-evm`):

| Path | Why it is closed |
|---|---|
| RPC | `eth/api_backend.go:385` → `LegacyPool.Add` → `add` → `validateTx` (`legacypool.go:780`) |
| Push and pull gossip | `plugin/evm/eth_gossiper.go:121` → the same `Add` |
| Transactions returned after a reorg | `legacypool.go:1550` → `addTxsLocked` → `add` |
| On-disk journal | disabled, `plugin/evm/vm.go:377` |
| Blob transactions | the blob pool is not connected, `eth/backend.go:273–277` |
| Block building | the only path is `miner/miner.go:72` → `commitNewWork`, filtered in `miner/worker.go:255` |

There are ways around it at the network level. All of them follow from block verification being unchanged:

- **An old validator's block.** V5, without a quorum, built a block with the transaction. All validators were then upgraded while R1 kept running. After the start the validators accepted this block: its hash matched the one in V5's log from before the upgrade (test, four runs out of four). If all seven nodes are stopped, the block is lost: unaccepted blocks are kept in memory (`vms/proposervm/vm.go:91`), and the transaction is absent from 30 blocks (test).
- **A new chain.** The builder is chosen from the validators at the P-Chain height of the parent block. If there are none at that height, or the parent is genesis, any node can build the block (`ErrAnyoneCanPropose`, `vms/proposervm/proposer/windower.go:183`). In the test all validators had the patch, but R1 built the first block, with the transaction from the listed address. The window lasts until the first block that records a height with validators. That height lags by about 30 seconds (`RecentlyAcceptedWindowTTL`), but a recently restarted node has no lag, so the window can close earlier. Once it had closed, the same submission no longer worked (test).
- **Another sender.** The filter looks only at who signed the transaction. A token transfer by allowance, a meta-transaction through a relayer and a call to a contract controlled by the address all go through (code, not tested on the network).

**6. What happens to a transaction that was waiting before the shutdown?**

- All nodes stopped: it is lost, because the mempool is not written to disk. It did not get into a block.
- Only the validators stopped: it stays in R1's mempool, is gossiped again and is refused by all five. It did not get into a block. An ordinary transaction waiting next to it was included without being sent again, so the delivery path worked.
- The transaction was already in an unaccepted block: see question 5.

*Confirmed by test (scenario 5).*

**7. Can the validators be upgraded one at a time?**
Yes, the network does not stop or diverge. But the protection starts only after the fifth validator. With 1, 2, 3 and 4 upgraded, the transaction was included after 1–5 blocks, always by a validator that had not been upgraded. With all five, it is absent from 30 blocks. A block built by an old validator just before the end of the upgrade can still be accepted (inferred from question 5, not tested separately).
*Confirmed by test (scenario 6).*

**8. Does the check slow down transaction admission?**
With 1 and 100 addresses the difference is lost in the noise. With 10,000 the check takes about 15 µs longer per transaction. The search is linear (`slices.Contains`) and runs under the pool lock.

| Addresses | `validateTx`, median (minimum), µs | Full admission, median (minimum), µs |
|---|---|---|
| 0 | 34.3 (30.8) | 134.1 (96.1) |
| 1 | 34.9 (31.1) | 130.6 (89.2) |
| 100 | 33.7 (31.6) | 135.9 (78.3) |
| 10,000 | 50.4 (44.5) | 153.7 (114.6) |

Ten interleaved rounds of 4,000 operations, i5-13400F. Other processes were running on the machine, so full admission varies a lot and the first column is more reliable. The patch adds no extra signature recovery: its `types.Sender` call hits the cache.
*Confirmed by benchmark.*

## 3. Scenarios

| Scenario | Expected | Result |
|---|---|---|
| 1. All validators patched | The transaction is not in blocks, nodes in sync | As expected |
| 1 with an empty list (control) | The test fails | As expected, 2 of 2: "denylisted sender's transaction is in block …" |
| 2. V5 without the patch | V5 includes the transaction, one network | As expected in every attempt |
| 3. Removal from the list | A new transaction goes through | As expected. In addition, the old one went through by itself 6–19 s after the validators were ready |
| 4. Transfer to a listed address | Goes through | As expected |
| 5a. Was waiting, all nodes stopped | Not included in a block | As expected, not kept on R1 |
| 5b. Was waiting, R1 kept running | Not included in a block | As expected, kept on R1 |
| 5c. Was in an unaccepted block, R1 kept running | Not included in a block | **Not as expected: included**, 4 of 4 |
| 5d. Was in an unaccepted block, all nodes stopped | Not included in a block | As expected |
| 6. Upgrade one at a time | Protection after the fifth | As expected |
| New chain, all patched (added) | Not included in a block | **Not as expected: included**, R1 built the block |

Scenarios 5c, 5d and "new chain" were added because the first runs showed this behavior. The test records them as known limits.

### How the checks work

- **Who built a block.** Every validator has its own `feeRecipient` and genesis enables `allowFeeRecipients`, so the block's `coinbase` names its builder. In scenarios 1 and 2 this was compared with the `built block` entry in the same node's log.
- **The transaction arrived and was refused.** Every validator's log has `Discarding invalid transaction` with its hash and the text `sender is denied by node policy`. It had not been sent to the validators directly before that.
- **How the transaction was kept waiting (scenario 5).** For 5a and 5b all validators were stopped and it was sent to R1. For 5c and 5d only V5 was left running: with 20% of the weight it builds a block but cannot accept it.

### Deviations from the assignment

- The chain's `log-level` is `trace`, not `debug`. At `debug` a refusal of a gossiped transaction is not visible: the mempool logs it at `trace`, and the gossip log inside the plugin is limited to `Info` (`vms/rpcchainvm/vm_server.go:186`). The node's own level stayed at `debug`.
- The main scenarios start after the P-Chain height has caught up with the creation of the validators. Consensus parameters are the defaults.
- The patch was not changed.

### Failed runs

- The first runs failed because of errors in the test: header fields were not registered, logs were rotated, and refusals were looked for at the wrong level.
- In one run scenario 1 passed, but in scenario 3, which follows it, node V2 did not start within the 10 seconds tmpnet allows. The disk was overloaded: opening the database took 7.4 s and writing `process.json` another 2.4 s. This is unrelated to the patch. The timeout was left alone, and the number of parallel networks was reduced from three to two. The same run exposed a cleanup error that left a node process running, which was fixed.
- In the first full run the "new chain" scenario failed: the window closed before the transaction was sent. The test was rewritten so that the transaction goes into the very first block, and it no longer depends on timing.

## 4. Comparison with other approaches

Based on code and descriptions, without running them.

| | `sender-denylist` | `txAllowList` | `txblocklist` (PR 6584) | `stateUpgrades` with code at the address |
|---|---|---|---|---|
| Idea | The node does not take the address's transactions | Only allowed addresses can send | Everyone except blocked addresses can send | The address gets code and can no longer be a sender |
| Where to install | All validators | All nodes, through genesis or `upgrade.json` | All nodes: a new binary and `upgrade.json` | All nodes, through `upgrade.json` |
| Changes consensus | No | Yes | Yes | Yes |
| Read-only node that is not upgraded | In sync | Diverges at the activation block | Diverges at the activation block | Diverges at the activation block |
| Block with such a transaction | Accepted | Invalid | Invalid | Invalid |
| New address | Config edit and restart of every validator | To block: an administrator revokes the role with a transaction | A `setBlocked` transaction from an administrator or manager | A new `upgrade.json` entry with a future time and a restart of all nodes |
| Undo | Config edit and restart | Transaction | `setNone` transaction | `stateUpgrades` cannot remove code: an empty `code` means "do not change" |

Notes:

- **Why a read-only node diverges.** Activating a precompile writes a nonce, code and roles (`core/state_processor_ext.go:25`), and `stateUpgrades` changes an account (`stateupgrade/state_upgrade.go`). A node that is not upgraded gets a different state root and rejects the block with `invalid merkle root` (`core/block_validator.go:141`).
- **`txAllowList`** is checked in `core/state_transition.go:254` and `core/txpool/validation.go:281`. It is inconvenient for an open network, because every ordinary address has to be allowed.
- **`txblocklist`** was a draft on 2026-12-26, not merged and without approvals. It checks only the sender. An old binary with this key in `upgrade.json` will not start the chain: `unknown precompile config` (`params/extras/precompile_upgrade.go:54`). The PR says nothing about nodes that are not upgraded, so that table row is inferred from the code. Part of the diff was read as a summary.
- **`stateUpgrades`** relies on `ErrSenderNoEOA` (`core/state_transition.go:249`). The mempool does not check this, so such a transaction can sit there while the builder skips it.

Choice: `sender-denylist` suits a quick measure when all validators are under one operator's control. A ban that does not depend on the configuration of every validator needs an approach that changes consensus and upgrades all nodes.

## 5. Running it again

From the repository root, on the `sender-denylist-research` branch:

```bash
B=$PWD/build/denylist-research
VM=srEXiWaHuhNyGwPUi444Tu47ZEDwxTWrbQiuD7FmgSAQ6X7Dy
mkdir -p $B/base $B/patched
git worktree add --detach /tmp/denylist-base v1.15.4
(cd /tmp/denylist-base/graft/subnet-evm && go build -o $B/base/$VM ./plugin)
(cd graft/subnet-evm && go build -o $B/patched/$VM ./plugin)
go build -o $B/avalanchego ./main
```

All scenarios with one command, from `graft/subnet-evm`:

```bash
DENYLIST_BUILD_DIR=$PWD/../../build/denylist-research go test ./tests/denylist \
  -run TestSenderDenylistNetwork -count=1 -parallel 2 -timeout 40m -v
```

- One scenario: `-run 'TestSenderDenylistNetwork/main$'`.
- Control that the test can fail: add `DENYLIST_EMPTY_LIST=1` and run `main`.
- Without `DENYLIST_BUILD_DIR` the test is skipped.
- Benchmark: `go test ./core/txpool/legacypool -run '^$' -bench SenderDenylist`.
- Network data stays in `build/denylist-research/networks` (ignored by git) and can be deleted.

| What | Version |
|---|---|
| Base `v1.15.4` | `bcbf7be7a1f63cae85954a6e8ede1c52b2a8dfbb` |
| Patch | `a5b64b4a6e68438f2dfc785e7b93ec638098f65c` |
| Test and benchmark | `806a1c3fde08066a2a894a7e6796b9d4845d1991`, `9af4052b5da9f9d751745ef7df4313cdf177bd55`, `31768cb9b108fe4f21abdc5be8d5426564414f76` |
| Go | binaries built with 1.27.4; `go.mod` requires 1.26.10 |

Existing tests with the patch: `core/txpool/...`, `miner`, `plugin/evm/...` and the three tests in `sender_denylist_test.go` pass.

## 6. Not tested

- Behavior beyond a few minutes and under load; the lifetime of a transaction on a read-only node is inferred from the code.
- Different validator weights, more than seven nodes, real network latency.
- Bypass through another sender (`permit`, relayers, contracts).
- An old validator's block during a one-at-a-time upgrade.
- State sync, archive nodes, nodes of other versions.
- Typing errors in the config. According to the code an unknown key is silently ignored, so `sender-denylist` in the config of a node **without the patch** gives neither an error nor protection. With the patch, a misspelled key shows up as `count=0`.
- The Bazel targets for the new files were written by hand, and the Bazel build was not run.
- The approaches in section 4 were not run.
