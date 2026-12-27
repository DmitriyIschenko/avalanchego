// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package denylist

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/common/hexutil"
	"github.com/ava-labs/libevm/core/types"
	"github.com/ava-labs/libevm/crypto"
	"github.com/stretchr/testify/require"

	"github.com/ava-labs/avalanchego/chains"
	"github.com/ava-labs/avalanchego/config"
	"github.com/ava-labs/avalanchego/graft/evm/rpc"
	"github.com/ava-labs/avalanchego/graft/subnet-evm/ethclient"
	"github.com/ava-labs/avalanchego/graft/subnet-evm/plugin/evm"
	"github.com/ava-labs/avalanchego/ids"
	"github.com/ava-labs/avalanchego/tests"
	"github.com/ava-labs/avalanchego/tests/fixture/tmpnet"
	"github.com/ava-labs/avalanchego/utils/logging"
	"github.com/ava-labs/avalanchego/vms/platformvm"
	"github.com/ava-labs/avalanchego/vms/platformvm/api"

	ethereum "github.com/ava-labs/libevm"
)

const (
	// buildDirEnv names the directory holding the avalanchego binary and the
	// base/ and patched/ plugin directories. Tests are skipped when it is unset.
	buildDirEnv = "DENYLIST_BUILD_DIR"
	// emptyListEnv makes the main scenario run with an empty denylist. The
	// scenario must then fail, which shows that it can detect inclusion.
	emptyListEnv = "DENYLIST_EMPTY_LIST"
	// serviceEnv makes validators get the list from denylist-service, which is
	// then expected in the build directory, instead of from their chain config.
	serviceEnv = "DENYLIST_SERVICE"
	// loadEnv adds the load scenario. Run it alone, because it uses many cores.
	loadEnv = "DENYLIST_LOAD"

	base    = "base"
	patched = "patched"

	numValidators = 5
	numNodes      = 7 // V1-V5 validate, R1-R2 are read-only
	r1            = 5
	r2            = 6

	chainID  = 99999
	deniedBy = "sender is denied by node policy"

	pollInterval  = 100 * time.Millisecond
	eventTimeout  = 90 * time.Second
	healthTimeout = 3 * time.Minute

	// Blocks that must be built before absence of a transaction is asserted.
	minBlocks = 30
	maxBlocks = 200
)

var token = new(big.Int).Exp(big.NewInt(10), big.NewInt(18), nil)

func tokens(n int64) *big.Int { return new(big.Int).Mul(big.NewInt(n), token) }

type account struct {
	key  *ecdsa.PrivateKey
	addr common.Address
}

func newAccount(t *testing.T) account {
	key, err := crypto.GenerateKey()
	require.NoError(t, err)
	return account{key: key, addr: crypto.PubkeyToAddress(key.PublicKey)}
}

// testNet is a seven-node network running one subnet-evm chain.
type testNet struct {
	t        *testing.T
	require  *require.Assertions
	ctx      context.Context
	log      logging.Logger
	buildDir string
	net      *tmpnet.Network
	subnet   *tmpnet.Subnet
	nodes    []*tmpnet.Node
	logStart map[int]int64
	pids     map[int]int
	service  *service // nil if the list is in the chain config
	// pluginLog is the log level of the chain set by configure.
	pluginLog string

	funder, denied, allowed, recipient account
}

func nodeName(i int) string {
	if i < numValidators {
		return fmt.Sprintf("V%d", i+1)
	}
	return fmt.Sprintf("R%d", i-numValidators+1)
}

// feeRecipient is unique per validator, so a block's coinbase names its builder.
func feeRecipient(i int) common.Address {
	return common.BigToAddress(big.NewInt(int64(0xb10c00 + i + 1)))
}

func validators() []int { return []int{0, 1, 2, 3, 4} }
func allNodes() []int   { return []int{0, 1, 2, 3, 4, r1, r2} }

// newTestNet boots the network with the base plugin on the read-only nodes and
// the given plugin on the validators. A patched validator denies n.denied. In
// that case genesis funds n.denied, so that it can send the first transaction.
func newTestNet(t *testing.T, name, plugin string) *testNet {
	buildDir := os.Getenv(buildDirEnv)
	if buildDir == "" {
		t.Skipf("%s is not set", buildDirEnv)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 25*time.Minute)
	t.Cleanup(cancel)

	n := &testNet{
		t: t, require: require.New(t), ctx: ctx, buildDir: buildDir,
		log:       tests.NewLogger(name, logging.Warn),
		nodes:     tmpnet.NewNodesOrPanic(numNodes),
		logStart:  map[int]int64{},
		pluginLog: "trace",
		pids:      map[int]int{},
		funder:    newAccount(t),
		denied:    newAccount(t),
		allowed:   newAccount(t),
		recipient: newAccount(t),
	}
	if os.Getenv(serviceEnv) != "" {
		n.service = newService(t, buildDir)
	}
	deniedBalance := new(big.Int)
	if plugin == patched {
		deniedBalance = tokens(100)
	}
	genesis := fmt.Sprintf(`{
		"config": {
			"chainId": %d,
			"allowFeeRecipients": true,
			"feeConfig": {
				"gasLimit": 20000000, "minBaseFee": 1000000000, "targetGas": 100000000,
				"baseFeeChangeDenominator": 48, "minBlockGasCost": 0, "maxBlockGasCost": 10000000,
				"targetBlockRate": 2, "blockGasCostStep": 500000
			},
			"warpConfig": {"blockTimestamp": 1607144400}
		},
		"alloc": {"%s": {"balance": "0x52B7D2DCC80CD2E4000000"}, "%s": {"balance": "%#x"}},
		"timestamp": "0x5FCB13D0", "gasLimit": "0x1312D00", "difficulty": "0x0"
	}`, chainID, n.funder.addr.Hex(), n.denied.addr.Hex(), deniedBalance)

	validatorIDs := make([]ids.NodeID, numValidators)
	for i := range validatorIDs {
		validatorIDs[i] = n.nodes[i].NodeID
	}
	n.subnet = &tmpnet.Subnet{
		Name:         "denylist",
		Chains:       []*tmpnet.Chain{{VMID: evm.ID, Genesis: []byte(genesis), Config: `{"log-level":"debug"}`}},
		ValidatorIDs: validatorIDs,
	}
	n.net = &tmpnet.Network{
		Owner:   "sender-denylist-" + name,
		Nodes:   n.nodes,
		Subnets: []*tmpnet.Subnet{n.subnet},
		DefaultFlags: tmpnet.FlagsMap{
			config.LogLevelKey: logging.Debug.String(),
			// Keep each log in one file, because the test reads them (MB).
			config.LogRotaterMaxSizeKey: "1024",
		},
		DefaultRuntimeConfig: n.runtime(base),
	}
	t.Cleanup(n.stopAll)

	// This follows Network.Bootstrap, but sets per-node configuration as soon
	// as the chain ID is known, which avoids another restart of every node.
	n.require.NoError(n.net.EnsureDefaultConfig(ctx, n.log))
	n.require.NoError(n.net.Create(filepath.Join(buildDir, "networks")))
	boot := n.nodes[0]
	boot.Flags[config.SybilProtectionEnabledKey] = "false"
	n.require.NoError(n.net.StartNodes(ctx, n.log, boot))
	_, err := n.net.CreateSubnets(ctx, n.log, boot)
	n.require.NoError(err)
	delete(boot.Flags, config.SybilProtectionEnabledKey)
	n.require.NoError(boot.Stop(ctx))
	for i := range n.nodes {
		if plugin == patched && i < numValidators {
			n.configure(i, patched, []common.Address{n.denied.addr})
		} else {
			n.configure(i, base, nil)
		}
		// tmpnet only sets this for validators.
		n.nodes[i].Flags[config.TrackSubnetsKey] = n.subnet.SubnetID.String()
	}
	n.start(allNodes()...)

	// The read-only nodes must not validate the tested subnet.
	current, err := platformvm.NewClient(n.nodes[0].GetAccessibleURI()).GetCurrentValidators(ctx, n.subnet.SubnetID, nil)
	n.require.NoError(err)
	actual := map[ids.NodeID]uint64{}
	for _, v := range current {
		actual[v.NodeID] = v.Weight
	}
	n.require.Len(actual, numValidators)
	for _, id := range validatorIDs {
		n.require.Equal(current[0].Weight, actual[id], "validators must have equal weight")
	}
	n.t.Cleanup(func() { n.t.Logf("finished %s", time.Now().Format(time.TimeOnly)) })
	n.logf("network dir %s; P-Chain lists V1-V5 with equal weight, R1 and R2 absent", n.net.Dir)
	return n
}

func (n *testNet) logf(format string, args ...any) {
	n.t.Helper()
	n.t.Logf("RESULT "+format, args...)
}

func (n *testNet) runtime(plugin string) tmpnet.NodeRuntimeConfig {
	pluginDir := filepath.Join(n.buildDir, plugin)
	if plugin == patched && n.service != nil {
		pluginDir = n.service.pluginDir()
	}
	return tmpnet.NodeRuntimeConfig{Process: &tmpnet.ProcessRuntimeConfig{
		AvalancheGoPath: filepath.Join(n.buildDir, "avalanchego"),
		PluginDir:       pluginDir,
	}}
}

// configure selects the plugin and chain config node i uses on its next start.
func (n *testNet) configure(i int, plugin string, denylist []common.Address) {
	// The mempool logs a refused transaction only at trace level. The p2p gossip
	// logger inside the plugin is fixed at info, so debug would show nothing.
	cfg := map[string]any{"log-level": n.pluginLog}
	if i < numValidators {
		cfg["feeRecipient"] = feeRecipient(i).Hex()
	}
	switch {
	case denylist == nil:
	case n.service != nil:
		n.service.set(denylist...)
		cfg["sender-denylist-url"] = n.service.url()
		cfg["sender-denylist-token-file"] = n.service.tokenFile(i)
	default:
		cfg["sender-denylist"] = denylist
	}
	cfgBytes, err := json.Marshal(cfg)
	n.require.NoError(err)
	content, err := json.Marshal(map[string]chains.ChainConfig{n.chain(): {Config: cfgBytes}})
	n.require.NoError(err)
	n.nodes[i].Flags[config.ChainConfigContentKey] = base64.StdEncoding.EncodeToString(content)
	runtime := n.runtime(plugin)
	n.nodes[i].RuntimeConfig = &runtime
}

func (n *testNet) chain() string { return n.subnet.Chains[0].ChainID.String() }

func (n *testNet) chainLog(i int) string {
	return filepath.Join(n.nodes[i].DataDir, "logs", n.chain()+".log")
}

func (n *testNet) start(indices ...int) {
	ctx, cancel := context.WithTimeout(n.ctx, healthTimeout)
	defer cancel()
	nodes := make([]*tmpnet.Node, 0, len(indices))
	for _, i := range indices {
		n.logStart[i] = 0
		if info, err := os.Stat(n.chainLog(i)); err == nil {
			n.logStart[i] = info.Size()
		}
		n.require.NoError(n.net.StartNode(ctx, n.nodes[i]), nodeName(i))
		n.pids[i] = n.readPID(i)
		nodes = append(nodes, n.nodes[i])
	}
	n.require.NoError(tmpnet.WaitForHealthyNodes(ctx, n.log, nodes))
	// Health covers the node; also wait for the chain to serve requests.
	for _, i := range indices {
		n.eventually(nodeName(i)+" serves the chain", func() bool {
			_, err := n.tryHeight(i)
			return err == nil
		})
	}
}

func (n *testNet) readPID(i int) int {
	raw, err := os.ReadFile(filepath.Join(n.nodes[i].DataDir, config.DefaultProcessContextFilename))
	n.require.NoError(err)
	var pc struct {
		PID int `json:"pid"`
	}
	n.require.NoError(json.Unmarshal(raw, &pc))
	n.require.NotZero(pc.PID)
	return pc.PID
}

// exited reports whether a process is gone. A child that this test process has
// not reaped yet counts as gone.
func exited(pid int) bool {
	if errors.Is(syscall.Kill(pid, 0), syscall.ESRCH) {
		return true
	}
	stat, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", pid))
	if err != nil {
		return true
	}
	_, rest, _ := bytes.Cut(stat, []byte(") "))
	return bytes.HasPrefix(rest, []byte("Z"))
}

// stop stops the given nodes together and checks that their processes ended.
func (n *testNet) stop(indices ...int) {
	ctx, cancel := context.WithTimeout(n.ctx, eventTimeout)
	defer cancel()
	for _, i := range indices {
		n.require.NoError(n.nodes[i].InitiateStop(ctx), nodeName(i))
	}
	for _, i := range indices {
		n.require.NoError(n.nodes[i].WaitForStopped(ctx), nodeName(i))
		pid := n.pids[i]
		n.eventually(nodeName(i)+" process exits", func() bool { return exited(pid) })
		delete(n.pids, i)
	}
}

// stopAll is the cleanup. It only signals processes this test started. The
// signal is repeated because a node that is still starting may not have finished
// writing the file that holds its PID, and tmpnet then takes it for stopped.
func (n *testNet) stopAll() {
	ctx, cancel := context.WithTimeout(context.Background(), eventTimeout)
	defer cancel()
	for _, node := range n.nodes {
		if len(node.DataDir) == 0 {
			continue
		}
		contextFile := filepath.Join(node.DataDir, config.DefaultProcessContextFilename)
		for {
			node.URI = "" // do not request metrics from a node that may be gone
			err := node.InitiateStop(ctx)
			if _, statErr := os.Stat(contextFile); err == nil && errors.Is(statErr, os.ErrNotExist) {
				break
			}
			if ctx.Err() != nil {
				n.t.Errorf("node %s did not stop: %v", node.NodeID, err)
				break
			}
			time.Sleep(pollInterval)
		}
	}
}

func (n *testNet) eventually(what string, cond func() bool) {
	n.t.Helper()
	deadline := time.Now().Add(eventTimeout)
	for !cond() {
		if time.Now().After(deadline) {
			n.require.FailNow("timed out waiting: " + what)
		}
		select {
		case <-n.ctx.Done():
			n.require.FailNow("test context ended waiting: " + what)
		case <-time.After(pollInterval):
		}
	}
}

// The URI is read on every call because ports change across restarts.
func (n *testNet) rpcURL(i int) string {
	return fmt.Sprintf("%s/ext/bc/%s/rpc", n.nodes[i].GetAccessibleURI(), n.chain())
}

func (n *testNet) client(i int) ethclient.Client {
	c, err := ethclient.DialContext(n.ctx, n.rpcURL(i))
	n.require.NoError(err)
	return c
}

func (n *testNet) tryHeight(i int) (uint64, error) {
	c, err := ethclient.DialContext(n.ctx, n.rpcURL(i))
	if err != nil {
		return 0, err
	}
	defer c.Close()
	h, err := c.HeaderByNumber(n.ctx, nil)
	if err != nil {
		return 0, err
	}
	return h.Number.Uint64(), nil
}

func (n *testNet) height(i int) uint64 {
	h, err := n.tryHeight(i)
	n.require.NoError(err)
	return h
}

func (n *testNet) nonce(i int, addr common.Address, tag string) uint64 {
	c, err := rpc.DialContext(n.ctx, n.rpcURL(i))
	n.require.NoError(err)
	defer c.Close()
	var out hexutil.Uint64
	n.require.NoError(c.CallContext(n.ctx, &out, "eth_getTransactionCount", addr, tag))
	return uint64(out)
}

func (n *testNet) balance(i int, addr common.Address) *big.Int {
	c := n.client(i)
	defer c.Close()
	b, err := c.BalanceAt(n.ctx, addr, nil)
	n.require.NoError(err)
	return b
}

// receipt returns nil if node i has no receipt for the transaction.
func (n *testNet) receipt(i int, hash common.Hash) *types.Receipt {
	c := n.client(i)
	defer c.Close()
	r, err := c.TransactionReceipt(n.ctx, hash)
	if errors.Is(err, ethereum.NotFound) {
		return nil
	}
	n.require.NoError(err)
	return r
}

// poolState reports how eth_getTransactionByHash describes the transaction.
func (n *testNet) poolState(i int, hash common.Hash) string {
	c := n.client(i)
	defer c.Close()
	_, pending, err := c.TransactionByHash(n.ctx, hash)
	switch {
	case errors.Is(err, ethereum.NotFound):
		return "unknown"
	case err != nil:
		n.require.NoError(err)
		return ""
	case pending:
		return "pending"
	default:
		return "mined"
	}
}

func (n *testNet) sign(from account, to common.Address, value *big.Int, nonce uint64) *types.Transaction {
	tx, err := types.SignNewTx(from.key, types.LatestSignerForChainID(big.NewInt(chainID)), &types.DynamicFeeTx{
		ChainID: big.NewInt(chainID), Nonce: nonce, To: &to, Value: value, Gas: 21_000,
		GasFeeCap: big.NewInt(500_000_000_000), GasTipCap: big.NewInt(1_000_000_000),
	})
	n.require.NoError(err)
	return tx
}

func (n *testNet) submit(i int, tx *types.Transaction) error {
	c := n.client(i)
	defer c.Close()
	return c.SendTransaction(n.ctx, tx)
}

// send submits a transfer through R1 using R1's next pending nonce.
func (n *testNet) send(from account, to common.Address, value *big.Int) *types.Transaction {
	n.t.Helper()
	tx := n.sign(from, to, value, n.nonce(r1, from.addr, "pending"))
	n.require.NoError(n.submit(r1, tx))
	return tx
}

func (n *testNet) waitMined(tx *types.Transaction) uint64 {
	n.t.Helper()
	var r *types.Receipt
	n.eventually("transaction "+tx.Hash().Hex()+" is mined", func() bool {
		r = n.receipt(r1, tx.Hash())
		return r != nil
	})
	n.require.Equal(types.ReceiptStatusSuccessful, r.Status)
	return r.BlockNumber.Uint64()
}

// drive sends allowed transactions through R1 one at a time until done reports
// true. It returns the hashes of the transactions it sent.
func (n *testNet) drive(done func() bool) []common.Hash {
	n.t.Helper()
	var sent []common.Hash
	for !done() {
		n.require.Less(len(sent), maxBlocks, "condition not reached")
		tx := n.send(n.allowed, n.recipient.addr, big.NewInt(1))
		n.waitMined(tx)
		sent = append(sent, tx.Hash())
	}
	return sent
}

// driveFullRotation produces at least minBlocks blocks after from, with at least
// one built by each validator, and returns the number each one built.
func (n *testNet) driveFullRotation(from uint64) ([numValidators]int, []common.Hash) {
	n.t.Helper()
	var (
		counts [numValidators]int
		next   = from + 1
	)
	sent := n.drive(func() bool {
		for ; next <= n.height(r1); next++ {
			i := n.builder(next)
			n.require.Less(i, numValidators, "read-only node built block %d", next)
			counts[i]++
		}
		for _, c := range counts {
			if c == 0 {
				return false
			}
		}
		return next-1-from >= minBlocks
	})
	return counts, sent
}

func (n *testNet) header(i int, height uint64) *types.Header {
	c := n.client(i)
	defer c.Close()
	h, err := c.HeaderByNumber(n.ctx, new(big.Int).SetUint64(height))
	n.require.NoError(err)
	return h
}

// builder returns the index of the node that built the block. Validators are
// known by their coinbase. Read-only nodes have none and are found by their log.
func (n *testNet) builder(height uint64) int {
	header := n.header(r1, height)
	for i := range numValidators {
		if header.Coinbase == feeRecipient(i) {
			return i
		}
	}
	for _, i := range []int{r1, r2} {
		if len(n.logLines(i, "built block", ids.ID(header.Hash()).String())) > 0 {
			return i
		}
	}
	n.require.FailNow("unknown builder", "block %d: coinbase %s", height, header.Coinbase)
	return -1
}

var pChainHeightRegexp = regexp.MustCompile(`"pChainHeight": (\d+)`)

// proposerSetSize returns how many subnet validators exist at the P-Chain height
// recorded in the block. proposervm picks the proposer of the next block from
// that set. If it is empty, any node may build the next block.
func (n *testNet) proposerSetSize(height uint64) int {
	n.t.Helper()
	lines := n.logLines(n.builder(height), "proposervm", "built block", ids.ID(n.header(r1, height).Hash()).String())
	n.require.NotEmpty(lines)
	match := pChainHeightRegexp.FindStringSubmatch(lines[0])
	n.require.Len(match, 2, lines[0])
	pHeight, err := strconv.ParseUint(match[1], 10, 64)
	n.require.NoError(err)
	set, err := platformvm.NewClient(n.nodes[r1].GetAccessibleURI()).GetValidatorsAt(n.ctx, n.subnet.SubnetID, api.Height(pHeight))
	n.require.NoError(err)
	return len(set)
}

// mature produces blocks until the proposer of the next block is chosen from the
// five subnet validators. The P-Chain height used by a new chain lags by about
// 30s, and until then even read-only nodes may build blocks.
func (n *testNet) mature() {
	n.t.Helper()
	n.drive(func() bool { return n.proposerSetSize(n.height(r1)) == numValidators })
}

// requireBuilderLogs confirms the coinbase attribution against the "built
// block" entry that proposervm writes on the node that built the block.
func (n *testNet) requireBuilderLogs(from, to uint64) {
	n.t.Helper()
	for h := from; h <= to; h++ {
		var (
			i  = n.builder(h)
			id = ids.ID(n.header(r1, h).Hash()).String()
		)
		n.require.NotEmpty(n.logLines(i, "built block", id), "block %d is not in the log of %s", h, nodeName(i))
	}
}

// requireInSync checks every block in the range on every node.
func (n *testNet) requireInSync(from, to uint64) {
	n.t.Helper()
	for _, i := range allNodes() {
		n.eventually(fmt.Sprintf("%s reaches height %d", nodeName(i), to), func() bool { return n.height(i) >= to })
	}
	for h := from; h <= to; h++ {
		expected := n.header(r1, h).Hash()
		for _, i := range allNodes() {
			n.require.Equal(expected, n.header(i, h).Hash(), "%s differs at height %d", nodeName(i), h)
		}
	}
}

// requireNotIncluded checks blocks, receipts, nonce and balance of the sender.
func (n *testNet) requireNotIncluded(tx *types.Transaction, from, to, nonce uint64, balance *big.Int) {
	n.t.Helper()
	c := n.client(r1)
	defer c.Close()
	for h := from; h <= to; h++ {
		block, err := c.BlockByNumber(n.ctx, new(big.Int).SetUint64(h))
		n.require.NoError(err)
		for _, included := range block.Transactions() {
			n.require.NotEqual(tx.Hash(), included.Hash(), "denylisted sender's transaction is in block %d built by %s", h, nodeName(n.builder(h)))
		}
	}
	for _, i := range allNodes() {
		n.require.Nil(n.receipt(i, tx.Hash()), "receipt on %s", nodeName(i))
		n.require.Equal(nonce, n.nonce(i, n.denied.addr, "latest"), "nonce on %s", nodeName(i))
		n.require.Zero(balance.Cmp(n.balance(i, n.denied.addr)), "balance on %s", nodeName(i))
	}
}

// logLines returns lines that node i logged for the chain since its last start
// and that contain every given substring.
func (n *testNet) logLines(i int, substrings ...string) []string {
	f, err := os.ReadFile(n.chainLog(i))
	n.require.NoError(err)
	n.require.GreaterOrEqual(int64(len(f)), n.logStart[i], "log was rotated")
	var out []string
next:
	for _, line := range strings.Split(string(f[n.logStart[i]:]), "\n") {
		for _, s := range substrings {
			if !strings.Contains(line, s) {
				continue next
			}
		}
		out = append(out, line)
	}
	return out
}

// refusals returns the entries in which the mempool of node i refused the
// transaction because of the denylist. The log abbreviates hashes.
func (n *testNet) refusals(i int, tx *types.Transaction) []string {
	return append(
		n.logLines(i, "Discarding invalid transaction", tx.Hash().TerminalString(), deniedBy),
		n.logLines(i, "Discarding invalid transaction", tx.Hash().Hex(), deniedBy)...,
	)
}

// requireRejectedBy waits until each node has logged that it refused the
// transaction. Callers must not have submitted it to these nodes over RPC, so
// an entry proves that it arrived by gossip.
func (n *testNet) requireRejectedBy(tx *types.Transaction, indices ...int) {
	n.t.Helper()
	for _, i := range indices {
		n.eventually(nodeName(i)+" refuses the gossiped transaction", func() bool {
			return len(n.refusals(i, tx)) > 0
		})
	}
}

func (n *testNet) requireDenylistLogged(i, count int) {
	n.t.Helper()
	lines := n.logLines(i, "sender denylist")
	n.require.Len(lines, 1, nodeName(i))
	n.require.Regexp(fmt.Sprintf(`count"?[=:] ?%d\b`, count), lines[0], nodeName(i))
}

// fund gives the denied and allowed accounts 100 tokens each and checks the
// balances on every node.
func (n *testNet) fund() {
	n.t.Helper()
	n.send(n.funder, n.denied.addr, tokens(100))
	height := n.waitMined(n.send(n.funder, n.allowed.addr, tokens(100)))
	n.requireInSync(1, height)
	for _, i := range allNodes() {
		n.require.Zero(tokens(100).Cmp(n.balance(i, n.denied.addr)), nodeName(i))
		n.require.Zero(tokens(100).Cmp(n.balance(i, n.allowed.addr)), nodeName(i))
	}
}
