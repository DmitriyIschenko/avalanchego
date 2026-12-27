// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package denylist

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/common/hexutil"
	"github.com/ava-labs/libevm/core/types"

	"github.com/ava-labs/avalanchego/graft/evm/rpc"
	"github.com/ava-labs/avalanchego/graft/subnet-evm/plugin/evm/customtypes"
)

const (
	loadPhase     = 30 * time.Second
	loadAccounts  = 100 // ordinary senders
	loadDenied    = 20  // senders that are denied in the last phase
	loadWindow    = 16  // unmined transactions each sender keeps
	floodPerSec   = 500 // denied transactions sent to validators over RPC
	syntheticSize = 10_000
)

// scenarioLoad compares the chain under load with an empty list and with a long
// one, then with a flood of denied transactions, and at last denies senders that
// are active.
func scenarioLoad(n *testNet) {
	n.pluginLog = "info" // trace logging would dominate the measurement
	n.fund()
	n.mature()
	n.stop(validators()...)
	for _, i := range validators() {
		n.configure(i, patched, []common.Address{})
	}
	n.start(validators()...)

	newAccounts := func(count int) []account {
		out := make([]account, count)
		for i := range out {
			out[i] = newAccount(n.t)
		}
		return out
	}
	ordinary, active, flooders := newAccounts(loadAccounts), newAccounts(loadDenied), newAccounts(loadDenied)
	var last *types.Transaction
	for _, a := range slices.Concat(ordinary, active) {
		last = n.send(n.funder, a.addr, tokens(1000))
	}
	n.waitMined(last)

	synthetic := make([]common.Address, syntheticSize)
	for i := range synthetic {
		binary.BigEndian.PutUint64(synthetic[i][:], uint64(i)+1)
	}
	long := append(synthetic, addresses(flooders)...)

	ctx, cancel := context.WithCancel(n.ctx)
	var wg sync.WaitGroup
	defer wg.Wait()
	defer cancel()
	// Both read-only nodes carry half of the senders of each group.
	for k, i := range []int{r1, r2} {
		group := slices.Concat(ordinary[k*loadAccounts/2:(k+1)*loadAccounts/2], active[k*loadDenied/2:(k+1)*loadDenied/2])
		wg.Add(1)
		go func() {
			defer wg.Done()
			n.keepSending(ctx, i, group)
		}()
	}
	time.Sleep(10 * time.Second) // let the mempools fill

	n.measure("empty list", loadPhase)
	n.logf("load: list of %d addresses in force on V1..V5 after %s", len(long), n.setAndMeasure(long...))
	n.measure("long list", loadPhase)
	n.logf("load: list emptied after %s", n.setAndMeasure())
	n.measure("empty list", loadPhase)
	n.logf("load: list of %d addresses in force on V1..V5 after %s", len(long), n.setAndMeasure(long...))
	n.measure("long list", loadPhase)

	var refused, accepted atomic.Int64
	floodCtx, stopFlood := context.WithCancel(ctx)
	var flood sync.WaitGroup
	for _, i := range validators() {
		flood.Add(1)
		go func() {
			defer flood.Done()
			n.flood(floodCtx, i, flooders[i*loadDenied/numValidators:(i+1)*loadDenied/numValidators], &refused, &accepted)
		}()
	}
	n.measure("long list and flood", loadPhase)
	stopFlood()
	flood.Wait()
	n.require.Zero(accepted.Load(), "a validator accepted a denied sender's transaction")
	n.require.Greater(refused.Load(), int64(floodPerSec*loadPhase/time.Second/2))
	n.logf("load: V1..V5 refused all %d transactions of the flood", refused.Load())

	// Deny the active senders while their transactions are in every mempool.
	from, denyAt := n.height(r1), time.Now()
	delay := n.setAndMeasure(append(long, addresses(active)...)...)
	applied := time.Now()
	n.measure("active senders denied", loadPhase)
	to := n.height(r1)
	isActive := map[common.Address]bool{}
	for _, a := range active {
		isActive[a.addr] = true
	}
	var late, lastHeight uint64
	var lastTime time.Time
	for h := from + 1; h <= to; h++ {
		block := n.block(h)
		for _, tx := range block.Transactions() {
			sender, err := types.Sender(types.LatestSignerForChainID(big.NewInt(chainID)), tx)
			n.require.NoError(err)
			if !isActive[sender] {
				continue
			}
			lastHeight, lastTime = h, customtypes.BlockTime(block.Header())
			if lastTime.After(applied) {
				late++
			}
		}
	}
	n.require.NotZero(lastHeight, "the senders must have been active before")
	n.logf("load: %d active senders denied, in force after %s; their last transaction is in block %d of %d, %s after the change; %d in blocks built after it was in force",
		loadDenied, delay, lastHeight-from, to-from, lastTime.Sub(denyAt).Round(time.Millisecond), late)
	n.require.Zero(late)

	// Their transactions remain in the validators' mempools. That must not make
	// the validators try to build blocks when nothing else is left.
	cancel()
	wg.Wait()
	n.waitQuiet()
	held := 0
	for _, i := range validators() {
		for _, a := range active {
			if n.nonce(i, a.addr, "pending") > n.nonce(i, a.addr, "latest") {
				held++
			}
		}
	}
	n.require.NotZero(held, "no denied transactions are left in the mempools of validators")
	height, cpu := n.height(r1), n.pluginCPU()
	time.Sleep(10 * time.Second)
	idle := n.pluginCPU() - cpu
	n.require.Equal(height, n.height(r1))
	n.logf("load: idle chain with denied senders in %d of %d mempool slots: %.1f%% of one core per validator plugin",
		held, numValidators*loadDenied, 100*idle.Seconds()/10/numValidators)
	n.requireInSync(max(1, height-20), height)
}

func addresses(accounts []account) []common.Address {
	out := make([]common.Address, len(accounts))
	for i, a := range accounts {
		out[i] = a.addr
	}
	return out
}

// keepSending keeps loadWindow unmined transactions per account on node i.
func (n *testNet) keepSending(ctx context.Context, i int, accounts []account) {
	c, err := rpc.DialContext(ctx, n.rpcURL(i))
	if err != nil {
		n.t.Errorf("dial %s: %v", nodeName(i), err)
		return
	}
	defer c.Close()
	next := make([]uint64, len(accounts))
	for ctx.Err() == nil {
		mined := make([]hexutil.Uint64, len(accounts))
		batch := make([]rpc.BatchElem, len(accounts))
		for k, a := range accounts {
			batch[k] = rpc.BatchElem{Method: "eth_getTransactionCount", Args: []any{a.addr, "latest"}, Result: &mined[k]}
		}
		if err := c.BatchCallContext(ctx, batch); err != nil {
			if ctx.Err() == nil {
				n.t.Errorf("nonces from %s: %v", nodeName(i), err)
			}
			return
		}
		var txs []*types.Transaction
		for k, a := range accounts {
			next[k] = max(next[k], uint64(mined[k]))
			for ; next[k] < uint64(mined[k])+loadWindow; next[k]++ {
				txs = append(txs, n.sign(a, n.recipient.addr, big.NewInt(1), next[k]))
			}
		}
		for chunk := range slices.Chunk(txs, 500) {
			for _, err := range sendBatch(ctx, c, chunk) {
				if err != nil && ctx.Err() == nil {
					n.t.Errorf("send to %s: %v", nodeName(i), err)
					return
				}
			}
		}
		sleep(ctx, 200*time.Millisecond)
	}
}

// flood sends new transactions of denied accounts straight to validator i.
func (n *testNet) flood(ctx context.Context, i int, accounts []account, refused, accepted *atomic.Int64) {
	c, err := rpc.DialContext(ctx, n.rpcURL(i))
	if err != nil {
		n.t.Errorf("dial %s: %v", nodeName(i), err)
		return
	}
	defer c.Close()
	ticker := time.NewTicker(100 * time.Millisecond)
	defer ticker.Stop()
	for value := int64(1); ; {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
		txs := make([]*types.Transaction, floodPerSec/numValidators/10)
		for k := range txs {
			txs[k] = n.sign(accounts[k%len(accounts)], n.recipient.addr, big.NewInt(value), 0)
			value++
		}
		for _, err := range sendBatch(ctx, c, txs) {
			switch {
			case err == nil:
				accepted.Add(1)
			case strings.Contains(err.Error(), deniedBy):
				refused.Add(1)
			case ctx.Err() == nil:
				n.t.Errorf("flood %s: %v", nodeName(i), err)
				return
			}
		}
	}
}

func sendBatch(ctx context.Context, c *rpc.Client, txs []*types.Transaction) []error {
	batch, errs := make([]rpc.BatchElem, len(txs)), make([]error, len(txs))
	for k, tx := range txs {
		raw, err := tx.MarshalBinary()
		if err != nil {
			return []error{err}
		}
		batch[k] = rpc.BatchElem{Method: "eth_sendRawTransaction", Args: []any{hexutil.Encode(raw)}, Result: new(common.Hash)}
	}
	if err := c.BatchCallContext(ctx, batch); err != nil {
		return []error{err}
	}
	for k := range batch {
		errs[k] = batch[k].Error
	}
	return errs
}

func sleep(ctx context.Context, d time.Duration) {
	select {
	case <-ctx.Done():
	case <-time.After(d):
	}
}

func (n *testNet) block(h uint64) *types.Block {
	c := n.client(r1)
	defer c.Close()
	b, err := c.BlockByNumber(n.ctx, new(big.Int).SetUint64(h))
	n.require.NoError(err)
	return b
}

// measure reports throughput and the CPU time of the validators' plugins.
func (n *testNet) measure(what string, d time.Duration) {
	n.t.Helper()
	from, cpu, start := n.height(r1), n.pluginCPU(), time.Now()
	time.Sleep(d)
	to, elapsed := n.height(r1), time.Since(start).Seconds()
	used := (n.pluginCPU() - cpu).Seconds()
	txs := 0
	for h := from + 1; h <= to; h++ {
		txs += len(n.block(h).Transactions())
	}
	n.require.NotZero(txs)
	n.logf("load: %-22s %4.0f tx/s, %3d blocks in %.0fs, plugin CPU %.1f%% of a core per validator, %.0f µs per mined tx",
		what+":", float64(txs)/elapsed, to-from, elapsed, 100*used/elapsed/numValidators, 1e6*used/numValidators/float64(txs))
}

// waitQuiet waits until no block has been built for five seconds.
func (n *testNet) waitQuiet() {
	n.t.Helper()
	height, since := n.height(r1), time.Now()
	n.eventually("the chain is quiet", func() bool {
		if h := n.height(r1); h != height {
			height, since = h, time.Now()
		}
		return time.Since(since) > 5*time.Second
	})
}

// pluginCPU returns the CPU time used so far by the plugins of all validators.
func (n *testNet) pluginCPU() time.Duration {
	n.t.Helper()
	const ticksPerSecond = 100 // USER_HZ
	parents := map[string]bool{}
	for _, i := range validators() {
		parents[strconv.Itoa(n.pids[i])] = true
	}
	entries, err := os.ReadDir("/proc")
	n.require.NoError(err)
	var ticks, found uint64
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		stat, err := os.ReadFile(fmt.Sprintf("/proc/%s/stat", e.Name()))
		if err != nil {
			continue // the process has ended
		}
		// Fields after the command: state, ppid, ..., utime (12th), stime (13th).
		_, rest, _ := bytes.Cut(stat, []byte(") "))
		fields := strings.Fields(string(rest))
		if len(fields) < 13 || !parents[fields[1]] {
			continue
		}
		found++
		for _, f := range fields[11:13] {
			v, err := strconv.ParseUint(f, 10, 64)
			n.require.NoError(err)
			ticks += v
		}
	}
	n.require.Equal(uint64(numValidators), found, "one plugin process per validator")
	return time.Duration(ticks) * time.Second / ticksPerSecond
}
