// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package denylist checks the sender-denylist setting on a local network of
// five validators and two read-only nodes. See docs/sender-denylist-research.md.
package denylist

import (
	"fmt"
	"math/big"
	"os"
	"regexp"
	"testing"
	"time"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/core/types"

	"github.com/ava-labs/avalanchego/graft/subnet-evm/plugin/evm"
	"github.com/ava-labs/avalanchego/ids"
)

// Block hashes computed by the client are only correct once the subnet-evm header
// fields are registered.
func TestMain(m *testing.M) {
	evm.RegisterAllLibEVMExtras()
	dir, err := os.MkdirTemp("", "denylist-ca")
	if err == nil {
		err = createTrustedCA(dir)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	code := m.Run()
	_ = os.RemoveAll(dir)
	os.Exit(code)
}

func TestSenderDenylistNetwork(t *testing.T) {
	t.Run("young_chain", func(t *testing.T) {
		t.Parallel()
		scenarioYoungChain(newTestNet(t, "young_chain", patched))
	})
	scenarios := map[string]func(*testNet){
		"main":                        scenarioMain,
		"one_validator_unpatched":     scenarioOneUnpatched,
		"pending_all_stopped":         func(n *testNet) { scenarioPending(n, true) },
		"pending_validators_stopped":  func(n *testNet) { scenarioPending(n, false) },
		"inflight_all_stopped":        func(n *testNet) { scenarioInflightBlock(n, true) },
		"inflight_validators_stopped": func(n *testNet) { scenarioInflightBlock(n, false) },
		"rolling_upgrade":             scenarioRolling,
	}
	if os.Getenv(serviceEnv) != "" {
		scenarios["service"] = scenarioService
		if os.Getenv(loadEnv) != "" {
			scenarios["load"] = scenarioLoad
		}
	}
	for name, scenario := range scenarios {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			scenario(newTestNet(t, name, base))
		})
	}
}

// scenarioMain covers scenarios 1, 4 and 3, in that order, on one network.
func scenarioMain(n *testNet) {
	denylist := []common.Address{n.denied.addr}
	if os.Getenv(emptyListEnv) != "" {
		denylist = []common.Address{}
	}

	// Before the upgrade the denied account is an ordinary one.
	n.fund()
	n.mature()
	before := n.waitMined(n.send(n.denied, n.recipient.addr, tokens(1)))
	n.requireInSync(1, before)
	nonce, balance := n.nonce(r1, n.denied.addr, "latest"), n.balance(r1, n.denied.addr)
	n.require.Equal(uint64(1), nonce)

	n.stop(allNodes()...)
	for _, i := range validators() {
		n.configure(i, patched, denylist)
	}
	n.start(allNodes()...)
	for _, i := range allNodes() {
		n.require.GreaterOrEqual(n.height(i), before, nodeName(i))
		n.require.Zero(balance.Cmp(n.balance(i, n.denied.addr)), nodeName(i))
		if i < numValidators {
			n.requireDenylistLogged(i, len(denylist))
		} else {
			n.require.Empty(n.logLines(i, "sender denylist"), "%s must run the base plugin", nodeName(i))
		}
	}

	start := n.height(r1)
	sentAt := time.Now()
	tx := n.send(n.denied, n.recipient.addr, tokens(10))
	n.require.Equal("pending", n.poolState(r1, tx.Hash()))
	counts, sent := n.driveFullRotation(start)
	end := n.height(r1)
	n.requireInSync(start, end)
	n.requireNotIncluded(tx, start+1, end, nonce, balance)
	n.requireBuilderLogs(start+1, end)
	for _, hash := range sent {
		for _, i := range allNodes() {
			n.require.NotNil(n.receipt(i, hash), "allowed transaction on %s", nodeName(i))
		}
	}
	n.requireRejectedBy(tx, validators()...)
	n.logf("scenario 1: %d blocks after upgrade, built by V1..V5: %v; %d allowed txs mined; denied tx in none", end-start, counts, len(sent))

	// How the read-only nodes see the transaction some time later.
	n.require.Equal("pending", n.poolState(r1, tx.Hash()))
	n.require.Equal(nonce+1, n.nonce(r1, n.denied.addr, "pending"))
	n.logf("R1 after %s: tx %s, pending nonce %d, latest nonce %d", time.Since(sentAt).Round(time.Second),
		n.poolState(r1, tx.Hash()), nonce+1, nonce)
	n.logf("R2: tx %s", n.poolState(r2, tx.Hash()))
	n.eventually("R1 gossips the transaction again", func() bool {
		return len(n.refusals(0, tx)) >= 2
	})
	for _, i := range validators() {
		for _, line := range n.refusals(i, tx) {
			n.logf("%s log: %s", nodeName(i), line)
		}
	}

	// Submitted directly, the same and a new transaction are both refused.
	fresh := n.sign(n.denied, n.recipient.addr, tokens(2), nonce)
	for _, i := range validators() {
		for _, candidate := range []*types.Transaction{tx, fresh} {
			err := n.submit(i, candidate)
			n.require.ErrorContains(err, deniedBy, nodeName(i))
		}
	}
	n.logf("direct RPC to V1..V5: refused with %q", n.submit(0, fresh))

	// Scenario 4: the denylist concerns senders, not recipients.
	n.waitMined(n.send(n.allowed, n.denied.addr, tokens(1)))
	balance.Add(balance, tokens(1))
	n.require.Zero(balance.Cmp(n.balance(r1, n.denied.addr)))
	n.logf("scenario 4: transfer to the denied address mined")

	// Scenario 3. R1 is not restarted and still holds the old transaction.
	n.stop(validators()...)
	for _, i := range validators() {
		n.configure(i, patched, []common.Address{})
	}
	n.start(validators()...)
	restarted, height := time.Now(), n.height(r1)
	n.require.Equal("pending", n.poolState(r1, tx.Hash()))
	n.eventually("old transaction is mined without being sent again", func() bool {
		return n.receipt(r1, tx.Hash()) != nil
	})
	n.logf("scenario 3: old tx held by R1 mined without resubmission %s after validators became healthy, %d block(s) later",
		time.Since(restarted).Round(time.Second), n.receipt(r1, tx.Hash()).BlockNumber.Uint64()-height)
	last := n.waitMined(n.send(n.denied, n.recipient.addr, tokens(3)))
	n.requireInSync(end, last)
	n.logf("scenario 3: new tx mined after removal from the list")
}

func scenarioOneUnpatched(n *testNet) {
	n.fund()
	n.mature()
	n.stop(allNodes()...)
	for i := range numValidators - 1 {
		n.configure(i, patched, []common.Address{n.denied.addr})
	}
	n.start(allNodes()...)

	start := n.height(r1)
	var waits []uint64
	for range 10 {
		from := n.height(r1)
		tx := n.send(n.denied, n.recipient.addr, big.NewInt(1))
		n.drive(func() bool { return n.receipt(r1, tx.Hash()) != nil })
		included := n.receipt(r1, tx.Hash()).BlockNumber.Uint64()
		n.require.Equal(numValidators-1, n.builder(included), "only V5 can include the transaction")
		n.requireRejectedBy(tx, 0, 1, 2, 3)
		waits = append(waits, included-from)
	}
	end := n.height(r1)
	n.requireInSync(start, end)
	n.requireBuilderLogs(start+1, end)
	n.logf("scenario 2: blocks until inclusion %v, always built by V5; %d blocks, all 7 nodes agree", waits, end-start)
}

// scenarioPending submits transactions to R1 while no validator is running, so
// they can only wait in its mempool.
func scenarioPending(n *testNet, stopReadOnly bool) {
	n.fund()
	n.mature()
	n.stop(validators()...)
	var (
		start   = n.height(r1)
		nonce   = n.nonce(r1, n.denied.addr, "latest")
		balance = n.balance(r1, n.denied.addr)
		// The allowed transaction is the control: it waits in the same way.
		denied  = n.send(n.denied, n.recipient.addr, tokens(10))
		allowed = n.send(n.allowed, n.recipient.addr, tokens(10))
		txs     = []*types.Transaction{denied, allowed}
	)
	for _, tx := range txs {
		n.require.Equal("pending", n.poolState(r1, tx.Hash()))
	}

	toStart := validators()
	if stopReadOnly {
		n.stop(r1, r2)
		toStart = allNodes()
	}
	for _, i := range validators() {
		n.configure(i, patched, []common.Address{n.denied.addr})
	}
	n.start(toStart...)
	n.logf("scenario 5: after restart R1 reports denied tx %s, allowed tx %s", n.poolState(r1, denied.Hash()), n.poolState(r1, allowed.Hash()))

	if stopReadOnly {
		// Mempools are not persisted, so both transactions are gone.
		for _, tx := range txs {
			n.require.Equal("unknown", n.poolState(r1, tx.Hash()))
		}
	} else {
		n.require.Equal("pending", n.poolState(r1, denied.Hash()))
		n.waitMined(allowed)
		n.requireRejectedBy(denied, validators()...)
		n.logf("scenario 5: control tx mined from R1's mempool; V1..V5 refused the denied one")
	}
	counts, _ := n.driveFullRotation(start)
	end := n.height(r1)
	n.requireInSync(start, end)
	n.requireNotIncluded(denied, start+1, end, nonce, balance)
	n.logf("scenario 5: %d blocks, built by V1..V5: %v; denied tx in none, now %s on R1", end-start, counts, n.poolState(r1, denied.Hash()))
}

// scenarioInflightBlock leaves V5 running without a quorum until it has put the
// denied transaction into a block that cannot be accepted. If R1 keeps running
// while every validator is upgraded, it still holds that block and the patched
// validators accept it, because the setting does not affect verification.
func scenarioInflightBlock(n *testNet, stopReadOnly bool) {
	n.fund()
	n.mature()
	n.stop(0, 1, 2, 3)
	var (
		start   = n.height(r1)
		nonce   = n.nonce(r1, n.denied.addr, "latest")
		balance = n.balance(r1, n.denied.addr)
	)
	tx := n.send(n.denied, n.recipient.addr, tokens(10))
	built := func() []string {
		return n.logLines(4, "proposervm", "built block", fmt.Sprintf(`"height": %d,`, start+1))
	}
	n.eventually("V5 builds a block without a quorum", func() bool { return len(built()) > 0 })
	n.eventually("R1 moves the transaction from its mempool to the processing block", func() bool {
		return n.poolState(r1, tx.Hash()) != "pending"
	})
	n.require.Equal(start, n.height(r1), "the block must not be accepted")
	inner := innerIDRegexp.FindStringSubmatch(built()[0])
	n.require.Len(inner, 2)
	n.logf("inflight: V5 built block %d (%s), not accepted; tx on R1: %s", start+1, inner[1], n.poolState(r1, tx.Hash()))

	toStart := validators()
	n.stop(4)
	if stopReadOnly {
		n.stop(r1, r2)
		toStart = allNodes()
	}
	for _, i := range validators() {
		n.configure(i, patched, []common.Address{n.denied.addr})
	}
	n.start(toStart...)
	for _, i := range validators() {
		n.requireDenylistLogged(i, 1)
	}

	if stopReadOnly {
		counts, _ := n.driveFullRotation(start)
		end := n.height(r1)
		n.requireInSync(start, end)
		n.requireNotIncluded(tx, start+1, end, nonce, balance)
		n.logf("inflight: all nodes were stopped; denied tx in none of %d blocks, built by V1..V5: %v; now %s on R1",
			end-start, counts, n.poolState(r1, tx.Hash()))
		return
	}
	n.drive(func() bool { return n.height(r1) >= start+minBlocks })
	n.requireInSync(start, n.height(r1))
	for _, i := range allNodes() {
		receipt := n.receipt(i, tx.Hash())
		n.require.NotNil(receipt, "%s: the block built before the upgrade was not accepted", nodeName(i))
		n.require.Equal(start+1, receipt.BlockNumber.Uint64())
	}
	n.require.Equal(inner[1], ids.ID(n.header(r1, start+1).Hash()).String())
	n.logf("inflight: R1 kept running; DENIED TX MINED on all nodes in block %d, the one V5 built before the upgrade", start+1)
}

var innerIDRegexp = regexp.MustCompile(`"innerBlkID": "(\w+)"`)

func scenarioRolling(n *testNet) {
	n.fund()
	n.mature()
	start := n.height(r1)
	for i := range numValidators {
		n.stop(i)
		n.configure(i, patched, []common.Address{n.denied.addr})
		n.start(i)
		n.requireDenylistLogged(i, 1)

		var (
			from    = n.height(r1)
			nonce   = n.nonce(r1, n.denied.addr, "latest")
			balance = n.balance(r1, n.denied.addr)
			tx      = n.send(n.denied, n.recipient.addr, big.NewInt(1))
		)
		if i < numValidators-1 {
			n.drive(func() bool { return n.receipt(r1, tx.Hash()) != nil })
			included := n.receipt(r1, tx.Hash()).BlockNumber.Uint64()
			n.require.Greater(n.builder(included), i, "included by a patched validator")
			n.logf("scenario 6: %d patched: included after %d block(s), built by %s", i+1, included-from, nodeName(n.builder(included)))
			continue
		}
		counts, _ := n.driveFullRotation(from)
		end := n.height(r1)
		n.requireNotIncluded(tx, from+1, end, nonce, balance)
		n.requireRejectedBy(tx, validators()...)
		n.requireInSync(start, end)
		n.logf("scenario 6: 5 patched: not included in %d blocks, built by V1..V5: %v", end-from, counts)
	}
}

// scenarioYoungChain shows a limit of the setting. Every validator is patched
// from the start, but the parent of the first block is genesis, which names no
// proposer. Any node may build on it. Only R1 has a transaction, so R1 does.
func scenarioYoungChain(n *testNet) {
	n.require.Zero(n.height(r1))
	tx := n.send(n.denied, n.recipient.addr, tokens(1))
	included := n.waitMined(tx)
	n.require.Equal(uint64(1), included)
	n.require.Equal(r1, n.builder(included))
	n.requireInSync(1, included)
	n.logf("young chain: all validators patched, denied tx mined in block %d built by %s", included, nodeName(n.builder(included)))

	n.waitMined(n.send(n.funder, n.allowed.addr, tokens(100)))
	// Once the proposer set is known, the same submission no longer works.
	n.mature()
	from, nonce, balance := n.height(r1), n.nonce(r1, n.denied.addr, "latest"), n.balance(r1, n.denied.addr)
	tx = n.send(n.denied, n.recipient.addr, tokens(1))
	counts, _ := n.driveFullRotation(from)
	end := n.height(r1)
	n.requireNotIncluded(tx, from+1, end, nonce, balance)
	n.requireRejectedBy(tx, validators()...)
	n.logf("mature chain: denied tx in none of %d blocks, built by V1..V5: %v", end-from, counts)
}
