// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package evm

import (
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/core/types"
	"github.com/stretchr/testify/require"

	"github.com/ava-labs/avalanchego/graft/subnet-evm/core/txpool/legacypool"
)

func denylistConfig(t *testing.T, addrs ...common.Address) string {
	t.Helper()
	b, err := json.Marshal(map[string]any{"sender-denylist": addrs})
	require.NoError(t, err)
	return string(b)
}

func denylistTx(t *testing.T, vm *VM, sender int, nonce uint64) *types.Transaction {
	t.Helper()
	tx := types.NewTransaction(nonce, common.Address{0x42}, big.NewInt(1), 21000, big.NewInt(testMinGasPrice), nil)
	signed, err := types.SignTx(tx, types.LatestSignerForChainID(vm.chainConfig.ChainID), testKeys[sender].ToECDSA())
	require.NoError(t, err)
	return signed
}

func newDenylistVM(t *testing.T, config string) *VM {
	t.Helper()
	vm := newVM(t, testVMConfig{configJSON: config}).vm
	t.Cleanup(func() {
		require.NoError(t, vm.Shutdown(t.Context()))
	})
	return vm
}

// The denied sender is refused while everyone else keeps transacting.
func TestSenderDenylistMempool(t *testing.T) {
	vm := newDenylistVM(t, denylistConfig(t, testEthAddrs[0]))
	denied, allowed := denylistTx(t, vm, 0, 0), denylistTx(t, vm, 1, 0)

	for _, local := range []bool{true, false} {
		errs := vm.txPool.Add([]*types.Transaction{denied}, local, true)
		require.ErrorIs(t, errs[0], legacypool.ErrSenderDenied)
	}
	require.False(t, vm.txPool.Has(denied.Hash()))

	require.NoError(t, vm.txPool.AddRemotesSync([]*types.Transaction{allowed})[0])
	blk := issueAndAccept(t, vm)
	require.Equal(t, uint64(1), blk.Height())
	txs := vm.blockChain.GetBlockByNumber(1).Transactions()
	require.Len(t, txs, 1)
	require.Equal(t, allowed.Hash(), txs[0].Hash())
}

// A sender denied while its transaction is already in the pool. The transaction
// is left out of blocks and does not make the builder retry forever.
func TestSenderDenylistServiceUpdate(t *testing.T) {
	var body atomic.Value
	body.Store(`{"addresses":[]}`)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(body.Load().(string)))
	}))
	defer service.Close()
	vm := newDenylistVM(t, `{"sender-denylist-url":"`+service.URL+`"}`)

	denied, allowed := denylistTx(t, vm, 0, 0), denylistTx(t, vm, 1, 0)
	require.NoError(t, vm.txPool.AddRemotesSync([]*types.Transaction{denied})[0])
	require.True(t, vm.builder.needToBuild())

	body.Store(`{"addresses":["` + testEthAddrs[0].Hex() + `"]}`)
	require.Eventually(t, func() bool { return !vm.builder.needToBuild() }, 15*time.Second, 50*time.Millisecond)
	require.True(t, vm.txPool.Has(denied.Hash()))
	errs := vm.txPool.AddRemotesSync([]*types.Transaction{denylistTx(t, vm, 0, 1)})
	require.ErrorIs(t, errs[0], legacypool.ErrSenderDenied)

	require.NoError(t, vm.txPool.AddRemotesSync([]*types.Transaction{allowed})[0])
	issueAndAccept(t, vm)
	txs := vm.blockChain.GetBlockByNumber(1).Transactions()
	require.Len(t, txs, 1)
	require.Equal(t, allowed.Hash(), txs[0].Hash())
}

// Consensus is unchanged: a block built by an unpatched validator is accepted.
func TestSenderDenylistDoesNotAffectVerification(t *testing.T) {
	unfiltered := newDenylistVM(t, "")
	filtered := newDenylistVM(t, denylistConfig(t, testEthAddrs[0]))

	denied := denylistTx(t, unfiltered, 0, 0)
	require.NoError(t, unfiltered.txPool.AddRemotesSync([]*types.Transaction{denied})[0])
	built := issueAndAccept(t, unfiltered)

	blk, err := filtered.ParseBlock(t.Context(), built.Bytes())
	require.NoError(t, err)
	require.NoError(t, blk.Verify(t.Context()))
	require.NoError(t, filtered.SetPreference(t.Context(), blk.ID()))
	require.NoError(t, blk.Accept(t.Context()))
	require.Equal(t, uint64(1), filtered.blockChain.CurrentBlock().Number.Uint64())
}
