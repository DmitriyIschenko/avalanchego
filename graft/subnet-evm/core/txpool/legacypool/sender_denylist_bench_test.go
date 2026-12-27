// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package legacypool

import (
	"encoding/binary"
	"fmt"
	"math/big"
	"testing"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/core/types"
	"github.com/ava-labs/libevm/crypto"

	"github.com/ava-labs/avalanchego/graft/subnet-evm/denylist"
)

var denylistSizes = []int{0, 1, 100, 10_000}

// denylistOf returns n synthetic addresses, none of which is a real sender.
func denylistOf(n int) []common.Address {
	list := make([]common.Address, n)
	for i := range list {
		binary.BigEndian.PutUint64(list[i][:], uint64(i)+1)
	}
	return list
}

// BenchmarkSenderDenylistAdd measures full admission of an allowed sender's
// transaction, including signature recovery.
func BenchmarkSenderDenylistAdd(b *testing.B) {
	for _, size := range denylistSizes {
		b.Run(fmt.Sprintf("denylist=%d", size), func(b *testing.B) {
			pool, _ := setupPool()
			defer pool.Close()
			pool.config.SenderDenylist = denylist.New(denylistOf(size))
			// Large enough that no transaction is evicted during the run.
			pool.config.GlobalSlots, pool.config.GlobalQueue = 1<<30, 1<<30
			pool.config.AccountSlots, pool.config.AccountQueue = 1<<30, 1<<30

			const accounts = 64
			txs := make([]*types.Transaction, b.N)
			for a := 0; a < accounts; a++ {
				key, err := crypto.GenerateKey()
				if err != nil {
					b.Fatal(err)
				}
				testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), new(big.Int).Lsh(big.NewInt(1), 100))
				for i := a; i < b.N; i += accounts {
					txs[i] = transaction(uint64(i/accounts), 100_000, key)
				}
			}
			b.ReportAllocs()
			b.ResetTimer()
			for _, tx := range txs {
				if err := pool.addRemote(tx); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}

// BenchmarkSenderDenylistValidate isolates validateTx, the part that runs under
// the pool lock, with the sender already recovered.
func BenchmarkSenderDenylistValidate(b *testing.B) {
	for _, size := range denylistSizes {
		b.Run(fmt.Sprintf("denylist=%d", size), func(b *testing.B) {
			pool, key := setupPool()
			defer pool.Close()
			pool.config.SenderDenylist = denylist.New(denylistOf(size))
			testAddBalance(pool, crypto.PubkeyToAddress(key.PublicKey), new(big.Int).Lsh(big.NewInt(1), 100))
			tx := transaction(0, 100_000, key)
			b.ReportAllocs()
			b.ResetTimer()
			for i := 0; i < b.N; i++ {
				if err := pool.validateTx(tx, false); err != nil {
					b.Fatal(err)
				}
			}
		})
	}
}
