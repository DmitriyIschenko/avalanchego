// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// Package denylist holds the senders whose transactions this node keeps out of
// its mempool, and optionally follows a list served over HTTP.
package denylist

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/log"

	"github.com/ava-labs/avalanchego/utils/perms"
)

const (
	pollInterval   = 5 * time.Second
	requestTimeout = 5 * time.Second
	maxBodySize    = 16 << 20
)

var errNoAddresses = errors.New(`response has no "addresses" field`)

// List is a set of denied senders. Reads are lock-free.
type List struct {
	static []common.Address
	denied atomic.Pointer[map[common.Address]struct{}]

	// The fields below are only used by Follow and Run.
	client                    http.Client
	url, tokenFile, cacheFile string
	etag                      string // version of the served list in use
	failing                   bool
}

// New returns a list that always contains the given addresses.
func New(static []common.Address) *List {
	l := &List{static: static}
	l.set(nil)
	return l
}

// Contains reports whether addr is denied. A nil list denies nobody.
func (l *List) Contains(addr common.Address) bool {
	if l == nil {
		return false
	}
	_, ok := (*l.denied.Load())[addr]
	return ok
}

// Len returns the number of denied senders.
func (l *List) Len() int { return len(*l.denied.Load()) }

func (l *List) set(served []common.Address) {
	m := make(map[common.Address]struct{}, len(l.static)+len(served))
	for _, addrs := range [][]common.Address{l.static, served} {
		for _, addr := range addrs {
			m[addr] = struct{}{}
		}
	}
	l.denied.Store(&m)
}

// Follow adds the list served at url. It loads the copy saved by an earlier run
// and then asks the service once, so an unreachable service delays startup by at
// most requestTimeout and never prevents it. Call Run to keep the list current.
func (l *List) Follow(url, tokenFile, cacheFile string) {
	l.url, l.tokenFile, l.cacheFile = url, tokenFile, cacheFile
	l.client = http.Client{
		Timeout: requestTimeout,
		// Never carry the token to another location.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	body, err := os.ReadFile(cacheFile)
	if err == nil {
		err = l.apply(body)
	}
	if err != nil {
		log.Warn("no saved denylist", "err", err)
	}
	l.poll()
}

// Run polls the service until stop is closed.
func (l *List) Run(stop <-chan struct{}) {
	ticker := time.NewTicker(pollInterval)
	defer ticker.Stop()
	for {
		select {
		case <-stop:
			return
		case <-ticker.C:
			l.poll()
		}
	}
}

// poll refreshes the list. On any failure the current list stays in force. Only
// the first of consecutive failures is logged.
func (l *List) poll() {
	err := l.refresh()
	if err != nil && !l.failing {
		log.Error("denylist service unavailable, keeping the current list", "count", l.Len(), "err", err)
	} else if err == nil && l.failing {
		log.Info("denylist service available again")
	}
	l.failing = err != nil
}

func (l *List) refresh() error {
	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, l.url, nil)
	if err != nil {
		return err
	}
	if l.tokenFile != "" {
		// Read every time, so that a token can be rotated without a restart.
		token, err := os.ReadFile(l.tokenFile)
		if err != nil {
			return err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	if l.etag != "" {
		req.Header.Set("If-None-Match", l.etag)
	}
	resp, err := l.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusNotModified:
		return nil
	case http.StatusOK:
	default:
		return fmt.Errorf("unexpected status %s", resp.Status)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodySize))
	if err != nil {
		return err
	}
	if err := l.apply(body); err != nil {
		return err
	}
	l.etag = resp.Header.Get("ETag")
	log.Info("denylist changed", "count", l.Len(), "version", l.etag)

	// The list is already in force, so failing to save it is not fatal.
	tmp := l.cacheFile + ".tmp"
	if err := os.WriteFile(tmp, body, perms.ReadWrite); err != nil {
		log.Error("failed to save denylist", "err", err)
	} else if err := os.Rename(tmp, l.cacheFile); err != nil {
		log.Error("failed to save denylist", "err", err)
	}
	return nil
}

func (l *List) apply(body []byte) error {
	var served struct {
		Addresses []common.Address `json:"addresses"`
	}
	if err := json.Unmarshal(body, &served); err != nil {
		return err
	}
	// An unrelated JSON document must not clear the list.
	if served.Addresses == nil {
		return errNoAddresses
	}
	l.set(served.Addresses)
	return nil
}
