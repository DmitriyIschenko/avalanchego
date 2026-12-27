// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"github.com/ava-labs/libevm/common"
)

type entry struct {
	Address common.Address `json:"address"`
	Comment string         `json:"comment,omitempty"`
	AddedAt time.Time      `json:"addedAt"`
	AddedBy string         `json:"addedBy"`
}

// store keeps the entries in memory and in one JSON file.
type store struct {
	path string

	mu      sync.RWMutex
	entries map[common.Address]entry
	body    []byte // what nodes receive
	version string // ETag of body
}

// openStore refuses a missing file unless create is set. Otherwise a volume that
// failed to mount would look like an empty list and unblock every address.
func openStore(path string, create bool) (*store, error) {
	s := &store{path: path, entries: map[common.Address]entry{}}
	raw, err := os.ReadFile(path)
	if os.IsNotExist(err) && create {
		return s, s.update(func(map[common.Address]entry) {})
	}
	if err != nil {
		return nil, err
	}
	var list []entry
	if err := json.Unmarshal(raw, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	for _, e := range list {
		s.entries[e.Address] = e
	}
	return s, s.render()
}

// list returns the entries ordered by address.
func (s *store) list() []entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return sorted(s.entries)
}

func (s *store) served() (body []byte, version string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.body, s.version
}

// update applies change to a copy, saves it, and only then makes it visible.
func (s *store) update(change func(map[common.Address]entry)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	next := maps.Clone(s.entries)
	change(next)
	raw, err := json.MarshalIndent(sorted(next), "", "  ")
	if err != nil {
		return err
	}
	if err := writeFile(s.path, raw); err != nil {
		return err
	}
	s.entries = next
	return s.render()
}

func (s *store) render() error {
	addrs := make([]common.Address, 0, len(s.entries))
	for _, e := range sorted(s.entries) {
		addrs = append(addrs, e.Address)
	}
	body, err := json.Marshal(map[string]any{"addresses": addrs})
	if err != nil {
		return err
	}
	sum := sha256.Sum256(body)
	s.body, s.version = body, fmt.Sprintf(`"%x"`, sum[:16])
	return nil
}

func sorted(m map[common.Address]entry) []entry {
	out := make([]entry, 0, len(m))
	for _, e := range m {
		out = append(out, e)
	}
	slices.SortFunc(out, func(a, b entry) int { return bytes.Compare(a.Address[:], b.Address[:]) })
	return out
}

// writeFile replaces path so that a crash leaves the old or the new content.
func writeFile(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	if closeErr := f.Close(); err == nil {
		err = closeErr
	}
	if err != nil {
		return err
	}
	return os.Rename(f.Name(), path)
}
