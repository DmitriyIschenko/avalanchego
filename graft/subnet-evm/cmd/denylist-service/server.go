// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/ava-labs/libevm/common"
)

const maxRequestSize = 4 << 20

type nodeStatus struct {
	Name     string     `json:"name"`
	LastSeen *time.Time `json:"lastSeen"` // null if not seen since the service started
	Version  string     `json:"version"`  // list version the node had at its last request
	Current  bool       `json:"current"`  // whether that is the version served now
}

type server struct {
	store                   *store
	nodeTokens, adminTokens string // paths

	mu    sync.Mutex
	nodes map[string]nodeStatus
}

func newServer(s *store, nodeTokens, adminTokens string) *server {
	return &server{store: s, nodeTokens: nodeTokens, adminTokens: adminTokens, nodes: map[string]nodeStatus{}}
}

// nodeHandler is what validators can reach. It is read-only.
func (s *server) nodeHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/denylist", auth(s.nodeTokens, s.getDenylist))
	return mux
}

// adminHandler changes the list. It is served on a separate address.
func (s *server) adminHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/addresses", auth(s.adminTokens, s.listAddresses))
	mux.HandleFunc("POST /v1/addresses", auth(s.adminTokens, s.addAddresses))
	mux.HandleFunc("POST /v1/addresses/remove", auth(s.adminTokens, s.removeAddresses))
	mux.HandleFunc("PUT /v1/addresses/{address}", auth(s.adminTokens, s.putAddress))
	mux.HandleFunc("DELETE /v1/addresses/{address}", auth(s.adminTokens, s.deleteAddress))
	mux.HandleFunc("GET /v1/nodes", auth(s.adminTokens, s.listNodes))
	return mux
}

// readTokens parses lines of the form "<name> <sha256 of token in hex>".
func readTokens(path string) (map[string]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	names := map[string]string{}
	for i, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if len(fields) != 2 {
			return nil, fmt.Errorf("%s:%d: want \"<name> <sha256>\"", path, i+1)
		}
		hash := strings.ToLower(fields[1])
		if b, err := hex.DecodeString(hash); err != nil || len(b) != sha256.Size {
			return nil, fmt.Errorf("%s:%d: not a hex SHA-256", path, i+1)
		}
		names[hash] = fields[0]
	}
	return names, nil
}

// auth reads the token file on every request, so that adding or revoking a token
// needs no restart. Tokens are looked up by hash, which leaks no timing about
// the token itself.
func auth(tokens string, next func(http.ResponseWriter, *http.Request, string)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		names, err := readTokens(tokens)
		if err != nil {
			slog.Error("cannot read tokens", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		token, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		sum := sha256.Sum256([]byte(token))
		name, known := names[hex.EncodeToString(sum[:])]
		if !ok || token == "" || !known {
			slog.Warn("unauthorized", "remote", r.RemoteAddr, "method", r.Method, "path", r.URL.Path)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize)
		next(w, r, name)
	}
}

func (s *server) getDenylist(w http.ResponseWriter, r *http.Request, node string) {
	body, version := s.store.served()
	has, now := r.Header.Get("If-None-Match"), time.Now().UTC()

	s.mu.Lock()
	s.nodes[node] = nodeStatus{Name: node, LastSeen: &now, Version: has}
	s.mu.Unlock()

	w.Header().Set("ETag", version)
	if has == version {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(body)
}

func (s *server) listAddresses(w http.ResponseWriter, _ *http.Request, _ string) {
	reply(w, s.store.list())
}

// addAddresses adds all the given addresses or, if one is malformed, none.
func (s *server) addAddresses(w http.ResponseWriter, r *http.Request, admin string) {
	var req struct {
		Addresses []string `json:"addresses"`
		Comment   string   `json:"comment"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Addresses) == 0 {
		http.Error(w, "no addresses", http.StatusBadRequest)
		return
	}
	s.put(w, admin, req.Comment, req.Addresses...)
}

func (s *server) putAddress(w http.ResponseWriter, r *http.Request, admin string) {
	var req struct {
		Comment string `json:"comment"`
	}
	if r.ContentLength != 0 && !decode(w, r, &req) {
		return
	}
	s.put(w, admin, req.Comment, r.PathValue("address"))
}

func (s *server) put(w http.ResponseWriter, admin, comment string, raw ...string) {
	addrs, err := parseAddresses(raw)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	now := time.Now().UTC()
	err = s.store.update(func(m map[common.Address]entry) {
		for _, addr := range addrs {
			e, ok := m[addr]
			if !ok {
				e = entry{Address: addr, AddedAt: now, AddedBy: admin}
			}
			e.Comment = comment
			m[addr] = e
		}
	})
	if s.saved(w, err) {
		slog.Info("addresses set", "admin", admin, "addresses", addrs, "comment", comment)
		w.WriteHeader(http.StatusNoContent)
	}
}

func (s *server) deleteAddress(w http.ResponseWriter, r *http.Request, admin string) {
	addr, err := parseAddress(r.PathValue("address"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	var found bool
	err = s.store.update(func(m map[common.Address]entry) {
		_, found = m[addr]
		delete(m, addr)
	})
	if !s.saved(w, err) {
		return
	}
	if !found {
		http.Error(w, "not in the list", http.StatusNotFound)
		return
	}
	slog.Info("address removed", "admin", admin, "address", addr)
	w.WriteHeader(http.StatusNoContent)
}

// removeAddresses removes all the given addresses or, if one is malformed, none.
// Addresses that are not in the list are reported and do not fail the request.
func (s *server) removeAddresses(w http.ResponseWriter, r *http.Request, admin string) {
	var req struct {
		Addresses []string `json:"addresses"`
	}
	if !decode(w, r, &req) {
		return
	}
	if len(req.Addresses) == 0 {
		http.Error(w, "no addresses", http.StatusBadRequest)
		return
	}
	addrs, err := parseAddresses(req.Addresses)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	// A repeated address must not be reported as missing after its removal.
	slices.SortFunc(addrs, func(a, b common.Address) int { return bytes.Compare(a[:], b[:]) })
	addrs = slices.Compact(addrs)
	removed, notFound := []common.Address{}, []common.Address{}
	err = s.store.update(func(m map[common.Address]entry) {
		for _, addr := range addrs {
			if _, ok := m[addr]; !ok {
				notFound = append(notFound, addr)
				continue
			}
			delete(m, addr)
			removed = append(removed, addr)
		}
	})
	if !s.saved(w, err) {
		return
	}
	slog.Info("addresses removed", "admin", admin, "addresses", removed)
	reply(w, map[string]any{"removed": len(removed), "notFound": notFound})
}

// listNodes shows which validators already apply the current list. A node is
// reported as current from the first request it makes after applying it.
func (s *server) listNodes(w http.ResponseWriter, _ *http.Request, _ string) {
	names, err := readTokens(s.nodeTokens)
	if err != nil {
		slog.Error("cannot read tokens", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	_, version := s.store.served()
	nodes := make([]nodeStatus, 0, len(names))
	s.mu.Lock()
	for _, name := range names {
		n := s.nodes[name]
		n.Name, n.Current = name, n.Version == version
		nodes = append(nodes, n)
	}
	s.mu.Unlock()
	reply(w, map[string]any{"version": version, "nodes": nodes})
}

func (*server) saved(w http.ResponseWriter, err error) bool {
	if err != nil {
		slog.Error("cannot save the list", "err", err)
		http.Error(w, "cannot save the list", http.StatusInternalServerError)
	}
	return err == nil
}

func parseAddresses(raw []string) ([]common.Address, error) {
	addrs := make([]common.Address, len(raw))
	for i, a := range raw {
		addr, err := parseAddress(a)
		if err != nil {
			return nil, err
		}
		addrs[i] = addr
	}
	return addrs, nil
}

// parseAddress also checks the EIP-55 checksum of mixed-case addresses, which
// catches typing errors.
func parseAddress(s string) (common.Address, error) {
	if !strings.HasPrefix(s, "0x") || !common.IsHexAddress(s) {
		return common.Address{}, fmt.Errorf("invalid address %q", s)
	}
	addr := common.HexToAddress(s)
	digits := s[2:]
	if digits != strings.ToLower(digits) && digits != strings.ToUpper(digits) && s != addr.Hex() {
		return common.Address{}, fmt.Errorf("wrong checksum in address %q", s)
	}
	return addr, nil
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	d := json.NewDecoder(r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(v); err != nil {
		status := http.StatusBadRequest
		if tooLarge := new(http.MaxBytesError); errors.As(err, &tooLarge) {
			status = http.StatusRequestEntityTooLarge
		}
		http.Error(w, err.Error(), status)
		return false
	}
	return true
}

func reply(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}
