// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

const (
	addrA = "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed" // EIP-55 example
	addrB = "0xfb6916095ca1df60bb79ce92ce3ea74c37c5d359"
)

type fixture struct {
	t           *testing.T
	dir         string
	nodes, adms *httptest.Server
}

func newFixture(t *testing.T) *fixture {
	dir := t.TempDir()
	writeTokens(t, filepath.Join(dir, "nodes"), "v1", "v2")
	writeTokens(t, filepath.Join(dir, "admins"), "alice")
	st, err := openStore(filepath.Join(dir, "list.json"), true)
	require.NoError(t, err)
	s := newServer(st, filepath.Join(dir, "nodes"), filepath.Join(dir, "admins"))
	f := &fixture{t: t, dir: dir, nodes: httptest.NewServer(s.nodeHandler()), adms: httptest.NewServer(s.adminHandler())}
	t.Cleanup(f.nodes.Close)
	t.Cleanup(f.adms.Close)
	return f
}

// writeTokens gives each name the token "<name>-token".
func writeTokens(t *testing.T, path string, names ...string) {
	var b strings.Builder
	b.WriteString("# name sha256\n")
	for _, n := range names {
		fmt.Fprintf(&b, "%s %x\n", n, sha256.Sum256([]byte(n+"-token")))
	}
	require.NoError(t, os.WriteFile(path, []byte(b.String()), 0o600))
}

func (f *fixture) do(method, url, token, body, etag string) (int, string, string) {
	f.t.Helper()
	req, err := http.NewRequestWithContext(f.t.Context(), method, url, strings.NewReader(body))
	require.NoError(f.t, err)
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	resp, err := http.DefaultClient.Do(req)
	require.NoError(f.t, err)
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(f.t, err)
	return resp.StatusCode, string(raw), resp.Header.Get("ETag")
}

func (f *fixture) admin(method, path, body string) (int, string) {
	f.t.Helper()
	code, out, _ := f.do(method, f.adms.URL+path, "alice-token", body, "")
	return code, out
}

func (f *fixture) poll(etag string) (int, string, string) {
	f.t.Helper()
	return f.do(http.MethodGet, f.nodes.URL+"/v1/denylist", "v1-token", "", etag)
}

func TestCRUD(t *testing.T) {
	require := require.New(t)
	f := newFixture(t)

	code, body, empty := f.poll("")
	require.Equal(http.StatusOK, code)
	require.JSONEq(`{"addresses":[]}`, body)

	code, _ = f.admin(http.MethodPost, "/v1/addresses", `{"addresses":["`+addrA+`","`+addrB+`"],"comment":"case 1"}`)
	require.Equal(http.StatusNoContent, code)
	code, body, both := f.poll(empty)
	require.Equal(http.StatusOK, code)
	require.JSONEq(`{"addresses":["`+strings.ToLower(addrA)+`","`+addrB+`"]}`, body)
	code, body, _ = f.poll(both)
	require.Equal(http.StatusNotModified, code)
	require.Empty(body)

	// A comment is not part of what nodes receive.
	code, _ = f.admin(http.MethodPut, "/v1/addresses/"+addrA, `{"comment":"case 2"}`)
	require.Equal(http.StatusNoContent, code)
	code, _, _ = f.poll(both)
	require.Equal(http.StatusNotModified, code)
	_, body = f.admin(http.MethodGet, "/v1/addresses", "")
	require.Contains(body, "case 2")

	// The list survives a restart.
	st, err := openStore(filepath.Join(f.dir, "list.json"), false)
	require.NoError(err)
	_, version := st.served()
	require.Equal(both, version)

	for _, a := range []string{addrA, addrB} {
		code, _ = f.admin(http.MethodDelete, "/v1/addresses/"+a, "")
		require.Equal(http.StatusNoContent, code)
	}
	code, _ = f.admin(http.MethodDelete, "/v1/addresses/"+addrA, "")
	require.Equal(http.StatusNotFound, code)
	_, _, version = f.poll("")
	require.Equal(empty, version)
}

func TestBatchRemoval(t *testing.T) {
	require := require.New(t)
	f := newFixture(t)
	const addrC, missing = "0x00000000000000000000000000000000000000cc", "0x00000000000000000000000000000000000000dd"
	code, _ := f.admin(http.MethodPost, "/v1/addresses", `{"addresses":["`+addrA+`","`+addrB+`","`+addrC+`"]}`)
	require.Equal(http.StatusNoContent, code)

	code, body := f.admin(http.MethodPost, "/v1/addresses/remove",
		`{"addresses":["`+addrA+`","`+missing+`","`+addrB+`","`+strings.ToLower(addrA)+`"]}`)
	require.Equal(http.StatusOK, code)
	require.JSONEq(`{"removed":2,"notFound":["`+missing+`"]}`, body)
	_, body, version := f.poll("")
	require.JSONEq(`{"addresses":["`+addrC+`"]}`, body)

	// The removal survives a restart.
	st, err := openStore(filepath.Join(f.dir, "list.json"), false)
	require.NoError(err)
	_, saved := st.served()
	require.Equal(version, saved)
}

func TestInvalidInputChangesNothing(t *testing.T) {
	f := newFixture(t)
	code, _ := f.admin(http.MethodPut, "/v1/addresses/"+addrB, "")
	require.Equal(t, http.StatusNoContent, code)
	_, _, before := f.poll("")
	for _, body := range []string{
		`{"addresses":["` + addrB + `","0x12"]}`,
		`{"addresses":["` + strings.Replace(addrA, "5aA", "5AA", 1) + `"]}`, // checksum
		`{"addresses":[]}`,
		`{"address":["` + addrB + `"]}`,
		`nonsense`,
	} {
		for _, path := range []string{"/v1/addresses", "/v1/addresses/remove"} {
			code, _ := f.admin(http.MethodPost, path, body)
			require.Equal(t, http.StatusBadRequest, code, path+body)
		}
	}
	_, _, after := f.poll("")
	require.Equal(t, before, after)
}

func TestAuth(t *testing.T) {
	f := newFixture(t)
	for _, token := range []string{"", "wrong", "alice-token"} {
		code, _, _ := f.do(http.MethodGet, f.nodes.URL+"/v1/denylist", token, "", "")
		require.Equal(t, http.StatusUnauthorized, code, token)
	}
	// A validator's token does not give access to the admin API, and the admin
	// API is not served on the address for validators.
	for _, route := range [][2]string{
		{http.MethodGet, "/v1/addresses"},
		{http.MethodPost, "/v1/addresses"},
		{http.MethodPost, "/v1/addresses/remove"},
		{http.MethodPut, "/v1/addresses/" + addrA},
		{http.MethodDelete, "/v1/addresses/" + addrA},
		{http.MethodGet, "/v1/nodes"},
	} {
		code, _, _ := f.do(route[0], f.adms.URL+route[1], "v1-token", "", "")
		require.Equal(t, http.StatusUnauthorized, code, route)
		code, _, _ = f.do(route[0], f.nodes.URL+route[1], "alice-token", "", "")
		require.Equal(t, http.StatusNotFound, code, route)
	}
	// Revocation takes effect at once.
	writeTokens(t, filepath.Join(f.dir, "nodes"), "v2")
	code, _, _ := f.poll("")
	require.Equal(t, http.StatusUnauthorized, code)
}

func TestNodeStatus(t *testing.T) {
	require := require.New(t)
	f := newFixture(t)
	status := func() map[string]nodeStatus {
		_, body := f.admin(http.MethodGet, "/v1/nodes", "")
		var out struct{ Nodes []nodeStatus }
		require.NoError(json.Unmarshal([]byte(body), &out))
		byName := map[string]nodeStatus{}
		for _, n := range out.Nodes {
			byName[n.Name] = n
		}
		return byName
	}
	require.Len(status(), 2)
	require.Nil(status()["v1"].LastSeen)

	_, _, version := f.poll("")
	require.NotNil(status()["v1"].LastSeen)
	require.False(status()["v1"].Current, "sent, but not yet confirmed")
	f.poll(version)
	require.True(status()["v1"].Current)
	require.False(status()["v2"].Current)

	f.admin(http.MethodPut, "/v1/addresses/"+addrA, "")
	require.False(status()["v1"].Current)
}

func TestMissingDataFile(t *testing.T) {
	_, err := openStore(filepath.Join(t.TempDir(), "list.json"), false)
	require.ErrorIs(t, err, os.ErrNotExist)
}
