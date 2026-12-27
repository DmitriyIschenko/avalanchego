// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package denylist

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/ava-labs/libevm/common"
	"github.com/stretchr/testify/require"
)

var (
	addrA = common.Address{0xa}
	addrB = common.Address{0xb}
)

func bodyOf(a common.Address) string { return `{"addresses":["` + a.Hex() + `"]}` }

// fakeService serves whatever its fields say and records the last request.
type fakeService struct {
	status     int
	body, etag string
	last       http.Header
}

func (f *fakeService) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	f.last = r.Header
	if f.status != 0 {
		w.Header().Set("Location", "/elsewhere")
		w.WriteHeader(f.status)
		return
	}
	w.Header().Set("ETag", f.etag)
	if r.Header.Get("If-None-Match") == f.etag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	_, _ = w.Write([]byte(f.body))
}

func TestFollow(t *testing.T) {
	require := require.New(t)
	svc := &fakeService{body: bodyOf(addrA), etag: `"1"`}
	server := httptest.NewServer(svc)
	defer server.Close()
	dir := t.TempDir()
	token, cache := filepath.Join(dir, "token"), filepath.Join(dir, "cache")
	require.NoError(os.WriteFile(token, []byte("one\n"), 0o600))

	static := common.Address{0xc}
	l := New([]common.Address{static})
	l.Follow(server.URL, token, cache)
	require.True(l.Contains(addrA))
	require.True(l.Contains(static))
	require.False(l.Contains(addrB))
	require.Equal("Bearer one", svc.last.Get("Authorization"))

	// A new token is picked up without a restart.
	require.NoError(os.WriteFile(token, []byte("two"), 0o600))
	require.NoError(l.refresh())
	require.Equal("Bearer two", svc.last.Get("Authorization"))
	require.Equal(`"1"`, svc.last.Get("If-None-Match"))

	// No failure clears or changes the list.
	svc.etag = `"2"`
	for _, body := range []string{"", "{}", "null", `{"addresses":null}`, "<html>", `{"addresses":["0x12"]}`, bodyOf(addrB)[:30]} {
		svc.body = body
		require.Error(l.refresh(), body)
		require.True(l.Contains(addrA), body)
	}
	for _, status := range []int{http.StatusFound, http.StatusUnauthorized, http.StatusInternalServerError} {
		svc.status = status
		require.Error(l.refresh())
		require.True(l.Contains(addrA))
	}
	svc.status = 0

	svc.body = bodyOf(addrB)
	require.NoError(l.refresh())
	require.False(l.Contains(addrA))
	require.True(l.Contains(addrB))
	require.True(l.Contains(static))

	// After a restart with the service down, the last list is used.
	server.Close()
	require.Error(l.refresh())
	l = New(nil)
	l.Follow(server.URL, token, cache)
	require.True(l.Contains(addrB))
	require.Equal(1, l.Len())
}

func TestNilList(t *testing.T) {
	require.False(t, (*List)(nil).Contains(addrA))
}

// BenchmarkPollUnchanged measures the client's work for one poll that finds no
// change, together with that of the test server in the same process.
func BenchmarkPollUnchanged(b *testing.B) {
	server := httptest.NewServer(&fakeService{body: bodyOf(addrA), etag: `"1"`})
	defer server.Close()
	l := New(nil)
	l.Follow(server.URL, "", filepath.Join(b.TempDir(), "cache"))
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if err := l.refresh(); err != nil {
			b.Fatal(err)
		}
	}
}
