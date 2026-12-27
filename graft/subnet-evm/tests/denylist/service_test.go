// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package denylist

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"github.com/ava-labs/libevm/common"
	"github.com/ava-labs/libevm/core/types"
	"github.com/stretchr/testify/require"
)

// service runs the denylist-service binary for one network.
type service struct {
	t                       *testing.T
	binary, dir             string
	nodeListen, adminListen string
	cmd                     *exec.Cmd
}

func newService(t *testing.T, buildDir string) *service {
	s := &service{
		t: t, binary: filepath.Join(buildDir, "denylist-service"), dir: t.TempDir(),
		nodeListen: freeAddress(t), adminListen: freeAddress(t),
	}
	var tokens bytes.Buffer
	for _, i := range validators() {
		token := []byte(nodeName(i) + "-secret")
		require.NoError(t, os.WriteFile(s.tokenFile(i), token, 0o600))
		fmt.Fprintf(&tokens, "%s %x\n", nodeName(i), sha256.Sum256(token))
	}
	require.NoError(t, os.WriteFile(filepath.Join(s.dir, "nodes.tokens"), tokens.Bytes(), 0o600))
	admin := fmt.Sprintf("test %x\n", sha256.Sum256([]byte("admin-secret")))
	require.NoError(t, os.WriteFile(filepath.Join(s.dir, "admins.tokens"), []byte(admin), 0o600))
	t.Cleanup(s.stop)
	s.start()
	return s
}

func freeAddress(t *testing.T) string {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer l.Close()
	return l.Addr().String()
}

func (s *service) url() string            { return "http://" + s.nodeListen + "/v1/denylist" }
func (s *service) tokenFile(i int) string { return filepath.Join(s.dir, nodeName(i)+".token") }

func (s *service) start() {
	s.cmd = exec.Command(s.binary, "-init", "-listen", s.nodeListen, "-admin-listen", s.adminListen)
	s.cmd.Dir = s.dir
	s.cmd.Stderr = os.Stderr
	require.NoError(s.t, s.cmd.Start())
	require.Eventually(s.t, func() bool {
		c, err := net.Dial("tcp", s.adminListen)
		if err != nil {
			return false
		}
		return c.Close() == nil
	}, 10*time.Second, 50*time.Millisecond)
}

func (s *service) stop() {
	if s.cmd == nil {
		return
	}
	_ = s.cmd.Process.Kill()
	_ = s.cmd.Wait()
	s.cmd = nil
}

func (s *service) admin(method, path string, out any) {
	s.t.Helper()
	req, err := http.NewRequest(method, "http://"+s.adminListen+path, nil)
	require.NoError(s.t, err)
	req.Header.Set("Authorization", "Bearer admin-secret")
	resp, err := http.DefaultClient.Do(req)
	require.NoError(s.t, err)
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	require.NoError(s.t, err)
	require.Less(s.t, resp.StatusCode, 300, string(body))
	if out != nil {
		require.NoError(s.t, json.Unmarshal(body, out))
	}
}

// set makes the list equal to addrs through the CRUD API.
func (s *service) set(addrs ...common.Address) {
	s.t.Helper()
	var current []struct {
		Address common.Address `json:"address"`
	}
	s.admin(http.MethodGet, "/v1/addresses", &current)
	want := map[common.Address]bool{}
	for _, a := range addrs {
		want[a] = true
	}
	for _, e := range current {
		if want[e.Address] {
			delete(want, e.Address)
		} else {
			s.admin(http.MethodDelete, "/v1/addresses/"+e.Address.Hex(), nil)
		}
	}
	for a := range want {
		s.admin(http.MethodPut, "/v1/addresses/"+a.Hex(), nil)
	}
}

// allCurrent reports whether every validator has confirmed the current list.
func (s *service) allCurrent() bool {
	var out struct {
		Nodes []struct {
			Current bool `json:"current"`
		} `json:"nodes"`
	}
	s.admin(http.MethodGet, "/v1/nodes", &out)
	require.Len(s.t, out.Nodes, numValidators)
	for _, n := range out.Nodes {
		if !n.Current {
			return false
		}
	}
	return true
}

// setAndMeasure changes the list and returns how long it took until every
// validator logged that it applies the new one.
func (n *testNet) setAndMeasure(addrs ...common.Address) time.Duration {
	n.t.Helper()
	const entry = "denylist changed"
	before := map[int]int{}
	for _, i := range validators() {
		before[i] = len(n.logLines(i, entry))
	}
	start := time.Now()
	n.service.set(addrs...)
	for _, i := range validators() {
		n.eventually(nodeName(i)+" applies the new list", func() bool { return len(n.logLines(i, entry)) > before[i] })
	}
	return time.Since(start).Round(100 * time.Millisecond)
}

// scenarioService changes the list while the validators are running.
func scenarioService(n *testNet) {
	n.fund()
	n.mature()
	restart := func() {
		n.stop(validators()...)
		n.start(validators()...)
	}
	for _, i := range validators() {
		n.configure(i, patched, []common.Address{})
	}
	restart()
	for _, i := range validators() {
		n.requireDenylistLogged(i, 0)
	}
	n.waitMined(n.send(n.denied, n.recipient.addr, tokens(1)))
	n.logf("service: empty list, the sender's transaction is mined")

	n.logf("service: address added, in force on V1..V5 after %s", n.setAndMeasure(n.denied.addr))
	n.eventually("the service reports every validator as current", n.service.allCurrent)
	requireDenied := func(tx *types.Transaction, what string) {
		n.t.Helper()
		start, nonce, balance := n.height(r1), n.nonce(r1, n.denied.addr, "latest"), n.balance(r1, n.denied.addr)
		counts, _ := n.driveFullRotation(start)
		end := n.height(r1)
		n.requireInSync(start, end)
		n.requireNotIncluded(tx, start+1, end, nonce, balance)
		n.requireRejectedBy(tx, validators()...)
		n.logf("service: %s: denied tx in none of %d blocks, built by V1..V5: %v", what, end-start, counts)
	}
	tx := n.send(n.denied, n.recipient.addr, tokens(1))
	requireDenied(tx, "added without a restart")

	var delays []time.Duration
	for k := range 6 {
		addrs := []common.Address{n.denied.addr}
		if k%2 == 0 {
			addrs = append(addrs, n.recipient.addr)
		}
		delays = append(delays, n.setAndMeasure(addrs...))
	}
	n.logf("service: delays of 6 more changes: %v", delays)

	n.service.stop()
	restart()
	for _, i := range validators() {
		n.requireDenylistLogged(i, 1)
		n.require.NotEmpty(n.logLines(i, "denylist service unavailable"), nodeName(i))
	}
	requireDenied(tx, "service down, validators restarted")

	n.service.start()
	for _, i := range validators() {
		n.eventually(nodeName(i)+" reconnects", func() bool { return len(n.logLines(i, "denylist service available again")) > 0 })
	}
	n.logf("service: address removed, in force on V1..V5 after %s", n.setAndMeasure())
	start := time.Now()
	n.waitMined(tx)
	n.logf("service: the old tx held by R1 was mined %s after that", time.Since(start).Round(time.Second))
}
