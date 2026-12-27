// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

// denylist-service stores the senders that validators keep out of their
// mempools. Validators poll it, see sender-denylist-url in the chain config.
package main

import (
	"context"
	"errors"
	"flag"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"
)

func main() {
	if err := run(); err != nil {
		slog.Error("stopped", "err", err)
		os.Exit(1)
	}
}

func run() error {
	var (
		listen      = flag.String("listen", "127.0.0.1:8080", "address for validators, read-only")
		adminListen = flag.String("admin-listen", "127.0.0.1:8081", "address for changing the list, plain HTTP; do not expose it")
		data        = flag.String("data", "denylist.json", "file with the list")
		create      = flag.Bool("init", false, "create the data file if it does not exist")
		nodeTokens  = flag.String("node-tokens", "nodes.tokens", `file with "<name> <sha256 of token>" lines, one per validator`)
		adminTokens = flag.String("admin-tokens", "admins.tokens", "the same for administrators")
		tlsCert     = flag.String("tls-cert", "", "certificate for -listen; plain HTTP if empty")
		tlsKey      = flag.String("tls-key", "", "key for -listen")
	)
	flag.Parse()

	for _, path := range []string{*nodeTokens, *adminTokens} {
		if _, err := readTokens(path); err != nil {
			return err
		}
	}
	st, err := openStore(*data, *create)
	if err != nil {
		return err
	}
	s := newServer(st, *nodeTokens, *adminTokens)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	nodes, admin := httpServer(*listen, s.nodeHandler()), httpServer(*adminListen, s.adminHandler())
	errs := make(chan error, 2)
	go func() {
		if *tlsCert != "" || *tlsKey != "" {
			errs <- nodes.ListenAndServeTLS(*tlsCert, *tlsKey)
		} else {
			errs <- nodes.ListenAndServe()
		}
	}()
	go func() { errs <- admin.ListenAndServe() }()
	slog.Info("started", "listen", *listen, "tls", *tlsCert != "", "admin", *adminListen, "addresses", len(st.list()))

	select {
	case err = <-errs:
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return errors.Join(err, nodes.Shutdown(shutdown), admin.Shutdown(shutdown))
}

func httpServer(addr string, h http.Handler) *http.Server {
	return &http.Server{
		Addr: addr, Handler: h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       time.Minute, // longer than the poll interval, so that nodes reuse connections
	}
}
