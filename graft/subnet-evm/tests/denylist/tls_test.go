// Copyright (C) 2019, Ava Labs, Inc. All rights reserved.
// See the file LICENSE for licensing terms.

package denylist

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

// certAuthority issues certificates for the service.
type certAuthority struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

// trustedCA is the authority that validators trust. Its certificate is in
// trustedCAFile.
var (
	trustedCA     *certAuthority
	trustedCAFile string
)

func createTrustedCA(dir string) error {
	var err error
	if trustedCA, err = newCertAuthority(); err != nil {
		return err
	}
	trustedCAFile = filepath.Join(dir, "ca.crt")
	return writePEM(trustedCAFile, "CERTIFICATE", trustedCA.cert.Raw)
}

// wrapPlugin writes to dir a script that runs the plugin with the test CA in
// place of the system's CA bundle. AvalancheGo passes only GRPC_* and GODEBUG*
// variables to plugins, so setting SSL_CERT_FILE for the node has no effect.
func wrapPlugin(dir, plugin string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	script := fmt.Sprintf("#!/bin/sh\nSSL_CERT_FILE='%s' exec '%s' \"$@\"\n", trustedCAFile, plugin)
	return os.WriteFile(filepath.Join(dir, filepath.Base(plugin)), []byte(script), 0o700)
}

func newCertAuthority() (*certAuthority, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "denylist test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	return &certAuthority{cert: cert, key: key}, err
}

// issue writes tls.crt and tls.key for the given IP address to dir.
func (ca *certAuthority) issue(dir, ip string) error {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "denylist-service"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour),
		IPAddresses: []net.IP{net.ParseIP(ip)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, ca.cert, &key.PublicKey, ca.key)
	if err != nil {
		return err
	}
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return err
	}
	if err := writePEM(filepath.Join(dir, "tls.key"), "EC PRIVATE KEY", keyDER); err != nil {
		return err
	}
	return writePEM(filepath.Join(dir, "tls.crt"), "CERTIFICATE", der)
}

func writePEM(path, blockType string, der []byte) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600)
}
