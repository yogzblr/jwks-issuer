package main

import (
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, p string) *x509.Certificate {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	blk, _ := pem.Decode(b)
	c, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

func TestCAsAndLeaves(t *testing.T) {
	dir := t.TempDir()
	m, err := newCA(dir, "Piko Test CA")
	if err != nil {
		t.Fatal(err)
	}
	o, err := newCA(dir, "Other Test CA")
	if err != nil {
		t.Fatal(err)
	}
	if m.cert.SerialNumber.Cmp(o.cert.SerialNumber) == 0 {
		t.Fatal("serial reuse")
	}
	leaf, err := m.issue(&x509.Certificate{SerialNumber: serial(), NotBefore: m.cert.NotBefore, NotAfter: m.cert.NotAfter,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}, "x")
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(load(t, filepath.Join(dir, "piko-test-ca.pem")))
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatal(err)
	}
	poolO := x509.NewCertPool()
	poolO.AddCert(o.cert)
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: poolO, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("must not verify against the other CA")
	}
}

func TestSerialHexIsEvenLengthUppercase(t *testing.T) {
	for in, want := range map[int64]string{1: "01", 255: "FF", 256: "0100", 0xABC: "0ABC"} {
		if got := serialHex(big.NewInt(in)); got != want {
			t.Fatalf("%d: got %s want %s", in, got, want)
		}
	}
}
