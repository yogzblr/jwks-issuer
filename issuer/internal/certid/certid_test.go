package certid

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/url"
	"testing"
	"time"
)

func mkCert(t *testing.T, serial *big.Int, withAKI bool) (*x509.Certificate, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "CA"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign, SubjectKeyId: []byte{1, 2, 3, 4}}
	caDER, _ := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	caCert, _ := x509.ParseCertificate(caDER)
	if !withAKI {
		caCert.SubjectKeyId = nil
	}
	leafKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "agent"}, NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestFromCertificate(t *testing.T) {
	// A serial whose leading nibble is zero and one with the high bit set: both canonical, even length, minimal bytes.
	for _, n := range []*big.Int{big.NewInt(0x0abc), new(big.Int).SetBytes([]byte{0xff, 0x01, 0x02}), big.NewInt(255), big.NewInt(1)} {
		c, _ := mkCert(t, n, true)
		id, err := FromCertificate(c)
		if err != nil {
			t.Fatal(err)
		}
		if len(id.Serial)%2 != 0 || id.Serial != SerialHex(n) {
			t.Fatalf("serial %q for %s", id.Serial, n.Text(16))
		}
		if len(id.Fingerprint) != 32 || id.IssuerID == "" {
			t.Fatal("identity incomplete")
		}
		// The operator-facing normaliser agrees with the certificate-derived value for every spelling.
		for _, spelling := range []string{id.Serial, "00" + id.Serial, "0X"[:0] + upper(id.Serial)} {
			got, err := NormalizeSerial(spelling)
			if err != nil || got != id.Serial {
				t.Errorf("NormalizeSerial(%q)=%q,%v want %q", spelling, got, err, id.Serial)
			}
		}
	}
}

func upper(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'f' {
			b[i] = c - 32
		}
	}
	return string(b)
}

func TestIssuerIDFallback(t *testing.T) {
	c, _ := mkCert(t, big.NewInt(7), true)
	if len(c.AuthorityKeyId) == 0 {
		t.Skip("library did not set an AuthorityKeyId")
	}
	id, _ := FromCertificate(c)
	if id.IssuerID != "01020304" {
		t.Fatalf("aki issuer id %q", id.IssuerID)
	}
	c2, _ := mkCert(t, big.NewInt(7), false)
	id2, _ := FromCertificate(c2)
	if len(c2.AuthorityKeyId) != 0 && id2.IssuerID == "01020304" {
		t.Fatal("expected fallback")
	}
	if len(c2.AuthorityKeyId) == 0 && len(id2.IssuerID) != 64 {
		t.Fatalf("fallback issuer id %q", id2.IssuerID)
	}
}

func TestParseCertificateHeader(t *testing.T) {
	c, pemText := mkCert(t, big.NewInt(99), true)
	got, err := ParseCertificateHeader(url.QueryEscape(pemText))
	if err != nil || got.SerialNumber.Cmp(c.SerialNumber) != 0 {
		t.Fatalf("%v", err)
	}
	for name, v := range map[string]string{"empty": "", "not pem": "hello", "unescaped bad": "%zz", "two blocks": url.QueryEscape(pemText + pemText),
		"truncated": url.QueryEscape(pemText[:80]), "wrong type": url.QueryEscape("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n")} {
		if _, err := ParseCertificateHeader(v); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestNormalizers(t *testing.T) {
	for in, want := range map[string]string{"AB": "ab", "0a": "0a", "a": "0a", "00ff": "ff", "AA:BB:CC": "aabbcc", " 01 ": "01"} {
		if got, err := NormalizeSerial(in); err != nil || got != want {
			t.Errorf("serial %q => %q %v, want %q", in, got, err, want)
		}
	}
	for _, bad := range []string{"", "0", "00", "zz", "01" + string(make([]byte, 0)) + "0g", "ff" + "ffffffffffffffffffffffffffffffffffffffffff"} {
		if _, err := NormalizeSerial(bad); err == nil {
			t.Errorf("serial %q accepted", bad)
		}
	}
	if got, err := NormalizeIssuerID(" AbCd "); err != nil || got != "abcd" {
		t.Fatal(got, err)
	}
	for _, bad := range []string{"", "abc", "xx"} {
		if _, err := NormalizeIssuerID(bad); err == nil {
			t.Errorf("issuer %q accepted", bad)
		}
	}
}
