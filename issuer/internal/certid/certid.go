// Package certid computes the identity of a client certificate the way the registry keys it:
// (issuer id, serial), both lowercase hex, computed by the issuer from the parsed certificate.
package certid

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"math/big"
	"net/url"
	"strings"
)

// ID identifies a certificate in the registry.
type ID struct {
	IssuerID    string // hex AuthorityKeyId, fallback hex SHA-256 of the raw issuer DN
	Serial      string // minimal big-endian bytes, lowercase hex (always an even number of digits)
	Fingerprint []byte // SHA-256 of the DER certificate
}

// FromCertificate derives the identity from a parsed leaf certificate.
func FromCertificate(c *x509.Certificate) (ID, error) {
	if c.SerialNumber == nil || c.SerialNumber.Sign() <= 0 {
		return ID{}, errors.New("certificate serial is not positive")
	}
	var issuer string
	if len(c.AuthorityKeyId) > 0 {
		issuer = hex.EncodeToString(c.AuthorityKeyId)
	} else {
		sum := sha256.Sum256(c.RawIssuer)
		issuer = hex.EncodeToString(sum[:])
	}
	fp := sha256.Sum256(c.Raw)
	return ID{IssuerID: issuer, Serial: SerialHex(c.SerialNumber), Fingerprint: fp[:]}, nil
}

// SerialHex is the canonical serial: minimal big-endian bytes in lowercase hex.
func SerialHex(n *big.Int) string { return hex.EncodeToString(n.Bytes()) }

// ParseCertificateHeader decodes the X-Client-Cert header value: URL-encoded PEM of the leaf certificate.
func ParseCertificateHeader(v string) (*x509.Certificate, error) {
	if v == "" || len(v) > 16<<10 {
		return nil, errors.New("certificate header missing or too large")
	}
	pemText, err := url.QueryUnescape(v)
	if err != nil {
		return nil, errors.New("certificate header is not URL-encoded")
	}
	return ParsePEM(pemText)
}

// ParsePEM parses exactly one PEM certificate.
func ParsePEM(pemText string) (*x509.Certificate, error) {
	rest := []byte(strings.TrimSpace(pemText))
	block, rest := pemDecode(rest)
	if block == nil || block.Type != "CERTIFICATE" {
		return nil, errors.New("not a PEM certificate")
	}
	if len(strings.TrimSpace(string(rest))) > 0 {
		return nil, errors.New("more than one PEM block")
	}
	return x509.ParseCertificate(block.Bytes)
}

// NormalizeIssuerID canonicalises an issuer id given by an operator: lowercase hex, even length, 1 to 64 bytes.
func NormalizeIssuerID(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > 64 {
		return "", errors.New("issuer_id must be 2 to 128 hex digits")
	}
	return s, nil
}

// NormalizeSerial canonicalises a serial given by an operator: lowercase hex, leading zero bytes removed,
// an odd number of digits padded to a whole byte. Zero and anything over 20 bytes is refused (RFC 5280).
func NormalizeSerial(s string) (string, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.ReplaceAll(s, ":", "")
	if len(s)%2 == 1 {
		s = "0" + s
	}
	b, err := hex.DecodeString(s)
	if err != nil || len(b) == 0 {
		return "", errors.New("serial must be hexadecimal")
	}
	n := new(big.Int).SetBytes(b)
	if n.Sign() == 0 || len(n.Bytes()) > 20 {
		return "", errors.New("serial must be non-zero and at most 20 bytes")
	}
	return SerialHex(n), nil
}
