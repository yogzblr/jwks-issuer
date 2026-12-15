// Command certgen writes the test PKI (standard library only):
// a CA, an LB server certificate, client certificates, and agents.json describing them.
// Output goes to -out (default deploy/compose/.generated/certs). Never commit the output.
package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// AgentInfo is what tests and the seed step read from agents.json.
type AgentInfo struct {
	Name       string `json:"name"`
	Tenant     string `json:"tenant"`     // tenant to register (the subject is NOT the source, D-15)
	AgentKind  string `json:"agent_kind"` // single | replicated
	Registered bool   `json:"registered"` // false: never put in the registry
	Serial     string `json:"serial"`     // uppercase hex, as nginx $ssl_client_serial prints it
	IssuerDN   string `json:"issuer_dn"`  // RFC 2253, as nginx $ssl_client_i_dn prints it
	SubjectDN  string `json:"subject_dn"` // RFC 2253
	CertFile   string `json:"cert_file"`
	KeyFile    string `json:"key_file"`
	CA         string `json:"ca"` // which CA signed it: main | other
	NotAfter   string `json:"not_after"`
}

type spec struct {
	name, ou, tenant, kind string
	registered             bool
	ca                     string
	expired                bool
}

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	dir  string
	name string
}

func serial() *big.Int {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[0] &= 0x7f
	b[0] |= 0x01 // keep it non-zero and positive
	return new(big.Int).SetBytes(b)
}

// serialHex formats a serial the way nginx's $ssl_client_serial does: uppercase hex of the
// DER integer bytes, so always an even number of digits (a leading zero is kept).
func serialHex(n *big.Int) string {
	h := strings.ToUpper(n.Text(16))
	if len(h)%2 == 1 {
		h = "0" + h
	}
	return h
}

func writePEM(path, typ string, der []byte, mode os.FileMode) error {
	return os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), mode)
}

func newCA(dir, name string) (*ca, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tpl := &x509.Certificate{
		SerialNumber:          serial(),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Piko Compose Test"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, _ := x509.ParseCertificate(der)
	if err := writePEM(filepath.Join(dir, strings.ReplaceAll(strings.ToLower(name), " ", "-")+".pem"), "CERTIFICATE", der, 0o644); err != nil {
		return nil, err
	}
	return &ca{cert: cert, key: key, dir: dir, name: name}, nil
}

func (c *ca) issue(tpl *x509.Certificate, base string) (*x509.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, c.cert, &key.PublicKey, c.key)
	if err != nil {
		return nil, err
	}
	kder, _ := x509.MarshalECPrivateKey(key)
	if err := writePEM(filepath.Join(c.dir, base+".pem"), "CERTIFICATE", der, 0o644); err != nil {
		return nil, err
	}
	if err := writePEM(filepath.Join(c.dir, base+".key"), "EC PRIVATE KEY", kder, 0o600); err != nil {
		return nil, err
	}
	return x509.ParseCertificate(der)
}

func main() {
	out := flag.String("out", "deploy/compose/.generated/certs", "output directory")
	flag.Parse()
	if err := os.MkdirAll(*out, 0o755); err != nil {
		fatal(err)
	}
	main, err := newCA(*out, "Piko Test CA")
	if err != nil {
		fatal(err)
	}
	other, err := newCA(*out, "Other Test CA")
	if err != nil {
		fatal(err)
	}
	// LB server certificate.
	if _, err := main.issue(&x509.Certificate{
		SerialNumber: serial(),
		Subject:      pkix.Name{CommonName: "lb"},
		DNSNames:     []string{"localhost", "lb"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, "lb"); err != nil {
		fatal(err)
	}
	// Subjects carry an OU on purpose. For agent-c the OU is misleading (payments) while the
	// registry says retail: the subject must be ignored (D-15).
	specs := []spec{
		{"agent-a", "payments", "payments", "single", true, "main", false},
		{"agent-b", "payments", "payments", "single", true, "main", false},
		{"agent-c", "payments", "retail", "single", true, "main", false},
		{"agent-d", "retail", "payments", "replicated", true, "main", false},
		{"agent-e", "payments", "payments", "single", true, "main", false},
		{"agent-unregistered", "payments", "payments", "single", false, "main", false},
		{"agent-expired", "payments", "payments", "single", true, "main", true},
		{"agent-other-ca", "payments", "payments", "single", true, "other", false},
	}
	var infos []AgentInfo
	for _, s := range specs {
		signer := main
		if s.ca == "other" {
			signer = other
		}
		nb, na := time.Now().Add(-time.Hour), time.Now().Add(7*24*time.Hour)
		if s.expired {
			nb, na = time.Now().Add(-48*time.Hour), time.Now().Add(-24*time.Hour)
		}
		cert, err := signer.issue(&x509.Certificate{
			SerialNumber: serial(),
			Subject:      pkix.Name{CommonName: s.name, OrganizationalUnit: []string{s.ou}, Organization: []string{"Piko Compose Test"}},
			NotBefore:    nb,
			NotAfter:     na,
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, s.name)
		if err != nil {
			fatal(err)
		}
		infos = append(infos, AgentInfo{
			Name: s.name, Tenant: s.tenant, AgentKind: s.kind, Registered: s.registered,
			Serial:    serialHex(cert.SerialNumber),
			IssuerDN:  cert.Issuer.String(),
			SubjectDN: cert.Subject.String(),
			CertFile:  s.name + ".pem", KeyFile: s.name + ".key", CA: s.ca,
			NotAfter: cert.NotAfter.UTC().Format(time.RFC3339),
		})
	}
	// Service API PKI (mTLS on the issuer's service listener): its own CA, the issuer's server certificate and one client
	// certificate per scope. service-clients.json is the issuer's SERVICE_CLIENTS_FILE.
	svc, err := newCA(*out, "Piko Service CA")
	if err != nil {
		fatal(err)
	}
	if _, err := svc.issue(&x509.Certificate{
		SerialNumber: serial(), Subject: pkix.Name{CommonName: "issuer"}, DNSNames: []string{"localhost", "issuer"}, IPAddresses: []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}, "issuer-service"); err != nil {
		fatal(err)
	}
	for _, n := range []string{"svc-admin", "svc-enroll", "svc-registry"} {
		if _, err := svc.issue(&x509.Certificate{
			SerialNumber: serial(), Subject: pkix.Name{CommonName: n}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(7 * 24 * time.Hour),
			KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		}, n); err != nil {
			fatal(err)
		}
	}
	clients := `{"clients":[
  {"name":"admin-tool","cn":"svc-admin","scopes":["admin"]},
  {"name":"enrollment-service","cn":"svc-enroll","scopes":["enroll-admin"]},
  {"name":"cert-pipeline","cn":"svc-registry","scopes":["cert-registry"]}]}
`
	if err := os.WriteFile(filepath.Join(*out, "service-clients.json"), []byte(clients), 0o644); err != nil {
		fatal(err)
	}
	b, _ := json.MarshalIndent(infos, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "agents.json"), b, 0o644); err != nil {
		fatal(err)
	}
	// Private keys must be readable by the test runner and containers; the directory is gitignored.
	_ = filepath.Walk(*out, func(p string, i os.FileInfo, err error) error {
		if err == nil && strings.HasSuffix(p, ".key") {
			return os.Chmod(p, 0o644)
		}
		return nil
	})
	fmt.Printf("certgen: wrote %d client certificates to %s\n", len(infos), *out)
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "certgen:", err)
	os.Exit(1)
}
