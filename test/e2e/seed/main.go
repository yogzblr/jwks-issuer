// Command seed prepares the issuer for the compose scenarios through its service API (mTLS): tenants, endpoints, and one
// certificate registry row per registered test certificate (decision D-15). It is idempotent: "already exists" is fine.
// Standard library only. Reads certgen's output from -certs.
package main

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

type agentInfo struct {
	Name       string `json:"name"`
	Tenant     string `json:"tenant"`
	AgentKind  string `json:"agent_kind"`
	Registered bool   `json:"registered"`
	CertFile   string `json:"cert_file"`
}

var endpointsOf = map[string][]string{
	"agent-a": {"orders-api", "ledger"}, "agent-b": {"orders-api", "billing-api"}, "agent-c": {"shop-api"},
	"agent-d": {"orders-api"}, "agent-e": {"billing-api"}, "agent-expired": {"orders-api"}, "agent-other-ca": {"orders-api"},
}

func main() {
	certs := flag.String("certs", "/certs", "certgen output directory")
	base := flag.String("issuer", "https://issuer:8443", "service listener")
	wait := flag.Duration("wait", 90*time.Second, "how long to wait for the issuer")
	flag.Parse()

	caPEM, err := os.ReadFile(filepath.Join(*certs, "piko-service-ca.pem"))
	check(err)
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		check(fmt.Errorf("no CA in piko-service-ca.pem"))
	}
	client := func(name string) *http.Client {
		c, err := tls.LoadX509KeyPair(filepath.Join(*certs, name+".pem"), filepath.Join(*certs, name+".key"))
		check(err)
		return &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, Certificates: []tls.Certificate{c}, MinVersion: tls.VersionTLS12}}}
	}
	admin, registry := client("svc-admin"), client("svc-registry")

	post := func(c *http.Client, path string, body any) {
		b, _ := json.Marshal(body)
		var last error
		for deadline := time.Now().Add(*wait); time.Now().Before(deadline); time.Sleep(time.Second) {
			resp, err := c.Post(*base+"/internal/v1"+path, "application/json", bytes.NewReader(b))
			if err != nil {
				last = err
				continue
			}
			out, _ := io.ReadAll(resp.Body)
			resp.Body.Close()
			if resp.StatusCode == 201 || resp.StatusCode == 409 {
				return
			}
			check(fmt.Errorf("POST %s: %d %s", path, resp.StatusCode, out))
		}
		check(fmt.Errorf("POST %s: issuer not reachable: %v", path, last))
	}

	post(admin, "/tenants", map[string]any{"id": "payments", "name": "Payments", "default_endpoints": []string{"orders-api"}})
	post(admin, "/tenants", map[string]any{"id": "retail", "name": "Retail", "default_endpoints": []string{"shop-api"}})
	for _, e := range []struct {
		id, tenant, cluster string
		shared              bool
	}{
		{"orders-api", "payments", "k8", true}, {"billing-api", "payments", "k8", true}, {"ledger", "payments", "k8", false},
		{"batch-api", "payments", "agent", true}, {"shop-api", "retail", "k8", true},
	} {
		post(admin, "/endpoints", map[string]any{"id": e.id, "tenant_id": e.tenant, "cluster": e.cluster, "shared": e.shared})
	}

	var infos []agentInfo
	b, err := os.ReadFile(filepath.Join(*certs, "agents.json"))
	check(err)
	check(json.Unmarshal(b, &infos))
	n := 0
	for _, a := range infos {
		if !a.Registered {
			continue
		}
		cert := parse(filepath.Join(*certs, a.CertFile))
		issuerID := hex.EncodeToString(cert.AuthorityKeyId)
		if len(cert.AuthorityKeyId) == 0 {
			check(fmt.Errorf("%s has no AuthorityKeyId", a.Name))
		}
		post(registry, "/client-certs", map[string]any{
			"issuer_id": issuerID, "serial": hex.EncodeToString(new(big.Int).Set(cert.SerialNumber).Bytes()),
			"tenant_id": a.Tenant, "agent_kind": a.AgentKind, "endpoints": endpointsOf[a.Name],
			"not_after": cert.NotAfter.UTC().Format(time.RFC3339),
		})
		n++
	}
	fmt.Printf("seed: 2 tenants, 5 endpoints, %d certificates registered\n", n)
}

func parse(path string) *x509.Certificate {
	b, err := os.ReadFile(path)
	check(err)
	blk, _ := pem.Decode(b)
	if blk == nil {
		check(fmt.Errorf("%s: not PEM", path))
	}
	c, err := x509.ParseCertificate(blk.Bytes)
	check(err)
	return c
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "seed:", err)
		os.Exit(1)
	}
}
