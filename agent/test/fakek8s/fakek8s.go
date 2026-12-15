// Package fakek8s is a fake Kubernetes API server (TLS) that serves one Secret, for the credential
// store tests: GET, dry-run PATCH and PUT with resourceVersion locking, plus switches to force
// conflicts and statuses, and a call log. It also lays out a fake service-account directory.
package fakek8s

import (
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"testing"
)

const (
	Namespace  = "payments"
	SecretName = "acme-cred"
)

// API is the fake server. Fields are guarded by Mu; tests that touch them from other goroutines
// must lock.
type API struct {
	Mu       sync.Mutex
	Srv      *httptest.Server
	Data     map[string]string // base64 values
	RV       int
	Calls    []string
	Tokens   []string
	Status   map[string]int // method -> forced status
	Conflict int            // PUTs to answer with 409 before accepting
	OnPut    func(f *API)   // runs inside a PUT, before the conflict logic (Mu is held)
	Missing  bool

	// Service account files.
	BaseURL, TokenFile, CAFile, NSFile string
}

// New starts the server and writes the service-account files into a temp dir.
func New(t testing.TB) *API {
	f := &API{Data: map[string]string{}, RV: 1, Status: map[string]int{}}
	f.Srv = httptest.NewTLSServer(http.HandlerFunc(f.handle))
	t.Cleanup(f.Srv.Close)
	dir := t.TempDir()
	f.BaseURL = f.Srv.URL
	f.CAFile, f.TokenFile, f.NSFile = filepath.Join(dir, "ca.crt"), filepath.Join(dir, "token"), filepath.Join(dir, "namespace")
	must := func(err error) {
		if err != nil {
			t.Fatal(err)
		}
	}
	must(os.WriteFile(f.CAFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: f.Srv.Certificate().Raw}), 0o644))
	must(os.WriteFile(f.TokenFile, []byte("sa-token-1"), 0o600))
	must(os.WriteFile(f.NSFile, []byte(Namespace+"\n"), 0o644))
	return f
}

// B64 encodes a value the way a Secret stores it.
func B64(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }

// Count returns the number of recorded calls that start with prefix (e.g. "PUT").
func (f *API) Count(prefix string) int {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	n := 0
	for _, c := range f.Calls {
		if len(c) >= len(prefix) && c[:len(prefix)] == prefix {
			n++
		}
	}
	return n
}

func (f *API) obj() map[string]any {
	d := map[string]any{}
	for k, v := range f.Data {
		d[k] = v
	}
	return map[string]any{"apiVersion": "v1", "kind": "Secret",
		"metadata": map[string]any{"name": SecretName, "namespace": Namespace, "resourceVersion": strconv.Itoa(f.RV)},
		"type":     "Opaque", "data": d}
}

func (f *API) handle(w http.ResponseWriter, r *http.Request) {
	f.Mu.Lock()
	defer f.Mu.Unlock()
	f.Calls = append(f.Calls, r.Method+" "+r.URL.Path+"?"+r.URL.RawQuery)
	f.Tokens = append(f.Tokens, r.Header.Get("Authorization"))
	if f.Missing {
		w.WriteHeader(404)
		return
	}
	if st := f.Status[r.Method]; st != 0 {
		w.WriteHeader(st)
		return
	}
	if r.URL.Path != "/api/v1/namespaces/"+Namespace+"/secrets/"+SecretName {
		w.WriteHeader(404)
		return
	}
	switch r.Method {
	case http.MethodGet:
		_ = json.NewEncoder(w).Encode(f.obj())
	case http.MethodPatch:
		if r.URL.Query().Get("dryRun") != "All" || r.Header.Get("Content-Type") != "application/merge-patch+json" {
			w.WriteHeader(400)
			return
		}
		_ = json.NewEncoder(w).Encode(f.obj())
	case http.MethodPut:
		b, _ := io.ReadAll(r.Body)
		var o map[string]any
		_ = json.Unmarshal(b, &o)
		if f.OnPut != nil {
			f.OnPut(f)
		}
		if f.Conflict > 0 {
			f.Conflict--
			f.RV++
			w.WriteHeader(409)
			return
		}
		md, _ := o["metadata"].(map[string]any)
		if md["resourceVersion"] != strconv.Itoa(f.RV) {
			w.WriteHeader(409)
			return
		}
		f.Data = map[string]string{}
		for k, v := range o["data"].(map[string]any) {
			f.Data[k] = v.(string)
		}
		f.RV++
		_ = json.NewEncoder(w).Encode(f.obj())
	}
}
