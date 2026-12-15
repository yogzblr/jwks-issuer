// Package sdkcontract pins the Piko SDK surface the agent relies on (test P-15) and records the
// Phase 0 finding for D-12 (test P-33, SDK half): a URL path prefix survives into the upstream path.
package sdkcontract

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/andydunstall/piko/client"
)

// Compile-time pin: if the SDK changes these signatures the build fails.
var (
	_ func(*client.Upstream, context.Context, string) (client.Listener, error) = (*client.Upstream).Listen
	_ client.Listener                                                          = (client.Listener)(nil)
	_ net.Listener                                                             = (client.Listener)(nil)
	_ func(client.Listener) error                                              = client.Listener.Shutdown
	_                                                                          = client.Upstream{
		URL: &url.URL{}, Token: "", TenantID: "", TLSConfig: nil, ProxyURL: nil,
		MinReconnectBackoff: 0, MaxReconnectBackoff: 0,
	}
)

func TestPathPrefixSurvivesAndTrailingSlashDoubles(t *testing.T) {
	var mu sync.Mutex
	var paths, auth, tenant []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		paths = append(paths, r.URL.Path)
		auth = append(auth, r.Header.Get("Authorization"))
		tenant = append(tenant, r.Header.Get("X-Piko-Tenant-Id"))
		mu.Unlock()
		w.WriteHeader(http.StatusUnauthorized) // non-retryable: Listen returns at once
	}))
	defer srv.Close()

	try := func(base string) string {
		u, _ := url.Parse(srv.URL + base)
		up := &client.Upstream{URL: u, Token: "tok", TenantID: "tn"}
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if _, err := up.Listen(ctx, "orders-api"); err == nil {
			t.Fatal("expected an error from the 401 server")
		}
		mu.Lock()
		defer mu.Unlock()
		return paths[len(paths)-1]
	}
	if got := try("/proxy/k8"); got != "/proxy/k8/piko/v1/upstream/orders-api" {
		t.Fatalf("prefix not kept: %q", got)
	}
	// The SDK appends blindly, so a trailing slash in the base would give "//piko"; the agent trims it.
	if got := try("/proxy/k8/"); !strings.Contains(got, "//piko/") {
		t.Fatalf("expected the SDK to double the slash, got %q", got)
	}
	mu.Lock()
	defer mu.Unlock()
	if auth[0] != "Bearer tok" || tenant[0] != "tn" {
		t.Fatalf("headers: %q %q", auth[0], tenant[0])
	}
}
