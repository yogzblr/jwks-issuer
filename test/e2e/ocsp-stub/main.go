// Command ocsp-stub is a test stand-in for the piko-ocsp status service.
//
//	GET    /v1/status                           headers X-Client-Issuer, X-Client-Serial -> 200 good | 403 revoked
//	PUT    /v1/revocations/{issuer}/{serial}    mark revoked (path segments URL-escaped)
//	DELETE /v1/revocations/{issuer}/{serial}    un-revoke
//	GET    /healthz
//
// "ctl METHOD PATH" runs a small HTTP client against the local server so tests can
// drive it with `docker compose exec` (the image has no curl).
package main

import (
	"fmt"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

type store struct {
	mu      sync.RWMutex
	revoked map[string]bool
}

func key(issuer, serial string) string { return issuer + "\x00" + strings.ToUpper(serial) }

func (s *store) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/v1/status", func(w http.ResponseWriter, r *http.Request) {
		issuer, serial := r.Header.Get("X-Client-Issuer"), r.Header.Get("X-Client-Serial")
		if issuer == "" || serial == "" {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		s.mu.RLock()
		rev := s.revoked[key(issuer, serial)]
		s.mu.RUnlock()
		if rev {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusOK)
	})
	mux.HandleFunc("/v1/revocations/", func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/v1/revocations/"), "/")
		if len(parts) != 2 {
			http.Error(w, "want /v1/revocations/{issuer}/{serial}", http.StatusBadRequest)
			return
		}
		issuer, err1 := url.PathUnescape(parts[0])
		serial, err2 := url.PathUnescape(parts[1])
		if err1 != nil || err2 != nil || issuer == "" || serial == "" {
			http.Error(w, "bad path", http.StatusBadRequest)
			return
		}
		s.mu.Lock()
		defer s.mu.Unlock()
		switch r.Method {
		case http.MethodPut:
			s.revoked[key(issuer, serial)] = true
		case http.MethodDelete:
			delete(s.revoked, key(issuer, serial))
		default:
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}

func ctl(args []string) int {
	if len(args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: ocsp-stub ctl METHOD PATH")
		return 2
	}
	req, err := http.NewRequest(args[0], "http://127.0.0.1:8080"+args[1], nil)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 2
	}
	resp, err := (&http.Client{Timeout: 3 * time.Second}).Do(req)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	defer resp.Body.Close()
	fmt.Println(resp.StatusCode)
	if resp.StatusCode >= 300 {
		return 1
	}
	return 0
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "ctl" {
		os.Exit(ctl(os.Args[2:]))
	}
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":8080"
	}
	s := &store{revoked: map[string]bool{}}
	srv := &http.Server{Addr: addr, Handler: s.handler(), ReadHeaderTimeout: 5 * time.Second}
	fmt.Println("ocsp-stub listening on", addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
