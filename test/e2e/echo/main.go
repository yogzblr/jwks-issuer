// Command echo is the test backend: it returns what it received so tests can prove
// traffic crossed the tunnel. Each replica adds its hostname and a fixed marker.
package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"time"
)

const marker = "echo-backend-v1"

func handler(host string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusOK) })
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Echo-Marker", marker)
		_ = json.NewEncoder(w).Encode(map[string]any{
			"marker":  marker,
			"host":    host,
			"method":  r.Method,
			"path":    r.URL.Path,
			"query":   r.URL.RawQuery,
			"headers": r.Header,
			"body":    string(body),
		})
	})
	return mux
}

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":9000"
	}
	host, _ := os.Hostname()
	srv := &http.Server{Addr: addr, Handler: handler(host), ReadHeaderTimeout: 5 * time.Second}
	fmt.Println("echo listening on", addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
