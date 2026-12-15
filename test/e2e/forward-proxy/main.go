// Command forward-proxy is a minimal HTTP CONNECT proxy for the agent-behind-a-proxy
// scenario. It refuses requests that carry Proxy-Authorization (the agent must not
// send credentials in the proxy URL) and plain (non-CONNECT) proxying.
package main

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

func handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" && r.Method == http.MethodGet {
			w.WriteHeader(http.StatusOK)
			return
		}
		if r.Method != http.MethodConnect {
			http.Error(w, "CONNECT only", http.StatusMethodNotAllowed)
			return
		}
		if r.Header.Get("Proxy-Authorization") != "" {
			http.Error(w, "proxy credentials are not accepted", http.StatusProxyAuthRequired)
			return
		}
		dst, err := net.DialTimeout("tcp", r.Host, 5*time.Second)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			dst.Close()
			http.Error(w, "hijack unsupported", http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
		src, _, err := hj.Hijack()
		if err != nil {
			dst.Close()
			return
		}
		go func() { _, _ = io.Copy(dst, src); dst.Close() }()
		go func() { _, _ = io.Copy(src, dst); src.Close() }()
	})
}

func main() {
	addr := os.Getenv("LISTEN_ADDR")
	if addr == "" {
		addr = ":3128"
	}
	srv := &http.Server{Addr: addr, Handler: handler(), ReadHeaderTimeout: 5 * time.Second}
	fmt.Println("forward-proxy listening on", addr)
	if err := srv.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
