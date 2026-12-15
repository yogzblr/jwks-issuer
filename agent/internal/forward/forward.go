// Package forward is the reverse proxy that serves requests arriving over the tunnel and sends
// them to the local backend: path and query kept, streaming and WebSocket upgrades supported,
// Host set to the backend (or preserved), x-piko-* headers added by the platform removed.
package forward

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"strings"
	"time"
)

// Observer receives request metrics (status.Metrics implements it).
type Observer interface {
	RequestDone(code int)
	InflightAdd(delta float64)
}

// Config configures the forwarder.
type Config struct {
	Target         *url.URL
	PreserveHost   bool
	BackendCAFile  string
	RequestTimeout time.Duration // backend response header timeout
	Log            *slog.Logger
	Obs            Observer
}

const maxHeaderBytes = 64 << 10

// NewHandler returns the reverse proxy handler.
func NewHandler(c Config) (http.Handler, error) {
	if c.RequestTimeout <= 0 {
		c.RequestTimeout = 60 * time.Second
	}
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		ResponseHeaderTimeout: c.RequestTimeout,
		TLSHandshakeTimeout:   5 * time.Second,
		MaxIdleConnsPerHost:   32,
		IdleConnTimeout:       60 * time.Second,
		ForceAttemptHTTP2:     false,
	}
	if c.Target.Scheme == "https" {
		cfg := &tls.Config{MinVersion: tls.VersionTLS12} // verification is always on: there is no flag to disable it
		if c.BackendCAFile != "" {
			pem, err := os.ReadFile(c.BackendCAFile)
			if err != nil {
				return nil, fmt.Errorf("cannot read --backend-ca-file")
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return nil, errors.New("--backend-ca-file has no certificate")
			}
			cfg.RootCAs = pool
		}
		tr.TLSClientConfig = cfg
	}
	log := c.Log
	rp := &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {
			r.SetURL(c.Target) // keeps the request path and query, joins with the target path, Host = target
			if c.PreserveHost {
				r.Out.Host = r.In.Host
			}
			for k := range r.Out.Header {
				if strings.HasPrefix(strings.ToLower(k), "x-piko-") {
					r.Out.Header.Del(k) // headers the platform added are not for the backend
				}
			}
		},
		Transport:     tr,
		FlushInterval: -1, // streaming and server-sent events
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			if log != nil && !errors.Is(err, context.Canceled) {
				log.Warn("backend request failed", "component", "forward", "reason", classify(err))
			}
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusBadGateway)
			_, _ = w.Write([]byte(`{"error":"bad gateway"}`)) // generic body: no backend detail
		},
	}
	var h http.Handler = rp
	if c.Obs != nil {
		h = observe(rp, c.Obs)
	}
	return h, nil
}

func classify(err error) string {
	var ne net.Error
	switch {
	case errors.As(err, &ne) && ne.Timeout():
		return "timeout"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	var oe *net.OpError
	if errors.As(err, &oe) {
		return "connection " + oe.Op
	}
	return "error"
}

// NewServer returns the HTTP server that serves the tunnel listener.
func NewServer(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		MaxHeaderBytes:    maxHeaderBytes,
		ReadHeaderTimeout: 30 * time.Second,
	}
}

type recorder struct {
	http.ResponseWriter
	code int
}

func (r *recorder) WriteHeader(c int) {
	if r.code == 0 {
		r.code = c
	}
	r.ResponseWriter.WriteHeader(c)
}
func (r *recorder) Write(b []byte) (int, error) {
	if r.code == 0 {
		r.code = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController (flush, hijack for WebSocket) reach the real writer.
func (r *recorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }

func observe(next http.Handler, o Observer) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		o.InflightAdd(1)
		defer o.InflightAdd(-1)
		rec := &recorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.code == 0 {
			rec.code = http.StatusOK
			if r.Header.Get("Upgrade") != "" {
				rec.code = http.StatusSwitchingProtocols // hijacked by the proxy
			}
		}
		o.RequestDone(rec.code)
	})
}
