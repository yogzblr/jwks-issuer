// Package jwks serves the JWKS on its own listener.
package jwks

import (
	"net/http"

	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
)

// Path is the only route of the JWKS listener.
const Path = "/.well-known/jwks.json"

// Source provides the serialized key set.
type Source interface{ JWKS() ([]byte, error) }

// Handler serves GET Path from memory with Cache-Control: public, max-age=60. Everything else is 404,
// other methods on Path are 405. Before the first successful load it answers 503.
func Handler(src Source) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(Path, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		b, err := src.JWKS()
		if err != nil {
			w.Header().Set("Cache-Control", "no-store")
			http.Error(w, "jwks not available", http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/jwk-set+json")
		w.Header().Set("Cache-Control", "public, max-age=60")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(b)
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { http.NotFound(w, r) })
	return mux
}

var _ Source = (*keyring.Ring)(nil)
