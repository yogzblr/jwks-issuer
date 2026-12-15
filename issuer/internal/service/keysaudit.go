package service

import (
	"context"
	"net/http"
	"strconv"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

// KeyOps performs key rotation and emergency removal through OpenBao Transit (session 4).
type KeyOps interface {
	Rotate(ctx context.Context, actor string) (map[string]any, error)
	Remove(ctx context.Context, actor, kid string) (map[string]any, error)
}

func (s *Server) listKeys(c *call) error {
	type keyView struct {
		Kid         string     `json:"kid"`
		Version     int        `json:"version"`
		State       string     `json:"state"`
		PublishedAt time.Time  `json:"published_at"`
		ActivatedAt *time.Time `json:"activated_at,omitempty"`
		RetiredAt   *time.Time `json:"retired_at,omitempty"`
	}
	out := []keyView{}
	if s.Keys != nil {
		for _, k := range s.Keys.Keys() {
			out = append(out, keyView{k.Kid, k.Version, string(k.State), k.PublishedAt, k.ActivatedAt, k.RetiredAt})
		}
	}
	c.json(http.StatusOK, map[string]any{"keys": out})
	return nil
}

func (s *Server) rotateKey(c *call) error {
	if s.KeyOps == nil {
		return &apiErr{http.StatusNotImplemented, "not_implemented", "key rotation is not available"}
	}
	res, err := s.KeyOps.Rotate(c.ctx(), c.p.Name)
	if err != nil {
		return err
	}
	c.json(http.StatusOK, res)
	return nil
}

func (s *Server) removeKey(c *call) error {
	if s.KeyOps == nil {
		return &apiErr{http.StatusNotImplemented, "not_implemented", "key removal is not available"}
	}
	res, err := s.KeyOps.Remove(c.ctx(), c.p.Name, c.r.PathValue("kid"))
	if err != nil {
		return err
	}
	c.json(http.StatusOK, res)
	return nil
}

func (s *Server) listAudit(c *call) error {
	q := c.r.URL.Query()
	since := c.now.Add(-24 * time.Hour)
	if v := q.Get("since"); v != "" {
		t, e := parseRFC3339(v)
		if e != nil {
			return e
		}
		since = t
	}
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 1000 {
			return bad("invalid_limit", "limit is 1 to 1000")
		}
		limit = n
	}
	var out []store.AuditRow
	if err := c.read(func(ctx context.Context, qr store.Querier) (err error) {
		out, err = store.ListAudit(ctx, qr, since, limit)
		return
	}); err != nil {
		return err
	}
	c.json(http.StatusOK, map[string]any{"audit": out})
	return nil
}
