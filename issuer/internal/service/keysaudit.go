package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"time"

	"github.com/yogzblr/jwks-issuer/issuer/internal/keyring"
	"github.com/yogzblr/jwks-issuer/issuer/internal/openbao"
	"github.com/yogzblr/jwks-issuer/issuer/internal/store"
)

// KeyOps performs key rotation and emergency removal through OpenBao Transit (*keyring.Ring implements it).
type KeyOps interface {
	Rotate(ctx context.Context, actor string) (keyring.RotateResult, error)
	Remove(ctx context.Context, actor, kid string) (keyring.RemoveResult, error)
}

// keyErr maps lifecycle errors to API errors.
func keyErr(err error) error {
	var early *keyring.NotPublishedLongEnoughError
	switch {
	case errors.As(err, &early):
		return conflict("next_key_not_ready", fmt.Sprintf("the next key was published too recently; it may become active at %s", early.ReadyAt.UTC().Format(time.RFC3339)))
	case errors.Is(err, keyring.ErrNoNextKey):
		return conflict("no_next_key", "there is no next key; check OPENBAO_ROTATE_TOKEN_FILE and the key_state rows")
	case errors.Is(err, keyring.ErrUnknownKey):
		return notFound("key")
	case errors.Is(err, openbao.ErrUnavailable), errors.Is(err, openbao.ErrDenied), store.Unavailable(err):
		return &apiErr{http.StatusServiceUnavailable, "unavailable", "OpenBao or the database is unavailable; nothing was changed"}
	}
	return err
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
		return keyErr(err)
	}
	c.json(http.StatusOK, map[string]any{"retired_kid": res.RetiredKid, "active_kid": res.ActiveKid, "active_version": res.ActiveVersion, "next_kid": res.NextKid})
	return nil
}

func (s *Server) removeKey(c *call) error {
	if s.KeyOps == nil {
		return &apiErr{http.StatusNotImplemented, "not_implemented", "key removal is not available"}
	}
	res, err := s.KeyOps.Remove(c.ctx(), c.p.Name, c.r.PathValue("kid"))
	if err != nil {
		return keyErr(err)
	}
	out := map[string]any{"removed_kid": res.RemovedKid, "was_state": string(res.WasState), "warning": res.Warning}
	if res.Promoted != nil {
		out["active_kid"], out["next_kid"] = res.Promoted.ActiveKid, res.Promoted.NextKid
	}
	c.json(http.StatusOK, out)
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
