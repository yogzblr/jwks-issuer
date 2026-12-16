// Package enroll implements first start (Prompt 2 section 4.3 as changed by D-15): load or create
// the agent UUID, save it before calling the backend, enroll with a one-time or tenant key, save
// the credential atomically, and handle 409 for single and replicated agents.
package enroll

import (
	"context"
	cryptorand "crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	mathrand "math/rand/v2"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/yogzblr/jwks-issuer/agent/internal/config"
	"github.com/yogzblr/jwks-issuer/agent/internal/credstore"
	"github.com/yogzblr/jwks-issuer/agent/internal/exit"
	"github.com/yogzblr/jwks-issuer/agent/internal/redact"
	"github.com/yogzblr/jwks-issuer/agent/internal/tokenclient"
)

// Enroller is the part of the token client that enrollment needs.
type Enroller interface {
	Enroll(ctx context.Context, key redact.Secret, agentUUID string) (tokenclient.EnrollResult, error)
}

// Params configures Bootstrap.
type Params struct {
	Store   credstore.Store
	Client  Enroller
	Log     *slog.Logger
	Timeout time.Duration // --enroll-timeout: retry window and 409 wait

	TokenFile string        // --enrollment-token-file (read only if no credential exists)
	TokenEnv  redact.Secret // PIKO_ENROLLMENT_TOKEN, read once at start (already unset)
	UUID      string        // PIKO_AGENT_UUID override ("" = stored or generated)

	// Test hooks.
	PollInterval time.Duration
	Backoff      func(attempt int) time.Duration
	Sleep        func(ctx context.Context, d time.Duration) error
	NewUUID      func() string
	OnResult     func(result string) // tunnel_enrollments_total{result}
}

// Result of Bootstrap.
type Result struct {
	Record     credstore.Record
	Enrolled   bool              // this process enrolled
	Adopted    bool              // a sibling enrolled; its credential was adopted
	FirstToken tokenclient.Token // set only when this process enrolled and the token is usable
}

var tokenAlphabet = regexp.MustCompile(`^pke_[A-Za-z0-9_-]+$`)

// ValidateToken checks the one-time token format without echoing the value.
func ValidateToken(t redact.Secret) error {
	s := strings.TrimSpace(t.Reveal())
	if s == "" {
		return exit.Configf("the enrollment token is empty")
	}
	if !strings.HasPrefix(s, "pke_") {
		return exit.Configf("the enrollment token does not start with pke_")
	}
	if !tokenAlphabet.MatchString(s) {
		return exit.Configf("the enrollment token contains characters outside the base64url alphabet")
	}
	return nil
}

// NewUUIDv4 returns a canonical lowercase version 4 UUID from crypto/rand.
func NewUUIDv4() string {
	var b [16]byte
	if _, err := cryptorand.Read(b[:]); err != nil {
		panic("crypto/rand: " + err.Error())
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func (p *Params) defaults() {
	if p.PollInterval == 0 {
		p.PollInterval = 2 * time.Second
	}
	if p.Backoff == nil {
		p.Backoff = func(attempt int) time.Duration {
			d := time.Second << min(attempt, 5)
			return d/2 + time.Duration(mathrand.Int64N(int64(d/2)+1))
		}
	}
	if p.Sleep == nil {
		p.Sleep = func(ctx context.Context, d time.Duration) error {
			t := time.NewTimer(d)
			defer t.Stop()
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-t.C:
				return nil
			}
		}
	}
	if p.NewUUID == nil {
		p.NewUUID = NewUUIDv4
	}
	if p.OnResult == nil {
		p.OnResult = func(string) {}
	}
}

// Bootstrap returns the stored identity, enrolling first if there is none.
func Bootstrap(ctx context.Context, p Params) (Result, error) {
	p.defaults()
	rec, err := p.Store.Load(ctx)
	if err != nil {
		return Result{}, storeErr("read the credential store", err)
	}
	// 1. A stored credential wins; the enrollment token is never read or used.
	if rec.HasCredential() {
		if rec.AgentUUID == "" {
			p.Log.Debug("credential present without a stored UUID", "component", "enroll")
		}
		return Result{Record: rec}, nil
	}

	// The token source (file or environment). Presence of both was already refused by config.
	var token redact.Secret
	tokenFromFile := false
	switch {
	case !p.TokenEnv.Empty():
		token = p.TokenEnv
	case p.TokenFile != "":
		b, err := os.ReadFile(p.TokenFile)
		if err != nil {
			return Result{}, exit.Configf("cannot read the enrollment token file: %s", reason(err))
		}
		token, tokenFromFile = redact.Secret(strings.TrimSpace(string(b))), true
	default:
		return Result{}, exit.Configf("no credential is stored and no enrollment token is given (--enrollment-token-file, PIKO_ENROLLMENT_TOKEN_FILE or PIKO_ENROLLMENT_TOKEN)")
	}
	token = redact.Secret(strings.TrimSpace(token.Reveal()))
	if err := ValidateToken(token); err != nil {
		return Result{}, err
	}

	// 2. Probe before the single-use token can be spent.
	if err := p.Store.Probe(ctx); err != nil {
		p.OnResult("probe_failed")
		return Result{}, exit.Configf("the credential store %s cannot be written, enrollment not attempted: %s", p.Store.Name(), err.Error())
	}

	// 3. Load or create the UUID and save it BEFORE calling the backend.
	uuid, err := p.resolveUUID(ctx, rec)
	if err != nil {
		return Result{}, err
	}

	// 4. Enroll; retry network errors, 5xx and 429 within the window.
	deadline := time.Now().Add(p.Timeout)
	for attempt := 0; ; attempt++ {
		res, err := p.Client.Enroll(ctx, token, uuid)
		if err == nil {
			return p.finish(ctx, res, uuid, token, tokenFromFile)
		}
		if ctx.Err() != nil {
			return Result{}, ctx.Err()
		}
		var te *tokenclient.Error
		if !errors.As(err, &te) {
			return Result{}, exit.Fatalf("enrollment failed: %s", err.Error())
		}
		switch te.Kind {
		case tokenclient.KindAlreadyEnrolled:
			p.OnResult("conflict")
			return p.onConflict(ctx, te)
		case tokenclient.KindUnauthorized:
			// A one-time key that a sibling replica spent first answers 401, not 409: look once more
			// at the shared store before giving up (observation A of validation run 2). The sibling gets
			// its answer at about the same moment, so give it one poll interval to save first (K-7).
			if p.Store.Shared() {
				if err := p.Sleep(ctx, p.PollInterval); err != nil {
					return Result{}, err
				}
			}
			if rec, lerr := p.Store.Load(ctx); lerr == nil && rec.HasCredential() {
				p.Log.Info("enrollment answered 401 but a sibling replica has enrolled; adopting its UUID and credential", "component", "enroll")
				p.OnResult("adopted")
				return Result{Record: rec, Adopted: true}, nil
			}
			p.OnResult("refused")
			return Result{}, exit.Configf("enrollment refused (401): the key is unknown, expired, exhausted or already used; get a new enrollment key")
		case tokenclient.KindRevoked, tokenclient.KindEdge:
			p.OnResult("refused")
			if te.Kind == tokenclient.KindEdge {
				return Result{}, exit.Configf("enrollment rejected by the edge (HTTP %d, not from the issuer): check the client certificate", te.Status)
			}
			return Result{}, exit.Configf("enrollment refused (403): this certificate or tenant is not allowed to enroll")
		case tokenclient.KindBadRequest:
			p.OnResult("refused")
			return Result{}, exit.Configf("enrollment refused (400): the request was malformed")
		}
		// transient, rate limited, other: retry until the window closes.
		wait := p.Backoff(attempt)
		if te.Kind == tokenclient.KindRateLimited && te.RetryAfter > wait {
			wait = te.RetryAfter
		}
		if time.Now().Add(wait).After(deadline) {
			p.OnResult("timeout")
			return Result{}, exit.Fatalf("enrollment did not succeed within %s (%s)", p.Timeout, te.Error())
		}
		p.Log.Warn("enrollment attempt failed; retrying", "component", "enroll", "kind", te.Kind.String(), "status", te.Status, "retry_in", wait.String())
		if err := p.Sleep(ctx, wait); err != nil {
			return Result{}, err
		}
	}
}

func reason(err error) string {
	if u := errors.Unwrap(err); u != nil {
		return u.Error()
	}
	return err.Error()
}

func storeErr(what string, err error) error {
	if errors.Is(err, credstore.ErrSecretMissing) || errors.Is(err, credstore.ErrNoPermission) || errors.Is(err, credstore.ErrNotInCluster) || errors.Is(err, credstore.ErrUnusable) {
		return exit.Configf("%s: %s", what, err.Error())
	}
	return exit.Fatalf("%s: %s", what, err.Error())
}

func (p *Params) resolveUUID(ctx context.Context, rec credstore.Record) (string, error) {
	switch {
	case p.UUID != "":
		if !config.IsCanonicalUUIDv4(p.UUID) {
			return "", exit.Configf("PIKO_AGENT_UUID is not a canonical lowercase version 4 UUID")
		}
		if rec.AgentUUID != "" && rec.AgentUUID != p.UUID {
			return "", exit.Configf("PIKO_AGENT_UUID differs from the UUID already stored for this agent; remove one of them")
		}
		if rec.AgentUUID == p.UUID {
			return p.UUID, nil
		}
		stored, err := p.Store.SaveUUID(ctx, p.UUID)
		if err != nil {
			return "", exit.Configf("cannot save the agent UUID, enrollment not attempted: %s", err.Error())
		}
		if stored != p.UUID {
			return "", exit.Configf("PIKO_AGENT_UUID differs from the UUID already stored for this agent; remove one of them")
		}
		return stored, nil
	case rec.AgentUUID != "":
		return rec.AgentUUID, nil
	}
	stored, err := p.Store.SaveUUID(ctx, p.NewUUID())
	if err != nil {
		return "", exit.Configf("cannot save the agent UUID, enrollment not attempted: %s", err.Error())
	}
	return stored, nil // a sibling's UUID when it won the race
}

func (p *Params) finish(ctx context.Context, res tokenclient.EnrollResult, uuid string, token redact.Secret, fromFile bool) (Result, error) {
	if res.AgentID != "" && res.AgentID != uuid {
		p.Log.Warn("the backend returned a different agent_id than the UUID sent", "component", "enroll")
	}
	stored, ours, err := p.Store.SaveCredential(ctx, res.Credential)
	if err != nil {
		p.OnResult("save_failed")
		return Result{}, exit.Fatalf("enrolled, but the credential could not be saved: %s (the credential is lost; the agent needs a reset and a new enrollment key)", err.Error())
	}
	rec, _ := p.Store.Load(ctx)
	rec.Credential = stored
	if rec.AgentUUID == "" {
		rec.AgentUUID = uuid
	}
	out := Result{Record: rec, Enrolled: ours, Adopted: !ours}
	if ours {
		out.FirstToken = res.Token
		p.OnResult("success")
		p.Log.Info("enrolled; credential saved", "component", "enroll", "agent_kind", res.AgentKind)
	} else {
		p.OnResult("concurrent")
	}
	if fromFile && p.TokenFile != "" {
		// Truncate then remove; failures are warnings only.
		if err := os.Truncate(p.TokenFile, 0); err != nil {
			p.Log.Warn("could not truncate the spent enrollment token file", "component", "enroll", "reason", reason(err))
		} else if err := os.Remove(p.TokenFile); err != nil {
			p.Log.Warn("could not remove the spent enrollment token file", "component", "enroll", "reason", reason(err))
		}
	}
	return out, nil
}

// onConflict handles 409: a replicated agent on a shared store waits for the sibling's credential.
func (p *Params) onConflict(ctx context.Context, te *tokenclient.Error) (Result, error) {
	if te.AgentKind != "replicated" || !p.Store.Shared() {
		return Result{}, exit.Configf("this certificate is already enrolled (409, agent_kind %s); an operator must run reset-enrollment and issue a new enrollment key (if an earlier attempt lost its response, the credential is gone and this is the same case)", orUnknown(te.AgentKind))
	}
	p.Log.Info("409 for a replicated agent: a sibling is enrolling or has enrolled; waiting for its credential", "component", "enroll", "wait", p.Timeout.String())
	deadline := time.Now().Add(p.Timeout)
	for {
		rec, err := p.Store.Load(ctx)
		if err != nil {
			return Result{}, storeErr("read the credential store", err)
		}
		if rec.HasCredential() {
			p.Log.Info("a sibling replica enrolled; adopting its UUID and credential", "component", "enroll")
			p.OnResult("adopted")
			return Result{Record: rec, Adopted: true}, nil
		}
		if time.Now().Add(p.PollInterval).After(deadline) {
			p.OnResult("timeout")
			return Result{}, exit.Configf("no sibling credential appeared within %s after the 409; the agent must be reset (reset-enrollment) and enrolled again", p.Timeout)
		}
		if err := p.Sleep(ctx, p.PollInterval); err != nil {
			return Result{}, err
		}
	}
}

func orUnknown(s string) string {
	if s == "" {
		return "unknown"
	}
	return s
}
