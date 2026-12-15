package keyring

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"
)

// Lifecycle errors.
var (
	ErrNoNextKey     = errors.New("keyring: there is no next key to promote")
	ErrNoRotateToken = errors.New("keyring: rotation is not configured (no rotation token)")
	ErrUnknownKey    = errors.New("keyring: unknown key")
)

// NotPublishedLongEnoughError says when the next key may be promoted.
type NotPublishedLongEnoughError struct{ ReadyAt time.Time }

func (e *NotPublishedLongEnoughError) Error() string {
	return fmt.Sprintf("keyring: the next key was published too recently; it may become active at %s", e.ReadyAt.UTC().Format(time.RFC3339))
}

// Maintain keeps the invariants: every Transit version has a row, exactly one next key is published besides the
// active key (created in Transit when missing and RotateNext is on), the scheduled rotation happens when the active key
// is older than RotationPeriod and the next key has been published for PublishDelay, and retired keys past their
// retention are marked removed. All of it runs in the shared critical section, so replicas cannot both rotate.
func (r *Ring) Maintain(ctx context.Context) error {
	return r.run(ctx, func(ctx context.Context, tx Tx, now time.Time) error {
		if err := r.ensureNext(ctx, tx, now); err != nil {
			return err
		}
		if err := r.scheduledPromotion(ctx, tx, now); err != nil {
			return err
		}
		return r.dropExpired(ctx, tx, now)
	})
}

// ensureNext creates the next key when none is published.
func (r *Ring) ensureNext(ctx context.Context, tx Tx, now time.Time) error {
	rows, err := tx.ListKeys(ctx)
	if err != nil {
		return err
	}
	if len(nextRows(rows)) > 0 || !r.o.RotateNext {
		return nil
	}
	if err := r.o.Transit.RotateKey(ctx); err != nil {
		return fmt.Errorf("create the next key in Transit: %w", err)
	}
	return r.sync(ctx, tx, now) // the new version becomes a "next" row
}

func nextRows(rows []Row) []Row {
	var out []Row
	for _, x := range rows {
		if x.State == Next {
			out = append(out, x)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	return out
}

func activeRow(rows []Row) (Row, bool) {
	for _, x := range rows {
		if x.State == Active {
			return x, true
		}
	}
	return Row{}, false
}

func (r *Ring) scheduledPromotion(ctx context.Context, tx Tx, now time.Time) error {
	if r.o.RotationPeriod <= 0 {
		return nil
	}
	rows, err := tx.ListKeys(ctx)
	if err != nil {
		return err
	}
	act, ok := activeRow(rows)
	if !ok || act.ActivatedAt == nil || now.Before(act.ActivatedAt.Add(r.o.RotationPeriod)) {
		return nil
	}
	nx := nextRows(rows)
	if len(nx) == 0 || now.Before(nx[0].PublishedAt.Add(r.o.PublishDelay)) {
		return nil // not due yet; Maintain tries again on the next tick
	}
	_, err = r.promote(ctx, tx, now, rows, "key.rotate", "scheduler", map[string]any{"scheduled": true}, false)
	return err
}

// promote retires the active key and activates the oldest next key, then creates a new next key.
func (r *Ring) promote(ctx context.Context, tx Tx, now time.Time, rows []Row, action, actor string, details map[string]any, immediate bool) (RotateResult, error) {
	var res RotateResult
	act, ok := activeRow(rows)
	nx := nextRows(rows)
	if len(nx) == 0 {
		return res, ErrNoNextKey
	}
	next := nx[0]
	if !immediate {
		if ready := next.PublishedAt.Add(r.o.PublishDelay); now.Before(ready) {
			return res, &NotPublishedLongEnoughError{ReadyAt: ready}
		}
	}
	if ok {
		if err := tx.SetState(ctx, act.Kid, Active, Retired, now); err != nil {
			return res, err
		}
		res.RetiredKid = act.Kid
	}
	if err := tx.SetState(ctx, next.Kid, Next, Active, now); err != nil {
		return res, err
	}
	res.ActiveKid, res.ActiveVersion = next.Kid, next.Version
	if r.o.RotateNext {
		if err := r.o.Transit.RotateKey(ctx); err != nil {
			return res, fmt.Errorf("create the next key in Transit: %w", err)
		}
		if err := r.sync(ctx, tx, now); err != nil {
			return res, err
		}
	}
	if rows2, err := tx.ListKeys(ctx); err == nil {
		if nn := nextRows(rows2); len(nn) > 0 {
			res.NextKid = nn[len(nn)-1].Kid
		}
	}
	d := map[string]any{"retired_kid": res.RetiredKid, "active_kid": res.ActiveKid, "next_kid": res.NextKid, "immediate": immediate}
	for k, v := range details {
		d[k] = v
	}
	if err := tx.Audit(ctx, action, actor, d, now); err != nil {
		return res, fmt.Errorf("audit: %w", err)
	}
	return res, nil
}

// dropExpired persists the removal of retired keys that are past their retention.
func (r *Ring) dropExpired(ctx context.Context, tx Tx, now time.Time) error {
	rows, err := tx.ListKeys(ctx)
	if err != nil {
		return err
	}
	for _, x := range rows {
		if effective(x, now, r.o.RetireKeep) == Removed && x.State == Retired {
			if err := tx.SetState(ctx, x.Kid, Retired, Removed, now); err != nil {
				return err
			}
		}
	}
	return nil
}

// RotateResult describes a rotation.
type RotateResult struct {
	RetiredKid    string
	ActiveKid     string
	ActiveVersion int
	NextKid       string
}

// Rotate promotes the next key now (an operator action). It refuses with NotPublishedLongEnoughError until the next
// key has been in the JWKS for PublishDelay, so Piko's cache already knows it.
func (r *Ring) Rotate(ctx context.Context, actor string) (RotateResult, error) {
	var res RotateResult
	err := r.run(ctx, func(ctx context.Context, tx Tx, now time.Time) error {
		if err := r.ensureNext(ctx, tx, now); err != nil {
			return err
		}
		rows, err := tx.ListKeys(ctx)
		if err != nil {
			return err
		}
		res, err = r.promote(ctx, tx, now, rows, "key.rotate", actor, map[string]any{"scheduled": false}, false)
		return err
	})
	return res, err
}

// RemoveResult describes an emergency removal.
type RemoveResult struct {
	RemovedKid string
	WasState   State
	Promoted   *RotateResult
	Warning    string
}

// Remove takes a key out of the JWKS at once (emergency). Removing the active key promotes the already published
// next key immediately, so signing continues without a gap, and creates a new next key. Tokens signed with the
// removed key stop verifying at Piko as soon as its JWKS cache refreshes (at most cache_ttl); tunnels that are
// already up stay up until their token expires (Piko never re-checks), so the removal does not cut live tunnels.
func (r *Ring) Remove(ctx context.Context, actor, kid string) (RemoveResult, error) {
	var res RemoveResult
	err := r.run(ctx, func(ctx context.Context, tx Tx, now time.Time) error {
		rows, err := tx.ListKeys(ctx)
		if err != nil {
			return err
		}
		var target *Row
		for i := range rows {
			if rows[i].Kid == kid && rows[i].State != Removed {
				target = &rows[i]
			}
		}
		if target == nil {
			return ErrUnknownKey
		}
		res = RemoveResult{RemovedKid: kid, WasState: target.State}
		switch target.State {
		case Active:
			if len(nextRows(rows)) == 0 {
				if !r.o.RotateNext {
					return ErrNoNextKey // removing the only key would leave the issuer unable to sign
				}
				if err := r.o.Transit.RotateKey(ctx); err != nil {
					return fmt.Errorf("create a replacement key in Transit: %w", err)
				}
				if err := r.sync(ctx, tx, now); err != nil {
					return err
				}
				if rows, err = tx.ListKeys(ctx); err != nil {
					return err
				}
			}
			pr, err := r.promote(ctx, tx, now, rows, "key.remove", actor, map[string]any{"removed_kid": kid, "emergency": true}, true)
			if err != nil {
				return err
			}
			// promote retired the old key; now remove it from the JWKS entirely.
			if err := tx.SetState(ctx, kid, Retired, Removed, now); err != nil {
				return err
			}
			res.Promoted = &pr
			res.Warning = "the active key was removed and the next key promoted at once; tokens signed with the removed key fail at Piko when its JWKS cache refreshes; tunnels already established stay up until their token expires"
		default:
			if err := tx.SetState(ctx, kid, target.State, Removed, now); err != nil {
				return err
			}
			if err := tx.Audit(ctx, "key.remove", actor, map[string]any{"removed_kid": kid, "was_state": string(target.State)}, now); err != nil {
				return fmt.Errorf("audit: %w", err)
			}
			if target.State == Next {
				if err := r.ensureNext(ctx, tx, now); err != nil {
					return err
				}
			}
			if target.State == Retired {
				res.Warning = "tokens signed with this key fail at Piko when its JWKS cache refreshes"
			}
		}
		return nil
	})
	return res, err
}

// ActiveAge is how long the active key has been active (0 if unknown), for the rotation alert.
func (r *Ring) ActiveAge() time.Duration {
	k, err := r.Active()
	if err != nil || k.ActivatedAt == nil {
		return 0
	}
	return r.o.Clock.Now().Sub(*k.ActivatedAt)
}
