// Package sessiontest holds the behavioural contract every session.Store must
// satisfy. A durable implementation (Postgres, #4) runs it against a real
// database:
//
//	func TestPostgresStore(t *testing.T) {
//		sessiontest.RunStoreContract(t, func(t *testing.T) session.Store { return newTestStore(t) })
//	}
package sessiontest

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func record(id, key, subject string) session.Record {
	return session.Record{
		ID:  id,
		Key: key,
		Profile: session.Profile{
			Issuer: "https://sso.example/realms/r", Subject: subject,
			Groups: []string{"g1"},
		},
		SealedTokens: []byte("sealed"),
		CreatedAt:    t0, RotatedAt: t0, LastSeenAt: t0,
		ExpiresAt: t0.Add(8 * time.Hour),
	}
}

// RunStoreContract runs the contract against fresh stores built by newStore.
func RunStoreContract(t *testing.T, newStore func(t *testing.T) session.Store) {
	ctx := context.Background()
	run := func(name string, f func(t *testing.T, s session.Store)) {
		t.Run(name, func(t *testing.T) { f(t, newStore(t)) })
	}

	run("expiry checks the latest activity atomically", func(t *testing.T, s session.Store) {
		if err := s.Create(ctx, record("id1", "k1", "alice")); err != nil {
			t.Fatal(err)
		}
		if err := s.Touch(ctx, "id1", t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if deleted, err := s.Expire(ctx, "id1", t0.Add(time.Hour), t0); err != nil || deleted {
			t.Fatalf("renewed session: deleted=%v err=%v", deleted, err)
		}
		if deleted, err := s.Expire(ctx, "id1", t0.Add(time.Hour), t0.Add(time.Minute)); err != nil || !deleted {
			t.Fatalf("idle session: deleted=%v err=%v", deleted, err)
		}
		if _, err := s.GetByKey(ctx, "k1"); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("key survived expiry: %v", err)
		}
	})

	run("create then get by key and id", func(t *testing.T, s session.Store) {
		if err := s.Create(ctx, record("id1", "k1", "alice")); err != nil {
			t.Fatal(err)
		}
		byKey, err := s.GetByKey(ctx, "k1")
		if err != nil || byKey.ID != "id1" || byKey.Profile.Subject != "alice" || string(byKey.SealedTokens) != "sealed" {
			t.Fatalf("GetByKey = %+v, %v", byKey, err)
		}
		byID, err := s.GetByID(ctx, "id1")
		if err != nil || byID.Key != "k1" {
			t.Fatalf("GetByID = %+v, %v", byID, err)
		}
	})

	run("unknown session is ErrNotFound", func(t *testing.T, s session.Store) {
		if _, err := s.GetByKey(ctx, "nope"); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("GetByKey err = %v", err)
		}
		if _, err := s.GetByID(ctx, "nope"); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("GetByID err = %v", err)
		}
	})

	run("duplicate id or key conflicts", func(t *testing.T, s session.Store) {
		if err := s.Create(ctx, record("id1", "k1", "alice")); err != nil {
			t.Fatal(err)
		}
		if err := s.Create(ctx, record("id1", "k2", "bob")); !errors.Is(err, session.ErrConflict) {
			t.Fatalf("same id: err = %v", err)
		}
		if err := s.Create(ctx, record("id2", "k1", "bob")); !errors.Is(err, session.ErrConflict) {
			t.Fatalf("same key: err = %v", err)
		}
	})

	run("returned records are copies", func(t *testing.T, s session.Store) {
		if err := s.Create(ctx, record("id1", "k1", "alice")); err != nil {
			t.Fatal(err)
		}
		got, _ := s.GetByID(ctx, "id1")
		got.Profile.Groups[0] = "tampered"
		got.SealedTokens[0] = 'X'
		again, _ := s.GetByID(ctx, "id1")
		if again.Profile.Groups[0] != "g1" || string(again.SealedTokens) != "sealed" {
			t.Fatalf("store state aliased: %+v", again)
		}
	})

	run("touch only moves forward", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		if err := s.Touch(ctx, "id1", t0.Add(time.Minute)); err != nil {
			t.Fatal(err)
		}
		if err := s.Touch(ctx, "id1", t0.Add(time.Second)); err != nil {
			t.Fatal(err)
		}
		got, _ := s.GetByID(ctx, "id1")
		if !got.LastSeenAt.Equal(t0.Add(time.Minute)) {
			t.Fatalf("LastSeenAt = %v", got.LastSeenAt)
		}
		if err := s.Touch(ctx, "ghost", t0); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("touch unknown: %v", err)
		}
	})

	run("rotate swaps the key and keeps the previous one", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		grace := t0.Add(10 * time.Second)
		if err := s.Rotate(ctx, "id1", "k1", "k2", grace, t0.Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		cur, err := s.GetByKey(ctx, "k2")
		if err != nil || cur.ID != "id1" || cur.Key != "k2" || cur.PreviousKey != "k1" ||
			!cur.PreviousValidUntil.Equal(grace) || !cur.RotatedAt.Equal(t0.Add(time.Hour)) {
			t.Fatalf("after rotate: %+v, %v", cur, err)
		}
		old, err := s.GetByKey(ctx, "k1")
		if err != nil || old.ID != "id1" || old.Key != "k2" {
			t.Fatalf("previous key lookup: %+v, %v", old, err)
		}
		if !old.ExpiresAt.Equal(t0.Add(8 * time.Hour)) {
			t.Fatalf("rotation moved the absolute expiry: %v", old.ExpiresAt)
		}
	})

	run("rotate twice forgets the oldest key", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		_ = s.Rotate(ctx, "id1", "k1", "k2", t0, t0)
		if err := s.Rotate(ctx, "id1", "k2", "k3", t0, t0); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetByKey(ctx, "k1"); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("k1 still resolves: %v", err)
		}
		if _, err := s.GetByKey(ctx, "k2"); err != nil {
			t.Fatalf("k2 should be the previous key: %v", err)
		}
	})

	run("rotate with a stale key is refused", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		_ = s.Rotate(ctx, "id1", "k1", "k2", t0, t0)
		if err := s.Rotate(ctx, "id1", "k1", "k3", t0, t0); !errors.Is(err, session.ErrStaleKey) {
			t.Fatalf("err = %v", err)
		}
		if err := s.Rotate(ctx, "ghost", "k1", "k3", t0, t0); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("unknown id: err = %v", err)
		}
	})

	run("rotate to a key already in use conflicts", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		_ = s.Create(ctx, record("id2", "k2", "bob"))
		if err := s.Rotate(ctx, "id1", "k1", "k2", t0, t0); !errors.Is(err, session.ErrConflict) {
			t.Fatalf("err = %v", err)
		}
	})

	run("concurrent rotations have exactly one winner", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		var wins, stale atomic.Int32
		var wg sync.WaitGroup
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				err := s.Rotate(ctx, "id1", "k1", "new-"+string(rune('a'+i)), t0, t0)
				switch {
				case err == nil:
					wins.Add(1)
				case errors.Is(err, session.ErrStaleKey):
					stale.Add(1)
				default:
					t.Errorf("unexpected error: %v", err)
				}
			}()
		}
		wg.Wait()
		if wins.Load() != 1 || stale.Load() != 15 {
			t.Fatalf("wins=%d stale=%d", wins.Load(), stale.Load())
		}
	})

	run("revoke deletes the session and its previous key, idempotently", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("id1", "k1", "alice"))
		_ = s.Rotate(ctx, "id1", "k1", "k2", t0.Add(time.Hour), t0)
		if err := s.Revoke(ctx, "id1"); err != nil {
			t.Fatal(err)
		}
		for _, k := range []string{"k1", "k2"} {
			if _, err := s.GetByKey(ctx, k); !errors.Is(err, session.ErrNotFound) {
				t.Fatalf("key %s survives revoke: %v", k, err)
			}
		}
		if _, err := s.GetByID(ctx, "id1"); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("id survives revoke: %v", err)
		}
		if err := s.Revoke(ctx, "id1"); err != nil {
			t.Fatalf("second revoke: %v", err)
		}
	})

	run("revoke subject only hits that identity", func(t *testing.T, s session.Store) {
		_ = s.Create(ctx, record("a1", "ka1", "alice"))
		_ = s.Create(ctx, record("a2", "ka2", "alice"))
		_ = s.Create(ctx, record("b1", "kb1", "bob"))
		other := record("o1", "ko1", "alice")
		other.Profile.Issuer = "https://other.example"
		_ = s.Create(ctx, other)

		ids, err := s.RevokeSubject(ctx, "https://sso.example/realms/r", "alice")
		if err != nil || len(ids) != 2 {
			t.Fatalf("ids = %v, err = %v", ids, err)
		}
		for _, id := range []string{"a1", "a2"} {
			if _, err := s.GetByID(ctx, id); !errors.Is(err, session.ErrNotFound) {
				t.Fatalf("%s survives: %v", id, err)
			}
		}
		for _, id := range []string{"b1", "o1"} {
			if _, err := s.GetByID(ctx, id); err != nil {
				t.Fatalf("%s wrongly revoked: %v", id, err)
			}
		}
	})

	run("purge removes absolute and idle expiries only", func(t *testing.T, s session.Store) {
		expired := record("e", "ke", "a")
		expired.ExpiresAt = t0.Add(time.Minute)
		idle := record("i", "ki", "b")
		idle.LastSeenAt = t0.Add(-time.Hour)
		live := record("l", "kl", "c")
		for _, r := range []session.Record{expired, idle, live} {
			if err := s.Create(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		n, err := s.Purge(ctx, t0.Add(time.Minute), t0.Add(-time.Hour))
		if err != nil || n != 2 {
			t.Fatalf("purged %d, err %v", n, err)
		}
		if _, err := s.GetByID(ctx, "l"); err != nil {
			t.Fatalf("live session purged: %v", err)
		}
	})
}
