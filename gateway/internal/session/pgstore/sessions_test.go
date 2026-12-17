package pgstore_test

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"reflect"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
	"github.com/pcolson-inherent/openhands/gateway/internal/session/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/session/sessiontest"
)

const issuer = "https://sso.example/realms/r"

var t0 = time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)

func newSessionStore(t *testing.T, db *sql.DB, opts pgstore.SessionOptions) *pgstore.SessionStore {
	t.Helper()
	s, err := pgstore.NewSessionStore(db, opts)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func rec(id, key, subject string) session.Record {
	return session.Record{
		ID: id, Key: key,
		Profile:      session.Profile{Issuer: issuer, Subject: subject},
		SealedTokens: []byte("sealed"),
		CreatedAt:    t0, RotatedAt: t0, LastSeenAt: t0, ExpiresAt: t0.Add(8 * time.Hour),
	}
}

func TestSessionStorePassesTheContractOnTheRealSchema(t *testing.T) {
	sessiontest.RunStoreContract(t, func(t *testing.T) session.Store {
		return newSessionStore(t, openDB(t, 40), pgstore.SessionOptions{})
	})
}

func TestConstructorsRefuseBadArguments(t *testing.T) {
	if _, err := pgstore.NewSessionStore(nil, pgstore.SessionOptions{}); err == nil {
		t.Error("a nil database was accepted")
	}
	db := &sql.DB{}
	if _, err := pgstore.NewSessionStore(db, pgstore.SessionOptions{MaxSessions: -1}); err == nil {
		t.Error("a negative limit was accepted")
	}
}

func TestRecordRoundTripKeepsEveryField(t *testing.T) {
	ctx := context.Background()
	s := newSessionStore(t, openDB(t, 4), pgstore.SessionOptions{})
	in := session.Record{
		ID: "id1", Key: "cur", PreviousKey: "prev", PreviousValidUntil: t0.Add(10 * time.Second),
		Profile: session.Profile{
			Issuer: issuer, Subject: "alice", Email: "alice@example.org", EmailVerified: true,
			Name: "Alice A", PreferredUsername: "alice", Groups: []string{"/a", "/b"}, RealmRoles: []string{"admin"},
			ProviderSessionID: "kc-sid", AuthTime: t0.Add(-time.Minute),
		},
		SealedTokens: []byte{0, 1, 2, 255},
		CreatedAt:    t0, RotatedAt: t0.Add(time.Second), LastSeenAt: t0.Add(2 * time.Second), ExpiresAt: t0.Add(8 * time.Hour),
	}
	if err := s.Create(ctx, in); err != nil {
		t.Fatal(err)
	}
	out, err := s.GetByID(ctx, "id1")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(in, out) {
		t.Fatalf("round trip changed the record:\n in  %+v\n out %+v", in, out)
	}
}

func TestRecordRoundTripKeepsNilAndZeroValues(t *testing.T) {
	ctx := context.Background()
	s := newSessionStore(t, openDB(t, 4), pgstore.SessionOptions{})
	in := rec("id1", "k1", "alice") // no groups, no roles, no auth time, no previous key
	if err := s.Create(ctx, in); err != nil {
		t.Fatal(err)
	}
	out, err := s.GetByKey(ctx, "k1")
	if err != nil {
		t.Fatal(err)
	}
	if out.Profile.Groups != nil || out.Profile.RealmRoles != nil || !out.Profile.AuthTime.IsZero() ||
		out.PreviousKey != "" || !out.PreviousValidUntil.IsZero() {
		t.Fatalf("zero values did not survive: %+v", out)
	}
}

func TestRecordsAreRefusedWithoutIdentityOrKeys(t *testing.T) {
	ctx := context.Background()
	s := newSessionStore(t, openDB(t, 4), pgstore.SessionOptions{})
	bad := map[string]func(*session.Record){
		"no id":      func(r *session.Record) { r.ID = "" },
		"no key":     func(r *session.Record) { r.Key = "" },
		"no issuer":  func(r *session.Record) { r.Profile.Issuer = "" },
		"no subject": func(r *session.Record) { r.Profile.Subject = " " },
		"no tokens":  func(r *session.Record) { r.SealedTokens = nil },
	}
	for name, mutate := range bad {
		r := rec("id1", "k1", "alice")
		mutate(&r)
		err := s.Create(ctx, r)
		if err == nil || errors.Is(err, session.ErrConflict) || errors.Is(err, session.ErrFull) {
			t.Errorf("%s: err = %v, want a plain failure", name, err)
		}
	}
	if err := s.Create(ctx, session.Record{}); err == nil {
		t.Error("empty record accepted")
	}
}

func TestSessionsSurviveANewStoreOnTheSameDatabase(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 4)
	if err := newSessionStore(t, db, pgstore.SessionOptions{}).Create(ctx, rec("id1", "k1", "alice")); err != nil {
		t.Fatal(err)
	}
	other := newSessionStore(t, db, pgstore.SessionOptions{}) // another replica
	if _, err := other.GetByKey(ctx, "k1"); err != nil {
		t.Fatalf("a second store does not see the session: %v", err)
	}
}

// run fires n goroutines at once and returns each one's error.
func run(n int, f func(i int) error) []error {
	start := make(chan struct{})
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := 0; i < n; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			errs[i] = f(i)
		}()
	}
	close(start)
	wg.Wait()
	return errs
}

func tally(errs []error, sentinel error) (ok, sentinels, other int) {
	for _, err := range errs {
		switch {
		case err == nil:
			ok++
		case errors.Is(err, sentinel):
			sentinels++
		default:
			other++
		}
	}
	return
}

func TestConcurrentRotationsAcrossReplicasHaveOneWinnerAndAConsistentState(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 60)
	replicas := []*pgstore.SessionStore{
		newSessionStore(t, db, pgstore.SessionOptions{}),
		newSessionStore(t, db, pgstore.SessionOptions{}),
	}
	if err := replicas[0].Create(ctx, rec("id1", "k1", "alice")); err != nil {
		t.Fatal(err)
	}
	const n = 48
	errs := run(n, func(i int) error {
		return replicas[i%2].Rotate(ctx, "id1", "k1", fmt.Sprintf("new-%d", i), t0.Add(10*time.Second), t0.Add(time.Hour))
	})
	if ok, stale, other := tally(errs, session.ErrStaleKey); ok != 1 || stale != n-1 || other != 0 {
		t.Fatalf("ok=%d stale=%d other=%d (%v)", ok, stale, other, uniq(errs))
	}
	got, err := replicas[0].GetByID(ctx, "id1")
	if err != nil {
		t.Fatal(err)
	}
	if got.PreviousKey != "k1" || got.Key == "k1" {
		t.Fatalf("state after the race: key=%q previous=%q", got.Key, got.PreviousKey)
	}
	if n := count(t, db, "web_session_keys"); n != 2 {
		t.Fatalf("%d key rows, want the winner's key and k1 only", n)
	}
}

func TestSequentialRotationsKeepOnlyTheLastTwoKeysInTheDatabase(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 4)
	s := newSessionStore(t, db, pgstore.SessionOptions{})
	if err := s.Create(ctx, rec("id1", "k1", "alice")); err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if err := s.Rotate(ctx, "id1", fmt.Sprintf("k%d", i), fmt.Sprintf("k%d", i+1), t0, t0); err != nil {
			t.Fatal(err)
		}
	}
	if n := count(t, db, "web_session_keys"); n != 2 {
		t.Fatalf("%d key rows, want 2", n)
	}
}

func TestKeysAreUniqueAcrossCurrentAndPreviousKeysOfAllSessions(t *testing.T) {
	ctx := context.Background()
	s := newSessionStore(t, openDB(t, 4), pgstore.SessionOptions{})
	if err := s.Create(ctx, rec("a", "ka", "alice")); err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(ctx, "a", "ka", "ka2", t0.Add(time.Hour), t0); err != nil { // ka is now a previous key
		t.Fatal(err)
	}

	// Another session cannot be created with alice's previous key as its key...
	if err := s.Create(ctx, rec("b", "ka", "bob")); !errors.Is(err, session.ErrConflict) {
		t.Fatalf("create with another session's previous key: %v", err)
	}
	// ...nor with it as its previous key, nor can it rotate onto it.
	withPrev := rec("c", "kc", "carol")
	withPrev.PreviousKey, withPrev.PreviousValidUntil = "ka", t0
	if err := s.Create(ctx, withPrev); !errors.Is(err, session.ErrConflict) {
		t.Fatalf("create with another session's previous key as previous: %v", err)
	}
	if err := s.Create(ctx, rec("d", "kd", "dave")); err != nil {
		t.Fatal(err)
	}
	if err := s.Rotate(ctx, "d", "kd", "ka", t0, t0); !errors.Is(err, session.ErrConflict) {
		t.Fatalf("rotate onto another session's previous key: %v", err)
	}
	// A failed rotation changes nothing.
	d, err := s.GetByID(ctx, "d")
	if err != nil || d.Key != "kd" || d.PreviousKey != "" {
		t.Fatalf("failed rotation left %+v, %v", d, err)
	}
	// A session cannot rotate back onto its own previous key either.
	if err := s.Rotate(ctx, "a", "ka2", "ka", t0, t0); !errors.Is(err, session.ErrConflict) {
		t.Fatalf("rotate onto own previous key: %v", err)
	}
	// ka still resolves to alice only.
	if got, err := s.GetByKey(ctx, "ka"); err != nil || got.ID != "a" {
		t.Fatalf("ka = %+v, %v", got, err)
	}
}

func TestConcurrentCreatesOfTheSameKeyOrIDHaveOneWinner(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 40)
	s := newSessionStore(t, db, pgstore.SessionOptions{})

	errs := run(24, func(i int) error { return s.Create(ctx, rec(fmt.Sprintf("id-%d", i), "same-key", "alice")) })
	if ok, conflicts, other := tally(errs, session.ErrConflict); ok != 1 || conflicts != 23 || other != 0 {
		t.Fatalf("same key: ok=%d conflicts=%d other=%d (%v)", ok, conflicts, other, uniq(errs))
	}
	errs = run(24, func(i int) error { return s.Create(ctx, rec("same-id", fmt.Sprintf("key-%d", i), "alice")) })
	if ok, conflicts, other := tally(errs, session.ErrConflict); ok != 1 || conflicts != 23 || other != 0 {
		t.Fatalf("same id: ok=%d conflicts=%d other=%d (%v)", ok, conflicts, other, uniq(errs))
	}
	if n := count(t, db, "web_sessions"); n != 2 {
		t.Fatalf("%d sessions, want 2", n)
	}
}

func TestConcurrentRotationsOntoTheSameNewKeyHaveOneWinner(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 40)
	s := newSessionStore(t, db, pgstore.SessionOptions{})
	const n = 16
	for i := 0; i < n; i++ {
		if err := s.Create(ctx, rec(fmt.Sprintf("id-%d", i), fmt.Sprintf("k-%d", i), "alice")); err != nil {
			t.Fatal(err)
		}
	}
	errs := run(n, func(i int) error {
		return s.Rotate(ctx, fmt.Sprintf("id-%d", i), fmt.Sprintf("k-%d", i), "contested", t0, t0)
	})
	if ok, conflicts, other := tally(errs, session.ErrConflict); ok != 1 || conflicts != n-1 || other != 0 {
		t.Fatalf("ok=%d conflicts=%d other=%d (%v)", ok, conflicts, other, uniq(errs))
	}
	if got, err := s.GetByKey(ctx, "contested"); err != nil || got.Key != "contested" {
		t.Fatalf("contested = %+v, %v", got, err)
	}
	if n := count(t, db, "web_session_keys"); n != 17 { // 16 sessions + the one rotation
		t.Fatalf("%d key rows, want 17", n)
	}
}

func TestRevocationRacingRotationsLeavesNothingBehind(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 40)
	s := newSessionStore(t, db, pgstore.SessionOptions{})
	for round := 0; round < 10; round++ {
		id, key := fmt.Sprintf("id-%d", round), fmt.Sprintf("k-%d-0", round)
		if err := s.Create(ctx, rec(id, key, "alice")); err != nil {
			t.Fatal(err)
		}
		errs := run(8, func(i int) error {
			if i == 0 {
				return s.Revoke(ctx, id)
			}
			err := s.Rotate(ctx, id, key, fmt.Sprintf("k-%d-%d", round, i), t0, t0)
			if errors.Is(err, session.ErrStaleKey) || errors.Is(err, session.ErrNotFound) {
				return nil
			}
			return err
		})
		for _, err := range errs {
			if err != nil {
				t.Fatalf("round %d: %v", round, err)
			}
		}
		if _, err := s.GetByID(ctx, id); !errors.Is(err, session.ErrNotFound) {
			t.Fatalf("round %d: session survives its revocation: %v", round, err)
		}
	}
	for _, table := range []string{"web_sessions", "web_session_keys"} {
		if n := count(t, db, table); n != 0 {
			t.Errorf("%s holds %d rows after every session was revoked", table, n)
		}
	}
}

func TestRevokeRemovesBothKeysFromTheDatabase(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 4)
	s := newSessionStore(t, db, pgstore.SessionOptions{})
	_ = s.Create(ctx, rec("id1", "k1", "alice"))
	_ = s.Rotate(ctx, "id1", "k1", "k2", t0.Add(time.Hour), t0)
	if err := s.Revoke(ctx, "id1"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, "web_session_keys"); n != 0 {
		t.Fatalf("%d key rows survive a revocation", n)
	}
}

func TestRevokeSubjectReturnsTheIDsOfWhatItDeleted(t *testing.T) {
	ctx := context.Background()
	s := newSessionStore(t, openDB(t, 4), pgstore.SessionOptions{})
	for _, r := range []session.Record{rec("a1", "ka1", "alice"), rec("a2", "ka2", "alice"), rec("b1", "kb1", "bob")} {
		if err := s.Create(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	ids, err := s.RevokeSubject(ctx, issuer, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if len(ids) != 2 || !(ids[0] == "a1" && ids[1] == "a2" || ids[0] == "a2" && ids[1] == "a1") {
		t.Fatalf("ids = %v", ids)
	}
	if ids, err := s.RevokeSubject(ctx, issuer, "nobody"); err != nil || len(ids) != 0 {
		t.Fatalf("unknown subject: %v, %v", ids, err)
	}
}

func TestTouchNeverMovesBackwardsUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	s := newSessionStore(t, openDB(t, 40), pgstore.SessionOptions{})
	_ = s.Create(ctx, rec("id1", "k1", "alice"))
	errs := run(32, func(i int) error { return s.Touch(ctx, "id1", t0.Add(time.Duration(i)*time.Minute)) })
	for _, err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	got, _ := s.GetByID(ctx, "id1")
	if want := t0.Add(31 * time.Minute); !got.LastSeenAt.Equal(want) {
		t.Fatalf("LastSeenAt = %v, want %v", got.LastSeenAt, want)
	}
}

func TestPurgeBoundariesAreInclusiveAndEverythingGoesWithTheSession(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 4)
	s := newSessionStore(t, db, pgstore.SessionOptions{})
	exact := rec("exact", "ke", "a")
	exact.ExpiresAt = t0.Add(time.Minute) // not after expiredBefore: dead
	justAlive := rec("alive", "kl", "b")
	justAlive.ExpiresAt = t0.Add(time.Minute + time.Microsecond)
	for _, r := range []session.Record{exact, justAlive} {
		if err := s.Create(ctx, r); err != nil {
			t.Fatal(err)
		}
	}
	n, err := s.Purge(ctx, t0.Add(time.Minute), t0.Add(-time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("purged %d, %v", n, err)
	}
	if _, err := s.GetByID(ctx, "alive"); err != nil {
		t.Fatal(err)
	}
	if n := count(t, db, "web_session_keys"); n != 1 {
		t.Fatalf("%d key rows, want 1", n)
	}
}

func TestMaxSessionsIsExactUnderConcurrency(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 40)
	s := newSessionStore(t, db, pgstore.SessionOptions{MaxSessions: 5})

	errs := run(30, func(i int) error { return s.Create(ctx, rec(fmt.Sprintf("id-%d", i), fmt.Sprintf("k-%d", i), "alice")) })
	if ok, full, other := tally(errs, session.ErrFull); ok != 5 || full != 25 || other != 0 {
		t.Fatalf("ok=%d full=%d other=%d (%v)", ok, full, other, uniq(errs))
	}
	if n := count(t, db, "web_sessions"); n != 5 {
		t.Fatalf("%d sessions, want 5", n)
	}

	// Purging dead sessions makes room again, which is what the manager does.
	if _, err := s.Purge(ctx, t0.Add(24*time.Hour), t0.Add(-time.Hour)); err != nil {
		t.Fatal(err)
	}
	if err := s.Create(ctx, rec("again", "k-again", "alice")); err != nil {
		t.Fatalf("create after purge: %v", err)
	}
}

func TestDatabaseFailuresAreStorageErrorsNeverNotFound(t *testing.T) {
	ctx := context.Background()
	db := openDB(t, 4)
	s := newSessionStore(t, db, pgstore.SessionOptions{})
	_ = s.Create(ctx, rec("id1", "k1", "alice"))
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for name, err := range map[string]error{
		"GetByKey": func() error { _, err := s.GetByKey(ctx, "k1"); return err }(),
		"GetByID":  func() error { _, err := s.GetByID(ctx, "id1"); return err }(),
		"Touch":    s.Touch(ctx, "id1", t0),
		"Rotate":   s.Rotate(ctx, "id1", "k1", "k2", t0, t0),
		"Revoke":   s.Revoke(ctx, "id1"),
		"Create":   s.Create(ctx, rec("id2", "k2", "bob")),
	} {
		if err == nil || errors.Is(err, session.ErrNotFound) || errors.Is(err, session.ErrStaleKey) || errors.Is(err, session.ErrConflict) {
			t.Errorf("%s on a closed database: %v", name, err)
		}
	}
}

// uniq summarises errors for a failure message: distinct texts with counts.
func uniq(errs []error) string {
	counts := map[string]int{}
	for _, err := range errs {
		if err == nil {
			counts["<nil>"]++
		} else {
			counts[err.Error()]++
		}
	}
	return fmt.Sprint(counts)
}
