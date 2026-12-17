package pgstore_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
	"github.com/pcolson-inherent/openhands/gateway/internal/session/pgstore"
)

var txKey = bytes.Repeat([]byte{7}, 32)

type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time { c.mu.Lock(); defer c.mu.Unlock(); return c.t }
func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

func newTxStore(t *testing.T, db *sql.DB, c *clock, max int) *pgstore.TransactionStore {
	t.Helper()
	s, err := pgstore.NewTransactionStore(db, pgstore.TransactionOptions{Key: txKey, Now: c.now, MaxTransactions: max})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func sampleTx(c *clock) oidc.Transaction {
	return oidc.Transaction{
		Nonce:        "nonce-SECRET-1234567890",
		CodeVerifier: "verifier-SECRET-abcdefghij",
		ReturnTo:     "/tenants/secret-tenant-42/chat",
		BindingHash:  sha256.Sum256([]byte("binding-secret")),
		ExpiresAt:    c.now().Add(10 * time.Minute),
	}
}

func TestTransactionStoreRoundTripsEveryField(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	s := newTxStore(t, openDB(t, 4), c, 0)
	in := sampleTx(c)
	if err := s.Save(ctx, "k", in); err != nil {
		t.Fatal(err)
	}
	out, err := s.Take(ctx, "k")
	if err != nil {
		t.Fatal(err)
	}
	if out.Nonce != in.Nonce || out.CodeVerifier != in.CodeVerifier || out.ReturnTo != in.ReturnTo ||
		out.BindingHash != in.BindingHash || !out.ExpiresAt.Equal(in.ExpiresAt) {
		t.Fatalf("round trip changed the transaction:\n in  %+v\n out %+v", in, out)
	}
}

func TestTakeIsSingleUseAcrossReplicasAndConnections(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 60)
	replicas := []*pgstore.TransactionStore{newTxStore(t, db, c, 0), newTxStore(t, db, c, 0), newTxStore(t, db, c, 0)}
	for round := 0; round < 5; round++ {
		key := fmt.Sprintf("state-%d", round)
		if err := replicas[0].Save(ctx, key, sampleTx(c)); err != nil {
			t.Fatal(err)
		}
		errs := run(48, func(i int) error {
			tx, err := replicas[i%3].Take(ctx, key)
			if err == nil && tx.Nonce != sampleTx(c).Nonce {
				return fmt.Errorf("wrong transaction %+v", tx)
			}
			return err
		})
		if ok, missing, other := tally(errs, oidc.ErrTransactionNotFound); ok != 1 || missing != 47 || other != 0 {
			t.Fatalf("round %d: ok=%d notfound=%d other=%d (%v)", round, ok, missing, other, uniq(errs))
		}
	}
}

func TestTakeOfUnknownOrExpiredTransactionIsNotFoundAndBurnsIt(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 4)
	s := newTxStore(t, db, c, 0)
	if _, err := s.Take(ctx, "ghost"); !errors.Is(err, oidc.ErrTransactionNotFound) {
		t.Fatalf("unknown: %v", err)
	}
	if err := s.Save(ctx, "k", sampleTx(c)); err != nil {
		t.Fatal(err)
	}
	c.advance(10 * time.Minute) // exactly at the expiry: expired
	if _, err := s.Take(ctx, "k"); !errors.Is(err, oidc.ErrTransactionNotFound) {
		t.Fatalf("expired: %v", err)
	}
	if n := count(t, db, "oidc_login_transactions"); n != 0 {
		t.Fatalf("%d rows left after consuming an expired transaction", n)
	}
}

func TestSaveRefusesALiveKeyButReplacesAnExpiredOne(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	s := newTxStore(t, openDB(t, 4), c, 0)
	first := sampleTx(c)
	if err := s.Save(ctx, "k", first); err != nil {
		t.Fatal(err)
	}
	other := sampleTx(c)
	other.Nonce = "someone-else"
	if err := s.Save(ctx, "k", other); !errors.Is(err, pgstore.ErrDuplicateTransaction) {
		t.Fatalf("duplicate live key: %v", err)
	}
	if got, err := s.Take(ctx, "k"); err != nil || got.Nonce != first.Nonce {
		t.Fatalf("the pending login was replaced: %+v, %v", got, err)
	}

	if err := s.Save(ctx, "k", first); err != nil {
		t.Fatal(err)
	}
	c.advance(time.Hour)
	fresh := sampleTx(c)
	fresh.Nonce = "fresh"
	if err := s.Save(ctx, "k", fresh); err != nil {
		t.Fatalf("expired key not reusable: %v", err)
	}
	if got, err := s.Take(ctx, "k"); err != nil || got.Nonce != "fresh" {
		t.Fatalf("got %+v, %v", got, err)
	}
}

func TestMaxTransactionsIsExactAndExpiredOnesMakeRoom(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 40)
	s := newTxStore(t, db, c, 5)

	errs := run(30, func(i int) error { return s.Save(ctx, fmt.Sprintf("k-%d", i), sampleTx(c)) })
	if ok, full, other := tally(errs, oidc.ErrStoreFull); ok != 5 || full != 25 || other != 0 {
		t.Fatalf("ok=%d full=%d other=%d (%v)", ok, full, other, uniq(errs))
	}
	c.advance(time.Hour) // all expired
	if err := s.Save(ctx, "k-new", sampleTx(c)); err != nil {
		t.Fatalf("expired transactions did not make room: %v", err)
	}
	if n := count(t, db, "oidc_login_transactions"); n != 1 {
		t.Fatalf("%d rows, want 1", n)
	}
}

func TestPurgeExpiredDeletesOnlyExpiredTransactions(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	s := newTxStore(t, openDB(t, 4), c, 0)
	short := sampleTx(c)
	short.ExpiresAt = c.now().Add(time.Minute)
	if err := s.Save(ctx, "short", short); err != nil {
		t.Fatal(err)
	}
	if err := s.Save(ctx, "long", sampleTx(c)); err != nil {
		t.Fatal(err)
	}
	c.advance(5 * time.Minute)
	if n, err := s.PurgeExpired(ctx); err != nil || n != 1 {
		t.Fatalf("purged %d, %v", n, err)
	}
	if _, err := s.Take(ctx, "long"); err != nil {
		t.Fatalf("live transaction purged: %v", err)
	}
}

// rawDump returns every byte of every column of the given tables as text, the
// way a database leak or a backup would expose them.
func rawDump(t *testing.T, db *sql.DB, tables ...string) string {
	t.Helper()
	var b strings.Builder
	for _, table := range tables {
		rows, err := db.Query(fmt.Sprintf(`SELECT t::text, encode(convert_to(t::text, 'UTF8'), 'hex') FROM %s t`, table))
		if err != nil {
			t.Fatal(err)
		}
		for rows.Next() {
			var text, hexed string
			if err := rows.Scan(&text, &hexed); err != nil {
				t.Fatal(err)
			}
			b.WriteString(text + "\n" + hexed + "\n")
		}
		rows.Close()
	}
	return b.String()
}

func TestOIDCSecretsAreNeverStoredInClear(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 4)
	s := newTxStore(t, db, c, 0)
	tx := sampleTx(c)
	if err := s.Save(ctx, "digest-of-state", tx); err != nil {
		t.Fatal(err)
	}
	dump := rawDump(t, db, "oidc_login_transactions")
	// The raw bytes of the column, in every encoding a dump could use.
	var sealed []byte
	if err := db.QueryRow(`SELECT sealed FROM oidc_login_transactions`).Scan(&sealed); err != nil {
		t.Fatal(err)
	}
	for name, secret := range map[string][]byte{
		"nonce": []byte(tx.Nonce), "code verifier": []byte(tx.CodeVerifier),
		"return path": []byte(tx.ReturnTo), "binding hash": tx.BindingHash[:],
		"binding hash (hex)": []byte(fmt.Sprintf("%x", tx.BindingHash)),
	} {
		if bytes.Contains(sealed, secret) || strings.Contains(dump, string(secret)) {
			t.Errorf("the %s is stored in clear", name)
		}
	}
	// Even a tenant name inside the return path is hidden, and the key is a
	// digest chosen by the caller, not a secret the store leaks.
	if strings.Contains(dump, "secret-tenant") {
		t.Error("return path leaks")
	}
}

func TestSealingIsRandomizedAndBoundToTheRowKey(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 4)
	s := newTxStore(t, db, c, 0)
	tx := sampleTx(c)
	for _, k := range []string{"a", "b"} {
		if err := s.Save(ctx, k, tx); err != nil {
			t.Fatal(err)
		}
	}
	blob := func(k string) []byte {
		var b []byte
		if err := db.QueryRow(`SELECT sealed FROM oidc_login_transactions WHERE key = $1`, k).Scan(&b); err != nil {
			t.Fatal(err)
		}
		return b
	}
	if bytes.Equal(blob("a"), blob("b")) {
		t.Fatal("two identical transactions give the same ciphertext: the nonce is not random")
	}

	// A blob copied under another key (a write access to the table is enough to
	// try) cannot be opened.
	if _, err := db.Exec(`UPDATE oidc_login_transactions SET sealed = (SELECT sealed FROM oidc_login_transactions WHERE key = 'a') WHERE key = 'b'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(ctx, "b"); err == nil || errors.Is(err, oidc.ErrTransactionNotFound) {
		t.Fatalf("a blob moved to another row was opened or reported as not found: %v", err)
	}
	// A flipped bit is detected.
	if _, err := db.Exec(`UPDATE oidc_login_transactions SET sealed = set_byte(sealed, 20, get_byte(sealed, 20) # 1) WHERE key = 'a'`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Take(ctx, "a"); err == nil || errors.Is(err, oidc.ErrTransactionNotFound) {
		t.Fatalf("a tampered blob was accepted: %v", err)
	}
}

func TestAnotherKeyCannotOpenTheTransaction(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 4)
	if err := newTxStore(t, db, c, 0).Save(ctx, "k", sampleTx(c)); err != nil {
		t.Fatal(err)
	}
	wrong, err := pgstore.NewTransactionStore(db, pgstore.TransactionOptions{Key: bytes.Repeat([]byte{9}, 32), Now: c.now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := wrong.Take(ctx, "k"); err == nil || errors.Is(err, oidc.ErrTransactionNotFound) {
		t.Fatalf("opened with the wrong key: %v", err)
	}
}

func TestTransactionStoreConstructorChecksItsArguments(t *testing.T) {
	db := &sql.DB{}
	for name, opts := range map[string]pgstore.TransactionOptions{
		"no key":       {},
		"short key":    {Key: make([]byte, 31)},
		"negative max": {Key: txKey, MaxTransactions: -1},
	} {
		if _, err := pgstore.NewTransactionStore(db, opts); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := pgstore.NewTransactionStore(nil, pgstore.TransactionOptions{Key: txKey}); err == nil {
		t.Error("nil database accepted")
	}
}

func TestTransactionStoreDatabaseFailuresAreNeverNotFound(t *testing.T) {
	ctx := context.Background()
	c := &clock{t: t0}
	db := openDB(t, 4)
	s := newTxStore(t, db, c, 0)
	_ = db.Close()
	if err := s.Save(ctx, "k", sampleTx(c)); err == nil {
		t.Error("Save on a closed database succeeded")
	}
	if _, err := s.Take(ctx, "k"); err == nil || errors.Is(err, oidc.ErrTransactionNotFound) {
		t.Errorf("Take on a closed database: %v", err)
	}
}
