package pgstore

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// ErrDuplicateTransaction is returned by Save when a live transaction already
// holds the key. States are 256 random bits: a collision is a bug or an attack,
// and silently replacing the pending login would let one login consume
// another's state.
var ErrDuplicateTransaction = errors.New("pgstore: a login transaction already exists for this key")

// TransactionOptions configures a TransactionStore.
type TransactionOptions struct {
	// Key is at least 32 bytes of secret key material, identical on every
	// replica. The nonce, PKCE verifier, return path and binding hash of a
	// login in flight are sealed under a key derived from it. It may be the
	// same secret as session.Config.TokenKey. Changing it makes the logins in
	// flight unreadable: Take then fails (not "not found") until they expire.
	Key []byte
	// Now defaults to time.Now. Use the oidc.Config clock.
	Now func() time.Time
	// MaxTransactions refuses Save with oidc.ErrStoreFull once this many live
	// transactions are pending (expired ones are purged first). 0 means no
	// limit. The limit is exact across replicas.
	MaxTransactions int
}

// TransactionStore is an oidc.TransactionStore backed by PostgreSQL.
type TransactionStore struct {
	db     *sql.DB
	sealer *sealer
	now    func() time.Time
	max    int
}

var _ oidc.TransactionStore = (*TransactionStore)(nil)

// NewTransactionStore returns a TransactionStore using db. The schema of
// migrations/sql/0003_sessions.up.sql must already be applied. The caller owns
// db and closes it.
func NewTransactionStore(db *sql.DB, opts TransactionOptions) (*TransactionStore, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	if opts.MaxTransactions < 0 {
		return nil, errors.New("pgstore: MaxTransactions must not be negative")
	}
	sl, err := newSealer(opts.Key)
	if err != nil {
		return nil, err
	}
	now := opts.Now
	if now == nil {
		now = time.Now
	}
	return &TransactionStore{db: db, sealer: sl, now: now, max: opts.MaxTransactions}, nil
}

// Save implements oidc.TransactionStore.
func (s *TransactionStore) Save(ctx context.Context, key string, tx oidc.Transaction) error {
	if key == "" {
		return errors.New("pgstore: empty transaction key")
	}
	sealed, err := s.sealer.seal(key, tx)
	if err != nil {
		return err
	}
	now := s.now()
	return withTx(ctx, s.db, func(t *sql.Tx) error {
		if s.max > 0 {
			if err := lock(ctx, t, lockTransactions); err != nil {
				return err
			}
			if _, err := t.ExecContext(ctx, `DELETE FROM oidc_login_transactions WHERE expires_at <= $1`, now); err != nil {
				return err
			}
			var n int
			if err := t.QueryRowContext(ctx, `SELECT count(*) FROM oidc_login_transactions`).Scan(&n); err != nil {
				return err
			}
			if n >= s.max {
				return oidc.ErrStoreFull
			}
		}
		// An expired row under the same key is replaced; a live one is not.
		res, err := t.ExecContext(ctx, `
			INSERT INTO oidc_login_transactions (key, sealed, expires_at)
			VALUES ($1, $2, $3)
			ON CONFLICT (key) DO UPDATE
			   SET sealed = EXCLUDED.sealed, expires_at = EXCLUDED.expires_at, created_at = now()
			   WHERE oidc_login_transactions.expires_at <= $4`,
			key, sealed, tx.ExpiresAt, now)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrDuplicateTransaction
		}
		return nil
	})
}

// Take implements oidc.TransactionStore. It consumes the transaction in one
// DELETE ... RETURNING, so exactly one caller, on any replica, receives it. An
// expired transaction is consumed too and reported as not found.
func (s *TransactionStore) Take(ctx context.Context, key string) (oidc.Transaction, error) {
	var (
		sealed  []byte
		expires time.Time
	)
	err := s.db.QueryRowContext(ctx,
		`DELETE FROM oidc_login_transactions WHERE key = $1 RETURNING sealed, expires_at`, key).Scan(&sealed, &expires)
	if errors.Is(err, sql.ErrNoRows) {
		return oidc.Transaction{}, oidc.ErrTransactionNotFound
	}
	if err != nil {
		return oidc.Transaction{}, err
	}
	expires = expires.UTC()
	if !expires.After(s.now()) {
		return oidc.Transaction{}, oidc.ErrTransactionNotFound
	}
	return s.sealer.open(key, sealed, expires)
}

// PurgeExpired deletes the transactions that expired (abandoned logins) and
// returns how many. Run it periodically: nothing else removes them unless
// MaxTransactions is set.
func (s *TransactionStore) PurgeExpired(ctx context.Context) (int, error) {
	res, err := s.db.ExecContext(ctx, `DELETE FROM oidc_login_transactions WHERE expires_at <= $1`, s.now())
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}
