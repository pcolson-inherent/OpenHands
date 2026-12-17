package pgstore

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

// SessionOptions tunes a SessionStore.
type SessionOptions struct {
	// MaxSessions refuses Create with session.ErrFull once this many sessions
	// exist (dead ones included until they are purged: the manager purges and
	// retries once). 0 means no limit. The limit is exact across replicas.
	MaxSessions int
}

// SessionStore is a session.Store backed by PostgreSQL.
type SessionStore struct {
	db  *sql.DB
	max int
}

var _ session.Store = (*SessionStore)(nil)

// NewSessionStore returns a SessionStore using db. The schema of
// migrations/sql/0003_sessions.up.sql must already be applied. The caller owns
// db and closes it.
func NewSessionStore(db *sql.DB, opts SessionOptions) (*SessionStore, error) {
	if db == nil {
		return nil, errors.New("pgstore: nil database")
	}
	if opts.MaxSessions < 0 {
		return nil, errors.New("pgstore: MaxSessions must not be negative")
	}
	return &SessionStore{db: db, max: opts.MaxSessions}, nil
}

// withTx runs fn in a READ COMMITTED transaction and commits it. A commit error
// (a deferred constraint refusing the final state, for instance) is returned.
func withTx(ctx context.Context, db *sql.DB, fn func(tx *sql.Tx) error) error {
	tx, err := db.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return err
	}
	if err := fn(tx); err != nil {
		_ = tx.Rollback()
		return err
	}
	return tx.Commit()
}

func lock(ctx context.Context, tx *sql.Tx, name string) error {
	_, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1, 0))`, name)
	return err
}

// Create implements session.Store.
func (s *SessionStore) Create(ctx context.Context, rec session.Record) error {
	if strings.TrimSpace(rec.ID) == "" || rec.Key == "" ||
		strings.TrimSpace(rec.Profile.Issuer) == "" || strings.TrimSpace(rec.Profile.Subject) == "" {
		return errors.New("pgstore: a session needs an id, a key, an issuer and a subject")
	}
	if rec.PreviousKey == rec.Key {
		return session.ErrConflict
	}
	groups, err := json.Marshal(rec.Profile.Groups)
	if err != nil {
		return err
	}
	roles, err := json.Marshal(rec.Profile.RealmRoles)
	if err != nil {
		return err
	}
	err = withTx(ctx, s.db, func(tx *sql.Tx) error {
		if s.max > 0 {
			if err := lock(ctx, tx, lockSessions); err != nil {
				return err
			}
			var n int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM web_sessions`).Scan(&n); err != nil {
				return err
			}
			if n >= s.max {
				return session.ErrFull
			}
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO web_sessions (
				id, issuer, subject, email, email_verified, display_name, preferred_username,
				groups, realm_roles, provider_session_id, auth_time, sealed_tokens,
				created_at, rotated_at, last_seen_at, expires_at)
			VALUES ($1, $2, $3, $4, $5, $6, $7, $8::jsonb, $9::jsonb, $10, $11, $12, $13, $14, $15, $16)`,
			rec.ID, rec.Profile.Issuer, rec.Profile.Subject, rec.Profile.Email, rec.Profile.EmailVerified,
			rec.Profile.Name, rec.Profile.PreferredUsername, string(groups), string(roles),
			rec.Profile.ProviderSessionID, nullTime(rec.Profile.AuthTime), rec.SealedTokens,
			rec.CreatedAt, rec.RotatedAt, rec.LastSeenAt, rec.ExpiresAt); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO web_session_keys (key, session_id, slot) VALUES ($1, $2, 0)`, rec.Key, rec.ID); err != nil {
			return err
		}
		if rec.PreviousKey != "" {
			if _, err := tx.ExecContext(ctx,
				`INSERT INTO web_session_keys (key, session_id, slot, valid_until) VALUES ($1, $2, 1, $3)`,
				rec.PreviousKey, rec.ID, rec.PreviousValidUntil); err != nil {
				return err
			}
		}
		return nil
	})
	if isUniqueViolation(err) {
		return session.ErrConflict
	}
	return err
}

const selectSession = `
	SELECT s.id, cur.key, prev.key, prev.valid_until,
	       s.issuer, s.subject, s.email, s.email_verified, s.display_name, s.preferred_username,
	       s.groups, s.realm_roles, s.provider_session_id, s.auth_time, s.sealed_tokens,
	       s.created_at, s.rotated_at, s.last_seen_at, s.expires_at
	FROM web_sessions s
	JOIN web_session_keys cur ON cur.session_id = s.id AND cur.slot = 0
	LEFT JOIN web_session_keys prev ON prev.session_id = s.id AND prev.slot = 1`

// GetByKey implements session.Store. It matches the current and the previous
// key, in one statement: the record is a consistent snapshot.
func (s *SessionStore) GetByKey(ctx context.Context, key string) (session.Record, error) {
	return scanSession(s.db.QueryRowContext(ctx,
		selectSession+` WHERE s.id = (SELECT session_id FROM web_session_keys WHERE key = $1)`, key))
}

// GetByID implements session.Store.
func (s *SessionStore) GetByID(ctx context.Context, id string) (session.Record, error) {
	return scanSession(s.db.QueryRowContext(ctx, selectSession+` WHERE s.id = $1`, id))
}

func scanSession(row *sql.Row) (session.Record, error) {
	var (
		rec          session.Record
		prevKey      sql.NullString
		prevValid    sql.NullTime
		authTime     sql.NullTime
		groups, role []byte
	)
	err := row.Scan(&rec.ID, &rec.Key, &prevKey, &prevValid,
		&rec.Profile.Issuer, &rec.Profile.Subject, &rec.Profile.Email, &rec.Profile.EmailVerified,
		&rec.Profile.Name, &rec.Profile.PreferredUsername, &groups, &role,
		&rec.Profile.ProviderSessionID, &authTime, &rec.SealedTokens,
		&rec.CreatedAt, &rec.RotatedAt, &rec.LastSeenAt, &rec.ExpiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return session.Record{}, session.ErrNotFound
	}
	if err != nil {
		return session.Record{}, err
	}
	if err := json.Unmarshal(groups, &rec.Profile.Groups); err != nil {
		return session.Record{}, fmt.Errorf("pgstore: stored groups: %w", err)
	}
	if err := json.Unmarshal(role, &rec.Profile.RealmRoles); err != nil {
		return session.Record{}, fmt.Errorf("pgstore: stored realm roles: %w", err)
	}
	rec.PreviousKey = prevKey.String
	rec.PreviousValidUntil = utc(prevValid)
	rec.Profile.AuthTime = utc(authTime)
	rec.CreatedAt, rec.RotatedAt = rec.CreatedAt.UTC(), rec.RotatedAt.UTC()
	rec.LastSeenAt, rec.ExpiresAt = rec.LastSeenAt.UTC(), rec.ExpiresAt.UTC()
	return rec, nil
}

// Touch implements session.Store. It moves LastSeenAt forward only.
func (s *SessionStore) Touch(ctx context.Context, id string, at time.Time) error {
	res, err := s.db.ExecContext(ctx,
		`UPDATE web_sessions SET last_seen_at = GREATEST(last_seen_at, $2) WHERE id = $1`, id, at)
	if err != nil {
		return err
	}
	if n, err := res.RowsAffected(); err != nil {
		return err
	} else if n == 0 {
		return session.ErrNotFound
	}
	return nil
}

// Rotate implements session.Store as a compare-and-swap on the current key.
//
// The session row is locked first; the current key is then read by a second
// statement, which under READ COMMITTED takes a new snapshot: a caller that
// waited for a winner reads the winner's key and gets session.ErrStaleKey.
func (s *SessionStore) Rotate(ctx context.Context, id, oldKey, newKey string, graceUntil, at time.Time) error {
	if newKey == "" {
		return errors.New("pgstore: empty new key")
	}
	err := withTx(ctx, s.db, func(tx *sql.Tx) error {
		var locked string
		err := tx.QueryRowContext(ctx, `SELECT id FROM web_sessions WHERE id = $1 FOR UPDATE`, id).Scan(&locked)
		if errors.Is(err, sql.ErrNoRows) {
			return session.ErrNotFound
		}
		if err != nil {
			return err
		}
		var current string
		if err := tx.QueryRowContext(ctx,
			`SELECT key FROM web_session_keys WHERE session_id = $1 AND slot = 0`, id).Scan(&current); err != nil {
			return err
		}
		if current != oldKey {
			return session.ErrStaleKey
		}
		var taken bool
		if err := tx.QueryRowContext(ctx,
			`SELECT EXISTS (SELECT 1 FROM web_session_keys WHERE key = $1)`, newKey).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return session.ErrConflict
		}
		// Forget the oldest key, demote the current one, add the new one. The
		// deferred trigger checks the final state at commit.
		for _, q := range []struct {
			sql  string
			args []any
		}{
			{`DELETE FROM web_session_keys WHERE session_id = $1 AND slot = 1`, []any{id}},
			{`UPDATE web_session_keys SET slot = 1, valid_until = $2 WHERE session_id = $1 AND slot = 0`, []any{id, graceUntil}},
			{`INSERT INTO web_session_keys (key, session_id, slot) VALUES ($2, $1, 0)`, []any{id, newKey}},
			{`UPDATE web_sessions SET rotated_at = $2 WHERE id = $1`, []any{id, at}},
		} {
			if _, err := tx.ExecContext(ctx, q.sql, q.args...); err != nil {
				return err
			}
		}
		return nil
	})
	if isUniqueViolation(err) {
		// Another session took newKey between the check and the insert.
		return session.ErrConflict
	}
	return err
}

func (s *SessionStore) Expire(ctx context.Context, id string, now, idleBefore time.Time) (bool, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM web_sessions WHERE id = $1 AND (expires_at <= $2 OR last_seen_at <= $3)`, id, now, idleBefore)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Revoke implements session.Store. The keys go with the session (cascade).
func (s *SessionStore) Revoke(ctx context.Context, id string) error {
	_, err := s.db.ExecContext(ctx, `DELETE FROM web_sessions WHERE id = $1`, id)
	return err
}

// RevokeSubject implements session.Store.
func (s *SessionStore) RevokeSubject(ctx context.Context, issuer, subject string) ([]string, error) {
	rows, err := s.db.QueryContext(ctx,
		`DELETE FROM web_sessions WHERE issuer = $1 AND subject = $2 RETURNING id`, issuer, subject)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

// Purge implements session.Store: one DELETE of every session whose absolute
// expiry is not after expiredBefore or whose last activity is not after
// idleBefore.
func (s *SessionStore) Purge(ctx context.Context, expiredBefore, idleBefore time.Time) (int, error) {
	res, err := s.db.ExecContext(ctx,
		`DELETE FROM web_sessions WHERE expires_at <= $1 OR last_seen_at <= $2`, expiredBefore, idleBefore)
	if err != nil {
		return 0, err
	}
	n, err := res.RowsAffected()
	return int(n), err
}

// nullTime stores the zero time as NULL.
func nullTime(t time.Time) sql.NullTime { return sql.NullTime{Time: t, Valid: !t.IsZero()} }

// utc converts a nullable timestamp back, NULL being the zero time.
func utc(t sql.NullTime) time.Time {
	if !t.Valid {
		return time.Time{}
	}
	return t.Time.UTC()
}
