package session

import (
	"context"
	"errors"
	"time"
)

// Sentinel outcomes a Store reports. Any other error is a storage failure: the
// manager treats it as "unavailable" and never as "authenticated".
var (
	// ErrNotFound is returned for an unknown, revoked or purged session.
	ErrNotFound = errors.New("session: not found")
	// ErrConflict is returned by Create when the id or the key already exist.
	ErrConflict = errors.New("session: already exists")
	// ErrFull is returned by Create when the store refuses new sessions.
	ErrFull = errors.New("session: store is full")
	// ErrStaleKey is returned by Rotate when the current key is no longer the
	// expected one: another request rotated first.
	ErrStaleKey = errors.New("session: key already rotated")
)

// Profile is the part of the verified ID token the gateway keeps for the
// lifetime of a session. It holds no token. It deliberately drops the raw
// claims map of oidc.Identity: nothing downstream may depend on provider
// specific claims that were not mapped here.
type Profile struct {
	Issuer            string
	Subject           string
	Email             string
	EmailVerified     bool
	Name              string
	PreferredUsername string
	Groups            []string
	RealmRoles        []string
	// ProviderSessionID is the provider "sid", for back-channel logout.
	ProviderSessionID string
	AuthTime          time.Time
}

// Record is the server side state of one session. A Store persists it as is.
//
// Two identifiers exist on purpose. ID is internal and stable for the whole
// life of the session (rotation keeps it): it indexes flows and revocation and
// is never sent to the browser. Key is the SHA-256 digest of the opaque value
// currently held in the browser's cookie: the cookie value itself is never
// stored, so a database leak does not yield usable cookies.
type Record struct {
	ID  string
	Key string

	// PreviousKey is the digest of the cookie value replaced by the last
	// rotation. It stays acceptable until PreviousValidUntil so that requests
	// already in flight carrying the old cookie are not refused; presenting it
	// later is treated as a replay and revokes the session.
	PreviousKey        string
	PreviousValidUntil time.Time

	Profile Profile
	// SealedTokens is the AES-GCM sealed oidc.TokenSet. The store never sees
	// access, refresh or ID tokens in clear.
	SealedTokens []byte

	CreatedAt time.Time
	// RotatedAt is when Key was issued.
	RotatedAt time.Time
	// LastSeenAt is the last recorded activity (see Config.TouchInterval).
	LastSeenAt time.Time
	// ExpiresAt is the absolute expiry: it never moves.
	ExpiresAt time.Time
}

// Store persists sessions. The manager owns every policy decision (expiry,
// rotation, replay); a Store is storage only and must be safe for concurrent
// use, including across gateway replicas for a shared implementation.
//
// Atomicity requirements, to be honoured by a SQL implementation (#4):
//
//   - Create fails with ErrConflict when ID or Key already exist (unique
//     indexes on both, and on PreviousKey lookups).
//   - GetByKey matches Key or PreviousKey.
//   - Rotate is a compare-and-swap on Key: of several concurrent callers with
//     the same oldKey, exactly one succeeds and the others get ErrStaleKey.
//   - Revoke and RevokeSubject delete the session for good, previous keys
//     included. Revoke is idempotent.
type Store interface {
	Create(ctx context.Context, rec Record) error
	// GetByKey returns the session whose Key or PreviousKey is key.
	GetByKey(ctx context.Context, key string) (Record, error)
	GetByID(ctx context.Context, id string) (Record, error)
	// Touch moves LastSeenAt forward to at; it never moves it backwards.
	Touch(ctx context.Context, id string, at time.Time) error
	// Rotate replaces Key=oldKey by newKey, keeps oldKey as PreviousKey until
	// graceUntil and sets RotatedAt to at.
	Rotate(ctx context.Context, id, oldKey, newKey string, graceUntil, at time.Time) error
	// Expire atomically deletes only if absolute or idle expiry still holds.
	// It returns true only for a deleted row.
	Expire(ctx context.Context, id string, now, idleBefore time.Time) (bool, error)
	// Revoke deletes one session. Unknown ids are not an error.
	Revoke(ctx context.Context, id string) error
	// RevokeSubject deletes every session of an identity and returns their ids.
	RevokeSubject(ctx context.Context, issuer, subject string) ([]string, error)
	// Purge deletes sessions whose ExpiresAt is not after expiredBefore or whose
	// LastSeenAt is not after idleBefore, and returns how many it deleted.
	Purge(ctx context.Context, expiredBefore, idleBefore time.Time) (int, error)
}
