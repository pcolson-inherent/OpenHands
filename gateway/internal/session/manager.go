package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// tokenLen is the length of a base64url encoded 32 byte random cookie value.
const tokenLen = 43

// Manager owns the gateway sessions. It implements oidc.SessionCreator and
// httpapi.Authenticator.
type Manager struct {
	cfg        Config
	keys       *keys
	origins    map[string]struct{}
	cookieName string
	flows      flowRegistry
}

var (
	_               oidc.SessionCreator   = (*Manager)(nil)
	_               httpapi.Authenticator = (*Manager)(nil)
	errNoSession                          = errors.New("session: no valid session")
	errStoreFailure                       = errors.New("session: store failure")
)

// New validates cfg and returns a Manager.
func New(cfg Config) (*Manager, error) {
	cfg.applyDefaults()
	origins, err := cfg.validate()
	if err != nil {
		return nil, err
	}
	k, err := newKeys(cfg.TokenKey)
	if err != nil {
		return nil, err
	}
	name := "__Host-gateway-session"
	if cfg.AllowInsecureCookies {
		name = "gateway-session"
	}
	return &Manager{cfg: cfg, keys: k, origins: origins, cookieName: name}, nil
}

// Session is what a request learns about its session. It holds no token.
type Session struct {
	// ID is internal and stable across rotations. It is not the cookie value.
	ID         string
	Profile    Profile
	CreatedAt  time.Time
	LastSeenAt time.Time
	ExpiresAt  time.Time
	// CSRFToken is the value mutations must send in X-CSRF-Token.
	CSRFToken string
}

// ---- creation ---------------------------------------------------------------

// CreateSession implements oidc.SessionCreator. It stores a new session, seals
// the provider tokens server side and sets the opaque cookie on w (headers
// only). A session the browser already presented is revoked first, so a login
// never inherits, and a planted cookie never survives, an earlier session.
func (m *Manager) CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, login oidc.Login) error {
	if c, err := r.Cookie(m.cookieName); err == nil && validToken(c.Value) {
		switch old, err := m.cfg.Store.GetByKey(ctx, digest(c.Value)); {
		case err == nil:
			if err := m.revoke(ctx, old.ID, ErrRevoked); err != nil {
				return fmt.Errorf("session: revoke previous session: %w", err)
			}
		case !errors.Is(err, ErrNotFound):
			return fmt.Errorf("session: look up previous session: %w", err)
		}
	}

	id, err := randomHex(16)
	if err != nil {
		return err
	}
	token, err := randomToken()
	if err != nil {
		return err
	}
	sealed, err := m.keys.seal(id, login.Tokens)
	if err != nil {
		return fmt.Errorf("session: seal tokens: %w", err)
	}
	now := m.cfg.Now()
	rec := Record{
		ID: id, Key: digest(token),
		Profile:      profileOf(login.Identity),
		SealedTokens: sealed,
		CreatedAt:    now, RotatedAt: now, LastSeenAt: now,
		ExpiresAt: now.Add(m.cfg.AbsoluteTTL),
	}
	err = m.cfg.Store.Create(ctx, rec)
	if errors.Is(err, ErrFull) {
		// Dead sessions may be what fills the store: recycle them once.
		if perr := m.Purge(ctx); perr != nil {
			return fmt.Errorf("session: purge failed: %w", perr)
		}
		err = m.cfg.Store.Create(ctx, rec)
		if errors.Is(err, ErrFull) {
			return errors.Join(oidc.ErrSessionCapacity, err)
		}
	}
	if err != nil {
		return fmt.Errorf("session: store new session: %w", err)
	}
	m.setCookie(w, token, rec.ExpiresAt.Sub(now))
	return nil
}

func profileOf(id oidc.Identity) Profile {
	return Profile{
		Issuer: id.Issuer, Subject: id.Subject, Email: id.Email, EmailVerified: id.EmailVerified,
		Name: id.Name, PreferredUsername: id.PreferredUsername,
		Groups: slices.Clone(id.Groups), RealmRoles: slices.Clone(id.RealmRoles),
		ProviderSessionID: id.SessionID, AuthTime: id.AuthTime,
	}
}

// ---- validation -------------------------------------------------------------

// dead reports whether the record is past its absolute or idle expiry.
func (m *Manager) dead(rec Record, now time.Time) bool {
	return !now.Before(rec.ExpiresAt) || now.Sub(rec.LastSeenAt) >= m.cfg.IdleTTL
}

// resolve turns a cookie value into a live session record. It returns
// errNoSession for anything that must be refused as unauthenticated and
// errStoreFailure when the store cannot answer: never a record on doubt.
func (m *Manager) resolve(ctx context.Context, token string) (rec Record, viaPrevious bool, err error) {
	if !validToken(token) {
		return Record{}, false, errNoSession
	}
	key := digest(token)
	rec, err = m.cfg.Store.GetByKey(ctx, key)
	if errors.Is(err, ErrNotFound) {
		return Record{}, false, errNoSession
	}
	if err != nil {
		m.cfg.Logger.Error("session: store lookup failed", "error", err)
		return Record{}, false, errStoreFailure
	}
	now := m.cfg.Now()

	if m.dead(rec, now) {
		deleted, err := m.cfg.Store.Expire(ctx, rec.ID, now, now.Add(-m.cfg.IdleTTL))
		if err != nil {
			return Record{}, false, errStoreFailure
		}
		if deleted {
			m.flows.closeSession(rec.ID, ErrExpired)
			return Record{}, false, errNoSession
		}
		// A concurrent touch, rotation or logout changed the snapshot.
		rec, err = m.cfg.Store.GetByKey(ctx, key)
		if errors.Is(err, ErrNotFound) {
			return Record{}, false, errNoSession
		}
		if err != nil || m.dead(rec, now) {
			return Record{}, false, errStoreFailure
		}
	}
	if viaPrevious = rec.Key != key; viaPrevious && !now.Before(rec.PreviousValidUntil) {
		// A rotated cookie value outside its grace: someone kept a copy.
		m.cfg.Logger.Warn("session: replay of a rotated cookie, revoking the session", "session", rec.ID)
		if err := m.revoke(ctx, rec.ID, ErrRevoked); err != nil {
			m.cfg.Logger.Error("session: cannot revoke replayed session", "error", err)
			return Record{}, false, errStoreFailure
		}
		return Record{}, false, errNoSession
	}
	if now.Sub(rec.LastSeenAt) >= m.cfg.TouchInterval {
		if err := m.cfg.Store.Touch(ctx, rec.ID, now); err != nil {
			if errors.Is(err, ErrNotFound) {
				return Record{}, false, errNoSession
			}
			m.cfg.Logger.Error("session: cannot record activity", "error", err)
			return Record{}, false, errStoreFailure
		}
		rec.LastSeenAt = now
	}
	return rec, viaPrevious, nil
}

func (m *Manager) sessionOf(rec Record) *Session {
	return &Session{
		ID: rec.ID, Profile: rec.Profile, CreatedAt: rec.CreatedAt,
		LastSeenAt: rec.LastSeenAt, ExpiresAt: rec.ExpiresAt,
		CSRFToken: m.keys.csrfToken(rec.ID),
	}
}

// rotate replaces the cookie value once it is RotateAfter old. A failure is
// not an authentication failure: the current value stays valid and rotation is
// retried on the next request.
func (m *Manager) rotate(ctx context.Context, w http.ResponseWriter, rec Record, viaPrevious bool, presented string) {
	now := m.cfg.Now()
	if !viaPrevious && now.Sub(rec.RotatedAt) < m.cfg.RotateAfter {
		return
	}
	token := m.keys.successor(rec.ID, presented)
	if viaPrevious {
		if now.Before(rec.PreviousValidUntil) && digest(token) == rec.Key {
			m.setCookie(w, token, rec.ExpiresAt.Sub(now))
		}
		return
	}
	switch err := m.cfg.Store.Rotate(ctx, rec.ID, rec.Key, digest(token), now.Add(m.cfg.RotationGrace), now); {
	case err == nil:
		m.setCookie(w, token, rec.ExpiresAt.Sub(now))
	case errors.Is(err, ErrStaleKey):
		// A concurrent request rotated first and sets the cookie.
	default:
		m.cfg.Logger.Error("session: cannot rotate", "error", err)
	}
}

// ---- revocation -------------------------------------------------------------

// revoke deletes a session and closes its flows on this replica. The flows are
// closed even when the store fails: refusing is always the safe side.
func (m *Manager) revoke(ctx context.Context, id string, cause error) error {
	err := m.cfg.Store.Revoke(ctx, id)
	m.flows.closeSession(id, cause)
	return err
}

// RevokeSubject ends every session of an identity (administrative revocation,
// provider back-channel logout, change of tenant membership) and closes their
// flows on this replica. Other replicas close theirs at their next Sweep.
func (m *Manager) RevokeSubject(ctx context.Context, issuer, subject string) error {
	ids, err := m.cfg.Store.RevokeSubject(ctx, issuer, subject)
	for _, id := range ids {
		m.flows.closeSession(id, ErrRevoked)
	}
	return err
}

// Tokens returns the provider tokens of a live session. They are meant for
// server side use only (provider logout, token refresh, delegation) and must
// never be copied to the browser, to logs or to the agent runtime.
func (m *Manager) Tokens(ctx context.Context, sessionID string) (oidc.TokenSet, error) {
	rec, err := m.cfg.Store.GetByID(ctx, sessionID)
	if err != nil {
		return oidc.TokenSet{}, err
	}
	if m.dead(rec, m.cfg.Now()) {
		return oidc.TokenSet{}, ErrExpired
	}
	return m.keys.open(rec.ID, rec.SealedTokens)
}

// ---- helpers ----------------------------------------------------------------

func (m *Manager) setCookie(w http.ResponseWriter, value string, ttl time.Duration) {
	maxAge := int(ttl / time.Second)
	if maxAge < 1 {
		maxAge = 1
	}
	http.SetCookie(w, m.cookie(value, maxAge))
}

func (m *Manager) clearCookie(w http.ResponseWriter) {
	http.SetCookie(w, m.cookie("", -1))
}

// cookie is Secure, HttpOnly and SameSite=Lax with Path=/ and no Domain (the
// __Host- prefix enforces all three). Lax, not Strict: the first navigation
// after the provider redirect is cross-site and must already carry the session.
// Mutations are protected by the CSRF token and the Origin check instead.
func (m *Manager) cookie(value string, maxAge int) *http.Cookie {
	return &http.Cookie{
		Name: m.cookieName, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: !m.cfg.AllowInsecureCookies, SameSite: http.SameSiteLaxMode,
	}
}

func validToken(s string) bool {
	if len(s) != tokenLen {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return false
		}
	}
	return true
}

// digest is what the store sees of a cookie value.
func digest(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

func randomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: crypto/rand: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("session: crypto/rand: %w", err)
	}
	return hex.EncodeToString(b), nil
}
