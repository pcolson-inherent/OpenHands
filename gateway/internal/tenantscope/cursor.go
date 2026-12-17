package tenantscope

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
)

const (
	minKeyLen    = 32
	maxPosition  = 1024
	cursorDomain = "tenantscope.cursor.v1"
)

// Cursor errors.
var (
	// ErrInvalidCursor reports a cursor that was not issued for this tenant and
	// this account, was altered, or is malformed. The cause is never detailed.
	ErrInvalidCursor = errors.New("tenantscope: invalid cursor")
	// ErrPositionTooLong reports a position that EncodeCursor refuses to sign.
	ErrPositionTooLong = errors.New("tenantscope: cursor position too long")
)

func (s *Scope) mac(position string) []byte {
	h := hmac.New(sha256.New, s.key)
	for _, part := range []string{cursorDomain, s.tenant.String(), s.actor.String(), position} {
		// Length-prefix each part so that no two tuples sign the same bytes.
		h.Write([]byte{byte(len(part) >> 8), byte(len(part))})
		h.Write([]byte(part))
	}
	return h.Sum(nil)
}

// EncodeCursor returns an opaque cursor for position, which is whatever the
// caller's keyset needs to resume (for instance the id of the last row). The
// cursor is bound to this scope's tenant and account by a signature, so it
// proves nothing and opens nothing elsewhere. The position is still re-filtered
// by tenant in SQL when it is used.
func (s *Scope) EncodeCursor(position string) (string, error) {
	if s.closed.Load() {
		return "", ErrScopeClosed
	}
	if position == "" {
		return "", ErrInvalidCursor
	}
	if len(position) > maxPosition {
		return "", ErrPositionTooLong
	}
	return base64.RawURLEncoding.EncodeToString(append(s.mac(position), position...)), nil
}

// DecodeCursor returns the position of a cursor issued by EncodeCursor for this
// tenant and this account, and ErrInvalidCursor for anything else.
func (s *Scope) DecodeCursor(token string) (string, error) {
	if s.closed.Load() {
		return "", ErrScopeClosed
	}
	raw, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(raw) <= sha256.Size || len(raw) > sha256.Size+maxPosition {
		return "", ErrInvalidCursor
	}
	position := string(raw[sha256.Size:])
	if !hmac.Equal(raw[:sha256.Size], s.mac(position)) {
		return "", ErrInvalidCursor
	}
	return position, nil
}
