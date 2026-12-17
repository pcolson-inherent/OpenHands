package httpaudit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"strings"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// minKeyLen is the shortest accepted signing key, in bytes.
const minKeyLen = 32

// maxCursorLen bounds what the handler reads of a client supplied cursor.
const maxCursorLen = 256

const cursorVersion = "v1."

// cursorCodec signs the pagination cursor of the store so that a cursor is only
// good for the tenant, the account and the filters it was issued for.
//
// Wire form: "v1." + store cursor + "." + base64url(HMAC-SHA256). The store
// cursor is "<microseconds>.<uuid>", which the store would already accept from
// anyone; the signature is what ties it to its owner. The MAC covers a domain
// label, the tenant, the account, a digest of the filters and the store cursor,
// each separated by a NUL byte that none of them can contain.
type cursorCodec struct{ key []byte }

func (c cursorCodec) mac(t tenant.ID, actor access.UserID, filters, inner string) []byte {
	h := hmac.New(sha256.New, c.key)
	for _, part := range []string{"audit-cursor-v1", t.String(), actor.String(), filters, inner} {
		h.Write([]byte(part))
		h.Write([]byte{0})
	}
	return h.Sum(nil)
}

// seal returns the client cursor for the store cursor inner.
func (c cursorCodec) seal(t tenant.ID, actor access.UserID, filters, inner string) string {
	return cursorVersion + inner + "." + base64.RawURLEncoding.EncodeToString(c.mac(t, actor, filters, inner))
}

// open returns the store cursor inside outer, or false when outer was not
// issued by seal for this very tenant, account and filters. The comparison is
// constant time. A false answer never says which part failed.
func (c cursorCodec) open(t tenant.ID, actor access.UserID, filters, outer string) (string, bool) {
	if len(outer) > maxCursorLen || !strings.HasPrefix(outer, cursorVersion) {
		return "", false
	}
	body := strings.TrimPrefix(outer, cursorVersion)
	i := strings.LastIndexByte(body, '.')
	if i <= 0 {
		return "", false
	}
	inner, tag := body[:i], body[i+1:]
	got, err := base64.RawURLEncoding.DecodeString(tag)
	if err != nil || !hmac.Equal(got, c.mac(t, actor, filters, inner)) {
		return "", false
	}
	return inner, true
}
