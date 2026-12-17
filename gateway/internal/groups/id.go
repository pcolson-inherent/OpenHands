package groups

import (
	"crypto/rand"
	"encoding/hex"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// newUUID generates a random RFC 4122 version 4 UUID in canonical lowercase
// form, which is the stable identifier stored for a group.
func newUUID() (tenant.ID, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return tenant.ID{}, err
	}
	b[6] = (b[6] & 0x0f) | 0x40 // version 4
	b[8] = (b[8] & 0x3f) | 0x80 // RFC 4122 variant
	h := hex.EncodeToString(b[:])
	raw := h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
	return tenant.Parse(raw)
}
