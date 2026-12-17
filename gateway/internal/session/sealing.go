package session

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// keys derives independent sub keys from TokenKey, one per purpose, so that a
// value valid for one purpose can never be replayed for another.
type keys struct {
	aead     cipher.AEAD
	csrf     []byte
	rotation []byte
}

func derive(master []byte, purpose string) []byte {
	m := hmac.New(sha256.New, master)
	m.Write([]byte("openhands-gateway/session/" + purpose))
	return m.Sum(nil)
}

func newKeys(master []byte) (*keys, error) {
	block, err := aes.NewCipher(derive(master, "seal/v1"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &keys{aead: aead, csrf: derive(master, "csrf/v1"), rotation: derive(master, "rotation/v1")}, nil
}

// A replica can reissue a lost rotation response only with the original
// cookie. The database contains only digests of both values.
func (k *keys) successor(id, presented string) string {
	mac := hmac.New(sha256.New, k.rotation)
	mac.Write([]byte(id + "\x00" + presented))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

// seal encrypts the tokens. The session id is authenticated as additional
// data, so a sealed blob copied into another session's row cannot be opened.
func (k *keys) seal(sessionID string, ts oidc.TokenSet) ([]byte, error) {
	plain, err := json.Marshal(ts)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, k.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return k.aead.Seal(nonce, nonce, plain, []byte(sessionID)), nil
}

func (k *keys) open(sessionID string, sealed []byte) (oidc.TokenSet, error) {
	n := k.aead.NonceSize()
	if len(sealed) < n {
		return oidc.TokenSet{}, errors.New("session: sealed tokens are truncated")
	}
	plain, err := k.aead.Open(nil, sealed[:n], sealed[n:], []byte(sessionID))
	if err != nil {
		return oidc.TokenSet{}, errors.New("session: sealed tokens cannot be opened")
	}
	var ts oidc.TokenSet
	if err := json.Unmarshal(plain, &ts); err != nil {
		return oidc.TokenSet{}, errors.New("session: sealed tokens are malformed")
	}
	return ts, nil
}

// csrfToken is stable for the life of the session, rotation included, and
// cannot be computed without TokenKey.
func (k *keys) csrfToken(sessionID string) string {
	m := hmac.New(sha256.New, k.csrf)
	m.Write([]byte(sessionID))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}
