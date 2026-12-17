package pgstore

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// sealVersion is the first byte of a sealed transaction, so that the format can
// evolve without ambiguity.
const sealVersion = 1

// minKeyLen is the minimum length of TransactionOptions.Key.
const minKeyLen = 32

// sealer encrypts the secrets of a login transaction before they reach the
// database. The sub key is derived with HMAC-SHA256 from the master key and a
// purpose label, so the same secret can safely be given to the session manager
// (as TokenKey) and here: the derived keys are unrelated.
type sealer struct{ aead cipher.AEAD }

func newSealer(master []byte) (*sealer, error) {
	if len(master) < minKeyLen {
		return nil, fmt.Errorf("pgstore: Key must be at least %d bytes", minKeyLen)
	}
	m := hmac.New(sha256.New, master)
	m.Write([]byte("openhands-gateway/pgstore/oidc-transaction/seal/v1"))
	block, err := aes.NewCipher(m.Sum(nil))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &sealer{aead: aead}, nil
}

// payload is what gets sealed: everything of a Transaction except its expiry,
// which the database needs in clear to purge.
type payload struct {
	Nonce        string `json:"n"`
	CodeVerifier string `json:"v"`
	ReturnTo     string `json:"r"`
	BindingHash  []byte `json:"b"`
}

// seal returns version || nonce || ciphertext||tag. The row key is
// authenticated as additional data: a blob copied into another row, or into
// another table of the gateway, cannot be opened.
func (s *sealer) seal(key string, tx oidc.Transaction) ([]byte, error) {
	plain, err := json.Marshal(payload{
		Nonce: tx.Nonce, CodeVerifier: tx.CodeVerifier, ReturnTo: tx.ReturnTo, BindingHash: tx.BindingHash[:],
	})
	if err != nil {
		return nil, err
	}
	out := make([]byte, 1, 1+s.aead.NonceSize()+len(plain)+s.aead.Overhead())
	out[0] = sealVersion
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("pgstore: crypto/rand: %w", err)
	}
	out = append(out, nonce...)
	return s.aead.Seal(out, nonce, plain, aad(key)), nil
}

var errCannotOpen = errors.New("pgstore: sealed login transaction cannot be opened")

func (s *sealer) open(key string, sealed []byte, expires time.Time) (oidc.Transaction, error) {
	n := s.aead.NonceSize()
	if len(sealed) < 1+n+s.aead.Overhead() || sealed[0] != sealVersion {
		return oidc.Transaction{}, errCannotOpen
	}
	plain, err := s.aead.Open(nil, sealed[1:1+n], sealed[1+n:], aad(key))
	if err != nil {
		return oidc.Transaction{}, errCannotOpen
	}
	var p payload
	if err := json.Unmarshal(plain, &p); err != nil || len(p.BindingHash) != sha256.Size {
		return oidc.Transaction{}, errCannotOpen
	}
	tx := oidc.Transaction{Nonce: p.Nonce, CodeVerifier: p.CodeVerifier, ReturnTo: p.ReturnTo, ExpiresAt: expires}
	copy(tx.BindingHash[:], p.BindingHash)
	return tx, nil
}

func aad(key string) []byte { return []byte("oidc_login_transactions\x00" + key) }
