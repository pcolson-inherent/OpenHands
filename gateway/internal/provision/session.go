package provision

import (
	"context"
	"errors"
	"net/http"

	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

type resultKey struct{}

// ResultFromContext returns the provisioning Result that NewSessionCreator
// attached to the context it passes to the downstream SessionCreator. The
// downstream session layer (#6) uses it to bind the session to the account and
// its tenants. ok is false for any other context.
func ResultFromContext(ctx context.Context) (Result, bool) {
	r, ok := ctx.Value(resultKey{}).(Result)
	return r, ok
}

type sessionCreator struct {
	p    *Provisioner
	next oidc.SessionCreator
}

// NewSessionCreator wraps next, the session layer (#6), so that no session is
// created before the account and its tenants exist. For each verified login it
// provisions the account keyed by (issuer, subject), then delegates to next
// with the Result in the context (see ResultFromContext).
//
// Any provisioning error is returned as is and next is not called: the OIDC
// callback then refuses the login, so there is never a session without a
// provisioned account and never a degraded mode. The error text is static (see
// ErrInvalidIdentity and ErrUnavailable). The email, name and other claims of
// oidc.Login are ignored: only Issuer, Subject and Groups are read, and the
// tokens are never touched.
//
// If next fails after provisioning, the account is kept: provisioning is
// idempotent, so the next login returns the same ids.
func NewSessionCreator(p *Provisioner, next oidc.SessionCreator) (oidc.SessionCreator, error) {
	if p == nil {
		return nil, errors.New("provision: nil provisioner")
	}
	if next == nil {
		return nil, errors.New("provision: nil session creator")
	}
	return &sessionCreator{p: p, next: next}, nil
}

// CreateSession implements oidc.SessionCreator.
func (s *sessionCreator) CreateSession(ctx context.Context, w http.ResponseWriter, r *http.Request, login oidc.Login) error {
	res, err := s.p.Provision(ctx, Identity{
		Issuer:  login.Identity.Issuer,
		Subject: login.Identity.Subject,
		Groups:  login.Identity.Groups,
	})
	if err != nil {
		return err
	}
	return s.next.CreateSession(context.WithValue(ctx, resultKey{}, res), w, r, login)
}
