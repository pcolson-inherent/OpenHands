package tenantscope

import (
	"context"
	"errors"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// KagentSource tells what kagent grants an account in a tenant (the ceiling of
// package access). The gateway module implements it with its kagent client; this
// package never reaches kagent itself.
//
// An error, and the zero access.Kagent, both mean kagent is unavailable: the
// request is refused as httpapi.ErrUnavailable. It is called with the request
// transaction open, only once the gateway's own rules allow the action.
type KagentSource interface {
	Grant(ctx context.Context, id httpapi.Identity, t tenant.ID) (access.Kagent, error)
}

// KagentSourceFunc adapts a function to KagentSource.
type KagentSourceFunc func(ctx context.Context, id httpapi.Identity, t tenant.ID) (access.Kagent, error)

// Grant implements KagentSource.
func (f KagentSourceFunc) Grant(ctx context.Context, id httpapi.Identity, t tenant.ID) (access.Kagent, error) {
	return f(ctx, id, t)
}

// Catalog returns the httpapi.Catalog for the agents route. Every call decides
// access.ActionAgentList for the account in the tenant of the path, with the
// full rules (policy, membership, archive, role, kagent ceiling), then calls
// inner inside the same request scope, under the archive lock.
//
// It exists because httpapi.Authorizer is asked for tenant.view, which an
// archived group still allows (an archived group stays readable). Agents are
// not a view of the tenant: an archived group offers none. Wire the Scoper as
// the Authorizer and this catalog as the Catalog and the route refuses an
// archived group even though the authorizer let it through.
//
// Refusals are httpapi.ErrForbidden, failures httpapi.ErrUnavailable (see
// Refusal). Whatever inner returns is returned unchanged.
func (s *Scoper) Catalog(inner httpapi.Catalog, kagent KagentSource) (httpapi.Catalog, error) {
	if inner == nil {
		return nil, errors.New("tenantscope: nil catalog")
	}
	if kagent == nil {
		return nil, errors.New("tenantscope: nil kagent source")
	}
	return &scopedCatalog{scoper: s, inner: inner, kagent: kagent}, nil
}

type scopedCatalog struct {
	scoper *Scoper
	inner  httpapi.Catalog
	kagent KagentSource
}

func (c *scopedCatalog) ListAgents(ctx context.Context, id httpapi.Identity, t tenant.ID) ([]httpapi.Agent, error) {
	var agents []httpapi.Agent
	err := c.scoper.Run(ctx, Request{
		Identity: id,
		Tenant:   t,
		Action:   access.ActionAgentList,
		KagentLookup: func(ctx context.Context) (access.Kagent, error) {
			return c.kagent.Grant(ctx, id, t)
		},
	}, func(ctx context.Context, _ *Scope) (err error) {
		agents, err = c.inner.ListAgents(ctx, id, t)
		return err
	})
	if err != nil {
		return nil, err
	}
	return agents, nil
}
