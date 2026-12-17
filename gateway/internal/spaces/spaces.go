package spaces

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/groups"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Pattern is the only path the Handler serves. The router mounts it on this
// exact pattern.
const Pattern = "/v1/tenants"

// Config holds everything a Handler needs. GroupCreators is optional and defaults to deny.
type Config struct {
	// Authenticator establishes the identity from server-verified material.
	Authenticator httpapi.Authenticator
	// DB is the pool of the gateway role, which only needs SELECT on users'
	// external references, tenants and memberships. The caller owns its lifetime.
	DB *sql.DB
	// Policy is provision.ParsePolicy of the deployment setting.
	Policy provision.Policy
	// GroupSync, when true and Policy exposes groups (groups or both), reads
	// the effective_memberships view of migration 0011 (manual and active
	// synchronized grants) instead of memberships alone. The personal policy
	// keeps the manual statement of migration 0001.
	GroupSync     bool
	GroupCreators groups.CreationAuthorizer
}

// Handler serves GET and HEAD on Pattern. It keeps no state between requests
// and is safe for concurrent use.
type Handler struct {
	creators groups.CreationAuthorizer
	auth     httpapi.Authenticator
	db       *sql.DB
	query    string
	args     func(id httpapi.Identity) []any
}

var _ http.Handler = (*Handler)(nil)

// New validates cfg. A missing dependency or an unknown policy is an error and
// no handler: nothing falls back to a looser behaviour.
func New(cfg Config) (*Handler, error) {
	if cfg.Authenticator == nil {
		return nil, errors.New("spaces: authenticator is required")
	}
	if cfg.DB == nil {
		return nil, errors.New("spaces: nil database")
	}
	if _, err := provision.ParsePolicy(string(cfg.Policy)); err != nil {
		return nil, err
	}
	h := &Handler{auth: cfg.Authenticator, db: cfg.DB}
	switch cfg.Policy {
	case provision.PolicyPersonal:
		h.query = listPersonalSpaces
		h.args = func(id httpapi.Identity) []any { return []any{id.Issuer, id.Subject} }
	default: // groups, or both: ParsePolicy accepted nothing else.
		h.creators = cfg.GroupCreators
		personal := cfg.Policy == provision.PolicyBoth
		h.query = listSpaces
		if cfg.GroupSync {
			h.query = listSpacesEffective
		}
		h.args = func(id httpapi.Identity) []any { return []any{id.Issuer, id.Subject, personal} }
	}
	return h, nil
}

// Space is one entry of the answer.
type Space struct {
	ID   string `json:"id"`
	Kind string `json:"kind"`
	// Name is the group name, and null for a personal space: the client
	// localizes that label.
	Name *string `json:"name"`
	Role string  `json:"role"`
}

// listSpaces reads, in one statement, the account of the identity and every
// tenant it belongs to, for a policy that exposes groups (groups or both). It
// needs migration 0002 (tenants.name, tenants.archived_at): the gateway checks
// those columns at startup for these policies. $3 says whether personal spaces
// are exposed. The name of a personal tenant and of an archived tenant is never
// selected. Archived tenants are excluded here, not after the fact.
const listSpaces = `
SELECT r.user_id::text, t.id::text, t.kind, COALESCE(t.personal_owner_user_id::text, ''),
       CASE WHEN t.kind = 'group' THEN t.name END, m.role
FROM external_references r
JOIN memberships m ON m.user_id = r.user_id
JOIN tenants t ON t.id = m.tenant_id
WHERE r.issuer = $1 AND r.subject = $2
  AND t.archived_at IS NULL
  AND (t.kind = 'group' OR (t.kind = 'personal' AND $3::boolean))`

// listSpacesEffective is listSpaces for a deployment that enables group
// synchronization. The effective_memberships view of migration 0011 combines
// manual memberships with active synchronized grants, keeps the strongest role
// and ignores expired rows. It exposes only (tenant_id, user_id, role), so the
// archived and name rules remain those of tenants.
const listSpacesEffective = `
SELECT r.user_id::text, t.id::text, t.kind, COALESCE(t.personal_owner_user_id::text, ''),
       CASE WHEN t.kind = 'group' THEN t.name END, m.role
FROM external_references r
JOIN effective_memberships m ON m.user_id = r.user_id
JOIN tenants t ON t.id = m.tenant_id
WHERE r.issuer = $1 AND r.subject = $2
  AND t.archived_at IS NULL
  AND (t.kind = 'group' OR (t.kind = 'personal' AND $3::boolean))`

// listPersonalSpaces is the statement of the personal policy. A deployment that
// only exposes personal spaces may run on migration 0001 alone, so it reads
// neither tenants.name nor tenants.archived_at. Neither is needed: the label of
// a personal space is the client's, and 0002 forbids archiving a personal
// tenant (tenants_personal_not_archived_check).
const listPersonalSpaces = `
SELECT r.user_id::text, t.id::text, t.kind, COALESCE(t.personal_owner_user_id::text, ''),
       NULL::text, m.role
FROM external_references r
JOIN memberships m ON m.user_id = r.user_id
JOIN tenants t ON t.id = m.tenant_id
WHERE r.issuer = $1 AND r.subject = $2
  AND t.kind = 'personal'`

// ServeHTTP implements http.Handler. Order: path, method, authentication, then
// the database.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	hd := w.Header()
	hd.Set("Cache-Control", "no-store")
	hd.Set("X-Content-Type-Options", "nosniff")

	if r.URL.Path != Pattern {
		writeProblem(w, http.StatusNotFound, "not_found")
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		hd.Set("Allow", "GET, HEAD")
		writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	id, err := h.auth.Authenticate(r)
	switch {
	case errors.Is(err, httpapi.ErrUnauthenticated):
		unauthenticated(w)
		return
	case err != nil:
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	case !validKey(id.Issuer) || !validKey(id.Subject):
		// The server produced an identity that cannot key an account.
		unauthenticated(w)
		return
	}

	list, err := h.list(r.Context(), id)
	if err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	canCreate := h.creators != nil && h.creators.AuthorizeGroupCreation(r.Context(), groups.Identity{Issuer: id.Issuer, Subject: id.Subject}) == nil
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(struct {
		Tenants   []Space `json:"tenants"`
		CanCreate bool    `json:"can_create_group,omitempty"`
	}{list, canCreate}); err != nil {
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	hd.Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(buf.Bytes())
	}
}

func unauthenticated(w http.ResponseWriter) {
	w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
	writeProblem(w, http.StatusUnauthorized, "unauthenticated")
}

// list returns the sorted spaces of id, never nil.
func (h *Handler) list(ctx context.Context, id httpapi.Identity) ([]Space, error) {
	rows, err := h.db.QueryContext(ctx, h.query, h.args(id)...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Space{}
	for rows.Next() {
		var user, tid, kind, owner, role string
		var name sql.NullString
		if err := rows.Scan(&user, &tid, &kind, &owner, &name, &role); err != nil {
			return nil, err
		}
		s, allowed, err := admit(user, tid, kind, owner, name, role)
		if err != nil {
			return nil, err
		}
		if allowed {
			out = append(out, s)
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	sortSpaces(out)
	return out, nil
}

// admit turns one stored row into an entry, after access.Decide agreed that the
// account may view the tenant. It fails on a value it cannot interpret.
func admit(user, tid, kind, owner string, name sql.NullString, role string) (Space, bool, error) {
	actor, err := access.ParseUserID(user)
	if err != nil {
		return Space{}, false, err
	}
	id, err := tenant.Parse(tid)
	if err != nil {
		return Space{}, false, err
	}
	rec := access.Tenant{ID: id, Kind: access.TenantKind(kind)}
	if owner != "" {
		if rec.PersonalOwner, err = access.ParseUserID(owner); err != nil {
			return Space{}, false, err
		}
	}
	d := access.Decide(access.Request{
		Actor:           actor,
		Action:          access.ActionTenantView,
		Tenant:          rec,
		RequestedTenant: id,
		Membership:      &access.Membership{TenantID: id, UserID: actor, Role: access.Role(role)},
	})
	if !d.Allowed {
		return Space{}, false, nil
	}

	s := Space{ID: id.String(), Kind: kind, Role: role}
	if rec.Kind == access.KindGroup {
		if !name.Valid {
			return Space{}, false, fmt.Errorf("spaces: group %s has no name", id)
		}
		s.Name = &name.String
	}
	return s, true, nil
}

// sortSpaces orders personal spaces first, then groups by name ignoring case,
// then by exact name, then by id, so equal data always yields equal bytes.
func sortSpaces(s []Space) {
	slices.SortFunc(s, func(a, b Space) int {
		if c := cmp.Compare(kindRank(a.Kind), kindRank(b.Kind)); c != 0 {
			return c
		}
		an, bn := nameOf(a), nameOf(b)
		return cmp.Or(
			cmp.Compare(strings.ToLower(an), strings.ToLower(bn)),
			cmp.Compare(an, bn),
			cmp.Compare(a.ID, b.ID),
		)
	})
}

func kindRank(kind string) int {
	if kind == string(access.KindPersonal) {
		return 0
	}
	return 1
}

func nameOf(s Space) string {
	if s.Name == nil {
		return ""
	}
	return *s.Name
}

// validKey rejects an identity part that cannot be a stored key, before it
// reaches the database. It does not trim or rewrite: keys compare byte for byte.
func validKey(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	return !strings.ContainsRune(s, 0)
}

var problemTitles = map[string]string{
	"unauthenticated":    "Authentication required",
	"unavailable":        "Service unavailable",
	"not_found":          "Not found",
	"method_not_allowed": "Method not allowed",
}

// writeProblem writes the same RFC 9457 body as package httpapi. The request id
// is the one the router already set, or a fresh one when served on its own.
func writeProblem(w http.ResponseWriter, status int, code string) {
	rid := w.Header().Get("X-Request-Id")
	if rid == "" {
		b := make([]byte, 16)
		_, _ = rand.Read(b)
		rid = hex.EncodeToString(b)
		w.Header().Set("X-Request-Id", rid)
	}
	body, _ := json.Marshal(httpapi.Problem{Code: code, Title: problemTitles[code], Status: status, RequestID: rid})
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}
