package memberships

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"mime"
	"net/http"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// ErrUnauthenticated is returned by Authenticator when the request carries no
// valid server-side session. Any other error from it is a 503.
var ErrUnauthenticated = errors.New("memberships: unauthenticated")

// Authenticator establishes the acting account from server-verified material,
// typically the server-side session created at login (#6), which is bound to
// the account provisioned by #7. It must never read an identity from a
// request header, query parameter or body.
type Authenticator interface {
	Authenticate(r *http.Request) (access.UserID, error)
}

// maxBody bounds a request body: the largest valid one is a few dozen bytes.
const maxBody = 1 << 10

// NewHandler returns the membership routes. It is not mounted by this package:
// the caller mounts it, and the routes are not part of api/openapi.json yet.
//
//	GET    /v1/tenants/{tenant_id}/members                                 200 {tenant_id,members:[{user_id,role,manual_role,synced_role,sources,current}]}
//	POST   /v1/tenants/{tenant_id}/members            {"user_id","role"}  201 {tenant_id,user_id,role}
//	PATCH  /v1/tenants/{tenant_id}/members/{user_id}  {"role"}            200 {tenant_id,user_id,role}
//	DELETE /v1/tenants/{tenant_id}/members/{user_id}                      204
//	POST   /v1/tenants/{tenant_id}/leave                                  204
//	POST   /v1/tenants/{tenant_id}/ownership-transfer {"user_id"}         200 {tenant_id,owner_user_id,former_owner_role}
//
// Evaluation order: authentication (401, 503), path syntax (400), body (400,
// 413, 415), then the Service (403, 404, 409, 503). The acting account and the
// tenant come from the session and the path only; bodies are decoded strictly
// and unknown fields, such as an "actor" or a "tenant_id", are a 400.
//
// Errors are RFC 9457 application/problem+json with a closed code set. Every
// refusal of access.Decide is the same 403 "forbidden": the reason code goes to
// the log only, so an outsider cannot tell a missing tenant from a tenant they
// are not in. Any unclassified failure is a 503.
func NewHandler(svc *Service, auth Authenticator, log *slog.Logger) (http.Handler, error) {
	if svc == nil {
		return nil, errors.New("memberships: nil service")
	}
	if auth == nil {
		return nil, errors.New("memberships: nil authenticator")
	}
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	h := &handler{svc: svc, auth: auth, log: log, mux: http.NewServeMux()}
	for _, r := range routes {
		h.mux.HandleFunc(r.pattern, h.route(r.steps(h)))
	}
	h.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { h.problem(w, nil, http.StatusNotFound, "not_found") })
	return h, nil
}

// routes are the served patterns with the step each method runs. Patterns
// exposes them to the caller that mounts the handler.
var routes = []struct {
	pattern string
	steps   func(h *handler) map[string]step
}{
	{"/v1/tenants/{tenant_id}/members", func(h *handler) map[string]step {
		return map[string]step{http.MethodGet: h.list, http.MethodPost: h.add}
	}},
	{"/v1/tenants/{tenant_id}/members/{user_id}", func(h *handler) map[string]step {
		return map[string]step{http.MethodPatch: h.changeRole, http.MethodDelete: h.remove}
	}},
	{"/v1/tenants/{tenant_id}/leave", func(h *handler) map[string]step {
		return map[string]step{http.MethodPost: h.leave}
	}},
	{"/v1/tenants/{tenant_id}/ownership-transfer", func(h *handler) map[string]step {
		return map[string]step{http.MethodPost: h.transfer}
	}},
}

type handler struct {
	svc  *Service
	auth Authenticator
	log  *slog.Logger
	mux  *http.ServeMux
}

// call is what a route handler receives once the caller is authenticated and
// the tenant path segment is valid.
type call struct {
	actor  access.UserID
	tenant tenant.ID
	r      *http.Request
}

// step performs one route and returns the HTTP status and JSON body to write,
// or an error to map.
type step func(c call) (status int, body any, err error)

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	requestID := hex.EncodeToString(id)
	w.Header().Set("X-Request-Id", requestID)
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	// The id issued here, never a client header, correlates the response, the
	// log line and the journal entries of this request.
	h.mux.ServeHTTP(w, r.WithContext(WithCorrelation(r.Context(), requestID)))
}

func (h *handler) route(methods map[string]step) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		st, ok := methods[r.Method]
		if !ok {
			allow := ""
			for _, m := range []string{http.MethodGet, http.MethodPatch, http.MethodPost, http.MethodDelete} {
				if _, ok := methods[m]; ok {
					if allow != "" {
						allow += ", "
					}
					allow += m
				}
			}
			w.Header().Set("Allow", allow)
			h.problem(w, r, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}

		actor, err := h.auth.Authenticate(r)
		switch {
		case errors.Is(err, ErrUnauthenticated):
			w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
			h.problem(w, r, http.StatusUnauthorized, "unauthenticated")
			return
		case err != nil:
			h.problem(w, r, http.StatusServiceUnavailable, "unavailable")
			return
		}

		tid, err := tenant.Parse(r.PathValue("tenant_id"))
		if err != nil {
			h.problem(w, r, http.StatusBadRequest, "invalid_tenant")
			return
		}

		status, body, err := st(call{actor: actor, tenant: tid, r: r})
		if err != nil {
			h.fail(w, r, err)
			return
		}
		h.log.LogAttrs(r.Context(), slog.LevelInfo, "membership",
			slog.String("route", r.Method+" "+r.Pattern), slog.Int("status", status),
			slog.String("request_id", w.Header().Get("X-Request-Id")))
		if body == nil {
			w.WriteHeader(status)
			return
		}
		h.json(w, r, status, body)
	}
}

// errBadRequest carries the problem code of a request that cannot be read.
type errBadRequest struct {
	status int
	code   string
}

func (e *errBadRequest) Error() string { return "memberships: " + e.code }

type memberBody struct {
	TenantID string `json:"tenant_id"`
	UserID   string `json:"user_id"`
	Role     string `json:"role"`
}

func memberResponse(m Member) memberBody {
	return memberBody{TenantID: m.TenantID.String(), UserID: m.UserID.String(), Role: string(m.Role)}
}

// memberInfoBody is one entry of the list: the opaque account id, the effective
// role, the role of each source (null when it does not apply) and whether the
// entry is the caller. Nothing else about the account is exposed.
type memberInfoBody struct {
	UserID     string   `json:"user_id"`
	Role       string   `json:"role"`
	ManualRole *string  `json:"manual_role"`
	SyncedRole *string  `json:"synced_role"`
	Sources    []Source `json:"sources"`
	Current    bool     `json:"current"`
}

func roleOrNil(r access.Role) *string {
	if r == "" {
		return nil
	}
	s := string(r)
	return &s
}

func (h *handler) list(c call) (int, any, error) {
	ms, err := h.svc.List(c.r.Context(), c.actor, c.tenant)
	if err != nil {
		return 0, nil, err
	}
	members := make([]memberInfoBody, 0, len(ms))
	for _, m := range ms {
		members = append(members, memberInfoBody{
			UserID: m.UserID.String(), Role: string(m.Role),
			ManualRole: roleOrNil(m.ManualRole), SyncedRole: roleOrNil(m.SyncedRole),
			Sources: m.Sources(), Current: m.Current,
		})
	}
	return http.StatusOK, struct {
		TenantID string           `json:"tenant_id"`
		Members  []memberInfoBody `json:"members"`
	}{c.tenant.String(), members}, nil
}

func (h *handler) add(c call) (int, any, error) {
	var in struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	}
	if err := decode(c.r, &in); err != nil {
		return 0, nil, err
	}
	target, role, err := parseTargetAndRole(in.UserID, in.Role)
	if err != nil {
		return 0, nil, err
	}
	m, err := h.svc.Add(c.r.Context(), c.actor, c.tenant, target, role)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusCreated, memberResponse(m), nil
}

func (h *handler) changeRole(c call) (int, any, error) {
	target, err := access.ParseUserID(c.r.PathValue("user_id"))
	if err != nil {
		return 0, nil, &errBadRequest{http.StatusBadRequest, "invalid_user"}
	}
	var in struct {
		Role string `json:"role"`
	}
	if err := decode(c.r, &in); err != nil {
		return 0, nil, err
	}
	role, err := parseRole(in.Role)
	if err != nil {
		return 0, nil, err
	}
	m, err := h.svc.ChangeRole(c.r.Context(), c.actor, c.tenant, target, role)
	if err != nil {
		return 0, nil, err
	}
	return http.StatusOK, memberResponse(m), nil
}

func (h *handler) remove(c call) (int, any, error) {
	target, err := access.ParseUserID(c.r.PathValue("user_id"))
	if err != nil {
		return 0, nil, &errBadRequest{http.StatusBadRequest, "invalid_user"}
	}
	if err := h.svc.Remove(c.r.Context(), c.actor, c.tenant, target); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

func (h *handler) leave(c call) (int, any, error) {
	if err := h.svc.Leave(c.r.Context(), c.actor, c.tenant); err != nil {
		return 0, nil, err
	}
	return http.StatusNoContent, nil, nil
}

func (h *handler) transfer(c call) (int, any, error) {
	var in struct {
		UserID string `json:"user_id"`
	}
	if err := decode(c.r, &in); err != nil {
		return 0, nil, err
	}
	target, err := access.ParseUserID(in.UserID)
	if err != nil {
		return 0, nil, &errBadRequest{http.StatusBadRequest, "invalid_user"}
	}
	if err := h.svc.TransferOwnership(c.r.Context(), c.actor, c.tenant, target); err != nil {
		return 0, nil, err
	}
	return http.StatusOK, struct {
		TenantID        string `json:"tenant_id"`
		OwnerUserID     string `json:"owner_user_id"`
		FormerOwnerRole string `json:"former_owner_role"`
	}{c.tenant.String(), target.String(), string(access.RoleAdmin)}, nil
}

func parseTargetAndRole(user, role string) (access.UserID, access.Role, error) {
	target, err := access.ParseUserID(user)
	if err != nil {
		return access.UserID{}, "", &errBadRequest{http.StatusBadRequest, "invalid_user"}
	}
	r, err := parseRole(role)
	return target, r, err
}

// parseRole accepts the four stored roles. Whether the role may be granted is
// the access core's decision (a 403), not a syntax error.
func parseRole(s string) (access.Role, error) {
	switch r := access.Role(s); r {
	case access.RoleOwner, access.RoleAdmin, access.RoleMember, access.RoleReader:
		return r, nil
	}
	return "", &errBadRequest{http.StatusBadRequest, "invalid_role"}
}

// decode reads one strict JSON object: JSON content type, bounded size, no
// unknown field, no trailing data.
func decode(r *http.Request, dst any) error {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		return &errBadRequest{http.StatusUnsupportedMediaType, "unsupported_media_type"}
	}
	body := http.MaxBytesReader(nil, r.Body, maxBody)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		var tooBig *http.MaxBytesError
		if errors.As(err, &tooBig) {
			return &errBadRequest{http.StatusRequestEntityTooLarge, "payload_too_large"}
		}
		return &errBadRequest{http.StatusBadRequest, "invalid_body"}
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return &errBadRequest{http.StatusBadRequest, "invalid_body"}
	}
	return nil
}

func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	var bad *errBadRequest
	var denied *DeniedError
	switch {
	case errors.As(err, &bad):
		h.problem(w, r, bad.status, bad.code)
	case errors.As(err, &denied):
		h.log.LogAttrs(r.Context(), slog.LevelInfo, "membership refused",
			slog.String("route", r.Method+" "+r.Pattern), slog.String("reason", string(denied.Reason)),
			slog.String("request_id", w.Header().Get("X-Request-Id")))
		h.problem(w, r, http.StatusForbidden, "forbidden")
	case errors.Is(err, ErrNotFound):
		h.problem(w, r, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrOwnerMustTransfer):
		h.problem(w, r, http.StatusConflict, "owner_must_transfer")
	case errors.Is(err, ErrSyncedMembership):
		h.problem(w, r, http.StatusConflict, "synced_membership")
	case errors.Is(err, ErrLastOwner), errors.Is(err, ErrConflict):
		h.problem(w, r, http.StatusConflict, "conflict")
	default:
		// ErrUnavailable and anything unclassified: fail closed.
		h.log.LogAttrs(r.Context(), slog.LevelError, "membership unavailable",
			slog.String("route", r.Method+" "+r.Pattern), slog.String("request_id", w.Header().Get("X-Request-Id")))
		h.problem(w, r, http.StatusServiceUnavailable, "unavailable")
	}
}

var problemTitles = map[string]string{
	"unauthenticated":        "Authentication required",
	"invalid_tenant":         "Invalid tenant identifier",
	"invalid_user":           "Invalid account identifier",
	"invalid_role":           "Invalid role",
	"invalid_body":           "Invalid request body",
	"payload_too_large":      "Request body too large",
	"unsupported_media_type": "Content type must be application/json",
	"forbidden":              "This membership change is not allowed",
	"not_found":              "Not found",
	"method_not_allowed":     "Method not allowed",
	"owner_must_transfer":    "An owner must transfer ownership before leaving",
	"synced_membership":      "An active synchronized membership cannot be changed manually",
	"conflict":               "The membership changed concurrently or would break a group invariant",
	"unavailable":            "Service unavailable",
}

type problem struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
}

func (h *handler) problem(w http.ResponseWriter, _ *http.Request, status int, code string) {
	body, _ := json.Marshal(problem{Code: code, Title: problemTitles[code], Status: status, RequestID: w.Header().Get("X-Request-Id")})
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func (h *handler) json(w http.ResponseWriter, r *http.Request, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		h.problem(w, r, http.StatusServiceUnavailable, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
