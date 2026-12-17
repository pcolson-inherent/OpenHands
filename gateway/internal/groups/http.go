package groups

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
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

const maxJSONBodyBytes = 4 << 10

// sessionChallenge is the private WWW-Authenticate challenge of session-bound
// gateway routes.
const sessionChallenge = `Session realm="canvas"`

// Authenticator establishes the caller identity from server-verified material
// (for example a server-side session). It returns ErrUnauthenticated when
// there is none; any other error is treated as a dependency outage.
type Authenticator interface {
	Authenticate(r *http.Request) (Identity, error)
}

// AuthenticatorFunc adapts a function to Authenticator.
type AuthenticatorFunc func(r *http.Request) (Identity, error)

// Authenticate implements Authenticator.
func (f AuthenticatorFunc) Authenticate(r *http.Request) (Identity, error) { return f(r) }

// Problem is the RFC 9457 error body shared with the gateway contract. It never
// contains tokens, identity, names or upstream error text.
type Problem struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
}

var problemTitles = map[string]string{
	"invalid_request":    "Invalid request",
	"invalid_name":       "Invalid group name",
	"invalid_tenant":     "Invalid group identifier",
	"unauthenticated":    "Authentication required",
	"forbidden":          "Access to this group is not allowed",
	"not_found":          "Not found",
	"archived":           "Group is archived",
	"unavailable":        "Service unavailable",
	"method_not_allowed": "Method not allowed",
}

// HandlerDeps are the collaborators of the group HTTP handler. Service and
// Authenticator are required.
type HandlerDeps struct {
	Service       *Service
	Authenticator Authenticator
	Logger        *slog.Logger
}

// Handler serves the group lifecycle routes:
//
//	POST   /v1/groups
//	GET    /v1/groups
//	PATCH  /v1/groups/{group_id}
//	DELETE /v1/groups/{group_id}
//
// Identity comes only from the Authenticator; no request header, query
// parameter or body field is read as identity, tenant or destination.
type Handler struct {
	svc  *Service
	auth Authenticator
	log  *slog.Logger
}

// NewHandler builds the group HTTP handler. It refuses to build without a
// service and an authenticator.
func NewHandler(deps HandlerDeps) (*Handler, error) {
	if deps.Service == nil {
		return nil, errors.New("groups: service is required")
	}
	if deps.Authenticator == nil {
		return nil, errors.New("groups: authenticator is required")
	}
	log := deps.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Handler{svc: deps.Service, auth: deps.Authenticator, log: log}, nil
}

// Register mounts the handler on mux for the /v1/groups collection and item
// subtree. It can be used on an outer mux that routes everything else to the
// main gateway handler.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.Handle("/v1/groups", h)
	mux.Handle("/v1/groups/", h)
}

// ServeHTTP dispatches group routes with server-generated request ids and
// no-store/nosniff response headers.
func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	reqID := newRequestID()
	hdr := w.Header()
	hdr.Set("X-Request-Id", reqID)
	hdr.Set("Cache-Control", "no-store")
	hdr.Set("X-Content-Type-Options", "nosniff")

	rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
	h.serve(rec, r, reqID)

	h.log.LogAttrs(r.Context(), slog.LevelInfo, "request",
		slog.String("route", routeLabel(r)),
		slog.Int("status", rec.status),
		slog.String("request_id", reqID),
	)
}

func (h *Handler) serve(w http.ResponseWriter, r *http.Request, reqID string) {
	path := r.URL.Path

	if path == "/v1/groups" {
		h.serveCollection(w, r, reqID)
		return
	}
	if !strings.HasPrefix(path, "/v1/groups/") {
		writeProblem(w, reqID, http.StatusNotFound, "not_found")
		return
	}
	idRaw := strings.TrimPrefix(path, "/v1/groups/")
	if idRaw == "" || strings.Contains(idRaw, "/") {
		writeProblem(w, reqID, http.StatusNotFound, "not_found")
		return
	}
	h.serveItem(w, r, reqID, idRaw)
}

func (h *Handler) serveCollection(w http.ResponseWriter, r *http.Request, reqID string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		actor, ok := h.authenticate(w, r, reqID)
		if !ok {
			return
		}
		items, err := h.svc.ListGroups(r.Context(), actor)
		if err != nil {
			writeServiceError(w, reqID, err)
			return
		}
		resp := groupListResponse{Groups: make([]groupListItem, 0, len(items))}
		for _, item := range items {
			resp.Groups = append(resp.Groups, toListItem(item))
		}
		if r.Method == http.MethodHead {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusOK)
			return
		}
		writeJSON(w, reqID, http.StatusOK, resp)

	case http.MethodPost:
		actor, ok := h.authenticate(w, r, reqID)
		if !ok {
			return
		}
		var body createGroupRequest
		if err := decodeJSONBody(w, r, &body); err != nil {
			writeProblem(w, reqID, http.StatusBadRequest, "invalid_request")
			return
		}
		group, err := h.svc.CreateGroup(r.Context(), actor, body.Name)
		if err != nil {
			writeServiceError(w, reqID, err)
			return
		}
		w.Header().Set("Location", "/v1/groups/"+group.ID.String())
		writeJSON(w, reqID, http.StatusCreated, toGroupResponse(group))

	default:
		w.Header().Set("Allow", "GET, HEAD, POST")
		writeProblem(w, reqID, http.StatusMethodNotAllowed, "method_not_allowed")
	}
}

func (h *Handler) serveItem(w http.ResponseWriter, r *http.Request, reqID, idRaw string) {
	switch r.Method {
	case http.MethodPatch, http.MethodDelete:
	default:
		w.Header().Set("Allow", "DELETE, PATCH")
		writeProblem(w, reqID, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}

	actor, ok := h.authenticate(w, r, reqID)
	if !ok {
		return
	}
	groupID, err := tenant.Parse(idRaw)
	if err != nil {
		writeProblem(w, reqID, http.StatusBadRequest, "invalid_tenant")
		return
	}

	if r.Method == http.MethodDelete {
		group, err := h.svc.ArchiveGroup(r.Context(), actor, groupID)
		if err != nil {
			writeServiceError(w, reqID, err)
			return
		}
		writeJSON(w, reqID, http.StatusOK, toGroupResponse(group))
		return
	}

	var body renameGroupRequest
	if err := decodeJSONBody(w, r, &body); err != nil {
		writeProblem(w, reqID, http.StatusBadRequest, "invalid_request")
		return
	}
	group, err := h.svc.RenameGroup(r.Context(), actor, groupID, body.Name)
	if err != nil {
		writeServiceError(w, reqID, err)
		return
	}
	writeJSON(w, reqID, http.StatusOK, toGroupResponse(group))
}

func (h *Handler) authenticate(w http.ResponseWriter, r *http.Request, reqID string) (Identity, bool) {
	actor, err := h.auth.Authenticate(r)
	if err != nil {
		if errors.Is(err, ErrUnauthenticated) {
			writeProblem(w, reqID, http.StatusUnauthorized, "unauthenticated")
		} else {
			writeProblem(w, reqID, http.StatusServiceUnavailable, "unavailable")
		}
		return Identity{}, false
	}
	if !actor.Valid() {
		writeProblem(w, reqID, http.StatusUnauthorized, "unauthenticated")
		return Identity{}, false
	}
	return actor, true
}

type createGroupRequest struct {
	Name string `json:"name"`
}

type renameGroupRequest struct {
	Name string `json:"name"`
}

type groupResponse struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Archived   bool       `json:"archived"`
	ArchivedAt *time.Time `json:"archived_at"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type groupListItem struct {
	ID         string     `json:"id"`
	Name       string     `json:"name"`
	Role       string     `json:"role"`
	Archived   bool       `json:"archived"`
	ArchivedAt *time.Time `json:"archived_at"`
	CreatedAt  time.Time  `json:"created_at"`
	UpdatedAt  time.Time  `json:"updated_at"`
}

type groupListResponse struct {
	Groups []groupListItem `json:"groups"`
}

func toGroupResponse(g Group) groupResponse {
	out := groupResponse{
		ID:        g.ID.String(),
		Name:      g.Name,
		Archived:  g.Archived(),
		CreatedAt: g.CreatedAt.UTC(),
		UpdatedAt: g.UpdatedAt.UTC(),
	}
	if g.ArchivedAt != nil {
		at := g.ArchivedAt.UTC()
		out.ArchivedAt = &at
	}
	return out
}

func toListItem(m GroupMembership) groupListItem {
	out := groupListItem{
		ID:        m.Group.ID.String(),
		Name:      m.Group.Name,
		Role:      string(m.Role),
		Archived:  m.Group.Archived(),
		CreatedAt: m.Group.CreatedAt.UTC(),
		UpdatedAt: m.Group.UpdatedAt.UTC(),
	}
	if m.Group.ArchivedAt != nil {
		at := m.Group.ArchivedAt.UTC()
		out.ArchivedAt = &at
	}
	return out
}

func decodeJSONBody(w http.ResponseWriter, r *http.Request, dst any) error {
	mediaType, _, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "application/json" {
		return errors.New("content type must be application/json")
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBodyBytes)
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return err
	}
	if !utf8.Valid(body) {
		return errors.New("request body must be valid UTF-8")
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return err
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return errors.New("request body must contain one JSON object")
	}
	return nil
}

func writeServiceError(w http.ResponseWriter, reqID string, err error) {
	switch {
	case errors.Is(err, ErrUnauthenticated):
		writeProblem(w, reqID, http.StatusUnauthorized, "unauthenticated")
	case errors.Is(err, ErrInvalidTenant):
		writeProblem(w, reqID, http.StatusBadRequest, "invalid_tenant")
	case errors.Is(err, ErrInvalidName):
		writeProblem(w, reqID, http.StatusBadRequest, "invalid_name")
	case errors.Is(err, ErrForbidden):
		writeProblem(w, reqID, http.StatusForbidden, "forbidden")
	case errors.Is(err, ErrNotFound):
		writeProblem(w, reqID, http.StatusNotFound, "not_found")
	case errors.Is(err, ErrArchived):
		writeProblem(w, reqID, http.StatusConflict, "archived")
	default:
		writeProblem(w, reqID, http.StatusServiceUnavailable, "unavailable")
	}
}

func writeProblem(w http.ResponseWriter, reqID string, status int, code string) {
	body, _ := json.Marshal(Problem{
		Code:      code,
		Title:     problemTitles[code],
		Status:    status,
		RequestID: reqID,
	})
	w.Header().Set("Content-Type", "application/problem+json")
	if status == http.StatusUnauthorized {
		// Same private challenge as the other gateway 401s (see the
		// Unauthenticated response of the OpenAPI contract).
		w.Header().Set("WWW-Authenticate", sessionChallenge)
	}
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func writeJSON(w http.ResponseWriter, reqID string, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		writeProblem(w, reqID, http.StatusServiceUnavailable, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func newRequestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return strconv.FormatInt(time.Now().UnixNano(), 16)
	}
	return hex.EncodeToString(b[:])
}

func routeLabel(r *http.Request) string {
	path := r.URL.Path
	switch {
	case path == "/v1/groups":
		return r.Method + " /v1/groups"
	case strings.HasPrefix(path, "/v1/groups/"):
		rest := strings.TrimPrefix(path, "/v1/groups/")
		if rest != "" && !strings.Contains(rest, "/") {
			return r.Method + " /v1/groups/{group_id}"
		}
		return r.Method + " /v1/groups/{invalid}"
	default:
		return r.Method + " unmatched"
	}
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	r.status = status
	r.ResponseWriter.WriteHeader(status)
}

// Unwrap lets http.ResponseController reach the underlying writer.
func (r *statusRecorder) Unwrap() http.ResponseWriter { return r.ResponseWriter }
