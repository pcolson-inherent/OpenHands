package httpaudit

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/access"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit"
	"github.com/pcolson-inherent/openhands/gateway/internal/audit/pgstore"
	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/provision"
	"github.com/pcolson-inherent/openhands/gateway/internal/tenant"
)

// Config is what the orchestrator provides to mount the audit route on the
// real PostgreSQL schema. Every field except Clock and Logger is required.
type Config struct {
	// DB is the gateway pool, with migrations 0001 (identity and tenancy), 0002
	// (groups, archived_at), 0027 (audit) and 0046 (audit denial aggregation)
	// applied. Its role needs SELECT on external_references, tenants and
	// memberships, SELECT and INSERT on audit_events, and SELECT, INSERT and
	// UPDATE on audit_denial_windows: nothing else, and in particular no
	// UPDATE or DELETE on audit_events, no DELETE on the counters and no
	// EXECUTE on audit_purge_before.
	DB *sql.DB
	// Sessions is the server-side session layer (the session Manager, as an
	// httpapi.Authenticator). Its Middleware must wrap the returned handler.
	Sessions httpapi.Authenticator
	// Policy is the account policy the provisioner runs with
	// (GATEWAY_ACCOUNT_POLICY). "personal" closes the route: every request is a
	// traced 403 after authentication. "groups" and "both" open it.
	Policy    provision.Policy
	GroupSync bool
	// Retention is the retention period, set explicitly: the zero value is
	// refused, so that no deployment inherits a period it never chose. Use
	// audit.NewRetention or audit.ParseRetentionDays. It must be the period
	// the platform purge job runs with.
	Retention audit.Retention
	// CursorKey signs pagination cursors. At least 32 random bytes, secret and
	// shared by every replica that serves the route. Changing it invalidates
	// the cursors in flight (clients get a 400 and restart the listing).
	CursorKey []byte
	// Clock is the server clock for event times and the retention horizon.
	// Default time.Now.
	Clock func() time.Time
	// Logger receives one line per request and the causes of failures. It never
	// receives a cursor, an identity or an event. Optional.
	Logger *slog.Logger
	// Metrics counts the refusals written, the refusals folded into a counter
	// and the journal writes that failed, apart from each other. Optional.
	Metrics audit.Metrics
	// DenialWindow is the window in which repeated refusals of one account for
	// one operation and reason in one tenant are written once and counted
	// (pgstore.DenialAppender). Default one hour.
	DenialWindow time.Duration
}

// Pattern is the net/http ServeMux pattern (method-less, Go 1.22 wildcard
// syntax) the handler serves.
const Pattern = "/v1/tenants/{tenant_id}/audit"

// Patterns returns the patterns to register the handler on, like the other
// handlers of the gateway.
func Patterns() []string { return []string{Pattern} }

// requestTimeout bounds one request: authorization, trace and query.
const requestTimeout = 10 * time.Second

// NewPostgres builds the audit handler mounted by the managed gateway.
// This constructor validates configuration without dialing PostgreSQL.
// The managed gateway checks both audit tables and their grants through
// the shared journal before starting its listener.
func NewPostgres(cfg Config) (http.Handler, error) {
	switch {
	case cfg.DB == nil:
		return nil, errors.New("httpaudit: nil database")
	case cfg.Sessions == nil:
		return nil, errors.New("httpaudit: nil session authenticator")
	case cfg.Retention == (audit.Retention{}):
		return nil, errors.New("httpaudit: the retention period must be set explicitly")
	case len(cfg.CursorKey) < minKeyLen:
		return nil, errors.New("httpaudit: the cursor key needs at least 32 bytes")
	}
	policy, err := provision.ParsePolicy(string(cfg.Policy))
	if err != nil {
		return nil, errors.New("httpaudit: an account policy is required (personal, groups or both)")
	}
	log := cfg.Logger
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	clock := cfg.Clock
	if clock == nil {
		clock = time.Now
	}
	report := func(_ error) {
		log.LogAttrs(context.Background(), slog.LevelError, "audit consultation dependency failed")
	}

	store, err := pgstore.New(cfg.DB)
	if err != nil {
		return nil, err
	}
	// Allowed reads are written one by one. A refusal is written once per
	// window and account and counted after that (migration 0046).
	denials, err := pgstore.NewDenialAppender(cfg.DB, pgstore.DenialOptions{Window: cfg.DenialWindow, Metrics: cfg.Metrics})
	if err != nil {
		return nil, err
	}
	logger, err := audit.NewLogger(denials, audit.LoggerOptions{Clock: clock, OnError: report, Metrics: cfg.Metrics})
	if err != nil {
		return nil, err
	}
	reader, err := audit.NewReader(audit.ReaderOptions{
		Store: store,
		Authorizer: &authorizer{
			db:     cfg.DB,
			groups: policy != provision.PolicyPersonal,
			sync:   cfg.GroupSync,
		},
		Logger:    logger,
		Retention: cfg.Retention,
		Clock:     clock,
		OnError:   report,
	})
	if err != nil {
		return nil, err
	}
	h := &handler{
		reader: reader, db: cfg.DB, sessions: cfg.Sessions, log: log,
		cursors: cursorCodec{key: append([]byte(nil), cfg.CursorKey...)}, retention: cfg.Retention,
		mux: http.NewServeMux(),
	}
	h.mux.HandleFunc(Pattern, h.audit)
	h.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { h.problem(w, http.StatusNotFound, "not_found") })
	return h, nil
}

type lister interface {
	List(ctx context.Context, actor access.UserID, q audit.Query) (audit.Page, error)
}

type handler struct {
	reader    lister
	db        *sql.DB
	sessions  httpapi.Authenticator
	cursors   cursorCodec
	retention audit.Retention
	log       *slog.Logger
	mux       *http.ServeMux
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	id := make([]byte, 16)
	_, _ = rand.Read(id)
	w.Header().Set("X-Request-Id", hex.EncodeToString(id))
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	h.mux.ServeHTTP(w, r)
}

// audit serves GET /v1/tenants/{tenant_id}/audit.
//
// Evaluation order: method (405), authentication (401, 503), tenant syntax
// (400), then the Reader: authorization (403, 503), trace of the read, query
// (400, 503). The account and the tenant come from the session and the path
// only. A malformed query is reported after the authorization, so that a
// refused caller gets a traced 403 and learns nothing about the parameters.
//
// Every refusal of authorization is the same 403 "forbidden": an outsider
// cannot tell a missing tenant from a personal space, an archived group, a
// tenant they are not in or a role that may not read. The reason goes to the
// journal of the tenant only.
func (h *handler) audit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		h.problem(w, http.StatusMethodNotAllowed, "method_not_allowed")
		return
	}
	actor, err := account(r, h.sessions, h.db)
	switch {
	case errors.Is(err, errUnauthenticated):
		w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
		h.problem(w, http.StatusUnauthorized, "unauthenticated")
		return
	case err != nil:
		h.problem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	tid, err := tenant.Parse(r.PathValue("tenant_id"))
	if err != nil {
		h.problem(w, http.StatusBadRequest, "invalid_tenant")
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), requestTimeout)
	defer cancel()
	// The request id is the correlation id of every event of this request. It
	// is generated here, never taken from the client.
	corr, err := audit.ParseCorrelationID(w.Header().Get("X-Request-Id"))
	if err != nil {
		h.problem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	ctx = audit.WithCorrelation(ctx, corr)

	q, filters, bad := h.parse(r.URL.RawQuery, tid, actor)
	if bad != "" {
		// Limit -1 is refused by the Reader with ErrInvalidQuery, but only after
		// it authorized (and traced a refusal of) the actor.
		q = audit.Query{Tenant: tid, Limit: -1}
	}
	page, err := h.reader.List(ctx, actor, q)
	if err != nil {
		h.fail(w, err, bad)
		return
	}
	if bad != "" { // the Reader must have refused the placeholder query
		h.problem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}

	out := listResponse{
		TenantID:      tid.String(),
		RetentionDays: int(h.retention.Period() / (24 * time.Hour)),
		Events:        make([]eventBody, 0, len(page.Events)),
	}
	for _, e := range page.Events {
		out.Events = append(out.Events, bodyOf(e))
	}
	if page.Next != "" {
		out.NextCursor = h.cursors.seal(tid, actor, filters, page.Next)
	}
	h.log.LogAttrs(r.Context(), slog.LevelInfo, "audit read",
		slog.Int("status", http.StatusOK), slog.Int("events", len(out.Events)),
		slog.String("request_id", w.Header().Get("X-Request-Id")))
	h.json(w, http.StatusOK, out)
}

var allowedParams = map[string]struct{}{
	"limit": {}, "cursor": {}, "since": {}, "until": {}, "actor": {}, "operation": {}, "outcome": {},
}

// parse reads the query string strictly: no unknown or repeated parameter, no
// value outside its type. It returns the Reader query and the filter digest
// the cursor is bound to, or the problem code of the first fault.
func (h *handler) parse(raw string, tid tenant.ID, actor access.UserID) (audit.Query, string, string) {
	const (
		badQuery  = "invalid_query"
		badCursor = "invalid_cursor"
	)
	vals, err := url.ParseQuery(raw)
	if err != nil {
		return audit.Query{}, "", badQuery
	}
	for k, v := range vals {
		if _, ok := allowedParams[k]; !ok || len(v) != 1 {
			return audit.Query{}, "", badQuery
		}
	}
	q := audit.Query{Tenant: tid}

	if s := vals.Get("limit"); vals.Has("limit") {
		n, err := strconv.Atoi(s)
		if err != nil || strconv.Itoa(n) != s || n < 1 || n > audit.MaxPageSize {
			return audit.Query{}, "", badQuery
		}
		q.Limit = n
	}
	for _, f := range []struct {
		name string
		dst  *time.Time
	}{{"since", &q.Since}, {"until", &q.Until}} {
		if !vals.Has(f.name) {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, vals.Get(f.name))
		if err != nil {
			return audit.Query{}, "", badQuery
		}
		*f.dst = t.UTC()
	}
	if !q.Since.IsZero() && !q.Until.IsZero() && !q.Since.Before(q.Until) {
		return audit.Query{}, "", badQuery
	}
	if vals.Has("actor") {
		a, err := access.ParseUserID(vals.Get("actor"))
		if err != nil {
			return audit.Query{}, "", badQuery
		}
		q.Actor = a
	}
	if vals.Has("operation") {
		q.Operation = audit.Operation(vals.Get("operation"))
		if !q.Operation.Valid() {
			return audit.Query{}, "", badQuery
		}
	}
	if vals.Has("outcome") {
		q.Outcome = audit.Outcome(vals.Get("outcome"))
		if !q.Outcome.Valid() {
			return audit.Query{}, "", badQuery
		}
	}

	filters := digest(q)
	if vals.Has("cursor") {
		inner, ok := h.cursors.open(tid, actor, filters, vals.Get("cursor"))
		if !ok {
			return audit.Query{}, "", badCursor
		}
		q.Cursor = inner
	}
	return q, filters, ""
}

// digest is the canonical text of the filters a cursor is bound to. The page
// size is left out: a client may change it between pages.
func digest(q audit.Query) string {
	t := func(v time.Time) string {
		if v.IsZero() {
			return ""
		}
		return v.UTC().Format(time.RFC3339Nano)
	}
	return strings.Join([]string{t(q.Since), t(q.Until), q.Actor.String(), string(q.Operation), string(q.Outcome)}, "|")
}

// fail maps a Reader error. A refusal and an unclassified failure are never a
// 200: the default is the 503 of a dependency that failed.
func (h *handler) fail(w http.ResponseWriter, err error, bad string) {
	switch {
	case errors.Is(err, audit.ErrForbidden):
		h.log.LogAttrs(context.Background(), slog.LevelInfo, "audit read refused",
			slog.Int("status", http.StatusForbidden), slog.String("request_id", w.Header().Get("X-Request-Id")))
		h.problem(w, http.StatusForbidden, "forbidden")
	case errors.Is(err, audit.ErrInvalidQuery) && bad != "":
		h.problem(w, http.StatusBadRequest, bad)
	case errors.Is(err, audit.ErrInvalidQuery):
		h.problem(w, http.StatusBadRequest, "invalid_query")
	default:
		h.log.LogAttrs(context.Background(), slog.LevelError, "audit read unavailable",
			slog.Int("status", http.StatusServiceUnavailable), slog.String("request_id", w.Header().Get("X-Request-Id")))
		h.problem(w, http.StatusServiceUnavailable, "unavailable")
	}
}

type listResponse struct {
	TenantID      string      `json:"tenant_id"`
	RetentionDays int         `json:"retention_days"`
	Events        []eventBody `json:"events"`
	NextCursor    string      `json:"next_cursor,omitempty"`
}

type resourceBody struct {
	Type string `json:"type"`
	ID   string `json:"id,omitempty"`
}

// eventBody is the whole public form of an event: typed identifiers and closed
// codes only, like the entry it comes from.
type eventBody struct {
	ID            string       `json:"id"`
	Time          string       `json:"time"`
	CorrelationID string       `json:"correlation_id"`
	ActorID       string       `json:"actor_id"`
	Operation     string       `json:"operation"`
	Outcome       string       `json:"outcome"`
	Reason        string       `json:"reason"`
	Resource      resourceBody `json:"resource"`
	PreviousRole  string       `json:"previous_role,omitempty"`
	NewRole       string       `json:"new_role,omitempty"`
	// RepeatCount and LastRepeatAt appear on the first refusal of a window
	// that was repeated: the number of identical refusals counted after it and
	// the time of the latest one. The refusals of the window are 1 + RepeatCount.
	RepeatCount  int64  `json:"repeat_count,omitempty"`
	LastRepeatAt string `json:"last_repeat_at,omitempty"`
}

func bodyOf(e audit.Event) eventBody {
	b := eventBody{
		ID: e.ID, Time: e.Time.UTC().Format(time.RFC3339Nano), CorrelationID: e.Correlation.String(),
		ActorID: e.Actor.String(), Operation: string(e.Operation), Outcome: string(e.Outcome), Reason: string(e.Reason),
		Resource:     resourceBody{Type: string(e.Resource.Type), ID: e.Resource.ID},
		PreviousRole: string(e.PreviousRole), NewRole: string(e.NewRole),
	}
	if e.Repeats > 0 {
		b.RepeatCount, b.LastRepeatAt = e.Repeats, e.LastRepeat.UTC().Format(time.RFC3339Nano)
	}
	return b
}

var problemTitles = map[string]string{
	"unauthenticated":    "Authentication required",
	"invalid_tenant":     "Invalid tenant identifier",
	"invalid_query":      "Invalid query parameter",
	"invalid_cursor":     "Invalid or expired cursor",
	"forbidden":          "Access to this journal is not allowed",
	"not_found":          "Not found",
	"method_not_allowed": "Method not allowed",
	"unavailable":        "Service unavailable",
}

type problem struct {
	Code      string `json:"code"`
	Title     string `json:"title"`
	Status    int    `json:"status"`
	RequestID string `json:"request_id"`
}

func (h *handler) problem(w http.ResponseWriter, status int, code string) {
	body, _ := json.Marshal(problem{Code: code, Title: problemTitles[code], Status: status, RequestID: w.Header().Get("X-Request-Id")})
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_, _ = w.Write(append(body, '\n'))
}

func (h *handler) json(w http.ResponseWriter, status int, v any) {
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(v); err != nil {
		h.problem(w, http.StatusServiceUnavailable, "unavailable")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}
