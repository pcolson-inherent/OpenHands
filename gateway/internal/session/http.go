package session

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/httpapi"
	"github.com/pcolson-inherent/openhands/gateway/internal/oidc"
)

// CSRFHeader carries the CSRF token on mutations.
const CSRFHeader = "X-CSRF-Token"

type ctxKey struct{}

// reqState is what Middleware established for one request. Its presence in the
// context is also the proof that Middleware ran.
type reqState struct {
	sess        *Session
	unavailable bool
}

// FromContext returns the session Middleware resolved for the request.
func FromContext(ctx context.Context) (Session, bool) {
	st, _ := ctx.Value(ctxKey{}).(*reqState)
	if st == nil || st.sess == nil {
		return Session{}, false
	}
	return *st.sess, true
}

func stateOf(r *http.Request) *reqState {
	st, _ := r.Context().Value(ctxKey{}).(*reqState)
	return st
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions || m == http.MethodTrace
}

// Middleware must wrap every route that uses sessions (put it outermost). For
// each request it:
//
//  1. resolves the session cookie: unknown, forged, revoked, expired (absolute
//     or idle) and replayed values are refused and their cookie cleared; a
//     store failure is reported as unavailable and never as authenticated;
//  2. on a non safe method with a valid session, requires an allowed Origin and
//     the session's CSRF token, answering 403 before the handler runs;
//  3. rotates the cookie value when it is old enough;
//  4. exposes the result to Authenticate, FromContext, Stream and the handlers.
//
// It does not require authentication: public routes (probes, /auth/login,
// /auth/callback) pass through, and the handlers decide through Authenticate.
func (m *Manager) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		st := &reqState{}
		var rec Record
		var viaPrevious bool
		var presented string
		if c, err := r.Cookie(m.cookieName); err == nil {
			var err error
			presented = c.Value
			rec, viaPrevious, err = m.resolve(r.Context(), presented)
			switch {
			case err == nil:
				st.sess = m.sessionOf(rec)
			case errors.Is(err, errNoSession):
				m.clearCookie(w)
			default:
				st.unavailable = true
			}
		}

		if !safeMethod(r.Method) {
			if st.unavailable {
				writeProblem(w, http.StatusServiceUnavailable, "unavailable")
				return
			}
			if st.sess != nil {
				if !m.originAllowed(r, false) {
					writeProblem(w, http.StatusForbidden, "origin_not_allowed")
					return
				}
				if !csrfMatches(r.Header.Get(CSRFHeader), st.sess.CSRFToken) {
					writeProblem(w, http.StatusForbidden, "invalid_csrf_token")
					return
				}
			}
		}

		if st.sess != nil {
			m.rotate(r.Context(), w, rec, viaPrevious, presented)
		}
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), ctxKey{}, st)))
	})
}

func csrfMatches(got, want string) bool {
	return got != "" && subtle.ConstantTimeCompare([]byte(got), []byte(want)) == 1
}

// originAllowed applies the Origin policy. A present Origin must be exactly
// one allowed origin. An absent one is accepted only when the browser attests
// a same-origin request (Sec-Fetch-Site, a header scripts cannot set) and the
// request is not a WebSocket handshake, which browsers always send with Origin.
func (m *Manager) originAllowed(r *http.Request, requireOrigin bool) bool {
	switch vals := r.Header.Values("Origin"); len(vals) {
	case 0:
		return !requireOrigin && r.Header.Get("Sec-Fetch-Site") == "same-origin"
	case 1:
		n, ok := normalizeOrigin(vals[0])
		if !ok {
			return false
		}
		_, allowed := m.origins[n]
		return allowed
	default:
		return false
	}
}

// Authenticate implements httpapi.Authenticator from what Middleware resolved.
// Called on a request Middleware did not handle it fails closed with
// ErrUnavailable: CSRF, Origin and rotation would otherwise be silently
// skipped.
func (m *Manager) Authenticate(r *http.Request) (httpapi.Identity, error) {
	st := stateOf(r)
	switch {
	case st == nil || st.unavailable:
		return httpapi.Identity{}, httpapi.ErrUnavailable
	case st.sess == nil:
		return httpapi.Identity{}, httpapi.ErrUnauthenticated
	}
	return httpapi.Identity{Issuer: st.sess.Profile.Issuer, Subject: st.sess.Profile.Subject}, nil
}

// requireSession answers the standard refusal itself and returns nil when
// there is no usable session.
func requireSession(w http.ResponseWriter, r *http.Request) *Session {
	st := stateOf(r)
	switch {
	case st == nil || st.unavailable:
		writeProblem(w, http.StatusServiceUnavailable, "unavailable")
		return nil
	case st.sess == nil:
		w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
		writeProblem(w, http.StatusUnauthorized, "unauthenticated")
		return nil
	}
	return st.sess
}

// SessionHandler serves GET /auth/session: the profile of the session, its
// expiry and the CSRF token the SPA must echo in X-CSRF-Token on mutations. It
// never returns a provider token or the cookie value.
func (m *Manager) SessionHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		s := requireSession(w, r)
		if s == nil {
			return
		}
		writeJSON(w, http.StatusOK, struct {
			Issuer            string    `json:"issuer"`
			Subject           string    `json:"subject"`
			Email             string    `json:"email,omitempty"`
			Name              string    `json:"name,omitempty"`
			PreferredUsername string    `json:"preferred_username,omitempty"`
			Groups            []string  `json:"groups,omitempty"`
			RealmRoles        []string  `json:"realm_roles,omitempty"`
			ExpiresAt         time.Time `json:"expires_at"`
			CSRFToken         string    `json:"csrf_token"`
		}{
			s.Profile.Issuer, s.Profile.Subject, s.Profile.Email, s.Profile.Name, s.Profile.PreferredUsername,
			s.Profile.Groups, s.Profile.RealmRoles, s.ExpiresAt.UTC(), s.CSRFToken,
		})
	})
}

// LogoutHandler serves POST /auth/logout. Mounted behind Middleware, a logout
// with a live session has already passed the Origin and CSRF checks, so a
// foreign site cannot log the user out. It then revokes the session (flows on
// this replica end at once, other replicas at their next Sweep), clears the
// cookie and, when Config.ProviderLogout is set, relays its redirect as JSON.
// Without a session it only clears the cookie: logout is idempotent.
func (m *Manager) LogoutHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			writeProblem(w, http.StatusMethodNotAllowed, "method_not_allowed")
			return
		}
		st := stateOf(r)
		if st == nil {
			writeProblem(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if st.unavailable {
			writeProblem(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		if st.sess == nil {
			m.clearCookie(w)
			w.WriteHeader(http.StatusNoContent)
			return
		}

		// Read the tokens before the revocation deletes them.
		hook := m.cfg.ProviderLogout
		tokens, tokErr := m.Tokens(r.Context(), st.sess.ID)
		if err := m.revoke(r.Context(), st.sess.ID, ErrRevoked); err != nil {
			m.cfg.Logger.Error("session: logout could not revoke the session", "error", err)
			writeProblem(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		m.clearCookie(w)
		if hook != nil && tokErr == nil {
			url, err := hook(r.Context(), tokens)
			if err != nil {
				m.cfg.Logger.Warn("session: provider logout failed, the gateway session is closed anyway", "error", err)
			} else if url != "" {
				writeJSON(w, http.StatusOK, map[string]string{"redirect": url})
				return
			}
		}
		w.WriteHeader(http.StatusNoContent)
	})
}

// Stream wraps the handler of a long lived request (SSE, WebSocket, long
// polling) that is authenticated by the session. It requires a session and an
// allowed Origin (always present on a WebSocket handshake, otherwise a
// same-origin Sec-Fetch-Site), then gives the handler a context that is
// cancelled, with cause ErrRevoked, ErrExpired or ErrUnavailable, as soon as
// the session ends. A handler that hijacks the connection must watch that
// context and close the connection itself.
func (m *Manager) Stream(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s := requireSession(w, r)
		if s == nil {
			return
		}
		ws := strings.EqualFold(r.Header.Get("Upgrade"), "websocket")
		if !m.originAllowed(r, ws) {
			writeProblem(w, http.StatusForbidden, "origin_not_allowed")
			return
		}
		ctx, cancel := context.WithCancelCause(r.Context())
		defer cancel(nil)
		f := &flow{sessionID: s.ID, cancel: cancel}
		m.flows.add(f)
		defer m.flows.remove(f)
		// Register first so a logout during this lookup also cancels ctx.
		current, err := m.cfg.Store.GetByID(ctx, s.ID)
		if errors.Is(err, ErrNotFound) || errors.Is(context.Cause(ctx), ErrRevoked) || (err == nil && m.dead(current, m.cfg.Now())) {
			w.Header().Set("WWW-Authenticate", `Session realm="canvas"`)
			writeProblem(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		if err != nil || ctx.Err() != nil {
			writeProblem(w, http.StatusServiceUnavailable, "unavailable")
			return
		}
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

// ---- responses --------------------------------------------------------------

var problemTitles = map[string]string{
	"unauthenticated":    "Authentication required",
	"origin_not_allowed": "Origin not allowed",
	"invalid_csrf_token": "Missing or invalid CSRF token",
	"unavailable":        "Service unavailable",
	"method_not_allowed": "Method not allowed",
}

func writeProblem(w http.ResponseWriter, status int, code string) {
	h := w.Header()
	h.Set("Content-Type", "application/problem+json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(struct {
		Code   string `json:"code"`
		Title  string `json:"title"`
		Status int    `json:"status"`
	}{code, problemTitles[code], status})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(v)
}

// Handler mounts the browser login, callback and session endpoints alongside
// the gateway. Construct auth with this manager as the final session creator
// and use the same manager as the gateway authenticator.
func (m *Manager) Handler(auth *oidc.Authenticator, gateway http.Handler) http.Handler {
	mux := http.NewServeMux()
	mux.Handle("GET /auth/login", auth.LoginHandler())
	mux.Handle("GET /auth/callback", auth.CallbackHandler())
	mux.Handle("GET /auth/session", m.SessionHandler())
	mux.Handle("POST /auth/logout", m.LogoutHandler())
	mux.Handle("/", gateway)
	return m.Middleware(mux)
}
