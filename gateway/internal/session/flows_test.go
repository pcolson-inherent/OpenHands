package session_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/pcolson-inherent/openhands/gateway/internal/session"
)

// openFlow starts a /stream request in the background and returns once the
// handler has started after session revalidation.
func (e *env) openFlow(c *http.Cookie, opts ...reqOpt) (status <-chan int) {
	e.t.Helper()

	ch := make(chan int, 1)
	req := httptest.NewRequest("GET", "https://gateway.example/stream", nil)
	req.AddCookie(c)
	for _, o := range append([]reqOpt{origin(testOrigin)}, opts...) {
		o(req)
	}
	rec := httptest.NewRecorder()
	go func() {
		e.h.ServeHTTP(rec, req)
		ch <- rec.Code
	}()
	select {
	case <-e.opened:
	case code := <-ch:
		e.t.Fatalf("stream refused: %d", code)
	case <-time.After(3 * time.Second):
		e.t.Fatal("stream did not start")
	}
	return ch
}

func (e *env) expectClosed(status <-chan int, cause error, othersStillOpen ...int) {
	remaining := 0
	if len(othersStillOpen) > 0 {
		remaining = othersStillOpen[0]
	}
	e.t.Helper()
	select {
	case got := <-e.closed:
		if !errors.Is(got, cause) {
			e.t.Fatalf("flow closed with %v, want %v", got, cause)
		}
	case <-time.After(3 * time.Second):
		e.t.Fatalf("flow still open, want it closed with %v", cause)
	}
	select {
	case <-status:
	case <-time.After(3 * time.Second):
		e.t.Fatal("handler did not return")
	}
	eventually(e.t, "flow deregistration", func() bool { return e.m.ActiveFlows() == remaining })
}

func (e *env) expectOpen(status <-chan int) {
	e.t.Helper()
	select {
	case <-e.closed:
		e.t.Fatal("flow was closed")
	case <-status:
		e.t.Fatal("handler returned")
	case <-time.After(30 * time.Millisecond):
	}
}

func TestStreamRefusesAnonymousForeignOriginAndWebSocketWithoutOrigin(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	get := func(opts ...reqOpt) int { return e.do("GET", "/stream", opts...).Code }

	cases := []struct {
		name string
		got  int
		want int
	}{
		{"anonymous", get(origin(testOrigin)), 401},
		{"foreign origin", get(cookie(c), origin("https://evil.example")), 403},
		{"null origin", get(cookie(c), origin("null")), 403},
		{"no origin, no fetch metadata", get(cookie(c)), 403},
		{"cross-site fetch", get(cookie(c), header("Sec-Fetch-Site", "cross-site")), 403},
		{"websocket without origin even if same-origin metadata", get(cookie(c), header("Upgrade", "websocket"), header("Connection", "Upgrade"), header("Sec-Fetch-Site", "same-origin")), 403},
		{"websocket foreign origin", get(cookie(c), header("Upgrade", "websocket"), origin("https://evil.example")), 403},
	}
	for _, tc := range cases {
		if tc.got != tc.want {
			t.Errorf("%s: status %d, want %d", tc.name, tc.got, tc.want)
		}
	}
	if n := e.m.ActiveFlows(); n != 0 {
		t.Errorf("refused requests registered %d flows", n)
	}
}

func TestLogoutClosesTheUsersOpenFlowsImmediately(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	other := e.login("bob")
	flow := e.openFlow(c)
	bobFlow := e.openFlow(other)

	rec := e.do("POST", "/auth/logout", cookie(c), origin(testOrigin), csrf(e.csrfToken(c)))

	if rec.Code != http.StatusNoContent {
		t.Fatalf("logout: %d", rec.Code)
	}
	e.expectClosed(flow, session.ErrRevoked, 1)
	e.expectOpen(bobFlow)
}

func TestSessionExpiryClosesFlowsOnTheNextSweep(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	flow := e.openFlow(c)

	e.m.Sweep(context.Background())
	e.expectOpen(flow)

	e.clock.Advance(31 * time.Minute) // idle: the open stream is not user activity
	e.m.Sweep(context.Background())
	e.expectClosed(flow, session.ErrExpired)
	if rec := e.whoami(c); rec.Code != http.StatusUnauthorized {
		t.Fatalf("expired session still accepted: %d", rec.Code)
	}
}

func TestAbsoluteExpiryClosesAFlowOfAnActiveSession(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	flow := e.openFlow(c)
	for i := 1; i <= 19; i++ { // keep the session active up to 7h55
		e.clock.Advance(25 * time.Minute)
		if nc := maybeSessionCookie(e.whoami(c)); nc != nil {
			c = nc
		}
		e.m.Sweep(context.Background())
	}
	e.expectOpen(flow)

	e.clock.Advance(10 * time.Minute) // 8h05, last activity 10 min ago
	e.m.Sweep(context.Background())

	e.expectClosed(flow, session.ErrExpired)
}

func TestRevocationDoneByAnotherReplicaClosesFlowsOnTheNextSweep(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	flow := e.openFlow(c)

	// Another gateway replica logs the user out through the shared store.
	if err := e.store.Store.Revoke(context.Background(), e.store.created[0].ID); err != nil {
		t.Fatal(err)
	}
	e.expectOpen(flow)
	e.m.Sweep(context.Background())

	e.expectClosed(flow, session.ErrRevoked)
}

func TestRevokeSubjectClosesLocalFlows(t *testing.T) {
	e := newEnv(t)
	flow := e.openFlow(e.login("alice"))

	if err := e.m.RevokeSubject(context.Background(), "https://sso.example/realms/r", "alice"); err != nil {
		t.Fatal(err)
	}
	e.expectClosed(flow, session.ErrRevoked)
}

func TestStoreOutageClosesFlowsBecauseValidityCannotBeProven(t *testing.T) {
	e := newEnv(t)
	flow := e.openFlow(e.login("alice"))

	e.store.failing.Store(true)
	e.m.Sweep(context.Background())

	e.expectClosed(flow, session.ErrUnavailable)
}

func TestRotationDoesNotInterruptFlows(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	flow := e.openFlow(c)

	e.clock.Advance(16 * time.Minute)
	if maybeSessionCookie(e.whoami(c)) == nil {
		t.Fatal("expected a rotation")
	}
	e.m.Sweep(context.Background())

	e.expectOpen(flow)
}

func TestReplayOfARotatedCookieClosesFlows(t *testing.T) {
	e := newEnv(t)
	old := e.login("alice")
	flow := e.openFlow(old)
	e.clock.Advance(16 * time.Minute)
	e.whoami(old) // rotates
	e.clock.Advance(time.Minute)

	e.whoami(old) // replay outside the grace

	e.expectClosed(flow, session.ErrRevoked)
}

func TestRunSweepsPeriodicallyAndStopsWithItsContext(t *testing.T) {
	e := newEnv(t, func(c *session.Config) { c.SweepInterval = time.Millisecond })
	flow := e.openFlow(e.login("alice"))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { e.m.Run(ctx); close(done) }()

	e.clock.Advance(time.Hour)

	e.expectClosed(flow, session.ErrExpired)
	cancel()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Run did not stop")
	}
	if _, err := e.store.GetByID(context.Background(), e.store.created[0].ID); !errors.Is(err, session.ErrNotFound) {
		t.Errorf("expired session was not purged: %v", err)
	}
}

func (s touchedDuringRead) GetByID(ctx context.Context, id string) (session.Record, error) {
	rec, err := s.Store.GetByID(ctx, id)
	if err == nil {
		err = s.Store.Touch(ctx, id, rec.LastSeenAt.Add(29*time.Minute))
	}
	return rec, err
}

func TestSweepPreservesFlowWhenAnotherReplicaRenewsActivity(t *testing.T) {
	e := newEnv(t)
	c := e.login("alice")
	flow := e.openFlow(c)
	e.clock.Advance(31 * time.Minute)
	e.store.Store = touchedDuringRead{e.store.Store}
	e.m.Sweep(context.Background())
	e.expectOpen(flow)
	if err := e.m.RevokeSubject(context.Background(), testLogin("alice").Identity.Issuer, "alice"); err != nil {
		t.Fatal(err)
	}
	e.expectClosed(flow, session.ErrRevoked)
}
