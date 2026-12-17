// Package session implements the managed-mode web sessions of the gateway
// (issue #6): what happens after oidc (#5) has verified a login and before any
// request reaches the tenant authorisation and kagent.
//
// It is independent of the router and of the database. It talks to storage
// only through Store (a bounded MemoryStore ships for tests and single replica
// setups; the durable one belongs to #4 and must pass
// sessiontest.RunStoreContract) and plugs into the other lots through the two
// seams they already define: oidc.SessionCreator and httpapi.Authenticator.
//
// # Guarantees
//
//   - The browser holds one opaque cookie, "__Host-gateway-session" (Secure,
//     HttpOnly, SameSite=Lax, Path=/, no Domain): 256 random bits and nothing
//     else. No OIDC token, claim or identifier ever reaches a cookie, a header,
//     a body or a log.
//   - The store sees the SHA-256 digest of that value, never the value, and the
//     access, refresh and ID tokens only AES-256-GCM sealed under TokenKey and
//     bound to the session id: a database leak yields neither usable cookies
//     nor tokens.
//   - Sessions are revocable: logout, RevokeSubject, replay detection and expiry
//     delete the record; the cookie is refused from then on.
//   - Absolute expiry (AbsoluteTTL, default 8h, never extended) and idle expiry
//     (IdleTTL, default 30m, renewed by use) are enforced on every request.
//   - The cookie value is rotated every RotateAfter (default 15m) and at every
//     login (an existing session presented at login is revoked: no fixation).
//     The previous value stays valid RotationGrace (default 10s) for requests in
//     flight; presenting it later is a replay and revokes the whole session.
//   - Mutations (anything but GET, HEAD, OPTIONS, TRACE) with a session need an
//     allowed Origin and the session's CSRF token in X-CSRF-Token. Streams
//     (SSE, WebSocket) need an allowed Origin, mandatory on a WebSocket
//     handshake.
//   - Ending a session cancels the context of its open flows (cause ErrRevoked,
//     ErrExpired or ErrUnavailable): at once on this replica, at the next Sweep
//     for a revocation made on another one, and when the store cannot answer.
//   - Any store failure is "unavailable", never "authenticated".
//
// # What this package does not do
//
// It never calls kagent, never executes or delegates anything and does not
// decide tenant access: the session carries identity (issuer, subject), not a
// tenant, so tenant membership is evaluated by the Authorizer on every request
// and a revoked membership takes effect immediately. Identity headers sent by
// the browser are never read. It does not refresh provider tokens and does not
// implement provider back-channel logout (Profile.ProviderSessionID and
// Manager.RevokeSubject are the hooks for it).
//
// # Wiring
//
//	sessions, _ := session.New(session.Config{
//		Store:          store,               // #4; session.NewMemoryStore(n) meanwhile
//		TokenKey:       key,                 // 32 bytes from a secret, same on all replicas
//		AllowedOrigins: []string{"https://canvas.example"},
//	})
//	auth, _ := oidc.New(oidc.Config{ /* ... */ Sessions: sessions })
//
//	mux.Handle("GET /auth/login", auth.LoginHandler())
//	mux.Handle("GET /auth/callback", auth.CallbackHandler())
//	mux.Handle("GET /auth/session", sessions.SessionHandler()) // profile + CSRF token
//	mux.Handle("POST /auth/logout", sessions.LogoutHandler())
//	mux.Handle("GET /tenants/{tenant_id}/events", sessions.Stream(eventsHandler))
//	handler := sessions.Middleware(mux)              // outermost
//	httpapi.Deps{Authenticator: sessions, ...}        // the httpapi seam
//	go sessions.Run(ctx)                              // sweep flows, purge dead sessions
//
// Middleware must wrap everything: Authenticate, SessionHandler, LogoutHandler
// and Stream answer unavailable when it did not run, so a wiring mistake fails
// closed instead of skipping CSRF, Origin and rotation.
package session
