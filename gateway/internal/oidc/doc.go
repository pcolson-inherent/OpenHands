// Package oidc implements the gateway side of the Keycloak login (issue #5):
// Authorization Code flow with PKCE, state and nonce, and strict ID token
// verification. It is independent of the gateway router and of the session
// layer; it only needs the standard library, go-oidc and x/oauth2.
//
// # Flow
//
//	GET /auth/login?return_to=/x   -> 302 to Keycloak (code_challenge S256, state, nonce)
//	GET /auth/callback?code&state  -> exchange code, verify ID token,
//	                                  Sessions.CreateSession, 302 to return_to
//
// # Guarantees
//
//   - state and nonce are 256 bit random values, stored server side (keyed by
//     the SHA-256 of the state) and consumed atomically: a callback can be used
//     once, whatever its outcome.
//   - a per login secret in an HttpOnly, Secure, SameSite=Lax cookie binds the
//     transaction to the browser that started it; a replayed callback URL from
//     another browser is refused before the code is exchanged.
//   - the ID token must carry the configured issuer, the client ID as sole audience
//     (and matching azp when present), a valid asymmetric signature from the
//     provider's JWKS, an unexpired "exp", the transaction's nonce and, when
//     present, a matching at_hash.
//   - access, refresh and ID tokens only go to Config.Sessions. They are never
//     written to cookies, headers, bodies or logs.
//   - any failure answers with a generic status and creates no session.
//
// # Wiring (router agnostic)
//
//	auth, err := oidc.New(oidc.Config{
//		Issuer:      "https://sso.example/realms/openhands",
//		ClientID:    "openhands-gateway",
//		RedirectURL: "https://gateway.example/auth/callback",
//		Sessions:    sessionService, // #6: implements oidc.SessionCreator
//		Policy:      tenantPolicy,   // optional: refuse users outside the tenant
//	})
//	mux.Handle("GET /auth/login", auth.LoginHandler())
//	mux.Handle("GET /auth/callback", auth.CallbackHandler())
//
// This package does not start, bypass or configure kagent and does not touch
// the local (non managed) mode: it is only mounted by the managed gateway.
package oidc
