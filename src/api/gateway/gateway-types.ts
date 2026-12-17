export type GatewayTenantKind = "personal" | "group";
export type GatewayTenantRole = "owner" | "admin" | "member" | "reader";

/** One space the signed in account may open (`GET /v1/tenants`). */
export interface GatewayTenant {
  /** Canonical lowercase UUID. */
  id: string;
  kind: GatewayTenantKind;
  /** Group name; `null` for a personal space, which the client labels itself. */
  name: string | null;
  role: GatewayTenantRole;
}

/** The signed in account (`GET /auth/session`). The gateway never sends a provider token. */
export interface GatewaySession {
  issuer: string;
  subject: string;
  email: string | null;
  name: string | null;
  preferredUsername: string | null;
  /** Epoch milliseconds of `expires_at`. */
  expiresAt: number;
  /** Echoed in `X-CSRF-Token` on every mutation. */
  csrfToken: string;
}

export interface GatewayLogoutResult {
  /** Provider logout URL to follow, when the gateway relays one. */
  redirect: string | null;
}
