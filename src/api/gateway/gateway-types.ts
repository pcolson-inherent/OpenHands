import type { GATEWAY_ROLES } from "./gateway-config";
export type GatewayTenantKind = "personal" | "group";
export type GatewayTenantRole = (typeof GATEWAY_ROLES)[number];

/** One space the signed in account may open (`GET /v1/tenants`). */
export interface GatewayTenant {
  /** Canonical lowercase UUID. */
  id: string;
  kind: GatewayTenantKind;
  /** Group name; `null` for a personal space, which the client labels itself. */
  name: string | null;
  role: GatewayTenantRole;
}

/**
 * The answer of `GET /v1/tenants`: the spaces the account may open and whether
 * it may create a group. The capability is the gateway's explicit
 * `can_create_group: true`; anything else, including its absence, is `false`.
 */
export interface GatewayTenantList {
  tenants: GatewayTenant[];
  canCreateGroup: boolean;
}

/** A group as returned by the lifecycle writes (`/v1/groups`). */
export interface GatewayGroup {
  /** Canonical lowercase UUID, stable across renames. */
  id: string;
  name: string;
  archived: boolean;
}

/**
 * Why a group write was refused. `denied` covers 403 (role, Origin or CSRF)
 * and 404, which the gateway deliberately does not tell apart. `conflict` is a
 * 409 (archived group, ownership rule). `invalid_name` is a 400 on the name.
 * Everything else, including a malformed refusal, is `unavailable`.
 */
export type GatewayMutationReason =
  "invalid_name" | "denied" | "conflict" | "synced_membership" | "unavailable";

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
