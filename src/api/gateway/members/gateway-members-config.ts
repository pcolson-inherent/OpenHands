/**
 * Same-origin routes of the managed gateway. They live at the origin root, not
 * under the Canvas base path, and the origin is never configurable: the
 * browser only ever talks to the gateway that served the page.
 */
export const GATEWAY_MEMBERS_SESSION_PATH = "/auth/session";
export const GATEWAY_MEMBERS_TENANTS_PATH = "/v1/tenants";
export const GATEWAY_MEMBERS_COLLECTION_SEGMENT = "members";
export const GATEWAY_MEMBERS_TRANSFER_SEGMENT = "ownership-transfer";

/** The session's CSRF token, echoed on every mutation. */
export const GATEWAY_MEMBERS_CSRF_HEADER = "X-CSRF-Token";

export const GATEWAY_MEMBERS_QUERY_KEYS = {
  all: ["gateway-members"] as const,
  list: (tenantId: string) => ["gateway-members", tenantId] as const,
};
