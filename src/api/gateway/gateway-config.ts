/**
 * Managed mode is a separate way of running Canvas: the browser talks to the
 * tenant gateway on its own origin and nothing runs outside kagent. It is off
 * unless the build explicitly sets `VITE_GATEWAY_ENABLED=true`. It never turns
 * itself on as a fallback, and it never falls back to the local mode either.
 */
const GATEWAY_ENABLED_VALUE = "true";

export function isGatewayEnabled(): boolean {
  return import.meta.env.VITE_GATEWAY_ENABLED === GATEWAY_ENABLED_VALUE;
}

/** Same-origin gateway routes. They live at the origin root, not under the Canvas base path. */
export const GATEWAY_SESSION_PATH = "/auth/session";
export const GATEWAY_LOGIN_PATH = "/auth/login";
export const GATEWAY_LOGOUT_PATH = "/auth/logout";
export const GATEWAY_TENANTS_PATH = "/v1/tenants";
export const GATEWAY_GROUPS_PATH = "/v1/groups";
/** Path segments below `/v1/tenants/{id}` for the member routes. */
export const GATEWAY_MEMBERS_SEGMENT = "members";
export const GATEWAY_OWNERSHIP_TRANSFER_SEGMENT = "ownership-transfer";

export const GATEWAY_CSRF_HEADER = "X-CSRF-Token";
export const GATEWAY_RETURN_TO_PARAM = "return_to";

/** The gateway counts runes; a longer name is refused as `invalid_name`. */
export const GATEWAY_GROUP_NAME_MAX_LENGTH = 100;

/** Every role, strongest first: the order the gateway ranks them in. */
export const GATEWAY_ROLES = ["owner", "admin", "member", "reader"] as const;

/** The HTTP statuses the gateway answers with, shared by its clients. */
export const GATEWAY_HTTP_STATUS = {
  badRequest: 400,
  unauthorized: 401,
  forbidden: 403,
  notFound: 404,
  conflict: 409,
  payloadTooLarge: 413,
  unsupportedMediaType: 415,
  noContent: 204,
} as const;
