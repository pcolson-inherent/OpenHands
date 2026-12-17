import {
  GATEWAY_CSRF_HEADER,
  GATEWAY_LOGIN_PATH,
  GATEWAY_LOGOUT_PATH,
  GATEWAY_RETURN_TO_PARAM,
  GATEWAY_SESSION_PATH,
  GATEWAY_TENANTS_PATH,
} from "./gateway-config";
import type {
  GatewayLogoutResult,
  GatewaySession,
  GatewayTenant,
  GatewayTenantKind,
  GatewayTenantRole,
} from "./gateway-types";

const HTTP_UNAUTHORIZED = 401;
const HTTP_NO_CONTENT = 204;

export type GatewayFailure = "unauthenticated" | "unavailable";

/**
 * Every gateway failure is one of two things: the account is not (or no
 * longer) authenticated, or the gateway cannot answer. Anything unexpected,
 * including a body that does not match the contract, is "unavailable": the
 * client never guesses its way to an authenticated or authorised state.
 */
export class GatewayError extends Error {
  readonly failure: GatewayFailure;

  readonly status: number | null;

  constructor(failure: GatewayFailure, status: number | null = null) {
    super(`gateway ${failure}`);
    this.name = "GatewayError";
    this.failure = failure;
    this.status = status;
  }
}

export function isGatewayUnauthenticated(error: unknown): boolean {
  return error instanceof GatewayError && error.failure === "unauthenticated";
}

const TENANT_KINDS: readonly GatewayTenantKind[] = ["personal", "group"];
const TENANT_ROLES: readonly GatewayTenantRole[] = [
  "owner",
  "admin",
  "member",
  "reader",
];

type JsonObject = Record<string, unknown>;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const nonEmptyString = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0;

const optionalString = (value: unknown): string | null =>
  nonEmptyString(value) ? value : null;

function gatewayUrl(path: string): string {
  // An absolute URL on the page origin: same origin only, never configurable.
  return new URL(path, window.location.origin).toString();
}

async function request(path: string, init: RequestInit): Promise<Response> {
  let response: Response;
  try {
    response = await fetch(gatewayUrl(path), {
      credentials: "same-origin",
      cache: "no-store",
      ...init,
    });
  } catch {
    throw new GatewayError("unavailable");
  }
  if (response.status === HTTP_UNAUTHORIZED) {
    throw new GatewayError("unauthenticated", response.status);
  }
  return response;
}

async function readJson(response: Response): Promise<unknown> {
  if (!response.ok) throw new GatewayError("unavailable", response.status);
  try {
    return await response.json();
  } catch {
    throw new GatewayError("unavailable", response.status);
  }
}

function parseSession(body: unknown): GatewaySession {
  if (
    !isObject(body) ||
    !nonEmptyString(body.issuer) ||
    !nonEmptyString(body.subject) ||
    !nonEmptyString(body.csrf_token) ||
    typeof body.expires_at !== "string"
  ) {
    throw new GatewayError("unavailable");
  }
  const expiresAt = Date.parse(body.expires_at);
  if (Number.isNaN(expiresAt)) throw new GatewayError("unavailable");
  return {
    issuer: body.issuer,
    subject: body.subject,
    email: optionalString(body.email),
    name: optionalString(body.name),
    preferredUsername: optionalString(body.preferred_username),
    expiresAt,
    csrfToken: body.csrf_token,
  };
}

function parseTenant(entry: unknown): GatewayTenant {
  if (
    !isObject(entry) ||
    !nonEmptyString(entry.id) ||
    !TENANT_KINDS.includes(entry.kind as GatewayTenantKind) ||
    !TENANT_ROLES.includes(entry.role as GatewayTenantRole)
  ) {
    throw new GatewayError("unavailable");
  }
  const kind = entry.kind as GatewayTenantKind;
  // A group always has a name; a personal space has none (the client labels it).
  if (kind === "group" && !nonEmptyString(entry.name)) {
    throw new GatewayError("unavailable");
  }
  return {
    id: entry.id.toLowerCase(),
    kind,
    name: kind === "group" ? (entry.name as string) : null,
    role: entry.role as GatewayTenantRole,
  };
}

function parseTenants(body: unknown): GatewayTenant[] {
  if (!isObject(body) || !Array.isArray(body.tenants)) {
    throw new GatewayError("unavailable");
  }
  return body.tenants.map(parseTenant);
}

export async function fetchGatewaySession(): Promise<GatewaySession> {
  const response = await request(GATEWAY_SESSION_PATH, {
    headers: { Accept: "application/json" },
  });
  return parseSession(await readJson(response));
}

export async function fetchGatewayTenants(): Promise<GatewayTenant[]> {
  const response = await request(GATEWAY_TENANTS_PATH, {
    headers: { Accept: "application/json" },
  });
  return parseTenants(await readJson(response));
}

const isHttpUrl = (value: unknown): value is string => {
  if (!nonEmptyString(value)) return false;
  try {
    const { protocol } = new URL(value);
    return protocol === "https:" || protocol === "http:";
  } catch {
    return false;
  }
};

/**
 * Ends the gateway session. A 401 here means the session was already gone, which
 * is the state the caller wants, so only a refusal or an outage throws.
 */
export async function logoutFromGateway(
  csrfToken: string,
): Promise<GatewayLogoutResult> {
  let response: Response;
  try {
    response = await request(GATEWAY_LOGOUT_PATH, {
      method: "POST",
      headers: { [GATEWAY_CSRF_HEADER]: csrfToken },
    });
  } catch (error) {
    if (error instanceof GatewayError && error.failure === "unauthenticated") {
      return { redirect: null };
    }
    throw error;
  }
  if (response.status === HTTP_NO_CONTENT) return { redirect: null };
  const body = await readJson(response);
  return {
    redirect: isObject(body) && isHttpUrl(body.redirect) ? body.redirect : null,
  };
}

const ASCII_CONTROL_LIMIT = 0x20;
const ASCII_DELETE = 0x7f;

/** Mirrors the gateway rule: an absolute local path, no scheme, host, `//` or backslash. */
function isLocalPath(path: string): boolean {
  if (!path.startsWith("/")) return false;
  if (path[1] === "/" || path[1] === "\\") return false;
  for (let index = 0; index < path.length; index += 1) {
    const code = path.charCodeAt(index);
    if (code < ASCII_CONTROL_LIMIT || code === ASCII_DELETE) return false;
    if (path[index] === "\\") return false;
  }
  return true;
}

/** Login URL; `returnTo` is where the gateway sends the browser after sign in. */
export function buildGatewayLoginUrl(returnTo?: string): string {
  if (!returnTo || !isLocalPath(returnTo)) return GATEWAY_LOGIN_PATH;
  return `${GATEWAY_LOGIN_PATH}?${GATEWAY_RETURN_TO_PARAM}=${encodeURIComponent(returnTo)}`;
}
