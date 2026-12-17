import {
  GATEWAY_CSRF_HEADER,
  GATEWAY_HTTP_STATUS,
  GATEWAY_MEMBERS_SEGMENT,
  GATEWAY_OWNERSHIP_TRANSFER_SEGMENT,
  GATEWAY_ROLES,
  GATEWAY_SESSION_PATH,
  GATEWAY_TENANTS_PATH,
} from "../gateway-config";
import type {
  GatewayAssignableRole,
  GatewayMember,
  GatewayMemberList,
  GatewayMemberRole,
  GatewayMemberSource,
  GatewayMembersActor,
  GatewayMembersCommand,
  GatewayMembersFailure,
} from "./gateway-members-types";

const {
  unauthorized: HTTP_UNAUTHORIZED,
  forbidden: HTTP_FORBIDDEN,
  notFound: HTTP_NOT_FOUND,
  conflict: HTTP_CONFLICT,
  badRequest: HTTP_BAD_REQUEST,
  payloadTooLarge: HTTP_PAYLOAD_TOO_LARGE,
  unsupportedMediaType: HTTP_UNSUPPORTED_MEDIA_TYPE,
} = GATEWAY_HTTP_STATUS;

const CANONICAL_UUID =
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const NIL_UUID = "00000000-0000-0000-0000-000000000000";

const ROLES: readonly GatewayMemberRole[] = GATEWAY_ROLES;
const ASSIGNABLE_ROLES: readonly GatewayAssignableRole[] = [
  "admin",
  "member",
  "reader",
];
const SOURCES: readonly GatewayMemberSource[] = ["manual", "synced"];

/**
 * A failed gateway call. The message is fixed: nothing the server said (title,
 * detail, request id) is ever kept or shown, only the closed `failure` reason.
 */
export class GatewayMembersError extends Error {
  readonly failure: GatewayMembersFailure;

  readonly status: number | null;

  constructor(failure: GatewayMembersFailure, status: number | null = null) {
    super(`gateway members ${failure}`);
    this.name = "GatewayMembersError";
    this.failure = failure;
    this.status = status;
  }
}

export function getGatewayMembersFailure(
  error: unknown,
): GatewayMembersFailure {
  return error instanceof GatewayMembersError ? error.failure : "unavailable";
}

/** The only form the gateway accepts for tenant and account identifiers. */
export function isCanonicalGatewayUuid(value: unknown): value is string {
  return (
    typeof value === "string" &&
    CANONICAL_UUID.test(value) &&
    value !== NIL_UUID
  );
}

type JsonObject = Record<string, unknown>;

const isObject = (value: unknown): value is JsonObject =>
  typeof value === "object" && value !== null && !Array.isArray(value);

const nonEmptyString = (value: unknown): value is string =>
  typeof value === "string" && value.length > 0;

const isRole = (value: unknown): value is GatewayMemberRole =>
  ROLES.includes(value as GatewayMemberRole);

const isAssignableRole = (value: unknown): value is GatewayAssignableRole =>
  ASSIGNABLE_ROLES.includes(value as GatewayAssignableRole);

const unavailable = () => new GatewayMembersError("unavailable");

function gatewayUrl(path: string): string {
  // The page origin and nothing else: the gateway is never configurable.
  return new URL(path, window.location.origin).toString();
}

function tenantPath(tenantId: string, ...segments: string[]): string {
  return [GATEWAY_TENANTS_PATH, tenantId, ...segments]
    .map((segment, index) =>
      index === 0 ? segment : `/${encodeURIComponent(segment)}`,
    )
    .join("");
}

async function send(path: string, init: RequestInit): Promise<Response> {
  try {
    return await fetch(gatewayUrl(path), {
      credentials: "same-origin",
      cache: "no-store",
      ...init,
    });
  } catch (error) {
    // A cancelled query is not an outage.
    if (init.signal?.aborted) throw error;
    throw unavailable();
  }
}

async function readProblemCode(response: Response): Promise<string | null> {
  try {
    const body: unknown = await response.json();
    return isObject(body) && nonEmptyString(body.code) ? body.code : null;
  } catch {
    return null;
  }
}

async function failureOf(response: Response): Promise<GatewayMembersError> {
  const { status } = response;
  if (status === HTTP_UNAUTHORIZED) {
    return new GatewayMembersError("unauthenticated", status);
  }
  const code = await readProblemCode(response);
  switch (status) {
    case HTTP_FORBIDDEN:
      return new GatewayMembersError(
        code === "invalid_csrf_token" || code === "origin_not_allowed"
          ? "security_check"
          : "forbidden",
        status,
      );
    case HTTP_NOT_FOUND:
      return new GatewayMembersError("not_found", status);
    case HTTP_CONFLICT:
      if (code === "owner_must_transfer" || code === "synced_membership") {
        return new GatewayMembersError(code, status);
      }
      return new GatewayMembersError("conflict", status);
    case HTTP_BAD_REQUEST:
    case HTTP_PAYLOAD_TOO_LARGE:
    case HTTP_UNSUPPORTED_MEDIA_TYPE:
      return new GatewayMembersError("invalid_request", status);
    default:
      return new GatewayMembersError("unavailable", status);
  }
}

interface MembersSession extends GatewayMembersActor {
  csrfToken: string;
  expiresAt: number;
}

async function fetchSession(signal?: AbortSignal): Promise<MembersSession> {
  const response = await send(GATEWAY_SESSION_PATH, {
    headers: { Accept: "application/json" },
    signal,
  });
  if (!response.ok) throw await failureOf(response);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw unavailable();
  }
  if (
    !isObject(body) ||
    !nonEmptyString(body.issuer) ||
    !nonEmptyString(body.subject) ||
    !nonEmptyString(body.csrf_token) ||
    typeof body.expires_at !== "string"
  ) {
    throw unavailable();
  }
  const expiresAt = Date.parse(body.expires_at);
  if (Number.isNaN(expiresAt)) throw unavailable();
  // A session that already ended must not be used, whatever the server says.
  if (expiresAt <= Date.now()) {
    throw new GatewayMembersError("unauthenticated");
  }
  return {
    issuer: body.issuer,
    subject: body.subject,
    csrfToken: body.csrf_token,
    expiresAt,
  };
}

const sameActor = (a: GatewayMembersActor, b: GatewayMembersActor): boolean =>
  a.issuer === b.issuer && a.subject === b.subject;

function parseMember(entry: unknown): GatewayMember {
  if (
    !isObject(entry) ||
    !isCanonicalGatewayUuid(entry.user_id) ||
    !isRole(entry.role) ||
    typeof entry.current !== "boolean" ||
    !Array.isArray(entry.sources)
  ) {
    throw unavailable();
  }
  const manualRole = entry.manual_role ?? null;
  const syncedRole = entry.synced_role ?? null;
  if (
    (manualRole !== null && !isRole(manualRole)) ||
    (syncedRole !== null && !isAssignableRole(syncedRole))
  ) {
    throw unavailable();
  }
  const sources = entry.sources as unknown[];
  const hasManual = sources.includes("manual");
  const hasSynced = sources.includes("synced");
  if (
    sources.length === 0 ||
    sources.length !== new Set(sources).size ||
    !sources.every((source) =>
      SOURCES.includes(source as GatewayMemberSource),
    ) ||
    hasManual !== (manualRole !== null) ||
    hasSynced !== (syncedRole !== null)
  ) {
    throw unavailable();
  }
  // The effective role is the strongest active grant, never anything else.
  const strongest = [manualRole, syncedRole]
    .filter((role): role is GatewayMemberRole => role !== null)
    .sort((a, b) => ROLES.indexOf(a) - ROLES.indexOf(b))[0];
  if (entry.role !== strongest) throw unavailable();
  return {
    userId: entry.user_id,
    role: entry.role,
    manualRole,
    syncedRole,
    sources: sources as GatewayMemberSource[],
    current: entry.current,
  };
}

function parseMembers(body: unknown, tenantId: string): GatewayMember[] {
  if (
    !isObject(body) ||
    body.tenant_id !== tenantId ||
    !Array.isArray(body.members)
  ) {
    throw unavailable();
  }
  const members = body.members.map(parseMember);
  const ids = new Set(members.map((member) => member.userId));
  if (ids.size !== members.length) throw unavailable();
  if (members.filter((member) => member.current).length > 1) {
    throw unavailable();
  }
  return members;
}

function requireTenant(tenantId: string) {
  if (!isCanonicalGatewayUuid(tenantId)) {
    throw new GatewayMembersError("invalid_request");
  }
}

/**
 * Reads the members of one group. The identity of the session is read before
 * and after the list: if it changed meanwhile the result is refused, so a list
 * is never attributed to the wrong account. When the caller says which account
 * its screen is for (`expectedActor`), a session of any other account is
 * refused before the list is even requested.
 */
export async function loadGatewayMembers(
  tenantId: string,
  signal?: AbortSignal,
  expectedActor?: GatewayMembersActor,
): Promise<GatewayMemberList> {
  requireTenant(tenantId);
  const before = await fetchSession(signal);
  if (expectedActor && !sameActor(before, expectedActor)) {
    throw new GatewayMembersError("account_changed");
  }
  const response = await send(tenantPath(tenantId, GATEWAY_MEMBERS_SEGMENT), {
    headers: { Accept: "application/json" },
    signal,
  });
  if (!response.ok) throw await failureOf(response);
  let body: unknown;
  try {
    body = await response.json();
  } catch {
    throw unavailable();
  }
  const members = parseMembers(body, tenantId);
  const after = await fetchSession(signal);
  if (!sameActor(before, after) || before.csrfToken !== after.csrfToken) {
    throw new GatewayMembersError("account_changed");
  }
  return {
    tenantId,
    actor: { issuer: before.issuer, subject: before.subject },
    members,
  };
}

interface Route {
  method: "POST" | "PATCH" | "DELETE";
  path: string;
  body?: JsonObject;
}

function routeOf(tenantId: string, command: GatewayMembersCommand): Route {
  if (!isCanonicalGatewayUuid(command.userId)) {
    throw new GatewayMembersError("invalid_request");
  }
  const collection = tenantPath(tenantId, GATEWAY_MEMBERS_SEGMENT);
  switch (command.type) {
    case "add":
      if (!isAssignableRole(command.role)) {
        throw new GatewayMembersError("invalid_request");
      }
      return {
        method: "POST",
        path: collection,
        body: { user_id: command.userId, role: command.role },
      };
    case "change-role":
      if (!isAssignableRole(command.role)) {
        throw new GatewayMembersError("invalid_request");
      }
      return {
        method: "PATCH",
        path: `${collection}/${encodeURIComponent(command.userId)}`,
        body: { role: command.role },
      };
    case "remove":
      return {
        method: "DELETE",
        path: `${collection}/${encodeURIComponent(command.userId)}`,
      };
    case "transfer":
      return {
        method: "POST",
        path: tenantPath(tenantId, GATEWAY_OWNERSHIP_TRANSFER_SEGMENT),
        body: { user_id: command.userId },
      };
    default:
      throw new GatewayMembersError("invalid_request");
  }
}

/**
 * Sends one membership mutation. The account and tenant are never part of the
 * body: the gateway takes the actor from its session and the tenant from the
 * path. The CSRF token is read from the live session right before the call,
 * and nothing is sent if that session belongs to another account than the one
 * the caller read the list for.
 */
export async function runGatewayMembersCommand({
  tenantId,
  actor,
  command,
}: {
  tenantId: string;
  actor: GatewayMembersActor;
  command: GatewayMembersCommand;
}): Promise<void> {
  requireTenant(tenantId);
  const route = routeOf(tenantId, command);
  const session = await fetchSession();
  if (!sameActor(session, actor)) {
    throw new GatewayMembersError("account_changed");
  }
  const headers: Record<string, string> = {
    Accept: "application/json",
    [GATEWAY_CSRF_HEADER]: session.csrfToken,
  };
  if (route.body) headers["Content-Type"] = "application/json";
  const response = await send(route.path, {
    method: route.method,
    headers,
    body: route.body ? JSON.stringify(route.body) : undefined,
  });
  if (!response.ok) throw await failureOf(response);
}
