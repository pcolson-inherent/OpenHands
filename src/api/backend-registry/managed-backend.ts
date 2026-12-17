import { isGatewayEnabled } from "../gateway/gateway-config";
import type { Backend, ManagedScope } from "./types";

export type { ManagedScope };

export const MANAGED_BACKEND_NAME = "Managed space";

const MANAGED_BACKEND_ID_PREFIX = "managed";

/** Whether the registry runs in managed mode: only gateway-provided data counts. */
export function isManagedRegistry(): boolean {
  return isGatewayEnabled();
}

/** Identifies one account across issuers; never shared between two accounts. */
export function managedAccountKey(
  scope: Pick<ManagedScope, "issuer" | "subject">,
): string {
  return `${encodeURIComponent(scope.issuer)}:${encodeURIComponent(scope.subject)}`;
}

/**
 * Every backend-keyed cache (queries, drafts, last conversation, ...) embeds
 * the backend id, so putting the account and the space in the id keeps them
 * from ever being shared across accounts or spaces. `encodeURIComponent`
 * escapes `:`, so two different scopes can never produce the same id.
 */
export function managedBackendId(scope: ManagedScope): string {
  return `${MANAGED_BACKEND_ID_PREFIX}:${managedAccountKey(scope)}:${scope.tenantId.toLowerCase()}`;
}

/**
 * The only backend managed mode has. It carries no host and no key: the
 * browser reaches the gateway on its own origin and kagent runs behind it.
 */
export function makeManagedBackend(scope: ManagedScope): Backend {
  return {
    id: managedBackendId(scope),
    name: MANAGED_BACKEND_NAME,
    host: "",
    apiKey: "",
    kind: "cloud",
    authMode: "cookie",
    managedScope: { ...scope, tenantId: scope.tenantId.toLowerCase() },
  };
}
