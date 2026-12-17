import type { QueryClient } from "@tanstack/react-query";
import { setManagedScope } from "../backend-registry/active-store";
import { GATEWAY_QUERY_KEYS } from "#/hooks/query/query-keys";
import { isGatewayEnabled } from "./gateway-config";
import { purgeManagedBrowserStorage } from "./managed-storage";

interface PurgeOptions {
  /**
   * Keep the gateway access query. A screen that still observes it would
   * otherwise start a new check as soon as it is removed.
   */
  keepAccess?: boolean;
}

/**
 * Forgets everything the signed in account left in this browser: the backend
 * registry scope, every cached query and stored Canvas data. Managed mode only.
 */
export function purgeManagedBrowserData(
  queryClient: QueryClient,
  { keepAccess = false }: PurgeOptions = {},
): void {
  if (!isGatewayEnabled()) return;
  setManagedScope(null);
  if (keepAccess) {
    queryClient.removeQueries({
      predicate: (query) => !isGatewayAccessKey(query.queryKey),
    });
  } else {
    queryClient.clear();
  }
  purgeManagedBrowserStorage();
}

/**
 * Drops the data of the space that was just left. Queries something still
 * observes (the screen of the new space) are kept, as is the access answer.
 */
export function purgeInactiveManagedQueries(queryClient: QueryClient): void {
  queryClient.removeQueries({
    predicate: (query) =>
      query.getObserversCount() === 0 && !isGatewayAccessKey(query.queryKey),
  });
}

function isGatewayAccessKey(queryKey: readonly unknown[]): boolean {
  return GATEWAY_QUERY_KEYS.access.every(
    (part, index) => queryKey[index] === part,
  );
}
