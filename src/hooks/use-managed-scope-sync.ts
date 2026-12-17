import React from "react";
import { useQueryClient } from "@tanstack/react-query";
import { setManagedScope } from "#/api/backend-registry/active-store";
import { managedAccountKey } from "#/api/backend-registry/managed-backend";
import { isGatewayEnabled } from "#/api/gateway/gateway-config";
import { reloadBrowser } from "#/api/gateway/gateway-navigation";
import {
  purgeInactiveManagedQueries,
  purgeManagedBrowserData,
} from "#/api/gateway/managed-purge";
import type { GatewayAccess } from "./query/use-gateway-access";

/**
 * Keeps the backend registry in step with what the gateway says: one backend,
 * for the signed in account and the space the URL opens, and none while the
 * access is being checked, unavailable or refused.
 *
 * - Leaving a space drops queries already without observers. Queries still
 *   observed remain isolated by their keys until normal garbage collection.
 * - A session that is gone drops everything the account cached.
 * - A different account than the one this page showed (changed in another tab)
 *   drops everything and reloads, so nothing held in memory survives.
 */
export function useManagedScopeSync(
  access: GatewayAccess,
  tenantId: string | null,
): void {
  const queryClient = useQueryClient();
  const shownAccount = React.useRef<string | null>(null);
  const shownTenant = React.useRef<string | null>(null);

  const ready = access.status === "ready" ? access.session : null;
  const issuer = ready?.issuer ?? null;
  const subject = ready?.subject ?? null;
  const unauthenticated = access.status === "unauthenticated";

  React.useEffect(() => {
    // The gateway screens only exist in managed mode; stay inert anywhere else.
    if (!isGatewayEnabled()) return;
    if (unauthenticated) {
      shownAccount.current = null;
      shownTenant.current = null;
      purgeManagedBrowserData(queryClient, { keepAccess: true });
      return;
    }
    if (issuer === null || subject === null) {
      // Loading or unavailable: the previous account is not shown meanwhile.
      setManagedScope(null);
      return;
    }

    const account = managedAccountKey({ issuer, subject });
    if (shownAccount.current !== null && shownAccount.current !== account) {
      shownAccount.current = null;
      shownTenant.current = null;
      purgeManagedBrowserData(queryClient, { keepAccess: true });
      reloadBrowser();
      return;
    }
    shownAccount.current = account;

    if (tenantId === null) {
      // The space is gone (left, archived, refused): drop inactive queries.
      if (shownTenant.current !== null)
        purgeInactiveManagedQueries(queryClient);
      shownTenant.current = null;
      setManagedScope(null);
      return;
    }
    if (shownTenant.current !== null && shownTenant.current !== tenantId) {
      purgeInactiveManagedQueries(queryClient);
    }
    shownTenant.current = tenantId;
    setManagedScope({ issuer, subject, tenantId });
  }, [queryClient, unauthenticated, issuer, subject, tenantId]);

  // Leaving managed mode's screens (sign out) leaves no backend behind.
  React.useEffect(() => () => setManagedScope(null), []);
}
