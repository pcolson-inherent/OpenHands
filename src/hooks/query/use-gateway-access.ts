import React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
  GatewayError,
  fetchGatewaySession,
  fetchGatewayTenants,
  isGatewayUnauthenticated,
} from "#/api/gateway/gateway-client";
import type {
  GatewaySession,
  GatewayTenant,
} from "#/api/gateway/gateway-types";
import { GATEWAY_QUERY_KEYS } from "./query-keys";

export type GatewayAccess =
  | { status: "loading" }
  | { status: "unauthenticated" }
  | { status: "unavailable"; retry: () => void }
  | {
      status: "ready";
      session: GatewaySession;
      tenants: GatewayTenant[];
      /** The gateway's explicit `can_create_group`; `false` unless it said `true`. */
      canCreateGroup: boolean;
    };

/** `setTimeout` cannot wait longer than a signed 32 bit number of milliseconds. */
const MAX_TIMER_DELAY_MS = 2 ** 31 - 1;

// Authorisation must be re-checked on every load and every return to the tab,
// and a failed check must not leave earlier data on screen: nothing is cached
// once the screen is gone, and nothing is retried silently.
const FRESH_ACCESS_QUERY_OPTIONS = {
  retry: false,
  gcTime: 0,
  staleTime: 0,
  refetchOnMount: "always",
  refetchOnWindowFocus: true,
  refetchOnReconnect: true,
  meta: { disableToast: true },
} as const;

function useIsPast(deadlineMs: number | null): boolean {
  const [now, setNow] = React.useState(() => Date.now());

  React.useEffect(() => {
    if (deadlineMs === null || now >= deadlineMs) return undefined;
    const remaining = deadlineMs - Date.now();
    if (remaining <= 0) {
      setNow(Date.now());
      return undefined;
    }
    const timer = setTimeout(
      () => setNow(Date.now()),
      Math.min(remaining, MAX_TIMER_DELAY_MS),
    );
    return () => clearTimeout(timer);
  }, [deadlineMs, now]);

  return deadlineMs !== null && now >= deadlineMs;
}

/**
 * What the signed in account may do in managed mode: its session and the
 * spaces the gateway lists for it. The only source is the gateway; any failure
 * is shown as such and never turned into access.
 */
export function useGatewayAccess(): GatewayAccess {
  const queryClient = useQueryClient();
  const access = useQuery({
    queryKey: GATEWAY_QUERY_KEYS.access,
    queryFn: async () => {
      // Another tab can replace the shared session cookie during the list
      // request. Publish the identity and spaces together after verification.
      const before = await fetchGatewaySession();
      if (before.expiresAt <= Date.now())
        throw new GatewayError("unauthenticated");
      const { tenants, canCreateGroup } = await fetchGatewayTenants();
      const session = await fetchGatewaySession();
      if (session.expiresAt <= Date.now())
        throw new GatewayError("unauthenticated");
      if (
        before.issuer !== session.issuer ||
        before.subject !== session.subject ||
        before.csrfToken !== session.csrfToken
      ) {
        throw new GatewayError("unavailable");
      }
      return { session, tenants, canCreateGroup };
    },
    ...FRESH_ACCESS_QUERY_OPTIONS,
  });
  const expired = useIsPast(access.data?.session.expiresAt ?? null);
  const retry = React.useCallback(() => {
    void queryClient.resetQueries({ queryKey: GATEWAY_QUERY_KEYS.all });
  }, [queryClient]);

  if (access.isFetching) return { status: "loading" };
  if (isGatewayUnauthenticated(access.error))
    return { status: "unauthenticated" };
  if (access.isError || access.isPaused)
    return { status: "unavailable", retry };
  if (!access.data) return { status: "loading" };
  if (expired) return { status: "unauthenticated" };
  return { status: "ready", ...access.data };
}
