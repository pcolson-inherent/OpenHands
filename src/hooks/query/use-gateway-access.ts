import React from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import {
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
  | { status: "ready"; session: GatewaySession; tenants: GatewayTenant[] };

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
    if (deadlineMs === null) return undefined;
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
  const session = useQuery({
    queryKey: GATEWAY_QUERY_KEYS.session,
    queryFn: fetchGatewaySession,
    ...FRESH_ACCESS_QUERY_OPTIONS,
  });
  const tenants = useQuery({
    queryKey: GATEWAY_QUERY_KEYS.tenants,
    queryFn: fetchGatewayTenants,
    enabled: session.isSuccess,
    ...FRESH_ACCESS_QUERY_OPTIONS,
  });
  const expired = useIsPast(session.data?.expiresAt ?? null);

  const retry = React.useCallback(() => {
    void queryClient.resetQueries({ queryKey: GATEWAY_QUERY_KEYS.all });
  }, [queryClient]);

  if (
    expired ||
    isGatewayUnauthenticated(session.error) ||
    isGatewayUnauthenticated(tenants.error)
  ) {
    return { status: "unauthenticated" };
  }
  if (session.isError || tenants.isError) {
    return { status: "unavailable", retry };
  }
  if (session.data === undefined || tenants.data === undefined) {
    return { status: "loading" };
  }
  return { status: "ready", session: session.data, tenants: tenants.data };
}
