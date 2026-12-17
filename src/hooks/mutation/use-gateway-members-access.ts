import React from "react";
import { useQueryClient } from "@tanstack/react-query";
import type {
  GatewaySession,
  GatewayTenant,
} from "#/api/gateway/gateway-types";
import type { GatewayMembersAccessChange } from "#/api/gateway/members/gateway-members-types";
import { GATEWAY_QUERY_KEYS } from "#/hooks/query/query-keys";
import type { GatewayGroupNotice } from "./use-gateway-group-actions";

const NOTICES: Record<
  Exclude<GatewayMembersAccessChange, "stale">,
  GatewayGroupNotice
> = {
  transferred: { kind: "done", action: "transferred" },
  denied: { kind: "refused", reason: "denied" },
  conflict: { kind: "refused", reason: "conflict" },
};

/** What a members screen read its answer for: one account, one group, one role. */
export function gatewayMembersScope(
  session: GatewaySession,
  tenant: GatewayTenant,
): string {
  return [session.issuer, session.subject, tenant.id, tenant.role].join("|");
}

interface Options {
  /** `null` clears the previous notice; the same owner as the group writes. */
  onNotice: (notice: GatewayGroupNotice | null) => void;
}

/**
 * Keeps the access the screen shows in step with what the members screen
 * learns. Like the group writes, it lives in the always mounted owner: access
 * revalidation replaces the page, so a members screen cannot outlive it.
 *
 * Changes the account caused itself (a transfer) and refusals of a write are
 * user driven, so each one revalidates. A refused read or an ended session is
 * reported by the screen on its own, and a revalidation that leaves the same
 * account, group and role in place would only mount the screen into the same
 * refusal: each such scope revalidates once and then shows the refusal.
 */
export function useGatewayMembersAccess({ onNotice }: Options) {
  const queryClient = useQueryClient();
  const revalidatedScopes = React.useRef(new Set<string>());

  const revalidate = React.useCallback(
    () =>
      queryClient.invalidateQueries({ queryKey: GATEWAY_QUERY_KEYS.access }),
    [queryClient],
  );

  const revalidateOnce = React.useCallback(
    (scope: string) => {
      if (revalidatedScopes.current.has(scope)) return;
      revalidatedScopes.current.add(scope);
      void revalidate();
    },
    [revalidate],
  );

  const onAccessChanged = React.useCallback(
    (scope: string, change: GatewayMembersAccessChange) => {
      if (change === "stale") {
        revalidateOnce(scope);
        return;
      }
      onNotice(NOTICES[change]);
      // The read that follows the change on the same screen is covered too.
      revalidatedScopes.current.add(scope);
      void revalidate();
    },
    [onNotice, revalidate, revalidateOnce],
  );

  const onUnauthenticated = React.useCallback(
    (scope: string) => revalidateOnce(`ended|${scope}`),
    [revalidateOnce],
  );

  return { onAccessChanged, onUnauthenticated };
}

export type GatewayMembersAccess = ReturnType<typeof useGatewayMembersAccess>;
