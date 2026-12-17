import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  isCanonicalGatewayUuid,
  loadGatewayMembers,
  runGatewayMembersCommand,
} from "#/api/gateway/members/gateway-members-client";
import { GATEWAY_QUERY_KEYS } from "#/hooks/query/query-keys";
import type {
  GatewayMembersActor,
  GatewayMembersCommand,
} from "#/api/gateway/members/gateway-members-types";

/**
 * The list is authorisation-bearing, so it is read fresh every time: nothing
 * outlives the screen (`gcTime: 0`), it is re-read on mount, on return to the
 * tab and on reconnect, and a failed read is shown as such rather than retried
 * silently or papered over with earlier rows.
 */
export function useGatewayMembersList(
  tenantId: string,
  expectedActor?: GatewayMembersActor,
) {
  return useQuery({
    queryKey: GATEWAY_QUERY_KEYS.members(tenantId, expectedActor),
    queryFn: ({ signal }) =>
      loadGatewayMembers(tenantId, signal, expectedActor),
    enabled: isCanonicalGatewayUuid(tenantId),
    retry: false,
    gcTime: 0,
    staleTime: 0,
    refetchOnMount: "always",
    refetchOnWindowFocus: true,
    refetchOnReconnect: true,
    meta: { disableToast: true },
  });
}

interface GatewayMembersCommandInput {
  /** The account the list was read for: the mutation refuses any other one. */
  actor: GatewayMembersActor;
  command: GatewayMembersCommand;
}

/**
 * Runs one membership mutation and then re-reads the list, whatever the
 * outcome: after a success to show the truth, after a refusal because the
 * rules or the group may have changed under the screen.
 */
export function useGatewayMembersCommand(tenantId: string) {
  const queryClient = useQueryClient();
  return useMutation({
    mutationFn: ({ actor, command }: GatewayMembersCommandInput) =>
      runGatewayMembersCommand({ tenantId, actor, command }),
    onSettled: () =>
      queryClient.invalidateQueries({
        queryKey: GATEWAY_QUERY_KEYS.members(tenantId),
      }),
    meta: { disableToast: true },
  });
}
