import { useMutation, useQueryClient } from "@tanstack/react-query";
import {
  GatewayError,
  GatewayMutationError,
  archiveGatewayGroup,
  createGatewayGroup,
  isGatewayUnauthenticated,
  leaveGatewayGroup,
  renameGatewayGroup,
} from "#/api/gateway/gateway-client";
import type { GatewayMutationReason } from "#/api/gateway/gateway-types";
import { useNavigation } from "#/context/navigation-context";
import { buildSpacePath } from "#/utils/gateway-paths";
import { GATEWAY_QUERY_KEYS } from "#/hooks/query/query-keys";

export type GatewayGroupAction =
  "created" | "renamed" | "archived" | "left" | "transferred";

/** What the screen tells the user once a write is over and access is refreshed. */
export type GatewayGroupNotice =
  | { kind: "done"; action: GatewayGroupAction }
  | { kind: "refused"; reason: "denied" | "conflict" | "synced_membership" };

interface Options {
  /** From the verified session; `null` while access is not ready. */
  csrfToken: string | null;
  /** `null` clears the previous notice when a new write starts. */
  onNotice: (notice: GatewayGroupNotice | null) => void;
}

/** The reasons the form can show in place; the others refresh access instead. */
export function inlineReasonOf(
  error: unknown,
): Extract<GatewayMutationReason, "invalid_name" | "unavailable"> | null {
  if (!error) return null;
  if (error instanceof GatewayMutationError) {
    if (error.reason === "invalid_name") return "invalid_name";
    if (error.reason === "unavailable") return "unavailable";
    return null;
  }
  return isGatewayUnauthenticated(error) ? null : "unavailable";
}

/**
 * The group writes of managed mode. They live in one owner that stays mounted
 * while access is revalidated, so a result is never lost with the screen that
 * started it. Every write that reached the gateway and was refused for a
 * reason that may mean access changed (403, 404, 409, 401) revalidates
 * `GATEWAY_QUERY_KEYS.access`, as does every success. A name refusal or an
 * outage changes nothing, so the form stays open. There is no local fallback.
 */
export function useGatewayGroupActions({ csrfToken, onNotice }: Options) {
  const queryClient = useQueryClient();
  const { navigate } = useNavigation();

  const revalidate = () =>
    queryClient.invalidateQueries({ queryKey: GATEWAY_QUERY_KEYS.access });

  const token = (): string => {
    if (!csrfToken) throw new GatewayError("unavailable");
    return csrfToken;
  };

  const mutationOptions = <V, R>(
    action: GatewayGroupAction,
    run: (csrf: string, variables: V) => Promise<R>,
    navigation: {
      /** Leaves a space that is gone before access is refreshed. */
      before?: () => void;
      /** Opens a space that only the refreshed list contains. */
      after?: (result: R) => void;
    } = {},
  ) => ({
    mutationFn: (variables: V) => run(token(), variables),
    meta: { disableToast: true },
    onMutate: () => onNotice(null),
    onSuccess: async (result: R) => {
      navigation.before?.();
      await revalidate();
      navigation.after?.(result);
      onNotice({ kind: "done", action });
    },
    onError: async (error: unknown) => {
      if (isGatewayUnauthenticated(error)) {
        await revalidate();
        return;
      }
      if (
        error instanceof GatewayMutationError &&
        (error.reason === "denied" ||
          error.reason === "conflict" ||
          error.reason === "synced_membership")
      ) {
        onNotice({ kind: "refused", reason: error.reason });
        await revalidate();
      }
    },
  });

  const createGroup = useMutation(
    mutationOptions(
      "created",
      (csrf, variables: { name: string }) =>
        createGatewayGroup(csrf, variables.name),
      { after: (group) => navigate(buildSpacePath(group.id)) },
    ),
  );
  const renameGroup = useMutation(
    mutationOptions(
      "renamed",
      (csrf, variables: { groupId: string; name: string }) =>
        renameGatewayGroup(csrf, variables.groupId, variables.name),
    ),
  );
  const archiveGroup = useMutation(
    mutationOptions(
      "archived",
      (csrf, variables: { groupId: string }) =>
        archiveGatewayGroup(csrf, variables.groupId),
      { before: () => navigate("/") },
    ),
  );
  const leaveGroup = useMutation(
    mutationOptions(
      "left",
      (csrf, variables: { groupId: string }) =>
        leaveGatewayGroup(csrf, variables.groupId),
      { before: () => navigate("/") },
    ),
  );

  return { createGroup, renameGroup, archiveGroup, leaveGroup };
}

export type GatewayGroupActions = ReturnType<typeof useGatewayGroupActions>;
