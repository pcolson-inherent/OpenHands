import type { GatewayTenant } from "#/api/gateway/gateway-types";

/**
 * Which group controls to offer for a space. These only decide what the UI
 * shows: the gateway decides every write on its own and a refusal there always
 * wins. They mirror the gateway rules (rename: owner or admin, archive: owner
 * only, leave: any member except the owner) and never apply to a personal space.
 */
export const canRenameGroup = (tenant: GatewayTenant): boolean =>
  tenant.kind === "group" &&
  (tenant.role === "owner" || tenant.role === "admin");

export const canArchiveGroup = (tenant: GatewayTenant): boolean =>
  tenant.kind === "group" && tenant.role === "owner";

export const canLeaveGroup = (tenant: GatewayTenant): boolean =>
  tenant.kind === "group" && tenant.role !== "owner";

/**
 * Member management is for the owners and administrators of a group: they are
 * the only roles the gateway lets read the member list. A personal space has
 * no members. Presentation only: the gateway still decides every read and write.
 */
export const canManageGroupMembers = (tenant: GatewayTenant): boolean =>
  tenant.kind === "group" &&
  (tenant.role === "owner" || tenant.role === "admin");
