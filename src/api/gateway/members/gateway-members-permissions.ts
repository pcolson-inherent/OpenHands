import type {
  GatewayAssignableRole,
  GatewayMember,
  GatewayMemberRole,
} from "./gateway-members-types";

/**
 * Why a member row offers no action. Presentation only: the gateway decides
 * every request again, and these rules mirror its permission matrix so the UI
 * never offers what it would refuse.
 */
export type GatewayMemberLock =
  /** The signed in account cannot manage members at all. */
  | "viewer"
  | "self"
  | "owner"
  /** An administrator may not act on another administrator. */
  | "peer"
  /** The access only comes from synchronization: read only. */
  | "synced";

export interface GatewayMemberCapabilities {
  lock: GatewayMemberLock | null;
  /** Roles the member can be moved to, in display order. */
  changeRoleTo: GatewayAssignableRole[];
  canRemove: boolean;
  canTransfer: boolean;
  /** Removing only deletes the manual grant: the account stays through synchronization. */
  keepsSyncedAccess: boolean;
}

const ASSIGNABLE_ROLES: readonly GatewayAssignableRole[] = [
  "admin",
  "member",
  "reader",
];
const ROLE_ORDER: readonly GatewayMemberRole[] = [
  "reader",
  "member",
  "admin",
  "owner",
];
/** The roles an administrator may add, demote or remove. */
const ADMIN_MANAGED_ROLES: readonly GatewayMemberRole[] = ["member", "reader"];
/** Ownership can be handed to these effective roles only. */
const TRANSFER_TARGET_ROLES: readonly GatewayMemberRole[] = ["admin", "member"];

const rank = (role: GatewayMemberRole): number => ROLE_ORDER.indexOf(role);

const locked = (lock: GatewayMemberLock): GatewayMemberCapabilities => ({
  lock,
  changeRoleTo: [],
  canRemove: false,
  canTransfer: false,
  keepsSyncedAccess: false,
});

/** Roles the account may grant when adding a member. */
export function getAssignableRoles(
  actorRole: GatewayMemberRole | null,
): GatewayAssignableRole[] {
  if (actorRole === "owner") return [...ASSIGNABLE_ROLES];
  if (actorRole === "admin") {
    return ASSIGNABLE_ROLES.filter((role) =>
      ADMIN_MANAGED_ROLES.includes(role),
    );
  }
  return [];
}

export function findCurrentMember(
  members: readonly GatewayMember[],
): GatewayMember | null {
  return members.find((member) => member.current) ?? null;
}

export function countOwners(members: readonly GatewayMember[]): number {
  return members.filter((member) => member.role === "owner").length;
}

/**
 * What the signed in account may do to `target`. Unknown or insufficient actors
 * get nothing (fail closed), and so do an account's own row, owners, peers of
 * an administrator and access that only comes from synchronization.
 */
export function getMemberCapabilities(
  actor: GatewayMember | null,
  target: GatewayMember,
): GatewayMemberCapabilities {
  if (!actor || (actor.role !== "owner" && actor.role !== "admin")) {
    return locked("viewer");
  }
  if (target.current || target.userId === actor.userId) return locked("self");
  if (target.role === "owner") return locked("owner");
  if (actor.role === "admin" && !ADMIN_MANAGED_ROLES.includes(target.role)) {
    return locked("peer");
  }
  if (target.manualRole === null) return locked("synced");

  const hasSyncedGrant = target.syncedRole !== null;
  const changeRoleTo = getAssignableRoles(actor.role).filter(
    (role) =>
      role !== target.manualRole &&
      // The manual grant may not raise the effective role above its current level.
      (!hasSyncedGrant || rank(role) <= rank(target.role)),
  );
  return {
    lock: null,
    changeRoleTo,
    canRemove: true,
    canTransfer:
      actor.role === "owner" &&
      !hasSyncedGrant &&
      TRANSFER_TARGET_ROLES.includes(target.role),
    keepsSyncedAccess: hasSyncedGrant,
  };
}
