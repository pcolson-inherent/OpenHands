import type { GatewayTenantRole } from "../gateway-types";

export type GatewayMemberRole = GatewayTenantRole;

/** Roles a membership action may grant. Ownership only moves by transfer. */
export type GatewayAssignableRole = Exclude<GatewayMemberRole, "owner">;

export type GatewayMemberSource = "manual" | "synced";

/** One effective member of a group (`GET /v1/tenants/{tenant_id}/members`). */
export interface GatewayMember {
  /** Opaque gateway account identifier: canonical lowercase UUID. */
  userId: string;
  /** Effective role: the strongest of the manual and the active synchronized one. */
  role: GatewayMemberRole;
  manualRole: GatewayMemberRole | null;
  /** `null` when there is no active synchronized grant (an expired one is none). */
  syncedRole: GatewayAssignableRole | null;
  sources: GatewayMemberSource[];
  /** True for the account of the signed in session. */
  current: boolean;
}

/** Identity of the session a result was read with. The gateway never shows its token. */
export interface GatewayMembersActor {
  issuer: string;
  subject: string;
}

export interface GatewayMemberList {
  tenantId: string;
  actor: GatewayMembersActor;
  members: GatewayMember[];
}

export type GatewayMembersCommand =
  | { type: "add"; userId: string; role: GatewayAssignableRole }
  | { type: "change-role"; userId: string; role: GatewayAssignableRole }
  | { type: "remove"; userId: string }
  | { type: "transfer"; userId: string };

/**
 * Why a call failed. Never carries server text: the gateway's problem `code`
 * only picks one of these, and what the user reads is localized by the UI.
 */
export type GatewayMembersFailure =
  | "unauthenticated"
  | "forbidden"
  | "security_check"
  | "not_found"
  | "owner_must_transfer"
  | "synced_membership"
  | "conflict"
  | "invalid_request"
  | "account_changed"
  | "unavailable";

/**
 * What the host should re-check after the members screen learned something that
 * may have changed the account's access. `transferred`: the account just gave
 * its ownership away. `denied` and `conflict`: the gateway refused a change for
 * a reason that can mean the rights or the group changed. `stale`: a read was
 * refused, so what the host shows about this group may be out of date.
 */
export type GatewayMembersAccessChange =
  "transferred" | "denied" | "conflict" | "stale";
