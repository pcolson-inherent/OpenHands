import { describe, expect, it } from "vitest";
import {
  countOwners,
  findCurrentMember,
  getAssignableRoles,
  getMemberCapabilities,
} from "#/api/gateway/members/gateway-members-permissions";
import type {
  GatewayMember,
  GatewayMemberRole,
} from "#/api/gateway/members/gateway-members-types";

type SyncedRole = Exclude<GatewayMemberRole, "owner">;

const ranks: GatewayMemberRole[] = ["reader", "member", "admin", "owner"];

function member(
  userId: string,
  options: {
    manual?: GatewayMemberRole | null;
    synced?: SyncedRole | null;
    current?: boolean;
  },
): GatewayMember {
  const manual = options.manual ?? null;
  const synced = options.synced ?? null;
  const strongest = [manual, synced]
    .filter((role): role is GatewayMemberRole => role !== null)
    .sort((a, b) => ranks.indexOf(b) - ranks.indexOf(a))[0];
  return {
    userId,
    role: strongest,
    manualRole: manual,
    syncedRole: synced,
    sources: [
      ...(manual ? (["manual"] as const) : []),
      ...(synced ? (["synced"] as const) : []),
    ],
    current: options.current ?? false,
  };
}

const owner = member("owner", { manual: "owner", current: true });
const adminActor = member("admin-actor", { manual: "admin", current: true });

describe("getMemberCapabilities", () => {
  it("lets an owner manage a manual member without offering ownership of a reader", () => {
    expect(
      getMemberCapabilities(owner, member("m", { manual: "member" })),
    ).toEqual({
      lock: null,
      changeRoleTo: ["admin", "reader"],
      canRemove: true,
      canTransfer: true,
      keepsSyncedAccess: false,
    });
    expect(
      getMemberCapabilities(owner, member("r", { manual: "reader" })),
    ).toMatchObject({
      changeRoleTo: ["admin", "member"],
      canRemove: true,
      canTransfer: false,
    });
  });

  it("lets an owner demote an administrator and hand over ownership to them", () => {
    expect(
      getMemberCapabilities(owner, member("a", { manual: "admin" })),
    ).toMatchObject({
      lock: null,
      changeRoleTo: ["member", "reader"],
      canTransfer: true,
    });
  });

  it("never lets anyone act on their own account or on an owner", () => {
    expect(getMemberCapabilities(owner, owner)).toMatchObject({
      lock: "self",
      changeRoleTo: [],
      canRemove: false,
      canTransfer: false,
    });
    const otherOwner = member("o2", { manual: "owner" });
    expect(getMemberCapabilities(owner, otherOwner)).toMatchObject({
      lock: "owner",
      changeRoleTo: [],
      canRemove: false,
      canTransfer: false,
    });
    expect(getMemberCapabilities(adminActor, otherOwner).lock).toBe("owner");
  });

  it("limits an administrator to members and readers, and to assigning those roles", () => {
    expect(
      getMemberCapabilities(adminActor, member("m", { manual: "member" })),
    ).toEqual({
      lock: null,
      changeRoleTo: ["reader"],
      canRemove: true,
      canTransfer: false,
      keepsSyncedAccess: false,
    });
    expect(
      getMemberCapabilities(adminActor, member("r", { manual: "reader" }))
        .changeRoleTo,
    ).toEqual(["member"]);
    expect(
      getMemberCapabilities(adminActor, member("p", { manual: "admin" })),
    ).toMatchObject({
      lock: "peer",
      changeRoleTo: [],
      canRemove: false,
    });
  });

  it("keeps access that only comes from synchronization read only", () => {
    expect(
      getMemberCapabilities(owner, member("s", { synced: "member" })),
    ).toEqual({
      lock: "synced",
      changeRoleTo: [],
      canRemove: false,
      canTransfer: false,
      keepsSyncedAccess: false,
    });
  });

  it("only edits the manual part of a mixed membership and never raises the effective role", () => {
    const mixed = member("x", { manual: "reader", synced: "admin" });
    expect(getMemberCapabilities(owner, mixed)).toEqual({
      lock: null,
      changeRoleTo: ["admin", "member"],
      canRemove: true,
      canTransfer: false,
      keepsSyncedAccess: true,
    });
    // An administrator sees an administrator through synchronization.
    expect(getMemberCapabilities(adminActor, mixed).lock).toBe("peer");
    const mixedMember = member("y", { manual: "reader", synced: "member" });
    expect(getMemberCapabilities(adminActor, mixedMember)).toMatchObject({
      changeRoleTo: ["member"],
      canRemove: true,
      keepsSyncedAccess: true,
    });
  });

  it("grants nothing when the actor is unknown or cannot manage members", () => {
    const target = member("m", { manual: "member" });
    for (const actor of [
      null,
      member("me", { manual: "member", current: true }),
      member("me", { manual: "reader", current: true }),
    ]) {
      expect(getMemberCapabilities(actor, target)).toMatchObject({
        lock: "viewer",
        changeRoleTo: [],
        canRemove: false,
        canTransfer: false,
      });
    }
  });
});

describe("member list helpers", () => {
  it("offers administrators only the roles they may grant", () => {
    expect(getAssignableRoles("owner")).toEqual(["admin", "member", "reader"]);
    expect(getAssignableRoles("admin")).toEqual(["member", "reader"]);
    expect(getAssignableRoles("member")).toEqual([]);
    expect(getAssignableRoles(null)).toEqual([]);
  });

  it("finds the signed in account and counts owners", () => {
    const members = [owner, member("m", { manual: "member" })];
    expect(findCurrentMember(members)?.userId).toBe("owner");
    expect(findCurrentMember([member("m", { manual: "member" })])).toBeNull();
    expect(countOwners(members)).toBe(1);
  });
});
