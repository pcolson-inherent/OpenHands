import { http, HttpResponse } from "msw";
import { describe, expect, it } from "vitest";
import { server } from "#/mocks/node";
import {
  GatewayMembersError,
  isCanonicalGatewayUuid,
  loadGatewayMembers,
  runGatewayMembersCommand,
} from "#/api/gateway/members/gateway-members-client";
import type { GatewayMembersFailure } from "#/api/gateway/members/gateway-members-types";

const TENANT = "11111111-1111-4111-8111-111111111111";
const OTHER_TENANT = "22222222-2222-4222-8222-222222222222";
const ACTOR_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const TARGET_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
const ACTOR = { issuer: "https://idp.example", subject: "alice" };
const SESSION_URL = "http://localhost:3000/auth/session";
const MEMBERS_URL = `http://localhost:3000/v1/tenants/${TENANT}/members`;

const sessionBody = (overrides: Record<string, unknown> = {}) => ({
  issuer: ACTOR.issuer,
  subject: ACTOR.subject,
  csrf_token: "csrf-1",
  expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  ...overrides,
});

const listBody = (overrides: Record<string, unknown> = {}) => ({
  tenant_id: TENANT,
  members: [
    {
      user_id: ACTOR_ID,
      role: "owner",
      manual_role: "owner",
      synced_role: null,
      sources: ["manual"],
      current: true,
    },
    {
      user_id: TARGET_ID,
      role: "admin",
      manual_role: "reader",
      synced_role: "admin",
      sources: ["manual", "synced"],
      current: false,
    },
  ],
  ...overrides,
});

const useSession = (body: unknown = sessionBody()) =>
  server.use(http.get(SESSION_URL, () => HttpResponse.json(body as object)));

const failureOf = async (promise: Promise<unknown>) => {
  try {
    await promise;
  } catch (error) {
    if (error instanceof GatewayMembersError) return error;
    throw error;
  }
  throw new Error("expected a GatewayMembersError");
};

describe("loadGatewayMembers", () => {
  it("reads the members of one tenant with the session cookie and no body", async () => {
    let seen: Request | undefined;
    useSession();
    server.use(
      http.get(MEMBERS_URL, ({ request }) => {
        seen = request;
        return HttpResponse.json(listBody());
      }),
    );

    const list = await loadGatewayMembers(TENANT);

    expect(seen?.credentials).toBe("same-origin");
    expect(seen?.headers.get("accept")).toBe("application/json");
    expect(list).toEqual({
      tenantId: TENANT,
      actor: ACTOR,
      members: [
        {
          userId: ACTOR_ID,
          role: "owner",
          manualRole: "owner",
          syncedRole: null,
          sources: ["manual"],
          current: true,
        },
        {
          userId: TARGET_ID,
          role: "admin",
          manualRole: "reader",
          syncedRole: "admin",
          sources: ["manual", "synced"],
          current: false,
        },
      ],
    });
  });

  it("refuses a malformed tenant without any request", async () => {
    let requests = 0;
    server.use(
      http.get(SESSION_URL, () => {
        requests += 1;
        return HttpResponse.json(sessionBody());
      }),
    );
    for (const tenant of [
      "",
      "not-a-uuid",
      ACTOR_ID.toUpperCase(),
      "00000000-0000-0000-0000-000000000000",
      `${TENANT}/../${OTHER_TENANT}`,
    ]) {
      const error = await failureOf(loadGatewayMembers(tenant));
      expect(error.failure).toBe("invalid_request");
    }
    expect(requests).toBe(0);
  });

  it.each<[string, () => Response, GatewayMembersFailure]>([
    [
      "another tenant than the one asked for",
      () => HttpResponse.json(listBody({ tenant_id: OTHER_TENANT })),
      "unavailable",
    ],
    [
      "an unknown role",
      () =>
        HttpResponse.json(
          listBody({
            members: [
              {
                user_id: ACTOR_ID,
                role: "root",
                manual_role: "owner",
                synced_role: null,
                sources: ["manual"],
                current: true,
              },
            ],
          }),
        ),
      "unavailable",
    ],
    [
      "sources that contradict the roles",
      () =>
        HttpResponse.json(
          listBody({
            members: [
              {
                user_id: ACTOR_ID,
                role: "owner",
                manual_role: "owner",
                synced_role: null,
                sources: ["synced"],
                current: true,
              },
            ],
          }),
        ),
      "unavailable",
    ],
    [
      "an effective role that is not the strongest grant",
      () =>
        HttpResponse.json(
          listBody({
            members: [
              {
                user_id: ACTOR_ID,
                role: "reader",
                manual_role: "reader",
                synced_role: "admin",
                sources: ["manual", "synced"],
                current: true,
              },
            ],
          }),
        ),
      "unavailable",
    ],
    [
      "the same account twice",
      () => {
        const [first] = listBody().members;
        return HttpResponse.json(listBody({ members: [first, first] }));
      },
      "unavailable",
    ],
    [
      "two current accounts",
      () => {
        const [first, second] = listBody().members;
        return HttpResponse.json(
          listBody({ members: [first, { ...second, current: true }] }),
        );
      },
      "unavailable",
    ],
    [
      "a body that is not JSON",
      () => new HttpResponse("<html>", { status: 200 }),
      "unavailable",
    ],
  ])("fails closed on %s", async (_name, respond, failure) => {
    useSession();
    server.use(http.get(MEMBERS_URL, respond));
    expect((await failureOf(loadGatewayMembers(TENANT))).failure).toBe(failure);
  });

  it.each<[number, string, GatewayMembersFailure]>([
    [400, "invalid_tenant", "invalid_request"],
    [401, "unauthenticated", "unauthenticated"],
    [403, "forbidden", "forbidden"],
    [503, "unavailable", "unavailable"],
    [500, "whatever", "unavailable"],
  ])("maps HTTP %i to %s", async (status, code, failure) => {
    useSession();
    server.use(
      http.get(MEMBERS_URL, () =>
        HttpResponse.json(
          { code, title: "server text", status },
          { status, headers: { "content-type": "application/problem+json" } },
        ),
      ),
    );
    expect((await failureOf(loadGatewayMembers(TENANT))).failure).toBe(failure);
  });

  it("reports an expired or missing session before reading the members", async () => {
    let listed = false;
    server.use(
      http.get(MEMBERS_URL, () => {
        listed = true;
        return HttpResponse.json(listBody());
      }),
    );
    server.use(
      http.get(SESSION_URL, () => new HttpResponse(null, { status: 401 })),
    );
    expect((await failureOf(loadGatewayMembers(TENANT))).failure).toBe(
      "unauthenticated",
    );
    useSession(
      sessionBody({ expires_at: new Date(Date.now() - 1000).toISOString() }),
    );
    expect((await failureOf(loadGatewayMembers(TENANT))).failure).toBe(
      "unauthenticated",
    );
    expect(listed).toBe(false);
  });

  it("refuses a list read while the signed in account changed under it", async () => {
    let sessionReads = 0;
    server.use(
      http.get(SESSION_URL, () => {
        sessionReads += 1;
        return HttpResponse.json(
          sessionBody({ subject: sessionReads === 1 ? "alice" : "mallory" }),
        );
      }),
      http.get(MEMBERS_URL, () => HttpResponse.json(listBody())),
    );
    expect((await failureOf(loadGatewayMembers(TENANT))).failure).toBe(
      "account_changed",
    );
  });

  it("requests nothing for a list when the session is not the account the screen is for", async () => {
    useSession(sessionBody({ subject: "mallory" }));
    let listed = false;
    server.use(
      http.get(MEMBERS_URL, () => {
        listed = true;
        return HttpResponse.json(listBody());
      }),
    );

    const error = await failureOf(loadGatewayMembers(TENANT, undefined, ACTOR));

    expect(error.failure).toBe("account_changed");
    expect(listed).toBe(false);
  });

  it("treats a network failure as unavailable", async () => {
    useSession();
    server.use(http.get(MEMBERS_URL, () => HttpResponse.error()));
    expect((await failureOf(loadGatewayMembers(TENANT))).failure).toBe(
      "unavailable",
    );
  });
});

describe("runGatewayMembersCommand", () => {
  const capture = () => {
    const seen: { request: Request; body: unknown }[] = [];
    return {
      seen,
      handler:
        (status: number, body?: object) =>
        async ({ request }: { request: Request }) => {
          const text = await request.clone().text();
          seen.push({ request, body: text ? JSON.parse(text) : undefined });
          return body === undefined
            ? new HttpResponse(null, { status })
            : HttpResponse.json(body, { status });
        },
    };
  };

  it("adds a member with the CSRF token and a body that names no actor or tenant", async () => {
    useSession();
    const { seen, handler } = capture();
    server.use(
      http.post(
        MEMBERS_URL,
        handler(201, { tenant_id: TENANT, user_id: TARGET_ID, role: "reader" }),
      ),
    );

    await runGatewayMembersCommand({
      tenantId: TENANT,
      actor: ACTOR,
      command: { type: "add", userId: TARGET_ID, role: "reader" },
    });

    expect(seen).toHaveLength(1);
    expect(seen[0].request.headers.get("x-csrf-token")).toBe("csrf-1");
    expect(seen[0].request.headers.get("content-type")).toBe(
      "application/json",
    );
    expect(seen[0].request.credentials).toBe("same-origin");
    expect(seen[0].body).toEqual({ user_id: TARGET_ID, role: "reader" });
  });

  it("changes a role, removes a member and transfers ownership on their own routes", async () => {
    useSession();
    const patch = capture();
    const del = capture();
    const transfer = capture();
    server.use(
      http.patch(`${MEMBERS_URL}/${TARGET_ID}`, patch.handler(200, {})),
      http.delete(`${MEMBERS_URL}/${TARGET_ID}`, del.handler(204)),
      http.post(
        `http://localhost:3000/v1/tenants/${TENANT}/ownership-transfer`,
        transfer.handler(200, {}),
      ),
    );

    await runGatewayMembersCommand({
      tenantId: TENANT,
      actor: ACTOR,
      command: { type: "change-role", userId: TARGET_ID, role: "member" },
    });
    await runGatewayMembersCommand({
      tenantId: TENANT,
      actor: ACTOR,
      command: { type: "remove", userId: TARGET_ID },
    });
    await runGatewayMembersCommand({
      tenantId: TENANT,
      actor: ACTOR,
      command: { type: "transfer", userId: TARGET_ID },
    });

    expect(patch.seen[0].body).toEqual({ role: "member" });
    expect(del.seen[0].body).toBeUndefined();
    expect(transfer.seen[0].body).toEqual({ user_id: TARGET_ID });
    for (const call of [patch, del, transfer]) {
      expect(call.seen[0].request.headers.get("x-csrf-token")).toBe("csrf-1");
    }
  });

  it("sends nothing for a malformed identifier or the unassignable owner role", async () => {
    let requests = 0;
    server.use(
      http.get(SESSION_URL, () => {
        requests += 1;
        return HttpResponse.json(sessionBody());
      }),
    );
    const bad = [
      { type: "add", userId: "nope", role: "reader" },
      { type: "remove", userId: TARGET_ID.toUpperCase() },
      { type: "transfer", userId: "00000000-0000-0000-0000-000000000000" },
      { type: "change-role", userId: TARGET_ID, role: "owner" },
    ] as never[];
    for (const command of bad) {
      const error = await failureOf(
        runGatewayMembersCommand({ tenantId: TENANT, actor: ACTOR, command }),
      );
      expect(error.failure).toBe("invalid_request");
    }
    expect(requests).toBe(0);
  });

  it("does not mutate when the signed in account is not the one the list was read for", async () => {
    let mutated = false;
    useSession(sessionBody({ subject: "mallory" }));
    server.use(
      http.post(MEMBERS_URL, () => {
        mutated = true;
        return HttpResponse.json({}, { status: 201 });
      }),
    );

    const error = await failureOf(
      runGatewayMembersCommand({
        tenantId: TENANT,
        actor: ACTOR,
        command: { type: "add", userId: TARGET_ID, role: "reader" },
      }),
    );

    expect(error.failure).toBe("account_changed");
    expect(mutated).toBe(false);
  });

  it("does not mutate with an expired session", async () => {
    let mutated = false;
    useSession(
      sessionBody({ expires_at: new Date(Date.now() - 1).toISOString() }),
    );
    server.use(
      http.delete(`${MEMBERS_URL}/${TARGET_ID}`, () => {
        mutated = true;
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const error = await failureOf(
      runGatewayMembersCommand({
        tenantId: TENANT,
        actor: ACTOR,
        command: { type: "remove", userId: TARGET_ID },
      }),
    );
    expect(error.failure).toBe("unauthenticated");
    expect(mutated).toBe(false);
  });

  it.each<[number, string, GatewayMembersFailure]>([
    [400, "invalid_user", "invalid_request"],
    [401, "unauthenticated", "unauthenticated"],
    [403, "forbidden", "forbidden"],
    [403, "invalid_csrf_token", "security_check"],
    [403, "origin_not_allowed", "security_check"],
    [404, "not_found", "not_found"],
    [409, "owner_must_transfer", "owner_must_transfer"],
    [409, "synced_membership", "synced_membership"],
    [409, "conflict", "conflict"],
    [409, "something_new", "conflict"],
    [413, "payload_too_large", "invalid_request"],
    [415, "unsupported_media_type", "invalid_request"],
    [503, "unavailable", "unavailable"],
    [502, "", "unavailable"],
  ])(
    "maps a %i %s refusal to %s without exposing server text",
    async (status, code, failure) => {
      useSession();
      server.use(
        http.post(MEMBERS_URL, () =>
          HttpResponse.json(
            { code, title: "secret upstream detail", status },
            { status, headers: { "content-type": "application/problem+json" } },
          ),
        ),
      );

      const error = await failureOf(
        runGatewayMembersCommand({
          tenantId: TENANT,
          actor: ACTOR,
          command: { type: "add", userId: TARGET_ID, role: "reader" },
        }),
      );

      expect(error.failure).toBe(failure);
      expect(error.message).not.toContain("secret upstream detail");
    },
  );
});

describe("isCanonicalGatewayUuid", () => {
  it("accepts only nonzero canonical lowercase UUIDs", () => {
    expect(isCanonicalGatewayUuid(TENANT)).toBe(true);
    expect(isCanonicalGatewayUuid(ACTOR_ID.toUpperCase())).toBe(false);
    expect(isCanonicalGatewayUuid(` ${TENANT}`)).toBe(false);
    expect(isCanonicalGatewayUuid("00000000-0000-0000-0000-000000000000")).toBe(
      false,
    );
    expect(isCanonicalGatewayUuid("11111111111141118111111111111111")).toBe(
      false,
    );
  });
});
