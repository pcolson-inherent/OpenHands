import React from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { describe, expect, it, vi } from "vitest";
import { server } from "#/mocks/node";
import { GatewayMembers } from "#/components/features/gateway/members/gateway-members";
import { I18nKey } from "#/i18n/declaration";

// Interpolated values are part of what the user reads: keep them visible.
vi.mock("react-i18next", async (importOriginal) => ({
  ...(await importOriginal<typeof import("react-i18next")>()),
  useTranslation: () => ({
    t: (key: string, options?: Record<string, unknown>) =>
      options && Object.keys(options).length > 0
        ? `${key} ${JSON.stringify(options)}`
        : key,
    i18n: { language: "en", exists: () => false },
  }),
}));

const ORIGIN = "http://localhost:3000";
const TENANT = "11111111-1111-4111-8111-111111111111";
const OTHER_TENANT = "22222222-2222-4222-8222-222222222222";

type Role = "owner" | "admin" | "member" | "reader";
type Assignable = Exclude<Role, "owner">;
interface Row {
  id: string;
  manual: Role | null;
  synced?: Assignable | null;
}

const ids = {
  alice: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
  bob: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
  carol: "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
  dave: "dddddddd-dddd-4ddd-8ddd-dddddddddddd",
  erin: "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
  frank: "ffffffff-ffff-4fff-8fff-ffffffffffff",
  newcomer: "99999999-9999-4999-8999-999999999999",
};
const SUBJECT_TO_ID: Record<string, string> = {
  alice: ids.alice,
  bob: ids.bob,
  mallory: ids.carol,
};
const RANK: Role[] = ["reader", "member", "admin", "owner"];

const effective = (row: Row): Role =>
  [row.manual, row.synced ?? null]
    .filter((role): role is Role => role !== null)
    .sort((a, b) => RANK.indexOf(b) - RANK.indexOf(a))[0];

interface Call {
  method: string;
  path: string;
  csrf: string | null;
  body: unknown;
}

/** A small stateful gateway: sessions, per tenant members and the member routes. */
function installGateway(options: {
  tenants: Record<string, Row[]>;
  subject?: string;
}) {
  const state = {
    subject: options.subject ?? "alice",
    csrf: "csrf-token-1",
    tenants: options.tenants,
    calls: [] as Call[],
  };
  const actorId = () => SUBJECT_TO_ID[state.subject];
  const problem = (status: number, code: string) =>
    HttpResponse.json(
      { code, title: "server text", status },
      { status, headers: { "content-type": "application/problem+json" } },
    );
  const guard = (tenant: string, request: Request) => {
    const rows = state.tenants[tenant];
    const me = rows?.find((row) => row.id === actorId());
    if (!me || !["owner", "admin"].includes(effective(me))) {
      return { rows, me, denied: problem(403, "forbidden") };
    }
    return { rows, me, denied: null, request };
  };
  const mutation = async (
    request: Request,
    tenant: string,
    run: (rows: Row[], body: Record<string, string> | undefined) => Response,
  ) => {
    const text = await request.clone().text();
    const body = text
      ? (JSON.parse(text) as Record<string, string>)
      : undefined;
    state.calls.push({
      method: request.method,
      path: new URL(request.url).pathname,
      csrf: request.headers.get("x-csrf-token"),
      body,
    });
    if (request.headers.get("x-csrf-token") !== state.csrf) {
      return problem(403, "invalid_csrf_token");
    }
    const { rows, denied } = guard(tenant, request);
    return denied ?? run(rows, body);
  };

  server.use(
    http.get(`${ORIGIN}/auth/session`, () =>
      HttpResponse.json({
        issuer: "https://idp.example",
        subject: state.subject,
        csrf_token: state.csrf,
        expires_at: new Date(Date.now() + 3_600_000).toISOString(),
      }),
    ),
    http.get(`${ORIGIN}/v1/tenants/:tenant/members`, ({ params, request }) => {
      const tenant = params.tenant as string;
      state.calls.push({
        method: "GET",
        path: new URL(request.url).pathname,
        csrf: request.headers.get("x-csrf-token"),
        body: undefined,
      });
      const { rows, denied } = guard(tenant, request);
      if (denied) return denied;
      return HttpResponse.json({
        tenant_id: tenant,
        members: [...rows]
          .sort(
            (a, b) =>
              RANK.indexOf(effective(b)) - RANK.indexOf(effective(a)) ||
              a.id.localeCompare(b.id),
          )
          .map((row) => ({
            user_id: row.id,
            role: effective(row),
            manual_role: row.manual,
            synced_role: row.synced ?? null,
            sources: [
              ...(row.manual ? ["manual"] : []),
              ...(row.synced ? ["synced"] : []),
            ],
            current: row.id === actorId(),
          })),
      });
    }),
    http.post(`${ORIGIN}/v1/tenants/:tenant/members`, ({ params, request }) =>
      mutation(request, params.tenant as string, (rows, body) => {
        rows.push({ id: body!.user_id, manual: body!.role as Role });
        return HttpResponse.json({}, { status: 201 });
      }),
    ),
    http.patch(
      `${ORIGIN}/v1/tenants/:tenant/members/:user`,
      ({ params, request }) =>
        mutation(request, params.tenant as string, (rows, body) => {
          const row = rows.find((r) => r.id === params.user)!;
          row.manual = body!.role as Role;
          return HttpResponse.json({});
        }),
    ),
    http.delete(
      `${ORIGIN}/v1/tenants/:tenant/members/:user`,
      ({ params, request }) =>
        mutation(request, params.tenant as string, (rows) => {
          const row = rows.find((r) => r.id === params.user)!;
          if (row.synced) row.manual = null;
          else rows.splice(rows.indexOf(row), 1);
          return new HttpResponse(null, { status: 204 });
        }),
    ),
    http.post(
      `${ORIGIN}/v1/tenants/:tenant/ownership-transfer`,
      ({ params, request }) =>
        mutation(request, params.tenant as string, (rows, body) => {
          const former = rows.find((r) => r.id === actorId())!;
          const heir = rows.find((r) => r.id === body!.user_id)!;
          former.manual = "admin";
          heir.manual = "owner";
          return HttpResponse.json({});
        }),
    ),
  );
  return state;
}

function renderMembers(tenantId = TENANT, onUnauthenticated = vi.fn()) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const tree = (id: string) => (
    <QueryClientProvider client={client}>
      <GatewayMembers tenantId={id} onUnauthenticated={onUnauthenticated} />
    </QueryClientProvider>
  );
  const view = render(tree(tenantId));
  return {
    ...view,
    onUnauthenticated,
    switchTenant: (id: string) => view.rerender(tree(id)),
  };
}

const row = (id: string) => screen.getByTestId(`gateway-member-row-${id}`);
const key = (name: keyof typeof I18nKey) => I18nKey[name];
const confirmModal = () => screen.findByTestId("confirmation-modal");
const mutations = (calls: Call[]) => calls.filter((c) => c.method !== "GET");

const ownerTenant = (): Row[] => [
  { id: ids.alice, manual: "owner" },
  { id: ids.bob, manual: "admin" },
  { id: ids.carol, manual: "member" },
  { id: ids.dave, manual: "reader" },
  { id: ids.erin, manual: null, synced: "member" },
  { id: ids.frank, manual: "reader", synced: "admin" },
];

describe("GatewayMembers listing and protections", () => {
  it("lists members with their role and where it comes from, as an owner", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    renderMembers();

    await screen.findByTestId(`gateway-member-row-${ids.alice}`);
    expect(
      within(row(ids.alice)).getByText(key("GATEWAY$MEMBERS_YOU")),
    ).toBeVisible();
    expect(within(row(ids.alice)).getByText(ids.alice)).toBeVisible();
    // Effective admin through synchronization, reader by hand.
    const mixed = within(row(ids.frank));
    expect(mixed.getByText(/GATEWAY\$MEMBERS_SOURCE_MANUAL/)).toHaveTextContent(
      /GATEWAY\$MEMBERS_ROLE_READER/,
    );
    expect(mixed.getByText(/GATEWAY\$MEMBERS_SOURCE_SYNCED/)).toHaveTextContent(
      /GATEWAY\$MEMBERS_ROLE_ADMIN/,
    );
  });

  it("protects the owner, the signed in account and the single owner", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.alice}`);

    const own = within(row(ids.alice));
    expect(own.getByText(key("GATEWAY$MEMBERS_LOCKED_SELF"))).toBeVisible();
    expect(own.queryByRole("combobox")).toBeNull();
    expect(own.queryByRole("button")).toBeNull();
    expect(screen.getByText(key("GATEWAY$MEMBERS_SINGLE_OWNER"))).toBeVisible();
  });

  it("offers an owner every action on a manual member and none on a reader's ownership", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.carol}`);

    const member = within(row(ids.carol));
    const select = member.getByRole("combobox");
    expect(
      within(select)
        .getAllByRole("option")
        .map((option) => (option as HTMLOptionElement).value),
    ).toEqual(["member", "admin", "reader"]);
    expect(
      member.getByRole("button", { name: /MEMBERS_REMOVE_LABEL/ }),
    ).toBeEnabled();
    expect(
      member.getByRole("button", { name: /MEMBERS_TRANSFER_LABEL/ }),
    ).toBeEnabled();
    const reader = within(row(ids.dave));
    expect(
      reader.queryByRole("button", { name: /MEMBERS_TRANSFER_LABEL/ }),
    ).toBeNull();
  });

  it("shows synchronized access read only and explains what a removal keeps", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.erin}`);

    const synced = within(row(ids.erin));
    expect(
      synced.getByText(key("GATEWAY$MEMBERS_LOCKED_SYNCED")),
    ).toBeVisible();
    expect(synced.queryByRole("combobox")).toBeNull();
    expect(synced.queryByRole("button")).toBeNull();

    const mixed = within(row(ids.frank));
    expect(mixed.getByText(key("GATEWAY$MEMBERS_SYNCED_ALSO"))).toBeVisible();
    expect(
      mixed.getByRole("button", { name: /MEMBERS_REMOVE_LABEL/ }),
    ).toBeEnabled();
    expect(
      mixed.queryByRole("button", { name: /MEMBERS_TRANSFER_LABEL/ }),
    ).toBeNull();
    const roles = within(mixed.getByRole("combobox"))
      .getAllByRole("option")
      .map((option) => (option as HTMLOptionElement).value);
    expect(roles).toEqual(["reader", "admin", "member"]);
    expect(mixed.getByRole("combobox")).toHaveValue("reader");
  });

  it("limits an administrator to members and readers", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() }, subject: "bob" });
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.carol}`);

    expect(
      within(row(ids.alice)).getByText(key("GATEWAY$MEMBERS_LOCKED_OWNER")),
    ).toBeVisible();
    expect(
      within(row(ids.bob)).getByText(key("GATEWAY$MEMBERS_LOCKED_SELF")),
    ).toBeVisible();
    const member = within(row(ids.carol));
    expect(
      within(member.getByRole("combobox"))
        .getAllByRole("option")
        .map((option) => (option as HTMLOptionElement).value),
    ).toEqual(["member", "reader"]);
    expect(
      member.queryByRole("button", { name: /MEMBERS_TRANSFER_LABEL/ }),
    ).toBeNull();
    // The administrator may only add members and readers.
    const roles = within(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_ROLE_LABEL")),
    )
      .getAllByRole("option")
      .map((option) => (option as HTMLOptionElement).value);
    expect(roles).toEqual(["member", "reader"]);
  });

  it("keeps a peer administrator out of reach of an administrator", async () => {
    installGateway({
      tenants: {
        [TENANT]: [
          { id: ids.alice, manual: "owner" },
          { id: ids.bob, manual: "admin" },
          { id: ids.carol, manual: "admin" },
        ],
      },
      subject: "bob",
    });
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.carol}`);

    const peer = within(row(ids.carol));
    expect(peer.getByText(key("GATEWAY$MEMBERS_LOCKED_PEER"))).toBeVisible();
    expect(peer.queryByRole("button")).toBeNull();
    expect(peer.queryByRole("combobox")).toBeNull();
  });
});

describe("GatewayMembers actions", () => {
  it("drops an admin selection after losing ownership", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    const label = key("GATEWAY$MEMBERS_ADD_ROLE_LABEL");
    await user.selectOptions(await screen.findByLabelText(label), "admin");
    gateway.tenants[TENANT] = [
      { id: ids.alice, manual: "admin" },
      { id: ids.bob, manual: "owner" },
    ];
    await user.click(screen.getByTestId("gateway-members-refresh"));
    await waitFor(() =>
      expect(screen.getByLabelText(label)).toHaveValue("reader"),
    );
    await user.type(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
      ids.newcomer,
    );
    await user.click(
      screen.getByRole("button", { name: key("GATEWAY$MEMBERS_ADD_SUBMIT") }),
    );
    await waitFor(() =>
      expect(mutations(gateway.calls)[0]?.body).toEqual({
        user_id: ids.newcomer,
        role: "reader",
      }),
    );
  });

  it("keeps the account ID for correction when the gateway refuses an addition", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    server.use(
      http.post(`${ORIGIN}/v1/tenants/${TENANT}/members`, () =>
        HttpResponse.json({ code: "not_found" }, { status: 404 }),
      ),
    );
    const user = userEvent.setup();
    renderMembers();
    const label = key("GATEWAY$MEMBERS_ADD_USER_LABEL");
    await user.type(await screen.findByLabelText(label), ids.newcomer);
    await user.click(
      screen.getByRole("button", { name: key("GATEWAY$MEMBERS_ADD_SUBMIT") }),
    );
    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ERROR_NOT_FOUND"),
    );
    expect(screen.getByLabelText(label)).toHaveValue(ids.newcomer);
  });

  it("adds a member by account UUID and shows the refreshed list", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.alice}`);

    await user.type(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
      `  ${ids.newcomer.toUpperCase()}  `,
    );
    expect(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_ROLE_LABEL")),
    ).toHaveValue("reader");
    await user.click(
      screen.getByRole("button", { name: key("GATEWAY$MEMBERS_ADD_SUBMIT") }),
    );

    expect(
      await screen.findByTestId(`gateway-member-row-${ids.newcomer}`),
    ).toBeVisible();
    expect(mutations(gateway.calls)).toEqual([
      {
        method: "POST",
        path: `/v1/tenants/${TENANT}/members`,
        csrf: "csrf-token-1",
        body: { user_id: ids.newcomer, role: "reader" },
      },
    ]);
    expect(screen.getByRole("status")).toHaveTextContent(
      key("GATEWAY$MEMBERS_DONE_ADDED"),
    );
    expect(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
    ).toHaveValue("");
  });

  it("rejects a malformed, existing or own account identifier without calling the gateway", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.alice}`);
    const input = screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL"));
    const submit = screen.getByRole("button", {
      name: key("GATEWAY$MEMBERS_ADD_SUBMIT"),
    });

    await user.type(input, "alice@example.com");
    await user.click(submit);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ADD_INVALID_ID"),
    );

    await user.clear(input);
    await user.type(input, ids.carol);
    await user.click(submit);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ADD_ALREADY_MEMBER"),
    );

    await user.clear(input);
    await user.type(input, ids.alice);
    await user.click(submit);
    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ADD_SELF"),
    );
    expect(mutations(gateway.calls)).toEqual([]);
  });

  it("changes a role only after confirmation and sends nothing when cancelled", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.carol}`);
    const select = within(row(ids.carol)).getByRole("combobox");

    await user.selectOptions(select, "reader");
    const modal = await confirmModal();
    expect(modal).toHaveTextContent(ids.carol);
    expect(modal).toHaveTextContent("GATEWAY$MEMBERS_CONFIRM_ROLE_CHANGE");
    await user.click(within(modal).getByTestId("cancel-button"));
    expect(mutations(gateway.calls)).toEqual([]);
    expect(select).toHaveValue("member");

    await user.selectOptions(select, "admin");
    await user.click(
      within(await confirmModal()).getByTestId("confirm-button"),
    );

    await waitFor(() =>
      expect(within(row(ids.carol)).getByRole("combobox")).toHaveValue("admin"),
    );
    expect(mutations(gateway.calls)).toEqual([
      {
        method: "PATCH",
        path: `/v1/tenants/${TENANT}/members/${ids.carol}`,
        csrf: "csrf-token-1",
        body: { role: "admin" },
      },
    ]);
    expect(screen.queryByTestId("confirmation-modal")).toBeNull();
    expect(screen.getByRole("status")).toHaveTextContent(
      key("GATEWAY$MEMBERS_DONE_ROLE_CHANGED"),
    );
  });

  it("removes a member after confirmation", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.dave}`);

    await user.click(
      within(row(ids.dave)).getByRole("button", {
        name: /MEMBERS_REMOVE_LABEL/,
      }),
    );
    const modal = await confirmModal();
    expect(modal).toHaveTextContent("GATEWAY$MEMBERS_CONFIRM_REMOVE");
    expect(mutations(gateway.calls)).toEqual([]);
    await user.click(within(modal).getByTestId("confirm-button"));

    await waitFor(() =>
      expect(screen.queryByTestId(`gateway-member-row-${ids.dave}`)).toBeNull(),
    );
    expect(mutations(gateway.calls)).toEqual([
      {
        method: "DELETE",
        path: `/v1/tenants/${TENANT}/members/${ids.dave}`,
        csrf: "csrf-token-1",
        body: undefined,
      },
    ]);
  });

  it("warns that removing a mixed membership keeps the synchronized access", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.frank}`);

    await user.click(
      within(row(ids.frank)).getByRole("button", {
        name: /MEMBERS_REMOVE_LABEL/,
      }),
    );
    expect(await confirmModal()).toHaveTextContent(
      "GATEWAY$MEMBERS_CONFIRM_REMOVE_KEEPS_SYNC",
    );
    await user.click(screen.getByTestId("confirm-button"));

    // The account is still listed, now through synchronization only.
    await waitFor(() =>
      expect(
        within(row(ids.frank)).getByText(key("GATEWAY$MEMBERS_LOCKED_SYNCED")),
      ).toBeVisible(),
    );
  });

  it("transfers ownership after confirmation and then loses the owner controls", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.bob}`);

    await user.click(
      within(row(ids.bob)).getByRole("button", {
        name: /MEMBERS_TRANSFER_LABEL/,
      }),
    );
    const modal = await confirmModal();
    expect(modal).toHaveTextContent("GATEWAY$MEMBERS_CONFIRM_TRANSFER");
    expect(modal).toHaveTextContent(ids.bob);
    await user.click(within(modal).getByTestId("confirm-button"));

    expect(await screen.findByRole("status")).toHaveTextContent(
      key("GATEWAY$MEMBERS_DONE_TRANSFERRED"),
    );
    expect(mutations(gateway.calls)).toEqual([
      {
        method: "POST",
        path: `/v1/tenants/${TENANT}/ownership-transfer`,
        csrf: "csrf-token-1",
        body: { user_id: ids.bob },
      },
    ]);
    // The former owner is an administrator now: the new owner is out of reach.
    await waitFor(() =>
      expect(
        within(row(ids.bob)).getByText(key("GATEWAY$MEMBERS_LOCKED_OWNER")),
      ).toBeVisible(),
    );
    expect(
      within(row(ids.carol)).queryByRole("button", {
        name: /MEMBERS_TRANSFER_LABEL/,
      }),
    ).toBeNull();
  });
});

describe("GatewayMembers failures", () => {
  it.each([
    [409, "synced_membership", "GATEWAY$MEMBERS_ERROR_SYNCED"],
    [409, "owner_must_transfer", "GATEWAY$MEMBERS_ERROR_OWNER_MUST_TRANSFER"],
    [409, "conflict", "GATEWAY$MEMBERS_ERROR_CONFLICT"],
    [403, "forbidden", "GATEWAY$MEMBERS_ERROR_FORBIDDEN"],
    [403, "invalid_csrf_token", "GATEWAY$MEMBERS_ERROR_SECURITY"],
    [404, "not_found", "GATEWAY$MEMBERS_ERROR_NOT_FOUND"],
    [400, "invalid_role", "GATEWAY$MEMBERS_ERROR_INVALID"],
    [503, "unavailable", "GATEWAY$MEMBERS_ERROR_UNAVAILABLE"],
  ])(
    "explains a %i %s refusal and refreshes the list",
    async (status, code, message) => {
      const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
      server.use(
        http.delete(`${ORIGIN}/v1/tenants/:tenant/members/:user`, () =>
          HttpResponse.json(
            { code, title: "private upstream text", status },
            { status, headers: { "content-type": "application/problem+json" } },
          ),
        ),
      );
      const user = userEvent.setup();
      renderMembers();
      await screen.findByTestId(`gateway-member-row-${ids.dave}`);
      const listReads = () =>
        gateway.calls.filter((c) => c.method === "GET").length;
      const before = listReads();

      await user.click(
        within(row(ids.dave)).getByRole("button", {
          name: /MEMBERS_REMOVE_LABEL/,
        }),
      );
      await user.click(
        within(await confirmModal()).getByTestId("confirm-button"),
      );

      const alert = await screen.findByRole("alert");
      expect(alert).toHaveTextContent(message);
      expect(alert).not.toHaveTextContent("private upstream text");
      await waitFor(() => expect(listReads()).toBeGreaterThan(before));
      expect(screen.queryByTestId("confirmation-modal")).toBeNull();
    },
  );

  it("tells the owner of the page when the session ended during an action", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    const { onUnauthenticated } = renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.dave}`);
    server.use(
      http.delete(`${ORIGIN}/v1/tenants/:tenant/members/:user`, () =>
        HttpResponse.json(
          { code: "unauthenticated", status: 401 },
          { status: 401 },
        ),
      ),
    );

    await user.click(
      within(row(ids.dave)).getByRole("button", {
        name: /MEMBERS_REMOVE_LABEL/,
      }),
    );
    await user.click(
      within(await confirmModal()).getByTestId("confirm-button"),
    );

    await waitFor(() => expect(onUnauthenticated).toHaveBeenCalledTimes(1));
  });

  it("refuses to act when the signed in account changed after the list was read", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.dave}`);

    // Another tab signs in as someone else: the cookie now belongs to carol.
    gateway.subject = "mallory";
    await user.click(
      within(row(ids.dave)).getByRole("button", {
        name: /MEMBERS_REMOVE_LABEL/,
      }),
    );
    await user.click(
      within(await confirmModal()).getByTestId("confirm-button"),
    );

    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ERROR_ACCOUNT_CHANGED"),
    );
    expect(mutations(gateway.calls)).toEqual([]);
    // The reload is attributed to the new account, which cannot manage members.
    expect(
      await screen.findByText(key("GATEWAY$MEMBERS_NO_ACCESS")),
    ).toBeVisible();
    expect(screen.queryByTestId(`gateway-member-row-${ids.dave}`)).toBeNull();
  });
});

describe("GatewayMembers in flight", () => {
  it("sends a confirmed action once and keeps the dialog busy until the list is fresh", async () => {
    installGateway({ tenants: { [TENANT]: ownerTenant() } });
    let deletes = 0;
    let release: () => void = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    server.use(
      http.delete(`${ORIGIN}/v1/tenants/:tenant/members/:user`, async () => {
        deletes += 1;
        await gate;
        return new HttpResponse(null, { status: 204 });
      }),
    );
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.dave}`);

    await user.click(
      within(row(ids.dave)).getByRole("button", {
        name: /MEMBERS_REMOVE_LABEL/,
      }),
    );
    const modal = await confirmModal();
    await user.click(within(modal).getByTestId("confirm-button"));

    await waitFor(() =>
      expect(within(modal).getByTestId("confirm-button")).toBeDisabled(),
    );
    expect(within(modal).getByTestId("cancel-button")).toBeDisabled();
    expect(
      screen.getByRole("button", { name: key("GATEWAY$MEMBERS_ADD_SUBMIT") }),
    ).toBeDisabled();
    release();

    await waitFor(() =>
      expect(screen.queryByTestId("confirmation-modal")).toBeNull(),
    );
    expect(deletes).toBe(1);
  });
});

describe("GatewayMembers loading, access and refresh", () => {
  it("shows no member and no control to an account that may not manage members", async () => {
    installGateway({
      tenants: { [TENANT]: ownerTenant() },
      subject: "mallory",
    });
    renderMembers();

    expect(
      await screen.findByText(key("GATEWAY$MEMBERS_NO_ACCESS")),
    ).toBeVisible();
    expect(screen.queryByTestId(`gateway-member-row-${ids.alice}`)).toBeNull();
    expect(
      screen.queryByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
    ).toBeNull();
  });

  it("hands over to the host when there is no session to read the members with", async () => {
    server.use(
      http.get(
        `${ORIGIN}/auth/session`,
        () => new HttpResponse(null, { status: 401 }),
      ),
    );
    const { onUnauthenticated } = renderMembers();

    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ERROR_UNAUTHENTICATED"),
    );
    expect(onUnauthenticated).toHaveBeenCalledTimes(1);
  });

  it("reports an unavailable gateway, never keeps stale rows, and recovers on refresh", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.alice}`);

    server.use(
      http.get(`${ORIGIN}/v1/tenants/:tenant/members`, () =>
        HttpResponse.json(
          { code: "unavailable", status: 503 },
          { status: 503 },
        ),
      ),
    );
    await user.click(screen.getByTestId("gateway-members-refresh"));
    expect(await screen.findByRole("alert")).toHaveTextContent(
      key("GATEWAY$MEMBERS_ERROR_UNAVAILABLE"),
    );
    expect(screen.queryByTestId(`gateway-member-row-${ids.alice}`)).toBeNull();

    server.resetHandlers();
    installGateway({ tenants: gateway.tenants });
    await user.click(screen.getByTestId("gateway-members-refresh"));
    expect(
      await screen.findByTestId(`gateway-member-row-${ids.alice}`),
    ).toBeVisible();
  });

  it("reloads the list on demand and shows what changed elsewhere", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    const user = userEvent.setup();
    renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.alice}`);

    gateway.tenants[TENANT].push({ id: ids.newcomer, manual: "member" });
    expect(
      screen.queryByTestId(`gateway-member-row-${ids.newcomer}`),
    ).toBeNull();
    await user.click(screen.getByTestId("gateway-members-refresh"));

    expect(
      await screen.findByTestId(`gateway-member-row-${ids.newcomer}`),
    ).toBeVisible();
  });

  it("never mixes tenants: switching group drops the previous members and form state", async () => {
    const gateway = installGateway({
      tenants: {
        [TENANT]: ownerTenant(),
        [OTHER_TENANT]: [
          { id: ids.alice, manual: "admin" },
          { id: ids.erin, manual: "member" },
        ],
      },
    });
    const user = userEvent.setup();
    const { switchTenant } = renderMembers();
    await screen.findByTestId(`gateway-member-row-${ids.carol}`);
    await user.type(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
      "draft",
    );

    switchTenant(OTHER_TENANT);

    expect(
      await screen.findByTestId(`gateway-member-row-${ids.erin}`),
    ).toBeVisible();
    expect(screen.queryByTestId(`gateway-member-row-${ids.carol}`)).toBeNull();
    expect(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
    ).toHaveValue("");
    // The administrator of the second group cannot add administrators there.
    const roles = within(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_ROLE_LABEL")),
    )
      .getAllByRole("option")
      .map((option) => (option as HTMLOptionElement).value);
    expect(roles).toEqual(["member", "reader"]);

    await user.type(
      screen.getByLabelText(key("GATEWAY$MEMBERS_ADD_USER_LABEL")),
      ids.newcomer,
    );
    await user.click(
      screen.getByRole("button", { name: key("GATEWAY$MEMBERS_ADD_SUBMIT") }),
    );
    await waitFor(() => expect(mutations(gateway.calls)).toHaveLength(1));
    expect(mutations(gateway.calls)[0].path).toBe(
      `/v1/tenants/${OTHER_TENANT}/members`,
    );
  });

  it("does not call the gateway for an identifier that is not a canonical tenant UUID", async () => {
    const gateway = installGateway({ tenants: { [TENANT]: ownerTenant() } });
    renderMembers("not-a-tenant");

    expect(
      await screen.findByText(key("GATEWAY$MEMBERS_INVALID_TENANT")),
    ).toBeVisible();
    expect(gateway.calls).toEqual([]);
  });
});
