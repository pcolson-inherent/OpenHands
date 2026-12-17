import {
  QueryClient,
  QueryClientProvider,
  focusManager,
} from "@tanstack/react-query";
import { act, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { http, HttpResponse } from "msw";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { server } from "#/mocks/node";
import GatewayRoute from "#/routes/gateway-app";
import {
  redirectBrowserTo,
  reloadBrowser,
} from "#/api/gateway/gateway-navigation";
import {
  __resetActiveStoreForTests,
  getActiveBackend,
  getRegisteredBackends,
} from "#/api/backend-registry/active-store";

vi.mock("#/api/gateway/gateway-navigation", () => ({
  redirectBrowserTo: vi.fn(),
  reloadBrowser: vi.fn(),
}));

const PERSONAL = {
  id: "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
  kind: "personal",
  name: null,
  role: "owner",
};
const GROUP = {
  id: "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
  kind: "group",
  name: "Plateforme",
  role: "member",
};
const OTHER_GROUP = {
  id: "0a1b2c3d-4e5f-4a6b-8c7d-1e2f3a4b5c6d",
  kind: "group",
  name: "Recherche",
  role: "reader",
};

const session = (overrides: Record<string, unknown> = {}) => ({
  issuer: "https://sso.example/realms/canvas",
  subject: "user-1",
  email: "ada@example.test",
  name: "Ada Lovelace",
  expires_at: new Date(Date.now() + 3_600_000).toISOString(),
  csrf_token: "csrf-1",
  ...overrides,
});

const SELF_ID = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const PEER_ID = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

const memberEntry = (id: string, role: string, current = false) => ({
  user_id: id,
  role,
  manual_role: role,
  synced_role: null,
  sources: ["manual"],
  current,
});

/**
 * The member list of a group as its owners and administrators read it. Any
 * other role is refused, like the gateway does; unlisted groups too.
 */
function membersListResolver(listTenants: () => object[]) {
  return ({ params }: { params: Record<string, unknown> }) => {
    const tenant = (listTenants() as { id: string; role: string }[]).find(
      (entry) => entry.id === params.tenantId,
    );
    if (!tenant || !["owner", "admin"].includes(tenant.role)) {
      return HttpResponse.json({ code: "forbidden" }, { status: 403 });
    }
    return HttpResponse.json({
      tenant_id: tenant.id,
      members: [
        memberEntry(SELF_ID, tenant.role, true),
        memberEntry(PEER_ID, "member"),
      ],
    });
  };
}

const membersListHandler = (listTenants: () => object[]) =>
  http.get("/v1/tenants/:tenantId/members", membersListResolver(listTenants));

function useGateway({
  tenants = [PERSONAL, GROUP],
  sessionBody = session(),
}: {
  tenants?: object[] | (() => object[]);
  sessionBody?: object;
} = {}) {
  const listTenants = () =>
    typeof tenants === "function" ? tenants() : tenants;
  server.use(
    http.get("/auth/session", () => HttpResponse.json(sessionBody)),
    http.get("/v1/tenants", () =>
      HttpResponse.json({ tenants: listTenants() }),
    ),
    membersListHandler(listTenants),
  );
}

function renderGateway(initialEntry = "/") {
  const queryClient = new QueryClient();
  const router = createMemoryRouter([{ path: "*", Component: GatewayRoute }], {
    initialEntries: [initialEntry],
  });
  const view = render(
    <QueryClientProvider client={queryClient}>
      <RouterProvider router={router} />
    </QueryClientProvider>,
  );
  return { router, queryClient, ...view };
}

const selector = () =>
  screen.findByRole("combobox", { name: "GATEWAY$SPACE_SELECTOR_LABEL" });

describe("managed mode gateway app", () => {
  beforeEach(() => {
    vi.mocked(redirectBrowserTo).mockClear();
  });

  afterEach(() => {
    focusManager.setFocused(undefined);
  });

  describe("signed in", () => {
    it("opens the personal space first and shows identity and a translated label", async () => {
      useGateway();

      const { router } = renderGateway("/");

      expect(await screen.findByText("Ada Lovelace")).toBeInTheDocument();
      await waitFor(() =>
        expect(router.state.location.pathname).toBe(`/spaces/${PERSONAL.id}`),
      );
      const select = await selector();
      expect(select).toHaveValue(PERSONAL.id);
      expect(
        within(select).getByRole("option", { name: "GATEWAY$PERSONAL_SPACE" }),
      ).toBeInTheDocument();
      expect(
        within(select).getByRole("option", { name: "Plateforme" }),
      ).toBeInTheDocument();
    });

    it("moves to the chosen group through its own route", async () => {
      useGateway();
      const user = userEvent.setup();
      const { router } = renderGateway(`/spaces/${PERSONAL.id}`);

      await user.selectOptions(await selector(), GROUP.id);

      await waitFor(() =>
        expect(router.state.location.pathname).toBe(`/spaces/${GROUP.id}`),
      );
      expect(
        await screen.findByRole("heading", { name: "Plateforme" }),
      ).toBeInTheDocument();
      expect(screen.getByText("GATEWAY$ROLE_MEMBER")).toBeInTheDocument();
    });

    it("restores each tab's own selection after a reload from the URL alone", async () => {
      useGateway({ tenants: [PERSONAL, GROUP, OTHER_GROUP] });
      const storageBefore = [
        Object.keys(localStorage),
        Object.keys(sessionStorage),
      ];

      const firstTab = renderGateway(`/spaces/${GROUP.id}`);
      expect(
        await screen.findByRole("heading", { name: "Plateforme" }),
      ).toBeInTheDocument();
      firstTab.unmount();

      const secondTab = renderGateway(`/spaces/${OTHER_GROUP.id}`);
      expect(
        await screen.findByRole("heading", { name: "Recherche" }),
      ).toBeInTheDocument();
      expect(await selector()).toHaveValue(OTHER_GROUP.id);
      secondTab.unmount();

      renderGateway(`/spaces/${GROUP.id}`);
      expect(await selector()).toHaveValue(GROUP.id);
      expect([Object.keys(localStorage), Object.keys(sessionStorage)]).toEqual(
        storageBefore,
      );
    });

    it("never starts an execution: the space says kagent is not connected", async () => {
      useGateway();
      renderGateway(`/spaces/${PERSONAL.id}`);

      expect(
        await screen.findByText("GATEWAY$EXECUTION_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
      expect(
        screen.queryByTestId("app-outlet-content"),
      ).not.toBeInTheDocument();
    });
  });

  describe("access removed", () => {
    it("shows neither name nor history for a group the account can no longer open", async () => {
      useGateway({ tenants: [PERSONAL] });

      renderGateway(`/spaces/${GROUP.id}`);

      expect(
        await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
      expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
      expect(
        screen.queryByText("GATEWAY$EXECUTION_UNAVAILABLE_TITLE"),
      ).not.toBeInTheDocument();
      expect(
        screen.queryByRole("heading", { name: "Plateforme" }),
      ).not.toBeInTheDocument();
    });

    it("treats a malformed space id the same way", async () => {
      useGateway();

      renderGateway("/spaces/not-a-uuid");

      expect(
        await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
    });

    it("hides stale spaces until the returning tab finishes checking the new account", async () => {
      useGateway();
      renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: GROUP.name });
      let release!: () => void;
      const pending = new Promise<void>((resolve) => {
        release = resolve;
      });
      const requested = vi.fn();
      server.use(
        http.get("/auth/session", () =>
          HttpResponse.json(
            session({
              subject: "user-2",
              name: "Grace Hopper",
              csrf_token: "csrf-2",
            }),
          ),
        ),
        http.get("/v1/tenants", async () => {
          requested();
          await pending;
          return HttpResponse.json({ tenants: [OTHER_GROUP] });
        }),
      );
      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });
      try {
        await waitFor(() => expect(requested).toHaveBeenCalled());
        expect(screen.queryAllByText(GROUP.name)).toHaveLength(0);
        expect(screen.queryByText("Ada Lovelace")).not.toBeInTheDocument();
      } finally {
        release();
      }
      expect(await screen.findByText("Grace Hopper")).toBeInTheDocument();
      expect(
        screen.getByText("GATEWAY$SPACE_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
    });

    it("rejects a session change during a tenant lookup", async () => {
      let current = session();
      server.use(
        http.get("/auth/session", () => HttpResponse.json(current)),
        http.get("/v1/tenants", () => {
          current = session({ subject: "user-2", csrf_token: "csrf-2" });
          return HttpResponse.json({ tenants: [GROUP] });
        }),
      );
      renderGateway(`/spaces/${GROUP.id}`);
      expect(
        await screen.findByText("GATEWAY$UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
      expect(screen.queryAllByText(GROUP.name)).toHaveLength(0);
    });

    it("drops the group from the screen as soon as a refresh no longer lists it", async () => {
      let tenants: object[] = [PERSONAL, GROUP];
      useGateway({ tenants: () => tenants });
      renderGateway(`/spaces/${GROUP.id}`);
      expect(
        await screen.findByRole("heading", { name: "Plateforme" }),
      ).toBeInTheDocument();

      tenants = [PERSONAL];
      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });

      expect(
        await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
      expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
    });

    it("keeps the removed name out of a fresh load after a reload", async () => {
      useGateway({ tenants: [PERSONAL, GROUP] });
      const before = renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      before.unmount();

      useGateway({ tenants: [PERSONAL] });
      renderGateway(`/spaces/${GROUP.id}`);

      expect(
        await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
      expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
    });
  });

  describe("no membership", () => {
    it("explains it while keeping identity and sign out available", async () => {
      useGateway({ tenants: [] });

      renderGateway("/");

      expect(
        await screen.findByText("GATEWAY$NO_MEMBERSHIP_TITLE"),
      ).toBeInTheDocument();
      expect(screen.getByText("Ada Lovelace")).toBeInTheDocument();
      expect(
        screen.getByRole("button", { name: "GATEWAY$SIGN_OUT" }),
      ).toBeEnabled();
    });
  });

  describe("expired access", () => {
    it("asks to sign in again and returns to the same space afterwards", async () => {
      server.use(
        http.get("/auth/session", () =>
          HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
        ),
      );
      const user = userEvent.setup();
      renderGateway(`/spaces/${GROUP.id}?tab=1`);

      expect(
        await screen.findByText("GATEWAY$SESSION_EXPIRED_TITLE"),
      ).toBeInTheDocument();
      expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
      await user.click(screen.getByRole("button", { name: "GATEWAY$SIGN_IN" }));

      expect(redirectBrowserTo).toHaveBeenCalledWith(
        `/auth/login?return_to=${encodeURIComponent(`/spaces/${GROUP.id}?tab=1`)}`,
      );
    });

    it("treats a 401 on the space list like an expired session", async () => {
      server.use(
        http.get("/auth/session", () => HttpResponse.json(session())),
        http.get("/v1/tenants", () =>
          HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
        ),
      );

      renderGateway(`/spaces/${GROUP.id}`);

      expect(
        await screen.findByText("GATEWAY$SESSION_EXPIRED_TITLE"),
      ).toBeInTheDocument();
    });

    it("switches to the expired screen when the session passes its expiry", async () => {
      useGateway({
        sessionBody: session({
          expires_at: new Date(Date.now() + 400).toISOString(),
        }),
      });
      renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });

      expect(
        await screen.findByText(
          "GATEWAY$SESSION_EXPIRED_TITLE",
          {},
          { timeout: 3000 },
        ),
      ).toBeInTheDocument();
      expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
    });
  });

  describe("gateway unavailable", () => {
    it("shows an error with retry and never falls back to anything local", async () => {
      let healthy = false;
      server.use(
        http.get("/auth/session", () => HttpResponse.json(session())),
        http.get("/v1/tenants", () =>
          healthy
            ? HttpResponse.json({ tenants: [PERSONAL] })
            : HttpResponse.json({ code: "unavailable" }, { status: 503 }),
        ),
      );
      const user = userEvent.setup();
      renderGateway(`/spaces/${PERSONAL.id}`);

      expect(
        await screen.findByText("GATEWAY$UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
      expect(
        screen.queryByText("GATEWAY$EXECUTION_UNAVAILABLE_TITLE"),
      ).not.toBeInTheDocument();

      healthy = true;
      await user.click(screen.getByRole("button", { name: "GATEWAY$RETRY" }));

      expect(
        await screen.findByText("GATEWAY$EXECUTION_UNAVAILABLE_TITLE"),
      ).toBeInTheDocument();
    });
  });

  describe("sign out", () => {
    it("posts the CSRF token, then shows a signed out screen with no space data", async () => {
      useGateway();
      let csrf: string | null = null;
      server.use(
        http.post("/auth/logout", ({ request }) => {
          csrf = request.headers.get("X-CSRF-Token");
          return new HttpResponse(null, { status: 204 });
        }),
      );
      const user = userEvent.setup();
      renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });

      await user.click(
        screen.getByRole("button", { name: "GATEWAY$SIGN_OUT" }),
      );

      expect(
        await screen.findByText("GATEWAY$SIGNED_OUT_TITLE"),
      ).toBeInTheDocument();
      expect(csrf).toBe("csrf-1");
      expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
      expect(screen.queryByText("Ada Lovelace")).not.toBeInTheDocument();
      expect(redirectBrowserTo).not.toHaveBeenCalled();
    });

    it("follows the provider logout redirect when the gateway sends one", async () => {
      useGateway();
      server.use(
        http.post("/auth/logout", () =>
          HttpResponse.json({ redirect: "https://sso.example/logout" }),
        ),
      );
      const user = userEvent.setup();
      renderGateway(`/spaces/${PERSONAL.id}`);
      await screen.findByText("GATEWAY$EXECUTION_UNAVAILABLE_TITLE");

      await user.click(
        screen.getByRole("button", { name: "GATEWAY$SIGN_OUT" }),
      );

      await waitFor(() =>
        expect(redirectBrowserTo).toHaveBeenCalledWith(
          "https://sso.example/logout",
        ),
      );
    });

    it("stays signed in and says so when the gateway refuses the logout", async () => {
      useGateway();
      server.use(
        http.post("/auth/logout", () =>
          HttpResponse.json({ code: "invalid_csrf_token" }, { status: 403 }),
        ),
      );
      const user = userEvent.setup();
      renderGateway(`/spaces/${PERSONAL.id}`);
      await screen.findByText("GATEWAY$EXECUTION_UNAVAILABLE_TITLE");

      await user.click(
        screen.getByRole("button", { name: "GATEWAY$SIGN_OUT" }),
      );

      expect(
        await screen.findByText("GATEWAY$SIGN_OUT_FAILED"),
      ).toBeInTheDocument();
      expect(screen.getByText("Ada Lovelace")).toBeInTheDocument();
    });
  });
  describe("group management", () => {
    const NEW_GROUP_ID = "c4d5e6f7-0a1b-4c2d-9e3f-4a5b6c7d8e9f";

    interface Write {
      method: string;
      pathname: string;
      csrf: string | null;
      body: unknown;
    }

    interface GroupGateway {
      tenants: object[];
      canCreateGroup: unknown;
      listCalls: number;
      writes: Write[];
    }

    const asRole = (role: string) => ({ ...GROUP, role });

    async function record(
      state: GroupGateway,
      request: Request,
    ): Promise<void> {
      const text = await request.text();
      state.writes.push({
        method: request.method,
        pathname: new URL(request.url).pathname,
        csrf: request.headers.get("x-csrf-token"),
        body: text ? JSON.parse(text) : null,
      });
    }

    /** A gateway whose list reflects what the group writes did to it. */
    function setupGroupGateway(
      initial: Partial<Pick<GroupGateway, "tenants" | "canCreateGroup">> = {},
    ): GroupGateway {
      const state: GroupGateway = {
        tenants: [PERSONAL, GROUP],
        canCreateGroup: undefined,
        listCalls: 0,
        writes: [],
        ...initial,
      };
      server.use(
        http.get("/auth/session", () => HttpResponse.json(session())),
        http.get("/v1/tenants", () => {
          state.listCalls += 1;
          return HttpResponse.json({
            tenants: state.tenants,
            can_create_group: state.canCreateGroup,
          });
        }),
        membersListHandler(() => state.tenants),
      );
      return state;
    }

    const groupBody = (overrides: object = {}) => ({
      id: GROUP.id,
      name: "Plateforme",
      archived: false,
      archived_at: null,
      created_at: "2030-01-01T00:00:00Z",
      updated_at: "2030-01-01T00:00:00Z",
      ...overrides,
    });

    const openGroup = async (role: string, path = `/spaces/${GROUP.id}`) => {
      const state = setupGroupGateway({ tenants: [PERSONAL, asRole(role)] });
      const view = renderGateway(path);
      await screen.findByTestId("gateway-space");
      return { state, ...view };
    };

    describe("creation", () => {
      it.each([
        ["absent", undefined],
        ["false", false],
        ["the string true", "true"],
      ])("offers no creation when the capability is %s", async (_l, value) => {
        setupGroupGateway({ canCreateGroup: value });
        renderGateway(`/spaces/${PERSONAL.id}`);
        await screen.findByTestId("gateway-space");

        expect(
          screen.queryByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        ).not.toBeInTheDocument();
      });

      it("creates a group with the CSRF token, revalidates access and opens the new space", async () => {
        const state = setupGroupGateway({ canCreateGroup: true });
        server.use(
          http.post("/v1/groups", async ({ request }) => {
            await record(state, request);
            state.tenants = [
              ...state.tenants,
              { ...GROUP, id: NEW_GROUP_ID, name: "Socle", role: "owner" },
            ];
            return HttpResponse.json(
              groupBody({ id: NEW_GROUP_ID, name: "Socle" }),
              { status: 201 },
            );
          }),
        );
        const user = userEvent.setup();
        const { router } = renderGateway(`/spaces/${PERSONAL.id}`);
        await screen.findByTestId("gateway-space");
        const listCallsBefore = state.listCalls;

        await user.click(
          await screen.findByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );
        const dialog = await screen.findByRole("dialog");
        await user.type(
          within(dialog).getByLabelText("GATEWAY$GROUP_NAME_LABEL"),
          "  Socle  ",
        );
        await user.click(
          within(dialog).getByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );

        await waitFor(() =>
          expect(router.state.location.pathname).toBe(
            `/spaces/${NEW_GROUP_ID}`,
          ),
        );
        expect(state.writes).toEqual([
          {
            method: "POST",
            pathname: "/v1/groups",
            csrf: "csrf-1",
            body: { name: "Socle" },
          },
        ]);
        expect(state.listCalls).toBeGreaterThan(listCallsBefore);
        expect(
          await screen.findByRole("heading", { name: "Socle" }),
        ).toBeInTheDocument();
        expect(screen.getByTestId("gateway-group-notice")).toHaveTextContent(
          "GATEWAY$NOTICE_GROUP_CREATED",
        );
        expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
      });

      it("keeps the form open with the name error and does not revalidate", async () => {
        const state = setupGroupGateway({ canCreateGroup: true });
        server.use(
          http.post("/v1/groups", () =>
            HttpResponse.json({ code: "invalid_name" }, { status: 400 }),
          ),
        );
        const user = userEvent.setup();
        renderGateway(`/spaces/${PERSONAL.id}`);
        await user.click(
          await screen.findByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );
        const dialog = await screen.findByRole("dialog");
        await user.type(
          within(dialog).getByLabelText("GATEWAY$GROUP_NAME_LABEL"),
          "Bad",
        );
        const listCallsBefore = state.listCalls;

        await user.click(
          within(dialog).getByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );

        expect(
          await within(dialog).findByText("GATEWAY$GROUP_NAME_INVALID"),
        ).toBeInTheDocument();
        expect(state.listCalls).toBe(listCallsBefore);
      });

      it("does not submit an empty name", async () => {
        const state = setupGroupGateway({ canCreateGroup: true });
        const user = userEvent.setup();
        renderGateway(`/spaces/${PERSONAL.id}`);
        await user.click(
          await screen.findByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );
        const dialog = await screen.findByRole("dialog");
        await user.type(
          within(dialog).getByLabelText("GATEWAY$GROUP_NAME_LABEL"),
          "   ",
        );

        expect(
          within(dialog).getByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        ).toBeDisabled();
        expect(state.writes).toEqual([]);
      });

      it("withdraws the creation offer after a refusal and says the access was refreshed", async () => {
        const state = setupGroupGateway({ canCreateGroup: true });
        server.use(
          http.post("/v1/groups", () => {
            state.canCreateGroup = false;
            return HttpResponse.json({ code: "forbidden" }, { status: 403 });
          }),
        );
        const user = userEvent.setup();
        renderGateway(`/spaces/${PERSONAL.id}`);
        await user.click(
          await screen.findByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );
        const dialog = await screen.findByRole("dialog");
        await user.type(
          within(dialog).getByLabelText("GATEWAY$GROUP_NAME_LABEL"),
          "Socle",
        );
        await user.click(
          within(dialog).getByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        );

        expect(await screen.findByRole("alert")).toHaveTextContent(
          "GATEWAY$NOTICE_REFUSED_DENIED",
        );
        expect(
          screen.queryByRole("button", { name: "GATEWAY$CREATE_GROUP" }),
        ).not.toBeInTheDocument();
      });
    });

    describe("rename", () => {
      it.each(["owner", "admin"])(
        "lets a %s rename, then shows the name the gateway lists",
        async (role) => {
          const { state } = await openGroup(role);
          server.use(
            http.patch(`/v1/groups/${GROUP.id}`, async ({ request }) => {
              await record(state, request);
              state.tenants = [PERSONAL, { ...asRole(role), name: "Socle" }];
              return HttpResponse.json(groupBody({ name: "Socle" }));
            }),
          );
          const user = userEvent.setup();

          await user.click(
            screen.getByRole("button", { name: "GATEWAY$RENAME_GROUP" }),
          );
          const dialog = await screen.findByRole("dialog");
          const input = within(dialog).getByLabelText(
            "GATEWAY$GROUP_NAME_LABEL",
          );
          expect(input).toHaveValue("Plateforme");
          await user.clear(input);
          await user.type(input, "Socle");
          await user.click(
            within(dialog).getByRole("button", { name: "BUTTON$SAVE" }),
          );

          expect(
            await screen.findByRole("heading", { name: "Socle" }),
          ).toBeInTheDocument();
          expect(state.writes).toEqual([
            {
              method: "PATCH",
              pathname: `/v1/groups/${GROUP.id}`,
              csrf: "csrf-1",
              body: { name: "Socle" },
            },
          ]);
          expect(screen.getByTestId("gateway-group-notice")).toHaveTextContent(
            "GATEWAY$NOTICE_GROUP_RENAMED",
          );
          expect(
            screen.getByRole("option", { name: "Socle" }),
          ).toBeInTheDocument();
        },
      );

      it.each(["member", "reader"])("offers a %s no rename", async (role) => {
        await openGroup(role);

        expect(
          screen.queryByRole("button", { name: "GATEWAY$RENAME_GROUP" }),
        ).not.toBeInTheDocument();
      });
    });

    describe("archive", () => {
      it("asks for confirmation and sends nothing when it is cancelled", async () => {
        const { state } = await openGroup("owner");
        const user = userEvent.setup();

        await user.click(
          screen.getByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
        );
        expect(
          await screen.findByText("GATEWAY$ARCHIVE_GROUP_CONFIRM"),
        ).toBeInTheDocument();
        await user.click(screen.getByTestId("cancel-button"));

        expect(
          screen.queryByTestId("confirmation-modal"),
        ).not.toBeInTheDocument();
        expect(state.writes).toEqual([]);
      });

      it("archives after confirmation, revalidates and returns to the first space", async () => {
        const { state, router } = await openGroup("owner");
        server.use(
          http.delete(`/v1/groups/${GROUP.id}`, async ({ request }) => {
            await record(state, request);
            state.tenants = [PERSONAL];
            return HttpResponse.json(groupBody({ archived: true }));
          }),
        );
        const user = userEvent.setup();

        await user.click(
          screen.getByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
        );
        await user.click(await screen.findByTestId("confirm-button"));

        await waitFor(() =>
          expect(router.state.location.pathname).toBe(`/spaces/${PERSONAL.id}`),
        );
        expect(state.writes).toEqual([
          {
            method: "DELETE",
            pathname: `/v1/groups/${GROUP.id}`,
            csrf: "csrf-1",
            body: null,
          },
        ]);
        expect(await screen.findByRole("status")).toHaveTextContent(
          "GATEWAY$NOTICE_GROUP_ARCHIVED",
        );
        expect(screen.queryByText("Plateforme")).not.toBeInTheDocument();
      });

      it.each(["admin", "member", "reader"])(
        "offers a %s no archive",
        async (role) => {
          await openGroup(role);

          expect(
            screen.queryByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
          ).not.toBeInTheDocument();
        },
      );

      it("refreshes access and explains a conflict instead of assuming the result", async () => {
        const { state } = await openGroup("owner");
        server.use(
          http.delete(`/v1/groups/${GROUP.id}`, () => {
            state.tenants = [PERSONAL];
            return HttpResponse.json({ code: "archived" }, { status: 409 });
          }),
        );
        const user = userEvent.setup();

        await user.click(
          screen.getByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
        );
        await user.click(await screen.findByTestId("confirm-button"));

        expect(await screen.findByRole("alert")).toHaveTextContent(
          "GATEWAY$NOTICE_REFUSED_CONFLICT",
        );
        expect(
          await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE"),
        ).toBeInTheDocument();
      });
    });

    describe("leave", () => {
      it("explains why synchronized access cannot be removed here", async () => {
        await openGroup("reader");
        server.use(
          http.post(`/v1/tenants/${GROUP.id}/leave`, () =>
            HttpResponse.json({ code: "synced_membership" }, { status: 409 }),
          ),
        );
        const user = userEvent.setup();
        await user.click(
          screen.getByRole("button", { name: "GATEWAY$LEAVE_GROUP" }),
        );
        await user.click(await screen.findByTestId("confirm-button"));
        expect(await screen.findByRole("alert")).toHaveTextContent(
          "GATEWAY$MEMBERS_ERROR_SYNCED",
        );
      });

      it.each(["admin", "member", "reader"])(
        "lets a %s leave after confirmation and keeps the other spaces",
        async (role) => {
          const { state, router } = await openGroup(role);
          server.use(
            http.post(`/v1/tenants/${GROUP.id}/leave`, async ({ request }) => {
              await record(state, request);
              state.tenants = [PERSONAL];
              return new HttpResponse(null, { status: 204 });
            }),
          );
          const user = userEvent.setup();

          await user.click(
            screen.getByRole("button", { name: "GATEWAY$LEAVE_GROUP" }),
          );
          expect(state.writes).toEqual([]);
          expect(
            await screen.findByText("GATEWAY$LEAVE_GROUP_CONFIRM"),
          ).toBeInTheDocument();
          await user.click(screen.getByTestId("confirm-button"));

          await waitFor(() =>
            expect(router.state.location.pathname).toBe(
              `/spaces/${PERSONAL.id}`,
            ),
          );
          expect(state.writes).toEqual([
            {
              method: "POST",
              pathname: `/v1/tenants/${GROUP.id}/leave`,
              csrf: "csrf-1",
              body: null,
            },
          ]);
          expect(await screen.findByRole("status")).toHaveTextContent(
            "GATEWAY$NOTICE_GROUP_LEFT",
          );
          expect(
            screen.getByRole("option", { name: "GATEWAY$PERSONAL_SPACE" }),
          ).toBeInTheDocument();
        },
      );

      it("offers the owner no leave: ownership must be handed over first", async () => {
        await openGroup("owner");

        expect(
          screen.queryByRole("button", { name: "GATEWAY$LEAVE_GROUP" }),
        ).not.toBeInTheDocument();
      });
    });

    it("offers no management on the personal space", async () => {
      setupGroupGateway({ canCreateGroup: false });
      renderGateway(`/spaces/${PERSONAL.id}`);
      await screen.findByTestId("gateway-space");

      for (const name of [
        "GATEWAY$RENAME_GROUP",
        "GATEWAY$ARCHIVE_GROUP",
        "GATEWAY$LEAVE_GROUP",
      ]) {
        expect(screen.queryByRole("button", { name })).not.toBeInTheDocument();
      }
    });

    it("sends the user to sign in again when a write finds the session gone", async () => {
      await openGroup("owner");
      server.use(
        http.delete(`/v1/groups/${GROUP.id}`, () => {
          server.use(
            http.get("/auth/session", () =>
              HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
            ),
          );
          return HttpResponse.json(
            { code: "unauthenticated" },
            { status: 401 },
          );
        }),
      );
      const user = userEvent.setup();

      await user.click(
        screen.getByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
      );
      await user.click(await screen.findByTestId("confirm-button"));

      expect(
        await screen.findByText("GATEWAY$SESSION_EXPIRED_TITLE"),
      ).toBeInTheDocument();
    });
  });
  describe("group members", () => {
    interface MembersGateway {
      tenants: object[];
      tenantListCalls: number;
      memberReads: string[];
      writes: {
        method: string;
        pathname: string;
        csrf: string | null;
        body: unknown;
      }[];
    }

    const asRole = (role: string) => ({ ...GROUP, role });
    const SECOND_PEER_ID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    const settle = () => new Promise((resolve) => setTimeout(resolve, 150));

    function setupMembersGateway(tenants: object[]): MembersGateway {
      const state: MembersGateway = {
        tenants,
        tenantListCalls: 0,
        memberReads: [],
        writes: [],
      };
      const list = membersListResolver(() => state.tenants);
      server.use(
        http.get("/auth/session", () => HttpResponse.json(session())),
        http.get("/v1/tenants", () => {
          state.tenantListCalls += 1;
          return HttpResponse.json({ tenants: state.tenants });
        }),
        http.get("/v1/tenants/:tenantId/members", (info) => {
          state.memberReads.push(info.params.tenantId as string);
          return list(info);
        }),
      );
      return state;
    }

    async function recordWrite(state: MembersGateway, request: Request) {
      const text = await request.text();
      state.writes.push({
        method: request.method,
        pathname: new URL(request.url).pathname,
        csrf: request.headers.get("x-csrf-token"),
        body: text ? JSON.parse(text) : null,
      });
    }

    const peerRow = (id = PEER_ID) =>
      screen.findByTestId(`gateway-member-row-${id}`);

    const confirmRemovalOfPeer = async (
      user: ReturnType<typeof userEvent.setup>,
    ) => {
      await user.click(
        within(await peerRow()).getByRole("button", {
          name: "GATEWAY$MEMBERS_REMOVE_LABEL",
        }),
      );
      await user.click(await screen.findByTestId("confirm-button"));
    };

    describe("who sees it", () => {
      it.each(["owner", "admin"])(
        "lists the members of a group to its %s from that group only",
        async (role) => {
          const state = setupMembersGateway([PERSONAL, asRole(role)]);

          renderGateway(`/spaces/${GROUP.id}`);

          expect(await peerRow()).toBeInTheDocument();
          expect(screen.getByTestId("gateway-members")).toBeInTheDocument();
          expect(state.memberReads).toEqual([GROUP.id]);
        },
      );

      it.each(["member", "reader"])(
        "shows a %s no member list and never asks the gateway for one",
        async (role) => {
          const state = setupMembersGateway([PERSONAL, asRole(role)]);

          renderGateway(`/spaces/${GROUP.id}`);
          await screen.findByTestId("gateway-space");
          await settle();

          expect(
            screen.queryByTestId("gateway-members"),
          ).not.toBeInTheDocument();
          expect(state.memberReads).toEqual([]);
        },
      );

      it("offers no member list in a personal space", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("owner")]);

        renderGateway(`/spaces/${PERSONAL.id}`);
        await screen.findByTestId("gateway-space");
        await settle();

        expect(screen.queryByTestId("gateway-members")).not.toBeInTheDocument();
        expect(state.memberReads).toEqual([]);
      });

      it("shows nothing of the previous group while the next group's members load", async () => {
        const second = { ...OTHER_GROUP, role: "admin" };
        const state = setupMembersGateway([PERSONAL, asRole("owner"), second]);
        let release!: () => void;
        const pending = new Promise<void>((resolve) => {
          release = resolve;
        });
        server.use(
          http.get(`/v1/tenants/${second.id}/members`, async () => {
            state.memberReads.push(second.id);
            await pending;
            return HttpResponse.json({
              tenant_id: second.id,
              members: [
                memberEntry(SELF_ID, "admin", true),
                memberEntry(SECOND_PEER_ID, "reader"),
              ],
            });
          }),
        );
        const user = userEvent.setup();
        renderGateway(`/spaces/${GROUP.id}`);
        await peerRow();

        await user.selectOptions(await selector(), second.id);

        await waitFor(() => expect(state.memberReads).toContain(second.id));
        expect(
          screen.queryByTestId(`gateway-member-row-${PEER_ID}`),
        ).not.toBeInTheDocument();
        release();
        expect(await peerRow(SECOND_PEER_ID)).toBeInTheDocument();
        expect(
          screen.queryByTestId(`gateway-member-row-${PEER_ID}`),
        ).not.toBeInTheDocument();
      });
    });

    describe("ownership transfer", () => {
      it("sends the live CSRF token, then shows the access the gateway lists now", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("owner")]);
        server.use(
          http.post(
            `/v1/tenants/${GROUP.id}/ownership-transfer`,
            async ({ request }) => {
              await recordWrite(state, request);
              state.tenants = [PERSONAL, asRole("admin")];
              return HttpResponse.json({
                tenant_id: GROUP.id,
                owner_user_id: PEER_ID,
                former_owner_role: "admin",
              });
            },
          ),
        );
        const user = userEvent.setup();
        renderGateway(`/spaces/${GROUP.id}`);
        expect(
          screen.queryByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
        ).not.toBeInTheDocument();
        await user.click(
          within(await peerRow()).getByRole("button", {
            name: "GATEWAY$MEMBERS_TRANSFER_LABEL",
          }),
        );
        await user.click(await screen.findByTestId("confirm-button"));

        await waitFor(() =>
          expect(screen.getByText("GATEWAY$ROLE_ADMIN")).toBeInTheDocument(),
        );
        expect(state.writes).toEqual([
          {
            method: "POST",
            pathname: `/v1/tenants/${GROUP.id}/ownership-transfer`,
            csrf: "csrf-1",
            body: { user_id: PEER_ID },
          },
        ]);
        expect(
          screen.queryByRole("button", { name: "GATEWAY$ARCHIVE_GROUP" }),
        ).not.toBeInTheDocument();
        expect(screen.getByTestId("gateway-group-notice")).toHaveTextContent(
          "GATEWAY$MEMBERS_DONE_TRANSFERRED",
        );
        expect(await peerRow()).toBeInTheDocument();
        expect(state.tenantListCalls).toBe(2);
      });
    });

    describe("lost rights", () => {
      it("withdraws the member list once the refreshed access no longer allows it", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("admin")]);
        server.use(
          http.get(`/v1/tenants/${GROUP.id}/members`, () => {
            state.memberReads.push(GROUP.id);
            state.tenants = [PERSONAL, asRole("member")];
            return HttpResponse.json({ code: "forbidden" }, { status: 403 });
          }),
        );

        renderGateway(`/spaces/${GROUP.id}`);

        expect(
          await screen.findByText("GATEWAY$ROLE_MEMBER"),
        ).toBeInTheDocument();
        await settle();
        expect(screen.queryByTestId("gateway-members")).not.toBeInTheDocument();
        expect(state.memberReads).toEqual([GROUP.id]);
        expect(state.tenantListCalls).toBe(2);
      });

      it("refreshes access once and does not loop when the list stays refused", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("admin")]);
        server.use(
          http.get(`/v1/tenants/${GROUP.id}/members`, () => {
            state.memberReads.push(GROUP.id);
            return HttpResponse.json({ code: "forbidden" }, { status: 403 });
          }),
        );

        renderGateway(`/spaces/${GROUP.id}`);

        // One read, one refresh of access, then the same refusal shown.
        await waitFor(() => expect(state.memberReads).toHaveLength(2));
        expect(
          await screen.findByText("GATEWAY$MEMBERS_NO_ACCESS"),
        ).toBeInTheDocument();
        await settle();
        expect(state.tenantListCalls).toBe(2);
        expect(state.memberReads).toHaveLength(2);
      });

      it.each([
        [403, "forbidden", "GATEWAY$NOTICE_REFUSED_DENIED"],
        [409, "conflict", "GATEWAY$NOTICE_REFUSED_CONFLICT"],
      ])(
        "refreshes access when a removal is refused with %s %s",
        async (status, code, notice) => {
          const state = setupMembersGateway([PERSONAL, asRole("admin")]);
          server.use(
            http.delete(
              `/v1/tenants/${GROUP.id}/members/${PEER_ID}`,
              async ({ request }) => {
                await recordWrite(state, request);
                if (code === "forbidden") {
                  state.tenants = [PERSONAL, asRole("member")];
                }
                return HttpResponse.json({ code }, { status });
              },
            ),
          );
          const user = userEvent.setup();
          renderGateway(`/spaces/${GROUP.id}`);

          await confirmRemovalOfPeer(user);

          expect(await screen.findByRole("alert")).toHaveTextContent(notice);
          expect(state.writes).toHaveLength(1);
          expect(state.tenantListCalls).toBe(2);
          expect(screen.queryByTestId("gateway-members") !== null).toBe(
            code === "conflict",
          );
        },
      );

      it("keeps access as is when the refusal only explains the rule", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("owner")]);
        server.use(
          http.delete(`/v1/tenants/${GROUP.id}/members/${PEER_ID}`, () =>
            HttpResponse.json({ code: "synced_membership" }, { status: 409 }),
          ),
        );
        const user = userEvent.setup();
        renderGateway(`/spaces/${GROUP.id}`);

        await confirmRemovalOfPeer(user);

        expect(
          await screen.findByText("GATEWAY$MEMBERS_ERROR_SYNCED"),
        ).toBeInTheDocument();
        expect(state.tenantListCalls).toBe(1);
      });
    });

    describe("account change", () => {
      const secondAccount = () =>
        session({
          subject: "user-2",
          name: "Grace Hopper",
          csrf_token: "csrf-2",
        });

      it("never reads members for an account other than the one the screen shows", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("admin")]);
        let sessionReads = 0;
        server.use(
          http.get("/auth/session", () => {
            sessionReads += 1;
            // The two reads of the access check, then another tab's account.
            return HttpResponse.json(
              sessionReads <= 2 ? session() : secondAccount(),
            );
          }),
        );

        renderGateway(`/spaces/${GROUP.id}`);

        expect(await screen.findByText("Grace Hopper")).toBeInTheDocument();
        expect(await peerRow()).toBeInTheDocument();
        expect(screen.queryByText("Ada Lovelace")).not.toBeInTheDocument();
        expect(state.memberReads).toEqual([GROUP.id]);
        expect(state.tenantListCalls).toBe(2);
      });

      it("sends no change under another account and refreshes access instead", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("admin")]);
        let account = session();
        server.use(http.get("/auth/session", () => HttpResponse.json(account)));
        server.use(
          http.delete(
            `/v1/tenants/${GROUP.id}/members/${PEER_ID}`,
            async ({ request }) => {
              await recordWrite(state, request);
              return new HttpResponse(null, { status: 204 });
            },
          ),
        );
        const user = userEvent.setup();
        renderGateway(`/spaces/${GROUP.id}`);
        await peerRow();
        account = secondAccount();

        await confirmRemovalOfPeer(user);

        expect(await screen.findByText("Grace Hopper")).toBeInTheDocument();
        expect(state.writes).toEqual([]);
        expect(screen.getByTestId("gateway-group-notice")).toHaveTextContent(
          "GATEWAY$NOTICE_REFUSED_DENIED",
        );
      });
    });

    describe("expired session", () => {
      it("asks to sign in again instead of showing members", async () => {
        const state = setupMembersGateway([PERSONAL, asRole("admin")]);
        let sessionReads = 0;
        server.use(
          http.get("/auth/session", () => {
            sessionReads += 1;
            return sessionReads <= 2
              ? HttpResponse.json(session())
              : HttpResponse.json({ code: "unauthenticated" }, { status: 401 });
          }),
        );

        renderGateway(`/spaces/${GROUP.id}`);

        expect(
          await screen.findByText("GATEWAY$SESSION_EXPIRED_TITLE"),
        ).toBeInTheDocument();
        expect(screen.queryByTestId("gateway-members")).not.toBeInTheDocument();
        expect(state.memberReads).toEqual([]);
      });
    });
  });

  describe("browser data isolation", () => {
    const SECOND_SESSION = {
      subject: "user-2",
      name: "Grace Hopper",
      csrf_token: "csrf-2",
    };

    beforeEach(() => {
      vi.stubEnv("VITE_GATEWAY_ENABLED", "true");
      window.localStorage.clear();
      window.sessionStorage.clear();
      __resetActiveStoreForTests();
      vi.mocked(reloadBrowser).mockClear();
    });

    afterEach(() => {
      vi.unstubAllEnvs();
      window.localStorage.clear();
      window.sessionStorage.clear();
      __resetActiveStoreForTests();
    });

    /** What the next screens of this space would cache under the active backend. */
    function cacheForActiveBackend(queryClient: QueryClient, value: string) {
      const { id } = getActiveBackend().backend;
      queryClient.setQueryData(["conversations", id], [value]);
      window.localStorage.setItem(`oh:draft:${id}`, value);
      return id;
    }

    it("scopes the backend to the account and to the space in the URL", async () => {
      useGateway();
      const user = userEvent.setup();
      renderGateway(`/spaces/${PERSONAL.id}`);
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toEqual({
          issuer: session().issuer,
          subject: "user-1",
          tenantId: PERSONAL.id,
        }),
      );
      const personalBackendId = getActiveBackend().backend.id;

      await user.selectOptions(await selector(), GROUP.id);

      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope?.tenantId).toBe(
          GROUP.id,
        ),
      );
      expect(getActiveBackend().backend.id).not.toBe(personalBackendId);
      expect(getRegisteredBackends()).toHaveLength(1);
    });

    it("registers no backend for a space the account cannot open", async () => {
      useGateway();
      renderGateway(`/spaces/${OTHER_GROUP.id}`);

      await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE");

      expect(getRegisteredBackends()).toEqual([]);
    });

    it("drops the data of the space that was left, not the one now shown", async () => {
      useGateway();
      const user = userEvent.setup();
      const { queryClient } = renderGateway(`/spaces/${PERSONAL.id}`);
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toBeDefined(),
      );
      const personalBackendId = cacheForActiveBackend(queryClient, "personal");

      await user.selectOptions(await selector(), GROUP.id);

      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope?.tenantId).toBe(
          GROUP.id,
        ),
      );
      await waitFor(() =>
        expect(
          queryClient.getQueryData(["conversations", personalBackendId]),
        ).toBeUndefined(),
      );
      expect(reloadBrowser).not.toHaveBeenCalled();
    });

    it("drops a space's data once the account can no longer open it", async () => {
      useGateway();
      const { queryClient, router } = renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toBeDefined(),
      );
      const backendId = cacheForActiveBackend(queryClient, "plateforme");

      await act(() => router.navigate(`/spaces/${OTHER_GROUP.id}`));

      await screen.findByText("GATEWAY$SPACE_UNAVAILABLE_TITLE");
      expect(getRegisteredBackends()).toEqual([]);
      await waitFor(() =>
        expect(
          queryClient.getQueryData(["conversations", backendId]),
        ).toBeUndefined(),
      );
    });

    it("forgets the account's cache, backend and storage on sign out", async () => {
      useGateway();
      server.use(
        http.post(
          "/auth/logout",
          () => new HttpResponse(null, { status: 204 }),
        ),
      );
      window.localStorage.setItem("i18nextLng", "fr");
      const user = userEvent.setup();
      const { queryClient } = renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toBeDefined(),
      );
      const backendId = cacheForActiveBackend(queryClient, "secret");
      window.sessionStorage.setItem("oh:tab", "secret");

      await user.click(
        screen.getByRole("button", { name: "GATEWAY$SIGN_OUT" }),
      );

      await screen.findByText("GATEWAY$SIGNED_OUT_TITLE");
      await waitFor(() => expect(getRegisteredBackends()).toEqual([]));
      expect(queryClient.getQueryData(["conversations", backendId])).toBe(
        undefined,
      );
      expect(window.localStorage.getItem(`oh:draft:${backendId}`)).toBeNull();
      expect(window.sessionStorage.length).toBe(0);
      expect(window.localStorage.getItem("i18nextLng")).toBe("fr");
    });

    it("keeps the data when the gateway refuses the sign out", async () => {
      useGateway();
      server.use(
        http.post("/auth/logout", () =>
          HttpResponse.json({ code: "invalid_csrf_token" }, { status: 403 }),
        ),
      );
      const user = userEvent.setup();
      const { queryClient } = renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toBeDefined(),
      );
      const backendId = cacheForActiveBackend(queryClient, "kept");

      await user.click(
        screen.getByRole("button", { name: "GATEWAY$SIGN_OUT" }),
      );

      await screen.findByText("GATEWAY$SIGN_OUT_FAILED");
      expect(queryClient.getQueryData(["conversations", backendId])).toEqual([
        "kept",
      ]);
    });

    it("shows a second account none of the first account's data", async () => {
      useGateway();
      const { queryClient } = renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toBeDefined(),
      );
      const firstBackendId = cacheForActiveBackend(queryClient, "ada");
      window.sessionStorage.setItem("oh:tab", "ada");
      server.use(
        http.get("/auth/session", () =>
          HttpResponse.json(session(SECOND_SESSION)),
        ),
        http.get("/v1/tenants", () => HttpResponse.json({ tenants: [GROUP] })),
      );

      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });

      await waitFor(() => expect(reloadBrowser).toHaveBeenCalledTimes(1));
      expect(
        queryClient.getQueryData(["conversations", firstBackendId]),
      ).toBeUndefined();
      expect(
        window.localStorage.getItem(`oh:draft:${firstBackendId}`),
      ).toBeNull();
      expect(window.sessionStorage.length).toBe(0);
      expect(getActiveBackend().backend.id).not.toBe(firstBackendId);
    });

    it("does not reload when the same account is checked again", async () => {
      useGateway();
      renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      const backendId = getActiveBackend().backend.id;

      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });
      await screen.findByRole("heading", { name: "Plateforme" });

      expect(reloadBrowser).not.toHaveBeenCalled();
      await waitFor(() =>
        expect(getActiveBackend().backend.id).toBe(backendId),
      );
    });

    it("forgets the cache and the backend when the session is gone", async () => {
      useGateway();
      const { queryClient } = renderGateway(`/spaces/${GROUP.id}`);
      await screen.findByRole("heading", { name: "Plateforme" });
      await waitFor(() =>
        expect(getActiveBackend().backend.managedScope).toBeDefined(),
      );
      const backendId = cacheForActiveBackend(queryClient, "ada");
      server.use(
        http.get("/auth/session", () =>
          HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
        ),
      );

      act(() => {
        focusManager.setFocused(false);
        focusManager.setFocused(true);
      });

      await screen.findByText("GATEWAY$SESSION_EXPIRED_TITLE");
      expect(getRegisteredBackends()).toEqual([]);
      expect(
        queryClient.getQueryData(["conversations", backendId]),
      ).toBeUndefined();
      expect(window.localStorage.getItem(`oh:draft:${backendId}`)).toBeNull();
    });
  });
});
