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
import { redirectBrowserTo } from "#/api/gateway/gateway-navigation";

vi.mock("#/api/gateway/gateway-navigation", () => ({
  redirectBrowserTo: vi.fn(),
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

function useGateway({
  tenants = [PERSONAL, GROUP],
  sessionBody = session(),
}: {
  tenants?: object[] | (() => object[]);
  sessionBody?: object;
} = {}) {
  server.use(
    http.get("/auth/session", () => HttpResponse.json(sessionBody)),
    http.get("/v1/tenants", () =>
      HttpResponse.json({
        tenants: typeof tenants === "function" ? tenants() : tenants,
      }),
    ),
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
        expect(screen.getByRole("status")).toHaveTextContent(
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
          expect(screen.getByRole("status")).toHaveTextContent(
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
});
