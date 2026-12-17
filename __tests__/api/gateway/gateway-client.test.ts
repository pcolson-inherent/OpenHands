import { describe, expect, it, vi } from "vitest";
import { http, HttpResponse } from "msw";
import { server } from "#/mocks/node";
import {
  buildGatewayLoginUrl,
  fetchGatewaySession,
  fetchGatewayTenants,
  GatewayError,
  logoutFromGateway,
} from "#/api/gateway/gateway-client";

const SESSION_BODY = {
  issuer: "https://sso.example/realms/canvas",
  subject: "user-1",
  email: "ada@example.test",
  name: "Ada Lovelace",
  groups: ["/plateforme"],
  expires_at: "2030-01-01T00:00:00Z",
  csrf_token: "csrf-1",
};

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

async function failureOf(promise: Promise<unknown>) {
  try {
    await promise;
  } catch (error) {
    return error;
  }
  return null;
}

describe("gateway client", () => {
  describe("fetchGatewaySession", () => {
    it("returns the profile, expiry and CSRF token of the session", async () => {
      server.use(
        http.get("/auth/session", () => HttpResponse.json(SESSION_BODY)),
      );

      const session = await fetchGatewaySession();

      expect(session.csrfToken).toBe("csrf-1");
      expect(session.name).toBe("Ada Lovelace");
      expect(session.email).toBe("ada@example.test");
      expect(session.expiresAt).toBe(Date.parse("2030-01-01T00:00:00Z"));
    });

    it("reports a missing session as unauthenticated", async () => {
      server.use(
        http.get("/auth/session", () =>
          HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
        ),
      );

      const error = await failureOf(fetchGatewaySession());

      expect(error).toBeInstanceOf(GatewayError);
      expect((error as GatewayError).failure).toBe("unauthenticated");
    });

    it.each([
      [
        "a 503",
        () => HttpResponse.json({ code: "unavailable" }, { status: 503 }),
      ],
      [
        "a body without CSRF token",
        () => HttpResponse.json({ ...SESSION_BODY, csrf_token: "" }),
      ],
      [
        "an unreadable expiry",
        () => HttpResponse.json({ ...SESSION_BODY, expires_at: "soon" }),
      ],
      ["a network failure", () => HttpResponse.error()],
    ])("fails closed as unavailable on %s", async (_label, resolver) => {
      server.use(http.get("/auth/session", resolver));

      const error = await failureOf(fetchGatewaySession());

      expect((error as GatewayError).failure).toBe("unavailable");
    });

    it("sends the session cookie and bypasses caches", async () => {
      const fetchSpy = vi
        .spyOn(globalThis, "fetch")
        .mockResolvedValue(Response.json(SESSION_BODY));

      await fetchGatewaySession();

      const [url, init] = fetchSpy.mock.calls[0];
      expect(new URL(String(url)).pathname).toBe("/auth/session");
      expect(init).toMatchObject({
        credentials: "same-origin",
        cache: "no-store",
      });
      fetchSpy.mockRestore();
    });
  });

  describe("fetchGatewayTenants", () => {
    it("returns the spaces in the order the gateway sent them", async () => {
      server.use(
        http.get("/v1/tenants", () =>
          HttpResponse.json({ tenants: [PERSONAL, GROUP] }),
        ),
      );

      await expect(fetchGatewayTenants()).resolves.toEqual([PERSONAL, GROUP]);
    });

    it("accepts an account without membership", async () => {
      server.use(
        http.get("/v1/tenants", () => HttpResponse.json({ tenants: [] })),
      );

      await expect(fetchGatewayTenants()).resolves.toEqual([]);
    });

    it("reports an expired session as unauthenticated", async () => {
      server.use(
        http.get("/v1/tenants", () =>
          HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
        ),
      );

      const error = await failureOf(fetchGatewayTenants());

      expect((error as GatewayError).failure).toBe("unauthenticated");
    });

    it.each([
      ["a group without a name", { ...GROUP, name: null }],
      ["an unknown role", { ...GROUP, role: "root" }],
      ["an unknown kind", { ...GROUP, kind: "global" }],
      ["a missing id", { ...GROUP, id: "" }],
    ])("rejects %s instead of showing a partial list", async (_label, bad) => {
      server.use(
        http.get("/v1/tenants", () =>
          HttpResponse.json({ tenants: [PERSONAL, bad] }),
        ),
      );

      const error = await failureOf(fetchGatewayTenants());

      expect((error as GatewayError).failure).toBe("unavailable");
    });

    it("fails closed on a 503", async () => {
      server.use(
        http.get("/v1/tenants", () =>
          HttpResponse.json({ code: "unavailable" }, { status: 503 }),
        ),
      );

      const error = await failureOf(fetchGatewayTenants());

      expect((error as GatewayError).failure).toBe("unavailable");
    });
  });

  describe("logoutFromGateway", () => {
    it("posts the CSRF token and reports a plain logout", async () => {
      let csrf: string | null = null;
      let method = "";
      server.use(
        http.post("/auth/logout", ({ request }) => {
          csrf = request.headers.get("X-CSRF-Token");
          method = request.method;
          return new HttpResponse(null, { status: 204 });
        }),
      );

      await expect(logoutFromGateway("csrf-1")).resolves.toEqual({
        redirect: null,
      });
      expect(csrf).toBe("csrf-1");
      expect(method).toBe("POST");
    });

    it("relays the provider logout redirect", async () => {
      server.use(
        http.post("/auth/logout", () =>
          HttpResponse.json({ redirect: "https://sso.example/logout" }),
        ),
      );

      await expect(logoutFromGateway("csrf-1")).resolves.toEqual({
        redirect: "https://sso.example/logout",
      });
    });

    it("ignores a redirect that is not an http(s) URL", async () => {
      server.use(
        http.post("/auth/logout", () =>
          HttpResponse.json({ redirect: "javascript:alert(1)" }),
        ),
      );

      await expect(logoutFromGateway("csrf-1")).resolves.toEqual({
        redirect: null,
      });
    });

    it.each([403, 503])(
      "throws on a %i so the session is not shown as closed",
      async (status) => {
        server.use(
          http.post("/auth/logout", () =>
            HttpResponse.json({ code: "x" }, { status }),
          ),
        );

        const error = await failureOf(logoutFromGateway("csrf-1"));

        expect(error).toBeInstanceOf(GatewayError);
      },
    );
  });

  describe("buildGatewayLoginUrl", () => {
    it("asks the gateway to come back to the current local path", () => {
      expect(buildGatewayLoginUrl("/spaces/abc?x=1")).toBe(
        "/auth/login?return_to=%2Fspaces%2Fabc%3Fx%3D1",
      );
    });

    it.each(["//evil.test/x", "https://evil.test", "\\evil", "relative", ""])(
      "drops a return_to the gateway would refuse (%s)",
      (unsafe) => {
        expect(buildGatewayLoginUrl(unsafe)).toBe("/auth/login");
      },
    );
  });
});
