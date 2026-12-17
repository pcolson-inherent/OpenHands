import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { http, HttpResponse } from "msw";
import { createMemoryRouter, RouterProvider } from "react-router";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { ActiveBackendProvider } from "#/contexts/active-backend-context";
import { ONBOARDING_COMPLETED_STORAGE_KEY } from "#/components/features/onboarding/use-onboarding-completion";
import { server } from "#/mocks/node";
import App from "#/root";

function renderApp() {
  const queryClient = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  const router = createMemoryRouter(
    [
      {
        path: "/",
        Component: App,
        children: [
          { index: true, element: <div data-testid="app-outlet-content" /> },
        ],
      },
    ],
    { initialEntries: ["/"] },
  );
  render(
    <QueryClientProvider client={queryClient}>
      <ActiveBackendProvider>
        <RouterProvider router={router} />
      </ActiveBackendProvider>
    </QueryClientProvider>,
  );
  return queryClient;
}

describe("root with the separate managed mode", () => {
  const requested: string[] = [];
  const track = ({ request }: { request: Request }) => {
    requested.push(new URL(request.url).pathname);
  };

  beforeEach(() => {
    requested.length = 0;
    localStorage.setItem(ONBOARDING_COMPLETED_STORAGE_KEY, "true");
    server.events.on("request:start", track);
  });

  afterEach(() => {
    server.events.removeListener("request:start", track);
    vi.unstubAllEnvs();
  });

  it("never contacts the gateway when the mode is not enabled", async () => {
    const client = renderApp();
    await screen.findByTestId("app-outlet-content");
    // Finish the local settings and server-info probe before switching modes.
    await waitFor(() => expect(client.isFetching()).toBe(0));
    expect(requested).not.toContain("/auth/session");
    expect(requested).not.toContain("/v1/tenants");
  });

  it("serves only the gateway screens when enabled, with no local Canvas fallback", async () => {
    vi.stubEnv("VITE_GATEWAY_ENABLED", "true");
    server.use(
      http.get("/auth/session", () =>
        HttpResponse.json({ code: "unauthenticated" }, { status: 401 }),
      ),
    );

    renderApp();

    expect(
      await screen.findByText("GATEWAY$SESSION_EXPIRED_TITLE"),
    ).toBeInTheDocument();
    expect(screen.queryByTestId("app-outlet-content")).not.toBeInTheDocument();
    expect(requested).not.toContain("/server_info");
    expect(requested.filter((path) => path.startsWith("/api/"))).toEqual([]);
  });

  it.each(["false", "", "1", "TRUE"])(
    "does not enable the mode for VITE_GATEWAY_ENABLED=%j",
    async (value) => {
      vi.stubEnv("VITE_GATEWAY_ENABLED", value);

      const client = renderApp();
      await screen.findByTestId("app-outlet-content");
      await waitFor(() => expect(client.isFetching()).toBe(0));
      expect(requested).not.toContain("/auth/session");
    },
  );
});
