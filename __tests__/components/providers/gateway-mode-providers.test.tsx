import { render, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { AgentServerUIProviders } from "#/components/providers";
import { server } from "#/mocks/node";

describe("AgentServerUIProviders in managed mode", () => {
  const requested: string[] = [];
  const track = ({ request }: { request: Request }) => {
    requested.push(new URL(request.url).pathname);
  };

  beforeEach(() => {
    requested.length = 0;
    server.events.on("request:start", track);
  });

  afterEach(() => {
    server.events.removeListener("request:start", track);
    vi.unstubAllEnvs();
  });

  it("reads model flags from the local backend in the ordinary mode", async () => {
    render(
      <AgentServerUIProviders analytics={false} withStyleRoot={false}>
        <div />
      </AgentServerUIProviders>,
    );

    await waitFor(() =>
      expect(requested.some((path) => path.startsWith("/api/"))).toBe(true),
    );
  });

  it("contacts no local backend when the gateway mode is enabled", async () => {
    vi.stubEnv("VITE_GATEWAY_ENABLED", "true");

    render(
      <AgentServerUIProviders analytics={false} withStyleRoot={false}>
        <div />
      </AgentServerUIProviders>,
    );

    await new Promise((resolve) => setTimeout(resolve, 300));
    expect(requested.filter((path) => path.startsWith("/api/"))).toEqual([]);
  });
});
