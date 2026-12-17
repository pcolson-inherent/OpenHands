import { QueryClient, QueryObserver } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  __resetActiveStoreForTests,
  getRegisteredBackends,
  setManagedScope,
} from "#/api/backend-registry/active-store";
import {
  purgeInactiveManagedQueries,
  purgeManagedBrowserData,
} from "#/api/gateway/managed-purge";
import {
  MANAGED_PRESERVED_STORAGE_KEYS,
  purgeManagedBrowserStorage,
} from "#/api/gateway/managed-storage";
import { GATEWAY_QUERY_KEYS } from "#/hooks/query/query-keys";

const SCOPE = {
  issuer: "https://sso.example/realms/canvas",
  subject: "user-1",
  tenantId: "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
};

function fillStorage() {
  window.localStorage.setItem("openhands-pinned-conversations", "[1]");
  window.localStorage.setItem("oh:home-prompt-draft", "secret draft");
  window.sessionStorage.setItem("openhands-active-backend", "{}");
  window.localStorage.setItem(MANAGED_PRESERVED_STORAGE_KEYS[0], "fr");
}

beforeEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
  vi.stubEnv("VITE_GATEWAY_ENABLED", "true");
  __resetActiveStoreForTests();
});

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
  vi.unstubAllEnvs();
  __resetActiveStoreForTests();
});

describe("managed browser storage purge", () => {
  it("removes everything but the language preference", () => {
    fillStorage();

    const removed = purgeManagedBrowserStorage();

    expect(removed).toBe(3);
    expect(window.localStorage.length).toBe(1);
    expect(window.localStorage.getItem("i18nextLng")).toBe("fr");
    expect(window.sessionStorage.length).toBe(0);
  });

  it("leaves local mode storage untouched", () => {
    vi.stubEnv("VITE_GATEWAY_ENABLED", "");
    fillStorage();

    expect(purgeManagedBrowserStorage()).toBe(0);
    expect(window.localStorage.length).toBe(3);
    expect(window.sessionStorage.length).toBe(1);
  });

  it("clears what a previous session left before the app starts", async () => {
    fillStorage();
    vi.resetModules();

    await import("#/api/gateway/managed-boot-purge");

    expect(window.localStorage.length).toBe(1);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("does nothing at start in local mode", async () => {
    vi.stubEnv("VITE_GATEWAY_ENABLED", "");
    fillStorage();
    vi.resetModules();

    await import("#/api/gateway/managed-boot-purge");

    expect(window.localStorage.length).toBe(3);
  });
});

describe("managed data purge", () => {
  it("forgets the backend, every cached query and every stored key", () => {
    const queryClient = new QueryClient();
    queryClient.setQueryData(["settings", "managed:x"], { secret: true });
    queryClient.setQueryData(GATEWAY_QUERY_KEYS.access, { session: true });
    setManagedScope(SCOPE);
    fillStorage();

    purgeManagedBrowserData(queryClient);

    expect(queryClient.getQueryCache().getAll()).toEqual([]);
    expect(getRegisteredBackends()).toEqual([]);
    expect(window.localStorage.length).toBe(1);
    expect(window.sessionStorage.length).toBe(0);
  });

  it("keeps the access answer when a screen still observes it", () => {
    const queryClient = new QueryClient();
    queryClient.setQueryData(["settings", "managed:x"], { secret: true });
    queryClient.setQueryData(GATEWAY_QUERY_KEYS.access, { session: true });

    purgeManagedBrowserData(queryClient, { keepAccess: true });

    expect(queryClient.getQueryData(["settings", "managed:x"])).toBeUndefined();
    expect(queryClient.getQueryData(GATEWAY_QUERY_KEYS.access)).toEqual({
      session: true,
    });
  });

  it("does nothing outside managed mode", () => {
    vi.stubEnv("VITE_GATEWAY_ENABLED", "");
    const queryClient = new QueryClient();
    queryClient.setQueryData(["settings", "local"], { kept: true });
    fillStorage();

    purgeManagedBrowserData(queryClient);

    expect(queryClient.getQueryData(["settings", "local"])).toEqual({
      kept: true,
    });
    expect(window.localStorage.length).toBe(3);
  });

  it("drops the data of a space nothing observes, and only that", () => {
    const queryClient = new QueryClient();
    queryClient.setQueryData(["conversations", "managed:old"], [1]);
    queryClient.setQueryData(GATEWAY_QUERY_KEYS.access, { session: true });
    queryClient.setQueryData(["conversations", "managed:new"], [2]);
    // The screen of the space now shown observes its own data.
    const unsubscribe = new QueryObserver(queryClient, {
      queryKey: ["conversations", "managed:new"],
      enabled: false,
    }).subscribe(() => {});

    purgeInactiveManagedQueries(queryClient);

    expect(
      queryClient.getQueryData(["conversations", "managed:old"]),
    ).toBeUndefined();
    expect(queryClient.getQueryData(GATEWAY_QUERY_KEYS.access)).toEqual({
      session: true,
    });
    expect(queryClient.getQueryData(["conversations", "managed:new"])).toEqual([
      2,
    ]);
  });
});
