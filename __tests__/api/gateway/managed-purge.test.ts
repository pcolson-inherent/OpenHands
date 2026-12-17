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
import { purgeManagedBrowserStorage } from "#/api/gateway/managed-storage";
import { GATEWAY_QUERY_KEYS } from "#/hooks/query/query-keys";
import { useHomeStore } from "#/stores/home-store";
import { usePinnedConversationsStore } from "#/stores/pinned-conversations-store";
import { useArchivedConversationsStore } from "#/stores/archived-conversations-store";
import { useConversationPanelPreferencesStore } from "#/stores/conversation-panel-preferences-store";
import {
  markConversationDraftEdited,
  setConversationState,
  setPendingTaskDraft,
} from "#/utils/conversation-local-storage";

const SCOPE = {
  issuer: "https://sso.example/realms/canvas",
  subject: "user-1",
  tenantId: "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f",
};

function storeKey(store: { persist: { getOptions(): { name?: string } } }) {
  const { name } = store.persist.getOptions();
  if (!name) throw new Error("Missing persistence key");
  return name;
}

function fillStorage() {
  window.localStorage.setItem(storeKey(usePinnedConversationsStore), "[1]");
  window.localStorage.setItem("oh:home-prompt-draft", "secret draft");
  window.sessionStorage.setItem("openhands-active-backend", "{}");
  window.localStorage.setItem("i18nextLng", "fr");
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
  it("removes Canvas data and keeps the language preference", () => {
    fillStorage();

    const removed = purgeManagedBrowserStorage();

    expect(removed).toBe(3);
    expect(window.localStorage.length).toBe(1);
    expect(window.localStorage.getItem("i18nextLng")).toBe("fr");
    expect(window.sessionStorage.length).toBe(0);
  });

  it("clears the persisted Canvas stores and conversation drafts on logout", () => {
    const stores = [
      useHomeStore,
      usePinnedConversationsStore,
      useArchivedConversationsStore,
      useConversationPanelPreferencesStore,
    ];
    for (const store of stores) {
      localStorage.setItem(storeKey(store), "private");
    }
    setPendingTaskDraft("pending", "private");
    markConversationDraftEdited("conversation");
    setConversationState("conversation", { draftMessage: "private" });
    expect(localStorage.length).toBe(stores.length + 3);

    purgeManagedBrowserData(new QueryClient());

    expect(Object.keys(localStorage)).toEqual([]);
  });

  it("preserves unrelated storage on a shared origin", () => {
    window.localStorage.setItem("other:draft", "keep");
    window.sessionStorage.setItem("other:selection", "keep");
    purgeManagedBrowserStorage();
    expect(window.localStorage.getItem("other:draft")).toBe("keep");
    expect(window.sessionStorage.getItem("other:selection")).toBe("keep");
  });

  it("purges the tab even if local storage access throws", () => {
    window.sessionStorage.setItem("oh:tab", "secret");
    const getter = vi
      .spyOn(window, "localStorage", "get")
      .mockImplementation(() => {
        throw new DOMException("blocked", "SecurityError");
      });
    try {
      expect(purgeManagedBrowserStorage()).toBe(1);
      expect(window.sessionStorage.length).toBe(0);
    } finally {
      getter.mockRestore();
    }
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
  it("forgets the backend, every cached query and stored Canvas data", () => {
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
