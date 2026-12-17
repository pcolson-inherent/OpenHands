import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  __resetActiveStoreForTests,
  getActiveBackend,
  getEffectiveLocalBackend,
  getRegisteredBackends,
  NO_BACKEND_ID,
  setActiveSelection,
  setManagedScope,
  setRegisteredBackends,
} from "#/api/backend-registry/active-store";
import { SEEDED_DEFAULT_BACKEND_ID } from "#/api/backend-registry/default-backend";
import {
  recordBackendFailure,
  __resetHealthStoreForTests,
} from "#/api/backend-registry/health-store";
import { setLastConversationId } from "#/api/backend-registry/last-conversation-store";
import {
  ACTIVE_BACKEND_STORAGE_KEY,
  BACKENDS_STORAGE_KEY,
} from "#/api/backend-registry/storage";
import {
  BACKEND_QUERY_PARAM,
  withBackendSelectionParams,
} from "#/api/backend-registry/url-selection";
import type { Backend } from "#/api/backend-registry/types";

const ISSUER = "https://sso.example/realms/canvas";
const TENANT_A = "3f2c1d4e-5a6b-4c7d-8e9f-0a1b2c3d4e5f";
const TENANT_B = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d";

const storedLocalBackend: Backend = {
  id: "stored-local",
  name: "Stored local",
  host: "http://localhost:9000",
  apiKey: "stored-key",
  kind: "local",
};

function storageSnapshot(): Record<string, string> {
  const entries: Record<string, string> = {};
  [window.localStorage, window.sessionStorage].forEach((storage, area) => {
    for (let index = 0; index < storage.length; index += 1) {
      const key = storage.key(index)!;
      entries[`${area}:${key}`] = storage.getItem(key)!;
    }
  });
  return entries;
}

function seedLocalBackendSettings() {
  window.localStorage.setItem(
    BACKENDS_STORAGE_KEY,
    JSON.stringify([storedLocalBackend]),
  );
  window.localStorage.setItem(
    ACTIVE_BACKEND_STORAGE_KEY,
    JSON.stringify({ backendId: storedLocalBackend.id }),
  );
  window.sessionStorage.setItem(
    ACTIVE_BACKEND_STORAGE_KEY,
    JSON.stringify({ backendId: storedLocalBackend.id }),
  );
  vi.stubEnv("VITE_BACKEND_BASE_URL", "http://localhost:9999");
  vi.stubEnv("VITE_SESSION_API_KEY", "baked-key");
  vi.stubEnv("VITE_LOCK_TO_CLOUD", "https://app.example.test");
  window.history.replaceState(
    null,
    "",
    `/?${BACKEND_QUERY_PARAM}=${storedLocalBackend.id}`,
  );
}

beforeEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
  window.history.replaceState(null, "", "/");
  __resetHealthStoreForTests();
  __resetActiveStoreForTests();
});

afterEach(() => {
  window.localStorage.clear();
  window.sessionStorage.clear();
  window.history.replaceState(null, "", "/");
  vi.unstubAllEnvs();
  __resetHealthStoreForTests();
  __resetActiveStoreForTests();
});

describe("backend registry in managed mode", () => {
  beforeEach(() => {
    seedLocalBackendSettings();
    vi.stubEnv("VITE_GATEWAY_ENABLED", "true");
    __resetHealthStoreForTests();
    __resetActiveStoreForTests();
  });

  it("ignores stored, launcher, locked and URL backend settings", () => {
    expect(getRegisteredBackends()).toEqual([]);
    expect(getActiveBackend().backend.id).toBe(NO_BACKEND_ID);
    expect(getEffectiveLocalBackend()).toBeNull();
    expect(getActiveBackend().backend.id).not.toBe(SEEDED_DEFAULT_BACKEND_ID);
  });

  it("derives its only backend from the account and the space, with no host or key", () => {
    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_A });

    const { backend, orgId } = getActiveBackend();
    expect(getRegisteredBackends()).toEqual([backend]);
    expect(backend).toMatchObject({ host: "", apiKey: "" });
    expect(backend.managedScope).toEqual({
      issuer: ISSUER,
      subject: "user-1",
      tenantId: TENANT_A,
    });
    expect(orgId).toBeNull();
    expect(getEffectiveLocalBackend()).toBeNull();
  });

  it("gives every account and every space a different backend id", () => {
    const ids = new Set<string>();
    const idFor = (issuer: string, subject: string, tenantId: string) => {
      setManagedScope({ issuer, subject, tenantId });
      return getActiveBackend().backend.id;
    };
    ids.add(idFor(ISSUER, "user-1", TENANT_A));
    ids.add(idFor(ISSUER, "user-1", TENANT_B));
    ids.add(idFor(ISSUER, "user-2", TENANT_A));
    ids.add(idFor("https://other.example", "user-1", TENANT_A));
    // A separator inside the subject must not make two accounts collide.
    ids.add(idFor(`${ISSUER}:user`, "1", TENANT_A));

    expect(ids.size).toBe(5);
    expect(idFor(ISSUER, "user-1", TENANT_A.toUpperCase())).toBe(
      idFor(ISSUER, "user-1", TENANT_A),
    );
  });

  it("leaves no backend once the scope is cleared", () => {
    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_A });
    setManagedScope(null);

    expect(getRegisteredBackends()).toEqual([]);
    expect(getActiveBackend().backend.id).toBe(NO_BACKEND_ID);
  });

  it("refuses to register, select or persist another backend", () => {
    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_A });
    const before = getActiveBackend().backend;
    const storedBefore = storageSnapshot();

    setRegisteredBackends([storedLocalBackend]);
    setActiveSelection({ backendId: storedLocalBackend.id });
    recordBackendFailure(before.id, new Error("down"));
    setLastConversationId(before.id, null, "conversation-1");

    expect(getRegisteredBackends()).toEqual([before]);
    expect(getActiveBackend().backend).toEqual(before);
    expect(storageSnapshot()).toEqual(storedBefore);
  });

  it("never writes the scope to the browser", () => {
    window.localStorage.clear();
    window.sessionStorage.clear();

    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_A });
    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_B });
    setManagedScope(null);

    expect(storageSnapshot()).toEqual({});
  });

  it("keeps the account and the space out of links", () => {
    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_A });

    expect(withBackendSelectionParams("/spaces/x", getActiveBackend())).toBe(
      "/spaces/x",
    );
  });
});

describe("backend registry outside managed mode", () => {
  it("keeps the stored backends, selection and URL pinning", () => {
    window.localStorage.setItem(
      BACKENDS_STORAGE_KEY,
      JSON.stringify([storedLocalBackend]),
    );
    window.history.replaceState(
      null,
      "",
      `/?${BACKEND_QUERY_PARAM}=${storedLocalBackend.id}`,
    );
    __resetActiveStoreForTests();

    expect(getActiveBackend().backend).toEqual(storedLocalBackend);
    expect(getEffectiveLocalBackend()).toEqual(storedLocalBackend);
    expect(
      withBackendSelectionParams("/conversations/1", getActiveBackend()),
    ).toBe(`/conversations/1?${BACKEND_QUERY_PARAM}=${storedLocalBackend.id}`);
  });

  it("persists registrations and selections as before and ignores a managed scope", () => {
    setRegisteredBackends([storedLocalBackend]);
    setActiveSelection({ backendId: storedLocalBackend.id });
    setManagedScope({ issuer: ISSUER, subject: "user-1", tenantId: TENANT_A });

    expect(window.localStorage.getItem(BACKENDS_STORAGE_KEY)).toContain(
      storedLocalBackend.id,
    );
    expect(window.localStorage.getItem(ACTIVE_BACKEND_STORAGE_KEY)).toContain(
      storedLocalBackend.id,
    );
    expect(getActiveBackend().backend).toEqual(storedLocalBackend);
  });
});
