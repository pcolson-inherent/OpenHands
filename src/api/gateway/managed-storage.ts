import { isGatewayEnabled } from "./gateway-config";

/**
 * The only browser storage managed mode keeps: the language preference. It
 * holds no account or space data. Everything else is removed, so a second
 * account in the same browser never meets what the first one left behind.
 */
export const MANAGED_PRESERVED_STORAGE_KEYS: readonly string[] = ["i18nextLng"];

function clearStorage(storage: Storage | undefined): number {
  let removed = 0;
  try {
    if (!storage) return 0;
    const keys: string[] = [];
    for (let index = 0; index < storage.length; index += 1) {
      const key = storage.key(index);
      if (key !== null) keys.push(key);
    }
    for (const key of keys) {
      if (!MANAGED_PRESERVED_STORAGE_KEYS.includes(key)) {
        storage.removeItem(key);
        removed += 1;
      }
    }
  } catch {
    /* storage can be blocked; nothing is stored there then */
  }
  return removed;
}

/** Removes every stored key but the preserved ones; returns how many went. */
export function purgeManagedBrowserStorage(): number {
  if (typeof window === "undefined" || !isGatewayEnabled()) return 0;
  return (
    clearStorage(window.localStorage) + clearStorage(window.sessionStorage)
  );
}
