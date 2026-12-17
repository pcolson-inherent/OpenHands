import { isGatewayEnabled } from "./gateway-config";

// Other applications can share this origin. Only remove Canvas data.
const CANVAS_PREFIXES = ["openhands-", "oh:", "conversation-state-"];

function clearStorage(name: "localStorage" | "sessionStorage"): number {
  let removed = 0;
  try {
    const storage = window[name];
    if (!storage) return 0;
    const keys: string[] = [];
    for (let index = 0; index < storage.length; index += 1) {
      const key = storage.key(index);
      if (key !== null) keys.push(key);
    }
    for (const key of keys) {
      if (
        key === "archived-conversations" ||
        CANVAS_PREFIXES.some((prefix) => key.startsWith(prefix))
      ) {
        storage.removeItem(key);
        removed += 1;
      }
    }
  } catch {
    /* Storage access can be blocked independently for each store. */
  }
  return removed;
}

/** Returns the number of Canvas keys removed. */
export function purgeManagedBrowserStorage(): number {
  if (typeof window === "undefined" || !isGatewayEnabled()) return 0;
  return clearStorage("localStorage") + clearStorage("sessionStorage");
}
