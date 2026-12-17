import { isGatewayEnabled } from "./gateway-config";

// Other applications can share this origin. Only remove Canvas data.
// Do not import persisted stores here. They hydrate on import, before cleanup.
// The purge tests check these names against the stores and real draft writers.
const CANVAS_KEYS = new Set([
  "archived-conversations",
  "pinned-conversations",
  "home-store",
  "conversation-panel-preferences",
]);
const CANVAS_PREFIXES = [
  "openhands-",
  "oh:",
  "conversation-state-",
  "pending-task-draft-",
  "conversation-draft-revision-",
];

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
        CANVAS_KEYS.has(key) ||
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
