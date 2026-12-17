import { purgeManagedBrowserStorage } from "./managed-storage";

/**
 * Imported first by the client entry, so it runs before any module that reads
 * the browser storage when it loads. Managed mode stores nothing about an
 * account, so whatever is found at start is left over from an earlier session
 * or another account and is removed before anything can show it.
 */
purgeManagedBrowserStorage();
