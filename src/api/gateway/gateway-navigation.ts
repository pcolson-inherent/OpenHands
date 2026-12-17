/**
 * Full page navigation to a gateway or provider URL. Kept in its own module so
 * callers stay testable without a real document navigation.
 */
export function redirectBrowserTo(url: string): void {
  window.location.assign(url);
}
