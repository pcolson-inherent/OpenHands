const SPACES_SEGMENT = "spaces";

export type GatewayLocation =
  { kind: "home" } | { kind: "space"; tenantId: string } | { kind: "unknown" };

/** App-relative path of one space; the URL is what a reload restores. */
export function buildSpacePath(tenantId: string): string {
  return `/${SPACES_SEGMENT}/${encodeURIComponent(tenantId)}`;
}

/**
 * Reads the space out of an app-relative pathname. The id is normalised to
 * lower case, the form the gateway serves; whether it is one the account may
 * open is decided only by the gateway's list.
 */
export function parseGatewayLocation(pathname: string): GatewayLocation {
  const segments = pathname.split("/").filter(Boolean);
  if (segments.length === 0) return { kind: "home" };
  if (segments[0] !== SPACES_SEGMENT) return { kind: "unknown" };
  if (segments.length === 1) return { kind: "home" };
  let tenantId: string;
  try {
    tenantId = decodeURIComponent(segments[1]).toLowerCase();
  } catch {
    return { kind: "space", tenantId: "" };
  }
  return { kind: "space", tenantId };
}
