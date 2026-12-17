export type BackendKind = "local" | "cloud";
export type BackendAuthMode = "api-key" | "cookie";

/**
 * The account and space a managed-mode backend belongs to. `issuer` and
 * `subject` come from the gateway session, `tenantId` from the space in the
 * URL that the gateway lists for that account.
 */
export interface ManagedScope {
  issuer: string;
  subject: string;
  tenantId: string;
}

export interface Backend {
  id: string;
  name: string;
  host: string;
  apiKey: string;
  kind: BackendKind;
  authMode?: BackendAuthMode;
  /** Changes whenever connection credentials change, invalidating keyed data. */
  connectionRevision?: number;
  /**
   * Set when `host` reaches a DigitalOcean MARS session — the loopback end
   * of a port-forward tunnel (or the web server's proxy for it). The far end is an
   * ordinary agent-server, so the backend stays `kind: "local"`; this only
   * lets the Managed Agents screen and connection lifecycle recognise it.
   */
  marsSessionId?: string;
  /** The MARS agent config the session was launched from, when known. */
  marsConfigId?: string;
  /**
   * Set only on the single backend of managed mode (the tenant gateway). It
   * is never stored, edited or used for local agent-server calls, and it has
   * no host or key: the browser reaches the gateway on its own origin.
   */
  managedScope?: ManagedScope;
}

export interface BackendSelection {
  backendId: string;
  orgId?: string | null;
}

export interface ResolvedActiveBackend {
  backend: Backend;
  orgId: string | null;
}
