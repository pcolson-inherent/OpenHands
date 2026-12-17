// Session API surface used by the scenario. Real kagent exposes it over gRPC
// (kagent.api.v1.SessionService). The live adapter shells out to `grpcurl`
// so the bench needs no npm dependency; the in-process reference model
// implements the same interface.
//
// The bearer never travels in argv. The header is written as
// `authorization: Bearer ${KAGENT_BENCH_GRPC_TOKEN}` and grpcurl is started
// with `-expand-headers` and a child environment that holds only that
// variable (plus the non-secret TLS root paths). grpcurl expands every
// `${NAME}` in every -H value and has no escaping, so any other header that
// contains `${` is refused before the process is spawned.
import { spawn } from "node:child_process";
import { accessSync, constants } from "node:fs";
import path from "node:path";

export class SessionApiError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "SessionApiError";
    // unauthenticated | permission_denied | not_found | other
    // | unsafe_header | unsupported_grpcurl (adapter refusals, nothing was sent)
    this.code = code;
  }
}

const SERVICE = "kagent.api.v1.SessionService";
export const GRPCURL_TOKEN_ENV = "KAGENT_BENCH_GRPC_TOKEN";
const PASSTHROUGH_ENV = ["SSL_CERT_FILE", "SSL_CERT_DIR"];

export function classifyGrpcurlError(stderr, code) {
  // Only the leading gRPC status is authoritative. Diagnostics may quote other codes.
  const status = /^(?:ERROR:\r?\n)?[ \t]*Code:[ \t]*(\w+)[ \t]*(?:\r?\n|$)/.exec(stderr)?.[1];
  // grpcurl exits with 64 + the numeric gRPC status. Signals yield null.
  if (code === 80 && status === "Unauthenticated") return "unauthenticated";
  if (code === 71 && status === "PermissionDenied") return "permission_denied";
  if (code === 69 && status === "NotFound") return "not_found";
  return "other";
}

export function buildGrpcurlArgs({ endpoint, protoset, method, body, token, headers = {}, service = SERVICE }) {
  for (const [name, value] of Object.entries(headers)) {
    if (name.includes("${") || String(value).includes("${")) {
      throw new SessionApiError("unsafe_header", `header ${JSON.stringify(name)} contains an environment reference`);
    }
  }
  const url = new URL(endpoint);
  const loopbackHttp = url.protocol === "http:";
  const port = url.port || (loopbackHttp ? "80" : "443");
  const args = ["-max-time", "15"];
  if (loopbackHttp) args.push("-plaintext");
  args.push("-protoset", protoset, "-format", "json");
  if (token) args.push("-expand-headers", "-H", `authorization: Bearer \${${GRPCURL_TOKEN_ENV}}`);
  for (const [name, value] of Object.entries(headers)) args.push("-H", `${name}: ${value}`);
  args.push("-d", JSON.stringify(body ?? {}), `${url.hostname}:${port}`, `${service}/${method}`);
  return args;
}

// The whole child environment: this identity's bearer and nothing else.
export function grpcurlEnv(token, parentEnv = process.env) {
  const env = {};
  if (token) env[GRPCURL_TOKEN_ENV] = token;
  for (const name of PASSTHROUGH_ENV) if (parentEnv[name]) env[name] = parentEnv[name];
  return env;
}

// With an explicit child env Node would search the child's PATH, so resolve
// the binary in the parent and hand over an absolute path.
function resolveBinary(bin, parentEnv = process.env) {
  if (bin.includes("/")) return bin;
  for (const dir of (parentEnv.PATH ?? "").split(path.delimiter)) {
    if (!dir) continue;
    const candidate = path.join(dir, bin);
    try {
      accessSync(candidate, constants.X_OK);
      return candidate;
    } catch {
      /* next */
    }
  }
  return bin;
}

export function defaultExec(args, { env = {}, bin = "grpcurl" } = {}) {
  return new Promise((resolve, reject) => {
    const child = spawn(resolveBinary(bin), args, { stdio: ["ignore", "pipe", "pipe"], env, timeout: 20000, killSignal: "SIGKILL" });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d) => (stdout += d));
    child.stderr.on("data", (d) => (stderr += d));
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
  });
}

export class GrpcurlSessionsApi {
  #supported;

  constructor({ endpoint, protoset, token, headers = {}, exec = defaultExec, onExchange }) {
    Object.assign(this, { endpoint, protoset, token, headers, exec, onExchange });
  }

  // grpcurl has had -expand-headers since before v1.4.0. An older or foreign
  // binary is refused before any bearer is handed to it.
  #ensureExpandHeaders() {
    this.#supported ??= this.exec(["-help"], { env: {} }).then(({ stdout, stderr }) => {
      if (!/-expand-headers/.test(`${stdout}\n${stderr}`)) {
        throw new SessionApiError("unsupported_grpcurl", "grpcurl does not support -expand-headers");
      }
    });
    return this.#supported;
  }

  async #run(args) {
    await this.#ensureExpandHeaders();
    return this.exec(args, { env: grpcurlEnv(this.token) });
  }

  async #call(method, body) {
    const args = buildGrpcurlArgs({
      endpoint: this.endpoint,
      protoset: this.protoset,
      method,
      body,
      token: this.token,
      headers: this.headers,
    });
    const { code, stdout, stderr } = await this.#run(args);
    if (code !== 0) {
      const error = new SessionApiError(classifyGrpcurlError(stderr, code), `${method} failed`);
      this.onExchange?.({ kind: "grpc", method: `SessionService/${method}`, request: body, error: { code: error.code } });
      throw error;
    }
    const response = stdout.trim() ? JSON.parse(stdout) : {};
    this.onExchange?.({ kind: "grpc", method: `SessionService/${method}`, request: body, response });
    return response;
  }

  async getCurrentUser() {
    // SystemService, not SessionService.
    const args = buildGrpcurlArgs({
      endpoint: this.endpoint,
      protoset: this.protoset,
      method: "GetCurrentUser",
      body: {},
      token: this.token,
      headers: this.headers,
      service: "kagent.api.v1.SystemService",
    });
    const { code, stdout, stderr } = await this.#run(args);
    if (code !== 0) throw new SessionApiError(classifyGrpcurlError(stderr, code), "GetCurrentUser failed");
    const response = JSON.parse(stdout || "{}");
    this.onExchange?.({ kind: "grpc", method: "SystemService/GetCurrentUser", request: {}, response });
    // GetCurrentUserResponse carries only `claims` (google.protobuf.Struct).
    return { claims: response.claims ?? {} };
  }

  async createSession({ agent, requestId, name }) {
    const r = await this.#call("CreateSession", { agent, requestId, ...(name ? { name } : {}) });
    return r.session;
  }

  async getSession(sessionId) {
    return (await this.#call("GetSession", { sessionId })).session;
  }

  async listSessions({ allCreators = false } = {}) {
    const sessions = [];
    const seen = new Set();
    let pageToken;
    for (;;) {
      const body = allCreators ? { allCreators: true } : {};
      if (pageToken) body.page = { pageToken };
      let response;
      try {
        response = await this.#call("ListSessions", body);
      } catch (error) {
        if (!pageToken) throw error;
        // A denial on a later page cannot vouch for a partially visible list.
        throw new SessionApiError("other", "incomplete session list");
      }
      sessions.push(...(response.sessions ?? []));
      pageToken = response.page?.nextPageToken;
      if (pageToken === undefined || pageToken === "") return sessions;
      if (typeof pageToken !== "string" || seen.has(pageToken) || seen.size >= 999) {
        throw new SessionApiError("other", "invalid or excessive pagination");
      }
      seen.add(pageToken);
    }
  }

  async renameSession(sessionId, name) {
    return (await this.#call("UpdateSessionName", { sessionId, name })).session;
  }

  async deleteSession(sessionId) {
    await this.#call("DeleteSession", { sessionId });
  }
}
