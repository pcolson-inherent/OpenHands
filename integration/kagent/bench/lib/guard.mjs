// Refusal rules for live runs. The bench never touches a cluster unless every
// rule passes: explicit opt-in, allow-listed host, TLS, two distinct per-user
// tokens, no machine identity, no expired token. Token text is never echoed.
import { decodeUnverified, identityKey } from "./jwt.mjs";

export class GuardError extends Error {
  constructor(code, message) {
    super(message);
    this.name = "GuardError";
    this.code = code;
  }
}

const LOOPBACK = new Set(["localhost", "127.0.0.1", "[::1]"]);

export function assertLiveAllowed(env, tokens, nowSeconds = Math.floor(Date.now() / 1000)) {
  if (env.KAGENT_BENCH_LIVE !== "1") {
    throw new GuardError("live_not_enabled", "live runs need KAGENT_BENCH_LIVE=1");
  }
  let url;
  try {
    url = new URL(env.KAGENT_BENCH_ENDPOINT ?? "");
  } catch {
    throw new GuardError("bad_endpoint", "KAGENT_BENCH_ENDPOINT is missing or not a URL");
  }
  const allowed = (env.KAGENT_BENCH_ALLOWED_HOSTS ?? "")
    .split(",")
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (!allowed.includes(url.hostname.toLowerCase())) {
    throw new GuardError("host_not_allowed", `host ${url.hostname} is not in KAGENT_BENCH_ALLOWED_HOSTS`);
  }
  if (url.protocol !== "https:" && !(url.protocol === "http:" && LOOPBACK.has(url.hostname))) {
    throw new GuardError("insecure_transport", "plain http is only allowed on loopback");
  }
  if (tokens.length !== 2 || tokens.some((t) => !t)) {
    throw new GuardError("missing_tokens", "two user tokens (A and B) are required");
  }
  const identities = tokens.map((token, index) => {
    let claims;
    try {
      claims = decodeUnverified(token);
    } catch {
      throw new GuardError("bad_token", `token ${"AB"[index]} is not a JWT`);
    }
    if (typeof claims.exp !== "number" || claims.exp <= nowSeconds) {
      throw new GuardError("token_expired", `token ${"AB"[index]} is expired or has no exp`);
    }
    if ("kubernetes.io" in claims || String(claims.sub ?? "").startsWith("system:serviceaccount:")) {
      throw new GuardError("machine_identity", `token ${"AB"[index]} is a service-account identity`);
    }
    return identityKey(claims);
  });
  if (tokens[0] === tokens[1] || identities[0] === identities[1]) {
    throw new GuardError("shared_identity", "A and B must be two distinct issuer/subject identities");
  }
  return { endpoint: url.origin, host: url.hostname };
}
