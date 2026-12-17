// JWT helpers for the bench. Nothing here verifies a signature: kagent's
// `trusted-proxy` mode does not either (see docs/delegation.md). Test tokens
// are unsigned and only ever accepted by the local reference model.

const encode = (value) => Buffer.from(JSON.stringify(value)).toString("base64url");

export function makeTestJwt(claims, { now = Math.floor(Date.now() / 1000), ttl = 3600 } = {}) {
  const payload = { iat: now, exp: now + ttl, ...claims };
  return `${encode({ alg: "none", typ: "JWT" })}.${encode(payload)}.`;
}

export function decodeUnverified(token) {
  const parts = String(token).split(".");
  if (parts.length !== 3) throw new Error("malformed JWT");
  try {
    const claims = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
    if (claims === null || typeof claims !== "object" || Array.isArray(claims)) {
      throw new Error("claims are not an object");
    }
    return claims;
  } catch {
    throw new Error("malformed JWT payload");
  }
}

// Canonical identity: issuer + subject, never email or display name.
export function identityKey(claims) {
  return `${claims.iss ?? ""}|${claims.sub ?? ""}`;
}
