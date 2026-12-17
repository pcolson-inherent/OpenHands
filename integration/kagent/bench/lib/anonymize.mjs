// Deterministic anonymization of captured exchanges. Placeholders use
// reserved ranges only: UUIDs 00000000-0000-4000-8000-..., RFC 5737
// 192.0.2.0/24, example.invalid hosts and addresses.

const JWT = /eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/g;
const BEARER = /Bearer\s+\S+/gi;
const EMAIL = /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g;
const UUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
const URL_HOST = /(https?:\/\/)([^\s/:"']+)/gi;
const IPV4 = /\b(?:\d{1,3}\.){3}\d{1,3}\b/g;
const IPV4_EXACT = /^(?:\d{1,3}\.){3}\d{1,3}$/;

const PLACEHOLDER_UUID = /^00000000-0000-4000-8000-0000000000[0-9a-f]{2}$/i;
const ALLOWED_HOST = /(^|\.)example\.invalid$|^localhost$|^127\.0\.0\.1$/;

const placeholderUuid = (n) => `00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;

export function anonymize(value) {
  const maps = { uuid: new Map(), email: new Map(), ip: new Map() };
  const next = (map, key, make) => {
    if (!map.has(key)) map.set(key, make(map.size + 1));
    return map.get(key);
  };
  const scrub = (text) =>
    text
      .replace(JWT, "<redacted>")
      .replace(BEARER, "Bearer <redacted>")
      .replace(EMAIL, (m) => next(maps.email, m.toLowerCase(), (n) => `user-${n}@example.invalid`))
      .replace(UUID, (m) =>
        PLACEHOLDER_UUID.test(m) ? m : next(maps.uuid, m.toLowerCase(), placeholderUuid),
      )
      .replace(URL_HOST, (m, scheme, host) =>
        ALLOWED_HOST.test(host) || IPV4_EXACT.test(host) ? m : `${scheme}kagent.example.invalid`,
      )
      .replace(IPV4, (m) =>
        m === "127.0.0.1" || m.startsWith("192.0.2.") ? m : next(maps.ip, m, (n) => `192.0.2.${n}`),
      );
  const walk = (node) => {
    if (typeof node === "string") return scrub(node);
    if (Array.isArray(node)) return node.map(walk);
    if (node && typeof node === "object") {
      return Object.fromEntries(Object.entries(node).map(([k, v]) => [k, walk(v)]));
    }
    return node;
  };
  return walk(value);
}

// Returns a list of human-readable findings; empty means clean.
export function findResidualSensitive(value) {
  const findings = [];
  const visit = (node, path) => {
    if (typeof node === "string") {
      if (/eyJ[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*\.[A-Za-z0-9_-]*/.test(node)) findings.push(`${path}: JWT-like string`);
      for (const m of node.matchAll(BEARER)) {
        if (!/Bearer\s+<redacted>/.test(m[0])) findings.push(`${path}: bearer value`);
      }
      for (const m of node.matchAll(EMAIL)) {
        if (!m[0].endsWith("@example.invalid")) findings.push(`${path}: email ${m[0]}`);
      }
      for (const m of node.matchAll(UUID)) {
        if (!PLACEHOLDER_UUID.test(m[0])) findings.push(`${path}: non-placeholder UUID`);
      }
      for (const m of node.matchAll(URL_HOST)) {
        if (!ALLOWED_HOST.test(m[2]) && !/^192\.0\.2\./.test(m[2])) findings.push(`${path}: host ${m[2]}`);
      }
      for (const m of node.matchAll(IPV4)) {
        if (m[0] !== "127.0.0.1" && !m[0].startsWith("192.0.2.")) findings.push(`${path}: ip ${m[0]}`);
      }
    } else if (Array.isArray(node)) {
      node.forEach((v, i) => visit(v, `${path}[${i}]`));
    } else if (node && typeof node === "object") {
      for (const [k, v] of Object.entries(node)) visit(v, `${path}.${k}`);
    }
  };
  visit(value, "$");
  return findings;
}
