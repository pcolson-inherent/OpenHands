// Re-verifies versions.lock.json against the public registries (network).
//   node integration/kagent/bench/verify-pins.mjs
// Exit 0: every pin matches. Exit 1: mismatch. Exit 3: network or usage error.
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

const MANIFEST_ACCEPT = "application/vnd.oci.image.index.v1+json, application/vnd.oci.image.manifest.v1+json";

async function ociDigest(fetchImpl, repository, tag) {
  const repo = repository.replace(/^ghcr\.io\//, "");
  const tokenRes = await fetchImpl(`https://ghcr.io/token?scope=repository:${repo}:pull`);
  const { token } = await tokenRes.json();
  const res = await fetchImpl(`https://ghcr.io/v2/${repo}/manifests/${tag}`, {
    method: "HEAD",
    headers: { authorization: `Bearer ${token}`, accept: MANIFEST_ACCEPT },
  });
  return res.status === 200 ? res.headers.get("docker-content-digest") : null;
}

async function gitCommit(fetchImpl, repository, tag) {
  const res = await fetchImpl(`https://api.github.com/repos/${repository}/commits/${tag}`, {
    headers: { accept: "application/vnd.github+json" },
  });
  const body = await res.json();
  return body.sha ?? null;
}

export async function verifyPins(lock, { fetchImpl = fetch } = {}) {
  const mismatches = [];
  for (const c of lock.components) {
    let observed = null;
    try {
      observed =
        c.kind === "git"
          ? await gitCommit(fetchImpl, c.repository, c.tag)
          : await ociDigest(fetchImpl, c.repository, c.tag);
    } catch {
      observed = null;
    }
    const expected = c.kind === "git" ? c.commit : c.digest;
    if (observed !== expected) mismatches.push({ name: c.name, expected, observed });
  }
  return { ok: mismatches.length === 0, mismatches };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const lock = JSON.parse(
    readFileSync(path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "versions.lock.json"), "utf8"),
  );
  verifyPins(lock).then(
    (result) => {
      console.log(result.ok ? "all pins match" : `MISMATCH: ${JSON.stringify(result.mismatches, null, 2)}`);
      process.exit(result.ok ? 0 : 1);
    },
    (error) => {
      console.error(`verification failed: ${error.message}`);
      process.exit(3);
    },
  );
}
