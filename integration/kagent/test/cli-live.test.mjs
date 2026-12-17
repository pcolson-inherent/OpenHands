import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

import { test } from "node:test";
import assert from "node:assert/strict";

import { main } from "../bench/run.mjs";
import { buildLiveTarget } from "../bench/lib/live-target.mjs";
import { GuardError } from "../bench/lib/guard.mjs";
import { makeTestJwt } from "../bench/lib/jwt.mjs";

const tokenA = makeTestJwt({ iss: "https://idp.test/r", sub: "a" });
const tokenB = makeTestJwt({ iss: "https://idp.test/r", sub: "b" });
const liveEnv = {
  KAGENT_BENCH_LIVE: "1",
  KAGENT_BENCH_ENDPOINT: "https://kagent.dev-cluster.test",
  KAGENT_BENCH_ALLOWED_HOSTS: "kagent.dev-cluster.test",
  KAGENT_BENCH_TOKEN_A: tokenA,
  KAGENT_BENCH_TOKEN_B: tokenB,
  KAGENT_BENCH_AGENT: "kagent/dev-agent",
  KAGENT_BENCH_PROTOSET: "/work/kagent.protoset",
};

function io() {
  const out = [];
  const err = [];
  return { out, err, stdout: (l) => out.push(l), stderr: (l) => err.push(l) };
}

test("live target: guard refuses before any network or process call", () => {
  let touched = false;
  const trap = () => {
    touched = true;
    throw new Error("must not be called");
  };
  assert.throws(
    () => buildLiveTarget({ ...liveEnv, KAGENT_BENCH_TOKEN_B: tokenA }, { fetchImpl: trap, exec: trap }),
    (e) => e instanceof GuardError && e.code === "shared_identity",
  );
  assert.equal(touched, false);
});

test("live target: requires an agent reference and a protoset", () => {
  assert.throws(() => buildLiveTarget({ ...liveEnv, KAGENT_BENCH_AGENT: "x" }), (e) => e.code === "bad_agent");
  assert.throws(() => buildLiveTarget({ ...liveEnv, KAGENT_BENCH_PROTOSET: "" }), (e) => e.code === "missing_protoset");
});

test("live target: is labelled live and uses per-user bearer tokens", () => {
  const target = buildLiveTarget(liveEnv, { fetchImpl: async () => new Response("{}"), exec: async () => ({ code: 0, stdout: "{}", stderr: "" }) });
  assert.equal(target.evidenceClass, "live");
  assert.equal(target.clients("A").a2a.token, tokenA);
  assert.equal(target.clients("B").a2a.token, tokenB);
  assert.equal(target.clients("anonymous").a2a.token, undefined);
});

test("cli: metadata disclosure exits 2 and prints a summary labelled local-model", async () => {
  const sink = io();
  const code = await main(["--target", "local-model"], {}, sink);
  assert.equal(code, 2);
  const text = sink.out.join("\n");
  assert.match(text, /evidence: local-model/);
  assert.match(text, /BLOCKED/);
});

test("cli: a negative control exits 2", async () => {
  const sink = io();
  assert.equal(await main(["--target", "local-model", "--mode", "shared-admin"], {}, sink), 2);
});

test("cli: live without opt-in exits 3 and says why, without leaking tokens", async () => {
  const sink = io();
  const code = await main(["--target", "live"], { ...liveEnv, KAGENT_BENCH_LIVE: "" }, sink);
  assert.equal(code, 3);
  const text = sink.err.join("\n");
  assert.match(text, /live_not_enabled/);
  assert.ok(!text.includes(tokenA));
});

test("cli: unknown options are a usage error", async () => {
  assert.equal(await main(["--nope"], {}, io()), 3);
});

test("capture refuses to overwrite an existing raw file", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "kagent-capture-"));
  const file = path.join(dir, "raw-exchanges.json");
  try {
    writeFileSync(file, "existing");
    await assert.rejects(main(["--target", "local-model", "--capture", dir], {}, io()), { code: "EEXIST" });
    assert.equal(readFileSync(file, "utf8"), "existing");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

for (const [code, kind] of [[-32001, "not_found"], [-31403, "denied"]]) {
  test(`live adapter recognizes only correlated A2A errors for ${code}`, async () => {
    for (const extra of [{}, { id: null }, { result: {} }, { jsonrpc: "1.0" }, { error: { code } }]) {
      const fetchImpl = async (_, init) => Response.json({
        jsonrpc: "2.0", id: JSON.parse(init.body).id, error: { code, message: "invisible" }, ...extra,
      });
      const api = buildLiveTarget(liveEnv, { fetchImpl }).clients("B").a2a;
      const expected = Object.keys(extra).length ? "rpc_error" : kind;
      await assert.rejects(api.getTask("task"), (error) => error.kind === expected);
      await assert.rejects(api.subscribeToTask("task").next(), (error) => error.kind === expected);
    }
  });
}

test("anonymized export cannot overwrite its input", async () => {
  const { spawnSync } = await import("node:child_process");
  const { fileURLToPath } = await import("node:url");
  const dir = mkdtempSync(path.join(tmpdir(), "kagent-export-"));
  const file = path.join(dir, "raw.json");
  try {
    writeFileSync(file, "[]");
    const result = spawnSync(process.execPath, [fileURLToPath(new URL("../bench/anonymize-capture.mjs", import.meta.url)), file, file]);
    assert.equal(result.status, 1);
    assert.equal(readFileSync(file, "utf8"), "[]");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
