import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { findResidualSensitive } from "../bench/lib/anonymize.mjs";
import { collectFixtures } from "../bench/record-fixtures.mjs";
import { parseSse } from "../bench/lib/sse.mjs";
import { taskInfo } from "../bench/lib/a2a-client.mjs";
import { verifyPins } from "../bench/verify-pins.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const lock = JSON.parse(readFileSync(path.join(root, "versions.lock.json"), "utf8"));
const fixtureDir = path.join(root, "fixtures");
const fixtureFiles = readdirSync(fixtureDir).filter((f) => f.endsWith(".json"));

const SHA256 = /^sha256:[0-9a-f]{64}$/;
const SHA1 = /^[0-9a-f]{40}$/;

test("versions.lock.json: every pin is exact and carries verification evidence", () => {
  assert.equal(lock.schema, 1);
  assert.match(lock.verifiedAt, /^\d{4}-\d{2}-\d{2}$/);
  assert.ok(lock.components.length >= 6);
  for (const c of lock.components) {
    assert.match(c.version, /^v?\d+\.\d+\.\d+$/, `${c.name} must be an exact version, not a range or tag alias`);
    assert.ok(["live-registry", "source"].includes(c.evidence), c.name);
    if (c.digest) assert.match(c.digest, SHA256, c.name);
    if (c.commit) assert.match(c.commit, SHA1, c.name);
    assert.ok(c.digest || c.commit, `${c.name} needs a digest or a commit`);
    assert.ok(c.source, c.name);
  }
});

test("versions.lock.json: records the substrate fork kagent really uses and the unpinned alternatives", () => {
  const names = lock.components.map((c) => c.name);
  assert.ok(names.includes("substrate-chart"));
  assert.equal(lock.components.find((c) => c.name === "substrate-chart").repository, "ghcr.io/kagent-dev/substrate/helm/substrate");
  assert.ok(lock.notPinned.some((n) => /agent-substrate\/substrate/.test(n.what)));
});

test("verifyPins: reports a mismatch between pinned and observed digests (stubbed registry)", async () => {
  const stub = async (url) => {
    if (url.includes("/token")) return new Response(JSON.stringify({ token: "t" }));
    return new Response(null, { status: 200, headers: { "docker-content-digest": `sha256:${"0".repeat(64)}` } });
  };
  const result = await verifyPins(lock, { fetchImpl: stub });
  assert.ok(result.mismatches.length > 0);
  assert.equal(result.ok, false);
});

test("fixtures: committed files equal a fresh deterministic recording", async () => {
  const fresh = await collectFixtures();
  assert.deepEqual(Object.keys(fresh).sort(), fixtureFiles.slice().sort());
  for (const file of fixtureFiles) {
    assert.deepEqual(JSON.parse(readFileSync(path.join(fixtureDir, file), "utf8")), fresh[file], file);
  }
});

test("fixtures: contain no token, mail, real host, address or non-placeholder id", () => {
  for (const file of fixtureFiles) {
    const data = JSON.parse(readFileSync(path.join(fixtureDir, file), "utf8"));
    assert.deepEqual(findResidualSensitive(data), [], file);
    assert.ok(["synthetic-local-model", "live-capture-anonymized"].includes(data.provenance), file);
  }
});

test("fixtures: the streaming fixture keeps the three identifiers distinct", () => {
  const data = JSON.parse(readFileSync(path.join(fixtureDir, "a2a-send-streaming.json"), "utf8"));
  const exchange = data.exchanges[0];
  const message = exchange.request.params.message;
  const info = taskInfo(exchange.events[0].result);
  assert.equal(info.contextId, message.contextId);
  assert.notEqual(info.taskId, info.contextId);
  assert.notEqual(message.messageId, info.taskId);
});

test("sse parser reads the wire form of a recorded stream", async () => {
  const data = JSON.parse(readFileSync(path.join(fixtureDir, "a2a-hitl-approval.json"), "utf8"));
  const stream = data.exchanges.find((e) => e.events?.length > 1);
  const wire = stream.events.map((e) => `data: ${JSON.stringify(e)}\n\n`).join("");
  const parsed = [];
  for await (const ev of parseSse(new Response(wire).body)) parsed.push(JSON.parse(ev.data));
  assert.deepEqual(parsed, stream.events);
});
