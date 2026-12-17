// Unit tests for the small bench building blocks (JWT helpers, SSE parser,
// live-target guard). Run with: node --test integration/kagent/test/
import { test } from "node:test";
import assert from "node:assert/strict";

import {
  decodeUnverified,
  identityKey,
  makeTestJwt,
} from "../bench/lib/jwt.mjs";
import { parseSse } from "../bench/lib/sse.mjs";
import { GuardError, assertLiveAllowed } from "../bench/lib/guard.mjs";

const NOW = 1_800_000_000;
const tokenA = makeTestJwt({ iss: "https://idp.test/realm", sub: "user-a" }, { now: NOW });
const tokenB = makeTestJwt({ iss: "https://idp.test/realm", sub: "user-b" }, { now: NOW });

function streamOf(chunks) {
  return new ReadableStream({
    start(controller) {
      for (const chunk of chunks) controller.enqueue(new TextEncoder().encode(chunk));
      controller.close();
    },
  });
}

test("jwt: round-trips claims without verifying a signature", () => {
  const claims = decodeUnverified(tokenA);
  assert.equal(claims.sub, "user-a");
  assert.equal(identityKey(claims), "https://idp.test/realm|user-a");
});

test("jwt: rejects malformed tokens", () => {
  assert.throws(() => decodeUnverified("not-a-jwt"));
});

test("sse: reassembles events split across chunks and CRLF", async () => {
  const events = [];
  for await (const event of parseSse(
    streamOf(['data: {"a":', "1}\r\n\r\n: keep-alive\n\nevent: x\ndata: l1\ndata: l2\n\n"]),
  )) {
    events.push(event);
  }
  assert.deepEqual(events, [
    { event: "message", data: '{"a":1}' },
    { event: "x", data: "l1\nl2" },
  ]);
});

const liveEnv = {
  KAGENT_BENCH_LIVE: "1",
  KAGENT_BENCH_ENDPOINT: "https://kagent.dev-cluster.test",
  KAGENT_BENCH_ALLOWED_HOSTS: "kagent.dev-cluster.test",
};

test("guard: refuses live runs without explicit opt-in", () => {
  assert.throws(
    () => assertLiveAllowed({ ...liveEnv, KAGENT_BENCH_LIVE: "" }, [tokenA, tokenB], NOW),
    (e) => e instanceof GuardError && e.code === "live_not_enabled",
  );
});

test("guard: refuses an endpoint that is not in the allow-list", () => {
  assert.throws(
    () =>
      assertLiveAllowed(
        { ...liveEnv, KAGENT_BENCH_ALLOWED_HOSTS: "other.test" },
        [tokenA, tokenB],
        NOW,
      ),
    (e) => e.code === "host_not_allowed",
  );
});

test("guard: refuses plain http except for loopback", () => {
  assert.throws(
    () =>
      assertLiveAllowed(
        { ...liveEnv, KAGENT_BENCH_ENDPOINT: "http://kagent.dev-cluster.test" },
        [tokenA, tokenB],
        NOW,
      ),
    (e) => e.code === "insecure_transport",
  );
});

test("guard: refuses one shared identity used for both users", () => {
  assert.throws(
    () => assertLiveAllowed(liveEnv, [tokenA, tokenA], NOW),
    (e) => e.code === "shared_identity",
  );
  const sameSubject = makeTestJwt({ iss: "https://idp.test/realm", sub: "user-a" }, { now: NOW + 1 });
  assert.throws(
    () => assertLiveAllowed(liveEnv, [tokenA, sameSubject], NOW),
    (e) => e.code === "shared_identity",
  );
});

test("guard: refuses Kubernetes service-account tokens as user identities", () => {
  const sa = makeTestJwt({ iss: "https://k8s.test", sub: "system:serviceaccount:kagent:admin" }, { now: NOW });
  assert.throws(
    () => assertLiveAllowed(liveEnv, [tokenA, sa], NOW),
    (e) => e.code === "machine_identity",
  );
});

test("guard: refuses expired tokens and never echoes token material", () => {
  const expired = makeTestJwt({ iss: "i", sub: "x" }, { now: NOW - 7200, ttl: 60 });
  try {
    assertLiveAllowed(liveEnv, [tokenA, expired], NOW);
    assert.fail("expected refusal");
  } catch (e) {
    assert.equal(e.code, "token_expired");
    assert.ok(!e.message.includes(expired));
  }
});

test("guard: accepts two distinct user tokens on an allow-listed https host", () => {
  const ok = assertLiveAllowed(liveEnv, [tokenA, tokenB], NOW);
  assert.equal(ok.endpoint, "https://kagent.dev-cluster.test");
});
