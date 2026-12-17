import { test } from "node:test";
import assert from "node:assert/strict";

import {
  GRPCURL_TOKEN_ENV,
  GrpcurlSessionsApi,
  SessionApiError,
  buildGrpcurlArgs,
  classifyGrpcurlError,
  defaultExec,
  grpcurlEnv,
} from "../bench/lib/sessions-api.mjs";
import { anonymize, findResidualSensitive } from "../bench/lib/anonymize.mjs";

const SECRET = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJzZWNyZXQifQ.sig";

test("grpcurl args: pin the service, reference the bearer by variable, never use -plaintext on https", () => {
  const args = buildGrpcurlArgs({
    endpoint: "https://kagent.dev-cluster.test",
    protoset: "/work/kagent-v1.0.2.protoset",
    method: "GetSession",
    body: { sessionId: "s" },
    token: SECRET,
    headers: { "x-extra": "1" },
  });
  assert.ok(args.includes("-protoset"));
  assert.ok(args.includes("-expand-headers"));
  assert.ok(args.includes(`authorization: Bearer \${${GRPCURL_TOKEN_ENV}}`));
  assert.ok(args.includes("x-extra: 1"));
  assert.ok(!args.includes("-plaintext"));
  assert.equal(args.at(-2), "kagent.dev-cluster.test:443");
  assert.equal(args.at(-1), "kagent.api.v1.SessionService/GetSession");
  assert.equal(args[args.indexOf("-d") + 1], '{"sessionId":"s"}');
});

test("grpcurl args: the bearer text never appears in argv", () => {
  const args = buildGrpcurlArgs({ endpoint: "https://h.test", protoset: "p", method: "M", body: {}, token: SECRET });
  assert.ok(!args.join("\n").includes(SECRET));
});

test("grpcurl args: -expand-headers is only set when a bearer is sent, and other headers cannot ask for expansion", () => {
  const anonymous = buildGrpcurlArgs({ endpoint: "https://h.test", protoset: "p", method: "M", body: {} });
  assert.ok(!anonymous.includes("-expand-headers"));
  for (const headers of [{ "x-a": "${HOME}" }, { "x-a": "pre ${KAGENT_BENCH_GRPC_TOKEN}" }, { "${HOME}": "v" }]) {
    assert.throws(
      () => buildGrpcurlArgs({ endpoint: "https://h.test", protoset: "p", method: "M", body: {}, token: SECRET, headers }),
      (e) => e instanceof SessionApiError && e.code === "unsafe_header",
    );
  }
});

test("grpcurl env: only the matching identity (plus non-secret TLS roots) reaches the child", () => {
  const env = grpcurlEnv(SECRET, { PATH: "/bin", HOME: "/h", KAGENT_BENCH_TOKEN_A: "a", KAGENT_BENCH_TOKEN_B: "b", SSL_CERT_FILE: "/ca.pem" });
  assert.deepEqual(env, { [GRPCURL_TOKEN_ENV]: SECRET, SSL_CERT_FILE: "/ca.pem" });
  assert.deepEqual(grpcurlEnv(undefined, { PATH: "/bin", KAGENT_BENCH_TOKEN_A: "a" }), {});
});

test("defaultExec: the child gets exactly the env it is given, not the parent's", async () => {
  process.env.KAGENT_BENCH_TEST_PARENT_ONLY = "leak";
  try {
    const { stdout } = await defaultExec(["-e", "console.log(JSON.stringify(process.env))"], { env: { ONLY: "1" }, bin: process.execPath });
    assert.deepEqual(JSON.parse(stdout), { ONLY: "1" });
  } finally {
    delete process.env.KAGENT_BENCH_TEST_PARENT_ONLY;
  }
});

test("grpcurl args: plaintext is only used for http loopback", () => {
  const args = buildGrpcurlArgs({
    endpoint: "http://127.0.0.1:8083",
    protoset: "p",
    method: "ListSessions",
    body: {},
    token: "t",
  });
  assert.ok(args.includes("-plaintext"));
  assert.equal(args.at(-2), "127.0.0.1:8083");
});

test("grpcurl errors map onto the bench's denial classes", () => {
  assert.equal(classifyGrpcurlError("ERROR:\n  Code: PermissionDenied\n  Message: x", 71), "permission_denied");
  assert.equal(classifyGrpcurlError("Code: NotFound", 69), "not_found");
  assert.equal(classifyGrpcurlError("Code: Unauthenticated", 80), "unauthenticated");
  assert.equal(classifyGrpcurlError("ERROR:\n  Code: Unavailable\n  Message: nested Code: PermissionDenied", 71), "other");
  assert.equal(classifyGrpcurlError("boom"), "other");
});

const HELP_WITH_EXPAND = "  -expand-headers\n    \tIf set, headers may use '${NAME}' syntax";

function recordingExec({ help = HELP_WITH_EXPAND, onCall } = {}) {
  const calls = [];
  const exec = async (args, options = {}) => {
    calls.push({ args, env: options.env });
    if (args.length === 1 && args[0] === "-help") return { code: 0, stdout: "", stderr: help };
    onCall?.(args);
    if (args.at(-1).endsWith("/GetSession")) {
      return { code: 71, stdout: "", stderr: "Code: PermissionDenied\nMessage: nope" };
    }
    return { code: 0, stdout: '{"session":{"id":"s1","contextId":"s1"}}', stderr: "" };
  };
  return { exec, calls };
}

test("grpcurl adapter: parses JSON and surfaces failures as SessionApiError", async () => {
  const { exec, calls } = recordingExec();
  const api = new GrpcurlSessionsApi({ endpoint: "https://h.test", protoset: "p", token: SECRET, exec });
  const created = await api.createSession({ agent: { namespace: "ns", name: "ag" }, requestId: "r1" });
  assert.equal(created.id, "s1");
  const call = calls.find((c) => c.args.at(-1).endsWith("/CreateSession"));
  assert.equal(JSON.parse(call.args[call.args.indexOf("-d") + 1]).requestId, "r1");
  await assert.rejects(
    () => api.getSession("s1"),
    (e) => e instanceof SessionApiError && e.code === "permission_denied",
  );
});

test("grpcurl adapter: each call carries its own identity in the child env only, and nothing leaks into exchanges or errors", async () => {
  const other = "eyJhbGciOiJub25lIn0.eyJzdWIiOiJvdGhlciJ9.sig";
  const { exec, calls } = recordingExec();
  const exchanges = [];
  const onExchange = (e) => exchanges.push(e);
  const a = new GrpcurlSessionsApi({ endpoint: "https://h.test", protoset: "p", token: SECRET, exec, onExchange });
  const b = new GrpcurlSessionsApi({ endpoint: "https://h.test", protoset: "p", token: other, exec, onExchange });
  await a.createSession({ agent: { namespace: "n", name: "a" }, requestId: "r" });
  const errors = [];
  await b.getSession("s1").catch((e) => errors.push(e));
  const real = calls.filter((c) => c.args.length > 1);
  assert.deepEqual(real.map((c) => c.env[GRPCURL_TOKEN_ENV]), [SECRET, other]);
  for (const c of calls) assert.ok(!c.args.join("\n").includes(SECRET) && !c.args.join("\n").includes(other));
  assert.ok(!JSON.stringify(exchanges).includes(SECRET) && !JSON.stringify(exchanges).includes(other));
  assert.ok(!errors.map((e) => `${e.message} ${JSON.stringify(e)}`).join().includes(other));
});

test("grpcurl adapter: a grpcurl without -expand-headers is refused before any bearer is handed over", async () => {
  const { exec, calls } = recordingExec({ help: "Usage: grpcurl [flags]\n  -H value" });
  const api = new GrpcurlSessionsApi({ endpoint: "https://h.test", protoset: "p", token: SECRET, exec });
  await assert.rejects(
    () => api.createSession({ agent: { namespace: "n", name: "a" }, requestId: "r" }),
    (e) => e instanceof SessionApiError && e.code === "unsupported_grpcurl",
  );
  assert.ok(calls.every((c) => c.env?.[GRPCURL_TOKEN_ENV] === undefined));
});

test("anonymize: replaces tokens, mail, ids and hosts deterministically", () => {
  const input = {
    headers: { authorization: "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0." },
    who: "alice@corp.example",
    sessionId: "3f2b8c1e-5d4a-4b7e-9c1a-0123456789ab",
    again: "3f2b8c1e-5d4a-4b7e-9c1a-0123456789ab",
    other: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
    url: "https://kagent.internal.corp.example:8083/agents/ns/a",
    ip: "10.12.0.7",
  };
  const out = anonymize(input);
  assert.equal(out.headers.authorization, "Bearer <redacted>");
  assert.equal(out.who, "user-1@example.invalid");
  assert.equal(out.sessionId, "00000000-0000-4000-8000-000000000001");
  assert.equal(out.again, out.sessionId);
  assert.equal(out.other, "00000000-0000-4000-8000-000000000002");
  assert.equal(out.url, "https://kagent.example.invalid:8083/agents/ns/a");
  assert.equal(out.ip, "192.0.2.1");
  assert.deepEqual(findResidualSensitive(out), []);
  assert.deepEqual(anonymize(input), out);
});

test("residual scan flags what anonymization must not leave behind", () => {
  const findings = findResidualSensitive({
    a: "eyJhbGciOiJub25lIn0.eyJzdWIiOiJ4In0.sig",
    b: "bob@corp.example",
    c: "10.0.0.5",
    d: "https://real-host.corp.example/x",
    e: "3f2b8c1e-5d4a-4b7e-9c1a-0123456789ab",
  });
  assert.equal(findings.length, 5);
});

import { anonymizeCapture } from "../bench/anonymize-capture.mjs";

test("anonymizeCapture: marks live provenance and scrubs the captured exchanges", () => {
  const out = anonymizeCapture([{ kind: "a2a", method: "GetTask", status: 403, request: { shareToken: "opaque", claims: {name: "Carol"}, "carol@corp.example": true } }]);
  assert.equal(out.provenance, "live-capture-anonymized");
  assert.deepEqual(out.exchanges, [{kind: "a2a", method: "GetTask", status: 403}]);
  assert.deepEqual(findResidualSensitive(out), []);
});

import { startFakeKagent } from "../bench/lib/fake-kagent.mjs";
import { A2AError, textMessage } from "../bench/lib/a2a-client.mjs";

test("a2a client: a refusal returned as plain JSON before streaming identifies a hidden task", async () => {
  const fake = await startFakeKagent({});
  try {
    const target = fake.target();
    const a = target.clients("A");
    const b = target.clients("B");
    const session = await a.sessions.createSession({ agent: target.agent, requestId: "r" });
    const open = b.a2a.sendStreamingMessage(textMessage({ text: "x", contextId: session.id }));
    await assert.rejects(
      async () => {
        for await (const event of open) assert.fail(`unexpected event ${JSON.stringify(event)}`);
      },
      (e) => e instanceof A2AError && e.kind === "not_found",
    );
  } finally {
    await fake.close();
  }
});

test("grpcurl: killed and inconsistent exits cannot establish denial", () => {
  for (const code of [null, 1, 69]) {
    assert.equal(classifyGrpcurlError("Code: PermissionDenied", code), "other");
  }
});

test("session lists include later pages for both scopes and reject looping cursors", async () => {
  for (const allCreators of [false, true]) {
    let repeat = false;
    const exec = async (args) => {
      if (args[0] === "-help") return { code: 0, stdout: HELP_WITH_EXPAND };
      const body = JSON.parse(args[args.indexOf("-d") + 1]);
      assert.equal(Boolean(body.allCreators), allCreators);
      const next = body.page?.pageToken === "next";
      const page = next && !repeat ? {} : { nextPageToken: "next" };
      return { code: 0, stdout: JSON.stringify({ sessions: [{ id: next ? "hidden" : "first" }], page }) };
    };
    const api = new GrpcurlSessionsApi({ endpoint: "https://h.test", protoset: "p", exec });
    assert.deepEqual((await api.listSessions({ allCreators })).map((s) => s.id), ["first", "hidden"]);
    repeat = true;
    await assert.rejects(api.listSessions({ allCreators }), (e) => e.code === "other");
  }
});
