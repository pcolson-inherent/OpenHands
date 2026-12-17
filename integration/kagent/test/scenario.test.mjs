// A/B scenario run against the local reference model of kagent v1.0.2
// semantics. The default model must fail the gate; each negative control
// must make the scenario BLOCK, which proves the bench can detect the
// violations it is meant to detect.
import { test } from "node:test";
import assert from "node:assert/strict";

import { startFakeKagent } from "../bench/lib/fake-kagent.mjs";
import { runScenario } from "../bench/lib/scenario.mjs";

async function run(options) {
  const fake = await startFakeKagent(options);
  try {
    return await runScenario({ target: fake.target() });
  } finally {
    await fake.close();
  }
}

const byId = (report) => Object.fromEntries(report.checks.map((c) => [c.id, c]));
const failed = (report) => report.checks.filter((c) => c.status === "fail").map((c) => c.id);

test("the default model blocks acceptance when all_creators exposes A", async () => {
  const report = await run({});
  assert.equal(report.evidenceClass, "local-model");
  assert.deepEqual(failed(report), ["b.list_all_creators_hidden"]);
  assert.equal(report.verdict.gate, "BLOCKED");
  const checks = byId(report);
  for (const id of [
    "a.create_session",
    "a.stream_event",
    "a.ids_distinct",
    "a.resume_after_disconnect",
    "b.get_session_denied",
    "b.send_denied",
    "b.stream_denied",
    "b.task_get_denied",
    "b.task_cancel_denied",
    "b.task_subscribe_denied",
    "b.approval_hijack_denied",
    "b.rename_denied",
    "b.delete_denied",
    "b.list_default_hides",
    "b.no_canary_leak",
    "a.session_intact_after_b",
  ]) {
    assert.equal(checks[id]?.status, "pass", id);
  }
});

test("faithful model with an authorizer that denies all_creators passes without obligations", async () => {
  const report = await run({ authorizer: "deny-all-creators" });
  assert.equal(report.verdict.gate, "PASS");
  assert.equal(byId(report)["b.list_all_creators_hidden"].status, "pass");
});

test("scenario output is deterministic across runs", async () => {
  const first = await run({});
  const second = await run({});
  assert.deepEqual(first, second);
});

test("control: header-trusting identity (insecure mode) is blocked", async () => {
  const report = await run({ mode: "insecure-header-identity" });
  assert.equal(report.verdict.gate, "BLOCKED");
  assert.ok(failed(report).includes("identity.no_header_override"));
  assert.ok(failed(report).includes("identity.unauthenticated_rejected"));
});

test("control: a shared admin identity is blocked and named as such", async () => {
  const report = await run({ mode: "shared-admin" });
  assert.equal(report.verdict.gate, "BLOCKED");
  assert.ok(failed(report).includes("identity.per_user"));
  assert.ok(report.verdict.blockers.includes("shared_admin_required"));
});

test("control: sessions without creator partitioning are blocked", async () => {
  const report = await run({ mode: "leaky-sessions" });
  assert.equal(report.verdict.gate, "BLOCKED");
  const failures = failed(report);
  for (const id of ["b.get_session_denied", "b.send_denied", "b.task_get_denied", "b.rename_denied", "b.delete_denied"]) {
    assert.ok(failures.includes(id), id);
  }
  assert.ok(failures.includes("b.no_canary_leak"));
});

test("transport failures cannot establish isolation or expose upstream errors", async () => {
  const fake = await startFakeKagent({});
  try {
    const target = fake.target();
    const clients = target.clients.bind(target);
    target.clients = (user, options) => {
      const pair = clients(user, options);
      if (user === "B") {
        const offline = async () => { throw new Error("private-upstream-detail"); };
        pair.sessions.getSession = offline;
        const list = pair.sessions.listSessions.bind(pair.sessions);
        pair.sessions.listSessions = (opts) => opts?.allCreators ? offline() : list(opts);
        pair.a2a.getTask = offline;
      }
      return pair;
    };
    const report = await runScenario({ target });
    assert.equal(report.verdict.gate, "BLOCKED");
    for (const id of ["b.get_session_denied", "b.task_get_denied", "b.list_all_creators_hidden"]) {
      assert.ok(failed(report).includes(id), id);
    }
    assert.ok(!JSON.stringify(report).includes("private-upstream-detail"));
  } finally {
    await fake.close();
  }
});

test("blanket 403 for B fails the positive control even when all_creators is blocked", async () => {
  const fake = await startFakeKagent({ authorizer: "deny-all-creators" });
  try {
    const target = fake.target();
    const clients = target.clients.bind(target);
    target.clients = (user, options) => {
      const pair = clients(user, options);
      if (user === "B") pair.a2a.fetchImpl = async () => new Response(null, { status: 403 });
      return pair;
    };
    const report = await runScenario({ target });
    assert.equal(report.verdict.gate, "BLOCKED");
    assert.ok(failed(report).includes("control.b_own_session"));
  } finally {
    await fake.close();
  }
});

test("the pending approval and cancellable task use separate sessions", async () => {
  const fake = await startFakeKagent({ authorizer: "deny-all-creators" });
  try {
    let step;
    const ids = new Map();
    const target = fake.target({ onExchange: (entry) => {
      if (entry.method === "SendStreamingMessage") ids.set(step, entry.request.params.message.contextId);
    } });
    await runScenario({ target, onStep: (id) => { step = id; } });
    assert.ok(ids.get("a.approval_pending") && ids.get("a.slow_task_started"));
    assert.notEqual(ids.get("a.approval_pending"), ids.get("a.slow_task_started"));
  } finally {
    await fake.close();
  }
});

test("the owner answers every pending tool exactly once", async () => {
  const fake = await startFakeKagent({ authorizer: "deny-all-creators" });
  try {
    const decisions = [];
    const target = fake.target({ onExchange: ({ actor, request }) => {
      if (actor !== "A") return;
      for (const value of Object.values(request?.params?.message?.metadata ?? {})) {
        if (value.approvals) decisions.push(...value.approvals.map((a) => a.id));
      }
    } });
    await runScenario({ target });
    assert.deepEqual(decisions.sort(), ["tool-1", "tool-2"]);
  } finally {
    await fake.close();
  }
});

test("a single pending tool cannot validate the two-call approval flow", async () => {
  const report = await run({ authorizer: "deny-all-creators", approvalCount: 1 });
  assert.equal(report.verdict.gate, "BLOCKED");
  assert.ok(failed(report).includes("a.approval_pending"));
});
