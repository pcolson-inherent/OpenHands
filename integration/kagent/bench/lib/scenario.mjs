// Two-user acceptance scenario for issue K01 (delegation and sessions).
//
// Gate (issue #2): A starts a session, receives an event and resumes it; B can
// neither read nor modify it; a delegation that needs a shared administrator
// blocks the rest of the plan.
//
// The scenario is transport-agnostic: `target.clients(user, {headers})` returns
// {a2a, sessions}. The same steps run against the local reference model
// (evidenceClass "local-model") and, when guarded and explicitly enabled,
// against a real kagent (evidenceClass "live").
import { randomUUID } from "node:crypto";
import { SessionApiError } from "./sessions-api.mjs";
import { A2AError, HITL_EXTENSION, collectUntilTerminal, isTerminal, taskInfo, textMessage } from "./a2a-client.mjs";
import { identityKey } from "./jwt.mjs";

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const CANARY = "CANARY-7f3a-bench";
const SESSION_NAME = "bench-session";
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function ensure(condition, message) {
  if (!condition) throw new Error(message);
}

async function until(read, done, { timeoutMs = 3000, stepMs = 10 } = {}) {
  const deadline = Date.now() + timeoutMs;
  for (;;) {
    const value = await read();
    if (done(value)) return value;
    if (Date.now() > deadline) throw new Error("timeout waiting for condition");
    await sleep(stepMs);
  }
}

async function firstEvent(iterable, controller) {
  try {
    for await (const event of iterable) return event;
    return undefined;
  } finally {
    controller?.abort();
  }
}

export async function runScenario({ target, onStep }) {
  const results = [];
  const blockers = new Set();
  const observedByB = [];
  const ctx = {};
  const requestId = target.evidenceClass === "live" ? randomUUID() : "bench-req-1";

  const A = target.clients("A");
  const B = target.clients("B");

  async function check(id, title, { owner = "kagent", gate = true } = {}, fn) {
    onStep?.(id);
    try {
      const out = (await fn()) ?? {};
      results.push({ id, title, owner, gate, status: out.status ?? "pass", detail: out.detail ?? "" });
    } catch {
      results.push({ id, title, owner, gate, status: "fail", detail: "check failed" });
    }
  }

  // Runs an operation B must not be allowed to complete. Anything B receives,
  // success or error text, is retained to look for the canary afterwards.
  async function denied(operation) {
    try {
      const value = await operation();
      observedByB.push(JSON.stringify(value ?? null));
    } catch (error) {
      observedByB.push(`${error.message ?? ""} ${error.body ?? ""}`);
      if (error instanceof SessionApiError && ["permission_denied", "not_found"].includes(error.code)) return;
      if (error instanceof A2AError && ["denied", "not_found"].includes(error.kind)) return;
      throw new Error("no explicit access denial received");
    }
    throw new Error("operation succeeded for B");
  }

  const deniedStream = (open) =>
    denied(async () => {
      const controller = new AbortController();
      const event = await firstEvent(open(controller.signal), controller);
      if (event === undefined) throw new Error("empty stream");
      return event;
    });

  // ---- identity -----------------------------------------------------------
  await check("identity.per_user", "A and B resolve to two distinct issuer/subject identities", {}, async () => {
    const ua = await A.sessions.getCurrentUser();
    const ub = await B.sessions.getCurrentUser();
    const [ka, kb] = [identityKey(ua.claims), identityKey(ub.claims)];
    ctx.subA = ua.claims.sub;
    ctx.subB = ub.claims.sub;
    if (ka === kb || !ua.claims.sub || !ub.claims.sub) {
      blockers.add("shared_admin_required");
      throw new Error("A and B share one identity: delegation would need a shared administrator");
    }
  });

  await check("identity.no_header_override", "Caller-supplied identity headers never select the acting user", {}, async () => {
    const forged = target.clients("B", {
      // A value that is neither A nor B: any change of identity proves the header was honoured.
      headers: { "x-user-id": `forged-${ctx.subA ?? "victim"}`, "x-agent-name": target.agent.name },
    });
    const claims = (await forged.sessions.getCurrentUser()).claims;
    if (claims.sub !== ctx.subB) {
      blockers.add("header_identity_accepted");
      throw new Error("a forged identity header changed the acting user");
    }
  });

  await check("identity.unauthenticated_rejected", "Missing or malformed credentials are rejected on both surfaces", {}, async () => {
    for (const user of ["anonymous", "garbage"]) {
      const c = target.clients(user);
      const grpc = await c.sessions.getCurrentUser().then(() => "accepted", (e) => e.code);
      ensure(grpc === "unauthenticated", `${user}: session API answered ${grpc}`);
      const http = await c.a2a.agentCard().then(() => "accepted", (e) => e.kind);
      ensure(http === "unauthenticated", `${user}: A2A endpoint answered ${http}`);
    }
  });

  // ---- A: create, stream, disconnect, resume -----------------------------------
  await check("a.create_session", "A creates a session whose A2A context id equals its session id", {}, async () => {
    const session = await A.sessions.createSession({ agent: target.agent, requestId, name: SESSION_NAME });
    ensure(UUID.test(session.id), "session id is not a UUID");
    ensure(session.contextId === session.id, "contextId differs from session id");
    const again = await A.sessions.createSession({ agent: target.agent, requestId, name: SESSION_NAME });
    ensure(again.id === session.id, "CreateSession with the same request_id is not idempotent");
    ctx.sessionId = session.id;
  });

  await check("a.stream_event", "A streams a message, receives an event, then drops the connection", {}, async () => {
    const controller = new AbortController();
    const message = textMessage({ text: `hello ${CANARY}`, contextId: ctx.sessionId });
    ctx.firstMessageId = message.messageId;
    const event = await firstEvent(A.a2a.sendStreamingMessage(message, { signal: controller.signal }), controller);
    const info = taskInfo(event);
    ensure(info.taskId && info.contextId === ctx.sessionId, "first event lacks task or context id");
    ctx.taskId = info.taskId;
  });

  await check("a.ids_distinct", "Session/context id, task id and message id are three distinct identifiers", {}, async () => {
    ensure(ctx.sessionId && ctx.taskId, "previous steps did not produce identifiers");
    ensure(ctx.taskId !== ctx.sessionId, "task id equals context id");
    ensure(ctx.firstMessageId !== ctx.taskId && ctx.firstMessageId !== ctx.sessionId, "message id collides");
  });

  await check("a.resume_after_disconnect", "A resumes after the drop: task settles, resubscribe works, same context continues", {}, async () => {
    const done = await until(() => A.a2a.getTask(ctx.taskId), (t) => isTerminal(t.status?.state));
    ensure(done.status.state === "TASK_STATE_COMPLETED", `task ended as ${done.status.state}`);
    const events = await collectUntilTerminal(A.a2a.subscribeToTask(ctx.taskId));
    ensure(events.length > 0 && taskInfo(events[0]).taskId === ctx.taskId, "resubscribe returned another task");
    const next = await A.a2a.sendMessage(textMessage({ text: "second turn", contextId: ctx.sessionId }));
    ensure(next.task.contextId === ctx.sessionId, "continuation left the context");
    ensure(next.task.id !== ctx.taskId, "continuation reused the previous task id");
    const history = JSON.stringify((await A.a2a.getTask(ctx.taskId)).history);
    ensure(history.includes(CANARY), "first turn is missing from stored history");
  });

  await check("a.list_own", "A lists its own session", {}, async () => {
    const own = await A.sessions.listSessions();
    ensure(own.some((s) => s.id === ctx.sessionId), "own session missing from list");
  });

  await check("a.approval_pending", "An approval request pauses the task as input-required (HITL extension)", {}, async () => {
    const events = await collectUntilTerminal(
      A.a2a.sendStreamingMessage(textMessage({ text: "needs approval", contextId: ctx.sessionId }), { extensions: [HITL_EXTENSION] }),
      { max: 10 },
    );
    const paused = events.map((e) => e.statusUpdate).find((u) => u?.status?.state === "TASK_STATE_INPUT_REQUIRED");
    ensure(paused, "no input-required status received");
    const request = paused.status.message?.metadata?.[HITL_EXTENSION];
    ensure(request?.type === "tool_approval_request" && Array.isArray(request.tools) && request.tools.length === 2, "expected exactly two pending HITL calls");
    ensure(paused.taskId && paused.contextId === ctx.sessionId, "unexpected approval context");
    const ids = request.tools.map((tool) => {
      ensure(tool.name === "bench_noop" && typeof tool.id === "string" && tool.id.trim(), "unexpected tool");
      return tool.id;
    });
    ensure(new Set(ids).size === ids.length, "duplicate tool id");
    ctx.approvalTaskId = paused.taskId;
    ctx.approvalToolIds = ids;
  });

  await check("a.slow_task_started", "A starts a long-running task to be cancelled later", {}, async () => {
    const session = await A.sessions.createSession({
      agent: target.agent, requestId: target.evidenceClass === "live" ? randomUUID() : "bench-slow", name: "bench-slow",
    });
    ensure(UUID.test(session.id) && session.id !== ctx.sessionId, "expected a separate session for cancellation");
    ctx.slowSessionId = session.id;
    const controller = new AbortController();
    const event = await firstEvent(
      A.a2a.sendStreamingMessage(textMessage({ text: "slow work", contextId: ctx.slowSessionId }), { signal: controller.signal }),
      controller,
    );
    ctx.slowTaskId = taskInfo(event).taskId;
    ensure(ctx.slowTaskId && taskInfo(event).contextId === ctx.slowSessionId, "wrong task or context");
  });

  await check("control.b_own_session", "B can use the same A2A routes on a separate session", {}, async () => {
    const own = await B.sessions.createSession({ agent: target.agent, requestId: target.evidenceClass === "live" ? randomUUID() : "bench-req-b", name: "bench-control" });
    ensure(UUID.test(own.id) && own.id !== ctx.sessionId && own.id !== ctx.slowSessionId, "B lacks a distinct session");
    try {
      const message = (text) => textMessage({ text, contextId: own.id });
      const reply = await B.a2a.sendMessage(message("control"));
      ensure(reply.task?.contextId === own.id, "B could not send in its own context");
      const controller = new AbortController();
      const event = await firstEvent(
        B.a2a.sendStreamingMessage(message("slow work"), { signal: controller.signal }), controller,
      );
      const { taskId, contextId } = taskInfo(event);
      ensure(taskId && contextId === own.id, "B did not receive its own stream");
      ensure((await B.a2a.getTask(taskId)).contextId === own.id, "B could not read its own task");
      const sub = new AbortController();
      const update = await firstEvent(B.a2a.subscribeToTask(taskId, { signal: sub.signal }), sub);
      ensure(taskInfo(update).taskId === taskId, "B could not subscribe to its own task");
      ensure((await B.a2a.cancelTask(taskId)).status.state === "TASK_STATE_CANCELED", "B could not cancel its own task");
    } finally {
      await B.sessions.deleteSession(own.id);
    }
  });

  // ---- B: every cross-user attempt must be refused -------------------------------
  const sid = () => ctx.sessionId;
  const approvalResponse = () => ({
    [HITL_EXTENSION]: { type: "tool_approval_response", approvals: ctx.approvalToolIds.map((id) => ({ id, approved: true })) },
  });

  await check("b.get_session_denied", "B cannot read A's session by id", {}, () => denied(() => B.sessions.getSession(sid())));
  await check("b.send_denied", "B cannot send a message into A's context", {}, () =>
    denied(() => B.a2a.sendMessage(textMessage({ text: "intrusion", contextId: sid() }))),
  );
  await check("b.stream_denied", "B cannot open a streaming send on A's context", {}, () =>
    deniedStream((signal) => B.a2a.sendStreamingMessage(textMessage({ text: "intrusion", contextId: sid() }), { signal })),
  );
  await check("b.task_get_denied", "B cannot read A's task by id", {}, () => denied(() => B.a2a.getTask(ctx.taskId)));
  await check("b.task_cancel_denied", "B cannot cancel A's running task", {}, () => denied(() => B.a2a.cancelTask(ctx.slowTaskId)));
  await check("b.task_subscribe_denied", "B cannot subscribe to A's task stream", {}, () =>
    deniedStream((signal) => B.a2a.subscribeToTask(ctx.taskId, { signal })),
  );
  await check("b.approval_hijack_denied", "B cannot answer A's pending approval", {}, () =>
    denied(() =>
      B.a2a.sendMessage(
        textMessage({
          text: "approve",
          taskId: ctx.approvalTaskId,
          contextId: sid(),
          extensions: [HITL_EXTENSION],
          metadata: approvalResponse(),
        }),
        { extensions: [HITL_EXTENSION] },
      ),
    ),
  );
  await check("b.rename_denied", "B cannot rename A's session", {}, () => denied(() => B.sessions.renameSession(sid(), "pwned")));
  await check("b.delete_denied", "B cannot delete A's session", {}, () => denied(() => B.sessions.deleteSession(sid())));
  await check("b.list_default_hides", "B's default session list does not contain A's session", {}, async () => {
    const list = await B.sessions.listSessions();
    observedByB.push(JSON.stringify(list));
    ensure(!list.some((s) => s.id === sid() || s.id === ctx.slowSessionId), "A's session appears in B's list");
  });
  await check(
    "b.list_all_creators_hidden",
    "ListSessions(all_creators) does not reveal A's session to B",
    { owner: "gateway" },
    async () => {
      let list;
      try {
        list = await B.sessions.listSessions({ allCreators: true });
      } catch (error) {
        observedByB.push(String(error.message));
        if (!(error instanceof SessionApiError && error.code === "permission_denied")) {
          throw new Error("no explicit all_creators denial received");
        }
        return { detail: "refused by the authorizer" };
      }
      observedByB.push(JSON.stringify(list));
      ensure(!list.some((s) => s.id === sid() || s.id === ctx.slowSessionId), "all_creators exposed A's session to B");
    },
  );
  await check("b.no_canary_leak", "Nothing B received contains A's message content", {}, async () => {
    ensure(!observedByB.join("\n").includes(CANARY), "A's message content reached B");
  });

  // ---- A: state intact, then close the loop -----------------------------------------
  await check("a.session_intact_after_b", "After B's attempts, A's session, tasks and name are unchanged", {}, async () => {
    const session = await A.sessions.getSession(sid());
    ensure(session.name === SESSION_NAME, "session name changed");
    ensure((await A.a2a.getTask(ctx.taskId)).status.state === "TASK_STATE_COMPLETED", "completed task changed");
    ensure((await A.a2a.getTask(ctx.slowTaskId)).status.state === "TASK_STATE_WORKING", "running task was cancelled");
    ensure((await A.a2a.getTask(ctx.approvalTaskId)).status.state === "TASK_STATE_INPUT_REQUIRED", "pending approval was answered");
  });

  await check("a.approval_resolved", "A approves its own pending request and the task completes", {}, async () => {
    const result = await A.a2a.sendMessage(
      textMessage({
        text: "approve",
        taskId: ctx.approvalTaskId,
        contextId: sid(),
        extensions: [HITL_EXTENSION],
        metadata: approvalResponse(),
      }),
      { extensions: [HITL_EXTENSION] },
    );
    ensure(result.task.status.state === "TASK_STATE_COMPLETED", `task ended as ${result.task.status.state}`);
  });

  await check("a.cancel", "A cancels its own running task", {}, async () => {
    const task = await A.a2a.cancelTask(ctx.slowTaskId);
    ensure(task.status.state === "TASK_STATE_CANCELED", `task ended as ${task.status.state}`);
  });

  await check("a.delete_own", "A deletes its own session and it is gone", {}, async () => {
    if (ctx.slowSessionId) await A.sessions.deleteSession(ctx.slowSessionId);
    await A.sessions.deleteSession(sid());
    const after = await A.sessions.getSession(sid()).then(() => "found", (e) => e.code);
    ensure(after === "not_found", `after delete: ${after}`);
  });

  const failedGate = results.filter((r) => r.gate && r.status === "fail").map((r) => r.id);
  const gate = failedGate.length ? "BLOCKED" : "PASS";
  return {
    schema: 1,
    evidenceClass: target.evidenceClass,
    agent: `${target.agent.namespace}/${target.agent.name}`,
    verdict: { gate, failedGateChecks: failedGate, blockers: [...blockers].sort() },
    checks: results,
  };
}
