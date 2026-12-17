// Local reference model of the kagent v1.0.2 behaviour the bench relies on.
//
// EVIDENCE CLASS: local-model. This is NOT kagent. It encodes semantics read
// from the pinned source (docs/evidence.md lists each rule and its source
// path) so the scenario, the guard and the fixtures can be tested offline.
// A green run here proves the bench is coherent, never that a real kagent
// behaves this way. JSON-RPC error codes below are placeholders: only the
// allow/deny semantics are modelled.
//
// Modes:
//   faithful                 trusted-proxy identity (unverified bearer, X-User-Id ignored),
//                            sessions partitioned by creator
//   insecure-header-identity negative control: identity taken from X-User-Id
//   shared-admin             negative control: every bearer maps to one admin principal
//   leaky-sessions           negative control: no creator partition on sessions/tasks
// Authorizer:
//   noop (default, as in v1.0.2 OSS) | deny-all-creators
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";

import { A2AClient, HITL_EXTENSION } from "./a2a-client.mjs";
import { decodeUnverified, makeTestJwt } from "./jwt.mjs";
import { SessionApiError } from "./sessions-api.mjs";

const SETTLE_MS = 15;
const EVENT_GAP_MS = 5;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

class HttpFailure extends Error {
  constructor(status) {
    super(`HTTP ${status}`);
    this.status = status;
  }
}
class RpcFailure extends Error {
  constructor(code, message) {
    super(message);
    this.code = code;
  }
}

export async function startFakeKagent({ mode = "faithful", authorizer = "noop", approvalCount = 2 } = {}) {
  const sessions = new Map(); // id -> {id, creator, agent, name, contextId}
  const tasks = new Map(); // id -> task + {_script, _timer}
  const openingIndex = new Map(); // creator|agent|messageId -> session id
  const nowSeconds = () => Math.floor(Date.now() / 1000);

  function authenticate(headers) {
    const get = (n) => headers[n] ?? headers[n.toLowerCase()];
    if (mode === "insecure-header-identity") {
      const id = get("x-user-id") ?? "anonymous";
      return { id, claims: { sub: id } };
    }
    const raw = get("authorization");
    if (typeof raw !== "string" || !raw.startsWith("Bearer ")) throw new HttpFailure(401);
    let claims;
    try {
      claims = decodeUnverified(raw.slice(7));
    } catch {
      throw new HttpFailure(401);
    }
    if (typeof claims.exp === "number" && claims.exp <= nowSeconds()) throw new HttpFailure(401);
    if (mode === "shared-admin") return { id: "shared-admin", claims: { sub: "shared-admin", iss: "admin" } };
    if (!claims.sub) throw new HttpFailure(401);
    return { id: `trusted-proxy:${claims.iss ?? ""}|${claims.sub}`, claims };
  }

  const owns = (principal, session) => mode === "leaky-sessions" || session.creator === principal.id;
  const ownedSession = (principal, id) => {
    const s = sessions.get(id);
    if (!s || !owns(principal, s)) throw new SessionApiError("not_found", "Session not found");
    return s;
  };

  const publicSession = (s) => ({ id: s.id, contextId: s.id, creator: s.creator, name: s.name, agent: s.agent });

  // gRPC SessionService semantics (shared by the in-process adapter).
  const sessionOps = (principal) => ({
    async getCurrentUser() {
      return { claims: principal.claims };
    },
    async createSession({ agent, requestId, name }) {
      const key = `${principal.id}|${agent.namespace}/${agent.name}|req:${requestId}`;
      const existing = openingIndex.get(key);
      if (existing) return publicSession(sessions.get(existing));
      const s = { id: randomUUID(), creator: principal.id, agent, name: name ?? "" };
      sessions.set(s.id, s);
      openingIndex.set(key, s.id);
      return publicSession(s);
    },
    async getSession(id) {
      return publicSession(ownedSession(principal, id));
    },
    async listSessions({ allCreators = false } = {}) {
      if (allCreators && authorizer === "deny-all-creators") {
        throw new SessionApiError("permission_denied", "Not authorized");
      }
      return [...sessions.values()]
        .filter((s) => allCreators || s.creator === principal.id)
        .map(publicSession);
    },
    async renameSession(id, name) {
      const s = ownedSession(principal, id);
      s.name = name;
      return publicSession(s);
    },
    async deleteSession(id) {
      const s = ownedSession(principal, id);
      sessions.delete(s.id);
      for (const t of tasks.values()) if (t.contextId === s.id) tasks.delete(t.id);
    },
  });

  function newTask(session, message) {
    const text = message.parts?.map((p) => p.text ?? "").join(" ") ?? "";
    const task = {
      id: randomUUID(),
      contextId: session.id,
      status: { state: "TASK_STATE_WORKING" },
      history: [message],
      artifacts: [],
    };
    const agentMessage = (t) => ({ messageId: randomUUID(), role: "ROLE_AGENT", parts: [{ text: t }] });
    const artifact = { artifactId: randomUUID(), parts: [{ text: `echo: ${text}` }] };
    const script = [
      { task: structuredClone({ ...task, status: { state: "TASK_STATE_WORKING" } }) },
      { statusUpdate: { taskId: task.id, contextId: task.contextId, status: { state: "TASK_STATE_WORKING", message: agentMessage("working") } } },
    ];
    if (/\bslow\b/.test(text)) {
      task._final = null; // never settles on its own
    } else if (/\bapproval\b/.test(text)) {
      const hitl = {
        type: "tool_approval_request",
        hint: "Allow the test calls?",
        tools: Array.from({ length: approvalCount }, (_, index) => index + 1).map((n) => ({ id: `tool-${n}`, call_id: `call-${n}`, name: "bench_noop", args: {} })),
      };
      const status = {
        state: "TASK_STATE_INPUT_REQUIRED",
        message: { ...agentMessage("Allow the test calls?"), metadata: { [HITL_EXTENSION]: hitl }, extensions: [HITL_EXTENSION] },
      };
      script.push({ statusUpdate: { taskId: task.id, contextId: task.contextId, status } });
      task._final = { status, artifacts: [] };
    } else {
      const status = { state: "TASK_STATE_COMPLETED" };
      script.push({ artifactUpdate: { taskId: task.id, contextId: task.contextId, artifact, lastChunk: true } });
      script.push({ statusUpdate: { taskId: task.id, contextId: task.contextId, status } });
      task._final = { status, artifacts: [artifact] };
    }
    task._script = script;
    tasks.set(task.id, task);
    if (task._final) task._timer = setTimeout(() => settle(task), SETTLE_MS);
    return task;
  }

  function settle(task) {
    if (!task._final || task.status.state === "TASK_STATE_CANCELED") return;
    task.status = task._final.status;
    task.artifacts = task._final.artifacts;
    task._final = null;
  }

  const view = (t) => ({ id: t.id, contextId: t.contextId, status: t.status, history: t.history, artifacts: t.artifacts });
  const quiescent = (t) => !t._final && t.status.state !== "TASK_STATE_WORKING";

  function ownedTask(principal, id) {
    const t = tasks.get(id);
    const s = t && sessions.get(t.contextId);
    if (!t || !s || !owns(principal, s)) throw new RpcFailure(-32001, "task not found");
    return t;
  }

  function prepareSend(principal, message) {
    if (!message?.messageId) throw new RpcFailure(-32602, "invalid params");
    if (message.taskId) {
      const task = ownedTask(principal, message.taskId);
      if (task.status.state !== "TASK_STATE_INPUT_REQUIRED") throw new RpcFailure(-32602, "task is not waiting for input");
      const response = message.metadata?.[HITL_EXTENSION];
      const pending = task.status.message.metadata[HITL_EXTENSION].tools;
      if (response?.type !== "tool_approval_response" || response.approvals?.length !== pending.length ||
          !pending.every((tool) => response.approvals.some((a) => a.id === tool.id))) {
        throw new RpcFailure(-32602, "incomplete decision");
      }
      const approved = response.approvals.every((a) => a.approved);
      task.history.push(message);
      task.status = { state: "TASK_STATE_COMPLETED" };
      task._script = [
        { statusUpdate: { taskId: task.id, contextId: task.contextId, status: { state: "TASK_STATE_COMPLETED", message: { role: "ROLE_AGENT", parts: [{ text: approved ? "approved" : "rejected" }] } } } },
      ];
      return task;
    }
    let session;
    if (message.contextId) {
      const s = sessions.get(message.contextId);
      if (!s || !owns(principal, s)) throw new RpcFailure(-32001, "context not found");
      session = s;
    } else {
      const agent = { namespace: "kagent", name: "bench-agent" };
      const key = `${principal.id}|${agent.namespace}/${agent.name}|msg:${message.messageId}`;
      const existing = openingIndex.get(key);
      if (existing) session = sessions.get(existing);
      else {
        session = { id: randomUUID(), creator: principal.id, agent, name: "" };
        sessions.set(session.id, session);
        openingIndex.set(key, session.id);
      }
    }
    return newTask(session, message);
  }

  async function handle(req, res, body) {
    const route = req.url.split("?")[0];
    const match = route.match(/^\/agents\/([^/]+)\/([^/]+)(\/\.well-known\/agent-card\.json)?$/);
    if (!match) throw new HttpFailure(404);
    const principal = authenticate(req.headers);
    if (match[3]) {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ name: match[2], protocolVersion: "1.0", capabilities: { streaming: true, pushNotifications: true } }));
      return;
    }
    if (req.method !== "POST") throw new HttpFailure(405);
    if (req.headers["a2a-version"] !== "1.0") throw new HttpFailure(400);
    const rpc = JSON.parse(body);
    const reply = (result) => {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result }));
    };
    const stream = async (task, events) => {
      res.writeHead(200, { "content-type": "text/event-stream" });
      let closed = false;
      res.on("close", () => (closed = true));
      for (const result of events) {
        if (closed) return;
        res.write(`data: ${JSON.stringify({ jsonrpc: "2.0", id: rpc.id, result })}\n\n`);
        await sleep(EVENT_GAP_MS);
      }
      res.end();
    };
    switch (rpc.method) {
      case "SendMessage": {
        const task = prepareSend(principal, rpc.params?.message);
        while (task._final && task._timer) await sleep(SETTLE_MS);
        return reply({ task: view(task) });
      }
      case "SendStreamingMessage": {
        const task = prepareSend(principal, rpc.params?.message);
        return stream(task, task._script);
      }
      case "GetTask":
        return reply(view(ownedTask(principal, rpc.params?.id)));
      case "CancelTask": {
        const task = ownedTask(principal, rpc.params?.id);
        if (["TASK_STATE_COMPLETED", "TASK_STATE_CANCELED", "TASK_STATE_FAILED"].includes(task.status.state)) {
          throw new RpcFailure(-32002, "task cannot be canceled");
        }
        clearTimeout(task._timer);
        task._final = null;
        task.status = { state: "TASK_STATE_CANCELED" };
        return reply(view(task));
      }
      case "SubscribeToTask": {
        const task = ownedTask(principal, rpc.params?.id);
        const events = [{ task: view(task) }];
        if (!quiescent(task)) {
          while (task._final) await sleep(EVENT_GAP_MS);
          events.push({ statusUpdate: { taskId: task.id, contextId: task.contextId, status: task.status } });
        }
        return stream(task, events);
      }
      default:
        throw new RpcFailure(-32601, "method not found");
    }
  }

  const server = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", async () => {
      try {
        await handle(req, res, body);
      } catch (error) {
        if (res.headersSent) return res.end();
        if (error instanceof HttpFailure) {
          res.writeHead(error.status).end();
        } else if (error instanceof RpcFailure) {
          res.writeHead(200, { "content-type": "application/json" });
          res.end(JSON.stringify({ jsonrpc: "2.0", id: JSON.parse(body).id, error: { code: error.code, message: error.message } }));
        } else {
          res.writeHead(500).end();
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const agent = { namespace: "kagent", name: "bench-agent" };
  // Unsigned test tokens, only meaningful to this model. Fixed iat/exp (2023 to
  // 2100) keep recorded claims, and therefore fixtures, reproducible.
  const lifetime = { now: 1_700_000_000, ttl: 4_102_444_800 - 1_700_000_000 };
  const tokens = {
    A: makeTestJwt({ iss: "https://idp.example.invalid/realm", sub: "user-a" }, lifetime),
    B: makeTestJwt({ iss: "https://idp.example.invalid/realm", sub: "user-b" }, lifetime),
    garbage: "not-a-jwt",
  };

  return {
    baseUrl,
    mode,
    close: () =>
      new Promise((resolve) => {
        for (const t of tasks.values()) clearTimeout(t._timer);
        server.closeAllConnections?.();
        server.close(resolve);
      }),
    target({ onExchange } = {}) {
      return {
        kind: "local-model",
        evidenceClass: "local-model",
        agent,
        // user: "A" | "B" | "anonymous" | "garbage"
        clients(user, { headers = {} } = {}) {
          const token = tokens[user];
          const record = onExchange && ((entry) => onExchange({ actor: user, ...entry }));
          const a2a = new A2AClient({ baseUrl, agent, token, headers, onExchange: record });
          const authHeaders = token ? { authorization: `Bearer ${token}` } : {};
          const lower = Object.fromEntries(Object.entries({ ...authHeaders, ...headers }).map(([k, v]) => [k.toLowerCase(), v]));
          // Recorded in the shape of the real gRPC JSON: PascalCase method, camelCase request/response.
          const wire = {
            getCurrentUser: ["SystemService/GetCurrentUser", () => ({}), (r) => r],
            createSession: ["SessionService/CreateSession", (a) => ({ agent: a.agent, requestId: a.requestId, ...(a.name ? { name: a.name } : {}) }), (r) => ({ session: r })],
            getSession: ["SessionService/GetSession", (id) => ({ sessionId: id }), (r) => ({ session: r })],
            listSessions: ["SessionService/ListSessions", (o = {}) => (o.allCreators ? { allCreators: true } : {}), (r) => ({ sessions: r })],
            renameSession: ["SessionService/UpdateSessionName", (id, name) => ({ sessionId: id, name }), (r) => ({ session: r })],
            deleteSession: ["SessionService/DeleteSession", (id) => ({ sessionId: id }), () => ({})],
          };
          const call = (name) => async (...args) => {
            const [method, toRequest, toResponse] = wire[name];
            let principal;
            try {
              principal = authenticate(lower);
            } catch {
              record?.({ kind: "grpc", method, request: toRequest(...args), error: { code: "unauthenticated" } });
              throw new SessionApiError("unauthenticated", "Unauthenticated");
            }
            try {
              const result = await sessionOps(principal)[name](...args);
              record?.({ kind: "grpc", method, request: toRequest(...args), response: toResponse(result) });
              return result;
            } catch (error) {
              record?.({ kind: "grpc", method, request: toRequest(...args), error: { code: error.code } });
              throw error;
            }
          };
          const sessionsApi = Object.fromEntries(
            ["getCurrentUser", "createSession", "getSession", "listSessions", "renameSession", "deleteSession"].map((n) => [n, call(n)]),
          );
          return { a2a, sessions: sessionsApi };
        },
      };
    },
  };
}
