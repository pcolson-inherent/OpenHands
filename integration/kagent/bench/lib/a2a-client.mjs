// A2A v1 JSON-RPC over HTTP client for kagent's public gateway:
//   POST /agents/{namespace}/{name}   (SendMessage, SendStreamingMessage,
//                                      GetTask, CancelTask, SubscribeToTask)
//   GET  /agents/{namespace}/{name}/.well-known/agent-card.json
// Wire names (ROLE_*, TASK_STATE_*, StreamResponse oneof) follow
// a2a-go v2.7.0 a2a/core.go, the SDK pinned by kagent v1.0.2.
import { randomUUID } from "node:crypto";

import { parseSse } from "./sse.mjs";

export const A2A_VERSION = "1.0";
export const HITL_EXTENSION = "https://kagent.dev/extensions/hitl/v1";

export class A2AError extends Error {
  constructor(kind, message, { status, rpcCode, body } = {}) {
    super(message);
    this.name = "A2AError";
    this.kind = kind; // unauthenticated | denied | not_found | rpc_error | http_error
    this.status = status;
    this.rpcCode = rpcCode;
    this.body = body ?? "";
  }
}

const TERMINAL = new Set([
  "TASK_STATE_COMPLETED",
  "TASK_STATE_CANCELED",
  "TASK_STATE_FAILED",
  "TASK_STATE_REJECTED",
]);
export const isTerminal = (state) => TERMINAL.has(state);

// Identifies which of the three identifiers a StreamResponse carries.
export function taskInfo(response) {
  const part = response?.task ?? response?.statusUpdate ?? response?.artifactUpdate ?? response?.message;
  if (!part) return {};
  const state = (response.task ?? response.statusUpdate)?.status?.state;
  return {
    taskId: part.id && response.task ? part.id : part.taskId,
    contextId: part.contextId,
    messageId: response.message?.messageId,
    state,
  };
}

export function textMessage({ text, contextId, taskId, messageId = randomUUID(), metadata, extensions }) {
  return {
    messageId,
    role: "ROLE_USER",
    parts: [{ text }],
    ...(contextId ? { contextId } : {}),
    ...(taskId ? { taskId } : {}),
    ...(metadata ? { metadata } : {}),
    ...(extensions ? { extensions } : {}),
  };
}

export class A2AClient {
  constructor({ baseUrl, agent, token, headers = {}, fetchImpl = fetch, onExchange }) {
    Object.assign(this, { baseUrl: baseUrl.replace(/\/$/, ""), agent, token, headers, fetchImpl, onExchange });
    this.path = `/agents/${agent.namespace}/${agent.name}`;
  }

  #headers(extra = {}) {
    return {
      "content-type": "application/json",
      "a2a-version": A2A_VERSION,
      ...(this.token ? { authorization: `Bearer ${this.token}` } : {}),
      ...this.headers,
      ...extra,
    };
  }

  async agentCard() {
    const res = await this.fetchImpl(`${this.baseUrl}${this.path}/.well-known/agent-card.json`, {
      signal: AbortSignal.timeout(15000), redirect: "error", headers: this.#headers(),
    });
    await this.#throwIfHttpError(res);
    return res.json();
  }

  sendMessage(message, { extensions } = {}) {
    return this.#unary("SendMessage", { message }, extensions);
  }

  getTask(id) {
    return this.#unary("GetTask", { id });
  }

  cancelTask(id) {
    return this.#unary("CancelTask", { id });
  }

  sendStreamingMessage(message, { signal, extensions } = {}) {
    return this.#stream("SendStreamingMessage", { message }, { signal, extensions });
  }

  subscribeToTask(id, { signal } = {}) {
    return this.#stream("SubscribeToTask", { id }, { signal });
  }

  async #throwIfHttpError(res) {
    if (res.ok) return;
    const body = await res.text();
    const kind =
      res.status === 401 ? "unauthenticated" : res.status === 403 ? "denied" : res.status === 404 ? "not_found" : "http_error";
    throw new A2AError(kind, `HTTP ${res.status}`, { status: res.status, body });
  }

  #request(method, params, extensions) {
    const body = { jsonrpc: "2.0", id: randomUUID(), method, params };
    const extra = extensions?.length ? { "a2a-extensions": extensions.join(",") } : {};
    return { body, init: { signal: AbortSignal.timeout(15000), redirect: "error", method: "POST", headers: this.#headers(extra), body: JSON.stringify(body) } };
  }

  #rpcError(payload, status, requestId) {
    // a2a-go v2.7.0 maps ErrTaskNotFound to -32001 and ErrUnauthorized to -31403.
    const correlated = status === 200 && payload.jsonrpc === "2.0" && payload.id === requestId &&
      !("result" in payload) && typeof payload.error.message === "string";
    let kind = "rpc_error";
    if (correlated && payload.error.code === -32001) kind = "not_found";
    if (correlated && payload.error.code === -31403) kind = "denied";
    return new A2AError(kind, payload.error.message ?? "rpc error", {
      status,
      rpcCode: payload.error.code,
      body: JSON.stringify(payload.error),
    });
  }

  async #unary(method, params, extensions) {
    const { body, init } = this.#request(method, params, extensions);
    const res = await this.fetchImpl(`${this.baseUrl}${this.path}`, init);
    try {
      await this.#throwIfHttpError(res);
    } catch (error) {
      this.onExchange?.({ kind: "a2a", method, request: body, status: res.status });
      throw error;
    }
    const payload = await res.json();
    this.onExchange?.({ kind: "a2a", method, request: body, status: res.status, response: payload });
    if (payload.error) throw this.#rpcError(payload, res.status, body.id);
    return payload.result;
  }

  async *#stream(method, params, { signal, extensions }) {
    const { body, init } = this.#request(method, params, extensions);
    const res = await this.fetchImpl(`${this.baseUrl}${this.path}`, {
      ...init,
      headers: { ...init.headers, accept: "text/event-stream" },
      signal: signal ? AbortSignal.any([signal, init.signal]) : init.signal,
    });
    const exchange = { kind: "a2a", method, request: body, status: res.status, events: [] };
    try {
      await this.#throwIfHttpError(res);
      // A refusal before streaming starts may come back as one plain JSON-RPC response.
      if ((res.headers.get("content-type") ?? "").includes("application/json")) {
        const payload = await res.json();
        exchange.events.push(payload);
        if (payload.error) throw this.#rpcError(payload, res.status, body.id);
        yield payload.result;
        return;
      }
      for await (const event of parseSse(res.body)) {
        const payload = JSON.parse(event.data);
        exchange.events.push(payload);
        if (payload.error) throw this.#rpcError(payload, res.status, body.id);
        yield payload.result;
      }
    } finally {
      this.onExchange?.(exchange);
    }
  }
}

export async function collectUntilTerminal(iterable, { max = 50 } = {}) {
  const events = [];
  for await (const event of iterable) {
    events.push(event);
    if (isTerminal(taskInfo(event).state) || events.length >= max) break;
  }
  return events;
}
