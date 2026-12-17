// Builds the live target. Every guard rule runs first; no fetch and no
// subprocess is created before they pass. The target talks to kagent's own
// API listener only: never to Substrate, an Agent Server or a model provider.
import { A2AClient } from "./a2a-client.mjs";
import { GuardError, assertLiveAllowed } from "./guard.mjs";
import { GrpcurlSessionsApi } from "./sessions-api.mjs";

export function buildLiveTarget(env, { fetchImpl = fetch, exec, onExchange } = {}) {
  const tokenA = env.KAGENT_BENCH_TOKEN_A;
  const tokenB = env.KAGENT_BENCH_TOKEN_B;
  const { endpoint } = assertLiveAllowed(env, [tokenA, tokenB]);
  const [namespace, name, extra] = (env.KAGENT_BENCH_AGENT ?? "").split("/");
  if (!namespace || !name || extra !== undefined) {
    throw new GuardError("bad_agent", "KAGENT_BENCH_AGENT must be <namespace>/<name>");
  }
  if (!env.KAGENT_BENCH_PROTOSET) {
    throw new GuardError("missing_protoset", "KAGENT_BENCH_PROTOSET (buf build output of the pinned tag) is required");
  }
  const agent = { namespace, name };
  const tokens = { A: tokenA, B: tokenB, garbage: "not-a-jwt" };
  return {
    kind: "live",
    evidenceClass: "live",
    agent,
    clients(user, { headers = {} } = {}) {
      const token = tokens[user];
      const record = onExchange && ((entry) => onExchange({ actor: user, ...entry }));
      return {
        a2a: new A2AClient({ baseUrl: endpoint, agent, token, headers, fetchImpl, onExchange: record }),
        sessions: new GrpcurlSessionsApi({ endpoint, protoset: env.KAGENT_BENCH_PROTOSET, token, headers, exec, onExchange: record }),
      };
    },
  };
}
