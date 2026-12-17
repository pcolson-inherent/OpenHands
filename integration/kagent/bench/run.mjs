// A/B bench entry point.
//   node integration/kagent/bench/run.mjs --target local-model [--mode M] [--authorizer P] [--out file]
//   node integration/kagent/bench/run.mjs --target live [--out file] [--capture dir]
// Exit codes: 0 gate passed (possibly with obligations), 2 gate BLOCKED, 3 refusal or usage error.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { startFakeKagent } from "./lib/fake-kagent.mjs";
import { GuardError } from "./lib/guard.mjs";
import { buildLiveTarget } from "./lib/live-target.mjs";
import { runScenario } from "./lib/scenario.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const OPTIONS = new Set(["--target", "--mode", "--authorizer", "--out", "--capture"]);

function parse(argv) {
  const opts = {};
  for (let i = 0; i < argv.length; i += 2) {
    if (!OPTIONS.has(argv[i]) || argv[i + 1] === undefined) throw new Error(`unknown or incomplete option ${argv[i]}`);
    opts[argv[i].slice(2)] = argv[i + 1];
  }
  return opts;
}

export async function main(argv, env, io = { stdout: console.log, stderr: console.error }) {
  let opts;
  try {
    opts = parse(argv);
    if (!["local-model", "live"].includes(opts.target)) throw new Error("--target must be local-model or live");
  } catch (error) {
    io.stderr(`usage error: ${error.message}`);
    return 3;
  }

  const exchanges = [];
  const onExchange = opts.capture ? (entry) => exchanges.push(entry) : undefined;
  let fake;
  let target;
  try {
    if (opts.target === "live") {
      target = buildLiveTarget(env, { onExchange });
    } else {
      fake = await startFakeKagent({ mode: opts.mode, authorizer: opts.authorizer });
      target = fake.target({ onExchange });
    }
  } catch (error) {
    io.stderr(error instanceof GuardError ? `refused (${error.code}): ${error.message}` : `error: ${error.message}`);
    return 3;
  }

  try {
    const lock = JSON.parse(readFileSync(path.join(here, "..", "versions.lock.json"), "utf8"));
    const pins = Object.fromEntries(lock.components.map((c) => [c.name, c.version]));
    const report = { ...(await runScenario({ target })), pins };
    for (const c of report.checks) io.stdout(`[${c.status}] ${c.id}${c.status === "pass" ? "" : `: ${c.detail}`}`);
    io.stdout(`evidence: ${report.evidenceClass}`);
    io.stdout(`gate: ${report.verdict.gate}`);
    if (report.verdict.blockers.length) io.stdout(`blockers: ${report.verdict.blockers.join(", ")}`);
    for (const o of report.verdict.obligations) io.stdout(`obligation: ${o}`);
    if (opts.out) writeFileSync(opts.out, `${JSON.stringify(report, null, 2)}\n`);
    if (opts.capture) {
      mkdirSync(opts.capture, { recursive: true });
      // Raw capture: may contain message content. Anonymize before sharing (docs/runbook-live.md).
      writeFileSync(path.join(opts.capture, "raw-exchanges.json"), `${JSON.stringify(exchanges, null, 2)}\n`, { mode: 0o600 });
    }
    return report.verdict.gate === "BLOCKED" ? 2 : 0;
  } finally {
    await fake?.close();
  }
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2), process.env).then((code) => process.exit(code));
}
