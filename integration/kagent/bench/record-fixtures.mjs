// Regenerates fixtures/ from the local reference model, then anonymizes them.
//   node integration/kagent/bench/record-fixtures.mjs --write
// Fixtures recorded this way have provenance "synthetic-local-model": they
// exercise the contract parsers and document the wire shapes read from
// a2a-go v2.7.0 and the kagent v1.0.2 protos. They are NOT captures of a
// real kagent. A live run produces raw exchanges (run.mjs --capture) that
// `anonymize-capture.mjs` turns into provenance "live-capture-anonymized".
import { writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import path from "node:path";

import { anonymize } from "./lib/anonymize.mjs";
import { startFakeKagent } from "./lib/fake-kagent.mjs";
import { runScenario } from "./lib/scenario.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fixtureDir = path.join(here, "..", "fixtures");

const FILES = {
  "a2a-send-streaming.json": {
    description: "A opens a streaming send on its session; the client drops after the first event.",
    pick: (entries) => {
      const picked = entries.filter((e) => e.step === "a.stream_event" && e.method === "SendStreamingMessage");
      for (const e of picked) e.events = e.events.slice(0, 1);
      return picked;
    },
  },
  "a2a-resume-subscribe.json": {
    description: "After the drop: stored task read, resubscribe to the quiescent task, new turn in the same context.",
    pick: (entries) => {
      const picked = entries.filter((e) => e.step === "a.resume_after_disconnect");
      const lastGet = picked.map((e) => e.method).lastIndexOf("GetTask");
      return picked.filter((e, i) => e.method !== "GetTask" || i === lastGet);
    },
  },
  "a2a-hitl-approval.json": {
    description: "Tool approval pause (input-required with the HITL extension) and the owner's decision.",
    pick: (entries) => entries.filter((e) => ["a.approval_pending", "a.approval_resolved"].includes(e.step)),
  },
  "a2a-cancel.json": {
    description: "Long-running task started, then cancelled by its owner.",
    pick: (entries) => entries.filter((e) => ["a.slow_task_started", "a.cancel"].includes(e.step)),
  },
  "grpc-sessions.json": {
    description: "SessionService and current-user calls by the owner (claims are the only identity surface).",
    pick: (entries) =>
      entries.filter((e) => e.kind === "grpc" && ["identity.per_user", "a.create_session", "a.list_own", "a.delete_own"].includes(e.step) && !e.error),
  },
  "cross-user-denied.json": {
    description: "B's attempts on A's session and tasks. Error codes and text are placeholders of the local model; the real ones must be captured live.",
    pick: (entries) => entries.filter((e) => e.step?.startsWith("b.")),
  },
};

export async function collectFixtures() {
  const fake = await startFakeKagent({});
  const entries = [];
  let step = "";
  try {
    const target = fake.target({ onExchange: (entry) => entries.push({ step, ...JSON.parse(JSON.stringify(entry)) }) });
    await runScenario({ target, onStep: (id) => (step = id) });
  } finally {
    await fake.close();
  }
  const out = {};
  for (const [file, spec] of Object.entries(FILES)) {
    out[file] = anonymize({
      fixtureVersion: 1,
      provenance: "synthetic-local-model",
      description: spec.description,
      sources: [
        "kagent v1.0.2 docs/architecture/a2a-transports.md, human-in-the-loop.md",
        "a2a-go v2.7.0 a2a/core.go (wire names)",
      ],
      exchanges: spec.pick(entries).map(({ step: s, ...rest }) => ({ step: s, ...rest })),
    });
  }
  return out;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const fixtures = await collectFixtures();
  if (process.argv.includes("--write")) {
    for (const [file, data] of Object.entries(fixtures)) {
      writeFileSync(path.join(fixtureDir, file), `${JSON.stringify(data, null, 2)}\n`);
    }
    console.log(`wrote ${Object.keys(fixtures).length} fixtures`);
  } else {
    console.log(JSON.stringify(Object.keys(fixtures)));
  }
}
