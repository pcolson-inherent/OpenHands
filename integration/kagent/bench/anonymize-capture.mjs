// Turns a raw live capture (run.mjs --capture) into a committable fixture.
//   node integration/kagent/bench/anonymize-capture.mjs <raw-exchanges.json> <out.json>
// The output is scanned for residual sensitive values and the command fails
// (writing nothing) if any remain. Review the result by eye before committing.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { findResidualSensitive } from "./lib/anonymize.mjs";

export function anonymizeCapture(raw) {
  // Project only bounded protocol metadata. Free text and arbitrary JSON keys
  // can contain opaque credentials, personal claims or private message content.
  const methods = new Set([
    "SystemService/GetCurrentUser", "SessionService/CreateSession", "SessionService/GetSession",
    "SessionService/ListSessions", "SessionService/UpdateSessionName", "SessionService/DeleteSession",
    "SendMessage", "SendStreamingMessage", "GetTask", "SubscribeToTask", "CancelTask",
  ]);
  const fixture = {
    fixtureVersion: 1,
    provenance: "live-capture-anonymized",
    description: "Protocol metadata only. Payloads and claims omitted.",
    exchanges: raw.map(({ actor, kind, method, status, events, error }) => {
      const entry = {};
      if (["A", "B", "anonymous", "garbage"].includes(actor)) entry.actor = actor;
      if (["grpc", "a2a"].includes(kind)) entry.kind = kind;
      if (methods.has(method)) entry.method = method;
      if (Number.isInteger(status) && status >= 100 && status <= 599) entry.status = status;
      if (Array.isArray(events)) entry.eventCount = events.length;
      if (["permission_denied", "not_found", "unauthenticated", "other"].includes(error?.code)) entry.code = error.code;
      return entry;
    }),
  };
  const findings = findResidualSensitive(fixture);
  if (findings.length) throw new Error(`residual sensitive values:\n${findings.join("\n")}`);
  return fixture;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const [input, output] = process.argv.slice(2);
  if (!input || !output) {
    console.error("usage: anonymize-capture.mjs <raw-exchanges.json> <out.json>");
    process.exit(3);
  }
  try {
    writeFileSync(output, `${JSON.stringify(anonymizeCapture(JSON.parse(readFileSync(input, "utf8"))), null, 2)}\n`, { flag: "wx", mode: 0o600 });
  } catch (error) {
    console.error("Capture processing failed. Check input format and output path.");
    process.exit(1);
  }
}
