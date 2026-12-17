// Turns a raw live capture (run.mjs --capture) into a committable fixture.
//   node integration/kagent/bench/anonymize-capture.mjs <raw-exchanges.json> <out.json>
// The output is scanned for residual sensitive values and the command fails
// (writing nothing) if any remain. Review the result by eye before committing.
import { readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

import { anonymize, findResidualSensitive } from "./lib/anonymize.mjs";

export function anonymizeCapture(raw) {
  const fixture = anonymize({
    fixtureVersion: 1,
    provenance: "live-capture-anonymized",
    description: "Anonymized capture of a live run (see docs/runbook-live.md).",
    exchanges: raw,
  });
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
    writeFileSync(output, `${JSON.stringify(anonymizeCapture(JSON.parse(readFileSync(input, "utf8"))), null, 2)}\n`);
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
}
