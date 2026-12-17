// Runs the real grpcurl against a stub gRPC server on 127.0.0.1 started by the
// test itself. No cluster, no kagent: it only proves that the pinned grpcurl
// flags deliver the bearer as an Authorization header without putting it in
// argv. Skipped when no grpcurl binary is given:
//   KAGENT_TEST_GRPCURL=/path/to/grpcurl node --test 'integration/kagent/test/*.test.mjs'
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import http2 from "node:http2";
import { tmpdir } from "node:os";
import path from "node:path";
import { randomBytes } from "node:crypto";
import { execFileSync, spawn } from "node:child_process";

import { GrpcurlSessionsApi, defaultExec } from "../bench/lib/sessions-api.mjs";

const bin = process.env.KAGENT_TEST_GRPCURL;
const skip = !bin || process.platform !== "linux" ? "set KAGENT_TEST_GRPCURL to a grpcurl binary (Linux)" : false;
// Random per run so no unrelated process can already hold this text in its argv.
const TOKEN = `eyJhbGciOiJub25lIn0.${randomBytes(12).toString("hex")}.sig`;

const PROTO = `syntax = "proto3";
package kagent.api.v1;
message ListSessionsRequest { bool all_creators = 1; }
message ListSessionsResponse {}
service SessionService { rpc ListSessions(ListSessionsRequest) returns (ListSessionsResponse); }
`;

function cmdlinesContaining(needle) {
  const hits = [];
  for (const pid of readdirSync("/proc").filter((n) => /^\d+$/.test(n))) {
    try {
      if (readFileSync(`/proc/${pid}/cmdline`, "latin1").includes(needle)) hits.push(pid);
    } catch {
      /* process gone */
    }
  }
  return hits;
}

test("argv scan control: the scan does see a token placed in a process argument", { skip }, async () => {
  const marker = `marker-${randomBytes(8).toString("hex")}`;
  const child = spawn(process.execPath, ["-e", "setTimeout(() => {}, 5000)", marker], { stdio: "ignore" });
  try {
    assert.equal(cmdlinesContaining(marker).length, 1);
  } finally {
    child.kill();
  }
});

test("real grpcurl: -expand-headers delivers the bearer as a header, never in argv", { skip }, async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "kagent-grpcurl-"));
  const seen = [];
  const server = http2.createServer();
  server.on("stream", (stream, headers) => {
    seen.push({ authorization: headers.authorization, argvHits: cmdlinesContaining(TOKEN) });
    stream.respond({ ":status": 200, "content-type": "application/grpc" }, { waitForTrailers: true });
    stream.on("wantTrailers", () => stream.sendTrailers({ "grpc-status": "0" }));
    stream.end(Buffer.alloc(5));
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  try {
    writeFileSync(path.join(dir, "s.proto"), PROTO);
    execFileSync(bin, ["-import-path", dir, "-proto", "s.proto", "-protoset-out", path.join(dir, "s.protoset"), "describe", "kagent.api.v1.SessionService"], { stdio: "ignore" });
    const api = new GrpcurlSessionsApi({
      endpoint: `http://127.0.0.1:${server.address().port}`,
      protoset: path.join(dir, "s.protoset"),
      token: TOKEN,
      exec: (args, options) => defaultExec(args, { ...options, bin }),
    });
    assert.deepEqual(await api.listSessions(), []);
    assert.equal(seen.length, 1);
    assert.equal(seen[0].authorization, `Bearer ${TOKEN}`);
    assert.deepEqual(seen[0].argvHits, [], seen[0].argvHits.map((p) => readFileSync(`/proc/${p}/cmdline`, "latin1").replaceAll("\0", " ").slice(0, 300)).join("|"));
  } finally {
    await new Promise((resolve) => server.close(resolve));
    rmSync(dir, { recursive: true, force: true });
  }
});
