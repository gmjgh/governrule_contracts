// Stamps a devnet block with two fake calendars and checks the proof with the reference OpenTimestamps library.
// Skipped without DEVNET_RPC; the reference check is skipped when python3 cannot import opentimestamps.
import { createServer, type Server } from "node:http";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { anchorOnce, listAnchors } from "../src/anchor.js";
import { stamp, varbytes, sha256 } from "../src/ots.js";

const PENDING_TAG = Buffer.from("83dfe30d2ef90c8e", "hex");

/** A calendar that answers like the real ones: a pending attestation for the message it received. */
function fakeCalendar(uri: string, received: Buffer[]) {
  return createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (c) => chunks.push(c));
    req.on("end", () => {
      if (req.method !== "POST" || req.url !== "/digest") {
        res.writeHead(404).end();
        return;
      }
      received.push(Buffer.concat(chunks));
      const attestation = Buffer.concat([Buffer.from([0x00]), PENDING_TAG, varbytes(varbytes(Buffer.from(uri)))]);
      res.writeHead(200, { "content-type": "application/octet-stream" }).end(attestation);
    });
  });
}

const listen = (s: Server) => new Promise<string>((r) => s.listen(0, "127.0.0.1", () => r(`http://127.0.0.1:${(s.address() as { port: number }).port}`)));

const hasReferenceLib = (() => {
  try {
    execFileSync("python3", ["-I", "-c", "import opentimestamps"], { stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
})();

const rpc = process.env.DEVNET_RPC;

describe("OpenTimestamps anchoring", () => {
  const receivedA: Buffer[] = [];
  const receivedB: Buffer[] = [];
  const a = fakeCalendar("https://calendar-a.example", receivedA);
  const b = fakeCalendar("https://calendar-b.example", receivedB);
  let urlA = "";
  let urlB = "";
  beforeAll(async () => {
    urlA = await listen(a);
    urlB = await listen(b);
  });
  afterAll(() => {
    a.close();
    b.close();
  });

  it("keeps working when one calendar is down", async () => {
    const digest = sha256(Buffer.from("x"));
    const { results } = await stamp(digest, [urlA, "http://127.0.0.1:1"]);
    expect(results.filter((r) => r.timestamp)).toHaveLength(1);
    await expect(stamp(digest, ["http://127.0.0.1:1"])).rejects.toThrow(/no calendar/);
  });

  (rpc ? it : it.skip)("anchors the latest devnet block in a standard .ots proof", async () => {
    receivedA.length = 0;
    receivedB.length = 0;
    const outDir = mkdtempSync(join(tmpdir(), "anchors-"));
    const r = await anchorOnce({ rpcUrl: rpc!, outDir, calendars: [urlA, urlB] });
    expect(r.calendars.every((c) => c.ok)).toBe(true);
    expect(readFileSync(r.statementFile, "utf8")).toContain(`hash: ${r.blockHash}`);
    expect(listAnchors(outDir)[0]?.blockNumber).toBe(r.blockNumber);
    // Each calendar saw only a salted hash, never the digest itself.
    expect(receivedA[0]).toHaveLength(32);
    expect(receivedA[0]!.toString("hex")).not.toBe(r.digest.slice(2));

    if (!hasReferenceLib) return;
    const script = new URL("../scripts/check_ots.py", import.meta.url).pathname;
    const check = JSON.parse(execFileSync("python3", ["-I", script, r.statementFile, r.proofFile], { encoding: "utf8" }));
    expect(check.digest_matches).toBe(true);
    const uris = check.attestations.map((x: { uri: string }) => x.uri).sort();
    expect(uris).toEqual(["https://calendar-a.example", "https://calendar-b.example"]);
    // The message each pending attestation commits to is exactly what that calendar received.
    const byUri = Object.fromEntries(check.attestations.map((x: { uri: string; message: string }) => [x.uri, x.message]));
    expect(byUri["https://calendar-a.example"]).toBe(receivedA[0]!.toString("hex"));
    expect(byUri["https://calendar-b.example"]).toBe(receivedB[0]!.toString("hex"));
  });
});
