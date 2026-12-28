// The TypeScript judge and the chain's judge (crates/pqballot-stark, complaint.rs) agree on the committed vectors.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { judgeDealing, schemes, hex } from "../src/index.js";

const dir = new URL("../../../crates/pqballot-stark/testdata/complaint/", import.meta.url);

function parse(b: Uint8Array) {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  let off = 0;
  const take = (n: number) => b.subarray(off, (off += n));
  const chainId = v.getBigUint64(0);
  off = 8;
  const contract = hex(take(20));
  const election = take(32).reduce((x, y) => (x << 8n) | BigInt(y), 0n);
  const [m, k, dealer, recipient] = take(4);
  const channelSeed = take(64);
  const encapsulationKey = take(1184);
  const sealedLen = v.getUint32(off);
  off += 4;
  const sealedBundle = take(sealedLen);
  const count = take(1)[0];
  const publicShares = new Map<number, Uint8Array>();
  for (let i = 0; i < count; i++) {
    const mask = v.getUint32(off);
    const len = v.getUint32(off + 4);
    off += 8;
    publicShares.set(mask, take(len));
  }
  expect(off).toBe(b.length);
  return { schemeId: schemes.devGoldilocks.id, m, k, context: { chainId, contract, electionId: election, dealer, recipient }, encapsulationKey, channelSeed, sealedBundle, publicShares };
}

describe("dealer complaint vectors", () => {
  for (const [name, faulty] of [["honest", "complainer"], ["bad-share", "dealer"]] as const) {
    it(`${name}: both judges name the ${faulty}`, () => {
      const input = new Uint8Array(readFileSync(new URL(`${name}.bin`, dir)));
      expect(readFileSync(new URL(`${name}.txt`, dir), "utf8")).toBe(faulty === "dealer" ? "1" : "2");
      expect(judgeDealing(parse(input)).faulty).toBe(faulty);
    });
  }
});
