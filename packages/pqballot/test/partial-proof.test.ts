// Proofs of correct partial decryption, for trustees who all decrypt and for k-of-m trustee sets.
import { beforeAll, describe, expect, it } from "vitest";
import {
  assignSets,
  castProvenBallot,
  combineThresholdBundles,
  dealSetKeys,
  decryptOnce,
  decryptResult,
  encryptedSum,
  initStark,
  initWasm,
  newTrusteeShare,
  proveDecryption,
  provePartialDecryption,
  schemes,
  thresholdPartialDecrypt,
  thresholdPublicKey,
  thresholdSetSecret,
  verifyPartialProof,
  hex,
  fromHex,
} from "../src/index.js";

const T0 = "0x" + "a0".repeat(20);
const T1 = "0x" + "a1".repeat(20);
const s = schemes.devGoldilocks;

describe("partial decryption proofs", () => {
  beforeAll(async () => {
    await initStark();
    await initWasm();
  });

  it("every trustee proves its partial; a moved partial or another key share fails", () => {
    const setup = s.newSetup();
    const records = [0, 1].map(() => newTrusteeShare(s.id, setup, 2, 9n));
    const pk = s.combinePublicShares(records.map((r) => fromHex(r.publicShare)));
    const ballots = [
      { ballot: castProvenBallot(s.id, pk, 0, 9n, T0).ballot, weight: 600n },
      { ballot: castProvenBallot(s.id, pk, 1, 9n, T1).ballot, weight: 400n },
    ];
    const sum = encryptedSum(s.id, ballots);
    const done = records.map((r) => decryptOnce(r, 9n, sum));
    const proofs = done.map((d, i) => proveDecryption(d.record, 9n, sum, [T0, T1][i]));
    for (let i = 0; i < 2; i++) {
      expect(verifyPartialProof(s.id, fromHex(records[i].publicShare), sum, done[i].partial, proofs[i], 9n, [T0, T1][i])).toBeNull();
    }
    expect(decryptResult(s.id, sum, done.map((d) => d.partial), 1000n).totals).toEqual([600n, 400n]);
    // the proof is for this trustee, this election and this key share only
    expect(verifyPartialProof(s.id, fromHex(records[0].publicShare), sum, done[0].partial, proofs[0], 9n, T1)).toMatch(/invalid proof/);
    expect(verifyPartialProof(s.id, fromHex(records[0].publicShare), sum, done[0].partial, proofs[0], 10n, T0)).toMatch(/invalid proof/);
    expect(verifyPartialProof(s.id, fromHex(records[1].publicShare), sum, done[0].partial, proofs[0], 9n, T0)).not.toBeNull();
    // a partial moved by one vote's worth in the second slot (it would turn 400 into 399)
    const moved = fromHex(hex(done[0].partial));
    let v = 0n;
    for (let b = 8; b < 16; b++) v = (v << 8n) | BigInt(moved[b]);
    v = (v + (0xffffffff00000001n >> 20n)) % 0xffffffff00000001n;
    for (let b = 15; b >= 8; b--) {
      moved[b] = Number(v & 0xffn);
      v >>= 8n;
    }
    expect(verifyPartialProof(s.id, fromHex(records[0].publicShare), sum, moved, proofs[0], 9n, T0)).toMatch(/invalid proof/);
    expect(() => provePartialDecryption(s.id, fromHex(records[0].secret), fromHex(records[0].publicShare), sum, moved, 9n, T0)).toThrow(/noise/);
  }, 180_000);

  it("k-of-m: the publisher of each set proves its partial against the set's public share", () => {
    const [m, k] = [3, 2];
    const setup = s.newSetup();
    const dealt = Array.from({ length: m }, (_, j) => dealSetKeys(s.id, setup, 2, m, k, j));
    const publicShares = new Map(dealt.flatMap((d) => [...d.publicShares]));
    const pk = thresholdPublicKey(s.id, m, k, publicShares);
    const shares = Array.from({ length: m }, (_, j) => combineThresholdBundles(s.id, j, dealt.map((d) => d.bundles[j]), publicShares));
    const sum = encryptedSum(s.id, [{ ballot: castProvenBallot(s.id, pk, 1, 3n, T0).ballot, weight: 1000n }]);
    const who = [T0, T1, "0x" + "a2".repeat(20)];
    const partials: Uint8Array[] = [];
    for (const [mask, j] of assignSets(m, k, [0, 2])) {
      const d = thresholdPartialDecrypt(s.id, shares[j], mask, sum);
      const proof = provePartialDecryption(s.id, thresholdSetSecret(shares[j], mask), publicShares.get(mask)!, sum, d, 3n, who[j], mask);
      expect(verifyPartialProof(s.id, publicShares.get(mask)!, sum, d, proof, 3n, who[j], mask)).toBeNull();
      expect(verifyPartialProof(s.id, publicShares.get(mask)!, sum, d, proof, 3n, who[j], mask ^ 0b111)).toMatch(/invalid proof/);
      partials.push(d);
    }
    expect(decryptResult(s.id, sum, partials, 1000n).totals).toEqual([0n, 1000n]);
  }, 180_000);
});
