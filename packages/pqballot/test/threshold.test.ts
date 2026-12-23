import { describe, expect, it } from "vitest";
import {
  assignSets,
  castBallot,
  combineThresholdBundles,
  dealThresholdShare,
  decryptResult,
  encryptedSum,
  hybridSchemes,
  schemes,
  thresholdPartialDecrypt,
  thresholdSets,
  type BallotScheme,
} from "../src/index.js";

function election(scheme: BallotScheme, m: number, k: number, present: number[]) {
  const setup = scheme.newSetup();
  const keys = Array.from({ length: m }, () => scheme.keygenShare(setup, 3));
  const pk = scheme.combinePublicShares(keys.map((x) => x.public));
  // every trustee deals its share; trustee j collects the j-th bundle of each dealer
  const dealt = keys.map((x) => dealThresholdShare(scheme.id, x.secret, m, k));
  const shares = Array.from({ length: m }, (_, j) => combineThresholdBundles(scheme.id, j, dealt.map((d) => d[j])));
  const ballots = [
    { ballot: castBallot(scheme, pk, 3, 0), weight: 250_000n },
    { ballot: castBallot(scheme, pk, 3, 2), weight: 100_000n },
    { ballot: castBallot(scheme, pk, 3, 2), weight: 75_000n },
  ];
  const sum = encryptedSum(scheme.id, ballots);
  const partials = [...assignSets(m, k, present)].map(([mask, who]) => thresholdPartialDecrypt(scheme.id, shares[who], mask, sum));
  return decryptResult(scheme.id, sum, partials, 425_000n);
}

describe("k-of-m trustees", () => {
  it("lists the sets of m - k + 1 trustees", () => {
    expect(thresholdSets(3, 2)).toEqual([0b011, 0b101, 0b110]);
    expect(thresholdSets(5, 3).length).toBe(10);
    expect(thresholdSets(3, 3)).toEqual([0b001, 0b010, 0b100]); // n-of-n: each trustee alone
    expect(() => thresholdSets(4, 5)).toThrow();
  });

  for (const scheme of [schemes.dev, hybridSchemes.dev]) {
    it(`${scheme.id}: 2 of 3 trustees decrypt, whichever two are present`, () => {
      for (const present of [[0, 1], [0, 2], [1, 2], [0, 1, 2]]) {
        const r = election(scheme, 3, 2, present);
        expect(r.ok).toBe(true);
        expect(r.totals).toEqual([250_000n, 0n, 175_000n]);
      }
    });
  }

  it("3 of 5 with the Goldilocks parameters that carry proofs", () => {
    const r = election(schemes.n4096goldilocks, 5, 3, [1, 3, 4]);
    expect(r.ok).toBe(true);
    expect(r.totals).toEqual([250_000n, 0n, 175_000n]);
  }, 120_000);

  it("one trustee too few cannot decrypt", () => {
    expect(() => assignSets(3, 2, [1])).toThrow(/fewer than 2/);
  });
});
