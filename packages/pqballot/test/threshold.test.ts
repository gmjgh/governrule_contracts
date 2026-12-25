import { describe, expect, it } from "vitest";
import {
  assignSets,
  castBallot,
  BadDealerError,
  combineThresholdBundles,
  dealSetKeys,
  pack,
  thresholdPublicKey,
  unpack,
  decryptResult,
  disableWasm,
  initWasm,
  encryptedSum,
  hybridSchemes,
  schemes,
  thresholdPartialDecrypt,
  thresholdSets,
  type BallotScheme,
} from "../src/index.js";

function setup(scheme: BallotScheme, m: number, k: number, slots = 3) {
  const common = scheme.newSetup();
  // every trustee deals the key shares of the sets it is the lowest member of
  const dealt = Array.from({ length: m }, (_, j) => dealSetKeys(scheme.id, common, slots, m, k, j));
  const publicShares = new Map(dealt.flatMap((d) => [...d.publicShares]));
  const pk = thresholdPublicKey(scheme.id, m, k, publicShares);
  const shares = Array.from({ length: m }, (_, j) => combineThresholdBundles(scheme.id, j, dealt.map((d) => d.bundles[j]), publicShares));
  return { pk, publicShares, shares, dealt };
}

function election(scheme: BallotScheme, m: number, k: number, present: number[]) {
  const { pk, shares } = setup(scheme, m, k);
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

  it("3 of 5 with the Goldilocks parameters that carry proofs", async () => {
    await initWasm(); // key generation and the key checks at n = 4096 take minutes in plain TypeScript
    const r = election(schemes.n4096goldilocks, 5, 3, [1, 3, 4]);
    disableWasm();
    expect(r.ok).toBe(true);
    expect(r.totals).toEqual([250_000n, 0n, 175_000n]);
  }, 300_000);

  it("a trustee names the dealer of a key share that does not fit its public share", () => {
    const scheme = schemes.dev;
    const { publicShares, dealt } = setup(scheme, 3, 2);
    // trustee 0 deals sets 0b011 and 0b101; swap the key it sends trustee 1 for another one
    const [magic, mB, kB, dB, ...entries] = unpack(dealt[0].bundles[1]);
    const [maskB] = unpack(entries[0]);
    const other = scheme.keygenShare(scheme.newSetup(), 3).secret;
    const forged = pack([magic, mB, kB, dB, pack([maskB, other]), ...entries.slice(1)]);
    const bundles = [forged, dealt[1].bundles[1], dealt[2].bundles[1]];
    expect(() => combineThresholdBundles(scheme.id, 1, bundles, publicShares)).toThrow(BadDealerError);
    try {
      combineThresholdBundles(scheme.id, 1, bundles, publicShares);
    } catch (e) {
      expect((e as BadDealerError).dealer).toBe(0);
    }
  });

  it("one trustee too few cannot decrypt", () => {
    expect(() => assignSets(3, 2, [1])).toThrow(/fewer than 2/);
  });
});
