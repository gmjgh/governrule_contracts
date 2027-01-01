// Anonymous weighted ballots: registration leaves, class trees, proofs and the tally with the turnout slot.
import { beforeAll, describe, expect, it } from "vitest";
import {
  anonymousLeaf,
  anonymousNullifier,
  anonymousSeedFromSignature,
  castAnonymousBallot,
  castBallot,
  classRoot,
  decryptAnonymousResult,
  encryptedSum,
  initStark,
  initWasm,
  schemes,
  verifyAnonymousBallotProof,
  type AnonymousStatement,
} from "../src/index.js";

const seed = (i: number) => anonymousSeedFromSignature(new Uint8Array(65).fill(i), 9n);

describe("anonymous weighted ballots", () => {
  beforeAll(async () => {
    await initStark();
    await initWasm();
  });

  it("derives leaves and nullifiers from the voter's seed", () => {
    expect(anonymousLeaf(seed(1))).toMatch(/^0x[0-9a-f]{64}$/);
    expect(anonymousLeaf(seed(1))).toBe(anonymousLeaf(seed(1)));
    expect(anonymousLeaf(seed(1))).not.toBe(anonymousLeaf(seed(2)));
    expect(anonymousNullifier(seed(1), 9n)).not.toBe(anonymousNullifier(seed(1), 10n));
    expect(anonymousNullifier(seed(1), 9n)).not.toBe(anonymousLeaf(seed(1)));
    expect(anonymousSeedFromSignature("0x" + "11".repeat(65), 1n)).not.toEqual(anonymousSeedFromSignature("0x" + "11".repeat(65), 2n));
  });

  it("proves ballots that hide the class, and tallies weights with the turnout", () => {
    const s = schemes.devGoldilocks;
    const key = s.keygenShare(s.newSetup(), 3); // two candidates and the turnout slot
    const classes = [[1, 2], [3, 4, 5]];
    const leaves = classes.map((c) => c.map((i) => anonymousLeaf(seed(i))));
    const statement: AnonymousStatement = { roots: leaves.map((l) => classRoot(l)), points: [400_000n, 50_000n], candidates: 2, seq: 0 };

    const a = castAnonymousBallot(s.id, key.public, 0, 9n, seed(2), 0, leaves[0], statement);
    const b = castAnonymousBallot(s.id, key.public, 1, 9n, seed(4), 1, leaves[1], statement);
    const c = castAnonymousBallot(s.id, key.public, null, 9n, seed(5), 1, leaves[1], statement);
    for (const x of [a, b, c]) expect(verifyAnonymousBallotProof(key.public, x.ballot, x.proof, 9n, x.nullifier, statement)).toBeNull();
    expect(a.nullifier).toBe(anonymousNullifier(seed(2), 9n));
    expect(verifyAnonymousBallotProof(key.public, a.ballot, a.proof, 10n, a.nullifier, statement)).toMatch(/invalid proof/);
    expect(verifyAnonymousBallotProof(key.public, a.ballot, a.proof, 9n, b.nullifier, statement)).toMatch(/invalid proof/);
    expect(verifyAnonymousBallotProof(key.public, a.ballot, a.proof, 9n, a.nullifier, { ...statement, points: [400_000n, 400_000n] })).toMatch(/invalid proof/);
    const unproven = castBallot(s, key.public, 3, 1);
    expect(verifyAnonymousBallotProof(key.public, unproven, a.proof, 9n, a.nullifier, statement)).toMatch(/invalid proof/);
    expect(() => castAnonymousBallot(s.id, key.public, 0, 9n, seed(9), 0, leaves[0], statement)).toThrow(/not registered/);
    // proved as the nullifier's first ballot: no longer valid once the chain holds one (no replay over a re-vote)
    expect(verifyAnonymousBallotProof(key.public, a.ballot, a.proof, 9n, a.nullifier, { ...statement, seq: 1 })).toMatch(/invalid proof/);
    expect(verifyAnonymousBallotProof(key.public, a.ballot, a.proof, 9n, a.nullifier, { ...statement, candidates: 3 })).not.toBeNull();

    const sum = encryptedSum(s.id, [a, b, c].map((x) => ({ ballot: x.ballot, weight: 1n })));
    const r = decryptAnonymousResult(s.id, sum, [s.partialDecrypt(key.secret, sum)], 2n * 400_000n + 3n * 50_000n);
    expect(r.totals).toEqual([400_000n, 50_000n]);
    expect(r.turnout).toBe(500_000n);
    expect(r.blankPoints).toBe(50_000n);
    expect(r.ok).toBe(true);
    expect(decryptAnonymousResult(s.id, sum, [s.partialDecrypt(key.secret, sum)], 400_000n).ok).toBe(false);
  });

  it("proves an n = 4096 anonymous ballot in WebAssembly", () => {
    const s = schemes.n4096goldilocks;
    const key = s.keygenShare(s.newSetup(), 3);
    const leaves = Array.from({ length: 2000 }, (_, i) => anonymousLeaf(seed(i % 250 + 1).map((x, j) => (j === 0 ? x ^ (i >> 8) : x))));
    const statement: AnonymousStatement = { roots: [classRoot(leaves)], points: [400n], candidates: 2, seq: 0 };
    const voterSeed = seed(7).map((x, j) => (j === 0 ? x ^ 0 : x));
    const t0 = performance.now();
    const a = castAnonymousBallot(s.id, key.public, 1, 3n, voterSeed, 0, leaves, statement);
    const proveMs = performance.now() - t0;
    const t1 = performance.now();
    expect(verifyAnonymousBallotProof(key.public, a.ballot, a.proof, 3n, a.nullifier, statement)).toBeNull();
    console.log(`n4096 anonymous proof in WebAssembly: prove ${(proveMs / 1000).toFixed(1)} s, verify ${((performance.now() - t1) / 1000).toFixed(2)} s, proof ${(a.proof.length / 1024).toFixed(0)} KiB`);
  }, 120_000);
});
