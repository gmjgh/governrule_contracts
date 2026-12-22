// Validity proofs: made and checked through the WebAssembly proof module.
import { beforeAll, describe, expect, it } from "vitest";
import {
  castBallot,
  castProvenBallot,
  decryptResult,
  encryptedSum,
  initStark,
  initWasm,
  disableWasm,
  schemes,
  supportsProofs,
  verifyBallotProof,
} from "../src/index.js";

const VOTER = "0x" + "ab".repeat(20);
const OTHER = "0x" + "cd".repeat(20);

describe("ballot validity proofs", () => {
  beforeAll(async () => {
    await initStark();
    await initWasm();
  });

  it("only Goldilocks schemes take proofs", () => {
    expect(supportsProofs(schemes.devGoldilocks)).toBe(true);
    expect(supportsProofs(schemes.n4096goldilocks)).toBe(true);
    expect(supportsProofs(schemes.n4096)).toBe(false);
  });

  it("a proven ballot verifies, is bound to its voter and election, and counts like any other", () => {
    const s = schemes.devGoldilocks;
    const setup = s.newSetup();
    const key = s.keygenShare(setup, 3);
    const { ballot, proof } = castProvenBallot(s.id, key.public, 1, 7n, VOTER);
    expect(verifyBallotProof(key.public, ballot, proof, 7n, VOTER)).toBeNull();
    expect(verifyBallotProof(key.public, ballot, proof, 8n, VOTER)).toMatch(/invalid proof/);
    expect(verifyBallotProof(key.public, ballot, proof, 7n, OTHER)).toMatch(/invalid proof/);
    const unproven = castBallot(s, key.public, 3, 1);
    expect(verifyBallotProof(key.public, unproven, proof, 7n, VOTER)).toMatch(/invalid proof/);
    const garbage = proof.slice();
    garbage[garbage.length >> 1] ^= 0xff;
    expect(verifyBallotProof(key.public, ballot, garbage, 7n, VOTER)).not.toBeNull();

    const sum = encryptedSum(s.id, [{ ballot, weight: 2500n }]);
    const r = decryptResult(s.id, sum, [s.partialDecrypt(key.secret, sum)], 2500n);
    expect(r.totals).toEqual([0n, 2500n, 0n]);
  });

  it("proves an n = 4096 ballot in WebAssembly", () => {
    const s = schemes.n4096goldilocks;
    const key = s.keygenShare(s.newSetup(), 4);
    const t0 = performance.now();
    const { ballot, proof } = castProvenBallot(s.id, key.public, 2, 1n, VOTER);
    const proveMs = performance.now() - t0;
    const t1 = performance.now();
    expect(verifyBallotProof(key.public, ballot, proof, 1n, VOTER)).toBeNull();
    const verifyMs = performance.now() - t1;
    console.log(`n4096 proof in WebAssembly: prove ${(proveMs / 1000).toFixed(1)} s, verify ${(verifyMs / 1000).toFixed(2)} s, proof ${(proof.length / 1024).toFixed(0)} KiB, ballot ${(ballot.length / 1024).toFixed(0)} KiB`);
    disableWasm();
  }, 300_000);
});
