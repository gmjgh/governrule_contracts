import { describe, expect, it } from "vitest";
import {
  castBallot,
  decodeBallot,
  decryptResult,
  encryptedSum,
  getScheme,
  hybridSchemes,
  listSchemes,
  paramsHash,
  scaledWeight,
  schemes,
  type BallotScheme,
} from "../src/index.js";

function election(scheme: BallotScheme, trustees: number, candidates: number) {
  const setup = scheme.newSetup();
  const keys = Array.from({ length: trustees }, () => scheme.keygenShare(setup, candidates));
  const publicKey = scheme.combinePublicShares(keys.map((k) => k.public));
  return { keys, publicKey };
}

describe.each([
  ["single LWE", schemes.dev],
  ["hybrid of two LWE instances", hybridSchemes.dev],
])("%s", (_name, scheme) => {
  it("tallies weighted encrypted votes and decrypts only with every trustee", () => {
    const { keys, publicKey } = election(scheme, 3, 3);
    // 75 / 10 / 15 quotas: 3 academics, 2 staff, 5 students, eligible weight 10,000 basis points
    const voters = [
      ...[0, 0, 1].map((c) => ({ choice: c, weight: 2500n })),
      ...[1, null].map((c) => ({ choice: c, weight: 500n })),
      ...[2, 2, 2, 0, 1].map((c) => ({ choice: c, weight: 300n })),
    ];
    const counted = voters.map((v) => ({
      ballot: castBallot(scheme, publicKey, 3, v.choice),
      weight: scaledWeight(v.weight, 10_000n),
    }));
    const sum = encryptedSum(scheme.id, counted);
    const partials = keys.map((k) => scheme.partialDecrypt(k.secret, sum));
    const cast = counted.reduce((s, b) => s + b.weight, 0n);
    const result = decryptResult(scheme.id, sum, partials, cast);
    expect(result.ok).toBe(true);
    // candidate 0: 2 academics + 1 student; candidate 1: 1 academic + 1 staff + 1 student; candidate 2: 3 students
    expect(result.totals).toEqual([530_000n, 330_000n, 90_000n]);
    expect(result.blankWeight).toBe(50_000n);
    expect(result.noiseBits).toBeLessThan(result.budgetBits);

    // Two of three trustees are not enough: the result is noise.
    const partialResult = scheme.combine(sum, partials.slice(0, 2));
    expect(partialResult.values).not.toEqual(result.totals);
  });

  it("ballots look random and never repeat, even for the same choice", () => {
    const { publicKey } = election(scheme, 2, 2);
    const a = castBallot(scheme, publicKey, 2, 1);
    const b = castBallot(scheme, publicKey, 2, 1);
    expect(Buffer.from(a).equals(Buffer.from(b))).toBe(false);
    expect(decodeBallot(a).schemeId).toBe(scheme.id);
  });
});

describe("crypto agility", () => {
  it("every scheme has a stable id and parameter hash for the on-chain registry", () => {
    const listed = listSchemes();
    expect(listed.map((s) => s.id)).toContain("lwe-regev-v1:n4096-q100");
    expect(listed.map((s) => s.id)).toContain("hybrid(lwe-regev-v1:n4096-q100+lwe-regev-v1:n4096-goldilocks)");
    expect(paramsHash(schemes.n4096)).toBe(paramsHash(getScheme("lwe-regev-v1:n4096-q100")));
    expect(paramsHash(schemes.n4096)).not.toBe(paramsHash(schemes.n2048));
  });

  it("refuses a ballot made with another scheme than the election's", () => {
    const old = election(schemes.dev, 1, 2);
    const ballot = castBallot(schemes.dev, old.publicKey, 2, 0);
    expect(() => encryptedSum(hybridSchemes.dev.id, [{ ballot, weight: 1n }])).toThrow(/uses lwe-regev-v1:dev-n128/);
  });

  it("refuses totals that cannot fit the plaintext modulus", () => {
    const e = election(schemes.dev, 1, 2);
    const ballot = castBallot(schemes.dev, e.publicKey, 2, 0);
    expect(() => encryptedSum(schemes.dev.id, [{ ballot, weight: 1n << 21n }])).toThrow(/does not fit/);
  });

  it("flags a tampered partial decryption that breaks the noise budget", () => {
    const { keys, publicKey } = election(schemes.dev, 2, 2);
    const counted = [{ ballot: castBallot(schemes.dev, publicKey, 2, 0), weight: 1000n }];
    const sum = encryptedSum(schemes.dev.id, counted);
    const partials = keys.map((k) => schemes.dev.partialDecrypt(k.secret, sum));
    const bad = partials[1].slice();
    bad[bad.length - 6] ^= 0x5a; // flip high bits of one slot
    const r = decryptResult(schemes.dev.id, sum, [partials[0], bad], 1000n);
    expect(r.ok).toBe(false);
  });
});

describe("on-chain registry", () => {
  it("the deploy script registers the parameter hashes this library computes", async () => {
    const { readFileSync } = await import("node:fs");
    const script = readFileSync(new URL("../../../script/DeployUniversity.s.sol", import.meta.url), "utf8");
    for (const scheme of [schemes.n4096, hybridSchemes.n4096pair, schemes.n4096goldilocks, schemes.dev, hybridSchemes.dev, schemes.devGoldilocks]) {
      const at = script.indexOf(`"${scheme.id}"`);
      expect(at, scheme.id).toBeGreaterThan(0);
      expect(script.slice(at, at + 200)).toContain(paramsHash(scheme));
    }
  });

  it("the deploy script's verifier parameters are the library's", async () => {
    const { readFileSync } = await import("node:fs");
    const { paramsBytes } = await import("../src/wasm.js");
    const { LWE_PARAMS } = await import("../src/scheme.js");
    const script = readFileSync(new URL("../../../script/DeployUniversity.s.sol", import.meta.url), "utf8");
    expect(script).toContain(`hex"${Buffer.from(paramsBytes(LWE_PARAMS.n4096goldilocks)).toString("hex")}"`);
  });
});
