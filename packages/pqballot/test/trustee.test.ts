import { describe, expect, it } from "vitest";
import { castBallot, decryptOnce, decryptResult, destroyShare, encryptedSum, newTrusteeShare, schemes, ShareAlreadyUsedError, fromHex } from "../src/index.js";
import { sampleFlood } from "../src/math.js";

describe("trustee shares decrypt once", () => {
  it("allows one decryption, repeats it safely, refuses a different one and anything after destruction", () => {
    const s = schemes.dev;
    const setup = s.newSetup();
    let share = newTrusteeShare(s.id, setup, 2, 5n);
    const pk = s.combinePublicShares([fromHex(share.publicShare)]);
    const sum = encryptedSum(s.id, [{ ballot: castBallot(s, pk, 2, 0), weight: 100n }]);
    const first = decryptOnce(share, 5n, sum);
    share = first.record;
    expect(Buffer.from(decryptOnce(share, 5n, sum).partial).equals(Buffer.from(first.partial))).toBe(true);
    expect(decryptResult(s.id, sum, [first.partial], 100n).totals).toEqual([100n, 0n]);

    const otherSum = encryptedSum(s.id, [{ ballot: castBallot(s, pk, 2, 1), weight: 100n }]);
    expect(() => decryptOnce(share, 5n, otherSum)).toThrow(ShareAlreadyUsedError);
    expect(() => decryptOnce(share, 6n, sum)).toThrow(/belongs to election 5/);
    expect(() => decryptOnce(destroyShare(share), 5n, sum)).toThrow(/destroyed/);
  });
});

describe("flooding noise", () => {
  it("is a Gaussian with sigma 2^(bits-2), cut at 2^bits", () => {
    const v = sampleFlood(20_000, 40).map(Number);
    const mean = v.reduce((a, b) => a + b, 0) / v.length;
    const sd = Math.sqrt(v.reduce((a, b) => a + (b - mean) ** 2, 0) / v.length);
    expect(Math.abs(mean)).toBeLessThan(2 ** 38 * 0.05);
    expect(Math.abs(sd / 2 ** 38 - 1)).toBeLessThan(0.05);
    expect(v.every((x) => Math.abs(x) <= 2 ** 40)).toBe(true);
    const small = sampleFlood(5000, 10).map(Number);
    expect(Math.abs(Math.sqrt(small.reduce((a, b) => a + b * b, 0) / small.length) / 256 - 1)).toBeLessThan(0.06);
  });
});
