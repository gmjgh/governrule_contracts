// The WebAssembly backend must be interchangeable with the TypeScript code: same keys, ballots and decryptions.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { castBallot, decryptResult, disableWasm, encryptedSum, hybridSchemes, initWasm, scaledWeight, schemes, type BallotScheme } from "../src/index.js";

const ts = <T>(f: () => T) => {
  disableWasm();
  try {
    return f();
  } finally {
    // restored by the next initWasm call in each test
  }
};

describe.each([
  ["single LWE", schemes.dev],
  ["hybrid", hybridSchemes.dev],
])("WebAssembly and TypeScript mix (%s)", (_name, scheme: BallotScheme) => {
  beforeAll(async () => {
    await initWasm();
  });
  afterAll(() => disableWasm());

  it("keys and ballots from WebAssembly decrypt with TypeScript, and the other way round", async () => {
    await initWasm();
    const setup = scheme.newSetup();
    const wasmKey = scheme.keygenShare(setup, 3);
    const tsKey = ts(() => scheme.keygenShare(setup, 3));
    await initWasm();
    const pk = scheme.combinePublicShares([wasmKey.public, tsKey.public]);
    const fromWasm = [0, 2, 2].map((c) => ({ ballot: castBallot(scheme, pk, 3, c), weight: scaledWeight(1000n, 10_000n) }));
    const fromTs = ts(() => [1, 0].map((c) => ({ ballot: castBallot(scheme, pk, 3, c), weight: scaledWeight(2500n, 10_000n) })));
    await initWasm();
    const all = [...fromWasm, ...fromTs];
    const cast = all.reduce((s, b) => s + b.weight, 0n);

    const sumWasm = encryptedSum(scheme.id, all);
    const sumTs = ts(() => encryptedSum(scheme.id, all));
    expect(Buffer.from(sumWasm).equals(Buffer.from(sumTs))).toBe(true); // the tally is deterministic

    await initWasm();
    const p1 = scheme.partialDecrypt(wasmKey.secret, sumWasm);
    const p2 = ts(() => scheme.partialDecrypt(tsKey.secret, sumWasm));
    const r = decryptResult(scheme.id, sumWasm, [p1, p2], cast);
    expect(r.ok).toBe(true);
    expect(r.totals).toEqual([350_000n, 250_000n, 200_000n]);
  });
});

describe("WebAssembly speed", () => {
  it("encrypts an n = 4096 ballot much faster than plain TypeScript", async () => {
    await initWasm();
    const setup = schemes.n4096.newSetup();
    const t0 = performance.now();
    const key = schemes.n4096.keygenShare(setup, 4);
    const keygenMs = performance.now() - t0;
    const t1 = performance.now();
    const ballot = castBallot(schemes.n4096, key.public, 4, 2);
    const encryptMs = performance.now() - t1;
    const sum = encryptedSum(schemes.n4096.id, [{ ballot, weight: 1000n }]);
    const r = decryptResult(schemes.n4096.id, sum, [schemes.n4096.partialDecrypt(key.secret, sum)], 1000n);
    expect(r.totals).toEqual([0n, 0n, 1000n, 0n]);
    console.log(`n4096 WebAssembly: key share ${(keygenMs / 1000).toFixed(2)} s, one ballot ${(encryptMs / 1000).toFixed(2)} s`);
    expect(encryptMs).toBeLessThan(4000); // plain TypeScript takes about 12 s
    disableWasm();
  }, 120_000);
});
