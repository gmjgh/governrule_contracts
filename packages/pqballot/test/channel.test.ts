// The private channel for trustees' key shares: ML-KEM-768 + AES-256-GCM, bound to chain, contract, election and trustees.
import { describe, expect, it } from "vitest";
import { bundleHasShares, combineThresholdBundles, dealSetKeys, newChannelKeys, openKeyBundle, schemes, sealKeyBundle, thresholdPublicKey, type BundleContext } from "../src/index.js";

const ctx: BundleContext = { chainId: 31337n, contract: "0x" + "11".repeat(20), electionId: 5n, dealer: 0, recipient: 1 };

describe("key bundle channel", () => {
  it("only the recipient opens a bundle, and only for the place it was sealed for", () => {
    const alice = newChannelKeys();
    const bob = newChannelKeys();
    expect(alice.encapsulationKey.length).toBe(1184);
    const bundle = new TextEncoder().encode("key shares of sets 3 and 5");
    const sealed = sealKeyBundle(alice.encapsulationKey, bundle, ctx);
    expect(openKeyBundle(alice.decapsulationKey, sealed, ctx)).toEqual(bundle);
    expect(() => openKeyBundle(bob.decapsulationKey, sealed, ctx)).toThrow(/does not open/);
    for (const other of [{ ...ctx, recipient: 2 }, { ...ctx, dealer: 1 }, { ...ctx, electionId: 6n }, { ...ctx, chainId: 1n }, { ...ctx, contract: "0x" + "22".repeat(20) }]) {
      expect(() => openKeyBundle(alice.decapsulationKey, sealed, other)).toThrow(/does not open/);
    }
    const changed = sealed.slice();
    changed[changed.length - 1] ^= 1;
    expect(() => openKeyBundle(alice.decapsulationKey, changed, ctx)).toThrow(/does not open/);
    expect(() => openKeyBundle(alice.decapsulationKey, new Uint8Array(10), ctx)).toThrow(/not a sealed key bundle/);
  });

  it("a 2-of-3 dealing travels sealed and still checks out", () => {
    const s = schemes.dev;
    const [m, k] = [3, 2];
    const setup = s.newSetup();
    const keys = [0, 1, 2].map(() => newChannelKeys());
    const dealt = [0, 1, 2].map((j) => dealSetKeys(s.id, setup, 2, m, k, j));
    const publicShares = new Map(dealt.flatMap((d) => [...d.publicShares]));
    thresholdPublicKey(s.id, m, k, publicShares);
    for (let i = 0; i < m; i++) {
      // what trustee i receives: sealed bundles from the other dealers that have something for it, and its own
      const received = dealt.flatMap((d, j) => {
        if (j === i) return [d.bundles[i]];
        if (!bundleHasShares(d.bundles[i])) return [];
        const sealed = sealKeyBundle(keys[i].encapsulationKey, d.bundles[i], { ...ctx, dealer: j, recipient: i });
        return [openKeyBundle(keys[i].decapsulationKey, sealed, { ...ctx, dealer: j, recipient: i })];
      });
      expect(() => combineThresholdBundles(s.id, i, received, publicShares)).not.toThrow();
    }
  });
});
