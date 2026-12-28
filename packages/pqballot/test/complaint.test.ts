// Complaints about dealers: the recipient reveals its channel seed, and anyone can tell who was at fault.
import { describe, expect, it } from "vitest";
import {
  BadDealerError, combineThresholdBundles, complaintSets, dealSetKeys, judgeDealing, MalformedComplaintError, newChannelKeys,
  openKeyBundle, pack, schemes, sealKeyBundle, unpack, type BundleContext, type DealingComplaint,
} from "../src/index.js";

const s = schemes.devGoldilocks;
const [m, k] = [4, 2]; // sets of 3: trustee 0 deals {0,1,2}, {0,1,3}, {0,2,3} and trustee 1 deals {1,2,3}
const base = { chainId: 31337n, contract: "0x" + "11".repeat(20), electionId: 9n };
const u32 = (x: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, x);
  return b;
};

function dealing() {
  const setup = s.newSetup();
  const dealt = dealSetKeys(s.id, setup, 2, m, k, 0);
  const recipient = newChannelKeys();
  const ctx: BundleContext = { ...base, dealer: 0, recipient: 1 };
  const sets = complaintSets(m, k, 0, 1);
  const complaint = (bundle: Uint8Array, over: Partial<DealingComplaint> = {}): DealingComplaint => ({
    schemeId: s.id, m, k, context: ctx, encapsulationKey: recipient.encapsulationKey, channelSeed: recipient.seed,
    sealedBundle: sealKeyBundle(recipient.encapsulationKey, bundle, ctx),
    publicShares: new Map(sets.map((mask) => [mask, dealt.publicShares.get(mask)!])), ...over,
  });
  return { dealt, recipient, ctx, sets, complaint, setup };
}

describe("complaints about dealers", () => {
  it("names the complainer when the dealing was right", () => {
    const { dealt, sets, complaint } = dealing();
    expect(sets).toEqual([0b0111, 0b1011]);
    expect(judgeDealing(complaint(dealt.bundles[1])).faulty).toBe("complainer");
  });

  it("names the dealer of a share that does not fit its public share", () => {
    const { dealt, complaint, recipient, ctx } = dealing();
    // the dealer swaps in a share of a fresh key for set {0,1,3}
    const other = dealSetKeys(s.id, s.newSetup(), 2, m, k, 0);
    const [magic, mB, kB, dB, first, second] = unpack(dealt.bundles[1]);
    const [maskB] = unpack(second);
    const wrongSecret = unpack(unpack(other.bundles[1])[5])[1];
    const bad = pack([magic, mB, kB, dB, first, pack([maskB, wrongSecret])]);
    // the recipient finds out while combining, and complains
    const opened = openKeyBundle(recipient.decapsulationKey, sealKeyBundle(recipient.encapsulationKey, bad, ctx), ctx);
    expect(() => combineThresholdBundles(s.id, 1, [opened, dealSetKeys(s.id, s.newSetup(), 2, m, k, 1).bundles[1]], complaint(bad).publicShares)).toThrow(BadDealerError);
    const v = judgeDealing(complaint(bad));
    expect(v.faulty).toBe("dealer");
    expect(v.reason).toMatch(/set 11/);
  });

  it("names the dealer of a share whose secret is not small, even if it fits", () => {
    const { dealt, complaint } = dealing();
    const [magic, mB, kB, dB, first, second] = unpack(dealt.bundles[1]);
    const [maskB, secret] = unpack(second);
    const [seed, slots, sv] = unpack(secret);
    const big = sv.slice();
    big[0] = 2; // outside [-1, 1]
    const bad = pack([magic, mB, kB, dB, first, pack([maskB, pack([seed, slots, big])])]);
    expect(judgeDealing(complaint(bad)).faulty).toBe("dealer");
  });

  it("names the dealer of a bundle that is missing a set, has an extra one or does not open", () => {
    const { dealt, complaint, recipient, ctx } = dealing();
    const [magic, mB, kB, dB, first, second] = unpack(dealt.bundles[1]);
    expect(judgeDealing(complaint(pack([magic, mB, kB, dB, first]))).reason).toMatch(/no share for set 11/);
    expect(judgeDealing(complaint(pack([magic, mB, kB, dB, first, second, second]))).faulty).toBe("dealer");
    expect(judgeDealing(complaint(pack([magic, mB, kB, u32(2), first, second]))).reason).toMatch(/another m, k or dealer/);
    // sealed for another recipient, so it does not open with this one's key
    const elsewhere = sealKeyBundle(recipient.encapsulationKey, dealt.bundles[1], { ...ctx, recipient: 2 });
    expect(judgeDealing(complaint(dealt.bundles[1], { sealedBundle: elsewhere })).reason).toMatch(/does not open/);
    expect(judgeDealing(complaint(dealt.bundles[1], { sealedBundle: new Uint8Array([0, 0, 0, 1]) })).reason).toMatch(/format/);
  });

  it("refuses a complaint whose seed is not the registered channel key's, or whose public shares are incomplete", () => {
    const { dealt, complaint, sets } = dealing();
    expect(() => judgeDealing(complaint(dealt.bundles[1], { channelSeed: newChannelKeys().seed }))).toThrow(MalformedComplaintError);
    expect(() => judgeDealing(complaint(dealt.bundles[1], { publicShares: new Map([[sets[0], dealt.publicShares.get(sets[0])!]]) }))).toThrow(MalformedComplaintError);
    expect(() => judgeDealing(complaint(dealt.bundles[1], { m: 4, k: 4 }))).toThrow(MalformedComplaintError);
    expect(() => judgeDealing(complaint(dealt.bundles[1], { context: { ...base, dealer: 1, recipient: 1 } }))).toThrow(MalformedComplaintError);
  });
});
