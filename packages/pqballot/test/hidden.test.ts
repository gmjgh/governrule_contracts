// Hidden results: committed partial decryptions, sealed openings, and a proof of the outcome alone.
import { beforeAll, describe, expect, it } from "vitest";
import {
  castBallot,
  encryptedSum,
  initStark,
  initWasm,
  newChannelKeys,
  openSealedOpening,
  outcomeBytes,
  proveHiddenPartial,
  proveOutcome,
  schemes,
  sealOpenings,
  verifyHiddenPartialProof,
  verifyOutcomeProof,
} from "../src/index.js";

const s = schemes.devGoldilocks;
const TRUSTEES = ["0x" + "a0".repeat(20), "0x" + "a1".repeat(20)];
const CTX = { chainId: 31337n, contract: "0x" + "cc".repeat(20), electionId: 9n };

/** Two trustees, two candidates and the turnout slot; each vote adds its weight to its candidate and the turnout. */
function election(votes: [number, bigint][]) {
  const setup = s.newSetup();
  const keys = [0, 1].map(() => s.keygenShare(setup, 3));
  const pk = s.combinePublicShares(keys.map((k) => k.public));
  const ballots = votes.flatMap(([c, w]) => [
    { ballot: castBallot(s, pk, 3, c), weight: w },
    { ballot: castBallot(s, pk, 3, 2), weight: w },
  ]);
  const sum = encryptedSum(s.id, ballots);
  const hidden = keys.map((k, i) => proveHiddenPartial(s.id, k.secret, k.public, sum, s.partialDecrypt(k.secret, sum), 9n, TRUSTEES[i], i));
  return { keys, sum, hidden };
}

describe("hidden results", () => {
  beforeAll(async () => {
    await initStark();
    await initWasm();
  });

  it("commits to partials, seals the openings and proves only the outcome", () => {
    const { keys, sum, hidden } = election([[0, 400n], [1, 250n]]);
    for (let i = 0; i < 2; i++) {
      expect(hidden[i].commitments.length).toBe(64); // two chunks of two slots
      expect(verifyHiddenPartialProof(s.id, keys[i].public, sum, hidden[i].commitments, hidden[i].proof, 9n, TRUSTEES[i], i)).toBeNull();
    }
    // bound to its trustee, key id and commitments
    expect(verifyHiddenPartialProof(s.id, keys[0].public, sum, hidden[0].commitments, hidden[0].proof, 9n, TRUSTEES[1], 0)).not.toBeNull();
    expect(verifyHiddenPartialProof(s.id, keys[0].public, sum, hidden[0].commitments, hidden[0].proof, 9n, TRUSTEES[0], 1)).not.toBeNull();
    expect(verifyHiddenPartialProof(s.id, keys[0].public, sum, hidden[1].commitments, hidden[0].proof, 9n, TRUSTEES[0], 0)).not.toBeNull();

    // trustee 0 seals its opening to trustee 1, who proves the outcome with both
    const channel = [newChannelKeys(), newChannelKeys()];
    const sealed = sealOpenings(hidden[0].opening, channel.map((c) => c.encapsulationKey), 0, CTX);
    const opened = openSealedOpening(channel[1].decapsulationKey, sealed, 0, 1, CTX);
    expect(opened.partial).toEqual(hidden[0].opening.partial);
    expect(() => openSealedOpening(channel[1].decapsulationKey, sealed, 0, 1, { ...CTX, electionId: 10n })).toThrow();
    expect(() => openSealedOpening(channel[0].decapsulationKey, sealed, 0, 0, CTX)).toThrow();

    const result = proveOutcome(s.id, sum, [opened, hidden[1].opening], 9n, 1000n, 1000, 5000);
    expect(result.outcome).toEqual({ kind: "decided", winner: 0 });
    expect(result.statement.subarray(0, 3)).toEqual(outcomeBytes(result.outcome));
    expect(verifyOutcomeProof(s.id, sum, result.statement, result.proof, 9n)).toBeNull();
    const lie = result.statement.slice();
    lie.set(outcomeBytes({ kind: "decided", winner: 1 }), 0);
    expect(verifyOutcomeProof(s.id, sum, lie, result.proof, 9n)).not.toBeNull();
    expect(verifyOutcomeProof(s.id, sum, result.statement, result.proof, 10n)).not.toBeNull();
  });

  it("proves a tie and low turnout", () => {
    const cases: [[number, bigint][], string][] = [
      [[[0, 300n], [1, 300n]], "tie"],
      [[[0, 100n], [1, 200n]], "lowTurnout"],
    ];
    for (const [votes, kind] of cases) {
      const { sum, hidden } = election(votes);
      const r = proveOutcome(s.id, sum, hidden.map((h) => h.opening), 9n, 1000n, 1000, 5000);
      expect(r.outcome.kind).toBe(kind);
      expect(verifyOutcomeProof(s.id, sum, r.statement, r.proof, 9n)).toBeNull();
    }
  });
});
