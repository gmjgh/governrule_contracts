// The election side: one-hot ballots, weights scaled to a fixed precision, the weighted tally and its check.
import { decodeBallot, encodeBallot, getScheme, type BallotScheme } from "./scheme.js";
import { supportsProofs } from "./stark.js";

/** Total weight points shared by all voters of one election (the spec's P). */
export const DEFAULT_PRECISION = 1_000_000n;

/** One slot per candidate; a blank ballot has no 1. */
export function onehot(candidates: number, choice: number | null): bigint[] {
  if (choice !== null && (choice < 0 || choice >= candidates)) throw new Error("no such candidate");
  return Array.from({ length: candidates }, (_, i) => (i === choice ? 1n : 0n));
}

/** A voter's weight in points: floor(weight * P / eligibleWeight). The rounding loss is published with the result. */
export function scaledWeight(weight: bigint, eligibleWeight: bigint, precision = DEFAULT_PRECISION) {
  return (weight * precision) / eligibleWeight;
}

export function castBallot(scheme: BallotScheme, publicKey: Uint8Array, candidates: number, choice: number | null) {
  return encodeBallot(scheme.id, scheme.encrypt(publicKey, onehot(candidates, choice)));
}

export interface CountedBallot {
  ballot: Uint8Array;
  /** The voter's weight in points. */
  weight: bigint;
}

/**
 * Null when a ballot from the chain can be counted in an election of `schemeId` with `candidates` candidates,
 * otherwise the reason it cannot. A tally must skip such ballots, not stop: anyone eligible can cast one, and one
 * that could not be added would otherwise block the whole result.
 */
export function checkBallot(schemeId: string, ballot: Uint8Array, candidates: number): string | null {
  let d: { schemeId: string; ciphertext: Uint8Array };
  try {
    d = decodeBallot(ballot);
  } catch (e) {
    return `not a ballot envelope: ${(e as Error).message}`;
  }
  if (d.schemeId !== schemeId) return `ballot uses ${d.schemeId}, the election uses ${schemeId}`;
  return getScheme(schemeId).checkCiphertext(d.ciphertext, candidates);
}

/** Anyone can compute the encrypted sum from the ballots on chain. Every ballot must use the election's scheme. */
export function encryptedSum(schemeId: string, ballots: readonly CountedBallot[]) {
  const scheme = getScheme(schemeId);
  const total = ballots.reduce((s, b) => s + b.weight, 0n);
  if (total >= scheme.plaintextModulus) throw new Error("total weight does not fit the plaintext modulus");
  return scheme.tally(
    ballots.map((b) => {
      const d = decodeBallot(b.ballot);
      if (d.schemeId !== schemeId) throw new Error(`ballot uses ${d.schemeId}, the election uses ${schemeId}`);
      return { ciphertext: d.ciphertext, weight: b.weight };
    }),
  );
}

/**
 * The noise check. With proven partials (Goldilocks schemes) each partial's flooding noise is below 2^40 and an
 * election has at most 6 partials, so whatever the trustees do the noise stays below half a point and rounding gives
 * the true totals (spec, section 20.5): only noise at the budget means something is broken. Without proofs a wrong
 * partial can be anything, so noise within one bit of the budget is refused too, as a likely sign of tampering.
 * @internal
 */
export function noiseProblems(schemeId: string, noiseBits: number, budgetBits: number, problems: string[]) {
  if (noiseBits >= budgetBits) problems.push("noise budget exceeded: the result cannot be trusted");
  else if (noiseBits >= budgetBits - 1 && !supportsProofs(getScheme(schemeId))) problems.push("noise is within one bit of the budget: the result cannot be trusted");
}

/**
 * Decrypts the sum with every trustee's partial decryption and checks what can be checked without proofs: the
 * noise is inside its budget, and the totals add up to no more than the weight of the ballots cast.
 */
export function decryptResult(schemeId: string, sum: Uint8Array, partials: readonly Uint8Array[], castWeight: bigint) {
  const scheme = getScheme(schemeId);
  const r = scheme.combine(sum, partials);
  const totalVotes = r.values.reduce((s, v) => s + v, 0n);
  const problems: string[] = [];
  noiseProblems(schemeId, r.noiseBits, r.budgetBits, problems);
  if (totalVotes > castWeight) problems.push("totals exceed the weight of the ballots cast: a ballot or a partial decryption is invalid");
  return { totals: r.values, blankWeight: castWeight - totalVotes, noiseBits: r.noiseBits, budgetBits: r.budgetBits, ok: problems.length === 0, problems };
}
