// Hidden results (spec section 20): trustees publish Poseidon2 commitments to their partial decryptions instead
// of the partials, and one proof shows the outcome (winner, low turnout, tie or no votes) follows from the committed
// partials, without revealing any total. Trustees exchange the openings privately, sealed with ML-KEM to each other.
import { paramsBytes } from "./wasm.js";
import { randomBytes } from "./math.js";
import { getScheme } from "./scheme.js";
import { fromHex, pack, unpack, utf8, fromUtf8 } from "./container.js";
import { starkCall, starkUnwrap, supportsProofs } from "./stark.js";
import { sealKeyBundle, openKeyBundle, type BundleContext } from "./channel.js";

const OPENING_LABEL = "universitas-hidden-opening-v1";

export type Outcome =
  | { kind: "decided"; winner: number }
  | { kind: "lowTurnout" }
  | { kind: "tie"; a: number; b: number }
  | { kind: "noVotes" };

/** The 3 bytes the contract takes (AnonymousBallots.submitHiddenOutcome). */
export function outcomeBytes(o: Outcome): Uint8Array {
  switch (o.kind) {
    case "decided":
      return Uint8Array.of(0, o.winner, 0);
    case "lowTurnout":
      return Uint8Array.of(1, 0, 0);
    case "tie":
      return Uint8Array.of(2, Math.min(o.a, o.b), Math.max(o.a, o.b));
    case "noVotes":
      return Uint8Array.of(3, 0, 0);
  }
}

export function outcomeFromBytes(b: Uint8Array): Outcome {
  if (b.length < 3) throw new Error("an outcome is 3 bytes");
  switch (b[0]) {
    case 0:
      return { kind: "decided", winner: b[1] };
    case 1:
      return { kind: "lowTurnout" };
    case 2:
      return { kind: "tie", a: b[1], b: b[2] };
    case 3:
      return { kind: "noVotes" };
    default:
      throw new Error("unknown outcome");
  }
}

/** A committed partial: what goes on chain (commitments, proof) and what the trustee seals to the others (opening). */
export interface HiddenPartial {
  /** 32 bytes per chunk of two slots, concatenated. */
  commitments: Uint8Array;
  proof: Uint8Array;
  /** The partial and its salts: needed by whoever proves the outcome. Never published in the clear. */
  opening: Opening;
}

export interface Opening {
  /** The trustee index when every trustee decrypts, otherwise the set's mask. */
  keyId: number;
  partial: Uint8Array;
  /** 16 bytes per chunk. */
  salts: Uint8Array;
}

function voterBytes(voter: string) {
  const b = fromHex(voter);
  if (b.length !== 20) throw new Error("address must be 20 bytes");
  return b;
}

function lweScheme(schemeId: string) {
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) throw new Error(`${schemeId} does not support decryption proofs`);
  return scheme;
}

/** Proves a partial decryption and commits to it, without revealing it (about as fast as provePartialDecryption). */
export function proveHiddenPartial(schemeId: string, secret: Uint8Array, publicShare: Uint8Array, encryptedSum: Uint8Array, partial: Uint8Array, electionId: bigint, trustee: string, keyId: number): HiddenPartial {
  const scheme = lweScheme(schemeId);
  const seed = randomBytes(32);
  const out = starkCall((x, mem) => starkUnwrap(
    mem.call([paramsBytes(scheme.params), secret, publicShare, encryptedSum, partial, voterBytes(trustee), seed], ([[pp], [sp, sl], [kp, kl], [cp, cl], [dp, dl], [tp], [rp]]) =>
      x.stark_hidden_partial_prove(pp, sp, sl, kp, kl, cp, cl, dp, dl, electionId, tp, keyId >>> 0, rp),
    ),
  ).slice());
  const chunks = new DataView(out.buffer, out.byteOffset).getUint32(0, true);
  const commitments = out.slice(4, 4 + 32 * chunks);
  const salts = out.slice(4 + 32 * chunks, 4 + 48 * chunks);
  const proof = out.slice(4 + 48 * chunks);
  return { commitments, proof, opening: { keyId, partial: partial.slice(), salts } };
}

/** Checks a committed partial's proof with the chain's rules. Returns null when it holds, or the reason. */
export function verifyHiddenPartialProof(schemeId: string, publicShare: Uint8Array, encryptedSum: Uint8Array, commitments: Uint8Array, proof: Uint8Array, electionId: bigint, trustee: string, keyId: number): string | null {
  try {
    const scheme = lweScheme(schemeId);
    starkCall((x, mem) => starkUnwrap(
      mem.call([paramsBytes(scheme.params), publicShare, encryptedSum, commitments, proof, voterBytes(trustee)], ([[pp], [kp, kl], [cp, cl], [mp, ml], [rp, rl], [tp]]) =>
        x.stark_hidden_partial_verify_chain(pp, kp, kl, cp, cl, mp, ml, rp, rl, electionId, tp, keyId >>> 0, scheme.params.insecure ? 1 : 0),
      ),
    ));
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

function encodeOpenings(openings: Opening[]): Uint8Array {
  const parts: Uint8Array[] = [];
  for (const o of openings) {
    const head = new Uint8Array(8);
    const v = new DataView(head.buffer);
    v.setUint32(0, o.keyId >>> 0);
    v.setUint32(4, o.partial.length);
    parts.push(head, o.partial, o.salts);
  }
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

export interface OutcomeProof {
  outcome: Outcome;
  /** Exactly what the contract builds (AnonymousBallots.outcomeStatementOf); the proof is checked against it. */
  statement: Uint8Array;
  proof: Uint8Array;
}

/**
 * Proves the outcome from every set's opening, in the order the contract lists the partials (hiddenPartialsOf).
 * `castPoints`, `precision` and `turnoutBps` are the election's, as the contract has them.
 */
export function proveOutcome(schemeId: string, encryptedSum: Uint8Array, openings: Opening[], electionId: bigint, castPoints: bigint, precision: number, turnoutBps: number): OutcomeProof {
  const scheme = lweScheme(schemeId);
  const seed = randomBytes(32);
  const out = starkCall((x, mem) => starkUnwrap(
    mem.call([paramsBytes(scheme.params), encryptedSum, encodeOpenings(openings), seed], ([[pp], [cp, cl], [op, ol], [rp]]) =>
      x.stark_outcome_prove(pp, cp, cl, op, ol, electionId, castPoints, precision >>> 0, turnoutBps >>> 0, rp),
    ),
  ).slice());
  const n = new DataView(out.buffer, out.byteOffset).getUint32(0, true);
  const statement = out.slice(4, 4 + n);
  return { outcome: outcomeFromBytes(statement.subarray(0, 3)), statement, proof: out.slice(4 + n) };
}

/** Checks an outcome proof against a statement with the chain's rules. Returns null when it holds, or the reason. */
export function verifyOutcomeProof(schemeId: string, encryptedSum: Uint8Array, statement: Uint8Array, proof: Uint8Array, electionId: bigint): string | null {
  try {
    const scheme = lweScheme(schemeId);
    starkCall((x, mem) => starkUnwrap(
      mem.call([paramsBytes(scheme.params), encryptedSum, statement, proof], ([[pp], [cp, cl], [sp, sl], [rp, rl]]) =>
        x.stark_outcome_verify_chain(pp, cp, cl, sp, sl, rp, rl, electionId, scheme.params.insecure ? 1 : 0),
      ),
    ));
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

function openingBytes(o: Opening) {
  return encodeOpenings([o]);
}

function openingFromBytes(b: Uint8Array): Opening {
  const v = new DataView(b.buffer, b.byteOffset, b.byteLength);
  const keyId = v.getUint32(0);
  const len = v.getUint32(4);
  if (8 + len > b.length) throw new Error("malformed opening");
  return { keyId, partial: b.slice(8, 8 + len), salts: b.slice(8 + len) };
}

/**
 * Seals an opening to every other trustee (by their channel keys, in trustee order; the sender's own place stays
 * empty). The result is what publishHiddenPartial takes as sealedOpenings.
 */
export function sealOpenings(opening: Opening, channelKeys: Uint8Array[], sender: number, ctx: Omit<BundleContext, "dealer" | "recipient">): Uint8Array {
  const data = openingBytes(opening);
  const parts = channelKeys.map((key, recipient) =>
    recipient === sender ? new Uint8Array(0) : sealKeyBundle(key, data, { ...ctx, dealer: sender, recipient }, OPENING_LABEL),
  );
  return pack([utf8("UVHO1"), ...parts]);
}

/** Opens the opening another trustee sealed to `recipient`. Throws if it was changed or is for someone else. */
export function openSealedOpening(decapsulationKey: Uint8Array, sealedOpenings: Uint8Array, sender: number, recipient: number, ctx: Omit<BundleContext, "dealer" | "recipient">): Opening {
  const parts = unpack(sealedOpenings);
  if (fromUtf8(parts[0]) !== "UVHO1" || recipient + 1 >= parts.length || recipient === sender) throw new Error("no opening sealed to this trustee");
  return openingFromBytes(openKeyBundle(decapsulationKey, parts[recipient + 1], { ...ctx, dealer: sender, recipient }, OPENING_LABEL));
}
