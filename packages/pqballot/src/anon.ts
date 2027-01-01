// Anonymous weighted ballots (crates/pqballot-stark/src/anon.rs, spec section 19).
//
// Before voting, each eligible voter registers a leaf made from a 32-byte secret seed that only their device knows.
// The election keeps one Merkle tree of leaves per weight class (voters with the same points). A ballot then proves,
// without saying which leaf or which class, that its voter registered, that it carries that class's points, and
// that its nullifier comes from the same secret: one ballot per voter, a re-vote replaces the earlier one, and
// nothing links the ballot to the voter's address or group.
//
// Ballots carry their weight inside, so the tally adds them with weight 1, and the key has one more slot than there
// are candidates: the last slot decrypts to the turnout in points.
import { sha256 } from "@noble/hashes/sha2";
import { decodeBallot, encodeBallot, getScheme } from "./scheme.js";
import { paramsBytes } from "./wasm.js";
import { randomBytes } from "./math.js";
import { starkCall, starkUnwrap, supportsProofs } from "./stark.js";
import { fromHex, hex } from "./container.js";

/** Depth of each class tree and the most classes an election may have (fixed by the proof). */
export const ANON_TREE_DEPTH = 16;
export const MAX_WEIGHT_CLASSES = 8;

/**
 * What a ballot is proved against: the election's public classes (each tree's root and points per voter), the
 * number of candidates (the key has one slot more, the turnout) and `seq`, how many ballots the chain already holds
 * for the ballot's nullifier. Binding `seq` stops anyone replaying a voter's older ballot over a re-vote; read it
 * from the chain just before proving (AnonymousBallots.ballotStatementOf, or the SDK's anonymousBallotStatement).
 */
export interface AnonymousStatement {
  roots: (Uint8Array | string)[];
  points: bigint[];
  candidates: number;
  seq: number;
}

const bytes32 = (b: Uint8Array | string) => {
  const v = typeof b === "string" ? fromHex(b) : b;
  if (v.length !== 32) throw new Error("expected 32 bytes");
  return v;
};

/**
 * The voter's secret seed for one election, derived from their wallet's signature over anonymousSeedTypedData, or
 * 32 random bytes the device keeps. The wallet must sign deterministically (RFC 6979, as ordinary software and
 * hardware wallets do): a wallet whose signatures differ each time, such as a smart-contract or MPC wallet, would
 * give a new seed and so a leaf it can no longer prove; such voters keep a random seed on their device instead.
 */
export function anonymousSeedFromSignature(signature: Uint8Array | string, electionId: bigint) {
  const sig = typeof signature === "string" ? fromHex(signature) : signature;
  const label = new TextEncoder().encode(`universitas-anon-seed-v2:${electionId}`);
  const input = new Uint8Array(label.length + sig.length);
  input.set(label);
  input.set(sig, label.length);
  return sha256(input);
}

export function newAnonymousSeed() {
  return randomBytes(32);
}

/**
 * The EIP-712 request the wallet signs to derive the seed: bound to the chain, the AnonymousBallots contract and the
 * election, and shown by the wallet as structured data, not as a plain message a site could ask for under a pretext.
 * The signature is the voter's voting secret: whoever gets it can see and replace their ballot.
 */
export function anonymousSeedTypedData(chainId: number | bigint, anonymousBallots: string, electionId: bigint) {
  return {
    domain: { name: "Universitas anonymous voting", version: "2", chainId: BigInt(chainId), verifyingContract: anonymousBallots as `0x${string}` },
    types: { AnonymousVotingKey: [{ name: "electionId", type: "uint256" }, { name: "purpose", type: "string" }] },
    primaryType: "AnonymousVotingKey" as const,
    message: { electionId, purpose: "Derive my anonymous voting key. This does not vote or send anything." },
  };
}

/** The leaf to register (bytes32). */
export function anonymousLeaf(seed: Uint8Array): `0x${string}` {
  const s = bytes32(seed);
  return hex(starkCall((x, mem) => starkUnwrap(mem.call([s], ([[sp]]) => x.stark_anon_leaf(sp)))));
}

/** The voter's nullifier in one election (bytes32): the same for every ballot of theirs in that election. */
export function anonymousNullifier(seed: Uint8Array, electionId: bigint): `0x${string}` {
  const s = bytes32(seed);
  return hex(starkCall((x, mem) => starkUnwrap(mem.call([s], ([[sp]]) => x.stark_anon_nullifier(sp, electionId)))));
}

function concat(leaves: readonly (Uint8Array | string)[]) {
  const out = new Uint8Array(32 * leaves.length);
  leaves.forEach((l, i) => out.set(bytes32(l), 32 * i));
  return out;
}

/** The root of a class tree from its leaves in registration order, as the contract computes it. */
export function classRoot(leaves: readonly (Uint8Array | string)[]): `0x${string}` {
  const all = concat(leaves);
  return hex(starkCall((x, mem) => starkUnwrap(mem.call([all], ([[lp, ll]]) => x.stark_anon_root(lp, ll)))));
}

export function encodeStatement(s: AnonymousStatement) {
  const g = s.roots.length;
  if (g === 0 || g > MAX_WEIGHT_CLASSES || s.points.length !== g) throw new Error("an election has 1 to 8 classes");
  if (!Number.isInteger(s.candidates) || s.candidates < 1 || s.candidates > 64) throw new Error("an election has 1 to 64 candidates");
  if (!Number.isInteger(s.seq) || s.seq < 0 || s.seq > 0xffffffff) throw new Error("seq is a ballot count");
  const out = new Uint8Array(1 + 36 * g + 5);
  out[0] = g;
  s.roots.forEach((r, i) => out.set(bytes32(r), 1 + 32 * i));
  const dv = new DataView(out.buffer);
  s.points.forEach((p, i) => {
    if (p <= 0n || p >= 1n << 20n) throw new Error("class points must be between 1 and 2^20 - 1");
    dv.setUint32(1 + 32 * g + 4 * i, Number(p), false);
  });
  out[1 + 36 * g] = s.candidates;
  dv.setUint32(1 + 36 * g + 1, s.seq, false);
  return out;
}

/**
 * Encrypts a choice (null for a blank ballot) with the points of the voter's class and proves it. `classLeaves` are
 * the leaves registered in the voter's class, in order; the voter's own leaf must be among them. About 6 s natively
 * at the chain's parameters.
 */
export function castAnonymousBallot(schemeId: string, publicKey: Uint8Array, choice: number | null, electionId: bigint, seed: Uint8Array, classIndex: number, classLeaves: readonly (Uint8Array | string)[], statement: AnonymousStatement) {
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) throw new Error(`${schemeId} does not support ballot proofs`);
  const inputs = [paramsBytes(scheme.params), publicKey, bytes32(seed), concat(classLeaves), encodeStatement(statement), randomBytes(32)];
  const out = starkCall((x, mem) =>
    starkUnwrap(
      mem.call(inputs, ([[pp], [kp, kl], [vp], [lp, ll], [sp, sl], [rp]]) =>
        x.stark_anon_prove(pp, kp, kl, choice === null ? 0xffffffff : choice, electionId, vp, classIndex, lp, ll, sp, sl, rp),
      ),
    ).slice(),
  );
  const ctLen = new DataView(out.buffer, out.byteOffset, 4).getUint32(0, true);
  const ciphertext = out.slice(4, 4 + ctLen);
  const nullifier = hex(out.slice(4 + ctLen, 36 + ctLen)) as `0x${string}`;
  return { ballot: encodeBallot(scheme.id, ciphertext), nullifier, proof: out.slice(36 + ctLen) };
}

/** Checks an anonymous ballot with the chain's rules. Null when valid, otherwise the reason. */
export function verifyAnonymousBallotProof(publicKey: Uint8Array, ballot: Uint8Array, proof: Uint8Array, electionId: bigint, nullifier: Uint8Array | string, statement: AnonymousStatement): string | null {
  let schemeId: string, ciphertext: Uint8Array;
  try {
    ({ schemeId, ciphertext } = decodeBallot(ballot));
  } catch (e) {
    return `not a ballot envelope: ${(e as Error).message}`;
  }
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) return `${schemeId} does not support ballot proofs`;
  try {
    const inputs = [paramsBytes(scheme.params), publicKey, ciphertext, proof, bytes32(nullifier), encodeStatement(statement)];
    starkCall((x, mem) =>
      starkUnwrap(
        mem.call(inputs, ([[pp], [kp, kl], [cp, cl], [rp, rl], [np], [sp, sl]]) =>
          x.stark_anon_verify_chain(pp, kp, kl, cp, cl, rp, rl, electionId, np, sp, sl, scheme.params.insecure ? 1 : 0),
        ),
      ),
    );
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

/**
 * Decrypts an anonymous election's sum (ballots added with weight 1). The last slot is the turnout in points; the
 * check is that the candidates' totals add up to no more than the turnout, and the turnout to no more than the
 * points of all registered voters.
 */
export function decryptAnonymousResult(schemeId: string, sum: Uint8Array, partials: readonly Uint8Array[], registeredPoints: bigint) {
  const r = getScheme(schemeId).combine(sum, partials);
  const totals = r.values.slice(0, -1);
  const turnout = r.values[r.values.length - 1];
  const voted = totals.reduce((s, v) => s + v, 0n);
  const problems: string[] = [];
  if (r.noiseBits >= r.budgetBits - 1) problems.push("noise is within one bit of the budget: the result cannot be trusted");
  if (voted > turnout) problems.push("candidates' totals exceed the turnout: a ballot or a partial decryption is invalid");
  if (turnout > registeredPoints) problems.push("turnout exceeds the points of the registered voters");
  return { totals, turnout, blankPoints: turnout - voted, noiseBits: r.noiseBits, budgetBits: r.budgetBits, ok: problems.length === 0, problems };
}
