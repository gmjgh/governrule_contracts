// k-of-m trustees by replicated additive sharing (also called CNF sharing).
//
// Every trustee's secret share S_i is split into additive pieces, one for each set T of m - k + 1 trustees; each
// piece goes to every member of its set. Any k trustees together hold a member of every set, so they hold every
// piece. A holder adds up, for each set T, the pieces that all the dealers sent for T: R_T = sum_i S_i^T, and the
// sets' R_T add up to the joint secret S = sum_i S_i. To decrypt, for each set one present member publishes
// c1 R_T plus flooding noise; adding those partial decryptions gives c1 S plus the noise, exactly as with all
// trustees. Shamir sharing would need Lagrange coefficients, which over Z_q multiply the flooding noise far past
// the decryption margin; additive pieces only add more noise terms, one per set.
//
// The pieces must reach each trustee over an authenticated, encrypted channel (for example ML-KEM with AES-GCM),
// which this module does not provide. Random pieces travel as 32-byte seeds; only one piece per dealer is sent in
// full. The number of sets is C(m, k - 1), so the scheme suits small trustee groups (5-of-7 has 21 sets).
import { pack, unpack } from "./container.js";
import { expandRow, fromBytes, mod, randomBytes, sampleFlood, toBytes } from "./math.js";
import * as lwe from "./lwe.js";
import { getScheme, HybridScheme, LweScheme, type BallotScheme } from "./scheme.js";

/** Most trustees: the sets are bit masks, and C(m, k - 1) pieces must stay manageable. */
export const MAX_TRUSTEES = 16;
/** Most sets (pieces): each adds one flooding term to the decryption noise. */
export const MAX_SETS = 64;

const u32 = (x: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, x >>> 0);
  return b;
};
const readU32 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, b.byteLength).getUint32(0);
const popcount = (x: number) => {
  let c = 0;
  for (let v = x >>> 0; v; v &= v - 1) c++;
  return c;
};

/** The sets of m - k + 1 trustees (bit i = trustee i), in increasing order of their masks. */
export function thresholdSets(m: number, k: number): number[] {
  if (!Number.isInteger(m) || !Number.isInteger(k) || m < 1 || m > MAX_TRUSTEES || k < 1 || k > m) {
    throw new Error(`need 1 <= k <= m <= ${MAX_TRUSTEES}`);
  }
  const size = m - k + 1;
  const out: number[] = [];
  for (let mask = 1; mask < 1 << m; mask++) if (popcount(mask) === size) out.push(mask);
  if (out.length > MAX_SETS) throw new Error(`${m} trustees with threshold ${k} need ${out.length} pieces, more than ${MAX_SETS}`);
  return out;
}

/** For each set, the present trustee who publishes its partial decryption: the lowest-numbered present member. */
export function assignSets(m: number, k: number, present: readonly number[]): Map<number, number> {
  const here = new Set(present);
  const out = new Map<number, number>();
  for (const mask of thresholdSets(m, k)) {
    let who = -1;
    for (let i = 0; i < m; i++) if (mask & (1 << i) && here.has(i)) {
      who = i;
      break;
    }
    if (who < 0) throw new Error(`fewer than ${k} trustees are present`);
    out.set(mask, who);
  }
  return out;
}

// ---------------------------------------------------------------- one LWE part

function lweSecretToZq(p: lwe.LweParams, secret: Uint8Array) {
  const share = lwe.decodeSecretShare(secret);
  return { slots: share.slots, values: Array.from(share.s, (v) => mod(BigInt(v), p.q)) };
}

function expandPiece(p: lwe.LweParams, seed: Uint8Array, slots: number): bigint[] {
  const out: bigint[] = new Array(p.n * slots);
  for (let l = 0; l < slots; l++) {
    const row = expandRow(seed, l, p.n, p.q);
    for (let j = 0; j < p.n; j++) out[j * slots + l] = row[j];
  }
  return out;
}

/** Splits one LWE secret share into pieces per set: random pieces as seeds (tag 0), the last one in full (tag 1). */
function dealLwe(p: lwe.LweParams, secret: Uint8Array, sets: readonly number[]): Map<number, Uint8Array> {
  const { slots, values } = lweSecretToZq(p, secret);
  const rest = values.slice();
  const out = new Map<number, Uint8Array>();
  sets.forEach((mask, idx) => {
    if (idx < sets.length - 1) {
      const seed = randomBytes(32);
      const piece = expandPiece(p, seed, slots);
      for (let i = 0; i < rest.length; i++) rest[i] = mod(rest[i] - piece[i], p.q);
      out.set(mask, pack([new Uint8Array([0]), u32(slots), seed]));
    } else {
      out.set(mask, pack([new Uint8Array([1]), u32(slots), toBytes(rest, p.q)]));
    }
  });
  return out;
}

function pieceValues(p: lwe.LweParams, piece: Uint8Array): { slots: number; values: bigint[] } {
  const [tag, slotsB, body] = unpack(piece);
  const slots = readU32(slotsB);
  if (slots < 1 || slots > 1 << 16) throw new Error("bad piece");
  if (tag[0] === 0) {
    if (body.length !== 32) throw new Error("bad piece seed");
    return { slots, values: expandPiece(p, body, slots) };
  }
  if (tag[0] === 1) return { slots, values: fromBytes(body, p.n * slots, p.q) };
  throw new Error("bad piece tag");
}

function sumLwe(p: lwe.LweParams, pieces: readonly Uint8Array[]): Uint8Array {
  let slots = 0;
  let acc: bigint[] | null = null;
  for (const piece of pieces) {
    const v = pieceValues(p, piece);
    if (acc === null) {
      slots = v.slots;
      acc = v.values;
    } else {
      if (v.slots !== slots) throw new Error("pieces disagree on the number of candidates");
      for (let i = 0; i < acc.length; i++) acc[i] = mod(acc[i] + v.values[i], p.q);
    }
  }
  if (!acc) throw new Error("no pieces");
  return pack([u32(slots), toBytes(acc, p.q)]);
}

/** c1 R_T plus flooding noise, in the same format as an ordinary partial decryption. */
function partialLwe(p: lwe.LweParams, summed: Uint8Array, encryptedSum: Uint8Array): Uint8Array {
  const [slotsB, body] = unpack(summed);
  const slots = readU32(slotsB);
  const r = fromBytes(body, p.n * slots, p.q);
  const ct = lwe.decodeCiphertext(p, encryptedSum);
  if (ct.c2.length !== slots) throw new Error("the sum and the share disagree on the number of candidates");
  const flood = sampleFlood(slots, p.floodBits);
  const out: bigint[] = [];
  for (let l = 0; l < slots; l++) {
    let acc = flood[l];
    for (let j = 0; j < p.n; j++) acc += ct.c1[j] * r[j * slots + l];
    out.push(mod(acc, p.q));
  }
  return lwe.encodePartial(p, out);
}

// ---------------------------------------------------------------- any scheme

function deal(scheme: BallotScheme, secret: Uint8Array, sets: readonly number[]): Map<number, Uint8Array> {
  if (scheme instanceof LweScheme) return dealLwe(scheme.params, secret, sets);
  if (scheme instanceof HybridScheme) {
    const [sa, sb] = unpack(secret);
    const a = deal(scheme.first, sa, sets);
    const b = deal(scheme.second, sb, sets);
    return new Map(sets.map((mask) => [mask, pack([a.get(mask)!, b.get(mask)!])]));
  }
  throw new Error(`${scheme.id} has no threshold sharing`);
}

function sumPieces(scheme: BallotScheme, pieces: readonly Uint8Array[]): Uint8Array {
  if (scheme instanceof LweScheme) return sumLwe(scheme.params, pieces);
  if (scheme instanceof HybridScheme) {
    const split = pieces.map(unpack);
    return pack([sumPieces(scheme.first, split.map((s) => s[0])), sumPieces(scheme.second, split.map((s) => s[1]))]);
  }
  throw new Error(`${scheme.id} has no threshold sharing`);
}

function partial(scheme: BallotScheme, summed: Uint8Array, encryptedSum: Uint8Array): Uint8Array {
  if (scheme instanceof LweScheme) return partialLwe(scheme.params, summed, encryptedSum);
  if (scheme instanceof HybridScheme) {
    const [ra, rb] = unpack(summed);
    const [ca, cb] = unpack(encryptedSum);
    return pack([partial(scheme.first, ra, ca), partial(scheme.second, rb, cb)]);
  }
  throw new Error(`${scheme.id} has no threshold sharing`);
}

// ---------------------------------------------------------------- the trustees' steps

/**
 * Step 1, by every trustee (the dealer) after key generation: splits its secret share into one bundle per trustee.
 * `bundles[j]` must reach trustee j privately; it holds the pieces for the sets that contain j.
 */
export function dealThresholdShare(schemeId: string, secret: Uint8Array, m: number, k: number): Uint8Array[] {
  const scheme = getScheme(schemeId);
  const sets = thresholdSets(m, k);
  const pieces = deal(scheme, secret, sets);
  return Array.from({ length: m }, (_, j) =>
    pack([utf8("UVTD1"), u32(m), u32(k), ...sets.filter((mask) => mask & (1 << j)).map((mask) => pack([u32(mask), pieces.get(mask)!]))]),
  );
}

/**
 * Step 2, by trustee j once it has the bundle from every dealer (its own included): adds up the pieces per set.
 * The result is trustee j's threshold share; it replaces the original secret share, which should then be destroyed.
 */
export function combineThresholdBundles(schemeId: string, j: number, bundles: readonly Uint8Array[]): Uint8Array {
  const scheme = getScheme(schemeId);
  let m = 0;
  let k = 0;
  const bySet = new Map<number, Uint8Array[]>();
  for (const bundle of bundles) {
    const [magic, mB, kB, ...entries] = unpack(bundle);
    if (fromUtf8(magic) !== "UVTD1") throw new Error("not a threshold bundle");
    const bm = readU32(mB);
    const bk = readU32(kB);
    if (m === 0) {
      m = bm;
      k = bk;
    } else if (bm !== m || bk !== k) throw new Error("bundles disagree on m or k");
    for (const entry of entries) {
      const [maskB, piece] = unpack(entry);
      const mask = readU32(maskB);
      if (!(mask & (1 << j))) throw new Error("a bundle holds a piece for a set this trustee is not in");
      bySet.set(mask, [...(bySet.get(mask) ?? []), piece]);
    }
  }
  if (bundles.length !== m) throw new Error(`need a bundle from each of the ${m} dealers`);
  const mine = thresholdSets(m, k).filter((mask) => mask & (1 << j));
  const parts = mine.map((mask) => {
    const pieces = bySet.get(mask) ?? [];
    if (pieces.length !== m) throw new Error(`set ${mask} is missing pieces`);
    return pack([u32(mask), sumPieces(scheme, pieces)]);
  });
  return pack([utf8("UVTS1"), u32(m), u32(k), u32(j), ...parts]);
}

/** The sets a threshold share can decrypt for. */
export function thresholdShareSets(share: Uint8Array): { m: number; k: number; index: number; sets: number[] } {
  const [magic, mB, kB, jB, ...parts] = unpack(share);
  if (fromUtf8(magic) !== "UVTS1") throw new Error("not a threshold share");
  return { m: readU32(mB), k: readU32(kB), index: readU32(jB), sets: parts.map((p) => readU32(unpack(p)[0])) };
}

/**
 * Step 3, after voting: trustee j's partial decryption of the agreed encrypted sum for one set it belongs to. Each
 * set's partial is published once, by one present member (see `assignSets`); publishing it twice with fresh noise
 * would let the two be averaged.
 */
export function thresholdPartialDecrypt(schemeId: string, share: Uint8Array, mask: number, encryptedSum: Uint8Array): Uint8Array {
  const scheme = getScheme(schemeId);
  const [, , , , ...parts] = unpack(share);
  for (const part of parts) {
    const [maskB, summed] = unpack(part);
    if (readU32(maskB) === mask) return partial(scheme, summed, encryptedSum);
  }
  throw new Error(`this trustee is not in set ${mask}`);
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const fromUtf8 = (b: Uint8Array) => new TextDecoder().decode(b);
