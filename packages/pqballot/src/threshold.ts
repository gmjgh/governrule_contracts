// k-of-m trustees with one short key per set of trustees (replicated secret sharing with short pieces).
//
// For every set T of m - k + 1 trustees there is a key share of its own: its lowest-numbered member (the set's
// dealer) generates an ordinary key pair (R_T, B_T = A R_T + E_T) and sends R_T to the other members. The election's
// public key is the sum of the sets' public shares, B = sum_T B_T, so its secret is S = sum_T R_T. Any k trustees
// hold a member of every set (each set has m - k + 1 members), so they can publish c1 R_T plus flooding noise for
// every set, and the partials add up to c1 S plus the noise, as with all trustees. Fewer than k trustees miss at
// least one set entirely, and that set's R_T stays hidden behind its public share B_T (LWE).
//
// Because every piece is an ordinary short key share with a public half:
// - a trustee checks each piece it receives against B_T (B_T - A R_T must be small) and so can name a dealer who
//   sends a wrong piece;
// - the publisher of a set's partial decryption proves it correct against B_T (stark.ts, provePartialDecryption),
//   exactly as a trustee does in an election where everyone decrypts.
// An earlier version split each trustee's share into uniform additive pieces; uniform pieces have no short public
// half, so neither check was possible (spec, section 15).
//
// The pieces must reach each member over an authenticated, encrypted channel (for example ML-KEM with AES-GCM),
// which this module does not provide. The number of sets is C(m, k - 1), so the scheme suits small trustee groups.
import { pack, unpack } from "./container.js";
import { getScheme } from "./scheme.js";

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

/** The dealer of a set: its lowest-numbered member. */
export function setDealer(mask: number): number {
  for (let i = 0; i < MAX_TRUSTEES; i++) if (mask & (1 << i)) return i;
  throw new Error("empty set");
}

// ---------------------------------------------------------------- the trustees' steps

export interface SetKeys {
  /** The public share B_T of each set this trustee deals, to be published (the election key adds them up). */
  publicShares: Map<number, Uint8Array>;
  /** bundles[i] must reach trustee i privately: the secret shares R_T of the sets this trustee deals that contain i. */
  bundles: Uint8Array[];
}

/**
 * Step 1, by trustee j before the election: generates the key share of every set it deals (the sets whose
 * lowest-numbered member is j). `setup` is the election's public setup (for LWE over the CRS, the CRS seed).
 */
export function dealSetKeys(schemeId: string, setup: Uint8Array, slots: number, m: number, k: number, j: number): SetKeys {
  const scheme = getScheme(schemeId);
  const dealt = thresholdSets(m, k).filter((mask) => setDealer(mask) === j);
  const publicShares = new Map<number, Uint8Array>();
  const secrets = new Map<number, Uint8Array>();
  for (const mask of dealt) {
    const key = scheme.keygenShare(setup, slots);
    publicShares.set(mask, key.public);
    secrets.set(mask, key.secret);
  }
  const bundles = Array.from({ length: m }, (_, i) =>
    pack([utf8("UVTD2"), u32(m), u32(k), u32(j), ...dealt.filter((mask) => mask & (1 << i)).map((mask) => pack([u32(mask), secrets.get(mask)!]))]),
  );
  return { publicShares, bundles };
}

/** The election's public key: the sum of every set's public share, in the order of the sets. */
export function thresholdPublicKey(schemeId: string, m: number, k: number, publicShares: ReadonlyMap<number, Uint8Array>): Uint8Array {
  const sets = thresholdSets(m, k);
  const missing = sets.filter((mask) => !publicShares.has(mask));
  if (missing.length) throw new Error(`no public share for sets ${missing.join(", ")}`);
  return getScheme(schemeId).combinePublicShares(sets.map((mask) => publicShares.get(mask)!));
}

/** Thrown when a dealer sent a key share that does not match the public share it published. */
export class BadDealerError extends Error {
  constructor(readonly dealer: number, readonly mask: number, reason: string) {
    super(`trustee ${dealer} sent a key share for set ${mask} that ${reason}`);
  }
}

/**
 * Step 2, by trustee j once it has a bundle from every dealer of a set that contains j: checks every key share
 * against the published public shares and keeps them. Throws BadDealerError naming the dealer of a share that
 * does not match, which the trustee can show to the others.
 */
export function combineThresholdBundles(schemeId: string, j: number, bundles: readonly Uint8Array[], publicShares: ReadonlyMap<number, Uint8Array>): Uint8Array {
  const scheme = getScheme(schemeId);
  let m = 0;
  let k = 0;
  const got = new Map<number, Uint8Array>();
  for (const bundle of bundles) {
    const [magic, mB, kB, dB, ...entries] = unpack(bundle);
    if (fromUtf8(magic) !== "UVTD2") throw new Error("not a threshold bundle (UVTD2)");
    const bm = readU32(mB);
    const bk = readU32(kB);
    const dealer = readU32(dB);
    if (m === 0) {
      m = bm;
      k = bk;
    } else if (bm !== m || bk !== k) throw new Error("bundles disagree on m or k");
    for (const entry of entries) {
      const [maskB, secret] = unpack(entry);
      const mask = readU32(maskB);
      if (!(mask & (1 << j))) throw new Error("a bundle holds a key share for a set this trustee is not in");
      if (setDealer(mask) !== dealer) throw new BadDealerError(dealer, mask, "it does not deal");
      const pub = publicShares.get(mask);
      if (!pub) throw new Error(`no public share for set ${mask}`);
      const bad = scheme.checkKeyShare(secret, pub);
      if (bad) throw new BadDealerError(dealer, mask, `does not fit its public share: ${bad}`);
      got.set(mask, secret.slice());
    }
  }
  if (m === 0) throw new Error("no bundles");
  const mine = thresholdSets(m, k).filter((mask) => mask & (1 << j));
  const missing = mine.filter((mask) => !got.has(mask));
  if (missing.length) throw new Error(`no key share for sets ${missing.join(", ")}`);
  return pack([utf8("UVTS2"), u32(m), u32(k), u32(j), ...mine.map((mask) => pack([u32(mask), got.get(mask)!]))]);
}

function parseShare(share: Uint8Array) {
  const [magic, mB, kB, jB, ...parts] = unpack(share);
  if (fromUtf8(magic) !== "UVTS2") throw new Error("not a threshold share (UVTS2)");
  const sets = new Map(parts.map((p) => {
    const [maskB, secret] = unpack(p);
    return [readU32(maskB), secret] as const;
  }));
  return { m: readU32(mB), k: readU32(kB), index: readU32(jB), sets };
}

/** The sets a threshold share can decrypt for. */
export function thresholdShareSets(share: Uint8Array): { m: number; k: number; index: number; sets: number[] } {
  const s = parseShare(share);
  return { m: s.m, k: s.k, index: s.index, sets: [...s.sets.keys()] };
}

/** The secret key share of one set, for example to prove a partial decryption (provePartialDecryption). */
export function thresholdSetSecret(share: Uint8Array, mask: number): Uint8Array {
  const secret = parseShare(share).sets.get(mask);
  if (!secret) throw new Error(`this trustee is not in set ${mask}`);
  return secret;
}

/**
 * Step 3, after voting: trustee j's partial decryption of the agreed encrypted sum for one set it belongs to. Each
 * set's partial is published once, by one present member (see `assignSets`); publishing it twice with fresh noise
 * would let the two be averaged.
 */
export function thresholdPartialDecrypt(schemeId: string, share: Uint8Array, mask: number, encryptedSum: Uint8Array): Uint8Array {
  return getScheme(schemeId).partialDecrypt(thresholdSetSecret(share, mask), encryptedSum);
}

const utf8 = (s: string) => new TextEncoder().encode(s);
const fromUtf8 = (b: Uint8Array) => new TextDecoder().decode(b);
