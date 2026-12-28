// Additively homomorphic public-key encryption from unstructured LWE (Regev / Lindner-Peikert matrix form).
//
//   A      n x n over Z_q, expanded from a public seed
//   S      n x L secret, small (centered binomial), the sum of the trustees' shares S_i
//   B      A S + E, the sum of the trustees' public shares B_i = A S_i + E_i
//   encrypt m in Z_t^L:   r, e1, e2 small;  c1 = r A + e1,  c2 = r B + e2 + floor(q/t) m
//   decrypt:              c2 - c1 S = floor(q/t) m + (r E + e2 - e1 S)
//
// Ciphertexts add, and multiply by small public integers (voting weights), with the noise growing accordingly.
// Decryption is n-of-n: every trustee publishes c1 S_i plus a large random "flooding" term that hides S_i.
import { expandRow, fromBytes, mod, randomBytes, sampleCbd, sampleFlood, toBytes, bitLength } from "./math.js";
import { pack, unpack } from "./container.js";

export interface LweParams {
  /** Short name that goes into the scheme id. */
  name: string;
  n: number;
  q: bigint;
  /** Plaintext modulus: every tally total must stay below it. */
  t: bigint;
  /** Centered binomial parameter for secrets and encryption randomness. */
  etaS: number;
  /** Centered binomial parameter for errors. */
  etaE: number;
  /** Partial decryptions add Gaussian noise with sigma 2^(floodBits - 3), cut at 2^floodBits, to hide the share. */
  floodBits: number;
  /** True for parameter sets that exist only for tests. */
  insecure?: boolean;
  /**
   * The public matrix A comes from a common reference string fixed per parameter set (crsSeed), not from a seed
   * chosen per election. The chain's ballot-proof check accepts only such keys, because it can then keep A in memory.
   */
  crs?: boolean;
  /** Where the parameters come from and what is still to be checked. */
  note: string;
}

export interface LwePublicKey {
  seed: Uint8Array;
  slots: number;
  b: bigint[]; // n * slots, row-major
}

export interface LweSecretShare {
  seed: Uint8Array;
  slots: number;
  s: Int32Array; // n * slots
}

export interface LweCiphertext {
  c1: bigint[]; // n
  c2: bigint[]; // slots
}

export const delta = (p: LweParams) => p.q / p.t;

export function newSeed() {
  return randomBytes(32);
}

/** One trustee's key share. Every trustee uses the same public seed (for A) and the same slot count. */
export function keygenShare(p: LweParams, seed: Uint8Array, slots: number) {
  const { n, q } = p;
  const s = sampleCbd(n * slots, p.etaS);
  const e = sampleCbd(n * slots, p.etaE);
  const sBig = Array.from(s, (x) => BigInt(x));
  const b: bigint[] = new Array(n * slots);
  for (let i = 0; i < n; i++) {
    const row = expandRow(seed, i, n, q);
    for (let l = 0; l < slots; l++) {
      let acc = BigInt(e[i * slots + l]);
      for (let j = 0; j < n; j++) {
        const sj = sBig[j * slots + l];
        if (sj !== 0n) acc += row[j] * sj;
      }
      b[i * slots + l] = mod(acc, q);
    }
  }
  return { secret: { seed, slots, s } as LweSecretShare, public: { seed, slots, b } as LwePublicKey };
}

/** Largest |E| in B - A S, or null when the shares disagree on the seed or the number of slots. */
export function keyShareError(p: LweParams, share: LweSecretShare, pk: LwePublicKey): bigint | null {
  const { n, q } = p;
  const L = share.slots;
  if (pk.slots !== L || !sameBytes(share.seed, pk.seed) || share.s.length !== n * L) return null;
  // a secret outside [-eta_s, eta_s] cannot be proven in a partial decryption and breaks the noise budget
  for (const sj of share.s) if (sj > p.etaS || sj < -p.etaS) return null;
  let worst = 0n;
  for (let i = 0; i < n; i++) {
    const row = expandRow(pk.seed, i, n, q);
    for (let l = 0; l < L; l++) {
      let acc = pk.b[i * L + l];
      for (let j = 0; j < n; j++) {
        const sj = share.s[j * L + l];
        if (sj !== 0) acc -= row[j] * BigInt(sj);
      }
      let e = mod(acc, q);
      if (e > q / 2n) e = q - e;
      if (e > worst) worst = e;
    }
  }
  return worst;
}

/** The joint public key is the sum of the trustees' public shares. */
export function combinePublicShares(p: LweParams, shares: readonly LwePublicKey[]): LwePublicKey {
  const [first] = shares;
  if (!first) throw new Error("no public shares");
  const b = first.b.slice();
  for (const sh of shares.slice(1)) {
    if (sh.slots !== first.slots || !sameBytes(sh.seed, first.seed)) throw new Error("public shares disagree on seed or slots");
    for (let k = 0; k < b.length; k++) b[k] = mod(b[k] + sh.b[k], p.q);
  }
  return { seed: first.seed, slots: first.slots, b };
}

export function encrypt(p: LweParams, pk: LwePublicKey, m: readonly bigint[]): LweCiphertext {
  const { n, q } = p;
  const L = pk.slots;
  if (m.length !== L) throw new Error(`plaintext must have ${L} slots`);
  const r = sampleCbd(n, p.etaS);
  const e1 = sampleCbd(n, p.etaE);
  const e2 = sampleCbd(L, p.etaE);
  const c1: bigint[] = Array.from(e1, (x) => BigInt(x));
  const c2: bigint[] = m.map((v, l) => {
    if (v < 0n || v >= p.t) throw new Error("plaintext value out of range");
    return BigInt(e2[l]) + delta(p) * v;
  });
  for (let i = 0; i < n; i++) {
    const ri = r[i];
    if (ri === 0) continue;
    const rb = BigInt(ri);
    const row = expandRow(pk.seed, i, n, q);
    for (let j = 0; j < n; j++) c1[j] += rb * row[j];
    for (let l = 0; l < L; l++) c2[l] += rb * pk.b[i * L + l];
  }
  return { c1: c1.map((x) => mod(x, q)), c2: c2.map((x) => mod(x, q)) };
}

/** acc + w * ct, the step of a weighted tally. */
export function addScaled(p: LweParams, acc: LweCiphertext | null, ct: LweCiphertext, w: bigint): LweCiphertext {
  const { q } = p;
  if (!acc) return { c1: ct.c1.map((x) => mod(x * w, q)), c2: ct.c2.map((x) => mod(x * w, q)) };
  return { c1: acc.c1.map((x, j) => mod(x + ct.c1[j] * w, q)), c2: acc.c2.map((x, l) => mod(x + ct.c2[l] * w, q)) };
}

/** A trustee's partial decryption: c1 S_i plus flooding noise. */
export function partialDecrypt(p: LweParams, share: LweSecretShare, ct: LweCiphertext): bigint[] {
  const { n, q } = p;
  const L = share.slots;
  const flood = sampleFlood(L, p.floodBits);
  const out: bigint[] = [];
  for (let l = 0; l < L; l++) {
    let acc = flood[l];
    for (let j = 0; j < n; j++) {
      const sj = share.s[j * L + l];
      if (sj !== 0) acc += ct.c1[j] * BigInt(sj);
    }
    out.push(mod(acc, q));
  }
  return out;
}

/**
 * Combines all partial decryptions. Returns the plaintext slots and the largest distance from a clean encoding,
 * in bits: a value close to log2(q/t) means the noise budget is used up and the result must not be trusted.
 */
export function combine(p: LweParams, ct: LweCiphertext, partials: readonly bigint[][]) {
  const { q, t } = p;
  const values: bigint[] = [];
  let worst = 0n;
  ct.c2.forEach((c2, l) => {
    let v = c2;
    for (const d of partials) v -= d[l];
    v = mod(v, q);
    // BFV-style rounding of v * t / q. With q = 1 (mod t), sums that wrap around t (as the random shares of a
    // hybrid ballot do) cost at most one unit of noise per wrap.
    const full = (2n * v * t + q) / (2n * q);
    let e = mod(v - full * delta(p), q);
    if (e > q / 2n) e = q - e;
    if (e > worst) worst = e;
    values.push(full % t);
  });
  return { values, noiseBits: worst === 0n ? 0 : bitLength(worst), budgetBits: bitLength(delta(p) / 2n) };
}

// ---------------------------------------------------------------- serialization

const u32 = (x: number) => {
  const b = new Uint8Array(4);
  new DataView(b.buffer).setUint32(0, x);
  return b;
};
const readU32 = (b: Uint8Array) => new DataView(b.buffer, b.byteOffset, 4).getUint32(0);

export const encodePublicKey = (p: LweParams, pk: LwePublicKey) => pack([pk.seed, u32(pk.slots), toBytes(pk.b, p.q)]);
export function decodePublicKey(p: LweParams, bytes: Uint8Array): LwePublicKey {
  const [seed, slots, b] = unpack(bytes);
  const L = readU32(slots);
  return { seed: seed.slice(), slots: L, b: fromBytes(b, p.n * L, p.q) };
}

export function encodeSecretShare(share: LweSecretShare): Uint8Array {
  const s = new Uint8Array(share.s.length);
  share.s.forEach((v, i) => (s[i] = v & 0xff)); // values are small; stored as signed bytes
  return pack([share.seed, u32(share.slots), s]);
}
export function decodeSecretShare(bytes: Uint8Array): LweSecretShare {
  const [seed, slots, s] = unpack(bytes);
  return { seed: seed.slice(), slots: readU32(slots), s: Int32Array.from(new Int8Array(s.buffer, s.byteOffset, s.length)) };
}

export const encodeCiphertext = (p: LweParams, ct: LweCiphertext) => pack([u32(ct.c2.length), toBytes([...ct.c1, ...ct.c2], p.q)]);
export function decodeCiphertext(p: LweParams, bytes: Uint8Array): LweCiphertext {
  const [slots, body] = unpack(bytes);
  const L = readU32(slots);
  const all = fromBytes(body, p.n + L, p.q);
  return { c1: all.slice(0, p.n), c2: all.slice(p.n) };
}

export const encodePartial = (p: LweParams, d: readonly bigint[]) => toBytes(d, p.q);
export const decodePartial = (p: LweParams, bytes: Uint8Array, slots: number) => fromBytes(bytes, slots, p.q);

function sameBytes(a: Uint8Array, b: Uint8Array) {
  return a.length === b.length && a.every((x, i) => x === b[i]);
}
