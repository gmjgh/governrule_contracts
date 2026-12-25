// Arithmetic and sampling for LWE over Z_q, with q a prime given as a bigint.
import { shake128 } from "@noble/hashes/sha3";

export const mod = (a: bigint, q: bigint) => {
  const r = a % q;
  return r < 0n ? r + q : r;
};

export function bitLength(q: bigint) {
  return q.toString(2).length;
}

export function byteLength(q: bigint) {
  return Math.ceil(bitLength(q) / 8);
}

export function randomBytes(n: number): Uint8Array {
  const out = new Uint8Array(n);
  // getRandomValues takes at most 65,536 bytes per call
  for (let i = 0; i < n; i += 65_536) globalThis.crypto.getRandomValues(out.subarray(i, Math.min(n, i + 65_536)));
  return out;
}

/** Centered binomial distribution with parameter eta: sum of eta coin pairs, in [-eta, eta]. */
export function sampleCbd(count: number, eta: number): Int32Array {
  const bits = randomBytes(Math.ceil((count * 2 * eta) / 8));
  const out = new Int32Array(count);
  let bit = 0;
  const next = () => {
    const v = (bits[bit >> 3] >> (bit & 7)) & 1;
    bit++;
    return v;
  };
  for (let i = 0; i < count; i++) {
    let a = 0;
    let b = 0;
    for (let k = 0; k < eta; k++) {
      a += next();
      b += next();
    }
    out[i] = a - b;
  }
  return out;
}

/**
 * Noise for flooding partial decryptions: a rounded Gaussian with sigma = 2^(boundBits - 3), cut at |f| < 2^boundBits
 * (eight sigma, so the cut changes the distribution by less than 2^-49 per value). A Gaussian, not a uniform
 * distribution, because the Rényi-divergence argument for the protocol's small flooding margin is stated for
 * Gaussian flooding (docs/encrypted-ballot-spec.md, section 13.5).
 * The Gaussian comes from Box-Muller in double precision; below 2^30 * sigma-units it is filled with uniform bits.
 */
export function sampleFlood(count: number, boundBits: number): bigint[] {
  const s = boundBits - 3;
  const bound = 1n << BigInt(boundBits);
  const out: bigint[] = [];
  const unit = () => {
    const b = randomBytes(8);
    // 53 random bits in (0, 1]
    const hi = ((b[0] << 21) | (b[1] << 13) | (b[2] << 5) | (b[3] >> 3)) >>> 0;
    const lo = ((b[4] << 16) | (b[5] << 8) | b[6]) >>> 0;
    return (hi * 2 ** 24 + lo + 1) / 2 ** 53;
  };
  while (out.length < count) {
    const z = Math.sqrt(-2 * Math.log(unit())) * Math.cos(2 * Math.PI * unit());
    let f: bigint;
    if (s <= 30) {
      f = BigInt(Math.round(z * 2 ** s));
    } else {
      const shift = BigInt(s - 30);
      let low = 0n;
      for (const x of randomBytes(Math.ceil((s - 30) / 8) + 1)) low = (low << 8n) | BigInt(x);
      low %= 1n << shift;
      f = (BigInt(Math.round(z * 2 ** 30)) << shift) + low - (1n << (shift - 1n));
    }
    if (f < bound && f > -bound) out.push(f); // strict: a proof of correct decryption bounds |f| by 2^boundBits - 1
  }
  return out;
}

/**
 * Row i of the public matrix A (n x n), expanded from a 32-byte seed with SHAKE128 and rejection sampling, so the
 * matrix never has to be stored or sent.
 */
export function expandRow(seed: Uint8Array, row: number, n: number, q: bigint): bigint[] {
  const k = byteLength(q);
  const bits = bitLength(q);
  const mask = (1n << BigInt(bits)) - 1n;
  const xof = shake128.create({}).update(seed).update(new Uint8Array([row & 0xff, (row >> 8) & 0xff, (row >> 16) & 0xff, (row >> 24) & 0xff]));
  const out: bigint[] = new Array(n);
  let filled = 0;
  while (filled < n) {
    const need = (n - filled) * k + 16 * k;
    const buf = xof.xof(need);
    for (let off = 0; off + k <= buf.length && filled < n; off += k) {
      let v = 0n;
      let i = off;
      for (; i + 4 <= off + k; i += 4) v = (v << 32n) | BigInt(((buf[i] << 24) | (buf[i + 1] << 16) | (buf[i + 2] << 8) | buf[i + 3]) >>> 0);
      for (; i < off + k; i++) v = (v << 8n) | BigInt(buf[i]);
      v &= mask;
      if (v < q) out[filled++] = v;
    }
  }
  return out;
}

export function toBytes(values: readonly bigint[], q: bigint): Uint8Array {
  const k = byteLength(q);
  const out = new Uint8Array(values.length * k);
  values.forEach((v, idx) => {
    let x = v;
    for (let j = k - 1; j >= 0; j--) {
      out[idx * k + j] = Number(x & 0xffn);
      x >>= 8n;
    }
  });
  return out;
}

export function fromBytes(bytes: Uint8Array, count: number, q: bigint): bigint[] {
  const k = byteLength(q);
  if (bytes.length !== count * k) throw new Error(`expected ${count * k} bytes, got ${bytes.length}`);
  const out: bigint[] = new Array(count);
  for (let idx = 0; idx < count; idx++) {
    let v = 0n;
    for (let j = 0; j < k; j++) v = (v << 8n) | BigInt(bytes[idx * k + j]);
    if (v >= q) throw new Error("element out of range");
    out[idx] = v;
  }
  return out;
}
