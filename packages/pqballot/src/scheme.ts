// Crypto agility: every ballot names its scheme, and schemes are looked up in a registry. A new scheme (bigger
// parameters, another assumption, or a hybrid of two) is added by registering it here and, on chain, in
// CryptoSchemeRegistry by a governance vote. Elections pin the scheme they were created with.
import { keccak_256 } from "@noble/hashes/sha3";
import * as lwe from "./lwe.js";
import { pack, unpack, utf8, fromUtf8, hex } from "./container.js";
import { mod, randomBytes } from "./math.js";
import { WasmLwe, paramsBytes, wasmBackend } from "./wasm.js";

export interface DecryptResult {
  values: bigint[];
  /** Bits of noise left in the worst slot, and the bits available before decryption fails. */
  noiseBits: number;
  budgetBits: number;
}

export interface BallotScheme {
  readonly id: string;
  /** Every total must stay below this. */
  readonly plaintextModulus: bigint;
  /** Canonical description; its keccak256 is the paramsHash stored on chain. */
  describe(): Record<string, unknown>;
  /** Public randomness all trustees of one election share (for LWE, the seed of the matrix A). */
  newSetup(): Uint8Array;
  keygenShare(setup: Uint8Array, slots: number): { secret: Uint8Array; public: Uint8Array };
  combinePublicShares(shares: readonly Uint8Array[]): Uint8Array;
  encrypt(publicKey: Uint8Array, plaintext: readonly bigint[]): Uint8Array;
  /** Null when the ciphertext decodes for this scheme with `slots` candidates, otherwise the reason it does not. */
  checkCiphertext(ciphertext: Uint8Array, slots: number): string | null;
  /** Sum of weight * ciphertext over all ballots. */
  tally(ballots: readonly { ciphertext: Uint8Array; weight: bigint }[]): Uint8Array;
  partialDecrypt(secret: Uint8Array, encryptedSum: Uint8Array): Uint8Array;
  /**
   * Null when `secret` is the secret half of the public share `publicShare` (for LWE: same seed and slots, and
   * B - A S has no coefficient above etaE), otherwise the reason. A trustee runs this on every key share it receives.
   */
  checkKeyShare(secret: Uint8Array, publicShare: Uint8Array): string | null;
  combine(encryptedSum: Uint8Array, partials: readonly Uint8Array[]): DecryptResult;
}

export function paramsHash(scheme: BallotScheme): `0x${string}` {
  return hex(keccak_256(utf8(canonicalJson(scheme.describe()))));
}

export function schemeIdHash(id: string): `0x${string}` {
  return hex(keccak_256(utf8(id)));
}

function canonicalJson(v: unknown): string {
  if (typeof v === "bigint") return JSON.stringify(v.toString());
  if (Array.isArray(v)) return `[${v.map(canonicalJson).join(",")}]`;
  if (v && typeof v === "object") {
    return `{${Object.keys(v as object)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonicalJson((v as Record<string, unknown>)[k])}`)
      .join(",")}}`;
  }
  return JSON.stringify(v);
}

// ---------------------------------------------------------------- LWE

export class LweScheme implements BallotScheme {
  readonly id: string;
  readonly plaintextModulus: bigint;
  constructor(readonly params: lwe.LweParams) {
    this.id = `lwe-regev-v1:${params.name}`;
    this.plaintextModulus = params.t;
  }
  describe() {
    const { n, q, t, etaS, etaE, floodBits, insecure, crs } = this.params;
    return { family: "lwe-regev", version: 1, n, q, t, etaS, etaE, floodBits, flood: "gaussian-sigma-2^(floodBits-3)-cut-8sigma", setup: crs ? "crs-v1" : "per-election", insecure: Boolean(insecure) };
  }
  newSetup() {
    return this.params.crs ? crsSeed(this.params) : lwe.newSeed();
  }
  /** The WebAssembly backend when it is loaded (initWasm) and fits these parameters. */
  private fast() {
    const w = wasmBackend();
    return w && WasmLwe.supports(this.params) ? w : null;
  }
  keygenShare(setup: Uint8Array, slots: number) {
    const w = this.fast();
    if (w) {
      const [secret, pub] = unpack(w.keygen(this.params, setup, slots));
      return { secret: secret.slice(), public: pub.slice() };
    }
    const k = lwe.keygenShare(this.params, setup, slots);
    return { secret: lwe.encodeSecretShare(k.secret), public: lwe.encodePublicKey(this.params, k.public) };
  }
  combinePublicShares(shares: readonly Uint8Array[]) {
    return lwe.encodePublicKey(this.params, lwe.combinePublicShares(this.params, shares.map((s) => lwe.decodePublicKey(this.params, s))));
  }
  encrypt(publicKey: Uint8Array, plaintext: readonly bigint[]) {
    const w = this.fast();
    if (w) return w.encrypt(this.params, publicKey, plaintext);
    return lwe.encodeCiphertext(this.params, lwe.encrypt(this.params, lwe.decodePublicKey(this.params, publicKey), plaintext));
  }
  checkCiphertext(ciphertext: Uint8Array, slots: number) {
    try {
      const ct = lwe.decodeCiphertext(this.params, ciphertext);
      return ct.c2.length === slots ? null : `ballot has ${ct.c2.length} candidates, the election has ${slots}`;
    } catch (e) {
      return `malformed ciphertext: ${(e as Error).message}`;
    }
  }
  tally(ballots: readonly { ciphertext: Uint8Array; weight: bigint }[]) {
    const w = this.fast();
    if (w) {
      let accBytes: Uint8Array | null = null;
      for (const b of ballots) accBytes = w.tallyAdd(this.params, accBytes, b.ciphertext, b.weight);
      if (!accBytes) throw new Error("no ballots");
      return accBytes;
    }
    let acc: lwe.LweCiphertext | null = null;
    for (const b of ballots) acc = lwe.addScaled(this.params, acc, lwe.decodeCiphertext(this.params, b.ciphertext), b.weight);
    if (!acc) throw new Error("no ballots");
    return lwe.encodeCiphertext(this.params, acc);
  }
  partialDecrypt(secret: Uint8Array, encryptedSum: Uint8Array) {
    const share = lwe.decodeSecretShare(secret);
    const w = this.fast();
    if (w) return w.partialDecrypt(this.params, secret, encryptedSum, share.slots);
    return lwe.encodePartial(this.params, lwe.partialDecrypt(this.params, share, lwe.decodeCiphertext(this.params, encryptedSum)));
  }
  checkKeyShare(secret: Uint8Array, publicShare: Uint8Array) {
    const w = this.fast();
    let worst: bigint | null;
    if (w) {
      worst = w.keyShareError(this.params, secret, publicShare);
    } else {
      worst = null;
      try {
        worst = lwe.keyShareError(this.params, lwe.decodeSecretShare(secret), lwe.decodePublicKey(this.params, publicShare));
      } catch {
        worst = null;
      }
    }
    if (worst === null) return "the key share does not decode or does not belong to this public share";
    return worst <= BigInt(this.params.etaE) ? null : `the key share does not match its public share (an error of ${worst}, more than ${this.params.etaE})`;
  }
  combine(encryptedSum: Uint8Array, partials: readonly Uint8Array[]) {
    const ct = lwe.decodeCiphertext(this.params, encryptedSum);
    return lwe.combine(this.params, ct, partials.map((p) => lwe.decodePartial(this.params, p, ct.c2.length)));
  }
}

// ---------------------------------------------------------------- hybrid

/**
 * Splits every vote into two random shares, m = m1 + m2 (mod t), and encrypts m1 with one scheme and m2 with the
 * other. Each share alone is uniformly random, so learning a vote needs breaking both schemes. This is the
 * defence for ballots that stay on a public chain forever: if one scheme is broken later, the other still hides
 * the votes. Both schemes must use the same plaintext modulus.
 */
export class HybridScheme implements BallotScheme {
  readonly id: string;
  readonly plaintextModulus: bigint;
  constructor(readonly first: BallotScheme, readonly second: BallotScheme) {
    if (first.plaintextModulus !== second.plaintextModulus) throw new Error("hybrid parts need the same plaintext modulus");
    this.id = `hybrid(${first.id}+${second.id})`;
    this.plaintextModulus = first.plaintextModulus;
  }
  describe() {
    return { family: "hybrid-additive-split", version: 1, parts: [this.first.describe(), this.second.describe()] };
  }
  newSetup() {
    return pack([this.first.newSetup(), this.second.newSetup()]);
  }
  keygenShare(setup: Uint8Array, slots: number) {
    const [a, b] = unpack(setup);
    const ka = this.first.keygenShare(a, slots);
    const kb = this.second.keygenShare(b, slots);
    return { secret: pack([ka.secret, kb.secret]), public: pack([ka.public, kb.public]) };
  }
  combinePublicShares(shares: readonly Uint8Array[]) {
    const split = shares.map(unpack);
    return pack([this.first.combinePublicShares(split.map((s) => s[0])), this.second.combinePublicShares(split.map((s) => s[1]))]);
  }
  encrypt(publicKey: Uint8Array, plaintext: readonly bigint[]) {
    const [pa, pb] = unpack(publicKey);
    const t = this.plaintextModulus;
    const share1 = plaintext.map(() => uniformBelow(t));
    const share2 = plaintext.map((m, i) => mod(m - share1[i], t));
    return pack([this.first.encrypt(pa, share1), this.second.encrypt(pb, share2)]);
  }
  checkCiphertext(ciphertext: Uint8Array, slots: number) {
    let parts: Uint8Array[];
    try {
      parts = unpack(ciphertext);
    } catch (e) {
      return `malformed hybrid ciphertext: ${(e as Error).message}`;
    }
    if (parts.length !== 2) return "a hybrid ciphertext has two parts";
    return this.first.checkCiphertext(parts[0], slots) ?? this.second.checkCiphertext(parts[1], slots);
  }
  tally(ballots: readonly { ciphertext: Uint8Array; weight: bigint }[]) {
    const split = ballots.map((b) => ({ parts: unpack(b.ciphertext), weight: b.weight }));
    return pack([
      this.first.tally(split.map((s) => ({ ciphertext: s.parts[0], weight: s.weight }))),
      this.second.tally(split.map((s) => ({ ciphertext: s.parts[1], weight: s.weight }))),
    ]);
  }
  partialDecrypt(secret: Uint8Array, encryptedSum: Uint8Array) {
    const [sa, sb] = unpack(secret);
    const [ca, cb] = unpack(encryptedSum);
    return pack([this.first.partialDecrypt(sa, ca), this.second.partialDecrypt(sb, cb)]);
  }
  checkKeyShare(secret: Uint8Array, publicShare: Uint8Array) {
    let s: Uint8Array[], k: Uint8Array[];
    try {
      s = unpack(secret);
      k = unpack(publicShare);
    } catch {
      return "the key share does not decode";
    }
    if (s.length !== 2 || k.length !== 2) return "a hybrid key share has two parts";
    return this.first.checkKeyShare(s[0], k[0]) ?? this.second.checkKeyShare(s[1], k[1]);
  }
  combine(encryptedSum: Uint8Array, partials: readonly Uint8Array[]) {
    const [ca, cb] = unpack(encryptedSum);
    const split = partials.map(unpack);
    const a = this.first.combine(ca, split.map((p) => p[0]));
    const b = this.second.combine(cb, split.map((p) => p[1]));
    return {
      values: a.values.map((v, i) => mod(v + b.values[i], this.plaintextModulus)),
      // report the part with less noise margin left
      ...(a.budgetBits - a.noiseBits <= b.budgetBits - b.noiseBits
        ? { noiseBits: a.noiseBits, budgetBits: a.budgetBits }
        : { noiseBits: b.noiseBits, budgetBits: b.budgetBits }),
    };
  }
}

function uniformBelow(t: bigint): bigint {
  const bytes = Math.ceil(t.toString(2).length / 8) + 8;
  let v = 0n;
  for (const x of randomBytes(bytes)) v = (v << 8n) | BigInt(x);
  return v % t;
}

// ---------------------------------------------------------------- parameter sets and registry

// Totals up to 1,048,575 weight points (precision P = 10^6 fits). Every q below is a prime with q = 1 (mod t), so
// plaintext sums that wrap around t decode cleanly, which the hybrid scheme relies on.
const T = 1n << 20n;

/** keccak256("universitas-lwe-crs-v1" || 48-byte parameter block), as crs_seed in crates/pqballot-stark. */
export function crsSeed(p: lwe.LweParams): Uint8Array {
  const label = new TextEncoder().encode("universitas-lwe-crs-v1");
  const params = paramsBytes(p);
  const input = new Uint8Array(label.length + params.length);
  input.set(label);
  input.set(params, label.length);
  return keccak_256(input);
}

export const LWE_PARAMS = {
  /** Tiny and fast. Only for tests: offers no security. */
  dev: { name: "dev-n128", n: 128, q: 2305843009211596801n /* 2^61 - 2^21 + 1 */, t: T, etaS: 1, etaE: 2, floodBits: 30, insecure: true, note: "Test parameters, no security." },
  /**
   * n = 2048, log q = 54: about 128-bit classical security for small secrets according to the Homomorphic
   * Encryption Standard tables, slightly less against quantum attacks. Not for real elections: the flooding noise is
   * no larger than the tally noise, so it hides little of a trustee's share. Kept for benchmarks.
   */
  n2048: {
    name: "n2048-q54",
    n: 2048,
    q: 18014398492704769n, // 2^54 - 2^24 + 1, prime, = 1 mod 2^20
    t: T,
    etaS: 1,
    etaE: 21,
    floodBits: 26,
    insecure: true,
    note: "Benchmarks only: no flooding margin over the tally noise.",
  },
  /**
   * n = 4096 over the Goldilocks prime 2^64 - 2^32 + 1, the field of the ballot proofs, so ballots of this scheme
   * can carry a zero-knowledge validity proof. log q = 64 is well inside the HE Standard's 128-bit bound for n = 4096;
   * the flooding sigma (2^37) is about 2^12 times the tally noise of a typical electorate (spec, section 13.5).
   */
  n4096goldilocks: {
    name: "n4096-goldilocks",
    n: 4096,
    q: 0xffffffff00000001n,
    t: T,
    etaS: 1,
    etaE: 21,
    floodBits: 40,
    crs: true,
    note: "Candidate for proven ballots. Confirm with the lattice estimator.",
  },
  /** Goldilocks test set for fast proof tests. No security. */
  devGoldilocks: { name: "dev-goldilocks-n64", n: 64, q: 0xffffffff00000001n, t: T, etaS: 1, etaE: 21, floodBits: 40, insecure: true, crs: true, note: "Test parameters, no security." },
  /** n = 4096, log q = 100: within the HE Standard's quantum 128-bit bound, and room for 64-bit noise flooding. */
  n4096: {
    name: "n4096-q100",
    n: 4096,
    q: 1267650600228229401496702156801n, // 2^100 - 2^20 + 1, prime, = 1 mod 2^20
    t: T,
    etaS: 1,
    etaE: 21,
    floodBits: 64,
    note: "Candidate default. Confirm with the lattice estimator for plain LWE with these distributions.",
  },
} satisfies Record<string, lwe.LweParams>;

const registry = new Map<string, BallotScheme>();

export function registerScheme(scheme: BallotScheme): BallotScheme {
  registry.set(scheme.id, scheme);
  return scheme;
}

export function getScheme(id: string): BallotScheme {
  const s = registry.get(id);
  if (!s) throw new Error(`unknown ballot scheme: ${id}`);
  return s;
}

export function listSchemes() {
  return [...registry.values()].map((s) => ({ id: s.id, idHash: schemeIdHash(s.id), paramsHash: paramsHash(s), description: s.describe() }));
}

export const schemes = {
  dev: registerScheme(new LweScheme(LWE_PARAMS.dev)),
  n2048: registerScheme(new LweScheme(LWE_PARAMS.n2048)),
  n4096: registerScheme(new LweScheme(LWE_PARAMS.n4096)),
  /** Ballots of these two can carry a validity proof (see stark.ts). */
  n4096goldilocks: registerScheme(new LweScheme(LWE_PARAMS.n4096goldilocks)),
  devGoldilocks: registerScheme(new LweScheme(LWE_PARAMS.devGoldilocks)),
};
export const hybridSchemes = {
  /** Two independent dev keys: for testing the hybrid path only. */
  dev: registerScheme(new HybridScheme(schemes.dev, new LweScheme({ ...LWE_PARAMS.dev, name: "dev-n96", n: 96 }))),
  /**
   * The candidate production default for elections without proofs: votes split across two independent LWE
   * instances, both at n = 4096 so that each keeps a real flooding margin.
   */
  n4096pair: registerScheme(new HybridScheme(schemes.n4096, schemes.n4096goldilocks)),
};

// ---------------------------------------------------------------- envelopes

const MAGIC = utf8("UVB1");

/** A ballot as it goes on chain: magic, scheme id, ciphertext. */
export function encodeBallot(schemeId: string, ciphertext: Uint8Array) {
  return pack([MAGIC, utf8(schemeId), ciphertext]);
}

export function decodeBallot(bytes: Uint8Array) {
  const [magic, id, ciphertext] = unpack(bytes);
  if (fromUtf8(magic) !== "UVB1") throw new Error("not a Universitas ballot");
  return { schemeId: fromUtf8(id), ciphertext };
}

export { fromUtf8, utf8 };
