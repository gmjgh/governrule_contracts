// Loads the Rust/WebAssembly build of the LWE scheme (crates/pqballot-wasm) and makes every LweScheme use it.
// The byte formats are the same, so ballots, keys and partial decryptions mix freely with the TypeScript code.
import type { LweParams } from "./lwe.js";
import { randomBytes } from "./math.js";

interface Exports {
  memory: WebAssembly.Memory;
  alloc(len: number): number;
  dealloc(ptr: number, len: number): void;
  free_result(ptr: number): void;
  random_len(op: number, params: number, slots: number): number;
  wasm_keygen(params: number, seed: number, slots: number, rnd: number, rndLen: number): number;
  wasm_encrypt(params: number, pk: number, pkLen: number, m: number, slots: number, rnd: number, rndLen: number): number;
  wasm_tally_add(params: number, acc: number, accLen: number, ct: number, ctLen: number, weight: number): number;
  wasm_partial_decrypt(params: number, secret: number, secretLen: number, ct: number, ctLen: number, rnd: number, rndLen: number): number;
  wasm_key_check(params: number, secret: number, secretLen: number, pk: number, pkLen: number): number;
}

/** The 48-byte parameter block both WebAssembly modules take: n, etaS, etaE, floodBits (u32), q, t (u128). */
export function paramsBytes(p: LweParams) {
  const b = new Uint8Array(48);
  const v = new DataView(b.buffer);
  v.setUint32(0, p.n, true);
  v.setUint32(4, p.etaS, true);
  v.setUint32(8, p.etaE, true);
  v.setUint32(12, p.floodBits, true);
  const u128 = (x: bigint, at: number) => {
    v.setBigUint64(at, x & 0xffffffffffffffffn, true);
    v.setBigUint64(at + 8, x >> 64n, true);
  };
  u128(p.q, 16);
  u128(p.t, 32);
  return b;
}

/** Shared buffer handling for both WebAssembly modules. */
export class WasmMemory {
  constructor(
    private readonly memory: () => WebAssembly.Memory,
    private readonly alloc: (len: number) => number,
    private readonly dealloc: (ptr: number, len: number) => void,
    private readonly freeResult: (ptr: number) => void,
  ) {}

  put(bytes: Uint8Array): [number, number] {
    const ptr = this.alloc(bytes.length);
    new Uint8Array(this.memory().buffer, ptr, Math.max(1, bytes.length)).set(bytes);
    return [ptr, bytes.length];
  }

  take(ptr: number): Uint8Array {
    const len = new DataView(this.memory().buffer).getUint32(ptr, true);
    const out = new Uint8Array(this.memory().buffer, ptr + 4, len).slice();
    this.freeResult(ptr);
    return out;
  }

  call(inputs: Uint8Array[], f: (ptrs: [number, number][]) => number): Uint8Array {
    const ptrs = inputs.map((b) => this.put(b));
    try {
      return this.take(f(ptrs));
    } finally {
      for (const [p, l] of ptrs) this.dealloc(p, l);
    }
  }
}

export class WasmLwe {
  private x!: Exports;
  private mem!: WasmMemory;
  constructor(private readonly module: WebAssembly.Module) {
    this.reset();
  }

  /** A trap leaves the instance's memory and stack in an unknown state, so a fresh instance replaces it. */
  private reset() {
    const x = new WebAssembly.Instance(this.module, {}).exports as unknown as Exports;
    this.x = x;
    this.mem = new WasmMemory(() => x.memory, x.alloc, x.dealloc, x.free_result);
  }

  private run(what: string, inputs: Uint8Array[], f: (ptrs: [number, number][]) => number): Uint8Array {
    let out: Uint8Array;
    try {
      out = this.mem.call(inputs, f);
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) this.reset();
      throw e;
    }
    if (out.length === 0) throw new Error(`${what}: input refused (malformed or the wrong size)`);
    return out;
  }

  static supports(p: LweParams) {
    return p.q < 1n << 127n && p.t <= 1n << 20n;
  }

  private randomLen(op: 0 | 1 | 2, p: LweParams, slots: number) {
    const [pp, pl] = this.mem.put(paramsBytes(p));
    try {
      return randomBytes(this.x.random_len(op, pp, slots));
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) this.reset();
      throw e;
    } finally {
      if (this.x) this.x.dealloc(pp, pl);
    }
  }

  keygen(p: LweParams, seed: Uint8Array, slots: number): Uint8Array {
    const rnd = this.randomLen(0, p, slots);
    return this.run("keygen", [paramsBytes(p), seed, rnd], ([[pp], [sp], [rp, rl]]) => this.x.wasm_keygen(pp, sp, slots, rp, rl));
  }

  encrypt(p: LweParams, pk: Uint8Array, m: readonly bigint[]): Uint8Array {
    const mb = new Uint8Array(m.length * 4);
    m.forEach((x, i) => new DataView(mb.buffer).setUint32(i * 4, Number(x), true));
    const rnd = this.randomLen(1, p, m.length);
    return this.run("encrypt", [paramsBytes(p), pk, mb, rnd], ([[pp], [kp, kl], [mp], [rp, rl]]) => this.x.wasm_encrypt(pp, kp, kl, mp, m.length, rp, rl));
  }

  tallyAdd(p: LweParams, acc: Uint8Array | null, ct: Uint8Array, weight: bigint): Uint8Array {
    // the Rust tally multiplies in u128: weight * (q - 1) must not overflow for q up to 2^107
    if (weight < 0n || weight > 1n << 20n) throw new Error("weight must be between 0 and 2^20 (one election's points)");
    return this.run("tally", [paramsBytes(p), acc ?? new Uint8Array(0), ct], ([[pp], [ap, al], [cp, cl]]) =>
      this.x.wasm_tally_add(pp, ap, acc ? al : 0, cp, cl, Number(weight)),
    );
  }

  /** Largest |E| in B - A S, or null when the shares do not decode or do not belong together. */
  keyShareError(p: LweParams, secret: Uint8Array, pk: Uint8Array): bigint | null {
    let out: Uint8Array;
    try {
      out = this.mem.call([paramsBytes(p), secret, pk], ([[pp], [sp, sl], [kp, kl]]) => this.x.wasm_key_check(pp, sp, sl, kp, kl));
    } catch (e) {
      if (e instanceof WebAssembly.RuntimeError) this.reset();
      throw e;
    }
    return out.length === 8 ? new DataView(out.buffer, out.byteOffset, 8).getBigUint64(0, true) : null;
  }

  partialDecrypt(p: LweParams, secret: Uint8Array, ct: Uint8Array, slots: number): Uint8Array {
    const rnd = this.randomLen(2, p, slots);
    return this.run("partial decryption", [paramsBytes(p), secret, ct, rnd], ([[pp], [sp, sl], [cp, cl], [rp, rl]]) => this.x.wasm_partial_decrypt(pp, sp, sl, cp, cl, rp, rl));
  }
}

let active: WasmLwe | null = null;

/** The loaded WebAssembly backend, or null when LWE runs in plain TypeScript. */
export function wasmBackend() {
  return active;
}

export async function loadWasmBytes(file: string, source?: BufferSource | Response | Promise<Response>): Promise<BufferSource> {
  if (source === undefined) {
    // Node only; the module name is built at run time so browser bundlers and type checks leave it alone
    const fsName = "node:fs/promises";
    const { readFile } = (await import(/* @vite-ignore */ fsName)) as { readFile: (u: URL) => Promise<Uint8Array<ArrayBuffer>> };
    return readFile(new URL(`../wasm/${file}`, import.meta.url));
  }
  if (source instanceof Response || source instanceof Promise) return (await source).arrayBuffer();
  return source;
}

/**
 * Loads the WebAssembly backend. In Node it reads wasm/pqballot.wasm from this package; in a browser pass the
 * file's bytes or a Response (for example fetch(url) with the URL of "@universitas/pqballot/wasm/pqballot.wasm").
 */
export async function initWasm(source?: BufferSource | Response | Promise<Response>): Promise<WasmLwe> {
  active = new WasmLwe(await WebAssembly.compile(await loadWasmBytes("pqballot.wasm", source)));
  return active;
}

/** Back to the plain TypeScript implementation (for comparisons and tests). */
export function disableWasm() {
  active = null;
}
