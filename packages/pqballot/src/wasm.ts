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
}

export class WasmLwe {
  constructor(private readonly x: Exports) {}

  static supports(p: LweParams) {
    return p.q < 1n << 127n && p.t <= 1n << 20n;
  }

  private put(bytes: Uint8Array): [number, number] {
    const ptr = this.x.alloc(bytes.length);
    new Uint8Array(this.x.memory.buffer, ptr, Math.max(1, bytes.length)).set(bytes);
    return [ptr, bytes.length];
  }

  private take(ptr: number): Uint8Array {
    const view = new DataView(this.x.memory.buffer);
    const len = view.getUint32(ptr, true);
    const out = new Uint8Array(this.x.memory.buffer, ptr + 4, len).slice();
    this.x.free_result(ptr);
    return out;
  }

  private call(inputs: Uint8Array[], f: (ptrs: [number, number][]) => number): Uint8Array {
    const ptrs = inputs.map((b) => this.put(b));
    try {
      return this.take(f(ptrs));
    } finally {
      for (const [p, l] of ptrs) this.x.dealloc(p, l);
    }
  }

  private params(p: LweParams) {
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

  keygen(p: LweParams, seed: Uint8Array, slots: number): Uint8Array {
    const rnd = this.randomLen(0, p, slots);
    return this.call([this.params(p), seed, rnd], ([[pp], [sp], [rp, rl]]) => this.x.wasm_keygen(pp, sp, slots, rp, rl));
  }

  encrypt(p: LweParams, pk: Uint8Array, m: readonly bigint[]): Uint8Array {
    const mb = new Uint8Array(m.length * 4);
    m.forEach((x, i) => new DataView(mb.buffer).setUint32(i * 4, Number(x), true));
    const rnd = this.randomLen(1, p, m.length);
    return this.call([this.params(p), pk, mb, rnd], ([[pp], [kp, kl], [mp], [rp, rl]]) => this.x.wasm_encrypt(pp, kp, kl, mp, m.length, rp, rl));
  }

  tallyAdd(p: LweParams, acc: Uint8Array | null, ct: Uint8Array, weight: bigint): Uint8Array {
    if (weight >= 1n << 32n) throw new Error("weight too large for the WebAssembly tally");
    return this.call([this.params(p), acc ?? new Uint8Array(0), ct], ([[pp], [ap, al], [cp, cl]]) =>
      this.x.wasm_tally_add(pp, ap, acc ? al : 0, cp, cl, Number(weight)),
    );
  }

  partialDecrypt(p: LweParams, secret: Uint8Array, ct: Uint8Array, slots: number): Uint8Array {
    const rnd = this.randomLen(2, p, slots);
    return this.call([this.params(p), secret, ct, rnd], ([[pp], [sp, sl], [cp, cl], [rp, rl]]) => this.x.wasm_partial_decrypt(pp, sp, sl, cp, cl, rp, rl));
  }

  private randomLen(op: 0 | 1 | 2, p: LweParams, slots: number) {
    const [pp, pl] = this.put(this.params(p));
    try {
      return randomBytes(this.x.random_len(op, pp, slots));
    } finally {
      this.x.dealloc(pp, pl);
    }
  }
}

let active: WasmLwe | null = null;

/** The loaded WebAssembly backend, or null when LWE runs in plain TypeScript. */
export function wasmBackend() {
  return active;
}

/**
 * Loads the WebAssembly backend. In Node it reads wasm/pqballot.wasm from this package; in a browser pass the
 * file's bytes or a Response (for example fetch(new URL("@universitas/pqballot/wasm/pqballot.wasm?url", ...))).
 */
export async function initWasm(source?: BufferSource | Response | Promise<Response>): Promise<WasmLwe> {
  let bytes: BufferSource;
  if (source === undefined) {
    // Node only; the module name is built at run time so browser bundlers and type checks leave it alone
    const fsName = "node:fs/promises";
    const { readFile } = (await import(/* @vite-ignore */ fsName)) as { readFile: (u: URL) => Promise<Uint8Array<ArrayBuffer>> };
    bytes = await readFile(new URL("../wasm/pqballot.wasm", import.meta.url));
  } else if (source instanceof Response || source instanceof Promise) {
    bytes = await (await source).arrayBuffer();
  } else {
    bytes = source;
  }
  const { instance } = await WebAssembly.instantiate(bytes, {});
  active = new WasmLwe(instance.exports as unknown as Exports);
  return active;
}

/** Back to the plain TypeScript implementation (for comparisons and tests). */
export function disableWasm() {
  active = null;
}
