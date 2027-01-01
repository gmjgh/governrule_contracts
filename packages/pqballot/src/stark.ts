// Zero-knowledge validity proofs for ballots (crates/pqballot-stark, compiled to WebAssembly).
// A proof shows that a ballot encrypts one candidate (or none) with small randomness and noise, bound to the
// election and the voter, and reveals nothing else. Proofs need an LWE scheme over the Goldilocks prime.
import { paramsBytes, WasmMemory, loadWasmBytes } from "./wasm.js";
import { randomBytes } from "./math.js";
import { decodeBallot, encodeBallot, getScheme, LweScheme, type BallotScheme } from "./scheme.js";
import { fromHex } from "./container.js";

export const GOLDILOCKS = 0xffffffff00000001n;

interface Exports {
  memory: WebAssembly.Memory;
  stark_alloc(len: number): number;
  stark_dealloc(ptr: number, len: number): void;
  stark_free_result(ptr: number): void;
  stark_prove(params: number, pk: number, pkLen: number, choice: number, election: bigint, voter: number, seed: number): number;
  stark_verify(params: number, pk: number, pkLen: number, ct: number, ctLen: number, proof: number, proofLen: number, election: bigint, voter: number): number;
  stark_verify_chain(params: number, pk: number, pkLen: number, ct: number, ctLen: number, proof: number, proofLen: number, election: bigint, voter: number, allowDev: number): number;
  stark_prove_partial(params: number, secret: number, secretLen: number, key: number, keyLen: number, ct: number, ctLen: number, d: number, dLen: number, election: bigint, trustee: number, setMask: number, seed: number): number;
  stark_verify_partial_chain(params: number, key: number, keyLen: number, ct: number, ctLen: number, d: number, dLen: number, proof: number, proofLen: number, election: bigint, trustee: number, setMask: number, allowDev: number): number;
  stark_anon_leaf(seed: number): number;
  stark_anon_nullifier(seed: number, election: bigint): number;
  stark_anon_root(leaves: number, len: number): number;
  stark_anon_prove(params: number, pk: number, pkLen: number, choice: number, election: bigint, voterSeed: number, cls: number, leaves: number, leavesLen: number, stmt: number, stmtLen: number, seed: number): number;
  stark_anon_verify_chain(params: number, pk: number, pkLen: number, ct: number, ctLen: number, proof: number, proofLen: number, election: bigint, nullifier: number, stmt: number, stmtLen: number, allowDev: number): number;
  stark_hidden_partial_prove(params: number, secret: number, secretLen: number, key: number, keyLen: number, ct: number, ctLen: number, d: number, dLen: number, election: bigint, trustee: number, keyId: number, seed: number): number;
  stark_hidden_partial_verify_chain(params: number, key: number, keyLen: number, ct: number, ctLen: number, coms: number, comsLen: number, proof: number, proofLen: number, election: bigint, trustee: number, keyId: number, allowDev: number): number;
  stark_outcome_prove(params: number, ct: number, ctLen: number, openings: number, openingsLen: number, election: bigint, castPoints: bigint, precision: number, turnoutBps: number, seed: number): number;
  stark_outcome_verify_chain(params: number, ct: number, ctLen: number, stmt: number, stmtLen: number, proof: number, proofLen: number, election: bigint, allowDev: number): number;
}

/** @internal Used by anon.ts. */
export function starkCall<T>(f: (x: Exports, mem: WasmMemory) => T): T {
  return guarded(() => {
    const { x, mem } = need();
    return f(x, mem);
  });
}

/** @internal */
export { unwrap as starkUnwrap };

let stark: { x: Exports; mem: WasmMemory } | null = null;
let compiled: WebAssembly.Module | null = null;

function instantiate() {
  const instance = new WebAssembly.Instance(compiled!, {});
  const x = instance.exports as unknown as Exports;
  stark = { x, mem: new WasmMemory(() => x.memory, x.stark_alloc, x.stark_dealloc, x.stark_free_result) };
}

/** Loads the proof module (wasm/pqballot-stark.wasm, about 1 MB). In a browser pass fetch(url) of that file. */
export async function initStark(source?: BufferSource | Response | Promise<Response>) {
  compiled = await WebAssembly.compile(await loadWasmBytes("pqballot-stark.wasm", source));
  instantiate();
}

/**
 * Runs a call into the module. A WebAssembly trap leaves the instance's memory and stack in an unknown state, so the
 * instance is replaced afterwards: one malformed input must not break later calls.
 */
function guarded<T>(f: () => T): T {
  try {
    return f();
  } catch (e) {
    if (e instanceof WebAssembly.RuntimeError && compiled) instantiate();
    throw e;
  }
}

/** True when ballots of this scheme can carry a validity proof. */
export function supportsProofs(scheme: BallotScheme): scheme is LweScheme {
  return scheme instanceof LweScheme && scheme.params.q === GOLDILOCKS && scheme.params.etaS === 1 && scheme.params.etaE <= 31;
}

/** True once initStark() has loaded the proof module. */
export function starkReady() {
  return stark !== null;
}

function need() {
  if (!stark) throw new Error("call initStark() first");
  return stark;
}

function unwrap(bytes: Uint8Array) {
  if (bytes[0] !== 0) throw new Error(new TextDecoder().decode(bytes.subarray(1)));
  return bytes.subarray(1);
}

const voterBytes = (voter: string) => {
  const b = fromHex(voter);
  if (b.length !== 20) throw new Error("voter must be a 20-byte address");
  return b;
};

/**
 * Encrypts a choice (null for a blank ballot) and proves it valid for this election and voter.
 * Returns the ballot envelope (as castBallot makes) and the proof for EncryptedElection.castBallot.
 */
export function castProvenBallot(schemeId: string, publicKey: Uint8Array, choice: number | null, electionId: bigint, voter: string) {
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) throw new Error(`${schemeId} does not support ballot proofs`);
  const { x, mem } = need();
  const seed = randomBytes(32);
  const out = guarded(() => unwrap(
    mem.call([paramsBytes(scheme.params), publicKey, voterBytes(voter), seed], ([[pp], [kp, kl], [vp], [sp]]) =>
      x.stark_prove(pp, kp, kl, choice === null ? 0xffffffff : choice, electionId, vp, sp),
    ),
  ));
  const ctLen = new DataView(out.buffer, out.byteOffset, 4).getUint32(0, true);
  const ciphertext = out.slice(4, 4 + ctLen);
  return { ballot: encodeBallot(scheme.id, ciphertext), proof: out.slice(4 + ctLen) };
}

/**
 * Checks a ballot's proof with the same rules as the chain's precompile (fixed parameter set, key on the common
 * reference string, 1 to 64 candidates, exact sizes), so the relayer and the tally accept exactly what the chain
 * accepts. The insecure dev parameters are accepted only for the insecure dev scheme. Returns null when the proof is
 * valid, or the reason it is not.
 */
export function verifyBallotProof(publicKey: Uint8Array, ballot: Uint8Array, proof: Uint8Array, electionId: bigint, voter: string): string | null {
  let schemeId: string, ciphertext: Uint8Array;
  try {
    ({ schemeId, ciphertext } = decodeBallot(ballot));
  } catch (e) {
    return `not a ballot envelope: ${(e as Error).message}`;
  }
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) return `${schemeId} does not support ballot proofs`;
  try {
    guarded(() => {
      const { x, mem } = need();
      return unwrap(
        mem.call([paramsBytes(scheme.params), publicKey, ciphertext, proof, voterBytes(voter)], ([[pp], [kp, kl], [cp, cl], [rp, rl], [vp]]) =>
          x.stark_verify_chain(pp, kp, kl, cp, cl, rp, rl, electionId, vp, scheme.params.insecure ? 1 : 0),
        ),
      );
    });
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}

/**
 * Proves that `partial` is the correct partial decryption of `encryptedSum` with the key share `secret`, whose
 * public half `publicShare` was fixed before voting: `d = c1 S + f` with `B = A S + E`, |E| <= 31 and
 * |f| < 2^floodBits. `setMask` is the set of a k-of-m election (0 when every trustee decrypts). The proof covers two
 * candidates per part, about 310 KiB and 10 s per part at n = 4096.
 */
export function provePartialDecryption(schemeId: string, secret: Uint8Array, publicShare: Uint8Array, encryptedSum: Uint8Array, partial: Uint8Array, electionId: bigint, trustee: string, setMask = 0): Uint8Array {
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) throw new Error(`${schemeId} does not support decryption proofs`);
  const { x, mem } = need();
  const seed = randomBytes(32);
  return guarded(() => unwrap(
    mem.call([paramsBytes(scheme.params), secret, publicShare, encryptedSum, partial, voterBytes(trustee), seed], ([[pp], [sp, sl], [kp, kl], [cp, cl], [dp, dl], [tp], [rp]]) =>
      x.stark_prove_partial(pp, sp, sl, kp, kl, cp, cl, dp, dl, electionId, tp, setMask >>> 0, rp),
    ),
  )).slice();
}

/**
 * Checks a partial decryption's proof with the chain's rules (as verifyBallotProof). Returns null when the partial
 * is proven correct for this key share, sum, election, trustee and set, or the reason it is not.
 */
export function verifyPartialProof(schemeId: string, publicShare: Uint8Array, encryptedSum: Uint8Array, partial: Uint8Array, proof: Uint8Array, electionId: bigint, trustee: string, setMask = 0): string | null {
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) return `${schemeId} does not support decryption proofs`;
  try {
    guarded(() => {
      const { x, mem } = need();
      return unwrap(
        mem.call([paramsBytes(scheme.params), publicShare, encryptedSum, partial, proof, voterBytes(trustee)], ([[pp], [kp, kl], [cp, cl], [dp, dl], [rp, rl], [tp]]) =>
          x.stark_verify_partial_chain(pp, kp, kl, cp, cl, dp, dl, rp, rl, electionId, tp, setMask >>> 0, scheme.params.insecure ? 1 : 0),
        ),
      );
    });
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}
