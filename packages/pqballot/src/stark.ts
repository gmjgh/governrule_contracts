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
}

let stark: { x: Exports; mem: WasmMemory } | null = null;

/** Loads the proof module (wasm/pqballot-stark.wasm, about 0.9 MB). In a browser pass fetch(url) of that file. */
export async function initStark(source?: BufferSource | Response | Promise<Response>) {
  const { instance } = await WebAssembly.instantiate(await loadWasmBytes("pqballot-stark.wasm", source), {});
  const x = instance.exports as unknown as Exports;
  stark = { x, mem: new WasmMemory(() => x.memory, x.stark_alloc, x.stark_dealloc, x.stark_free_result) };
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
  const out = unwrap(
    mem.call([paramsBytes(scheme.params), publicKey, voterBytes(voter), seed], ([[pp], [kp, kl], [vp], [sp]]) =>
      x.stark_prove(pp, kp, kl, choice === null ? 0xffffffff : choice, electionId, vp, sp),
    ),
  );
  const ctLen = new DataView(out.buffer, out.byteOffset, 4).getUint32(0, true);
  const ciphertext = out.slice(4, 4 + ctLen);
  return { ballot: encodeBallot(scheme.id, ciphertext), proof: out.slice(4 + ctLen) };
}

/** Checks a ballot's proof. Returns null when it is valid, or the reason it is not. */
export function verifyBallotProof(publicKey: Uint8Array, ballot: Uint8Array, proof: Uint8Array, electionId: bigint, voter: string): string | null {
  const { schemeId, ciphertext } = decodeBallot(ballot);
  const scheme = getScheme(schemeId);
  if (!supportsProofs(scheme)) return `${schemeId} does not support ballot proofs`;
  const { x, mem } = need();
  try {
    unwrap(
      mem.call([paramsBytes(scheme.params), publicKey, ciphertext, proof, voterBytes(voter)], ([[pp], [kp, kl], [cp, cl], [rp, rl], [vp]]) =>
        x.stark_verify(pp, kp, kl, cp, cl, rp, rl, electionId, vp),
      ),
    );
    return null;
  } catch (e) {
    return (e as Error).message;
  }
}
