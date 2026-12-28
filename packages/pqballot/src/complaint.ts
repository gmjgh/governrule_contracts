// Complaints about dealers (spec section 17). With k-of-m trustees, the lowest member of each set deals that set's
// key share to the others, sealed to each recipient's channel key (channel.ts). If a recipient's share is wrong, it
// could say so, but a bare claim would let a dishonest trustee blame an honest dealer. So the recipient reveals its
// channel seed for this election. From the seed anyone can rebuild the channel keys, check them against the key the
// recipient registered, open the sealed bundle the dealer posted, and check every share in it against the public
// share registered for its set. Either the dealing was wrong, and the dealer is named, or it was right, and the
// complainer is named. Revealing the seed exposes every share sent to the complainer, so a complaint always ends
// the election's setup, whatever the verdict; the organisation then sets up a new election without the trustee at
// fault. The chain runs the same check (crates/pqballot-stark, complaint.rs) through a precompile.
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { unpack, fromUtf8 } from "./container.js";
import { CHANNEL_KEY_BYTES, contextBytes, type BundleContext } from "./channel.js";
import { thresholdSets, setDealer, MAX_TRUSTEES } from "./threshold.js";
import { getScheme } from "./scheme.js";

/** Bytes of an ML-KEM-768 ciphertext. */
export const KEM_CIPHERTEXT_BYTES = 1088;

/** The evidence of a complaint: everything the judge needs, all of it on chain or registered there by hash. */
export interface DealingComplaint {
  schemeId: string;
  m: number;
  k: number;
  /** Where the bundle belongs; its dealer and recipient are the trustee indexes of the dealer and the complainer. */
  context: BundleContext;
  /** The complainer's registered ML-KEM-768 encapsulation key. */
  encapsulationKey: Uint8Array;
  /** The complainer's 64-byte channel seed, revealed. */
  channelSeed: Uint8Array;
  /** The sealed bundle the dealer posted to the complainer. */
  sealedBundle: Uint8Array;
  /** The registered public share of each set in complaintSets(m, k, dealer, recipient). */
  publicShares: ReadonlyMap<number, Uint8Array>;
}

export interface DealingVerdict {
  /** "dealer": the dealer sent a wrong or unreadable bundle; "complainer": the bundle was right. */
  faulty: "dealer" | "complainer";
  reason: string;
}

/** The complaint itself is not well formed (wrong seed, missing public shares): no verdict either way. */
export class MalformedComplaintError extends Error {}

/** The sets a dealer deals to a recipient: those whose lowest member is the dealer and which contain the recipient. */
export function complaintSets(m: number, k: number, dealer: number, recipient: number): number[] {
  return thresholdSets(m, k).filter((mask) => setDealer(mask) === dealer && (mask & (1 << recipient)) !== 0);
}

const sameBytes = (a: Uint8Array, b: Uint8Array) => a.length === b.length && a.every((x, i) => x === b[i]);
const readU32 = (b: Uint8Array) => (b.length === 4 ? new DataView(b.buffer, b.byteOffset, 4).getUint32(0) : -1);

function tryUnpack(b: Uint8Array): Uint8Array[] | null {
  try {
    return unpack(b);
  } catch {
    return null;
  }
}

/**
 * Judges a complaint. Throws MalformedComplaintError when the complaint cannot be judged; otherwise names who is at
 * fault. The chain's precompile gives the same verdict for the parameters it accepts.
 */
export function judgeDealing(c: DealingComplaint): DealingVerdict {
  const { m, k } = c;
  const { dealer, recipient } = c.context;
  if (!Number.isInteger(m) || !Number.isInteger(k) || m < 2 || m > MAX_TRUSTEES || k < 1 || k >= m) {
    throw new MalformedComplaintError("complaints are for k-of-m trustees with k < m");
  }
  if (!Number.isInteger(dealer) || !Number.isInteger(recipient) || dealer < 0 || recipient < 0 || dealer >= m || recipient >= m || dealer === recipient) {
    throw new MalformedComplaintError("bad dealer or recipient index");
  }
  const sets = complaintSets(m, k, dealer, recipient);
  if (sets.length === 0) throw new MalformedComplaintError("this dealer deals no set to this recipient");
  if (c.publicShares.size !== sets.length || sets.some((mask) => !c.publicShares.has(mask))) {
    throw new MalformedComplaintError("the complaint must carry the public share of exactly the sets this dealer deals to the recipient");
  }
  if (c.channelSeed.length !== 64) throw new MalformedComplaintError("a channel seed is 64 bytes");
  if (c.encapsulationKey.length !== CHANNEL_KEY_BYTES) throw new MalformedComplaintError("not an ML-KEM-768 encapsulation key");
  const keys = ml_kem768.keygen(c.channelSeed);
  if (!sameBytes(keys.publicKey, c.encapsulationKey)) throw new MalformedComplaintError("the seed does not give the registered channel key");

  const fault = (reason: string): DealingVerdict => ({ faulty: "dealer", reason });
  const parts = tryUnpack(c.sealedBundle);
  if (!parts || parts.length !== 4 || fromUtf8(parts[0]) !== "UVSB1" || parts[1].length !== KEM_CIPHERTEXT_BYTES || parts[2].length !== 12) {
    return fault("the sealed bundle is not in the channel's format");
  }
  const [, kemCt, nonce, sealed] = parts;
  const aad = contextBytes(c.context);
  const ss = ml_kem768.decapsulate(kemCt, keys.secretKey);
  const key = hkdf(sha256, ss, kemCt, aad, 32);
  let bundle: Uint8Array;
  try {
    bundle = gcm(key, nonce, aad).decrypt(sealed);
  } catch {
    return fault("the sealed bundle does not open with the recipient's channel key");
  }
  const b = tryUnpack(bundle);
  if (!b || b.length < 4 || fromUtf8(b[0]) !== "UVTD2") return fault("the bundle is not a threshold bundle");
  if (readU32(b[1]) !== m || readU32(b[2]) !== k || readU32(b[3]) !== dealer) return fault("the bundle names another m, k or dealer");
  const scheme = getScheme(c.schemeId);
  const seen = new Set<number>();
  for (const entry of b.slice(4)) {
    const e = tryUnpack(entry);
    if (!e || e.length !== 2) return fault("a bundle entry is not a (set, share) pair");
    const mask = readU32(e[0]);
    if (!c.publicShares.has(mask) || seen.has(mask)) return fault(`the bundle holds a share for set ${mask >>> 0}, which it should not`);
    seen.add(mask);
    const bad = scheme.checkKeyShare(e[1], c.publicShares.get(mask)!);
    if (bad) return fault(`the share for set ${mask} ${bad.replace(/^the key share /, "")}`);
  }
  const missing = sets.filter((mask) => !seen.has(mask));
  if (missing.length) return fault(`the bundle has no share for set ${missing.join(", ")}`);
  return { faulty: "complainer", reason: "every share in the bundle fits its registered public share" };
}
