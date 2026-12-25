// Trustee key shares that decrypt once. The flooding margin of the protocol is argued for keys that publish a
// single partial decryption (docs/encrypted-ballot-spec.md, section 13.5), so a share refuses a second, different
// decryption. Repeating the same one returns the stored result, so a failed upload can be retried safely.
import { keccak_256 } from "@noble/hashes/sha3";
import { getScheme } from "./scheme.js";
import { hex, fromHex } from "./container.js";
import { provePartialDecryption } from "./stark.js";

/** What a trustee stores, for example in an encrypted file. Keep it secret until `destroy`. */
export interface TrusteeShareRecord {
  version: 1;
  schemeId: string;
  electionId: string;
  slots: number;
  publicShare: string;
  /** Empty once destroyed. */
  secret: string;
  /** Set by the one partial decryption this share may make. */
  used?: { sumHash: string; partial: string };
  destroyed?: boolean;
}

export function newTrusteeShare(schemeId: string, setup: Uint8Array, slots: number, electionId: bigint): TrusteeShareRecord {
  const k = getScheme(schemeId).keygenShare(setup, slots);
  return { version: 1, schemeId, electionId: electionId.toString(), slots, publicShare: hex(k.public), secret: hex(k.secret) };
}

export class ShareAlreadyUsedError extends Error {}

/**
 * The trustee's partial decryption of the election's encrypted sum. Returns the partial and the record to store,
 * which must be saved before the partial is published.
 */
export function decryptOnce(record: TrusteeShareRecord, electionId: bigint, encryptedSum: Uint8Array) {
  if (record.destroyed || !record.secret) throw new ShareAlreadyUsedError("this key share was destroyed");
  if (record.electionId !== electionId.toString()) throw new ShareAlreadyUsedError(`this key share belongs to election ${record.electionId}`);
  const sumHash = hex(keccak_256(encryptedSum));
  if (record.used) {
    if (record.used.sumHash !== sumHash) {
      throw new ShareAlreadyUsedError("this key share already decrypted a different sum; a second decryption would weaken the protection of the key");
    }
    return { partial: fromHex(record.used.partial), record };
  }
  const partial = getScheme(record.schemeId).partialDecrypt(fromHex(record.secret), encryptedSum);
  return { partial, record: { ...record, used: { sumHash, partial: hex(partial) } } };
}

/**
 * A proof that the partial decryption this share made (decryptOnce) is correct, for EncryptedElection's proven
 * publish functions. Needs initStark() and a scheme that supports proofs. Call it before `destroyShare`.
 */
export function proveDecryption(record: TrusteeShareRecord, electionId: bigint, encryptedSum: Uint8Array, trustee: string): Uint8Array {
  if (!record.used || record.destroyed || !record.secret) throw new Error("decrypt with this share first, and prove before destroying it");
  if (record.used.sumHash !== hex(keccak_256(encryptedSum))) throw new Error("this share decrypted a different sum");
  return provePartialDecryption(record.schemeId, fromHex(record.secret), fromHex(record.publicShare), encryptedSum, fromHex(record.used.partial), electionId, trustee, 0);
}

/** Wipes the secret once the result is final. The record keeps what is needed to show what was published. */
export function destroyShare(record: TrusteeShareRecord): TrusteeShareRecord {
  return { ...record, secret: "", destroyed: true };
}
