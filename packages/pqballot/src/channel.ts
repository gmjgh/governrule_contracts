// Private channel for trustees' key shares (threshold.ts): ML-KEM-768 (FIPS 203) agrees a fresh key for every
// bundle, HKDF-SHA256 derives the AES-256-GCM key, and GCM encrypts the bundle with the context as associated data.
//
// - Confidential against quantum attackers: ML-KEM is the post-quantum KEM NIST standardised in 2024. A bundle
//   holds key shares that must stay secret for as long as the ballots do, so a classical key exchange would let
//   someone who records the chain today read the shares once a quantum computer exists.
// - Bound to its place: the associated data names the chain, the contract, the election, the dealer and the
//   recipient, so a sealed bundle cannot be replayed to another trustee, election or deployment.
// - Authenticated by the chain: dealers post bundles from their own account (EncryptedElection.postKeyBundle), so the
//   recipient knows who sent each one. That signature is ECDSA, not post-quantum; it only has to hold until the
//   election's key is confirmed, while confidentiality has to hold for years.
// - Each trustee makes a fresh channel key pair per election and destroys the private half once it has its shares.
import { ml_kem768 } from "@noble/post-quantum/ml-kem";
import { gcm } from "@noble/ciphers/aes";
import { hkdf } from "@noble/hashes/hkdf";
import { sha256 } from "@noble/hashes/sha2";
import { pack, unpack, utf8, fromUtf8, fromHex } from "./container.js";
import { randomBytes } from "./math.js";

/** Bytes of an ML-KEM-768 encapsulation key, as the contract checks. */
export const CHANNEL_KEY_BYTES = 1184;

export interface ChannelKeys {
  /** Public: register it for the election (EncryptedElection.registerChannelKey). */
  encapsulationKey: Uint8Array;
  /** Secret: keep it until every bundle is opened, then destroy it. */
  decapsulationKey: Uint8Array;
}

/** Where a bundle belongs: the chain, the EncryptedElection contract, the election, and trustee indexes. */
export interface BundleContext {
  chainId: bigint;
  contract: string;
  electionId: bigint;
  dealer: number;
  recipient: number;
}

export function newChannelKeys(): ChannelKeys {
  const k = ml_kem768.keygen(randomBytes(64));
  return { encapsulationKey: k.publicKey, decapsulationKey: k.secretKey };
}

function contextBytes(ctx: BundleContext): Uint8Array {
  const contract = fromHex(ctx.contract);
  if (contract.length !== 20) throw new Error("contract must be a 20-byte address");
  if (ctx.electionId < 0n || ctx.electionId >= 1n << 256n || ctx.chainId < 0n || ctx.chainId >= 1n << 64n) throw new Error("bad election or chain id");
  const out = new Uint8Array(8 + 20 + 32 + 4 + 4);
  const v = new DataView(out.buffer);
  v.setBigUint64(0, ctx.chainId);
  out.set(contract, 8);
  for (let i = 0; i < 32; i++) out[28 + i] = Number((ctx.electionId >> BigInt(8 * (31 - i))) & 0xffn);
  v.setUint32(60, ctx.dealer >>> 0);
  v.setUint32(64, ctx.recipient >>> 0);
  return pack([utf8("universitas-key-bundle-v1"), out]);
}

/** Encrypts a dealer's bundle (dealSetKeys().bundles[recipient]) to the recipient's encapsulation key. */
export function sealKeyBundle(encapsulationKey: Uint8Array, bundle: Uint8Array, ctx: BundleContext): Uint8Array {
  if (encapsulationKey.length !== CHANNEL_KEY_BYTES) throw new Error("not an ML-KEM-768 encapsulation key");
  const aad = contextBytes(ctx);
  const { cipherText, sharedSecret } = ml_kem768.encapsulate(encapsulationKey);
  const key = hkdf(sha256, sharedSecret, cipherText, aad, 32);
  const nonce = randomBytes(12);
  const sealed = gcm(key, nonce, aad).encrypt(bundle);
  sharedSecret.fill(0);
  key.fill(0);
  return pack([utf8("UVSB1"), cipherText, nonce, sealed]);
}

/** Opens a sealed bundle with the recipient's decapsulation key. Throws if it was changed or is for another place. */
export function openKeyBundle(decapsulationKey: Uint8Array, sealedBundle: Uint8Array, ctx: BundleContext): Uint8Array {
  let parts: Uint8Array[];
  try {
    parts = unpack(sealedBundle);
  } catch {
    throw new Error("not a sealed key bundle");
  }
  if (parts.length !== 4 || fromUtf8(parts[0]) !== "UVSB1" || parts[2].length !== 12) throw new Error("not a sealed key bundle");
  const [, cipherText, nonce, sealed] = parts;
  const aad = contextBytes(ctx);
  // ML-KEM decapsulation never fails (implicit rejection): a wrong key gives a wrong secret, and GCM then refuses
  const sharedSecret = ml_kem768.decapsulate(cipherText, decapsulationKey);
  const key = hkdf(sha256, sharedSecret, cipherText, aad, 32);
  try {
    return gcm(key, nonce, aad).decrypt(sealed);
  } catch {
    throw new Error("the sealed bundle does not open: it was changed, or it is for another trustee, election or contract");
  } finally {
    sharedSecret.fill(0);
    key.fill(0);
  }
}

/** True when a dealer's bundle holds key shares (dealers post only those). */
export function bundleHasShares(bundle: Uint8Array): boolean {
  return unpack(bundle).length > 4;
}
