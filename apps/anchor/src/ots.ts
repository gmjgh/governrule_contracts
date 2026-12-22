// Minimal writer for the OpenTimestamps proof format (https://opentimestamps.org), enough to stamp a digest
// with several public calendars. The files it writes are standard .ots files: `ots upgrade` and `ots verify`
// from the official client complete and check them once Bitcoin has confirmed the calendars' commitments.
import { createHash, randomBytes } from "node:crypto";

export const HEADER_MAGIC = Buffer.from("004f70656e54696d657374616d7073000050726f6f6600bf89e2e884e89294", "hex");
export const MAJOR_VERSION = 1;
const OP_SHA256 = 0x08;
const OP_APPEND = 0xf0;
const BRANCH = 0xff;

/** The public calendars run by the OpenTimestamps project and partners. Stamping is free. */
export const DEFAULT_CALENDARS = [
  "https://a.pool.opentimestamps.org",
  "https://b.pool.opentimestamps.org",
  "https://a.pool.eternitywall.com",
  "https://ots.btc.catallaxy.com",
];

export function varuint(n: number): Buffer {
  const out: number[] = [];
  do {
    let b = n & 0x7f;
    n = Math.floor(n / 128);
    if (n > 0) b |= 0x80;
    out.push(b);
  } while (n > 0);
  return Buffer.from(out);
}

export function varbytes(b: Uint8Array): Buffer {
  return Buffer.concat([varuint(b.length), Buffer.from(b)]);
}

export function sha256(b: Uint8Array): Buffer {
  return createHash("sha256").update(b).digest();
}

export interface CalendarResult {
  calendar: string;
  /** Serialized timestamp the calendar returned for the message we sent it. */
  timestamp?: Buffer;
  error?: string;
}

export type Submit = (calendar: string, message: Buffer) => Promise<Buffer>;

/** POSTs the 32-byte message to <calendar>/digest, the calendar protocol's stamping call. */
export const httpSubmit: Submit = async (calendar, message) => {
  const res = await fetch(`${calendar.replace(/\/$/, "")}/digest`, {
    method: "POST",
    headers: { accept: "application/vnd.opentimestamps.v1", "content-type": "application/x-www-form-urlencoded", "user-agent": "universitas-anchor" },
    body: new Uint8Array(message),
    signal: AbortSignal.timeout(15_000),
  });
  if (!res.ok) throw new Error(`HTTP ${res.status}`);
  return Buffer.from(await res.arrayBuffer());
};

/**
 * Stamps a digest with every calendar. Each calendar gets its own random nonce, so no calendar learns the
 * digest and each branch of the proof is independent:
 *   digest -> append(nonce_i) -> sha256 -> (calendar i's timestamp)
 * Returns the bytes of a detached .ots file, or throws if no calendar answered.
 */
export async function stamp(digest: Buffer, calendars = DEFAULT_CALENDARS, submit: Submit = httpSubmit) {
  if (digest.length !== 32) throw new Error("digest must be 32 bytes (sha256)");
  const branches = await Promise.all(
    calendars.map(async (calendar) => {
      const nonce = randomBytes(16);
      const message = sha256(Buffer.concat([digest, nonce]));
      try {
        const timestamp = await submit(calendar, message);
        return { calendar, nonce, timestamp } as const;
      } catch (e) {
        return { calendar, nonce, error: (e as Error).message } as const;
      }
    }),
  );
  const ok = branches.filter((b): b is typeof b & { timestamp: Buffer } => "timestamp" in b && Boolean(b.timestamp));
  if (ok.length === 0) throw new Error(`no calendar accepted the digest: ${branches.map((b) => `${b.calendar}: ${"error" in b ? b.error : "?"}`).join("; ")}`);
  const items = ok.map((b) => Buffer.concat([Buffer.from([OP_APPEND]), varbytes(b.nonce), Buffer.from([OP_SHA256]), b.timestamp]));
  const parts: Buffer[] = [];
  items.forEach((item, i) => {
    if (i < items.length - 1) parts.push(Buffer.from([BRANCH]));
    parts.push(item);
  });
  const ots = Buffer.concat([HEADER_MAGIC, varuint(MAJOR_VERSION), Buffer.from([OP_SHA256]), digest, ...parts]);
  const results: CalendarResult[] = branches.map((b) => ("timestamp" in b ? { calendar: b.calendar, timestamp: b.timestamp } : { calendar: b.calendar, error: b.error }));
  return { ots, results };
}
