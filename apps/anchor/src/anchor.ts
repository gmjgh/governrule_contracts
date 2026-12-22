import { mkdirSync, writeFileSync, existsSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { createPublicClient, http, type Hex } from "viem";
import { sha256, stamp, DEFAULT_CALENDARS, type Submit, httpSubmit } from "./ots.js";

export interface AnchorOptions {
  rpcUrl: string;
  outDir: string;
  calendars?: string[];
  /** Anchor a block this many blocks behind the head, so it is final and well propagated. QBFT is final at once. */
  confirmations?: number;
  submit?: Submit;
}

/**
 * The statement that gets timestamped. Anyone holding it, the .ots proof and access to any Universitas node can
 * show that this block, and therefore all history before it, existed no later than the Bitcoin block that
 * confirms the proof. A rewrite of history after that time would change the hash and be detectable.
 */
export function statementFor(chainId: number, blockNumber: bigint, blockHash: Hex, timestamp: bigint) {
  return `Universitas anchor v1\nchainId: ${chainId}\nblock: ${blockNumber}\nhash: ${blockHash}\ntime: ${new Date(Number(timestamp) * 1000).toISOString()}\n`;
}

export async function anchorOnce(o: AnchorOptions) {
  const client = createPublicClient({ transport: http(o.rpcUrl) });
  const [chainId, head] = await Promise.all([client.getChainId(), client.getBlockNumber()]);
  const target = head - BigInt(Math.min(o.confirmations ?? 0, Number(head)));
  const block = await client.getBlock({ blockNumber: target });
  const statement = statementFor(chainId, block.number!, block.hash!, block.timestamp);
  const digest = sha256(Buffer.from(statement, "utf8"));
  const { ots, results } = await stamp(digest, o.calendars ?? DEFAULT_CALENDARS, o.submit ?? httpSubmit);
  mkdirSync(o.outDir, { recursive: true });
  const base = join(o.outDir, `universitas-${chainId}-${block.number}`);
  writeFileSync(`${base}.txt`, statement);
  writeFileSync(`${base}.txt.ots`, ots);
  return {
    chainId,
    blockNumber: block.number!,
    blockHash: block.hash!,
    digest: `0x${digest.toString("hex")}`,
    statementFile: `${base}.txt`,
    proofFile: `${base}.txt.ots`,
    calendars: results.map((r) => ({ calendar: r.calendar, ok: Boolean(r.timestamp), error: r.error })),
  };
}

/** Lists anchors already written, newest block first. */
export function listAnchors(outDir: string) {
  if (!existsSync(outDir)) return [];
  return readdirSync(outDir)
    .map((f) => /^universitas-(\d+)-(\d+)\.txt$/.exec(f))
    .filter((m): m is RegExpExecArray => Boolean(m))
    .map((m) => ({ chainId: Number(m[1]), blockNumber: BigInt(m[2]), statementFile: join(outDir, m[0]), proofFile: join(outDir, `${m[0]}.ots`) }))
    .sort((a, b) => (a.blockNumber > b.blockNumber ? -1 : 1));
}
