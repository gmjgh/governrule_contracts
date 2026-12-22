#!/usr/bin/env -S npx tsx
// universitas-anchor: timestamps the latest Universitas block in Bitcoin through OpenTimestamps, for free.
//   once                 anchor now and exit
//   watch [--every 3600] anchor every N seconds (default hourly)
// Env: RPC_URL (default http://127.0.0.1:8545), ANCHOR_DIR (default ./anchors), OTS_CALENDARS (comma-separated),
//      ANCHOR_CONFIRMATIONS (default 0; QBFT blocks are final immediately).
import { anchorOnce } from "./anchor.js";
import { DEFAULT_CALENDARS } from "./ots.js";

const env = process.env;
const options = {
  rpcUrl: env.RPC_URL ?? "http://127.0.0.1:8545",
  outDir: env.ANCHOR_DIR ?? "./anchors",
  calendars: env.OTS_CALENDARS ? env.OTS_CALENDARS.split(",").map((s) => s.trim()).filter(Boolean) : DEFAULT_CALENDARS,
  confirmations: Number(env.ANCHOR_CONFIRMATIONS ?? 0),
};

const log = (r: Awaited<ReturnType<typeof anchorOnce>>) =>
  console.log(JSON.stringify(r, (_k, v) => (typeof v === "bigint" ? v.toString() : v)));

const [command = "once", flag, value] = process.argv.slice(2);
if (command === "once") {
  log(await anchorOnce(options));
} else if (command === "watch") {
  const every = flag === "--every" ? Number(value) : 3600;
  const tick = async () => {
    try {
      log(await anchorOnce(options));
    } catch (e) {
      console.error(`anchor failed: ${(e as Error).message}`);
    }
  };
  await tick();
  setInterval(tick, every * 1000);
} else {
  console.error("usage: universitas-anchor once | watch [--every SECONDS]");
  process.exit(2);
}
