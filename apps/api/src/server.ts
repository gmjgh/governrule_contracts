import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";
import { initStark, initWasm } from "@universitas/pqballot";

const config = loadConfig();
// Encrypted-election tallies use the WebAssembly backend when it loads.
await initWasm().catch((e) => console.warn(`WebAssembly ballot backend unavailable: ${e.message}`));
await initStark().catch((e) => console.warn(`ballot proof module unavailable, proven elections cannot be tallied: ${e.message}`));
serve({ fetch: createApp(config).fetch, port: config.PORT }, (info) => {
  console.log(`Universitas API on http://localhost:${info.port} (chain ${config.deployment.chainId}, RPC ${config.RPC_URL})`);
});
