import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";
import { initWasm } from "@universitas/pqballot";

const config = loadConfig();
// Encrypted-election tallies use the WebAssembly backend when it loads.
await initWasm().catch((e) => console.warn(`WebAssembly ballot backend unavailable: ${e.message}`));
serve({ fetch: createApp(config).fetch, port: config.PORT }, (info) => {
  console.log(`Universitas API on http://localhost:${info.port} (chain ${config.deployment.chainId}, RPC ${config.RPC_URL})`);
});
