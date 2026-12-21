import { serve } from "@hono/node-server";
import { loadConfig } from "./config.js";
import { createApp } from "./app.js";

const config = loadConfig();
serve({ fetch: createApp(config).fetch, port: config.PORT }, (info) => {
  console.log(`Universitas API on http://localhost:${info.port} (chain ${config.deployment.chainId}, RPC ${config.RPC_URL})`);
});
