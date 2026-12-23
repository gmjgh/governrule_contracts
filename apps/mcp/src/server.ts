#!/usr/bin/env -S npx tsx
// Universitas MCP server.
//   stdio (Claude Desktop, IDEs):  RPC_URL=... DEPLOYMENT_FILE=... npx tsx src/server.ts
//   HTTP (remote clients):         ... npx tsx src/server.ts --http 8788   -> POST http://host:8788/mcp
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { StreamableHTTPServerTransport } from "@modelcontextprotocol/sdk/server/streamableHttp.js";
import { createMcpServer } from "./mcp.js";

const options = {
  rpcUrl: process.env.RPC_URL ?? "http://127.0.0.1:8545",
  deploymentFile: process.env.DEPLOYMENT_FILE ?? new URL("../../../deployments/31337.json", import.meta.url).pathname,
};

const httpIndex = process.argv.indexOf("--http");
if (httpIndex === -1) {
  await createMcpServer(options).connect(new StdioServerTransport());
} else {
  const port = Number(process.argv[httpIndex + 1] ?? 8788);
  // Localhost only unless MCP_HOST says otherwise (put a proxy with sign-in in front for remote clients). A page in
  // a browser must not be able to call it: requests with a foreign Origin are refused, and sessions are capped.
  const host = process.env.MCP_HOST ?? "127.0.0.1";
  const allowedOrigins = (process.env.MCP_ALLOWED_ORIGINS ?? "").split(",").map((x) => x.trim()).filter(Boolean);
  const maxSessions = Number(process.env.MCP_MAX_SESSIONS ?? 100);
  const sessions = new Map<string, StreamableHTTPServerTransport>();
  createServer(async (req, res) => {
    if (!req.url?.startsWith("/mcp")) {
      res.writeHead(404).end();
      return;
    }
    const origin = req.headers.origin;
    if (origin && !allowedOrigins.includes(origin)) {
      res.writeHead(403).end();
      return;
    }
    const sessionId = req.headers["mcp-session-id"] as string | undefined;
    let transport = sessionId ? sessions.get(sessionId) : undefined;
    if (!transport) {
      if (sessions.size >= maxSessions) {
        res.writeHead(503).end();
        return;
      }
      transport = new StreamableHTTPServerTransport({
        sessionIdGenerator: () => randomUUID(),
        onsessioninitialized: (id) => {
          sessions.set(id, transport!);
        },
      });
      transport.onclose = () => transport?.sessionId && sessions.delete(transport.sessionId);
      await createMcpServer(options).connect(transport);
    }
    await transport.handleRequest(req, res);
  }).listen(port, host, () => console.error(`Universitas MCP on http://${host}:${port}/mcp`));
}
