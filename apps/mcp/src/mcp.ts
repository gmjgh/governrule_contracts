import { readFileSync } from "node:fs";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import { CallToolRequestSchema, ListToolsRequestSchema } from "@modelcontextprotocol/sdk/types.js";
import { UniversitasClient, parseDeployment, tools, toolJsonSchema, runTool } from "@universitas/sdk";

export interface McpOptions {
  rpcUrl: string;
  deploymentFile: string;
}

const INSTRUCTIONS =
  "Universitas is an organisation's governance system on a blockchain. These tools read the chain directly. " +
  "Ids are keccak256 hashes of labels; use resolve_id (for example 'unit.university'). " +
  "Tools marked as write never vote or sign: they return a signature request that the person must approve in their own wallet, " +
  "then submit to the Universitas API relay endpoint. Always show the person what they are about to sign.";

/** Builds an MCP server exposing the same tools as the web chat. */
export function createMcpServer(options: McpOptions): Server {
  const deployment = parseDeployment(JSON.parse(readFileSync(options.deploymentFile, "utf8")));
  const client = new UniversitasClient({ rpcUrl: options.rpcUrl, deployment });
  const server = new Server({ name: "universitas", version: "0.1.0" }, { capabilities: { tools: {} }, instructions: INSTRUCTIONS });

  server.setRequestHandler(ListToolsRequestSchema, async () => ({
    tools: tools.map((t) => ({
      name: t.name,
      description: t.write ? `${t.description} (prepares a signature request; nothing is sent)` : t.description,
      inputSchema: toolJsonSchema(t) as { type: "object"; [k: string]: unknown },
      annotations: { readOnlyHint: true, openWorldHint: false },
    })),
  }));

  server.setRequestHandler(CallToolRequestSchema, async (request) => {
    try {
      const output = await runTool(client, request.params.name, request.params.arguments ?? {});
      return { content: [{ type: "text", text: JSON.stringify(output, null, 2) }], structuredContent: { result: output } };
    } catch (e) {
      return { isError: true, content: [{ type: "text", text: e instanceof Error ? e.message : String(e) }] };
    }
  });

  return server;
}
