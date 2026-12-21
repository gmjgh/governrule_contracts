// Connects a real MCP client to the server over an in-memory transport; needs the devnet (DEVNET_RPC).
import { describe, expect, it } from "vitest";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createMcpServer } from "../src/mcp.js";

const rpc = process.env.DEVNET_RPC;
const suite = rpc ? describe : describe.skip;

suite("mcp server", () => {
  it("lists tools and answers calls from the chain", async () => {
    const server = createMcpServer({ rpcUrl: rpc!, deploymentFile: "../../deployments/31337.json" });
    const [a, b] = InMemoryTransport.createLinkedPair();
    await server.connect(a);
    const client = new Client({ name: "test", version: "1" });
    await client.connect(b);

    const { tools } = await client.listTools();
    expect(tools.map((t) => t.name)).toContain("verify_document");
    expect(tools.find((t) => t.name === "prepare_proposal_vote")?.description).toContain("nothing is sent");

    const id = await client.callTool({ name: "resolve_id", arguments: { label: "unit.university" } });
    const unitId = JSON.parse((id.content as { text: string }[])[0].text).id;
    const unit = await client.callTool({ name: "get_unit", arguments: { unitId } });
    expect((unit.content as { text: string }[])[0].text).toContain("University");

    const bad = await client.callTool({ name: "get_unit", arguments: { unitId: "nope" } });
    expect(bad.isError).toBe(true);
    await client.close();
  });
});
