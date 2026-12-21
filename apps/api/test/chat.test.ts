// The harness against a fake OpenAI-compatible server (standing in for an internal model) and the devnet.
import { createServer } from "node:http";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { UniversitasClient, parseDeployment } from "@universitas/sdk";
import { chat } from "../src/chat.js";

const rpc = process.env.DEVNET_RPC;
const suite = rpc ? describe : describe.skip;

suite("chat harness", () => {
  it("runs tools in a loop and returns signature requests without signing", async () => {
    let call = 0;
    const seen: any[] = [];
    const server = createServer((req, res) => {
      let body = "";
      req.on("data", (d) => (body += d));
      req.on("end", () => {
        seen.push(JSON.parse(body));
        call++;
        const message =
          call === 1
            ? { role: "assistant", content: null, tool_calls: [{ id: "a", type: "function", function: { name: "list_proposals", arguments: "{}" } }] }
            : call === 2
              ? {
                  role: "assistant",
                  content: null,
                  tool_calls: [{ id: "b", type: "function", function: { name: "prepare_proposal_vote", arguments: JSON.stringify({ proposalId: "1", support: 1, voter: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8" }) } }],
                }
              : { role: "assistant", content: "Please approve the vote in your wallet." };
        res.setHeader("content-type", "application/json");
        res.end(JSON.stringify({ choices: [{ message }] }));
      });
    });
    await new Promise<void>((r) => server.listen(0, r));
    const port = (server.address() as { port: number }).port;

    const deployment = parseDeployment(JSON.parse(readFileSync("../../deployments/31337.json", "utf8")));
    const client = new UniversitasClient({ rpcUrl: rpc!, deployment });
    const result = await chat(client, { provider: "openai-compatible", model: "local-model", baseUrl: `http://127.0.0.1:${port}/v1` }, [
      { role: "user", content: "Проголосуй за положення про електронне голосування" },
    ]);
    server.close();

    expect(result.toolCalls.map((t) => t.name)).toEqual(["list_proposals", "prepare_proposal_vote"]);
    expect(result.actions).toHaveLength(1);
    expect(result.actions[0].summary).toContain("Vote for proposal 1");
    expect(result.reply).toContain("wallet");
    expect(seen[0].tools.length).toBeGreaterThan(10);
  });
});
