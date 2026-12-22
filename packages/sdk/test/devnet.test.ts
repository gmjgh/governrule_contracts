// Integration test against a running devnet (scripts/devnet.sh). Skipped when DEVNET_RPC is not set.
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { UniversitasClient, parseDeployment, University, runTool, tools, toolJsonSchema, hashDocument } from "../src/index.js";

const rpc = process.env.DEVNET_RPC;
const suite = rpc ? describe : describe.skip;

suite("devnet", () => {
  const deployment = parseDeployment(JSON.parse(readFileSync(new URL("../../../deployments/31337.json", import.meta.url), "utf8")));
  const client = new UniversitasClient({ rpcUrl: rpc!, deployment });

  it("discovers the modules", async () => {
    const modules = await client.modules();
    expect(modules.map((m) => m.kind)).toContain("records");
    expect(modules).toHaveLength(11);
  });

  it("reads the university tree and quota weights", async () => {
    const uni = await client.unit(University.units.university);
    expect(uni?.name).toBe("University");
    expect(uni?.children.length).toBeGreaterThanOrEqual(15);
    const members = await client.members(University.units.university);
    expect(members).toHaveLength(6);
    const m = await client.membership(members[0].account, University.units.university);
    expect(m.weight).toBe(2500n * 10n ** 18n);
    expect(m.totalWeight).toBe(10000n * 10n ** 18n);
  });

  it("reads proposals, elections and records", async () => {
    const proposals = await client.proposals();
    expect(proposals.items[0]?.description).toContain("electronic voting");
    const elections = await client.elections();
    expect(elections.items[0]?.candidates).toHaveLength(2);
    const minutesHash = hashDocument(new TextEncoder().encode("Minutes of the academic council, meeting 1"));
    const proof = await client.verifyDocument(minutesHash);
    expect(proof[0]?.proof?.transactionHash).toMatch(/^0x/);
  });

  it("pages history from the on-chain index", async () => {
    const created = await client.history("kind", "election.created");
    expect(created.total).toBeGreaterThanOrEqual(2n);
    expect(created.entries[0]?.kind).toBe("election.created");
    const council = await client.history("unit", University.units.academicCouncil);
    expect(council.entries.some((e) => e.kind === "record.issued")).toBe(true);
  });

  it("reads the uCredit treasury", async () => {
    const t = await client.treasury();
    expect(t.balance).toBeGreaterThan(0n);
    expect(t.allowance.enabled).toBe(true);
    expect(t.allowance.amountPerPeriod).toBe(100n * 10n ** 18n);
  });

  it("prepares a ballot without signing it", async () => {
    const res = (await runTool(client, "prepare_proposal_vote", {
      proposalId: "1",
      support: 1,
      voter: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
    })) as { kind: string; typedData: { primaryType: string } };
    expect(res.kind).toBe("signature_request");
    expect(res.typedData.primaryType).toBe("Ballot");
  });

  it("exposes JSON schemas for every tool", () => {
    for (const t of tools) expect(toolJsonSchema(t)).toHaveProperty("type", "object");
  });
});
