// Runs against a devnet started with scripts/devnet.sh; skipped when DEVNET_RPC is not set.
import { describe, expect, it } from "vitest";
import { privateKeyToAccount } from "viem/accounts";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/app.js";

const rpc = process.env.DEVNET_RPC;
const suite = rpc ? describe : describe.skip;

// anvil development keys, devnet only
const RELAYER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const COUNCIL_MEMBER = privateKeyToAccount("0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d");

suite("api on devnet", () => {
  const app = createApp(loadConfig({ RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", RELAYER_PRIVATE_KEY: RELAYER, RELAY_POLICY: "open", RELAY_PER_MINUTE: "1000", RELAY_PER_CLIENT_PER_MINUTE: "1000" } as NodeJS.ProcessEnv));
  const get = async (path: string) => (await app.request(path)).json() as Promise<any>;

  it("serves health and OpenAPI", async () => {
    expect((await get("/health")).ok).toBe(true);
    expect((await get("/openapi.json")).openapi).toBe("3.1.0");
  });

  it("lists units, proposals and elections from the chain", async () => {
    expect((await get("/units?limit=50")).items.length).toBeGreaterThan(30);
    expect((await get("/proposals")).items[0].description).toContain("electronic voting");
    expect((await get("/elections/1")).title).toContain("Rector");
  });

  it("relays a signed ballot so the voter pays nothing", async () => {
    const typed = await get(`/typed-data/ballot?proposalId=1&support=1&voter=${COUNCIL_MEMBER.address}&reason=ok`);
    // Voting opens after the rule's delay; on the devnet the delay is 1 day, so move time forward.
    await fetch(rpc!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "evm_increaseTime", params: [86_401] }) });
    await fetch(rpc!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 2, method: "evm_mine", params: [] }) });
    const signature = await COUNCIL_MEMBER.signTypedData({
      domain: typed.domain,
      types: typed.types,
      primaryType: "Ballot",
      message: { ...typed.message, proposalId: BigInt(typed.message.proposalId), nonce: BigInt(typed.message.nonce) },
    });
    const res = await app.request("/relay/ballot", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ proposalId: "1", support: 1, voter: COUNCIL_MEMBER.address, reason: "ok", signature }),
    });
    const body = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(body.status).toBe("success");
    expect(BigInt((await get("/proposals/1")).forVotes)).toBeGreaterThan(0n);
  });

  it("relays a signed election vote through the forwarder", async () => {
    const voter = privateKeyToAccount("0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6"); // academic 3
    const typed = await get(`/typed-data/election-vote?electionId=1&candidateIndex=0&voter=${voter.address}`);
    const m = typed.message;
    const signature = await voter.signTypedData({
      domain: typed.domain,
      types: typed.types,
      primaryType: "ForwardRequest",
      message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) },
    });
    const res = await app.request("/relay/forward", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ request: m, signature }),
    });
    expect(res.status).toBe(200);
    const election = await get("/elections/1");
    expect(BigInt(election.candidates[0].votes)).toBe(2500n * 10n ** 18n);
  });

  it("runs a secret ballot: commit, then reveal after voting closes", async () => {
    const voter = privateKeyToAccount("0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a"); // staff 1
    const { encodeAbiParameters, keccak256 } = await import("viem");
    const salt = ("0x" + "ab".repeat(32)) as `0x${string}`;
    const commitment = keccak256(encodeAbiParameters(
      [{ type: "uint256" }, { type: "uint8" }, { type: "address" }, { type: "uint256" }, { type: "bytes32" }],
      [2n, 1, voter.address, 1n, salt],
    ));
    const relay = async (path: string) => {
      const typed = await get(path);
      const m = typed.message;
      const signature = await voter.signTypedData({
        domain: typed.domain, types: typed.types, primaryType: "ForwardRequest",
        message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) },
      });
      return app.request("/relay/forward", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ request: m, signature }) });
    };
    expect((await relay(`/typed-data/election-commit?electionId=2&commitment=${commitment}&voter=${voter.address}`)).status).toBe(200);
    expect(BigInt((await get("/elections/2")).candidates[1].votes)).toBe(0n); // hidden until revealed
    await fetch(rpc!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 3, method: "evm_increaseTime", params: [3 * 86_400] }) });
    await fetch(rpc!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 4, method: "evm_mine", params: [] }) });
    expect((await relay(`/typed-data/election-reveal?electionId=2&candidateIndex=1&salt=${salt}&voter=${voter.address}`)).status).toBe(200);
    expect(BigInt((await get("/elections/2")).candidates[1].votes)).toBe(1000n * 10n ** 18n);
  });

  it("lets a verified person claim the monthly uCredit allowance without paying gas", async () => {
    const { createPublicClient, createWalletClient, http, keccak256, toBytes } = await import("viem");
    const { generatePrivateKey } = await import("viem/accounts");
    const { IdentityRegistryAbi } = await import("@universitas/sdk");
    const deployment = (await import("../../../deployments/31337.json", { with: { type: "json" } })).default;
    const person = privateKeyToAccount(generatePrivateKey()); // a newcomer with zero uCredit
    const admin = createWalletClient({
      account: privateKeyToAccount("0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"),
      transport: http(rpc),
      chain: { id: 31337, name: "devnet", nativeCurrency: { name: "uCredit", symbol: "uCR", decimals: 18 }, rpcUrls: { default: { http: [rpc!] } } },
    });
    // The deployer holds the verifier role on the devnet; in production this is the API's sign-in flow.
    const bound = await admin.writeContract({
      address: deployment.identity as `0x${string}`,
      abi: IdentityRegistryAbi,
      functionName: "bind",
      args: [person.address, keccak256(toBytes("identity.university-sso")), keccak256(toBytes(`demo-${person.address}`))],
    });
    expect((await createPublicClient({ transport: http(rpc) }).waitForTransactionReceipt({ hash: bound })).status).toBe("success");
    expect((await get(`/accounts/${person.address}/allowance`)).canClaim).toBe(true);
    const prepared = await get(`/typed-data/allowance-claim?account=${person.address}`);
    expect(prepared.kind).toBe("signature_request");
    const m = prepared.typedData.message;
    const signature = await person.signTypedData({
      domain: prepared.typedData.domain, types: prepared.typedData.types, primaryType: "ForwardRequest",
      message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) },
    });
    const res = await app.request("/relay/forward", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ request: m, signature }) });
    expect(res.status).toBe(200);
    expect((await get(`/accounts/${person.address}/allowance`)).canClaim).toBe(false);
    const history = await get(`/history/account/${person.address}`);
    expect(history.entries.map((e: any) => e.kind)).toEqual(["treasury.allowance", "identity.bound"]);
    expect(BigInt((await get("/treasury")).totalClaimed)).toBeGreaterThanOrEqual(100n * 10n ** 18n);
  });

  it("lists and serves public anchors, and refuses other file names", async () => {
    const { mkdtempSync, writeFileSync } = await import("node:fs");
    const { tmpdir } = await import("node:os");
    const { join } = await import("node:path");
    const dir = mkdtempSync(join(tmpdir(), "anchors-"));
    writeFileSync(join(dir, "universitas-31337-5.txt"), "Universitas anchor v1\nblock: 5\n");
    writeFileSync(join(dir, "universitas-31337-5.txt.ots"), Buffer.from([0, 1, 2]));
    writeFileSync(join(dir, "universitas-31337-9.txt"), "Universitas anchor v1\nblock: 9\n");
    writeFileSync(join(dir, "secret.txt"), "not served");
    const withAnchors = createApp(loadConfig({ RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", ANCHOR_DIR: dir } as NodeJS.ProcessEnv));
    const list = (await (await withAnchors.request("/anchors")).json()) as any;
    expect(list.items.map((x: any) => x.blockNumber)).toEqual(["9", "5"]);
    expect(list.items[1].proofFile).toBe("universitas-31337-5.txt.ots");
    const proof = await withAnchors.request("/anchors/universitas-31337-5.txt.ots");
    expect(proof.status).toBe(200);
    expect(Buffer.from(await proof.arrayBuffer())).toEqual(Buffer.from([0, 1, 2]));
    expect((await withAnchors.request("/anchors/secret.txt")).status).toBe(404);
    expect((await withAnchors.request("/anchors/..%2Fsecret.txt")).status).toBe(404);
  });

  it("refuses to relay an invalid signature", async () => {
    const res = await app.request("/relay/ballot", {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ proposalId: "1", support: 1, voter: COUNCIL_MEMBER.address, reason: "", signature: "0x" + "11".repeat(65) }),
    });
    expect(res.status).toBe(500);
  });

  it("checks the signature first, then pays gas only for verified accounts unless the relay is open", async () => {
    const strict = createApp(loadConfig({ RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", RELAYER_PRIVATE_KEY: RELAYER } as NodeJS.ProcessEnv));
    const { generatePrivateKey } = await import("viem/accounts");
    const stranger = privateKeyToAccount(generatePrivateKey()); // signs correctly but is not bound to a person
    const typed = await get(`/typed-data/election-vote?electionId=1&candidateIndex=0&voter=${stranger.address}`);
    const m = typed.message;
    const signature = await stranger.signTypedData({
      domain: typed.domain, types: typed.types, primaryType: "ForwardRequest",
      message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) },
    });
    const post = (body: unknown) => strict.request("/relay/forward", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
    const unsigned = await post({ request: m, signature: `0x${"11".repeat(65)}` });
    expect(unsigned.status).toBe(400);
    const res = await post({ request: m, signature });
    expect(res.status).toBe(403);
    expect(((await res.json()) as any).error).toMatch(/verified accounts/);
  });

  it("runs shared tools", async () => {
    const res = await app.request("/tools/resolve_id", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ label: "unit.university" }) });
    expect(((await res.json()) as any).id).toMatch(/^0x/);
  });
});
