// A proven encrypted election on a real chain (no test-chain shortcuts: the clock is the chain's own), for the
// thesis's measurements on the 4-validator Universitas network. Ballots and partial decryptions are proven at the
// chain's parameters (lwe-regev-v1:n4096-goldilocks) and checked in consensus by the precompiles; ballots go through
// the API's relayer at a zero gas price.
// Usage: RPC_URL=... DEPLOYMENT_FILE=deployments/72028.json RESULT_FILE=... npx tsx bench/encrypted-network.ts
// The keys are anvil's public development keys: DEVNET ONLY. The voters are SeedDemo's people().
import { readFileSync, writeFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { EncryptedElectionAbi, University, UniversitasClient, parseDeployment, universitasChain } from "@universitas/sdk";
import { castProvenBallot, getScheme, hex, fromHex, initStark, initWasm, provePartialDecryption } from "@universitas/pqballot";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/app.js";

const env = (k: string, d?: string) => process.env[k] ?? d ?? (() => { throw new Error(`set ${k}`); })();
const rpc = env("RPC_URL", "http://127.0.0.1:8545");
const deploymentFile = env("DEPLOYMENT_FILE");
const deployment = parseDeployment(JSON.parse(readFileSync(deploymentFile, "utf8")));
const SCHEME = env("SCHEME", "lwe-regev-v1:n4096-goldilocks");
const ADMIN = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const RELAYER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const TRUSTEE_KEYS = [
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
  "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
] as const;
const VOTERS = [
  { key: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", choice: 0 },
  { key: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", choice: 1 },
  { key: "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", choice: 1 },
  { key: "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba", choice: 0 },
] as const;

const chain = universitasChain(deployment.chainId, rpc);
const pub = createPublicClient({ chain, transport: http(rpc) });
const client = new UniversitasClient({ rpcUrl: rpc, deployment });
const app = createApp(loadConfig({
  RPC_URL: rpc, DEPLOYMENT_FILE: deploymentFile, RELAYER_PRIVATE_KEY: RELAYER, RELAYER_FEES: env("RELAYER_FEES", "free"), RELAY_POLICY: "open",
  RELAY_PER_MINUTE: "1000", RELAY_PER_CLIENT_PER_MINUTE: "1000", TALLY_PER_MINUTE: "1000",
} as NodeJS.ProcessEnv));
const get = async (path: string) => (await app.request(path)).json() as Promise<any>;
// accounts that are not gas-exempt pay at least this (Universitas: the genesis gasexemptionmingasprice)
const gasPrice = BigInt(env("GAS_PRICE", "0"));
const fees = gasPrice > 0n ? { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice } : {};
const wallet = (key: Hex) => createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(rpc) });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const gasOf: Record<string, number[]> = {};
const send = async (key: Hex, functionName: string, args: unknown[]) => {
  const hash = await wallet(key).writeContract({ address: deployment.encryptedElections, abi: EncryptedElectionAbi, functionName, args, ...fees } as never);
  const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
  if (r.status !== "success") throw new Error(`${functionName} reverted`);
  (gasOf[functionName] ??= []).push(Number(r.gasUsed));
  return r;
};
const waitUntil = async (timestamp: bigint) => {
  for (;;) {
    const b = await pub.getBlock();
    if (b.timestamp > timestamp) return;
    await sleep(2_000);
  }
};

async function main() {
  await initWasm();
  await initStark();
  const scheme = getScheme(SCHEME);
  const t = (label: string, since: number) => console.log(`${label}: ${((performance.now() - since) / 1000).toFixed(1)} s`);
  // trustees pay their own (small) transactions
  for (const k of TRUSTEE_KEYS) {
    const h = await wallet(ADMIN).sendTransaction({ to: privateKeyToAccount(k).address, value: 10n ** 19n, ...fees } as never);
    await pub.waitForTransactionReceipt({ hash: h });
  }
  const setup = scheme.newSetup();
  const shares = TRUSTEE_KEYS.map(() => scheme.keygenShare(setup, 2));
  const publicKey = scheme.combinePublicShares(shares.map((s) => s.public));
  const votingSeconds = BigInt(env("VOTING_SECONDS", "420"));
  const block = await pub.getBlock();
  const start = block.timestamp + BigInt(env("SETUP_SECONDS", "240"));
  const config = {
    electorate: deployment.orgStructure, contextId: University.units.university, schemeId: keccak256(new TextEncoder().encode(SCHEME)),
    publicKeyHash: keccak256(publicKey), start, votingDuration: votingSeconds, decryptionDuration: 3600n, turnoutBps: 0, precision: 1_000_000, threshold: 0,
  };
  const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
  const candidates = ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"];
  const tSetup = performance.now();
  await send(ADMIN, "createElection", [config, candidates, trustees, "Network benchmark (encrypted, proven)", ""]);
  const id = BigInt((await get("/encrypted-elections")).items[0].id);
  await send(ADMIN, "publishPublicKey", [id, hex(publicKey)]);
  // the on-chain verifier reads the key from chunks of contract code
  for (const data of client.storePublicKeyCalldatas(id, hex(publicKey))) {
    const h = await wallet(ADMIN).sendTransaction({ to: deployment.encryptedElections, data, ...fees } as never);
    const r = await pub.waitForTransactionReceipt({ hash: h, timeout: 300_000 });
    if (r.status !== "success") throw new Error("storing the key failed");
    (gasOf.storePublicKey ??= []).push(Number(r.gasUsed));
  }
  await send(ADMIN, "registerKeyShares", [id, trustees.map((_, i) => BigInt(i)), shares.map((s) => keccak256(s.public))]);
  for (const k of TRUSTEE_KEYS) await send(k, "confirmPublicKey", [id, keccak256(publicKey)]);
  t("setup", tSetup);

  // voters prove their ballots on their own devices while the setup clock runs down
  const proofs = [];
  for (const v of VOTERS) {
    const tp = performance.now();
    const voter = privateKeyToAccount(v.key).address;
    proofs.push({ v, voter, ...castProvenBallot(SCHEME, fromHex((await get(`/encrypted-elections/${id}/public-key`)).publicKey), v.choice, id, voter), proveSeconds: (performance.now() - tp) / 1000 });
  }
  await waitUntil(start);
  const ballots = [];
  for (const p of proofs) {
    const typed = await (await app.request("/typed-data/encrypted-ballot", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ electionId: Number(id), voter: p.voter, ballot: hex(p.ballot), proof: hex(p.proof) }) })).json() as any;
    const m = typed.message;
    const signature = await privateKeyToAccount(p.v.key).signTypedData({
      domain: typed.domain, types: typed.types, primaryType: "ForwardRequest",
      message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) },
    });
    const tr = performance.now();
    const res = await app.request("/relay/forward", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ request: m, signature }) });
    const out = await res.json() as any;
    if (res.status !== 200) throw new Error(`relay refused: ${String(out.error).slice(0, 300)}`);
    const receipt = await pub.getTransactionReceipt({ hash: out.transactionHash });
    ballots.push({ proveSeconds: p.proveSeconds, relaySeconds: (performance.now() - tr) / 1000, gas: Number(receipt.gasUsed), ballotBytes: p.ballot.length, proofBytes: p.proof.length });
  }
  console.log("ballots", ballots);

  await waitUntil(start + votingSeconds);
  const sum = fromHex((await client.encryptedElectionSum(id)).sum);
  for (const k of TRUSTEE_KEYS) await send(k, "commitEncryptedSum", [id, keccak256(sum)]);
  const partials = [];
  for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
    const d = scheme.partialDecrypt(shares[i].secret, sum);
    const tp = performance.now();
    const proof = provePartialDecryption(SCHEME, shares[i].secret, shares[i].public, sum, d, id, trustees[i], 0);
    const proveSeconds = (performance.now() - tp) / 1000;
    const r = await send(TRUSTEE_KEYS[i], "publishProvenPartialDecryption", [id, 0n, hex(d), hex(shares[i].public), hex(sum), hex(proof)]);
    partials.push({ proveSeconds, gas: Number(r.gasUsed), proofBytes: proof.length });
  }
  const check = await get(`/encrypted-elections/${id}/verify`);
  if (!check.checksPassed) throw new Error(`verification failed: ${JSON.stringify(check)}`);
  for (const k of TRUSTEE_KEYS) await send(k, "submitResult", [id, check.totals.map(BigInt)]);
  const after = await get(`/encrypted-elections/${id}`);
  const result = { chainId: deployment.chainId, scheme: SCHEME, candidates: 2, status: after.status, totals: check.totals, ballots, partials, gas: gasOf };
  console.log(JSON.stringify(result, null, 2));
  writeFileSync(env("RESULT_FILE", "encrypted-network.json"), JSON.stringify(result, null, 2));
  if (after.status !== "Decided") throw new Error(`election ended ${after.status}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
