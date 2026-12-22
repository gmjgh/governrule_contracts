// Usage: RPC_URL=... DEPLOYMENT_FILE=... ADMIN_KEY=... RELAYER_KEY=... VOTERS=500 npx tsx src/bench.ts
// ADMIN_KEY must hold REGISTRAR_ROLE on OrgStructure and own the voting rules; RELAYER_KEY pays (or is gas-exempt).
// Writes results to bench-results/<timestamp>.json and prints a Markdown table for the thesis.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { createWalletClient, http, keccak256, toBytes, type Hex } from "viem";
import { generatePrivateKey, privateKeyToAccount } from "viem/accounts";
import {
  UniversitasClient, parseDeployment, universitasChain, OrgStructureAbi, HierarchyVotingAbi, TokenStructureVotingRulesAbi, RecordRegistryAbi,
} from "@universitas/sdk";

const env = (k: string, d?: string) => process.env[k] ?? d ?? (() => { throw new Error(`set ${k}`); })();
const rpc = env("RPC_URL", "http://127.0.0.1:8545");
const deployment = parseDeployment(JSON.parse(readFileSync(env("DEPLOYMENT_FILE", "../../deployments/31337.json"), "utf8")));
const voters = Number(env("VOTERS", "200"));
const batch = Number(env("BATCH", "50"));
const client = new UniversitasClient({ rpcUrl: rpc, deployment });
const chain = universitasChain(deployment.chainId, rpc);
const admin = createWalletClient({ account: privateKeyToAccount(env("ADMIN_KEY") as Hex), chain, transport: http(rpc) });
const relayer = createWalletClient({ account: privateKeyToAccount(env("RELAYER_KEY") as Hex), chain, transport: http(rpc) });
const pc = client.publicClient;

const unit = keccak256(toBytes(`bench.unit.${Date.now()}`));
const action = keccak256(toBytes("bench.action"));

async function sendAll(wallet: typeof admin, calls: { address: Hex; abi: any; functionName: string; args: unknown[] }[], gas: bigint) {
  let nonce = await pc.getTransactionCount({ address: wallet.account.address, blockTag: "pending" });
  // Fixed generous fees so a burst does not leave transactions below a rising base fee.
  // On Universitas (zero base fee) exempt senders can pass 0 here instead.
  const fees = await pc.estimateFeesPerGas();
  const maxFeePerGas = fees.maxFeePerGas * 4n;
  const maxPriorityFeePerGas = fees.maxPriorityFeePerGas;
  const hashes: Hex[] = [];
  for (let i = 0; i < calls.length; i += batch) {
    const chunk = calls.slice(i, i + batch);
    hashes.push(...(await Promise.all(chunk.map((c) => wallet.writeContract({ ...c, nonce: nonce++, gas, maxFeePerGas, maxPriorityFeePerGas } as never)))));
  }
  return hashes;
}

/** anvil only mines when a transaction arrives; keep it mining while we wait for a burst to drain. */
function keepMining() {
  if (deployment.chainId !== 31337) return () => {};
  const timer = setInterval(() => void pc.request({ method: "evm_mine" as never }).catch(() => {}), 500);
  return () => clearInterval(timer);
}

async function main() {
  console.log(`bench: ${voters} voters on chain ${deployment.chainId} via ${rpc}`);
  // 1. Organisation unit and voters
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.orgStructure, abi: OrgStructureAbi, functionName: "addUnit", args: [unit, "0x" + "0".repeat(64) as Hex, 7, "Benchmark council", ""] }) });
  const keys = Array.from({ length: voters }, () => generatePrivateKey());
  const accounts = keys.map((k) => privateKeyToAccount(k));
  const enrol = [];
  for (let i = 0; i < accounts.length; i += 25) {
    enrol.push({ address: deployment.orgStructure, abi: OrgStructureAbi, functionName: "setMembers", args: [unit, accounts.slice(i, i + 25).map((a) => a.address), 1] });
  }
  const stopMining = keepMining();
  const enrolHashes = await sendAll(admin, enrol, 8_000_000n);
  const enrolled = await Promise.all(enrolHashes.map((hash) => pc.waitForTransactionReceipt({ hash, timeout: 600_000 })));
  if (enrolled.some((r) => r.status !== "success")) throw new Error("enrolment failed");

  console.log(`enrolled ${voters} voters`);
  // 2. Rule and proposal
  const cfg = { exists: true, restrictTargets: true, restrictSelectors: false, votingPeriod: 3600n, quorumBps: 1000n, approvalThresholdBps: 5001n, minimumProposerWeight: 1n };
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "configureRule", args: [action, cfg] }) });
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "setActionTarget", args: [action, deployment.records, true] }) });
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "setVotingDelay", args: [action, 0n] }) });
  const proposer = createWalletClient({ account: accounts[0], chain, transport: http(rpc) });
  // the proposer needs gas unless gas-exempt; fund it from the admin on dev chains
  await pc.waitForTransactionReceipt({ hash: await admin.sendTransaction({ to: accounts[0].address, value: 10n ** 17n } as never) });
  const before = await client.proposalCount();
  await pc.waitForTransactionReceipt({
    hash: await proposer.writeContract({
      address: deployment.hierarchyVoting, abi: HierarchyVotingAbi, functionName: "propose",
      args: [{ structure: deployment.orgStructure, rules: deployment.votingRules, contextId: unit, actionId: action, targets: [deployment.records], values: [0n],
        calldatas: ["0x00000000"], description: `benchmark ${new Date().toISOString()}` }],
    } as never),
  });
  const proposalId = before + 1n;

  console.log(`proposal ${proposalId} open`);
  // 3. Voters sign off-chain (measured separately), relayer submits
  const t0 = performance.now();
  const sigs = await Promise.all(
    accounts.map(async (a) => {
      const td = await client.ballotTypedData(proposalId, 1, a.address, "");
      return { voter: a.address, signature: await a.signTypedData(td as never) };
    }),
  );
  const tSigned = performance.now();
  const startBlock = await pc.getBlockNumber();
  const hashes = await sendAll(relayer, sigs.map((s) => ({ address: deployment.hierarchyVoting, abi: HierarchyVotingAbi, functionName: "castVoteBySig", args: [proposalId, 1, s.voter, "", s.signature] })), 500_000n);
  const tSent = performance.now();
  console.log(`signed ${sigs.length}, submitted ${hashes.length}`);
  const receipts = await Promise.all(hashes.map((hash) => pc.waitForTransactionReceipt({ hash, timeout: 600_000 })));
  const tMined = performance.now();
  const endBlock = receipts.reduce((m, r) => (r.blockNumber > m ? r.blockNumber : m), 0n);
  const ok = receipts.filter((r) => r.status === "success").length;
  const gas = receipts.map((r) => Number(r.gasUsed)).sort((a, b) => a - b);
  const p = (q: number) => gas[Math.min(gas.length - 1, Math.floor(q * gas.length))];
  stopMining();
  const proposal = await client.proposal(proposalId);

  const result = {
    chainId: deployment.chainId,
    voters,
    successful: ok,
    signSeconds: (tSigned - t0) / 1000,
    submitSeconds: (tSent - tSigned) / 1000,
    inclusionSeconds: (tMined - tSigned) / 1000,
    throughputTps: ok / ((tMined - tSigned) / 1000),
    blocks: Number(endBlock - startBlock),
    gasPerVote: { p50: p(0.5), p95: p(0.95), max: gas[gas.length - 1] },
    forVotes: proposal?.forVotes.toString(),
  };
  mkdirSync("bench-results", { recursive: true });
  writeFileSync(`bench-results/${Date.now()}.json`, JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
  console.log(`\n| Voters | Included | Time to include (s) | Throughput (tx/s) | Blocks | Gas per vote p50 / p95 |\n|---|---|---|---|---|---|\n| ${voters} | ${ok} | ${result.inclusionSeconds.toFixed(1)} | ${result.throughputTps.toFixed(1)} | ${result.blocks} | ${result.gasPerVote.p50} / ${result.gasPerVote.p95} |`);
}

void RecordRegistryAbi;
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
