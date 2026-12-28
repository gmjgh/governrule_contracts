// Usage: RPC_URL=... DEPLOYMENT_FILE=... ADMIN_KEY=... RELAYER_KEY=... VOTERS=500 npx tsx src/bench.ts
// ADMIN_KEY must hold REGISTRAR_ROLE on OrgStructure and own the voting rules; RELAYER_KEY pays (or is gas-exempt).
// FREE=1: the relayer sends at a zero gas price, which Universitas accepts only because it is gas-exempt; its quota
// counts gas limits, so VOTE_GAS (the limit per vote) decides how many votes fit in a block.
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
const free = env("FREE", "0") === "1";
const voteGas = BigInt(env("VOTE_GAS", "500000"));
// accounts that are not gas-exempt pay at least this (Universitas: the genesis gasexemptionmingasprice)
const minGasPrice = BigInt(env("MIN_GAS_PRICE", "0"));
const client = new UniversitasClient({ rpcUrl: rpc, deployment });
const chain = universitasChain(deployment.chainId, rpc);
const admin = createWalletClient({ account: privateKeyToAccount(env("ADMIN_KEY") as Hex), chain, transport: http(rpc) });
const paid = () => (BigInt(process.env.MIN_GAS_PRICE ?? "0") > 0n ? { maxFeePerGas: BigInt(process.env.MIN_GAS_PRICE!), maxPriorityFeePerGas: BigInt(process.env.MIN_GAS_PRICE!) } : {});
const relayer = createWalletClient({ account: privateKeyToAccount(env("RELAYER_KEY") as Hex), chain, transport: http(rpc) });
const pc = client.publicClient;

const unit = keccak256(toBytes(`bench.unit.${Date.now()}`));
const action = keccak256(toBytes("bench.action"));

async function sendAll(wallet: typeof admin, calls: { address: Hex; abi: any; functionName: string; args: unknown[] }[], gas: bigint, zeroFee = false) {
  let nonce = await pc.getTransactionCount({ address: wallet.account.address, blockTag: "pending" });
  // Fixed generous fees so a burst does not leave transactions below a rising base fee.
  // On Universitas (zero base fee) exempt senders pass 0 instead.
  const fees = await pc.estimateFeesPerGas();
  const atLeast = (x: bigint) => (x > minGasPrice ? x : minGasPrice);
  const maxFeePerGas = zeroFee ? 0n : atLeast(fees.maxFeePerGas * 4n);
  const maxPriorityFeePerGas = zeroFee ? 0n : atLeast(fees.maxPriorityFeePerGas);
  const hashes: Hex[] = [];
  const sentAt: number[] = [];
  for (let i = 0; i < calls.length; i += batch) {
    const chunk = calls.slice(i, i + batch);
    const t = Date.now();
    hashes.push(...(await Promise.all(chunk.map((c) => wallet.writeContract({ ...c, nonce: nonce++, gas, maxFeePerGas, maxPriorityFeePerGas } as never)))));
    sentAt.push(...chunk.map(() => t));
  }
  return Object.assign(hashes, { sentAt });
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
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.orgStructure, abi: OrgStructureAbi, functionName: "addUnit", args: [unit, "0x" + "0".repeat(64) as Hex, 7, "Benchmark council", ""], ...paid() } as never) });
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
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "configureRule", args: [action, cfg] , ...paid() } as never) });
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "setActionTarget", args: [action, deployment.records, true] , ...paid() } as never) });
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "setVotingDelay", args: [action, 0n] , ...paid() } as never) });
  // the rule must allow the benchmark's own unit as the place the decision is taken
  await pc.waitForTransactionReceipt({ hash: await admin.writeContract({ address: deployment.votingRules, abi: TokenStructureVotingRulesAbi, functionName: "setActionContext", args: [action, unit, true] , ...paid() } as never) });
  const proposer = createWalletClient({ account: accounts[0], chain, transport: http(rpc) });
  // the proposer needs gas unless gas-exempt; fund it from the admin on dev chains
  await pc.waitForTransactionReceipt({ hash: await admin.sendTransaction({ to: accounts[0].address, value: 10n ** 17n, ...paid() } as never) });
  const before = await client.proposalCount();
  await pc.waitForTransactionReceipt({
    hash: await proposer.writeContract({
      address: deployment.hierarchyVoting, abi: HierarchyVotingAbi, functionName: "propose",
      args: [{ structure: deployment.orgStructure, rules: deployment.votingRules, contextId: unit, actionId: action, targets: [deployment.records], values: [0n],
        calldatas: ["0x00000000"], description: `benchmark ${new Date().toISOString()}` }], ...paid(),
    } as never),
  });
  const proposalId = before + 1n;

  console.log(`proposal ${proposalId} open`);
  // 3. Voters sign off-chain (measured separately), relayer submits
  const t0 = performance.now();
  // in batches: each typed-data lookup is a few RPC reads, and a thousand at once can exhaust a node's connections
  const sigs: { voter: Hex; signature: Hex }[] = [];
  for (let i = 0; i < accounts.length; i += batch) {
    sigs.push(...(await Promise.all(
      accounts.slice(i, i + batch).map(async (a) => {
        const td = await client.ballotTypedData(proposalId, 1, a.address, "");
        return { voter: a.address as Hex, signature: await a.signTypedData(td as never) };
      }),
    )));
  }
  const tSigned = performance.now();
  // one dry run first, so a vote the contract would refuse stops the benchmark with its reason
  await pc.simulateContract({ account: relayer.account, address: deployment.hierarchyVoting, abi: HierarchyVotingAbi, functionName: "castVoteBySig", args: [proposalId, 1, sigs[0].voter, "", sigs[0].signature] });
  const startBlock = await pc.getBlockNumber();
  const hashes = await sendAll(relayer, sigs.map((s) => ({ address: deployment.hierarchyVoting, abi: HierarchyVotingAbi, functionName: "castVoteBySig", args: [proposalId, 1, s.voter, "", s.signature] })), voteGas, free);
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
  // delay from sending to the block that holds the vote, by block timestamps (whole seconds)
  const blocks = new Map<bigint, { timestamp: bigint; count: number }>();
  for (const r of receipts) {
    if (!blocks.has(r.blockNumber)) blocks.set(r.blockNumber, { timestamp: (await pc.getBlock({ blockNumber: r.blockNumber })).timestamp, count: 0 });
    blocks.get(r.blockNumber)!.count++;
  }
  const delays = receipts.map((r, i) => Number(blocks.get(r.blockNumber)!.timestamp) - Math.floor(hashes.sentAt[i] / 1000)).sort((a, b) => a - b);
  const pd = (q: number) => delays[Math.min(delays.length - 1, Math.floor(q * delays.length))];
  // block intervals over the whole run, including blocks without votes
  const stamps: number[] = [];
  for (let b = startBlock; b <= endBlock; b++) stamps.push(Number((await pc.getBlock({ blockNumber: b })).timestamp));
  const intervals = stamps.slice(1).map((t, i) => t - stamps[i]);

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
    gasLimitPerVote: Number(voteGas),
    zeroFee: free,
    delaySeconds: { p50: pd(0.5), p95: pd(0.95), max: delays[delays.length - 1] },
    votesPerBlock: { max: Math.max(...[...blocks.values()].map((b) => b.count)), blocksWithVotes: blocks.size },
    blockIntervalSeconds: { mean: intervals.reduce((a, b) => a + b, 0) / Math.max(1, intervals.length), max: Math.max(0, ...intervals) },
    forVotes: proposal?.forVotes.toString(),
  };
  mkdirSync("bench-results", { recursive: true });
  writeFileSync(env("RESULT_FILE", `bench-results/${Date.now()}.json`), JSON.stringify(result, null, 2));
  console.log(JSON.stringify(result, null, 2));
  console.log(`\n| Voters | Included | Time to include (s) | Throughput (tx/s) | Blocks | Gas per vote p50 / p95 |\n|---|---|---|---|---|---|\n| ${voters} | ${ok} | ${result.inclusionSeconds.toFixed(1)} | ${result.throughputTps.toFixed(1)} | ${result.blocks} | ${result.gasPerVote.p50} / ${result.gasPerVote.p95} |`);
}

void RecordRegistryAbi;
main().catch((e) => {
  console.error(e);
  process.exit(1);
});
