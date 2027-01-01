// An anonymous (hidden-weight) election on a real chain (spec section 19), for the thesis's measurements on the
// 4-validator Universitas network: voters register leaves through the relayer (hashed by the Poseidon2 precompile),
// prove anonymous ballots at the chain's parameters, and the relayer submits them unsigned; the precompiles check
// every proof in consensus.
// Usage: RPC_URL=... DEPLOYMENT_FILE=deployments/72028.json RESULT_FILE=... npx tsx bench/anonymous-network.ts
// The keys are anvil's public development keys: DEVNET ONLY. The voters are SeedDemo's people().
import { readFileSync, writeFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { AnonymousBallotsAbi, EncryptedElectionAbi, GasExemptionRegistryAbi, University, UniversitasClient, parseDeployment, universitasChain } from "@universitas/sdk";
import { anonymousLeaf, anonymousSeedFromSignature, anonymousSeedTypedData, castAnonymousBallot, getScheme, hex, fromHex, initStark, initWasm, newChannelKeys, openSealedOpening, outcomeBytes, proveHiddenPartial, proveOutcome, provePartialDecryption, sealOpenings, type Opening } from "@universitas/pqballot";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/app.js";

const env = (k: string, d?: string) => process.env[k] ?? d ?? (() => { throw new Error(`set ${k}`); })();
const rpc = env("RPC_URL", "http://127.0.0.1:8545");
const deploymentFile = env("DEPLOYMENT_FILE");
const deployment = parseDeployment(JSON.parse(readFileSync(deploymentFile, "utf8")));
const SCHEME = env("SCHEME", "lwe-regev-v1:n4096-goldilocks");
// HIDDEN=1: a hidden result (spec section 20): the trustees publish committed partials and one outcome proof
const HIDDEN = env("HIDDEN", "0") === "1";
const ADMIN = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
// RELAYER_KEY: a dedicated relayer for this election, for example one that is not gas-exempt and sends for free
// only on an allowance granted by vote (GasExemptionRegistry.grantAllowance); the result then shows how much of
// the allowance the election used.
const RELAYER = env("RELAYER_KEY", "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a") as Hex;
const TRUSTEE_KEYS = [
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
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
const post = (path: string, body: unknown) => app.request(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
const gasPrice = BigInt(env("GAS_PRICE", "0"));
const fees = gasPrice > 0n ? { maxFeePerGas: gasPrice, maxPriorityFeePerGas: gasPrice } : {};
const wallet = (key: Hex) => createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(rpc) });
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const gasOf: Record<string, number[]> = {};
const sendTo = async (key: Hex, address: Hex, abi: unknown, functionName: string, args: unknown[]) => {
  const hash = await wallet(key).writeContract({ address, abi, functionName, args, ...fees } as never);
  const r = await pub.waitForTransactionReceipt({ hash, timeout: 300_000 });
  if (r.status !== "success") throw new Error(`${functionName} reverted`);
  (gasOf[functionName] ??= []).push(Number(r.gasUsed));
  return r;
};
const send = (key: Hex, fn: string, args: unknown[]) => sendTo(key, deployment.encryptedElections, EncryptedElectionAbi, fn, args);
const waitUntil = async (timestamp: bigint) => {
  for (;;) {
    if ((await pub.getBlock()).timestamp > timestamp) return;
    await sleep(2_000);
  }
};

const allowance = async () => {
  const relayer = privateKeyToAccount(RELAYER).address;
  const [exempt, a] = await Promise.all([
    pub.readContract({ address: deployment.gasExemptionRegistry, abi: GasExemptionRegistryAbi, functionName: "isExempt", args: [relayer] } as never) as Promise<boolean>,
    pub.readContract({ address: deployment.gasExemptionRegistry, abi: GasExemptionRegistryAbi, functionName: "allowanceOf", args: [relayer] } as never).catch(() => null) as Promise<readonly [bigint, bigint, bigint, bigint, boolean] | null>,
  ]);
  return { relayer, exempt, remaining: a ? Number(a[0]) : null, active: a ? a[4] : null };
};

async function main() {
  if (!deployment.anonymousBallots) throw new Error("the deployment has no AnonymousBallots contract");
  const allowanceBefore = await allowance();
  await initWasm();
  await initStark();
  const scheme = getScheme(SCHEME);
  for (const k of TRUSTEE_KEYS) {
    const h = await wallet(ADMIN).sendTransaction({ to: privateKeyToAccount(k).address, value: 10n ** 19n, ...fees } as never);
    await pub.waitForTransactionReceipt({ hash: h });
  }
  const setup = scheme.newSetup();
  const shares = TRUSTEE_KEYS.map(() => scheme.keygenShare(setup, 3)); // two candidates and the turnout
  const publicKey = scheme.combinePublicShares(shares.map((s) => s.public));
  const votingSeconds = BigInt(env("VOTING_SECONDS", "420"));
  const start = (await pub.getBlock()).timestamp + BigInt(env("SETUP_SECONDS", "300"));
  const config = {
    electorate: deployment.orgStructure, contextId: University.units.university, schemeId: keccak256(new TextEncoder().encode(SCHEME)),
    publicKeyHash: keccak256(publicKey), start, votingDuration: votingSeconds, decryptionDuration: 3600n, turnoutBps: 0, precision: 1_000_000, threshold: 0,
  };
  const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
  const candidates = ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"];
  await sendTo(ADMIN, deployment.anonymousBallots, AnonymousBallotsAbi, "createAnonymousElection", [config, candidates, trustees, HIDDEN ? "Network benchmark (anonymous, hidden result)" : "Network benchmark (anonymous, proven)", "", [], HIDDEN]);
  const id = BigInt((await get("/encrypted-elections")).items[0].id);
  await send(ADMIN, "publishPublicKey", [id, hex(publicKey)]);
  for (const data of client.storePublicKeyCalldatas(id, hex(publicKey))) {
    const h = await wallet(ADMIN).sendTransaction({ to: deployment.encryptedElections, data, ...fees } as never);
    const r = await pub.waitForTransactionReceipt({ hash: h, timeout: 300_000 });
    if (r.status !== "success") throw new Error("storing the key failed");
  }
  await send(ADMIN, "registerKeyShares", [id, trustees.map((_, i) => BigInt(i)), shares.map((s) => keccak256(s.public))]);

  // registration through the relayer, before voting starts
  const seeds = new Map<string, Uint8Array>();
  const registrations = [];
  for (const v of VOTERS) {
    const voter = privateKeyToAccount(v.key);
    const seed = anonymousSeedFromSignature(await voter.signTypedData(anonymousSeedTypedData(deployment.chainId, deployment.anonymousBallots, id)), id);
    seeds.set(voter.address, seed);
    const typed = await (await post("/typed-data/anonymous-registration", { electionId: Number(id), voter: voter.address, leaf: anonymousLeaf(seed) })).json() as any;
    const m = typed.message;
    const signature = await voter.signTypedData({ domain: typed.domain, types: typed.types, primaryType: "ForwardRequest", message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) } });
    const res = await post("/relay/forward", { request: m, signature });
    const out = await res.json() as any;
    if (res.status !== 200) throw new Error(`registration refused: ${String(out.error).slice(0, 300)}`);
    registrations.push({ gas: Number((await pub.getTransactionReceipt({ hash: out.transactionHash })).gasUsed) });
  }
  for (const k of TRUSTEE_KEYS) await send(k, "confirmPublicKey", [id, keccak256(publicKey)]);
  const st = await client.anonymousStatement(id);

  // ballots proved on the voters' devices while the setup clock runs down
  const key = fromHex((await get(`/encrypted-elections/${id}/public-key`)).publicKey);
  const proofs = [];
  for (const v of VOTERS) {
    const voter = privateKeyToAccount(v.key).address;
    const reg = (await client.anonymousRegistration(id, voter))!;
    const leaves = await client.anonymousClassLeaves(id, reg.classIndex);
    const tp = performance.now();
    const b = castAnonymousBallot(SCHEME, key, v.choice, id, seeds.get(voter)!, reg.classIndex, leaves, st.statement);
    proofs.push({ ...b, proveSeconds: (performance.now() - tp) / 1000 });
  }
  await waitUntil(start);
  const ballots = [];
  for (const b of proofs) {
    const tr = performance.now();
    const res = await post("/relay/anonymous-ballot", { electionId: Number(id), ballot: hex(b.ballot), nullifier: b.nullifier, proof: hex(b.proof) });
    const out = await res.json() as any;
    if (res.status !== 200) throw new Error(`relay refused: ${String(out.error).slice(0, 300)}`);
    const receipt = await pub.getTransactionReceipt({ hash: out.transactionHash });
    ballots.push({ proveSeconds: b.proveSeconds, relaySeconds: (performance.now() - tr) / 1000, gas: Number(receipt.gasUsed), ballotBytes: b.ballot.length, proofBytes: b.proof.length });
  }
  console.log("ballots", ballots);

  await waitUntil(start + votingSeconds);
  const sum = fromHex((await client.encryptedElectionSum(id)).sum);
  for (const k of TRUSTEE_KEYS) await send(k, "commitEncryptedSum", [id, keccak256(sum)]);
  const hidden: Record<string, unknown> = {};
  let check: any;
  if (HIDDEN) {
    const anon = deployment.anonymousBallots as Hex;
    const channel = TRUSTEE_KEYS.map(() => newChannelKeys());
    const ctx = { chainId: BigInt(deployment.chainId), contract: anon, electionId: id };
    const mine: Opening[] = [];
    const partials = [];
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const t0 = performance.now();
      const h = proveHiddenPartial(SCHEME, shares[i].secret, shares[i].public, sum, scheme.partialDecrypt(shares[i].secret, sum), id, trustees[i], i);
      const proveSeconds = (performance.now() - t0) / 1000;
      mine.push(h.opening);
      const sealed = sealOpenings(h.opening, channel.map((c) => c.encapsulationKey), i, ctx);
      const r = await sendTo(TRUSTEE_KEYS[i], anon, AnonymousBallotsAbi, "publishHiddenPartial", [id, 0n, hex(h.commitments), hex(shares[i].public), hex(sum), hex(h.proof), hex(sealed)]);
      partials.push({ proveSeconds, gas: Number(r.gasUsed), proofBytes: h.proof.length, sealedBytes: sealed.length });
    }
    const listed = await client.hiddenPartials(id);
    const openings = listed.map((p, j) => (j === 1 ? mine[1] : openSealedOpening(channel[1].decapsulationKey, fromHex(p.sealedOpenings), j, 1, ctx)));
    const e = await client.encryptedElection(id);
    const t0 = performance.now();
    const o = proveOutcome(SCHEME, sum, openings, id, e.castPoints, Number(e.precision), e.turnoutBps);
    const proveSeconds = (performance.now() - t0) / 1000;
    // anyone may submit a proven outcome; here the second trustee does
    const r = await sendTo(TRUSTEE_KEYS[1], anon, AnonymousBallotsAbi, "submitHiddenOutcome", [id, hex(outcomeBytes(o.outcome)), hex(sum), hex(o.proof)]);
    Object.assign(hidden, { partials, outcome: o.outcome, outcomeProof: { proveSeconds, gas: Number(r.gasUsed), proofBytes: o.proof.length } });
    check = await get(`/encrypted-elections/${id}/verify`);
    if (!check.checksPassed) throw new Error(`verification failed: ${JSON.stringify(check)}`);
    console.log("hidden", hidden);
  } else {
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const d = scheme.partialDecrypt(shares[i].secret, sum);
      const proof = provePartialDecryption(SCHEME, shares[i].secret, shares[i].public, sum, d, id, trustees[i], 0);
      await send(TRUSTEE_KEYS[i], "publishProvenPartialDecryption", [id, 0n, hex(d), hex(shares[i].public), hex(sum), hex(proof)]);
    }
    check = await get(`/encrypted-elections/${id}/verify`);
    if (!check.checksPassed) throw new Error(`verification failed: ${JSON.stringify(check)}`);
    for (const k of TRUSTEE_KEYS) await send(k, "submitResult", [id, check.totals.map(BigInt)]);
  }
  const after = await get(`/encrypted-elections/${id}`);
  const allowanceAfter = await allowance();
  const relayerAllowance = allowanceBefore.remaining === null || allowanceAfter.remaining === null ? null : {
    relayer: allowanceBefore.relayer, exempt: allowanceBefore.exempt, before: allowanceBefore.remaining, after: allowanceAfter.remaining, used: allowanceBefore.remaining - allowanceAfter.remaining,
  };
  const result = { chainId: deployment.chainId, scheme: SCHEME, candidates: 2, classes: st.classes.length, status: after.status, winner: after.winner, totals: check.totals ?? null, hidden: HIDDEN ? hidden : null, registrations, ballots, gas: gasOf, relayerAllowance };
  console.log(JSON.stringify(result, null, 2));
  console.log(`RESULT ${HIDDEN ? "hidden" : "anonymous"} ${JSON.stringify({ status: result.status, totals: result.totals, hidden: result.hidden, registrationGas: registrations.map((r) => r.gas), ballots, relayerAllowance })}`);
  writeFileSync(env("RESULT_FILE", "anonymous-network.json"), JSON.stringify(result, null, 2));
  if (after.status !== "Decided") throw new Error(`election ended ${after.status}`);
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
