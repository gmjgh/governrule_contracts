// A hands-on demo of an anonymous election on the local devnet (scripts/devnet.sh), for clicking through the web
// app's voting screens. This script plays the organiser and the two trustees; voters use the web app.
//   npx tsx bench/demo-anonymous.ts setup   creates the election (registration is open until `open`)
//   npx tsx bench/demo-anonymous.ts open    moves the devnet clock to the start of voting
//   npx tsx bench/demo-anonymous.ts close   moves it past the end, decrypts and decides the result
// HIDDEN=0 publishes the totals instead of only the outcome. DEVNET ONLY: it uses anvil's public development keys
// and keeps the trustees' key shares in a local file (demo-anonymous.json), which a real trustee would never do.
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { createPublicClient, createWalletClient, http, keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { AnonymousBallotsAbi, EncryptedElectionAbi, University, UniversitasClient, parseDeployment, universitasChain } from "@universitas/sdk";
import { getScheme, hex, fromHex, initStark, newChannelKeys, openSealedOpening, outcomeBytes, proveHiddenPartial, proveOutcome, provePartialDecryption, sealOpenings, type Opening } from "@universitas/pqballot";

const rpc = process.env.RPC_URL ?? "http://127.0.0.1:8545";
const deploymentFile = process.env.DEPLOYMENT_FILE ?? "../../deployments/31337.json";
const deployment = parseDeployment(JSON.parse(readFileSync(deploymentFile, "utf8")));
const SCHEME = process.env.SCHEME ?? "lwe-regev-v1:dev-goldilocks-n64"; // fast, insecure: devnet demos only
const HIDDEN = (process.env.HIDDEN ?? "1") === "1";
// the quorum in basis points of all points: 20 % lets a few demo voters decide the election
const TURNOUT_BPS = Number(process.env.TURNOUT_BPS ?? "2000");
const STATE = process.env.STATE_FILE ?? "demo-anonymous.json";
const ADMIN = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
// anvil accounts 8 and 9: not among the web app's devnet voters
const TRUSTEE_KEYS = [
  "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
  "0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6",
] as const;
const CANDIDATES = ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"] as const;

if (deployment.chainId !== 31337) throw new Error("this demo runs only on the local devnet (chain 31337)");
const chain = universitasChain(deployment.chainId, rpc);
const pub = createPublicClient({ chain, transport: http(rpc) });
const client = new UniversitasClient({ rpcUrl: rpc, deployment });
const rpcCall = (method: string, params: unknown[] = []) =>
  fetch(rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) }).then((r) => r.json());
const send = async (key: Hex, address: Hex, abi: unknown, functionName: string, args: unknown[]) => {
  const hash = await createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(rpc) }).writeContract({ address, abi, functionName, args } as never);
  const r = await pub.waitForTransactionReceipt({ hash });
  if (r.status !== "success") throw new Error(`${functionName} reverted`);
};
const ee = (key: Hex, fn: string, args: unknown[]) => send(key, deployment.encryptedElections, EncryptedElectionAbi, fn, args);
const moveClockTo = async (timestamp: bigint) => {
  const now = (await pub.getBlock()).timestamp;
  if (timestamp > now) await rpcCall("evm_increaseTime", [Number(timestamp - now)]);
  await rpcCall("evm_mine");
};

interface State { id: string; shares: { secret: string; public: string }[]; start: string; end: string }
const load = (): State => {
  if (!existsSync(STATE)) throw new Error(`run setup first (${STATE} not found)`);
  return JSON.parse(readFileSync(STATE, "utf8"));
};

async function setup() {
  const scheme = getScheme(SCHEME);
  const anon = deployment.anonymousBallots as Hex;
  const setupKey = scheme.newSetup();
  const shares = TRUSTEE_KEYS.map(() => scheme.keygenShare(setupKey, CANDIDATES.length + 1)); // candidates and the turnout
  const publicKey = scheme.combinePublicShares(shares.map((s) => s.public));
  const start = (await pub.getBlock()).timestamp + 3600n; // registration stays open until `open` moves the clock
  const config = {
    electorate: deployment.orgStructure, contextId: University.units.university, schemeId: keccak256(new TextEncoder().encode(SCHEME)),
    publicKeyHash: keccak256(publicKey), start, votingDuration: 86_400n, decryptionDuration: 86_400n, turnoutBps: TURNOUT_BPS, precision: 1_000_000, threshold: 0,
  };
  const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
  const title = HIDDEN ? "Demo: rector election with a hidden result" : "Demo: rector election with secret weights";
  await send(ADMIN, anon, AnonymousBallotsAbi, "createAnonymousElection", [config, CANDIDATES, trustees, title, "", [], HIDDEN]);
  const id = (await client.encryptedElectionCount());
  await ee(ADMIN, "publishPublicKey", [id, hex(publicKey)]);
  await ee(ADMIN, "registerKeyShares", [id, [0n, 1n], shares.map((s) => keccak256(s.public))]);
  for (const k of TRUSTEE_KEYS) await ee(k, "confirmPublicKey", [id, keccak256(publicKey)]);
  const state: State = { id: id.toString(), shares: shares.map((s) => ({ secret: hex(s.secret), public: hex(s.public) })), start: start.toString(), end: (start + 86_400n).toString() };
  writeFileSync(STATE, JSON.stringify(state, null, 2));
  console.log(`election ${id} is open for registration: "${title}". Register in the web app, then run: open`);
}

async function open() {
  const s = load();
  await moveClockTo(BigInt(s.start) + 1n);
  console.log(`voting is open in election ${s.id}. Vote in the web app, then run: close`);
}

async function close() {
  const s = load();
  const id = BigInt(s.id);
  const scheme = getScheme(SCHEME);
  const shares = s.shares.map((x) => ({ secret: fromHex(x.secret), public: fromHex(x.public) }));
  const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
  await moveClockTo(BigInt(s.end) + 1n);
  await initStark();
  const own = await client.encryptedElectionSum(id);
  console.log(`${own.ballots} ballots counted`);
  const sum = fromHex(own.sum);
  for (const k of TRUSTEE_KEYS) await ee(k, "commitEncryptedSum", [id, keccak256(sum)]);
  if (HIDDEN) {
    const anon = deployment.anonymousBallots as Hex;
    const channel = TRUSTEE_KEYS.map(() => newChannelKeys());
    const ctx = { chainId: BigInt(deployment.chainId), contract: anon, electionId: id };
    const mine: Opening[] = [];
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const h = proveHiddenPartial(SCHEME, shares[i].secret, shares[i].public, sum, scheme.partialDecrypt(shares[i].secret, sum), id, trustees[i], i);
      mine.push(h.opening);
      const sealed = sealOpenings(h.opening, channel.map((c) => c.encapsulationKey), i, ctx);
      await send(TRUSTEE_KEYS[i], anon, AnonymousBallotsAbi, "publishHiddenPartial", [id, 0n, hex(h.commitments), hex(shares[i].public), hex(sum), hex(h.proof), hex(sealed)]);
    }
    const listed = await client.hiddenPartials(id);
    const e = await client.encryptedElection(id);
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const openings = listed.map((p, j) => (j === i ? mine[i] : openSealedOpening(channel[i].decapsulationKey, fromHex(p.sealedOpenings), j, i, ctx)));
      const o = proveOutcome(SCHEME, sum, openings, id, e.castPoints, Number(e.precision), e.turnoutBps);
      console.log(`trustee ${i + 1} proves the outcome: ${JSON.stringify(o.outcome)}`);
      await send(TRUSTEE_KEYS[i], anon, AnonymousBallotsAbi, "submitHiddenOutcome", [id, hex(outcomeBytes(o.outcome)), hex(sum), hex(o.proof)]);
      if ((await client.encryptedElection(id)).status !== "Active") break;
    }
  } else {
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const d = scheme.partialDecrypt(shares[i].secret, sum);
      const proof = provePartialDecryption(SCHEME, shares[i].secret, shares[i].public, sum, d, id, trustees[i], 0);
      await ee(TRUSTEE_KEYS[i], "publishProvenPartialDecryption", [id, 0n, hex(d), hex(shares[i].public), hex(sum), hex(proof)]);
    }
    const check = await client.verifyEncryptedResult(id);
    if (!("totals" in check) || !check.checksPassed) throw new Error(`the result does not check: ${JSON.stringify(check)}`);
    for (const k of TRUSTEE_KEYS) await ee(k, "submitResult", [id, (check.totals as bigint[]).map(BigInt)]);
  }
  const after = await client.encryptedElection(id);
  console.log(`election ${id}: ${after.status}${after.status === "Decided" ? `, winner ${after.winner}` : after.status === "Failed" ? ` (${after.failReason})` : ""}. Check it in the web app.`);
}

const step = process.argv[2];
const steps: Record<string, () => Promise<void>> = { setup, open, close };
if (!steps[step]) {
  console.error("usage: demo-anonymous.ts setup | open | close");
  process.exit(1);
}
steps[step]().catch((e) => {
  console.error(e);
  process.exit(1);
});
