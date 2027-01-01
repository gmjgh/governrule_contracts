// End to end on the devnet, with hidden weights (spec section 19): voters register a leaf through the relayer,
// cast anonymous ballots that carry their class's points without naming the voter or the class, and the trustees
// decrypt the totals and the turnout. Skipped when DEVNET_RPC is not set. Uses the insecure dev scheme for speed.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWalletClient, createPublicClient, http, keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { AnonymousBallotsAbi, EncryptedElectionAbi, University, UniversitasClient, type Deployment } from "@universitas/sdk";
import { anonymousLeaf, anonymousSeedFromSignature, anonymousSeedTypedData, anonymousNullifier, castAnonymousBallot, getScheme, hex, fromHex, initStark, newChannelKeys, openSealedOpening, outcomeBytes, proveHiddenPartial, proveOutcome, provePartialDecryption, sealOpenings, type Opening } from "@universitas/pqballot";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/app.js";
import deployment from "../../../deployments/31337.json" with { type: "json" };

const rpc = process.env.DEVNET_RPC;
const suite = rpc && (deployment as { anonymousBallots?: string }).anonymousBallots ? describe : describe.skip;

// anvil development keys, devnet only
const RELAYER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const ADMIN = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const TRUSTEE_KEYS = [
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
] as const;
const VOTERS = [
  { key: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", choice: 0 }, // academic 1
  { key: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", choice: 1 }, // academic 2
  { key: "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", choice: 1 }, // staff 1
  { key: "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba", choice: 0 }, // student 1
] as const;
const SCHEME = "lwe-regev-v1:dev-goldilocks-n64";

suite("anonymous weighted election on devnet", () => {
  const app = createApp(loadConfig({ RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", RELAYER_PRIVATE_KEY: RELAYER, RELAY_POLICY: "open", RELAY_PER_MINUTE: "1000", RELAY_PER_CLIENT_PER_MINUTE: "1000", TALLY_PER_MINUTE: "1000" } as NodeJS.ProcessEnv));
  const get = async (path: string) => (await app.request(path)).json() as Promise<any>;
  const post = (path: string, body: unknown) => app.request(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const chain = { id: 31337, name: "devnet", nativeCurrency: { name: "uCredit", symbol: "uCR", decimals: 18 }, rpcUrls: { default: { http: [rpc!] } } };
  const pub = createPublicClient({ chain, transport: http(rpc ?? "http://127.0.0.1:8545") });
  const wallet = (key: Hex) => createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(rpc) });
  const send = async (key: Hex, address: Hex, abi: unknown, functionName: string, args: unknown[]) => {
    const hash = await wallet(key).writeContract({ address, abi, functionName, args } as never);
    const r = await pub.waitForTransactionReceipt({ hash });
    expect(r.status).toBe("success");
  };
  const ee = (key: Hex, fn: string, args: unknown[]) => send(key, deployment.encryptedElections as Hex, EncryptedElectionAbi, fn, args);
  const rpcCall = (method: string, params: unknown[] = []) =>
    fetch(rpc!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });

  let snapshot: string;
  beforeAll(async () => {
    snapshot = ((await (await rpcCall("evm_snapshot")).json()) as any).result;
    await initStark();
  });
  afterAll(async () => {
    await rpcCall("evm_revert", [snapshot]);
  });

  it("registers voters, counts hidden weights and decrypts the turnout", async () => {
    const scheme = getScheme(SCHEME);
    const anonAddress = (deployment as { anonymousBallots: string }).anonymousBallots as Hex;

    // 1. trustees make the key: two candidates and the turnout slot
    const setup = scheme.newSetup();
    const shares = TRUSTEE_KEYS.map(() => scheme.keygenShare(setup, 3));
    const publicKey = scheme.combinePublicShares(shares.map((s) => s.public));
    const block = await pub.getBlock();
    const start = BigInt(Math.max(Number(block.timestamp), Math.floor(Date.now() / 1000))) + 600n;
    const config = {
      electorate: deployment.orgStructure, contextId: University.units.university, schemeId: keccak256(new TextEncoder().encode(SCHEME)),
      publicKeyHash: keccak256(publicKey), start, votingDuration: 86_400n, decryptionDuration: 86_400n, turnoutBps: 5000, precision: 1_000_000, threshold: 0,
    };
    const candidates = ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"];
    const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
    await send(ADMIN, anonAddress, AnonymousBallotsAbi, "createAnonymousElection", [config, candidates, trustees, "Rector election with secret weights (demo)", "", [250_000, 100_000, 75_000], false]);
    const id = Number((await get("/encrypted-elections")).items[0].id);
    expect((await get(`/encrypted-elections/${id}`)).anonymous).toBe(true);
    await ee(ADMIN, "publishPublicKey", [BigInt(id), hex(publicKey)]);
    await ee(ADMIN, "registerKeyShares", [BigInt(id), [0n, 1n], shares.map((s) => keccak256(s.public))]);

    // 2. each voter derives a secret from a wallet signature and registers its leaf through the relayer
    const seeds = new Map<string, Uint8Array>();
    for (const v of VOTERS) {
      const voter = privateKeyToAccount(v.key);
      const signature = await voter.signTypedData(anonymousSeedTypedData(deployment.chainId, anonAddress, BigInt(id)));
      const seed = anonymousSeedFromSignature(signature, BigInt(id));
      seeds.set(voter.address, seed);
      const typed = await (await post("/typed-data/anonymous-registration", { electionId: id, voter: voter.address, leaf: anonymousLeaf(seed) })).json() as any;
      const m = typed.message;
      const sig = await voter.signTypedData({ domain: typed.domain, types: typed.types, primaryType: "ForwardRequest", message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) } });
      expect((await post("/relay/forward", { request: m, signature: sig })).status).toBe(200);
    }
    const st = await get(`/encrypted-elections/${id}/anonymous`);
    // academics 250,000 points each, staff 100,000, students 75,000: three classes
    expect(st.classes.map((c: any) => [c.size, c.points])).toEqual([[2, "250000"], [1, "100000"], [1, "75000"]]);
    expect((await get(`/encrypted-elections/${id}`)).castPoints).toBe("675000");

    for (const k of TRUSTEE_KEYS) await ee(k, "confirmPublicKey", [BigInt(id), keccak256(publicKey)]);
    await rpcCall("evm_increaseTime", [700]);
    await rpcCall("evm_mine");

    // 3. voters prove on their own device; the relayer submits, and the chain sees no voter
    const key = fromHex((await get(`/encrypted-elections/${id}/public-key`)).publicKey);
    const ballotOf = async (address: string, choice: number) => {
      // the device fetches every class's leaves and finds its own, so the server does not learn its class
      const seed = seeds.get(address)!;
      const all: string[][] = (await get(`/encrypted-elections/${id}/anonymous/leaves`)).classes;
      const mine = anonymousLeaf(seed).toLowerCase();
      const classIndex = all.findIndex((l) => l.some((x) => x.toLowerCase() === mine));
      const s = (await get(`/encrypted-elections/${id}/anonymous/ballot-statement/${anonymousNullifier(seed, BigInt(id))}`)).statement;
      const statement = { roots: s.roots, points: s.points.map(BigInt), candidates: s.candidates, seq: s.seq };
      return castAnonymousBallot(SCHEME, key, choice, BigInt(id), seed, classIndex, all[classIndex], statement);
    };
    const relay = (b: { ballot: Uint8Array; nullifier: string; proof: Uint8Array }) => post("/relay/anonymous-ballot", { electionId: id, ballot: hex(b.ballot), nullifier: b.nullifier, proof: hex(b.proof) });
    let studentFirst: Awaited<ReturnType<typeof ballotOf>> | undefined;
    for (const v of VOTERS) {
      const b = await ballotOf(privateKeyToAccount(v.key).address, v.choice);
      if (v === VOTERS[0]) {
        const forged = await relay({ ...b, nullifier: "0x" + "00".repeat(31) + "01" });
        expect(forged.status).toBe(400);
        expect(((await forged.json()) as any).error).toMatch(/invalid ballot proof/);
      }
      expect((await relay(b)).status).toBe(200);
      if (v === VOTERS[3]) studentFirst = b;
    }
    // the student changes their mind: the second ballot has the same nullifier and replaces the first
    const student = privateKeyToAccount(VOTERS[3].key).address;
    const first = studentFirst!;
    expect((await relay(await ballotOf(student, 1))).status).toBe(200);
    // nobody can replay the student's first ballot over the new one: its proof was made for an empty count
    const replay = await relay(first);
    expect(replay.status).toBe(400);
    expect(((await replay.json()) as any).error).toMatch(/invalid ballot proof/);
    // the public-weight path is closed for this election
    await expect(wallet(VOTERS[0].key).writeContract({ address: deployment.encryptedElections as Hex, abi: EncryptedElectionAbi, functionName: "castBallot", args: [BigInt(id), "0x00", "0x"] } as never)).rejects.toThrow();

    // 4. voting closes; trustees decrypt the sum of the latest ballots (weight 1 each)
    await rpcCall("evm_increaseTime", [86_400 + 10]);
    await rpcCall("evm_mine");
    const own = await new UniversitasClient({ rpcUrl: rpc!, deployment: deployment as unknown as Deployment }).encryptedElectionSum(BigInt(id));
    expect(own.ballots).toBe(4);
    expect(own.proofsChecked).toBe(true);
    const sum = fromHex(own.sum);
    for (const k of TRUSTEE_KEYS) await ee(k, "commitEncryptedSum", [BigInt(id), keccak256(sum)]);
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const d = scheme.partialDecrypt(shares[i].secret, sum);
      const proof = provePartialDecryption(SCHEME, shares[i].secret, shares[i].public, sum, d, BigInt(id), trustees[i], 0);
      await ee(TRUSTEE_KEYS[i], "publishProvenPartialDecryption", [BigInt(id), 0n, hex(d), hex(shares[i].public), hex(sum), hex(proof)]);
    }
    const check = await get(`/encrypted-elections/${id}/verify`);
    expect(check.checksPassed).toBe(true);
    // candidate 0: academic 1; candidate 1: academic 2, staff, the student's second ballot; then the turnout
    expect(check.totals).toEqual(["250000", "425000", "675000"]);
    for (const k of TRUSTEE_KEYS) await ee(k, "submitResult", [BigInt(id), check.totals.map(BigInt)]);
    const after = await get(`/encrypted-elections/${id}`);
    expect(after.status).toBe("Decided");
    expect(after.winner.toLowerCase()).toBe(candidates[1]);
    expect((await get(`/encrypted-elections/${id}/verify`)).matchesRecorded).toBe(true);
  }, 300_000);

  it("decides a hidden-result election from the outcome alone", async () => {
    const scheme = getScheme(SCHEME);
    const anonAddress = (deployment as { anonymousBallots: string }).anonymousBallots as Hex;
    const setup = scheme.newSetup();
    const shares = TRUSTEE_KEYS.map(() => scheme.keygenShare(setup, 3));
    const publicKey = scheme.combinePublicShares(shares.map((s) => s.public));
    const block = await pub.getBlock();
    const start = BigInt(block.timestamp) + 600n;
    const config = {
      electorate: deployment.orgStructure, contextId: University.units.university, schemeId: keccak256(new TextEncoder().encode(SCHEME)),
      publicKeyHash: keccak256(publicKey), start, votingDuration: 86_400n, decryptionDuration: 86_400n, turnoutBps: 5000, precision: 1_000_000, threshold: 0,
    };
    const candidates = ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"];
    const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
    await send(ADMIN, anonAddress, AnonymousBallotsAbi, "createAnonymousElection", [config, candidates, trustees, "Rector election with a hidden result (demo)", "", [250_000, 100_000, 75_000], true]);
    const id = Number((await get("/encrypted-elections")).items[0].id);
    const info = await get(`/encrypted-elections/${id}`);
    expect(info.hiddenResult).toBe(true);
    await ee(ADMIN, "publishPublicKey", [BigInt(id), hex(publicKey)]);
    await ee(ADMIN, "registerKeyShares", [BigInt(id), [0n, 1n], shares.map((s) => keccak256(s.public))]);
    const seeds = new Map<string, Uint8Array>();
    for (const v of VOTERS) {
      const voter = privateKeyToAccount(v.key);
      // as the web app does: the voting key's typed data comes from the API, with numbers as strings
      const keyTyped = await get(`/typed-data/anonymous-voting-key/${id}`);
      const local = anonymousSeedTypedData(deployment.chainId, anonAddress, BigInt(id));
      expect(keyTyped.domain.verifyingContract.toLowerCase()).toBe(anonAddress.toLowerCase());
      const signature = await voter.signTypedData({ ...keyTyped, domain: { ...keyTyped.domain, chainId: Number(keyTyped.domain.chainId) }, message: { ...keyTyped.message, electionId: BigInt(keyTyped.message.electionId) } });
      expect(signature).toBe(await voter.signTypedData(local));
      const seed = anonymousSeedFromSignature(signature, BigInt(id));
      expect((await app.request(`/encrypted-elections/${id}/anonymous/registrations/${voter.address}`)).status).toBe(404);
      seeds.set(voter.address, seed);
      const typed = await (await post("/typed-data/anonymous-registration", { electionId: id, voter: voter.address, leaf: anonymousLeaf(seed) })).json() as any;
      const m = typed.message;
      const sig = await voter.signTypedData({ domain: typed.domain, types: typed.types, primaryType: "ForwardRequest", message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) } });
      expect((await post("/relay/forward", { request: m, signature: sig })).status).toBe(200);
    }
    for (const k of TRUSTEE_KEYS) await ee(k, "confirmPublicKey", [BigInt(id), keccak256(publicKey)]);
    expect((await app.request(`/encrypted-elections/${id}/anonymous/registrations/${privateKeyToAccount(VOTERS[0].key).address}`)).status).toBe(200);
    await rpcCall("evm_increaseTime", [700]);
    await rpcCall("evm_mine");
    const key = fromHex((await get(`/encrypted-elections/${id}/public-key`)).publicKey);
    for (const v of VOTERS) {
      const seed = seeds.get(privateKeyToAccount(v.key).address)!;
      const all: string[][] = (await get(`/encrypted-elections/${id}/anonymous/leaves`)).classes;
      const mine = anonymousLeaf(seed).toLowerCase();
      const classIndex = all.findIndex((l) => l.some((x) => x.toLowerCase() === mine));
      const s = (await get(`/encrypted-elections/${id}/anonymous/ballot-statement/${anonymousNullifier(seed, BigInt(id))}`)).statement;
      const b = castAnonymousBallot(SCHEME, key, v.choice, BigInt(id), seed, classIndex, all[classIndex], { roots: s.roots, points: s.points.map(BigInt), candidates: s.candidates, seq: s.seq });
      expect((await post("/relay/anonymous-ballot", { electionId: id, ballot: hex(b.ballot), nullifier: b.nullifier, proof: hex(b.proof) })).status).toBe(200);
    }
    await rpcCall("evm_increaseTime", [86_400 + 10]);
    await rpcCall("evm_mine");

    // trustees commit to their partials and seal each opening to the other trustee; nothing readable is published
    const client = new UniversitasClient({ rpcUrl: rpc!, deployment: deployment as unknown as Deployment });
    const sum = fromHex((await client.encryptedElectionSum(BigInt(id))).sum);
    for (const k of TRUSTEE_KEYS) await ee(k, "commitEncryptedSum", [BigInt(id), keccak256(sum)]);
    const channel = TRUSTEE_KEYS.map(() => newChannelKeys());
    const ctx = { chainId: BigInt(deployment.chainId), contract: anonAddress, electionId: BigInt(id) };
    const mine: Opening[] = [];
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const h = proveHiddenPartial(SCHEME, shares[i].secret, shares[i].public, sum, scheme.partialDecrypt(shares[i].secret, sum), BigInt(id), trustees[i], i);
      mine.push(h.opening);
      const sealed = sealOpenings(h.opening, channel.map((c) => c.encapsulationKey), i, ctx);
      await send(TRUSTEE_KEYS[i], anonAddress, AnonymousBallotsAbi, "publishHiddenPartial", [BigInt(id), 0n, hex(h.commitments), hex(shares[i].public), hex(sum), hex(h.proof), hex(sealed)]);
    }
    const partials = await client.hiddenPartials(BigInt(id));
    expect(partials.map((p) => p.keyId)).toEqual([0, 1]);
    // each trustee opens the other's opening and proves the outcome
    for (let i = 0; i < TRUSTEE_KEYS.length; i++) {
      const openings = partials.map((p, j) => (j === i ? mine[i] : openSealedOpening(channel[i].decapsulationKey, fromHex(p.sealedOpenings), j, i, ctx)));
      const e = await client.encryptedElection(BigInt(id));
      const r = proveOutcome(SCHEME, sum, openings, BigInt(id), e.castPoints, Number(e.precision), e.turnoutBps);
      // candidate 1: academic 2 and staff (350,000) beat candidate 0: academic 1 and the student (325,000)
      expect(r.outcome).toEqual({ kind: "decided", winner: 1 });
      expect(hex(r.statement)).toBe((await client.hiddenOutcomeStatement(BigInt(id), hex(outcomeBytes(r.outcome)))).toLowerCase());
      await send(TRUSTEE_KEYS[i], anonAddress, AnonymousBallotsAbi, "submitHiddenOutcome", [BigInt(id), hex(outcomeBytes(r.outcome)), hex(sum), hex(r.proof)]);
    }
    const after = await get(`/encrypted-elections/${id}`);
    expect(after.status).toBe("Decided");
    expect(after.winner.toLowerCase()).toBe(candidates[1]);
    expect(after.totals).toEqual([]);
    const check = await get(`/encrypted-elections/${id}/verify`);
    expect(check.problems).toEqual([]);
    expect(check.checksPassed).toBe(true);
    expect(check.outcome).toEqual({ kind: "decided", winner: 1 });
    expect(check.totals).toBeUndefined();
  }, 300_000);
});
