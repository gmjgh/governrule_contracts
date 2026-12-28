// End to end on the devnet: trustees make keys, voters cast post-quantum encrypted ballots through the relayer,
// anyone computes the encrypted sum from the chain, trustees decrypt and agree on the result.
// Skipped when DEVNET_RPC is not set. Uses the insecure dev scheme for speed; the flow is the same for n4096.
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createWalletClient, createPublicClient, http, keccak256, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { EncryptedElectionAbi, University, UniversitasClient, type Deployment } from "@universitas/sdk";
import { assignSets, BadDealerError, bundleHasShares, castBallot, castProvenBallot, combineThresholdBundles, dealSetKeys, getScheme, hex, fromHex, initStark, newChannelKeys, openKeyBundle, provePartialDecryption, sealKeyBundle, thresholdPartialDecrypt, thresholdPublicKey, thresholdSetSecret, thresholdSets, pack, unpack } from "@universitas/pqballot";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/app.js";
import deployment from "../../../deployments/31337.json" with { type: "json" };

const rpc = process.env.DEVNET_RPC;
const suite = rpc ? describe : describe.skip;

// anvil development keys, devnet only
const RELAYER = "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a";
const ADMIN = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80";
const TRUSTEE_KEYS = [
  "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e",
  "0x4bbbf85ce3377467afe5d46f804f221813b2bb87f24d81f60f1fcdbf7cbf4356",
  "0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97",
] as const;
const VOTERS = [
  { key: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d", choice: 0 }, // academic 1
  { key: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a", choice: 1 }, // academic 2
  { key: "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a", choice: 1 }, // staff 1
  { key: "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba", choice: 0 }, // student 1
] as const;
const SCHEME = "hybrid(lwe-regev-v1:dev-n128+lwe-regev-v1:dev-n96)";

suite("post-quantum encrypted election on devnet", () => {
  const app = createApp(loadConfig({ RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", RELAYER_PRIVATE_KEY: RELAYER, RELAY_POLICY: "open", RELAY_PER_MINUTE: "1000", RELAY_PER_CLIENT_PER_MINUTE: "1000", TALLY_PER_MINUTE: "1000" } as NodeJS.ProcessEnv));
  const get = async (path: string) => (await app.request(path)).json() as Promise<any>;
  const chain = { id: 31337, name: "devnet", nativeCurrency: { name: "uCredit", symbol: "uCR", decimals: 18 }, rpcUrls: { default: { http: [rpc!] } } };
  const pub = createPublicClient({ chain, transport: http(rpc ?? "http://127.0.0.1:8545") }); // not used when skipped
  const wallet = (key: Hex) => createWalletClient({ account: privateKeyToAccount(key), chain, transport: http(rpc) });
  const send = async (key: Hex, functionName: string, args: unknown[]) => {
    const hash = await wallet(key).writeContract({ address: deployment.encryptedElections as Hex, abi: EncryptedElectionAbi, functionName, args } as never);
    const r = await pub.waitForTransactionReceipt({ hash });
    expect(r.status).toBe("success");
  };
  const rpcCall = (method: string, params: unknown[] = []) =>
    fetch(rpc!, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method, params }) });

  // these tests move the chain clock by days: put the chain back afterwards so other test files see it unchanged
  let snapshot: string;
  beforeAll(async () => {
    snapshot = ((await (await rpcCall("evm_snapshot")).json()) as any).result;
  });
  afterAll(async () => {
    await rpcCall("evm_revert", [snapshot]);
  });

  // k: k of the trustees decrypt (0: all); `absent` trustees take no part after the key is set up
  const runElection = async (SCHEME: string, proven: boolean, k = 0, absent: number[] = []) => {
    const scheme = getScheme(SCHEME);
    const schemes = await get("/crypto-schemes");
    expect(schemes.map((s: any) => s.name)).toContain(SCHEME);

    // 1. trustees generate key shares; the joint public key is their sum
    const setup = scheme.newSetup();
    const m = TRUSTEE_KEYS.length;
    const shares = TRUSTEE_KEYS.map(() => scheme.keygenShare(setup, 2));
    // k of m: each set of m - k + 1 trustees gets a key share of its own, dealt by its lowest member (below, the
    // shares travel sealed through the chain); every member checks its key shares against their public halves
    const dealt = k ? TRUSTEE_KEYS.map((_, j) => dealSetKeys(SCHEME, setup, 2, m, k, j)) : [];
    const setShares = new Map(dealt.flatMap((d) => [...d.publicShares]));
    const publicKey = k ? thresholdPublicKey(SCHEME, m, k, setShares) : scheme.combinePublicShares(shares.map((s) => s.public));
    const thresholdShares: Uint8Array[] = [];
    // the public half of each key share, by trustee index (all decrypt) or by set (k of m)
    const keyIds = k ? thresholdSets(m, k) : TRUSTEE_KEYS.map((_, i) => i);
    const keyShareOf = (id: number) => (k ? setShares.get(id)! : shares[id].public);
    const present = TRUSTEE_KEYS.map((_, i) => i).filter((i) => !absent.includes(i));

    // 2. the organiser creates the election and publishes the key
    const block = await pub.getBlock();
    // anvil stamps new blocks with the wall clock, which can be ahead of the last block
    const start = BigInt(Math.max(Number(block.timestamp), Math.floor(Date.now() / 1000))) + 60n;
    const config = {
      electorate: deployment.orgStructure,
      contextId: University.units.university,
      schemeId: keccak256(new TextEncoder().encode(SCHEME)),
      publicKeyHash: keccak256(publicKey),
      start,
      votingDuration: 86_400n,
      decryptionDuration: 86_400n,
      turnoutBps: 5000,
      precision: 1_000_000,
      threshold: k,
    };
    const candidates = ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"];
    const trustees = TRUSTEE_KEYS.map((k) => privateKeyToAccount(k).address);
    await send(ADMIN, "createElection", [config, candidates, trustees, "Student parliament head (encrypted demo)", ""]);
    const list = await get("/encrypted-elections");
    const id = Number(list.items[0].id);
    await send(ADMIN, "publishPublicKey", [BigInt(id), hex(publicKey)]);
    if (k) {
      // the private channel: each trustee registers an ML-KEM-768 key, each dealer posts its bundles sealed to the
      // recipients, and each recipient reads its bundles from the chain and opens them
      const channel = TRUSTEE_KEYS.map(() => newChannelKeys());
      for (let i = 0; i < m; i++) await send(TRUSTEE_KEYS[i], "registerChannelKey", [BigInt(id), hex(channel[i].encapsulationKey)]);
      const ctx = (dealer: number, recipient: number) => ({ chainId: 31337n, contract: deployment.encryptedElections, electionId: BigInt(id), dealer, recipient });
      const client = new UniversitasClient({ rpcUrl: rpc!, deployment: deployment as unknown as Deployment });
      const keys = await client.encryptedElectionChannelKeys(BigInt(id));
      for (let j = 0; j < m; j++) {
        for (let i = 0; i < m; i++) {
          if (i === j || !bundleHasShares(dealt[j].bundles[i])) continue;
          const ek = fromHex(keys.get(trustees[i].toLowerCase())!);
          await send(TRUSTEE_KEYS[j], "postKeyBundle", [BigInt(id), BigInt(i), hex(sealKeyBundle(ek, dealt[j].bundles[i], ctx(j, i)))]);
        }
      }
      for (let i = 0; i < m; i++) {
        const posted = await client.encryptedElectionKeyBundles(BigInt(id), i);
        const received = posted.map((p) => openKeyBundle(channel[i].decapsulationKey, fromHex(p.sealed), ctx(p.dealerIndex, i)));
        thresholdShares.push(combineThresholdBundles(SCHEME, i, [dealt[i].bundles[i], ...received], setShares));
      }
    }
    // the organiser registers the key shares the partial decryptions will be proven against, before any confirmation
    await send(ADMIN, "registerKeyShares", [BigInt(id), keyIds.map(BigInt), keyIds.map((i) => keccak256(keyShareOf(i)))]);
    // every trustee checks that the key is the one built from all trustees' shares; voting waits for all of them
    for (const k of TRUSTEE_KEYS) await send(k, "confirmPublicKey", [BigInt(id), keccak256(publicKey)]);
    await rpcCall("evm_increaseTime", [120]);
    await rpcCall("evm_mine");

    // 3. voters encrypt on their own device and the relayer submits for free
    const key = fromHex((await get(`/encrypted-elections/${id}/public-key`)).publicKey);
    const relayBallot = async (voterKey: Hex, ballot: string, proof: string) => {
      const voter = privateKeyToAccount(voterKey);
      const typed = await (await app.request("/typed-data/encrypted-ballot", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ electionId: id, voter: voter.address, ballot, proof }) })).json() as any;
      const m = typed.message;
      const signature = await voter.signTypedData({
        domain: typed.domain, types: typed.types, primaryType: "ForwardRequest",
        message: { ...m, value: BigInt(m.value), gas: BigInt(m.gas), nonce: BigInt(m.nonce), deadline: Number(m.deadline) },
      });
      return app.request("/relay/forward", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ request: m, signature }) });
    };
    for (const v of VOTERS) {
      const voterAddress = privateKeyToAccount(v.key).address;
      if (proven) {
        const p = castProvenBallot(SCHEME, key, v.choice, BigInt(id), voterAddress);
        if (v === VOTERS[0]) {
          // the relayer refuses a ballot without its proof, and a proof made for another voter
          expect((await relayBallot(v.key, hex(p.ballot), "0x")).status).toBe(400);
          const other = castProvenBallot(SCHEME, key, v.choice, BigInt(id), privateKeyToAccount(VOTERS[1].key).address);
          const refused = await relayBallot(v.key, hex(other.ballot), hex(other.proof));
          expect(refused.status).toBe(400);
          expect(((await refused.json()) as any).error).toMatch(/invalid ballot proof/);
        }
        expect((await relayBallot(v.key, hex(p.ballot), hex(p.proof))).status).toBe(200);
      } else {
        expect((await relayBallot(v.key, hex(castBallot(scheme, key, 2, v.choice)), "0x")).status).toBe(200);
      }
    }
    if (proven) {
      // the student skips the relayer and re-votes directly with an unproven ballot for the other candidate:
      // the chain has no verifier here, so the tally must leave that ballot out
      await send(VOTERS[3].key, "castBallot", [BigInt(id), hex(castBallot(scheme, key, 2, 1)), "0x"]);
    }
    const during = await get(`/encrypted-elections/${id}`);
    expect(during.voterCount).toBe("4");
    expect(during.totals).toEqual([]); // nothing readable while voting

    // 4. voting closes; each trustee decrypts the public encrypted sum with its own share
    await rpcCall("evm_increaseTime", [86_400 + 10]);
    await rpcCall("evm_mine");
    const sumInfo = await get(`/encrypted-elections/${id}/encrypted-sum`);
    if (proven) {
      expect(sumInfo.proofsChecked).toBe(true);
      expect(sumInfo.excluded.map((x: any) => x.voter.toLowerCase())).toEqual([privateKeyToAccount(VOTERS[3].key).address.toLowerCase()]);
    }
    // each trustee computes the sum itself from its own node (never trusting a server's copy) and commits to it;
    // partial decryptions are accepted only once all commitments agree
    const own = await new UniversitasClient({ rpcUrl: rpc!, deployment: deployment as unknown as Deployment }).encryptedElectionSum(BigInt(id));
    expect(own.sum).toBe(sumInfo.sum);
    const sum = fromHex(own.sum);
    for (const i of present) await send(TRUSTEE_KEYS[i], "commitEncryptedSum", [BigInt(id), keccak256(sum)]);
    const publish = async (who: number, mask: number, secret: Uint8Array, d: Uint8Array) => {
      if (proven) {
        // with a proof scheme every partial carries its proof of correctness against the registered key share
        const trustee = privateKeyToAccount(TRUSTEE_KEYS[who]).address;
        const keyShare = keyShareOf(k ? mask : who);
        const proof = provePartialDecryption(SCHEME, secret, keyShare, sum, d, BigInt(id), trustee, mask);
        await send(TRUSTEE_KEYS[who], "publishProvenPartialDecryption", [BigInt(id), BigInt(mask), hex(d), hex(keyShare), hex(sum), hex(proof)]);
      } else if (k) {
        await send(TRUSTEE_KEYS[who], "publishSetPartialDecryption", [BigInt(id), BigInt(mask), hex(d)]);
      } else {
        await send(TRUSTEE_KEYS[who], "publishPartialDecryption", [BigInt(id), hex(d)]);
      }
    };
    if (k) {
      for (const [mask, who] of assignSets(m, k, present)) {
        await publish(who, mask, thresholdSetSecret(thresholdShares[who], mask), thresholdPartialDecrypt(SCHEME, thresholdShares[who], mask, sum));
      }
    } else {
      for (let i = 0; i < TRUSTEE_KEYS.length; i++) await publish(i, 0, shares[i].secret, scheme.partialDecrypt(shares[i].secret, sum));
    }
    const check = await get(`/encrypted-elections/${id}/verify`);
    expect(check.checksPassed).toBe(true);
    expect(check.partialProofsChecked).toBe(proven ? true : null);
    // academics 250,000 points each, staff 100,000, students 75,000
    expect(check.totals).toEqual(proven ? ["250000", "350000"] : ["325000", "350000"]);

    // 5. every trustee submits the totals it computed; the result is final when all agree
    for (const i of present) await send(TRUSTEE_KEYS[i], "submitResult", [BigInt(id), check.totals.map(BigInt)]);
    const after = await get(`/encrypted-elections/${id}`);
    expect(after.status).toBe("Decided");
    expect(after.winner.toLowerCase()).toBe(candidates[1]);
    expect((await get(`/encrypted-elections/${id}/verify`)).matchesRecorded).toBe(true);
  };

  it("runs the whole election with hybrid encryption and anyone can verify the result", () => runElection(SCHEME, false));

  it("runs it with 2 of 3 trustees: the result is decided with the third trustee absent", () => runElection(SCHEME, false, 2, [2]));

  it("runs it with proven ballots: every ballot and every partial decryption carries a zero-knowledge proof", async () => {
    await initStark();
    await runElection("lwe-regev-v1:dev-goldilocks-n64", true);
  }, 240_000);

  it("runs it with proven ballots and 2 of 3 trustees: each set's partial is proven against its own key share", async () => {
    await initStark();
    await runElection("lwe-regev-v1:dev-goldilocks-n64", true, 2, [2]);
  }, 240_000);

  // a 2-of-3 setup where trustee 0 may send trustee 1 a wrong share for set {0,1}; `complainer` complains about
  // trustee 0. Without a judge on this chain the setup ends as disputed, and anyone judges the evidence.
  const complain = async (badShare: boolean, complainer: number) => {
    const scheme = getScheme(SCHEME);
    const [m, k] = [3, 2];
    const setup = scheme.newSetup();
    const dealt = TRUSTEE_KEYS.map((_, j) => dealSetKeys(SCHEME, setup, 2, m, k, j));
    const setShares = new Map(dealt.flatMap((d) => [...d.publicShares]));
    if (badShare) {
      // trustee 0 swaps in the secret of an unrelated key for set {0,1}
      const [magic, mB, kB, dB, entry] = unpack(dealt[0].bundles[1]);
      const other = unpack(unpack(dealSetKeys(SCHEME, setup, 2, m, k, 0).bundles[1])[4])[1];
      dealt[0].bundles[1] = pack([magic, mB, kB, dB, pack([unpack(entry)[0], other])]);
    }
    const publicKey = thresholdPublicKey(SCHEME, m, k, setShares);
    const block = await pub.getBlock();
    const start = BigInt(Math.max(Number(block.timestamp), Math.floor(Date.now() / 1000))) + 600n;
    const config = {
      electorate: deployment.orgStructure, contextId: University.units.university, schemeId: keccak256(new TextEncoder().encode(SCHEME)),
      publicKeyHash: keccak256(publicKey), start, votingDuration: 86_400n, decryptionDuration: 86_400n, turnoutBps: 0, precision: 1_000_000, threshold: k,
    };
    const trustees = TRUSTEE_KEYS.map((t) => privateKeyToAccount(t).address);
    await send(ADMIN, "createElection", [config, ["0x00000000000000000000000000000000000000c0", "0x00000000000000000000000000000000000000c1"], trustees, "Complaint demo", ""]);
    const id = BigInt((await get("/encrypted-elections")).items[0].id);
    const channel = TRUSTEE_KEYS.map(() => newChannelKeys());
    for (let i = 0; i < m; i++) await send(TRUSTEE_KEYS[i], "registerChannelKey", [id, hex(channel[i].encapsulationKey)]);
    const ctx = (dealer: number, recipient: number) => ({ chainId: 31337n, contract: deployment.encryptedElections, electionId: id, dealer, recipient });
    for (let j = 0; j < m; j++) {
      for (let i = 0; i < m; i++) {
        if (i === j || !bundleHasShares(dealt[j].bundles[i])) continue;
        await send(TRUSTEE_KEYS[j], "postKeyBundle", [id, BigInt(i), hex(sealKeyBundle(channel[i].encapsulationKey, dealt[j].bundles[i], ctx(j, i)))]);
      }
    }
    const sets = thresholdSets(m, k);
    await send(ADMIN, "registerKeyShares", [id, sets.map(BigInt), sets.map((mask) => keccak256(setShares.get(mask)!))]);
    const client = new UniversitasClient({ rpcUrl: rpc!, deployment: deployment as unknown as Deployment });
    // the recipient opens what it was sent; a wrong share shows when it combines them
    const posted = await client.encryptedElectionKeyBundles(id, complainer);
    const received = posted.map((p) => openKeyBundle(channel[complainer].decapsulationKey, fromHex(p.sealed), ctx(p.dealerIndex, complainer)));
    const combine = () => combineThresholdBundles(SCHEME, complainer, [dealt[complainer].bundles[complainer], ...received], setShares);
    if (badShare) expect(combine).toThrow(BadDealerError);
    else expect(combine).not.toThrow();
    const tx = await client.complainAboutDealerCalldata(id, 0, complainer, channel[complainer].seed, setShares);
    const hash = await wallet(TRUSTEE_KEYS[complainer]).sendTransaction({ to: tx.to, data: tx.data } as never);
    expect((await pub.waitForTransactionReceipt({ hash })).status).toBe("success");
    const e = await client.encryptedElection(id);
    expect(e.status).toBe("Failed");
    expect(e.failReason).toBe("DealingDisputed");
    const [verdict] = await client.dealingComplaints(id);
    expect(verdict.chainVerdict).toBe("none");
    return { verdict, trustees };
  };

  it("names a dealer who sent a wrong key share, from the evidence of the complaint", async () => {
    const { verdict, trustees } = await complain(true, 1);
    expect(verdict.faulty).toBe(trustees[0]);
    expect(verdict.reason).toMatch(/set 3/);
  }, 120_000);

  it("names a trustee who complains about a dealing that was right", async () => {
    const { verdict, trustees } = await complain(false, 2);
    expect(verdict.faulty).toBe(trustees[2]);
  }, 120_000);
});
