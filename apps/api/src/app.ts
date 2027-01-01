import { Hono } from "hono";
import { cors } from "hono/cors";
import { z } from "zod";
import type { Address, Hex } from "viem";
import { UniversitasClient, toJson, tools, toolJsonSchema, runTool, EncryptedElectionAbi } from "@universitas/sdk";
import { decodeFunctionData, toFunctionSelector } from "viem";
import { decodeBallot, fromHex as pqFromHex, getScheme, supportsProofs, verifyBallotProof, verifyAnonymousBallotProof, initStark, anonymousSeedTypedData } from "@universitas/pqballot";
import type { Config } from "./config.js";
import { Relayer } from "./relayer.js";
import { chat, type ChatMessage } from "./chat.js";
import { openApi } from "./openapi.js";
import { Auth, type AuthConfig } from "./auth.js";
import nodemailer from "nodemailer";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";

const hex32 = z.string().regex(/^0x[0-9a-fA-F]{64}$/);
const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/);
const sig = z.string().regex(/^0x[0-9a-fA-F]+$/);

export function createApp(config: Config, overrides: { sendEmail?: (to: string, link: string) => Promise<void> } = {}) {
  const client = new UniversitasClient({ rpcUrl: config.RPC_URL, deployment: config.deployment });
  const relayer = config.RELAYER_PRIVATE_KEY ? new Relayer(client, config.RELAYER_PRIVATE_KEY as Hex, config.RPC_URL, config.RELAYER_FEES === "free") : null;
  const app = new Hono();
  const auth = config.AUTH_SECRET ? new Auth(authConfig(config, overrides.sendEmail), client, config.RPC_URL) : null;

  app.use("*", cors({ origin: config.CORS_ORIGIN }));
  app.onError((err, c) => {
    const status = err instanceof z.ZodError ? 400 : 500;
    return c.json({ error: err instanceof z.ZodError ? "invalid request" : err.message, details: err instanceof z.ZodError ? err.issues : undefined }, status);
  });

  const json = (c: { json: (v: unknown, s?: number) => Response }, v: unknown, status = 200) => c.json(toJson(v), status as never);
  const page = (q: Record<string, string | undefined>) => ({
    offset: z.coerce.number().int().min(0).default(0).parse(q.offset),
    limit: z.coerce.number().int().min(1).max(100).default(20).parse(q.limit),
  });
  const hasKey = (key: string | undefined) => Boolean(key && config.apiKeys.includes(key));
  // Fixed-window counters in memory: enough to stop one signer or client from draining the relayer or the chat.
  // Only expired windows are dropped, so flooding the map with new keys cannot reset anyone's counter. Each purpose
  // has its own map, so filling one (say with many client addresses) does not lock anyone out of the others.
  const limiter = () => {
    const windows = new Map<string, { start: number; count: number }>();
    let lastSweep = 0;
    return (bucket: string, perMinute: number) => {
      const now = Date.now();
      if (windows.size > 100_000 && now - lastSweep > 1_000) {
        lastSweep = now; // at most one sweep a second, however many requests arrive
        for (const [k, w] of windows) if (now - w.start > 60_000) windows.delete(k);
      }
      const w = windows.get(bucket);
      if (!w || now - w.start > 60_000) {
        if (windows.size > 200_000) return false; // still full of live windows: refuse rather than forget them
        windows.set(bucket, { start: now, count: 1 });
        return true;
      }
      w.count += 1;
      return w.count <= perMinute;
    };
  };
  const limits = { signer: limiter(), client: limiter(), chat: limiter(), tally: limiter(), email: limiter(), mailbox: limiter() };
  // IPv6 clients are counted per /64, the block one subscriber usually holds, so rotating addresses inside it
  // does not give a new counter each time.
  const clientKey = (address: string) => {
    const a = address.replace(/^::ffff:/i, "");
    if (!a.includes(":")) return a;
    const [head] = a.split("::");
    const groups = head.split(":").filter(Boolean);
    const full = a.includes("::") ? [...groups, "0", "0", "0", "0"] : a.split(":");
    return `${full.slice(0, 4).join(":")}::/64`;
  };
  // The client address: the socket's peer when the API is reached directly, otherwise the entry the trusted proxy
  // nearest the client added (counting TRUST_PROXY_HOPS from the end), which the caller cannot choose.
  const clientOf = (c: { req: { header: (n: string) => string | undefined }; env?: unknown }) => {
    const peer = (c.env as { incoming?: { socket?: { remoteAddress?: string } } } | undefined)?.incoming?.socket?.remoteAddress;
    const viaProxy = config.TRUST_PROXY_HOPS > 0 && (config.TRUSTED_PROXIES.length === 0 || (peer !== undefined && config.TRUSTED_PROXIES.includes(peer.replace(/^::ffff:/i, ""))));
    if (viaProxy) {
      const hops = (c.req.header("x-forwarded-for") ?? "").split(",").map((x) => x.trim()).filter(Boolean);
      return clientKey(hops.at(-config.TRUST_PROXY_HOPS) ?? "unknown");
    }
    return clientKey(peer ?? "local");
  };
  // Runs one relayed request per signer at a time.
  const queues = new Map<string, Promise<unknown>>();
  const perSigner = <T>(signer: Address, f: () => Promise<T>): Promise<T> => {
    const k = signer.toLowerCase();
    const run = (queues.get(k) ?? Promise.resolve()).catch(() => undefined).then(f);
    queues.set(k, run);
    run.finally(() => queues.get(k) === run && queues.delete(k)).catch(() => undefined);
    return run;
  };
  /** Refusal reason, or null when the relayer may pay for this signer. */
  const relayRefusal = async (signer: Address, key: string | undefined, gas: bigint): Promise<string | null> => {
    if (gas > config.RELAY_MAX_GAS) return `a relayed request may ask for at most ${config.RELAY_MAX_GAS} gas`;
    if (hasKey(key)) return null;
    // identity first, so that throwaway signers never get a counter of their own
    if (config.RELAY_POLICY !== "open" && !(await client.identityStatus(signer)).verified) {
      return "the relayer pays only for verified accounts: sign in first";
    }
    if (!limits.signer(signer.toLowerCase(), config.RELAY_PER_MINUTE)) return "too many relayed requests from this account; try again in a minute";
    return null;
  };
  const requireKey = (key: string | undefined) => {
    if (config.apiKeys.length > 0 && !hasKey(key)) throw new Error("unauthorised: missing or wrong x-api-key");
  };

  app.get("/openapi.json", (c) => c.json(openApi));
  app.get("/health", async (c) => json(c, { ok: true, ...(await client.chainInfo()), relayer: relayer?.address ?? null }));

  app.get("/modules", async (c) => json(c, await client.modules()));
  app.get("/units", async (c) => {
    const { offset, limit } = page(c.req.query());
    return json(c, await client.units(offset, limit));
  });
  app.get("/units/:id", async (c) => {
    const unit = await client.unit(hex32.parse(c.req.param("id")) as Hex);
    return unit ? json(c, unit) : c.json({ error: "unit not found" }, 404);
  });
  app.get("/units/:id/members", async (c) => {
    const { offset, limit } = page(c.req.query());
    return json(c, await client.members(hex32.parse(c.req.param("id")) as Hex, offset, limit));
  });
  app.get("/units/:id/members/:account", async (c) =>
    json(c, await client.membership(addr.parse(c.req.param("account")) as Address, hex32.parse(c.req.param("id")) as Hex)),
  );

  app.get("/proposals", async (c) => {
    const { offset, limit } = page(c.req.query());
    return json(c, await client.proposals(offset, limit));
  });
  app.get("/proposals/:id", async (c) => {
    const p = await client.proposal(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))));
    return p ? json(c, p) : c.json({ error: "proposal not found" }, 404);
  });
  app.get("/rules/:actionId", async (c) => json(c, await client.ruleFor(hex32.parse(c.req.param("actionId")) as Hex)));

  app.get("/elections", async (c) => {
    const { offset, limit } = page(c.req.query());
    return json(c, await client.elections(offset, limit));
  });
  app.get("/elections/:id", async (c) => {
    const e = await client.election(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))));
    return e ? json(c, e) : c.json({ error: "election not found" }, 404);
  });

  app.get("/records/:id", async (c) => {
    const r = await client.record(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))));
    return r ? json(c, r) : c.json({ error: "record not found" }, 404);
  });
  app.get("/verify/:contentHash", async (c) => json(c, await client.verifyDocument(hex32.parse(c.req.param("contentHash")) as Hex)));
  app.get("/offices/:unitId/:officeId", async (c) => {
    const unitId = hex32.parse(c.req.param("unitId")) as Hex;
    const officeId = hex32.parse(c.req.param("officeId")) as Hex;
    return json(c, { holders: await client.currentHolders(unitId, officeId), history: await client.mandateHistory(unitId, officeId) });
  });
  app.get("/accounts/:account/gas", async (c) => json(c, await client.gasExemption(addr.parse(c.req.param("account")) as Address)));
  app.get("/validators", async (c) => json(c, await client.validators()));

  // ---------------------------------------------------------------- prepare-to-sign
  app.get("/typed-data/ballot", async (c) => {
    const q = z.object({ proposalId: z.coerce.bigint(), support: z.coerce.number().int().min(0).max(2), voter: addr, reason: z.string().default("") }).parse(c.req.query());
    return json(c, await client.ballotTypedData(q.proposalId, q.support, q.voter as Address, q.reason));
  });
  app.get("/typed-data/election-vote", async (c) => {
    const q = z.object({ electionId: z.coerce.bigint(), candidateIndex: z.coerce.number().int().min(0), voter: addr }).parse(c.req.query());
    return json(c, await client.forwardRequestTypedData(q.voter as Address, client.deployment.elections, client.electionVoteCalldata(q.electionId, q.candidateIndex)));
  });

  app.get("/typed-data/election-commit", async (c) => {
    const q = z.object({ electionId: z.coerce.bigint(), commitment: hex32, voter: addr }).parse(c.req.query());
    return json(c, await client.forwardRequestTypedData(q.voter as Address, client.deployment.elections, client.electionCommitCalldata(q.electionId, q.commitment as Hex)));
  });
  app.get("/typed-data/election-reveal", async (c) => {
    const q = z.object({ electionId: z.coerce.bigint(), candidateIndex: z.coerce.number().int().min(0), salt: hex32, voter: addr }).parse(c.req.query());
    return json(c, await client.forwardRequestTypedData(q.voter as Address, client.deployment.elections, client.electionRevealCalldata(q.electionId, q.candidateIndex, q.salt as Hex)));
  });

  // ---------------------------------------------------------------- relayer (gasless for the voter)
  app.post("/relay/ballot", async (c) => {
    if (!hasKey(c.req.header("x-api-key")) && !limits.client(clientOf(c), config.RELAY_PER_CLIENT_PER_MINUTE)) {
      return c.json({ error: "too many requests; try again in a minute" }, 429);
    }
    if (!relayer) return c.json({ error: "relayer not configured" }, 503);
    const b = z.object({ proposalId: z.coerce.bigint(), support: z.number().int().min(0).max(2), voter: addr, reason: z.string().default(""), signature: sig }).parse(await c.req.json());
    const refusal = await relayRefusal(b.voter as Address, c.req.header("x-api-key"), 0n);
    if (refusal) return c.json({ error: refusal }, refusal.startsWith("too many") ? 429 : 403);
    return json(c, await relayer.relayBallot({ ...b, voter: b.voter as Address, signature: b.signature as Hex }));
  });
  app.post("/relay/forward", async (c) => {
    if (!hasKey(c.req.header("x-api-key")) && !limits.client(clientOf(c), config.RELAY_PER_CLIENT_PER_MINUTE)) {
      return c.json({ error: "too many requests; try again in a minute" }, 429);
    }
    if (!relayer) return c.json({ error: "relayer not configured" }, 503);
    const b = z
      .object({
        request: z.object({ from: addr, to: addr, value: z.union([z.string(), z.number()]), gas: z.union([z.string(), z.number()]), deadline: z.union([z.string(), z.number()]), data: sig }),
        signature: sig,
      })
      .parse(await c.req.json());
    const allowedTargets = [client.deployment.elections, client.deployment.hierarchyVoting, client.deployment.treasury, client.deployment.encryptedElections, client.deployment.anonymousBallots]
      .filter((t): t is Address => Boolean(t))
      .map((t) => t.toLowerCase());
    if (!allowedTargets.includes(b.request.to.toLowerCase())) {
      return c.json({ error: "the relayer only forwards calls to the voting, election, encrypted election and treasury modules" }, 400);
    }
    const forward = { ...b.request, value: String(b.request.value), gas: String(b.request.gas), from: b.request.from as Address, to: b.request.to as Address, data: b.request.data as Hex };
    if (BigInt(b.request.gas) > config.RELAY_MAX_GAS) return c.json({ error: `a relayed request may ask for at most ${config.RELAY_MAX_GAS} gas` }, 403);
    // the signature first: nothing else (quotas, identity, proofs) runs for a request its signer did not sign
    if (!(await relayer.isValidForward(forward, b.signature as Hex))) return c.json({ error: "invalid or expired forward request" }, 400);
    const refusal = await relayRefusal(forward.from, c.req.header("x-api-key"), BigInt(b.request.gas));
    if (refusal) return c.json({ error: refusal }, refusal.startsWith("too many") ? 429 : 403);
    if (b.request.to.toLowerCase() === client.deployment.encryptedElections.toLowerCase()) {
      const proofRefusal = await checkBallotProof(forward.from, forward.data);
      if (proofRefusal) return c.json({ error: proofRefusal }, 400);
    }
    // one request per signer at a time: two copies of one signed request would both pass the checks above, and
    // the second would only revert on chain after using block space
    return json(c, await perSigner(forward.from, () => relayer!.relayForward(forward, b.signature as Hex)));
  });

  // Anonymous ballots carry no signature: the proof is the authorisation, so it is checked before the relayer pays,
  // and one ballot per nullifier is in flight at a time. The relayer sees the sender's network address but the chain
  // does not; a voter who wants to hide that too can submit through any other account or a mix network.
  app.post("/relay/anonymous-ballot", async (c) => {
    if (!hasKey(c.req.header("x-api-key")) && !limits.client(clientOf(c), config.RELAY_PER_CLIENT_PER_MINUTE)) {
      return c.json({ error: "too many requests; try again in a minute" }, 429);
    }
    if (!relayer) return c.json({ error: "relayer not configured" }, 503);
    const b = z.object({ electionId: z.coerce.bigint(), ballot: sig, nullifier: hex32, proof: sig }).parse(await c.req.json());
    if (!limits.signer(`nullifier:${b.nullifier.toLowerCase()}`, config.RELAY_PER_MINUTE)) return c.json({ error: "too many ballots with this nullifier; try again in a minute" }, 429);
    starkReady ??= initStark();
    await starkReady;
    const key = await client.encryptedElectionPublicKey(b.electionId);
    if (!key) return c.json({ error: "the election's public key is not published yet" }, 400);
    const { statement } = await client.anonymousBallotStatement(b.electionId, b.nullifier as Hex);
    const reason = verifyAnonymousBallotProof(pqFromHex(key), pqFromHex(b.ballot), pqFromHex(b.proof), b.electionId, b.nullifier, statement);
    if (reason) return c.json({ error: `invalid ballot proof: ${reason}` }, 400);
    const ballot = { electionId: b.electionId, ballot: b.ballot as Hex, nullifier: b.nullifier as Hex, proof: b.proof as Hex };
    return json(c, await perSigner(b.nullifier as Address, () => relayer!.relayAnonymousBallot(ballot)));
  });

  // ---------------------------------------------------------------- ballot proofs
  // Ballots of a proof-capable scheme must carry a valid zero-knowledge proof. The relayer checks it before it pays
  // for the transaction; a Besu precompile will make the same check part of consensus.
  let starkReady: Promise<void> | null = null;
  const keyCache = new Map<string, Uint8Array>();
  async function checkBallotProof(voter: Address, data: Hex): Promise<string | null> {
    let call;
    try {
      call = decodeFunctionData({ abi: EncryptedElectionAbi, data });
    } catch {
      // fail closed for anything that claims to be a ballot
      return data.slice(0, 10).toLowerCase() === toFunctionSelector("castBallot(uint256,bytes,bytes)") ? "malformed castBallot call" : null;
    }
    if (call.functionName !== "castBallot") return null;
    const [electionId, ballotHex, proofHex] = call.args as readonly [bigint, Hex, Hex];
    let schemeId: string;
    try {
      schemeId = decodeBallot(pqFromHex(ballotHex)).schemeId;
    } catch {
      return "not a ballot envelope";
    }
    let scheme;
    try {
      scheme = getScheme(schemeId);
    } catch {
      return `unknown ballot scheme ${schemeId}`;
    }
    if (!supportsProofs(scheme)) return null;
    if (proofHex === "0x") return `ballots of ${schemeId} need a validity proof`;
    starkReady ??= initStark();
    await starkReady;
    const cacheKey = electionId.toString();
    let key = keyCache.get(cacheKey);
    if (!key) {
      const k = await client.encryptedElectionPublicKey(electionId);
      if (!k) return "the election's public key is not published yet";
      key = pqFromHex(k);
      keyCache.set(cacheKey, key);
    }
    const reason = verifyBallotProof(key, pqFromHex(ballotHex), pqFromHex(proofHex), electionId, voter);
    return reason ? `invalid ballot proof: ${reason}` : null;
  }

  // ---------------------------------------------------------------- sign-in (SSO, email link, Diia) and wallet binding
  const needAuth = () => {
    if (!auth) throw new Error("sign-in not configured: set AUTH_SECRET");
    return auth;
  };
  app.get("/auth/nonce", (c) => c.json({ nonce: needAuth().nonce(), chainId: client.deployment.chainId, domain: new URL(config.PUBLIC_URL).host }));
  app.get("/auth/oidc/start", async (c) => {
    const { url, browser } = await needAuth().oidcStart();
    const secure = config.PUBLIC_URL.startsWith("https:") ? "; Secure" : "";
    c.header("set-cookie", `uv_oidc=${browser}; Path=/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=600${secure}`);
    return c.redirect(url);
  });
  app.get("/auth/oidc/callback", async (c) => {
    const cookie = /(?:^|;\s*)uv_oidc=([A-Za-z0-9_-]+)/.exec(c.req.header("cookie") ?? "")?.[1];
    const ticket = await needAuth().oidcCallback(z.string().parse(c.req.query("code")), z.string().parse(c.req.query("state")), cookie);
    c.header("set-cookie", "uv_oidc=; Path=/auth/oidc; HttpOnly; SameSite=Lax; Max-Age=0");
    return c.redirect(`${config.WEB_URL}/#ticket=${ticket}`);
  });
  app.post("/auth/email/start", async (c) => {
    const email = z.object({ email: z.string().email() }).parse(await c.req.json()).email;
    // each request sends a mail: limited per client and per mailbox, so the API cannot be used to flood inboxes
    if (!limits.email(clientOf(c), config.EMAIL_PER_MINUTE) || !limits.mailbox(email.trim().toLowerCase(), 1)) {
      return c.json({ error: "too many sign-in mails; try again in a minute" }, 429);
    }
    await needAuth().emailStart(email);
    return c.json({ sent: true });
  });
  app.post("/auth/email/verify", async (c) => c.json({ ticket: await needAuth().emailVerify(z.object({ token: z.string() }).parse(await c.req.json()).token) }));
  app.get("/auth/diia/start", async (c) => c.redirect(await needAuth().diiaStart()));
  app.post("/auth/bind", async (c) => {
    const b = z.object({ ticket: z.string(), message: z.string(), signature: sig }).parse(await c.req.json());
    return json(c, await needAuth().bind({ ...b, signature: b.signature as Hex }));
  });
  // ---------------------------------------------------------------- history and treasury (read from the chain)
  const historyQuery = (c: { req: { query: (k: string) => string | undefined } }) => ({
    offset: z.coerce.number().int().min(0).default(0).parse(c.req.query("offset") ?? 0),
    limit: z.coerce.number().int().min(1).max(100).default(20).parse(c.req.query("limit") ?? 20),
    newestFirst: c.req.query("order") !== "oldest",
  });
  app.get("/history/account/:account", async (c) => {
    const q = historyQuery(c);
    return json(c, await client.history("account", addr.parse(c.req.param("account")), q.offset, q.limit, q.newestFirst));
  });
  app.get("/history/unit/:unitId", async (c) => {
    const q = historyQuery(c);
    return json(c, await client.history("unit", z.string().regex(/^0x[0-9a-fA-F]{64}$/).parse(c.req.param("unitId")), q.offset, q.limit, q.newestFirst));
  });
  app.get("/history/kind/:kind", async (c) => {
    const q = historyQuery(c);
    return json(c, await client.history("kind", z.string().min(1).parse(c.req.param("kind")), q.offset, q.limit, q.newestFirst));
  });
  app.get("/treasury", async (c) => json(c, await client.treasury()));

  // ---------------------------------------------------------------- encrypted (post-quantum) elections
  app.get("/crypto-schemes", async (c) => json(c, await client.cryptoSchemes()));
  app.get("/encrypted-elections", async (c) => {
    const p = page(c.req.query());
    return json(c, await client.encryptedElections(p.offset, p.limit));
  });
  app.get("/encrypted-elections/:id", async (c) => json(c, await client.encryptedElection(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))))));
  app.get("/encrypted-elections/:id/public-key", async (c) => {
    const key = await client.encryptedElectionPublicKey(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))));
    return key ? c.json({ publicKey: key }) : c.json({ error: "public key not published yet" }, 404);
  });
  // Recomputing a tally reads every ballot and may check every proof, so these two are limited per client and
  // cached per election and block: repeated requests between blocks cost nothing, and concurrent ones share work.
  const tallyCache = new Map<string, Promise<unknown>>();
  const cachedTally = async (c: { req: { header: (n: string) => string | undefined }; env?: unknown }, kind: "sum" | "verify", id: bigint) => {
    if (!hasKey(c.req.header("x-api-key")) && !limits.tally(clientOf(c), config.TALLY_PER_MINUTE)) return null;
    const block = await client.blockNumber();
    const k = `${kind}:${id}:${block}`;
    let p = tallyCache.get(k);
    if (!p) {
      if (tallyCache.size > 256) tallyCache.clear();
      p = kind === "sum" ? client.encryptedElectionSum(id) : client.verifyEncryptedResult(id);
      tallyCache.set(k, p);
      p.catch(() => tallyCache.delete(k));
    }
    return p;
  };
  for (const [path, kind] of [["encrypted-sum", "sum"], ["verify", "verify"]] as const) {
    app.get(`/encrypted-elections/:id/${path}`, async (c) => {
      const r = await cachedTally(c, kind, BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))));
      return r === null ? c.json({ error: "too many requests; try again in a minute" }, 429) : json(c, r);
    });
  }
  // anonymous (hidden-weight) elections: the classes and their leaves, which a voter's device needs to prove a ballot
  app.get("/encrypted-elections/:id/anonymous", async (c) => json(c, await client.anonymousStatement(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))))));
  // every class's leaves at once: a device that finds its own leaf there tells this server nothing about its class
  app.get("/encrypted-elections/:id/anonymous/leaves", async (c) => json(c, { classes: await client.anonymousAllClassLeaves(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id")))) }));
  // what a ballot for this nullifier is proved against now (the classes, the candidates and the ballot count)
  app.get("/encrypted-elections/:id/anonymous/ballot-statement/:nullifier", async (c) => {
    const id = BigInt(z.coerce.number().int().min(1).parse(c.req.param("id")));
    return json(c, await client.anonymousBallotStatement(id, hex32.parse(c.req.param("nullifier")) as Hex));
  });
  app.get("/encrypted-elections/:id/anonymous/classes/:class/leaves", async (c) => {
    const id = BigInt(z.coerce.number().int().min(1).parse(c.req.param("id")));
    const cls = z.coerce.number().int().min(0).max(7).parse(c.req.param("class"));
    return json(c, { leaves: await client.anonymousClassLeaves(id, cls) });
  });
  app.get("/encrypted-elections/:id/anonymous/registrations/:account", async (c) => {
    const r = await client.anonymousRegistration(BigInt(z.coerce.number().int().min(1).parse(c.req.param("id"))), addr.parse(c.req.param("account")) as Address);
    return r ? json(c, r) : c.json({ error: "not registered" }, 404);
  });
  // what a voter's wallet signs to derive their anonymous voting key: the same signature every time, so a device
  // can derive the key again to vote; signing it sends nothing
  app.get("/typed-data/anonymous-voting-key/:id", async (c) => {
    const to = client.deployment.anonymousBallots;
    if (!to) return c.json({ error: "this deployment has no AnonymousBallots contract" }, 404);
    const id = BigInt(z.coerce.number().int().min(1).parse(c.req.param("id")));
    return json(c, anonymousSeedTypedData(client.deployment.chainId, to, id));
  });
  app.post("/typed-data/anonymous-registration", async (c) => {
    const b = z.object({ electionId: z.coerce.number().int().min(1), voter: addr, leaf: hex32 }).parse(await c.req.json());
    const to = client.deployment.anonymousBallots;
    if (!to) return c.json({ error: "this deployment has no AnonymousBallots contract" }, 404);
    // 16 Poseidon2 compressions in Solidity (about 32k gas each) when the chain has no Poseidon2 precompile
    return json(c, await client.forwardRequestTypedData(b.voter as Address, to, client.registerAnonymousCalldata(BigInt(b.electionId), b.leaf as Hex), 1_200_000n));
  });
  app.post("/typed-data/encrypted-ballot", async (c) => {
    const b = z.object({ electionId: z.coerce.number().int().min(1), voter: addr, ballot: sig, proof: z.string().regex(/^0x([0-9a-fA-F]{2})*$/).default("0x") }).parse(await c.req.json());
    const data = client.castEncryptedBallotCalldata(BigInt(b.electionId), b.ballot as Hex, b.proof as Hex);
    // inner call: copies and log data per byte, plus the ballot-proof precompile (9M + 8 per input byte + 60k per
    // key chunk) when there is a proof
    const bytes = (b.ballot.length + b.proof.length - 4) / 2;
    const chunks = b.proof === "0x" ? 0 : (await client.encryptedElectionKeyChunks(BigInt(b.electionId))).length;
    const gas = 1_500_000n + BigInt(Math.ceil(bytes * 24)) + (b.proof === "0x" ? 0n : 9_500_000n + 70_000n * BigInt(chunks));
    return json(c, await client.forwardRequestTypedData(b.voter as Address, client.deployment.encryptedElections, data, gas));
  });
  app.get("/accounts/:account/allowance", async (c) => {
    const account = addr.parse(c.req.param("account")) as Address;
    return json(c, { account, canClaim: await client.canClaimAllowance(account) });
  });
  app.get("/typed-data/allowance-claim", async (c) => {
    const account = addr.parse(c.req.query("account")) as Address;
    return json(c, await runTool(client, "prepare_allowance_claim", { account, provider: c.req.query("provider") ?? "universitySso" }));
  });
  // ---------------------------------------------------------------- public anchors (OpenTimestamps proofs on disk)
  const anchorName = /^universitas-(\d+)-(\d+)\.txt(\.ots)?$/;
  app.get("/anchors", (c) => {
    const dir = config.ANCHOR_DIR;
    if (!dir || !existsSync(dir)) return c.json({ configured: Boolean(dir), items: [] });
    const items = readdirSync(dir)
      .map((f) => ({ f, m: anchorName.exec(f) }))
      .filter((x) => x.m && !x.m[3])
      .map(({ f, m }) => ({
        chainId: Number(m![1]),
        blockNumber: m![2],
        statement: readFileSync(join(dir, f), "utf8"),
        statementFile: f,
        proofFile: existsSync(join(dir, `${f}.ots`)) ? `${f}.ots` : null,
      }))
      .sort((a, b) => (BigInt(b.blockNumber) > BigInt(a.blockNumber) ? 1 : -1))
      .slice(0, 100);
    return c.json({ configured: true, items });
  });
  app.get("/anchors/:file", (c) => {
    const file = c.req.param("file");
    const dir = config.ANCHOR_DIR;
    if (!dir || !anchorName.test(file) || !existsSync(join(dir, file))) return c.json({ error: "not found" }, 404);
    const body = readFileSync(join(dir, file));
    return c.body(body, 200, {
      "content-type": file.endsWith(".ots") ? "application/octet-stream" : "text/plain; charset=utf-8",
      "content-disposition": `attachment; filename="${file}"`,
    });
  });
  app.get("/accounts/:account/identity", async (c) => json(c, await client.identityStatus(addr.parse(c.req.param("account")) as Address)));

  // ---------------------------------------------------------------- tools and chat
  app.get("/tools", (c) => c.json(tools.map((t) => ({ name: t.name, description: t.description, write: Boolean(t.write), inputSchema: toolJsonSchema(t) }))));
  app.post("/tools/:name", async (c) => json(c, await runTool(client, c.req.param("name"), await c.req.json().catch(() => ({})))));

  app.post("/chat", async (c) => {
    if (!hasKey(c.req.header("x-api-key")) && !limits.chat(clientOf(c), config.CHAT_PER_MINUTE)) {
      return c.json({ error: "too many chat requests; try again in a minute" }, 429);
    }
    if (!config.LLM_PROVIDER || !config.LLM_MODEL) return c.json({ error: "chat not configured: set LLM_PROVIDER and LLM_MODEL" }, 503);
    const b = z
      .object({ messages: z.array(z.object({ role: z.enum(["user", "assistant"]), content: z.string() })).min(1), account: addr.optional() })
      .parse(await c.req.json());
    const result = await chat(
      client,
      { provider: config.LLM_PROVIDER, apiKey: config.LLM_API_KEY, model: config.LLM_MODEL, baseUrl: config.LLM_BASE_URL },
      b.messages as ChatMessage[],
      b.account,
    );
    return json(c, result);
  });

  return app;
}

function authConfig(config: Config, sendEmail?: (to: string, link: string) => Promise<void>): AuthConfig {
  const transport = config.SMTP_URL ? nodemailer.createTransport(config.SMTP_URL) : null;
  const send =
    sendEmail ??
    (transport
      ? async (to: string, link: string) => {
          await transport.sendMail({ from: config.EMAIL_FROM, to, subject: "Universitas sign-in link", text: `Open this link to sign in (valid for 15 minutes):\n${link}` });
        }
      : undefined);
  const domains = config.EMAIL_DOMAINS.split(",").map((d) => d.trim().toLowerCase()).filter(Boolean);
  return {
    secret: config.AUTH_SECRET!,
    publicUrl: config.PUBLIC_URL,
    webUrl: config.WEB_URL,
    verifierPrivateKey: config.VERIFIER_PRIVATE_KEY as Hex | undefined,
    oidc: config.OIDC_ISSUER && config.OIDC_CLIENT_ID && config.OIDC_CLIENT_SECRET
      ? { issuer: config.OIDC_ISSUER, clientId: config.OIDC_CLIENT_ID, clientSecret: config.OIDC_CLIENT_SECRET }
      : undefined,
    email: send && domains.length ? { allowedDomains: domains, send } : undefined,
  };
}
