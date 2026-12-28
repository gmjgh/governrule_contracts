import { readFileSync } from "node:fs";
import { z } from "zod";
import { parseDeployment, type Deployment } from "@universitas/sdk";

const Env = z.object({
  PORT: z.coerce.number().default(8787),
  RPC_URL: z.string().url().default("http://127.0.0.1:8545"),
  DEPLOYMENT_FILE: z.string().default("../../deployments/31337.json"),
  /** Key of the relayer account. On Universitas it should be listed in GasExemptionRegistry so relaying is free. */
  RELAYER_PRIVATE_KEY: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
  /**
   * "free": the relayer sends with a zero gas price, which Universitas accepts only from gas-exempt accounts within
   * their quota (the relayer then needs no uCredit); "auto": the node's suggested fees, for any other chain.
   */
  RELAYER_FEES: z.enum(["auto", "free"]).default("auto"),
  /** Comma-separated keys for server-to-server calls. A caller with a key may relay for any signer. */
  API_KEYS: z.string().default(""),
  /**
   * Who the relayer pays gas for without an API key: "verified" (default) relays only for accounts bound to a person
   * in IdentityRegistry; "open" relays for anyone and is meant for a local devnet.
   */
  RELAY_POLICY: z.enum(["verified", "open"]).default("verified"),
  /** Relayed transactions per signer per minute, and the most gas one relayed request may ask for. */
  RELAY_PER_MINUTE: z.coerce.number().int().min(1).default(10),
  RELAY_MAX_GAS: z.coerce.bigint().default(40_000_000n), // a proven ballot with 64 candidates needs about 30M
  /**
   * How many reverse proxies in front of the API add an x-forwarded-for entry. 0: the API is reached directly and the
   * client is the socket's address; 1: one proxy, the client is the last entry; and so on.
   */
  TRUST_PROXY_HOPS: z.coerce.number().int().min(0).max(5).default(0),
  /**
   * Addresses of the trusted reverse proxies, comma-separated. When set, x-forwarded-for is read only on requests
   * whose socket peer is one of them; a request that reaches the API port directly is counted by its own address.
   */
  TRUSTED_PROXIES: z.string().default("").transform((s) => s.split(",").map((x) => x.trim()).filter(Boolean)),
  /** Requests to the tally endpoints (encrypted sum, verify) per client per minute; results are cached per block. */
  TALLY_PER_MINUTE: z.coerce.number().int().min(1).default(10),
  /** Requests to the relay endpoints per client address per minute, before any signature or chain lookup. */
  RELAY_PER_CLIENT_PER_MINUTE: z.coerce.number().int().min(1).default(60),
  /** Sign-in mails a client may ask for per minute (each mailbox gets at most one a minute). */
  EMAIL_PER_MINUTE: z.coerce.number().int().min(1).default(3),
  /** Chat requests per client per minute (the chat pays for a language model). */
  CHAT_PER_MINUTE: z.coerce.number().int().min(1).default(10),
  CORS_ORIGIN: z.string().default("*"),
  /** Sign-in. AUTH_SECRET signs tickets and sessions; the verifier key holds IDENTITY_VERIFIER_ROLE. */
  AUTH_SECRET: z.string().min(32).optional(),
  PUBLIC_URL: z.string().url().default("http://localhost:8787"),
  WEB_URL: z.string().url().default("http://localhost:5173"),
  VERIFIER_PRIVATE_KEY: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
  OIDC_ISSUER: z.string().url().optional(),
  OIDC_CLIENT_ID: z.string().optional(),
  OIDC_CLIENT_SECRET: z.string().optional(),
  SMTP_URL: z.string().optional(),
  EMAIL_FROM: z.string().default("Universitas <no-reply@localhost>"),
  EMAIL_DOMAINS: z.string().default(""),
  /** Chat harness: anthropic | openai | gemini | openai-compatible (an internal model, e.g. vLLM or Ollama). */
  LLM_PROVIDER: z.enum(["anthropic", "openai", "gemini", "openai-compatible"]).optional(),
  LLM_API_KEY: z.string().optional(),
  LLM_MODEL: z.string().optional(),
  LLM_BASE_URL: z.string().url().optional(),
  /** Folder where apps/anchor writes OpenTimestamps proofs; served read-only at /anchors. */
  ANCHOR_DIR: z.string().optional(),
});

export type Config = z.infer<typeof Env> & { deployment: Deployment; apiKeys: string[] };

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = Env.parse(env);
  const deployment = parseDeployment(JSON.parse(readFileSync(parsed.DEPLOYMENT_FILE, "utf8")));
  return { ...parsed, deployment, apiKeys: parsed.API_KEYS.split(",").map((k) => k.trim()).filter(Boolean) };
}
