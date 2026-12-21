import { readFileSync } from "node:fs";
import { z } from "zod";
import { parseDeployment, type Deployment } from "@universitas/sdk";

const Env = z.object({
  PORT: z.coerce.number().default(8787),
  RPC_URL: z.string().url().default("http://127.0.0.1:8545"),
  DEPLOYMENT_FILE: z.string().default("../../deployments/31337.json"),
  /** Key of the relayer account. On Universitas it should be listed in GasExemptionRegistry so relaying is free. */
  RELAYER_PRIVATE_KEY: z.string().regex(/^0x[0-9a-fA-F]{64}$/).optional(),
  /** Comma-separated keys for server-to-server calls. When empty, relay endpoints are open (devnet). */
  API_KEYS: z.string().default(""),
  CORS_ORIGIN: z.string().default("*"),
  /** Chat harness: anthropic | openai | gemini | openai-compatible (an internal model, e.g. vLLM or Ollama). */
  LLM_PROVIDER: z.enum(["anthropic", "openai", "gemini", "openai-compatible"]).optional(),
  LLM_API_KEY: z.string().optional(),
  LLM_MODEL: z.string().optional(),
  LLM_BASE_URL: z.string().url().optional(),
});

export type Config = z.infer<typeof Env> & { deployment: Deployment; apiKeys: string[] };

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const parsed = Env.parse(env);
  const deployment = parseDeployment(JSON.parse(readFileSync(parsed.DEPLOYMENT_FILE, "utf8")));
  return { ...parsed, deployment, apiKeys: parsed.API_KEYS.split(",").map((k) => k.trim()).filter(Boolean) };
}
