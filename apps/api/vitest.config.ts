import { defineConfig } from "vitest/config";

// The devnet tests share one chain, one relayer account and the chain clock, so they run one file at a time.
export default defineConfig({ test: { fileParallelism: false, testTimeout: 60_000 } });
