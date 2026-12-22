# Universitas platform

Everything around the contracts lives in this repository as npm workspaces:

| Path | What it is |
| --- | --- |
| `packages/sdk` | Typed reads from the chain, deployment file schema, prepare-to-sign helpers, and the tool definitions shared by the MCP server and the chat |
| `apps/api` | REST API (OpenAPI at `/openapi.json`), gasless relayer, AI chat harness |
| `apps/mcp` | MCP server for other AI assistants (stdio or streamable HTTP) |
| `apps/web` | Web app in Ukrainian and English: organisation, proposals, elections, document verification, AI chat |
| `scripts/devnet.sh` | Local chain with the university deployment and demo data |

## Principles

- **No database.** Every answer comes from the chain at request time: view functions for state, event logs for proofs.
  `deployments/<chainId>.json` only holds contract addresses.
- **People sign, the platform relays.** Voters sign EIP-712 ballots or ERC-2771 forward requests in their own
  wallet. The relayer simulates every request and only sends what the contracts accept. On Universitas the relayer
  is listed in `GasExemptionRegistry`, so nobody pays to vote.
- **AI never acts alone.** The chat and the MCP server use the same tools. Read tools answer from the chain; write
  tools return a signature request that the person has to approve in their wallet.
- **Any LLM.** `LLM_PROVIDER` is `anthropic`, `openai`, `gemini` or `openai-compatible` (an internal model served by
  vLLM, Ollama or similar, via `LLM_BASE_URL`). `LLM_MODEL` and `LLM_API_KEY` are required for hosted providers.

## Sign-in

Without a user database, in two steps:

1. The person proves who they are: university SSO (any OpenID Connect provider, with PKCE), an email link to an
   allowed domain (no passwords are stored), or Diia (needs the university's Diia partner credentials; the adapter
   is a placeholder until then). University-issued keys are bound directly by the registry admin.
2. The person signs a Sign-In with Ethereum message. The API checks both and calls `IdentityRegistry.bind`,
   which stores only a salted commitment, never names or emails.

Settings: `AUTH_SECRET`, `VERIFIER_PRIVATE_KEY` (holds `IDENTITY_VERIFIER_ROLE`), `PUBLIC_URL`, `WEB_URL`,
`OIDC_ISSUER`, `OIDC_CLIENT_ID`, `OIDC_CLIENT_SECRET`, `SMTP_URL`, `EMAIL_FROM`, `EMAIL_DOMAINS`.

## Run it locally

```bash
npm ci
git clone --depth 1 https://github.com/foundry-rs/forge-std lib/forge-std
forge build
./scripts/devnet.sh --keep            # terminal 1: anvil + deployment + demo data

RELAYER_PRIVATE_KEY=0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a \
LLM_PROVIDER=openai-compatible LLM_BASE_URL=http://localhost:11434/v1 LLM_MODEL=<your-model> \
npm run dev -w @universitas/api        # terminal 2: API on :8787

npm run dev -w @universitas/web        # terminal 3: web app on :5173
```

The relayer key above is an anvil development key; use a dedicated, gas-exempt key on Universitas.
On the devnet the web app offers the demo accounts so you can vote without a browser wallet.

MCP for Claude Desktop or another client (stdio):

```json
{ "mcpServers": { "universitas": { "command": "npx", "args": ["tsx", "apps/mcp/src/server.ts"],
  "env": { "RPC_URL": "http://127.0.0.1:8545", "DEPLOYMENT_FILE": "deployments/31337.json" } } } }
```

Or over HTTP: `npx tsx apps/mcp/src/server.ts --http 8788`, then connect to `http://localhost:8788/mcp`.

## Benchmarks for the thesis

`apps/bench` enrols N fresh voters, opens a proposal, has every voter sign a ballot and relays them all, then
reports time to inclusion, throughput, blocks used and gas per vote. It works against any RPC, so the same script
measures anvil and a real 4-validator Universitas network:

```bash
RPC_URL=http://localhost:8545 DEPLOYMENT_FILE=deployments/<chainId>.json ADMIN_KEY=0x... RELAYER_KEY=0x... VOTERS=1000 \
  npm run bench -w @universitas/bench
```

First numbers on anvil (one node, no consensus, so an upper bound): 1,000 votes included in 5.6 s across 102 blocks,
about 178 votes per second, 138,174 gas per vote. The thesis numbers must come from the QBFT network.

## Tests

`DEVNET_RPC=http://127.0.0.1:8545 npm test` runs the SDK, API (including a full gasless vote and an election vote
through the forwarder), chat harness (against a fake OpenAI-compatible model) and MCP tests, and builds the web app.

## Not done yet

- The Diia adapter (needs partner credentials). Email sign-in uses links only, by decision: no passwords are stored.
- Commit-reveal and encrypted ballots in the web app; the post-quantum design is in the roadmap doc.
- Streaming chat replies and conversation history storage (history stays in the browser).
