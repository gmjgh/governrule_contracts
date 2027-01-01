# Universitas platform

Everything around the contracts lives in this repository as npm workspaces:

| Path | What it is |
| --- | --- |
| `packages/sdk` | Typed reads from the chain, deployment file schema, prepare-to-sign helpers, and the tool definitions shared by the MCP server and the chat |
| `apps/api` | REST API (OpenAPI at `/openapi.json`), gasless relayer, AI chat harness |
| `apps/mcp` | MCP server for other AI assistants (stdio or streamable HTTP) |
| `apps/web` | Web app in Ukrainian and English: organisation, proposals, elections, history, uCredit allowance, document verification, public anchors, AI chat |
| `packages/pqballot` | Post-quantum encrypted ballots: LWE encryption, weighted tally, trustee decryption, hybrid schemes, scheme registry, validity proofs |
| `crates/pqballot-wasm` | The LWE encryption in Rust, compiled to WebAssembly |
| `crates/pqballot-stark` | Zero-knowledge STARK proof that a ballot is valid (Plonky3), native and WebAssembly |
| `apps/anchor` | Free hourly anchoring of block hashes in Bitcoin through OpenTimestamps |
| `apps/bench` | Load test for the thesis measurements |
| `scripts/devnet.sh` | Local chain with the university deployment and demo data |

## Principles

- **No database.** Every answer comes from the chain at request time: view functions for state, event logs for proofs,
  and the on-chain `HistoryIndex` for history queries. `deployments/<chainId>.json` only holds contract addresses.
  Whether a separate, rebuildable cache is allowed for heavy queries is still an open question for the thesis.
- **People sign, the platform relays.** Voters sign EIP-712 ballots or ERC-2771 forward requests in their own
  wallet. The relayer simulates every request and only sends what the contracts accept. On Universitas the relayer
  is listed in `GasExemptionRegistry`, so nobody pays to vote. A large election gets its own allowance of free gas
  by vote (`grantAllowance`, sized with `UniversitasClient.electionAllowanceGas`), which the chain uses once the
  relayer's ordinary quota runs out (spec section 19.7).
- **AI never acts alone.** The chat and the MCP server use the same tools. Read tools answer from the chain; write
  tools return a signature request that the person has to approve in their wallet.
- **Any LLM.** `LLM_PROVIDER` is `anthropic`, `openai`, `gemini` or `openai-compatible` (an internal model served by
  vLLM, Ollama or similar, via `LLM_BASE_URL`). `LLM_MODEL` and `LLM_API_KEY` are required for hosted providers.

## History without a database

`HistoryIndex` is a contract that every module writes to when something happens. Each entry (module, kind, id, one
detail, block, time) is filed under several keys, and readers page through a key with plain view calls:

- `GET /history/account/:address`: everything a person did (votes, records issued or signed, mandates, claims)
- `GET /history/unit/:unitId`: everything in a unit
- `GET /history/kind/:kind`: one kind of event, e.g. `record.issued`, `mandate.appointed`, `election.decided`

Add `?offset=&limit=&order=oldest`. The same reads are the `get_history` tool in the chat and over MCP.
The index is chain state, so every node gives the same answer and anyone can check it.

Cost, measured on anvil with 1,000 relayed votes: a vote costs 138,174 gas without the index, 399,889 with every
vote filed under four keys, and 295,730 after packing entries into 4 storage slots and filing votes only under the
voter (`HistoryIndex.setLean` for `vote.cast`, `election.voted` and `election.committed`). On a gasless chain the
cost is block space, not money: about 100 votes fit in a 30M-gas block.

## uCredit and the treasury

uCredit is the chain's native coin. The genesis file gives a fixed supply to `UCreditTreasury`; there are no block
rewards, and fees go to the treasury through the QBFT block beneficiary. Most people never need uCredit, because the
relayer is gas-exempt. The treasury hands it out in two ways:

- **Monthly allowance:** a person verified by university SSO or Diia (email alone is not enough) claims 100 uCredit
  every 30 days, at most 1,000,000 a month in total. Claims count per identity, so a second wallet for the same person
  gets nothing. Claims go through the forwarder, so a newcomer with zero balance can claim
  (`GET /typed-data/allowance-claim?account=`, then `POST /relay/forward`).
- **Grants by vote:** a proposal with action `action.treasury-grant` calls `treasury.grant(to, amount, reasonHash)`,
  for example for a team building an application on Universitas. Apps can also get sponsored gas through
  `GasExemptionRegistry` instead of coins.

The amounts above are devnet defaults; the real supply and allowance are still to be decided.

## Public anchoring (free)

`apps/anchor` writes a short statement for the latest block (chain id, number, hash, time), timestamps its SHA-256 with
the public OpenTimestamps calendars, and saves `universitas-<chain>-<block>.txt` and its `.ots` proof. Stamping is
free: the calendars aggregate many hashes into one Bitcoin transaction that they pay for. Each calendar gets its own
salted hash, so none learns the block hash.

```bash
RPC_URL=http://localhost:8545 ANCHOR_DIR=./anchors npx tsx apps/anchor/src/cli.ts watch --every 3600
```

A fresh proof is pending. A few hours later, once Bitcoin has confirmed it, the official client completes and checks it:

```bash
pip install opentimestamps-client
ots upgrade anchors/universitas-72028-123456.txt.ots
ots verify anchors/universitas-72028-123456.txt.ots   # needs a Bitcoin node, or use https://opentimestamps.org
```

If someone later rewrote history before that block, the block hash would change and no longer match the proof.
Keep the anchors directory somewhere public, such as a git repository, so others hold copies. Set `ANCHOR_DIR` for the API
to list them at `GET /anchors` and in the web app's Anchors tab.

## Post-quantum secret ballots

`EncryptedElection` runs elections whose ballots are encrypted in the voter's browser with lattice (LWE) encryption,
which resists quantum computers. Nobody can read a ballot; the trustees jointly decrypt only the weighted total, and
anyone can recompute and check the result from the chain (`GET /encrypted-elections/:id/verify`).

The trustees' part, in order: after the organiser creates the election, each trustee calls `confirmPublicKey` with the
hash of the joint key it combined from all trustees' public shares (voting waits for all of them). After voting closes,
each trustee computes the encrypted sum from the log on its own node (`UniversitasClient.encryptedElectionSum`, never a
server's copy) and calls `commitEncryptedSum` with its hash. Partial decryptions are accepted only once every hash
agrees; a disagreement marks the election as disputed. Then `publishPartialDecryption` and `submitResult`.

With `threshold` k in the election's config, any k of the m trustees can decrypt. Every set of m - k + 1 trustees
gets a key share of its own: each trustee runs `dealSetKeys` for the sets it is the lowest member of, publishes their
public halves and sends one bundle privately to each member. The election key is `thresholdPublicKey` of all the sets'
public halves. The bundles travel sealed through the chain: every trustee registers an ML-KEM-768 key
(`newChannelKeys`, `registerChannelKey`), dealers post `sealKeyBundle` output with `postKeyBundle`, and recipients
read theirs with `encryptedElectionKeyBundles` and open them with `openKeyBundle`. Each trustee runs
`combineThresholdBundles`, which checks every key share it received against its public half and names a dealer who
sent a wrong one (`BadDealerError`). The trustee can prove that to everyone: `complainAboutDealerCalldata` builds a
call to `TrusteeComplaints.complainAboutDealer`, which reveals its channel seed so anyone can open the dealer's bundle
and check it. On Universitas the precompile at 0xBA13 judges it and the election fails naming the dealer, or the
complainer if the dealing was right; elsewhere it fails as disputed and `dealingComplaints` names the trustee from
the evidence. Either way the setup ends, because the seed opens every share sent to the complainer, so trustees
keep their channel seed (`newChannelKeys().seed`) until they confirm the key. After voting, k commitments to the sum are
enough; for each set one present member publishes its partial decryption (`assignSets` says who), and k agreeing
`submitResult` calls decide the election. A trustee may be in at most 6 sets (for example 2 of 7, 3 of 5 or 6 of 7).
Details: docs/encrypted-ballot-spec.md, sections 14 to 19; measurements on four validators: docs/network-benchmark.md.

**Anonymous weighted elections.** `AnonymousBallots.createAnonymousElection` creates an election whose ballots hide
the voter and the voter's weight (spec section 19). Before voting, each eligible voter derives a secret from a wallet
signature (`anonymousSeedMessage`, `anonymousSeedFromSignature`) and registers `anonymousLeaf(seed)` through the
relayer (`/typed-data/anonymous-registration`, then `/relay/forward`); the contract puts it in the Merkle tree of the
voter's weight class (all voters with the same points). During voting the device reads the classes and its class's
leaves (`/encrypted-elections/:id/anonymous` and `.../classes/:class/leaves`), proves its ballot with
`castAnonymousBallot` (about 13 s in WebAssembly) and posts it to `/relay/anonymous-ballot`, which checks the proof and
submits it without any signature: the chain sees only a nullifier. The key has one slot more than there are
candidates, and the decrypted last slot is the turnout in points. On Universitas the precompiles at 0xBA14 and 0xBA15
check the proofs and hash the trees.

**Proven partial decryptions.** Before any trustee confirms the key, the organiser calls `registerKeyShares` with the
hash of every key share's public half (one per trustee when all decrypt, one per set with k of m). After voting each
trustee proves its partial decryption with `provePartialDecryption` (or `proveDecryption` on a stored share record) and
publishes it with `publishProvenPartialDecryption(electionId, setMask, share, keyShare, encryptedSum, proof)`
(setMask 0 when all decrypt). On Universitas the precompile at 0xBA12 checks the proof and the contract refuses
unproven partials; on a chain without it the proof goes into the log and `/encrypted-elections/:id/verify` checks
every partial (`partialProofsChecked`). A proof part covers two candidates: about 10 s to make and 0.2 s to check at
n = 4096, and 311 KiB.

The encryption is replaceable. `CryptoSchemeRegistry` lists the accepted schemes; governance adds new ones and marks old
ones Deprecated or Broken, and each election pins its scheme. The default is a hybrid that splits every vote across two
independent schemes, so both must be broken to read it. Details, parameters, measurements and the gaps that the proof
layer will close are in `docs/encrypted-ballot-spec.md`, section 12.

Ballots of `lwe-regev-v1:n4096-goldilocks` also carry a zero-knowledge validity proof (one candidate, small
randomness, bound to the election and the voter), made in the browser with `pqballot-stark.wasm`. The relayer
refuses such a ballot without a valid proof. Encryption runs in WebAssembly (`crates/pqballot-wasm`): about 0.5 s for an
n = 4096 ballot, and about 5 s more for its proof. Spec, section 13.

Endpoints: `GET /crypto-schemes`, `GET /encrypted-elections`, `GET /encrypted-elections/:id`, `.../public-key`,
`.../encrypted-sum`, `.../verify`, and `POST /typed-data/encrypted-ballot` to prepare a gasless ballot.
Benchmark: `npm run bench -w @universitas/pqballot`.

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
- Proofs for hybrid ballots, and a lattice-estimator check of the parameters; see docs/encrypted-ballot-spec.md,
  sections 13.6, 15.6 and 19.5.
- Streaming chat replies and conversation history storage (history stays in the browser).
