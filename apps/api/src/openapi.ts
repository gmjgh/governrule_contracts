// OpenAPI 3.1 description of the Universitas API. Large integers (weights, ids, block numbers) are decimal strings.
const id32 = { type: "string", pattern: "^0x[0-9a-fA-F]{64}$", description: "32-byte id (keccak256 of a label)" };
const address = { type: "string", pattern: "^0x[0-9a-fA-F]{40}$" };
const num = { type: "string", pattern: "^[0-9]+$" };
const paging = [
  { name: "offset", in: "query", schema: { type: "integer", minimum: 0, default: 0 } },
  { name: "limit", in: "query", schema: { type: "integer", minimum: 1, maximum: 100, default: 20 } },
];
const ok = (description: string) => ({ 200: { description, content: { "application/json": { schema: { type: "object" } } } } });
const param = (name: string, schema: unknown, where = "path") => ({ name, in: where, required: where === "path", schema });

export const openApi = {
  openapi: "3.1.0",
  info: {
    title: "Universitas API",
    version: "0.1.0",
    description:
      "Reads the organisation directly from the Universitas chain (no database) and relays transactions that people signed in their own wallets. Write endpoints never sign on anyone's behalf.",
  },
  components: { securitySchemes: { apiKey: { type: "apiKey", in: "header", name: "x-api-key" } } },
  paths: {
    "/health": { get: { summary: "Chain id, latest block and relayer address", responses: ok("status") } },
    "/modules": { get: { summary: "Registered modules", responses: ok("modules") } },
    "/units": { get: { summary: "Units of the organisation", parameters: paging, responses: ok("units") } },
    "/units/{id}": { get: { summary: "One unit", parameters: [param("id", id32)], responses: ok("unit") } },
    "/units/{id}/members": { get: { summary: "Members of a unit", parameters: [param("id", id32), ...paging], responses: ok("members") } },
    "/units/{id}/members/{account}": {
      get: { summary: "Group and voting weight of an account in a unit", parameters: [param("id", id32), param("account", address)], responses: ok("membership") },
    },
    "/proposals": { get: { summary: "Proposals, newest first", parameters: paging, responses: ok("proposals") } },
    "/proposals/{id}": { get: { summary: "One proposal with its calls and state", parameters: [param("id", num)], responses: ok("proposal") } },
    "/rules/{actionId}": { get: { summary: "Voting rule for an action", parameters: [param("actionId", id32)], responses: ok("rule") } },
    "/elections": { get: { summary: "Elections, newest first", parameters: paging, responses: ok("elections") } },
    "/elections/{id}": { get: { summary: "One election with tallies", parameters: [param("id", num)], responses: ok("election") } },
    "/records/{id}": { get: { summary: "One record", parameters: [param("id", num)], responses: ok("record") } },
    "/verify/{contentHash}": {
      get: { summary: "Records with this content hash, with transaction and block proof", parameters: [param("contentHash", id32)], responses: ok("proof") },
    },
    "/offices/{unitId}/{officeId}": {
      get: { summary: "Current holders and history of an office", parameters: [param("unitId", id32), param("officeId", id32)], responses: ok("office") },
    },
    "/accounts/{account}/gas": { get: { summary: "Gas exemption of an account", parameters: [param("account", address)], responses: ok("exemption") } },
    "/validators": { get: { summary: "Active validators", responses: ok("validators") } },
    "/history/account/{account}": {
      get: { summary: "History of an account from the on-chain index, newest first", parameters: [param("account", address), ...paging, param("order", { type: "string", enum: ["newest", "oldest"] }, "query")], responses: ok("history") },
    },
    "/history/unit/{unitId}": {
      get: { summary: "History of a unit from the on-chain index", parameters: [param("unitId", id32), ...paging, param("order", { type: "string", enum: ["newest", "oldest"] }, "query")], responses: ok("history") },
    },
    "/history/kind/{kind}": {
      get: { summary: "History of one kind of event, e.g. record.issued or vote.cast", parameters: [param("kind", { type: "string" }), ...paging, param("order", { type: "string", enum: ["newest", "oldest"] }, "query")], responses: ok("history") },
    },
    "/treasury": { get: { summary: "uCredit treasury: balance, totals and the monthly allowance", responses: ok("treasury") } },
    "/accounts/{account}/allowance": { get: { summary: "Whether an account can claim this month's allowance", parameters: [param("account", address)], responses: ok("allowance") } },
    "/typed-data/allowance-claim": {
      get: {
        summary: "ERC-2771 forward request to sign for this month's uCredit allowance",
        parameters: [param("account", address, "query"), param("provider", { type: "string", enum: ["universitySso", "diia"] }, "query")],
        responses: ok("signature request"),
      },
    },
    "/crypto-schemes": { get: { summary: "Ballot encryption schemes accepted on chain, with status Active, Deprecated or Broken", responses: ok("schemes") } },
    "/encrypted-elections": { get: { summary: "Elections with post-quantum encrypted ballots, newest first", parameters: paging, responses: ok("elections") } },
    "/encrypted-elections/{id}": { get: { summary: "One encrypted election: phase, scheme, turnout, totals once decided", parameters: [param("id", num)], responses: ok("election") } },
    "/encrypted-elections/{id}/public-key": { get: { summary: "The joint public key, read from the chain and checked against its hash", parameters: [param("id", num)], responses: ok("public key") } },
    "/encrypted-elections/{id}/encrypted-sum": { get: { summary: "The encrypted weighted sum of the counted ballots, computed from the chain", parameters: [param("id", num)], responses: ok("encrypted sum") } },
    "/encrypted-elections/{id}/verify": { get: { summary: "Recompute the result from public ballots and partial decryptions and compare with the record", parameters: [param("id", num)], responses: ok("check") } },
    "/typed-data/encrypted-ballot": {
      post: {
        summary: "ERC-2771 forward request to sign for an encrypted ballot made in the voter's browser",
        requestBody: { content: { "application/json": { schema: { type: "object", required: ["electionId", "voter", "ballot"], properties: { electionId: num, voter: address, ballot: { type: "string" }, proof: { type: "string" } } } } } },
        responses: ok("typed data"),
      },
    },
    "/anchors": { get: { summary: "Public OpenTimestamps anchors of block hashes, newest first", responses: ok("anchors") } },
    "/anchors/{file}": { get: { summary: "Download an anchor statement or its .ots proof", parameters: [param("file", { type: "string" })], responses: ok("file") } },
    "/typed-data/ballot": {
      get: {
        summary: "EIP-712 ballot to sign for a proposal vote",
        parameters: [param("proposalId", num, "query"), param("support", { type: "integer", enum: [0, 1, 2] }, "query"), param("voter", address, "query"), param("reason", { type: "string" }, "query")],
        responses: ok("typed data"),
      },
    },
    "/typed-data/election-vote": {
      get: {
        summary: "ERC-2771 forward request to sign for an election vote",
        parameters: [param("electionId", num, "query"), param("candidateIndex", { type: "integer" }, "query"), param("voter", address, "query")],
        responses: ok("typed data"),
      },
    },
    "/relay/ballot": {
      post: {
        summary: "Submit a signed ballot; the relayer pays the gas",
        security: [{ apiKey: [] }],
        requestBody: { content: { "application/json": { schema: { type: "object", required: ["proposalId", "support", "voter", "signature"], properties: { proposalId: num, support: { type: "integer" }, voter: address, reason: { type: "string" }, signature: { type: "string" } } } } } },
        responses: ok("transaction"),
      },
    },
    "/relay/forward": {
      post: {
        summary: "Submit a signed ERC-2771 forward request to the voting or election module",
        security: [{ apiKey: [] }],
        requestBody: { content: { "application/json": { schema: { type: "object", required: ["request", "signature"] } } } },
        responses: ok("transaction"),
      },
    },
    "/tools": { get: { summary: "The tools shared with the MCP server and the chat", responses: ok("tools") } },
    "/tools/{name}": { post: { summary: "Run one tool", parameters: [param("name", { type: "string" })], responses: ok("tool output") } },
    "/chat": {
      post: {
        summary: "Ask the AI assistant; returns its reply and any signature requests for the person to approve",
        requestBody: { content: { "application/json": { schema: { type: "object", required: ["messages"], properties: { messages: { type: "array" }, account: address } } } } },
        responses: ok("reply"),
      },
    },
  },
} as const;
