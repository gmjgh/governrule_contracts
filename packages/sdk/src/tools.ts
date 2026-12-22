import { z } from "zod";
import type { Address, Hex } from "viem";
import type { UniversitasClient } from "./client.js";
import { id, University } from "./ids.js";
import { toJson } from "./json.js";

const hex32 = z.string().regex(/^0x[0-9a-fA-F]{64}$/, "a 32-byte hex id, e.g. from resolve_id");
const addr = z.string().regex(/^0x[0-9a-fA-F]{40}$/, "an 0x address");
const uint = z.union([z.string(), z.number()]).transform((v) => BigInt(v));
const page = { offset: z.number().int().min(0).default(0), limit: z.number().int().min(1).max(100).default(20) };

/**
 * One tool, shared by the MCP server and the web chat harness. `write` tools never sign or send anything:
 * they return a signature request that the person must approve in their own wallet.
 */
export interface UniversitasTool<S extends z.ZodType = z.ZodType> {
  name: string;
  description: string;
  input: S;
  write?: boolean;
  run: (client: UniversitasClient, args: z.infer<S>) => Promise<unknown>;
}

function tool<S extends z.ZodType>(t: UniversitasTool<S>): UniversitasTool<S> {
  return t;
}

export const tools = [
  tool({
    name: "resolve_id",
    description:
      "Turn a label into the 32-byte id used on chain (keccak256). Labels in the university model look like 'unit.university', 'unit.academic-council', 'action.approve-regulation', 'office.rector', 'record.regulation'.",
    input: z.object({ label: z.string() }),
    run: async (_c, a) => ({ label: a.label, id: id(a.label) }),
  }),
  tool({
    name: "chain_info",
    description: "Chain id and latest block of the Universitas chain.",
    input: z.object({}),
    run: (c) => c.chainInfo(),
  }),
  tool({
    name: "list_modules",
    description: "The organisation's modules (structure, voting, elections, records, mandates...) with addresses and versions.",
    input: z.object({}),
    run: (c) => c.modules(),
  }),
  tool({
    name: "list_units",
    description: "Units of the organisation: institutes, faculties, departments, councils, conferences and other bodies.",
    input: z.object(page),
    run: (c, a) => c.units(a.offset, a.limit),
  }),
  tool({
    name: "get_unit",
    description: "One unit with its kind, parent, child units and member count.",
    input: z.object({ unitId: hex32 }),
    run: (c, a) => c.unit(a.unitId as Hex),
  }),
  tool({
    name: "list_members",
    description: "Members of a unit with their membership group (for example academic staff, other staff, student).",
    input: z.object({ unitId: hex32, ...page }),
    run: (c, a) => c.members(a.unitId as Hex, a.offset, a.limit),
  }),
  tool({
    name: "get_membership",
    description: "A person's group and current voting weight in a unit, and the unit's total weight.",
    input: z.object({ account: addr, unitId: hex32 }),
    run: (c, a) => c.membership(a.account as Address, a.unitId as Hex),
  }),
  tool({
    name: "list_proposals",
    description: "Decisions put to a vote, newest first, with state (Pending, Active, Defeated, Succeeded, Executed, Canceled) and vote totals.",
    input: z.object(page),
    run: (c, a) => c.proposals(a.offset, a.limit),
  }),
  tool({
    name: "get_proposal",
    description: "One proposal: who proposed it, the body voting, the rule, dates, totals, and the exact calls it executes if it passes.",
    input: z.object({ proposalId: uint }),
    run: (c, a) => c.proposal(a.proposalId),
  }),
  tool({
    name: "explain_rule",
    description: "Voting rule for an action: delay, voting period, quorum and approval threshold (basis points, 10000 = 100%).",
    input: z.object({ actionId: hex32 }),
    run: (c, a) => c.ruleFor(a.actionId as Hex),
  }),
  tool({
    name: "list_elections",
    description: "Candidate elections (for example a rector election), newest first, with status, round and current tallies.",
    input: z.object(page),
    run: (c, a) => c.elections(a.offset, a.limit),
  }),
  tool({
    name: "get_election",
    description: "One election: candidates, votes per candidate in the current round, turnout, status and winner.",
    input: z.object({ electionId: uint }),
    run: (c, a) => c.election(a.electionId),
  }),
  tool({
    name: "get_record",
    description: "One entry of the organisation's permanent record log (decision, order, minutes, diploma...).",
    input: z.object({ recordId: uint }),
    run: (c, a) => c.record(a.recordId),
  }),
  tool({
    name: "verify_document",
    description:
      "Check whether a document was registered. Give its keccak256 content hash; returns matching records with the transaction and block that prove when and by whom.",
    input: z.object({ contentHash: hex32 }),
    run: (c, a) => c.verifyDocument(a.contentHash as Hex),
  }),
  tool({
    name: "current_office_holders",
    description: "Who currently holds an office (for example the rector) in a unit.",
    input: z.object({ unitId: hex32, officeId: hex32 }),
    run: (c, a) => c.currentHolders(a.unitId as Hex, a.officeId as Hex),
  }),
  tool({
    name: "get_identity_status",
    description: "Whether an account is linked to a verified identity (university SSO, Diia, email or a university-issued key). Shows providers and expiry, never personal data.",
    input: z.object({ account: addr }),
    run: (c, a) => c.identityStatus(a.account as Address),
  }),
  tool({
    name: "get_history",
    description:
      "History from the chain's own index, newest first: everything about an account, a unit, or one kind of event (e.g. 'vote.cast', 'record.issued', 'mandate.appointed', 'election.decided', 'treasury.granted'). Each entry has its block and time.",
    input: z.object({
      by: z.enum(["account", "unit", "kind", "module"]),
      value: z.string().describe("an 0x address for account/module, a 32-byte unit id, or a kind label"),
      ...page,
    }),
    run: (c, a) => c.history(a.by, a.value, a.offset, a.limit),
  }),
  tool({
    name: "get_treasury",
    description: "The uCredit treasury: balance, totals granted and claimed, and the monthly allowance for verified people.",
    input: z.object({}),
    run: (c) => c.treasury(),
  }),
  tool({
    name: "prepare_allowance_claim",
    description:
      "Prepare this month's uCredit allowance claim for a verified person to sign. Does NOT claim: returns a signature request the person approves in their wallet; the relayer pays the gas.",
    write: true,
    input: z.object({ account: addr, provider: z.enum(["universitySso", "diia"]).default("universitySso") }),
    run: async (c, a) => {
      const providerId = University.identityProviders[a.provider];
      const canClaim = await c.canClaimAllowance(a.account as Address, providerId);
      if (!canClaim) return { kind: "not_available", reason: "not verified with this provider, already claimed this month, or the monthly budget is used up" };
      return {
        kind: "signature_request",
        summary: "Claim this month's uCredit allowance",
        typedData: await c.forwardRequestTypedData(a.account as Address, c.deployment.treasury, c.claimAllowanceCalldata(providerId), 600_000n),
        submit: { endpoint: "/relay/forward", fields: ["request", "signature"] },
      };
    },
  }),
  tool({
    name: "list_ballot_schemes",
    description: "The ballot encryption schemes the organisation accepts (post-quantum LWE and hybrids), with status Active, Deprecated or Broken.",
    input: z.object({}),
    run: (c) => c.cryptoSchemes(),
  }),
  tool({
    name: "list_encrypted_elections",
    description: "Secret-ballot elections with post-quantum encrypted ballots, newest first: phase, scheme, turnout and, once decided, the totals.",
    input: z.object(page),
    run: (c, a) => c.encryptedElections(a.offset, a.limit),
  }),
  tool({
    name: "verify_encrypted_result",
    description: "Recompute an encrypted election's result from the public ballots and the trustees' partial decryptions, and compare it with the recorded result.",
    input: z.object({ electionId: uint }),
    run: (c, a) => c.verifyEncryptedResult(a.electionId),
  }),
  tool({
    name: "prepare_proposal_vote",
    description:
      "Prepare a vote on a proposal for the person to sign. Does NOT vote: returns a signature request the person must approve in their wallet. support: 0 against, 1 for, 2 abstain.",
    write: true,
    input: z.object({ proposalId: uint, support: z.number().int().min(0).max(2), voter: addr, reason: z.string().default("") }),
    run: async (c, a) => ({
      kind: "signature_request",
      summary: `Vote ${["against", "for", "abstain on"][a.support]} proposal ${a.proposalId}`,
      typedData: await c.ballotTypedData(a.proposalId, a.support, a.voter as Address, a.reason),
      submit: { endpoint: "/relay/ballot", fields: ["proposalId", "support", "voter", "reason", "signature"] },
    }),
  }),
  tool({
    name: "prepare_election_vote",
    description:
      "Prepare an open-ballot election vote for the person to sign. Does NOT vote: returns a signature request the person must approve in their wallet.",
    write: true,
    input: z.object({ electionId: uint, candidateIndex: z.number().int().min(0), voter: addr }),
    run: async (c, a) => ({
      kind: "signature_request",
      summary: `Vote for candidate ${a.candidateIndex} in election ${a.electionId}`,
      typedData: await c.forwardRequestTypedData(a.voter as Address, c.deployment.elections, c.electionVoteCalldata(a.electionId, a.candidateIndex)),
      submit: { endpoint: "/relay/forward", fields: ["request", "signature"] },
    }),
  }),
] as const;

export type ToolName = (typeof tools)[number]["name"];

export function findTool(name: string): UniversitasTool | undefined {
  return (tools as readonly UniversitasTool[]).find((t) => t.name === name);
}

/** JSON Schema for a tool's input, for LLM providers and MCP. */
export function toolJsonSchema(t: UniversitasTool): Record<string, unknown> {
  const schema = z.toJSONSchema(t.input, { io: "input" }) as Record<string, unknown>;
  delete schema.$schema;
  return schema;
}

/** Validates arguments, runs the tool and returns JSON-safe output. */
export async function runTool(client: UniversitasClient, name: string, args: unknown): Promise<unknown> {
  const t = findTool(name);
  if (!t) throw new Error(`Unknown tool: ${name}`);
  const parsed = t.input.parse(args ?? {});
  return toJson(await t.run(client, parsed));
}
