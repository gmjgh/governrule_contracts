import {
  createPublicClient,
  http,
  encodeFunctionData,
  hexToString,
  type Address,
  type Chain,
  type Hex,
  type PublicClient,
} from "viem";
import {
  ModuleRegistryAbi,
  OrgStructureAbi,
  HierarchyVotingAbi,
  TokenStructureVotingRulesAbi,
  MultiRoundElectionAbi,
  RecordRegistryAbi,
  MandateRegistryAbi,
  GasExemptionRegistryAbi,
  ValidatorRegistryAbi,
  ERC2771ForwarderAbi,
  IdentityRegistryAbi,
  HistoryIndexAbi,
  UCreditTreasuryAbi,
  CryptoSchemeRegistryAbi,
  EncryptedElectionAbi,
  TrusteeComplaintsAbi,
  AnonymousBallotsAbi,
} from "./abis/index.js";
import { encryptedSum as pqEncryptedSum, decryptResult as pqDecryptResult, fromHex as pqFromHex, hex as pqHex, getScheme as pqGetScheme, supportsProofs as pqSupportsProofs, starkReady as pqStarkReady, verifyBallotProof as pqVerifyBallotProof, verifyPartialProof as pqVerifyPartialProof, checkBallot as pqCheckBallot, judgeDealing as pqJudgeDealing, complaintSets as pqComplaintSets, verifyAnonymousBallotProof as pqVerifyAnonymousBallotProof, verifyHiddenPartialProof as pqVerifyHiddenPartialProof, verifyOutcomeProof as pqVerifyOutcomeProof, outcomeFromBytes as pqOutcomeFromBytes, decryptAnonymousResult as pqDecryptAnonymousResult, type AnonymousStatement } from "@universitas/pqballot";
import { id, University } from "./ids.js";
import type { Deployment } from "./deployment.js";

const ZERO = "0x0000000000000000000000000000000000000000" as Address;

export const ProposalStates = ["Pending", "Active", "Defeated", "Succeeded", "Executed", "Canceled"] as const;
export const ElectionStatuses = ["None", "Active", "Decided", "Failed", "Canceled"] as const;
export const ElectionFailReasons = ["None", "LowTurnout", "NoMajority", "TieForRunoff", "NoCandidates"] as const;
export const VoteSupport = { against: 0, for: 1, abstain: 2 } as const;
export const SchemeStatuses = ["None", "Active", "Deprecated", "Broken"] as const;
export const EncryptedStatuses = ["None", "Active", "Decided", "Failed", "Canceled", "Disputed"] as const;
export const EncryptedFailReasons = ["None", "LowTurnout", "Tie", "DecryptionTimeout", "NoVotes", "BadDealer", "FalseComplaint", "DealingDisputed"] as const;

export function universitasChain(chainId: number, rpcUrl: string): Chain {
  return {
    id: chainId,
    name: "Universitas",
    nativeCurrency: { name: "uCredit", symbol: "uCR", decimals: 18 },
    rpcUrls: { default: { http: [rpcUrl] } },
  };
}

export interface UniversitasClientOptions {
  rpcUrl: string;
  deployment: Deployment;
}

/**
 * Reads the organisation straight from the chain. Every method is a view call or a log query;
 * nothing is cached or stored elsewhere, so what you get is what the chain says now.
 */
export class UniversitasClient {
  readonly publicClient: PublicClient;
  readonly deployment: Deployment;

  constructor(options: UniversitasClientOptions) {
    this.deployment = options.deployment;
    this.publicClient = createPublicClient({
      chain: universitasChain(options.deployment.chainId, options.rpcUrl),
      transport: http(options.rpcUrl),
    }) as PublicClient;
  }

  private read<T>(address: Address, abi: readonly unknown[], functionName: string, args: readonly unknown[] = []): Promise<T> {
    return this.publicClient.readContract({ address, abi, functionName, args } as never) as Promise<T>;
  }

  // ---------------------------------------------------------------- chain

  async chainInfo() {
    const [chainId, blockNumber] = await Promise.all([this.publicClient.getChainId(), this.publicClient.getBlockNumber()]);
    return { chainId, blockNumber, nativeCurrency: "uCredit" };
  }

  // ---------------------------------------------------------------- modules

  async modules() {
    const ids = await this.read<Hex[]>(this.deployment.moduleRegistry, ModuleRegistryAbi, "moduleIds");
    return Promise.all(
      ids.map(async (moduleId) => {
        const m = await this.read<{ implementation: Address; version: number; active: boolean; kind: string; metadataURI: string }>(
          this.deployment.moduleRegistry,
          ModuleRegistryAbi,
          "getModule",
          [moduleId],
        );
        return { id: moduleId, ...m };
      }),
    );
  }

  // ---------------------------------------------------------------- structure

  async unit(unitId: Hex) {
    const u = await this.read<{ parent: Hex; kind: number; exists: boolean; active: boolean; name: string; metadataURI: string }>(
      this.deployment.orgStructure,
      OrgStructureAbi,
      "getUnit",
      [unitId],
    );
    if (!u.exists) return null;
    const [kindName, memberCount, children] = await Promise.all([
      this.read<string>(this.deployment.orgStructure, OrgStructureAbi, "kindNames", [u.kind]),
      this.read<bigint>(this.deployment.orgStructure, OrgStructureAbi, "memberCount", [unitId]),
      this.read<Hex[]>(this.deployment.orgStructure, OrgStructureAbi, "childrenOf", [unitId]),
    ]);
    return { id: unitId, ...u, kindName, memberCount, children };
  }

  async units(offset = 0, limit = 100) {
    const [total, ids] = await Promise.all([
      this.read<bigint>(this.deployment.orgStructure, OrgStructureAbi, "unitCount"),
      this.read<Hex[]>(this.deployment.orgStructure, OrgStructureAbi, "unitIds", [BigInt(offset), BigInt(limit)]),
    ]);
    const items = await Promise.all(ids.map((u) => this.unit(u)));
    return { total, items: items.filter((u) => u !== null) };
  }

  async members(unitId: Hex, offset = 0, limit = 100) {
    const [accounts, groups] = await this.read<[Address[], number[]]>(
      this.deployment.orgStructure,
      OrgStructureAbi,
      "membersOf",
      [unitId, BigInt(offset), BigInt(limit)],
    );
    const groupNames = await Promise.all(
      [...new Set(groups)].map(async (g) => [g, await this.read<string>(this.deployment.orgStructure, OrgStructureAbi, "groupNames", [g])] as const),
    );
    const names = new Map(groupNames);
    return accounts.map((account, i) => ({ account, group: groups[i], groupName: names.get(groups[i]) ?? "" }));
  }

  async membership(account: Address, unitId: Hex) {
    const [group, weight, total] = await Promise.all([
      this.read<number>(this.deployment.orgStructure, OrgStructureAbi, "groupOf", [account, unitId]),
      this.read<bigint>(this.deployment.orgStructure, OrgStructureAbi, "memberVotingWeight", [account, unitId]),
      this.read<bigint>(this.deployment.orgStructure, OrgStructureAbi, "totalVotingWeight", [unitId]),
    ]);
    return { account, unitId, group, weight, totalWeight: total };
  }

  // ---------------------------------------------------------------- proposals

  async proposalCount() {
    return this.read<bigint>(this.deployment.hierarchyVoting, HierarchyVotingAbi, "proposalCount");
  }

  async proposal(proposalId: bigint) {
    const p = await this.read<readonly unknown[]>(this.deployment.hierarchyVoting, HierarchyVotingAbi, "proposals", [proposalId]);
    if (p[0] === "0x0000000000000000000000000000000000000000") return null;
    const [stateIndex, calls] = await Promise.all([
      this.read<number>(this.deployment.hierarchyVoting, HierarchyVotingAbi, "state", [proposalId]),
      this.read<{ target: Address; value: bigint; data: Hex }[]>(this.deployment.hierarchyVoting, HierarchyVotingAbi, "proposalCalls", [proposalId]),
    ]);
    return {
      id: proposalId,
      proposer: p[0] as Address,
      structure: p[1] as Address,
      rules: p[2] as Address,
      contextId: p[3] as Hex,
      actionId: p[4] as Hex,
      voteStart: p[5] as bigint,
      voteEnd: p[6] as bigint,
      snapshotBlock: p[7] as bigint,
      quorumVotes: p[8] as bigint,
      approvalThresholdBps: p[9] as bigint,
      forVotes: p[10] as bigint,
      againstVotes: p[11] as bigint,
      abstainVotes: p[12] as bigint,
      totalValue: p[13] as bigint,
      executed: p[14] as boolean,
      canceled: p[15] as boolean,
      description: p[16] as string,
      state: ProposalStates[stateIndex],
      calls,
    };
  }

  async proposals(offset = 0, limit = 20) {
    const count = Number(await this.proposalCount());
    const ids: bigint[] = [];
    // Newest first.
    for (let i = count - offset; i > 0 && ids.length < limit; i--) ids.push(BigInt(i));
    const items = await Promise.all(ids.map((pid) => this.proposal(pid)));
    return { total: BigInt(count), items: items.filter((p) => p !== null) };
  }

  async hasVoted(proposalId: bigint, voter: Address) {
    return this.read<boolean>(this.deployment.hierarchyVoting, HierarchyVotingAbi, "hasVoted", [proposalId, voter]);
  }

  async ruleFor(actionId: Hex) {
    const r = await this.read<readonly unknown[]>(this.deployment.votingRules, TokenStructureVotingRulesAbi, "ruleConfigs", [actionId]);
    const delay = await this.read<bigint>(this.deployment.votingRules, TokenStructureVotingRulesAbi, "votingDelays", [actionId]);
    return {
      actionId,
      exists: r[0] as boolean,
      restrictTargets: r[1] as boolean,
      restrictSelectors: r[2] as boolean,
      votingPeriodSeconds: r[3] as bigint,
      quorumBps: r[4] as bigint,
      approvalThresholdBps: r[5] as bigint,
      minimumProposerWeight: r[6] as bigint,
      votingDelaySeconds: delay,
    };
  }

  // ---------------------------------------------------------------- elections

  async electionCount() {
    return this.read<bigint>(this.deployment.elections, MultiRoundElectionAbi, "electionCount");
  }

  async election(electionId: bigint) {
    const e = await this.read<{
      config: Record<string, unknown>;
      status: number;
      failReason: number;
      round: number;
      snapshotBlock: bigint;
      roundStart: bigint;
      eligibleWeight: bigint;
      winner: Address;
      title: string;
    }>(this.deployment.elections, MultiRoundElectionAbi, "getElection", [electionId]);
    if (e.status === 0) return null;
    const candidates = await this.read<Address[]>(this.deployment.elections, MultiRoundElectionAbi, "getCandidates", [electionId]);
    const tallies = await Promise.all(
      candidates.map((_, i) => this.read<bigint>(this.deployment.elections, MultiRoundElectionAbi, "tally", [electionId, e.round, BigInt(i)])),
    );
    const [turnout, cast] = await Promise.all([
      this.read<bigint>(this.deployment.elections, MultiRoundElectionAbi, "turnoutWeight", [electionId, e.round]),
      this.read<bigint>(this.deployment.elections, MultiRoundElectionAbi, "castWeight", [electionId, e.round]),
    ]);
    const runoff = e.round === 2
      ? await this.read<readonly [bigint, bigint]>(this.deployment.elections, MultiRoundElectionAbi, "getRunoffCandidates", [electionId])
      : null;
    return {
      id: electionId,
      title: e.title,
      config: e.config,
      status: ElectionStatuses[e.status],
      failReason: ElectionFailReasons[e.failReason],
      round: e.round,
      roundStart: e.roundStart,
      snapshotBlock: e.snapshotBlock,
      eligibleWeight: e.eligibleWeight,
      turnoutWeight: turnout,
      castWeight: cast,
      winner: e.winner,
      candidates: candidates.map((address, i) => ({ index: i, address, votes: tallies[i] })),
      runoffCandidates: runoff ? [Number(runoff[0]), Number(runoff[1])] : null,
    };
  }

  async elections(offset = 0, limit = 20) {
    const count = Number(await this.electionCount());
    const ids: bigint[] = [];
    for (let i = count - offset; i > 0 && ids.length < limit; i--) ids.push(BigInt(i));
    const items = await Promise.all(ids.map((eid) => this.election(eid)));
    return { total: BigInt(count), items: items.filter((e) => e !== null) };
  }

  async electionWeight(electionId: bigint, voter: Address) {
    return this.read<bigint>(this.deployment.elections, MultiRoundElectionAbi, "weightOf", [electionId, voter]);
  }

  // ---------------------------------------------------------------- records

  async record(recordId: bigint) {
    const r = await this.read<{
      recordType: Hex;
      unitId: Hex;
      issuer: Address;
      issuedAt: bigint;
      blockNumber: bigint;
      contentHash: Hex;
      amends: bigint;
      sourceProposalId: bigint;
      revoked: boolean;
      uri: string;
    }>(this.deployment.records, RecordRegistryAbi, "getRecord", [recordId]);
    if (r.issuedAt === 0n) return null;
    const signers = await this.read<Address[]>(this.deployment.records, RecordRegistryAbi, "signersOf", [recordId]);
    return { id: recordId, ...r, signers };
  }

  async recordsOf(recordType: Hex, unitId: Hex) {
    const ids = await this.read<bigint[]>(this.deployment.records, RecordRegistryAbi, "recordsOf", [recordType, unitId]);
    return Promise.all(ids.map((rid) => this.record(rid)));
  }

  /**
   * Proof that a document was registered: the records with this hash plus the transaction and block
   * that created each one, read from the chain's own logs.
   */
  async verifyDocument(contentHash: Hex) {
    const ids = await this.read<bigint[]>(this.deployment.records, RecordRegistryAbi, "recordsByHash", [contentHash]);
    return Promise.all(
      ids.map(async (rid) => {
        const record = await this.record(rid);
        const logs = await this.publicClient.getContractEvents({
          address: this.deployment.records,
          abi: RecordRegistryAbi,
          eventName: "RecordIssued",
          args: { recordId: rid },
          fromBlock: BigInt(this.deployment.deployedAtBlock),
        } as never);
        const log = logs[0] as { transactionHash: Hex; blockNumber: bigint; blockHash: Hex } | undefined;
        return {
          record,
          proof: log ? { transactionHash: log.transactionHash, blockNumber: log.blockNumber, blockHash: log.blockHash } : null,
        };
      }),
    );
  }

  // ---------------------------------------------------------------- mandates

  async currentHolders(unitId: Hex, officeId: Hex) {
    return this.read<Address[]>(this.deployment.mandates, MandateRegistryAbi, "currentHolders", [unitId, officeId]);
  }

  async mandateHistory(unitId: Hex, officeId: Hex) {
    const ids = await this.read<bigint[]>(this.deployment.mandates, MandateRegistryAbi, "history", [unitId, officeId]);
    return Promise.all(
      ids.map(async (mid) => ({ id: mid, ...(await this.read<Record<string, unknown>>(this.deployment.mandates, MandateRegistryAbi, "getMandate", [mid])) })),
    );
  }

  // ---------------------------------------------------------------- identity

  async identityStatus(account: Address) {
    const [verified, providerIds] = await Promise.all([
      this.read<boolean>(this.deployment.identity, IdentityRegistryAbi, "isVerifiedByAny", [account]),
      this.read<Hex[]>(this.deployment.identity, IdentityRegistryAbi, "providersOf", [account]),
    ]);
    const bindings = await Promise.all(
      providerIds.map(async (providerId) => {
        const [binding, provider, active] = await Promise.all([
          this.read<{ identityCommitment: Hex; verifiedAt: bigint; expiresAt: bigint; revoked: boolean }>(this.deployment.identity, IdentityRegistryAbi, "bindingOf", [account, providerId]),
          this.read<readonly [boolean, bigint, string]>(this.deployment.identity, IdentityRegistryAbi, "providers", [providerId]),
          this.read<boolean>(this.deployment.identity, IdentityRegistryAbi, "isVerified", [account, providerId]),
        ]);
        return { providerId, provider: provider[2], active, verifiedAt: binding.verifiedAt, expiresAt: binding.expiresAt, revoked: binding.revoked };
      }),
    );
    return { account, verified, bindings };
  }

  // ---------------------------------------------------------------- history (on-chain index, no database)

  /**
   * A page of history under one key: an account, a unit, a kind such as "vote.cast", or a module address.
   * Newest first by default. Every entry is chain state, so any node gives the same answer.
   */
  async history(by: "account" | "unit" | "kind" | "module", value: string, offset = 0, limit = 20, newestFirst = true) {
    const fn = { account: "accountKey", unit: "unitKey", kind: "kindKey", module: "moduleKey" }[by];
    const arg = by === "kind" && !value.startsWith("0x") ? id(value) : value;
    const key = await this.read<Hex>(this.deployment.history, HistoryIndexAbi, fn, [arg]);
    const [total, pageResult] = await Promise.all([
      this.read<bigint>(this.deployment.history, HistoryIndexAbi, "count", [key]),
      this.read<readonly [readonly bigint[], readonly { module: Address; blockNumber: bigint; timestamp: number; kind: Hex; ref: Hex; extra: Hex }[]]>(
        this.deployment.history,
        HistoryIndexAbi,
        "page",
        [key, BigInt(offset), BigInt(limit), newestFirst],
      ),
    ]);
    const [entryIds, entries] = pageResult;
    return {
      by,
      value,
      total,
      offset,
      entries: entries.map((e, i) => ({ id: entryIds[i], ...e, kindId: e.kind, kind: historyKindLabel(e.kind) })),
    };
  }

  // ---------------------------------------------------------------- uCredit treasury

  async treasury() {
    const t = this.deployment.treasury;
    const [balance, allowance, totalGranted, totalClaimed, period] = await Promise.all([
      this.publicClient.getBalance({ address: t }),
      this.read<readonly [boolean, bigint, bigint, bigint, bigint]>(t, UCreditTreasuryAbi, "allowance"),
      this.read<bigint>(t, UCreditTreasuryAbi, "totalGranted"),
      this.read<bigint>(t, UCreditTreasuryAbi, "totalClaimed"),
      this.read<bigint>(t, UCreditTreasuryAbi, "currentPeriod"),
    ]);
    const periodStart = await this.read<bigint>(t, UCreditTreasuryAbi, "currentPeriodStart");
    const claimedThisPeriod = await this.read<bigint>(t, UCreditTreasuryAbi, "claimedInPeriod", [periodStart]);
    const [enabled, amountPerPeriod, budgetPerPeriod, periodSeconds, startsAt] = allowance;
    return {
      address: t,
      balance,
      totalGranted,
      totalClaimed,
      allowance: { enabled, amountPerPeriod, budgetPerPeriod, periodSeconds, startsAt, currentPeriod: period, claimedThisPeriod },
    };
  }

  async canClaimAllowance(account: Address, providerId: Hex = University.identityProviders.universitySso) {
    return this.read<boolean>(this.deployment.treasury, UCreditTreasuryAbi, "canClaim", [account, providerId]);
  }

  claimAllowanceCalldata(providerId: Hex): Hex {
    return encodeFunctionData({ abi: UCreditTreasuryAbi, functionName: "claimAllowance", args: [providerId] });
  }

  // ---------------------------------------------------------------- encrypted (post-quantum) elections

  async cryptoSchemes() {
    const reg = this.deployment.cryptoSchemes;
    const count = await this.read<bigint>(reg, CryptoSchemeRegistryAbi, "schemeCount");
    return Promise.all(
      Array.from({ length: Number(count) }, async (_, i) => {
        const id = await this.read<Hex>(reg, CryptoSchemeRegistryAbi, "schemeIds", [BigInt(i)]);
        const s = await this.read<{ name: string; paramsHash: Hex; specURI: string; verifier: Address; status: number; addedAt: bigint; changedAt: bigint }>(reg, CryptoSchemeRegistryAbi, "scheme", [id]);
        return { id, ...s, status: SchemeStatuses[s.status] };
      }),
    );
  }

  async encryptedElectionCount() {
    return this.read<bigint>(this.deployment.encryptedElections, EncryptedElectionAbi, "electionCount");
  }

  async encryptedElection(electionId: bigint) {
    const ee = this.deployment.encryptedElections;
    const [e, candidates, trustees, voterCount, threshold, setCount] = await Promise.all([
      this.read<Record<string, any>>(ee, EncryptedElectionAbi, "getElection", [electionId]),
      this.read<Address[]>(ee, EncryptedElectionAbi, "candidatesOf", [electionId]),
      this.read<Address[]>(ee, EncryptedElectionAbi, "trusteesOf", [electionId]),
      this.read<bigint>(ee, EncryptedElectionAbi, "voterCount", [electionId]),
      this.read<bigint>(ee, EncryptedElectionAbi, "thresholdOf", [electionId]),
      this.read<bigint>(ee, EncryptedElectionAbi, "setCountOf", [electionId]),
    ]);
    const scheme = await this.read<{ name: string; status: number }>(this.deployment.cryptoSchemes, CryptoSchemeRegistryAbi, "scheme", [e.config.schemeId]);
    const totals = await this.read<bigint[]>(ee, EncryptedElectionAbi, "totalsOf", [electionId]);
    const anonymousRegistry = await this.read<Address>(ee, EncryptedElectionAbi, "anonymousRegistryOf", [electionId]).catch(() => ZERO);
    const now = (await this.publicClient.getBlock()).timestamp;
    const end = BigInt(e.config.start) + BigInt(e.config.votingDuration);
    const phase =
      EncryptedStatuses[e.status] !== "Active"
        ? EncryptedStatuses[e.status]
        : now < BigInt(e.config.start)
          ? "NotStarted"
          : now <= end
            ? "Voting"
            : now <= end + BigInt(e.config.decryptionDuration)
              ? "Decrypting"
              : "DecryptionOverdue";
    return {
      id: electionId,
      title: e.title as string,
      status: EncryptedStatuses[e.status],
      phase,
      failReason: EncryptedFailReasons[e.failReason],
      scheme: { id: e.config.schemeId as Hex, name: scheme.name, status: SchemeStatuses[scheme.status] },
      contextId: e.config.contextId as Hex,
      start: e.config.start as bigint,
      votingEnd: end,
      decryptionEnd: end + BigInt(e.config.decryptionDuration),
      precision: BigInt(e.config.precision),
      turnoutBps: Number(e.config.turnoutBps),
      publicKeyHash: e.config.publicKeyHash as Hex,
      eligibleWeight: e.eligibleWeight as bigint,
      castWeight: e.castWeight as bigint,
      castPoints: e.castPoints as bigint,
      voterCount,
      /** k of the m trustees decrypt; one partial decryption per set of m - k + 1 trustees. */
      threshold: Number(threshold),
      trusteeSets: Number(setCount),
      candidates,
      trustees,
      partialsPublished: Number(e.partialsPublished),
      resultsSubmitted: Number(e.resultsSubmitted),
      winner: e.winner as Address,
      totals,
      /**
       * Hidden-weight election (spec section 19): ballots are cast in AnonymousBallots, castPoints counts the
       * registered voters, and the last total is the turnout in points.
       */
      anonymous: anonymousRegistry !== ZERO,
      /** Hidden result (spec section 20): only the outcome is published, never the totals. */
      hiddenResult: await this.read<boolean>(ee, EncryptedElectionAbi, "hiddenResultOf", [electionId]).catch(() => false),
    };
  }

  // ---------------------------------------------------------------- hidden results (spec section 20)

  /**
   * The committed partial decryptions, in the order the outcome proof takes them: each one's key id (the trustee
   * index, or the set's mask in a k-of-m election), who published it, its commitments and the openings it sealed to
   * the other trustees; without an on-chain verifier also the key share and proof from the log.
   */
  async hiddenPartials(electionId: bigint) {
    const a = this.requireAnonymous();
    const from = BigInt(this.deployment.deployedAtBlock);
    type Log = { args: Record<string, any> };
    const [[keyIds, commitments], committed, proofs] = (await Promise.all([
      this.read<[bigint[], Hex[]]>(a, AnonymousBallotsAbi, "hiddenPartialsOf", [electionId]),
      this.publicClient.getContractEvents({ address: a, abi: AnonymousBallotsAbi, eventName: "HiddenPartialCommitted", args: { electionId }, fromBlock: from } as never),
      this.publicClient.getContractEvents({ address: a, abi: AnonymousBallotsAbi, eventName: "HiddenPartialProof", args: { electionId }, fromBlock: from } as never),
    ])) as unknown as [[bigint[], Hex[]], Log[], Log[]];
    return keyIds.map((keyId, i) => {
      const c = committed.find((l) => BigInt(l.args.keyId) === keyId);
      const p = proofs.find((l) => BigInt(l.args.keyId) === keyId);
      return {
        keyId: Number(keyId),
        trustee: (c?.args.trustee ?? ZERO) as Address,
        commitments: commitments[i],
        sealedOpenings: (c?.args.sealedOpenings ?? "0x") as Hex,
        keyShare: (p?.args.keyShare ?? null) as Hex | null,
        proof: (p?.args.proof ?? null) as Hex | null,
      };
    });
  }

  /** What an outcome proof for `outcome` (3 bytes) is checked against now. */
  async hiddenOutcomeStatement(electionId: bigint, outcome: Hex) {
    return this.read<Hex>(this.requireAnonymous(), AnonymousBallotsAbi, "outcomeStatementOf", [electionId, outcome]);
  }

  /** calldata for AnonymousBallots.publishHiddenPartial */
  publishHiddenPartialCalldata(electionId: bigint, setMask: bigint, commitments: Hex, keyShare: Hex, encryptedSum: Hex, proof: Hex, sealedOpenings: Hex) {
    return encodeFunctionData({ abi: AnonymousBallotsAbi, functionName: "publishHiddenPartial", args: [electionId, setMask, commitments, keyShare, encryptedSum, proof, sealedOpenings] });
  }

  /** calldata for AnonymousBallots.submitHiddenOutcome */
  submitHiddenOutcomeCalldata(electionId: bigint, outcome: Hex, encryptedSum: Hex, proof: Hex) {
    return encodeFunctionData({ abi: AnonymousBallotsAbi, functionName: "submitHiddenOutcome", args: [electionId, outcome, encryptedSum, proof] });
  }

  /**
   * Checks a hidden result from the chain alone: the sum from the log, each committed partial's proof (unless the
   * contract checked them) and every submitted outcome proof. Nobody learns a total, the checker included.
   */
  async verifyHiddenResult(electionId: bigint) {
    const e = await this.encryptedElection(electionId);
    const s = await this.encryptedElectionSum(electionId);
    const partials = await this.hiddenPartials(electionId);
    const agreed = await this.read<Hex>(this.deployment.encryptedElections, EncryptedElectionAbi, "agreedSumHash", [electionId]);
    const { keccak256 } = await import("viem");
    const sumMatchesCommitment = agreed === keccak256(s.sum as Hex);
    if (partials.length !== e.trusteeSets) return { complete: false, hidden: true, partials: partials.length, needed: e.trusteeSets };
    if (!pqStarkReady()) throw new Error("load the proof module (initStark) to check a hidden result");
    const sum = pqFromHex(s.sum);
    const problems: string[] = [];
    if (!s.onChainVerifier) {
      const registered = await Promise.all(partials.map((p) => this.read<Hex>(this.deployment.encryptedElections, EncryptedElectionAbi, "keyShareHashOf", [electionId, BigInt(p.keyId)])));
      partials.forEach((p, i) => {
        if (!p.proof || !p.keyShare) return problems.push(`partial ${p.keyId}: no proof in the log`);
        if (keccak256(p.keyShare) !== registered[i]) return problems.push(`partial ${p.keyId}: not the registered key share`);
        const why = pqVerifyHiddenPartialProof(e.scheme.name, pqFromHex(p.keyShare), sum, pqFromHex(p.commitments), pqFromHex(p.proof), electionId, p.trustee, p.keyId);
        if (why) problems.push(`partial ${p.keyId}: ${why}`);
      });
    }
    const a = this.requireAnonymous();
    const submitted = (await this.publicClient.getContractEvents({ address: a, abi: AnonymousBallotsAbi, eventName: "HiddenOutcomeSubmitted", args: { electionId }, fromBlock: BigInt(this.deployment.deployedAtBlock) } as never)) as unknown as { args: Record<string, any> }[];
    const outcomes = [];
    for (const l of submitted) {
      const statement = await this.hiddenOutcomeStatement(electionId, l.args.outcome as Hex);
      const why = pqVerifyOutcomeProof(e.scheme.name, sum, pqFromHex(statement), pqFromHex(l.args.proof as Hex), electionId);
      outcomes.push({ sender: l.args.sender as Address, outcome: pqOutcomeFromBytes(pqFromHex(l.args.outcome as Hex)), proven: why === null, problem: why });
    }
    const proven = outcomes.filter((o) => o.proven);
    const agree = proven.every((o) => JSON.stringify(o.outcome) === JSON.stringify(proven[0].outcome));
    if (!agree) problems.push("proven outcomes disagree");
    // every outcome that counted toward the decision must be proven (without an on-chain verifier k trustees decide)
    for (const o of outcomes) if (!o.proven) problems.push(`outcome from ${o.sender} is not proven: ${o.problem}`);
    // and the chain's decision must be the proven outcome
    const proved = proven[0]?.outcome ?? null;
    if (proved && e.status !== "Active") {
      const chain =
        e.status === "Decided" ? { kind: "decided", winner: e.candidates.findIndex((c) => c.toLowerCase() === e.winner.toLowerCase()) }
        : e.status === "Failed" ? { kind: e.failReason === "LowTurnout" ? "lowTurnout" : e.failReason === "Tie" ? "tie" : e.failReason === "NoVotes" ? "noVotes" : e.failReason }
        : { kind: e.status };
      const same = proved.kind === chain.kind && (proved.kind !== "decided" || (proved as { winner: number }).winner === (chain as { winner?: number }).winner);
      if (!same) problems.push(`the chain recorded ${JSON.stringify(chain)}, but the proven outcome is ${JSON.stringify(proved)}`);
    }
    return {
      complete: true,
      hidden: true,
      outcome: proved,
      outcomes,
      checksPassed: problems.length === 0 && sumMatchesCommitment && proven.length > 0 && agree,
      problems,
      status: e.status,
      winner: e.winner,
      sumMatchesCommitment,
      excludedBallots: s.excluded,
    };
  }

  // ---------------------------------------------------------------- anonymous (hidden-weight) elections

  private requireAnonymous(): Address {
    const a = this.deployment.anonymousBallots;
    if (!a) throw new Error("this deployment has no AnonymousBallots contract");
    return a;
  }

  /** The weight classes: each tree's root, size and points, and the statement the ballot proofs take. */
  async anonymousStatement(electionId: bigint) {
    const a = this.requireAnonymous();
    const n = Number(await this.read<bigint>(a, AnonymousBallotsAbi, "classCount", [electionId]));
    const classes = await Promise.all(
      Array.from({ length: n }, async (_, i) => {
        const [root, size, points] = await this.read<readonly [Hex, bigint, bigint]>(a, AnonymousBallotsAbi, "classOf", [electionId, BigInt(i)]);
        return { index: i, root, size: Number(size), points };
      }),
    );
    const candidates = (await this.read<readonly Address[]>(this.deployment.encryptedElections, EncryptedElectionAbi, "candidatesOf", [electionId])).length;
    const statement: AnonymousStatement = { roots: classes.map((c) => c.root), points: classes.map((c) => c.points), candidates, seq: 0 };
    return { classes, statement, encoded: await this.read<Hex>(a, AnonymousBallotsAbi, "statementOf", [electionId]) };
  }

  /**
   * The statement a ballot with this nullifier is proved against now: the classes, the candidates and how many
   * ballots the chain already holds for the nullifier. Read it just before proving; if another ballot for the same
   * nullifier lands first, the proof no longer fits and the ballot is refused (prove again).
   */
  async anonymousBallotStatement(electionId: bigint, nullifier: Hex) {
    const a = this.requireAnonymous();
    const [st, seq] = await Promise.all([this.anonymousStatement(electionId), this.read<bigint>(a, AnonymousBallotsAbi, "ballotsCastWith", [electionId, nullifier])]);
    return { ...st, statement: { ...st.statement, seq: Number(seq) } };
  }

  /**
   * Every class's leaves, in order. A voter's device should fetch these rather than only its own class's, so that
   * whoever serves the request does not learn the class.
   */
  async anonymousAllClassLeaves(electionId: bigint): Promise<Hex[][]> {
    const a = this.requireAnonymous();
    const n = Number(await this.read<bigint>(a, AnonymousBallotsAbi, "classCount", [electionId]));
    const logs = (await this.publicClient.getContractEvents({
      address: a, abi: AnonymousBallotsAbi, eventName: "VoterRegistered", args: { electionId }, fromBlock: BigInt(this.deployment.deployedAtBlock),
    } as never)) as unknown as { args: Record<string, any> }[];
    const out: Hex[][] = Array.from({ length: n }, () => []);
    for (const l of logs) {
      const c = out[Number(l.args.class)];
      if (!c || Number(l.args.index) !== c.length) throw new Error("the class's registrations are out of order in the log");
      c.push(l.args.leaf as Hex);
    }
    return out;
  }

  /** The leaves registered in one class, in order (from the log, each checked against its index). */
  async anonymousClassLeaves(electionId: bigint, classIndex: number): Promise<Hex[]> {
    const a = this.requireAnonymous();
    const logs = (await this.publicClient.getContractEvents({
      address: a, abi: AnonymousBallotsAbi, eventName: "VoterRegistered", args: { electionId, class: BigInt(classIndex) }, fromBlock: BigInt(this.deployment.deployedAtBlock),
    } as never)) as unknown as { args: Record<string, any> }[];
    const leaves: Hex[] = [];
    for (const l of logs) {
      if (Number(l.args.index) !== leaves.length) throw new Error("the class's registrations are out of order in the log");
      leaves.push(l.args.leaf as Hex);
    }
    return leaves;
  }

  /** The voter's registration: the leaf, its class and that class's points (null when not registered). */
  async anonymousRegistration(electionId: bigint, voter: Address) {
    const a = this.requireAnonymous();
    const logs = (await this.publicClient.getContractEvents({
      address: a, abi: AnonymousBallotsAbi, eventName: "VoterRegistered", args: { electionId, voter }, fromBlock: BigInt(this.deployment.deployedAtBlock),
    } as never)) as unknown as { args: Record<string, any> }[];
    const l = logs[0];
    return l ? { leaf: l.args.leaf as Hex, classIndex: Number(l.args.class), index: Number(l.args.index), points: l.args.points as bigint } : null;
  }

  /**
   * The free gas an election's relayer needs beyond its ordinary quota, to put in a governance proposal that calls
   * GasExemptionRegistry.grantAllowance (see grantAllowanceCalldata). Measured on the 4-validator network (Dec 31,
   * 2026): an anonymous ballot about 19.8 million gas, a registration at most 0.7 million, a public-weight proven
   * ballot about 19.9 million. The margin covers re-votes and estimates.
   */
  static electionAllowanceGas(o: { voters: number; anonymous?: boolean; revoteShare?: number; margin?: number }) {
    const ballot = 20_000_000n;
    const registration = o.anonymous ? 700_000n : 0n;
    const ballots = BigInt(Math.ceil(o.voters * (1 + (o.revoteShare ?? 0.1))));
    const total = ballots * ballot + BigInt(o.voters) * registration;
    return (total * BigInt(Math.round((o.margin ?? 1.2) * 100))) / 100n;
  }

  /** Calldata for the governance executor to grant `account` a one-off allowance of free gas (0 gas revokes it). */
  grantAllowanceCalldata(account: Address, gas: bigint, gasPerBlock: bigint, validFrom: bigint, validUntil: bigint, purpose: string): Hex {
    return encodeFunctionData({ abi: GasExemptionRegistryAbi, functionName: "grantAllowance", args: [account, gas, gasPerBlock, validFrom, validUntil, purpose] });
  }

  registerAnonymousCalldata(electionId: bigint, leaf: Hex): Hex {
    return encodeFunctionData({ abi: AnonymousBallotsAbi, functionName: "register", args: [electionId, leaf] });
  }

  castAnonymousBallotCalldata(electionId: bigint, ballot: Hex, nullifier: Hex, proof: Hex): Hex {
    return encodeFunctionData({ abi: AnonymousBallotsAbi, functionName: "castAnonymousBallot", args: [electionId, ballot, nullifier, proof] });
  }

  /**
   * Every ballot cast, grouped by nullifier in the order the chain took them: a ballot's position is the `seq` its
   * proof was made for. With an on-chain verifier each was checked when cast; without one, `proof` is the proof
   * logged in the same transaction (null if none).
   */
  async anonymousBallotsByNullifier(electionId: bigint) {
    const a = this.requireAnonymous();
    const from = BigInt(this.deployment.deployedAtBlock);
    type Log = { args: Record<string, any>; transactionHash: Hex; logIndex: number };
    const [casts, proofs] = (await Promise.all([
      this.publicClient.getContractEvents({ address: a, abi: AnonymousBallotsAbi, eventName: "AnonymousBallotCast", args: { electionId }, fromBlock: from } as never),
      this.publicClient.getContractEvents({ address: a, abi: AnonymousBallotsAbi, eventName: "AnonymousBallotProof", args: { electionId }, fromBlock: from } as never),
    ])) as unknown as [Log[], Log[]];
    const proofIn = new Map(proofs.map((l) => [`${l.transactionHash}:${(l.args.nullifier as string).toLowerCase()}:${l.args.ballotHash}`, l.args.proof as Hex]));
    const by = new Map<string, { nullifier: Hex; ballotHash: Hex; ballot: Hex; seq: number; proof: Hex | null }[]>();
    for (const l of casts) {
      const k = (l.args.nullifier as string).toLowerCase();
      const list = by.get(k) ?? [];
      list.push({ nullifier: l.args.nullifier, ballotHash: l.args.ballotHash, ballot: l.args.ballot, seq: list.length, proof: proofIn.get(`${l.transactionHash}:${k}:${l.args.ballotHash}`) ?? null });
      by.set(k, list);
    }
    return by;
  }

  /** The latest ballot per nullifier, from the log and checked against the hash the contract counts. */
  async countedAnonymousBallots(electionId: bigint) {
    const a = this.requireAnonymous();
    const out = [];
    for (const list of (await this.anonymousBallotsByNullifier(electionId)).values()) {
      const b = list[list.length - 1];
      const counted = await this.read<Hex>(a, AnonymousBallotsAbi, "ballotHashOf", [electionId, b.nullifier]);
      if (counted === b.ballotHash) out.push(b);
    }
    return out;
  }

  private requireComplaints(): Address {
    const c = this.deployment.trusteeComplaints;
    if (!c) throw new Error("this deployment has no TrusteeComplaints contract");
    return c;
  }

  /**
   * Calldata for the trustee at `recipient` to complain about the dealer at `dealer` (spec section 17): it reveals
   * the trustee's channel seed, so send it only for a bundle that does not open or holds a share that does not fit
   * (openKeyBundle or combineThresholdBundles threw). The sealed bundle and the channel key come from the chain;
   * `publicShares` are the registered public shares (only their hashes are on chain), at least those of the sets
   * this dealer deals to the recipient. Sending it ends the election's setup, whatever the verdict.
   */
  async complainAboutDealerCalldata(electionId: bigint, dealer: number, recipient: number, channelSeed: Uint8Array, publicShares: ReadonlyMap<number, Uint8Array>) {
    const to = this.requireComplaints();
    const e = await this.encryptedElection(electionId);
    const m = e.trustees.length;
    const sets = pqComplaintSets(m, e.threshold, dealer, recipient);
    if (sets.length === 0) throw new Error("this dealer deals no set to this trustee");
    const missing = sets.filter((mask) => !publicShares.has(mask));
    if (missing.length) throw new Error(`no public share for set ${missing.join(", ")}`);
    const key = (await this.encryptedElectionChannelKeys(electionId)).get(e.trustees[recipient].toLowerCase());
    if (!key) throw new Error("this trustee registered no channel key");
    const bundle = (await this.encryptedElectionKeyBundles(electionId, recipient)).find((b) => b.dealerIndex === dealer);
    if (!bundle) throw new Error("this dealer posted no bundle to this trustee");
    const data = encodeFunctionData({
      abi: TrusteeComplaintsAbi,
      functionName: "complainAboutDealer",
      args: [electionId, BigInt(dealer), key, pqHex(channelSeed), bundle.sealed, sets.map(BigInt), sets.map((mask) => pqHex(publicShares.get(mask)!))],
    });
    return { to, data };
  }

  /**
   * Every complaint about a dealer in the election, with the chain's verdict and the verdict of the TypeScript
   * judge on the same evidence. Where the chain had no judge (verdict "none", the election failed as disputed),
   * the TypeScript verdict says who was at fault.
   */
  async dealingComplaints(electionId: bigint) {
    const court = this.deployment.trusteeComplaints;
    if (!court) return [];
    const e = await this.encryptedElection(electionId);
    const logs = (await this.publicClient.getContractEvents({
      address: court, abi: TrusteeComplaintsAbi, eventName: "DealingComplaint", args: { electionId }, fromBlock: BigInt(this.deployment.deployedAtBlock),
    } as never)) as unknown as { args: Record<string, any> }[];
    const out = [];
    for (const l of logs) {
      const dealer = Number(l.args.dealer);
      const recipient = Number(l.args.recipient);
      const key = (await this.encryptedElectionChannelKeys(electionId)).get(e.trustees[recipient].toLowerCase());
      const bundle = (await this.encryptedElectionKeyBundles(electionId, recipient)).find((b) => b.dealerIndex === dealer);
      const masks = (l.args.masks as bigint[]).map(Number);
      const shares = new Map(masks.map((mask, i) => [mask, pqFromHex((l.args.publicShares as Hex[])[i])]));
      let judged: { faulty: "dealer" | "complainer" | null; reason: string };
      try {
        if (!key || !bundle) throw new Error("the channel key or the bundle is not on chain");
        judged = pqJudgeDealing({
          schemeId: e.scheme.name, m: e.trustees.length, k: e.threshold,
          context: { chainId: BigInt(this.deployment.chainId), contract: this.deployment.encryptedElections, electionId, dealer, recipient },
          encapsulationKey: pqFromHex(key), channelSeed: pqFromHex(l.args.channelSeed as Hex), sealedBundle: pqFromHex(bundle.sealed), publicShares: shares,
        });
      } catch (err) {
        judged = { faulty: null, reason: (err as Error).message };
      }
      const v = Number(l.args.verdict);
      out.push({
        dealer: e.trustees[dealer], dealerIndex: dealer, complainer: e.trustees[recipient], complainerIndex: recipient,
        chainVerdict: v === 1 ? "dealer" : v === 2 ? "complainer" : "none",
        faulty: judged.faulty === "dealer" ? e.trustees[dealer] : judged.faulty === "complainer" ? e.trustees[recipient] : null,
        reason: judged.reason,
      });
    }
    return out;
  }

  async encryptedElections(offset = 0, limit = 20) {
    const count = Number(await this.encryptedElectionCount());
    const ids = Array.from({ length: Math.max(0, Math.min(limit, count - offset)) }, (_, i) => BigInt(count - offset - i));
    return { total: count, items: await Promise.all(ids.map((i) => this.encryptedElection(i))) };
  }

  private async encryptedLogs(eventName: "PublicKeyPublished" | "BallotCast" | "PartialDecryptionPublished" | "SetPartialDecryptionPublished" | "BallotProof" | "PartialDecryptionProof" | "ChannelKeyRegistered" | "KeyBundlePosted", electionId: bigint) {
    return (await this.publicClient.getContractEvents({
      address: this.deployment.encryptedElections,
      abi: EncryptedElectionAbi,
      eventName,
      args: { electionId },
      fromBlock: BigInt(this.deployment.deployedAtBlock),
    } as never)) as unknown as { args: Record<string, any> }[];
  }

  /** The joint public key from the chain's log, checked against the hash fixed at creation. */
  async encryptedElectionPublicKey(electionId: bigint): Promise<Hex | null> {
    const [e, logs] = await Promise.all([this.encryptedElection(electionId), this.encryptedLogs("PublicKeyPublished", electionId)]);
    const { keccak256 } = await import("viem");
    const match = logs.map((l) => l.args.publicKey as Hex).find((k) => keccak256(k) === e.publicKeyHash);
    return match ?? null;
  }

  /** Each voter's latest ballot, read from the log and checked against the hash the contract counts. */
  async countedEncryptedBallots(electionId: bigint) {
    const ee = this.deployment.encryptedElections;
    const n = Number(await this.read<bigint>(ee, EncryptedElectionAbi, "voterCount", [electionId]));
    const page = await this.read<readonly [Address[], Hex[], bigint[]]>(ee, EncryptedElectionAbi, "votersPage", [electionId, 0n, BigInt(n)]);
    const logs = await this.encryptedLogs("BallotCast", electionId);
    const { keccak256 } = await import("viem");
    const byHash = new Map(logs.map((l) => [keccak256(l.args.ballot as Hex), l.args.ballot as Hex]));
    return page[0].map((voter, i) => {
      const ballot = byHash.get(page[1][i]);
      if (!ballot) throw new Error(`ballot of ${voter} is missing from the log`);
      return { voter, points: page[2][i], ballot };
    });
  }

  /**
   * The encrypted weighted sum, which anyone can compute from the chain.
   *
   * When the election's scheme carries proofs but the election has no on-chain verifier (for example on a devnet
   * without the ballot-proof precompile), only ballots whose proof checks out are counted: an unproven ballot could
   * shift votes between candidates or, by cancelling the others, reveal one voter's choice. Checking needs the proof
   * module (initStark); without it `proofsChecked` is false and the sum must not be used for decryption.
   */
  async encryptedElectionSum(electionId: bigint) {
    const ee = this.deployment.encryptedElections;
    if ((await this.encryptedElection(electionId)).anonymous) return this.anonymousElectionSum(electionId);
    const [e, ballots, verifier] = await Promise.all([
      this.encryptedElection(electionId),
      this.countedEncryptedBallots(electionId),
      this.read<Address>(ee, EncryptedElectionAbi, "verifierOf", [electionId]),
    ]);
    const scheme = pqGetScheme(e.scheme.name);
    const onChain = verifier !== "0x0000000000000000000000000000000000000000";
    const excluded: { voter: Address; reason: string }[] = [];
    // A ballot that does not decode for this election (anyone eligible can cast one when no verifier checks it) is
    // left out and reported, so that it cannot block the tally.
    let counted = ballots.filter((b) => {
      const why = pqCheckBallot(e.scheme.name, pqFromHex(b.ballot), e.candidates.length);
      if (why !== null) excluded.push({ voter: b.voter, reason: why });
      return why === null;
    });
    let proofsChecked: boolean | null = null; // null: the scheme has no proofs
    if (onChain) {
      proofsChecked = true; // every ballot was verified by the contract before it was accepted
    } else if (pqSupportsProofs(scheme)) {
      if (!pqStarkReady()) {
        proofsChecked = false;
      } else {
        const [key, proofLogs] = await Promise.all([this.encryptedElectionPublicKey(electionId), this.encryptedLogs("BallotProof", electionId)]);
        if (!key) throw new Error("the election's public key is not in the log");
        const { keccak256 } = await import("viem");
        const proofOf = new Map(proofLogs.map((l) => [`${(l.args.voter as string).toLowerCase()}:${l.args.ballotHash}`, l.args.proof as Hex]));
        const wellFormed = counted;
        counted = [];
        for (const b of wellFormed) {
          const proof = proofOf.get(`${b.voter.toLowerCase()}:${keccak256(b.ballot)}`);
          const why = proof ? pqVerifyBallotProof(pqFromHex(key), pqFromHex(b.ballot), pqFromHex(proof), electionId, b.voter) : "no proof";
          if (why === null) counted.push(b);
          else excluded.push({ voter: b.voter, reason: why });
        }
        proofsChecked = true;
      }
    }
    const sum = pqEncryptedSum(e.scheme.name, counted.map((b) => ({ ballot: pqFromHex(b.ballot), weight: b.points })));
    return { scheme: e.scheme.name, sum: pqHex(sum), ballots: counted.length, castPoints: e.castPoints, proofsChecked, excluded, onChainVerifier: onChain };
  }

  /**
   * The sum of an anonymous election: the latest ballot per nullifier, each with weight 1 (the points are inside the
   * ballots). Without an on-chain verifier, only ballots whose proof checks out against the election's classes count.
   */
  async anonymousElectionSum(electionId: bigint) {
    const ee = this.deployment.encryptedElections;
    const [e, verifier] = await Promise.all([this.encryptedElection(electionId), this.read<Address>(ee, EncryptedElectionAbi, "verifierOf", [electionId])]);
    const onChain = verifier !== ZERO;
    // With an on-chain verifier every logged ballot was checked when cast, so the latest per nullifier counts.
    // Without one, anyone can log anything under any nullifier, so the latest ballot whose own proof checks out
    // (for the position it was cast at) counts instead; junk logged later does not displace it.
    const ballots = onChain ? await this.countedAnonymousBallots(electionId) : [...(await this.anonymousBallotsByNullifier(electionId)).values()].flat();
    const slots = e.candidates.length + 1;
    const excluded: { nullifier: Hex; reason: string }[] = [];
    let counted = ballots.filter((b) => {
      const why = pqCheckBallot(e.scheme.name, pqFromHex(b.ballot), slots);
      if (why !== null) excluded.push({ nullifier: b.nullifier, reason: why });
      return why === null;
    });
    let proofsChecked: boolean = onChain;
    if (!onChain) {
      if (pqStarkReady()) {
        const [key, st] = await Promise.all([this.encryptedElectionPublicKey(electionId), this.anonymousStatement(electionId)]);
        if (!key) throw new Error("the election's public key is not in the log");
        const latestValid = new Map<string, (typeof counted)[number]>();
        for (const b of counted) {
          const k = b.nullifier.toLowerCase();
          const why = b.proof ? pqVerifyAnonymousBallotProof(pqFromHex(key), pqFromHex(b.ballot), pqFromHex(b.proof), electionId, b.nullifier, { ...st.statement, seq: b.seq }) : "no proof";
          if (why === null) {
            const prev = latestValid.get(k);
            if (!prev || prev.seq < b.seq) latestValid.set(k, b);
          } else excluded.push({ nullifier: b.nullifier, reason: why });
        }
        counted = [...latestValid.values()];
        proofsChecked = true;
      } else {
        // proofs cannot be checked here: count the latest ballot per nullifier, and say so (proofsChecked false)
        const latest = new Map<string, (typeof counted)[number]>();
        for (const b of counted) latest.set(b.nullifier.toLowerCase(), b);
        counted = [...latest.values()];
      }
    }
    const sum = pqEncryptedSum(e.scheme.name, counted.map((b) => ({ ballot: pqFromHex(b.ballot), weight: 1n })));
    return { scheme: e.scheme.name, sum: pqHex(sum), ballots: counted.length, castPoints: e.castPoints, proofsChecked, excluded, onChainVerifier: onChain, anonymous: true };
  }

  /**
   * The trustees' channel keys for an election (ML-KEM-768 encapsulation keys from the log, each checked against the
   * hash the contract stored), by trustee address in lower case.
   */
  async encryptedElectionChannelKeys(electionId: bigint): Promise<Map<string, Hex>> {
    const ee = this.deployment.encryptedElections;
    const { keccak256 } = await import("viem");
    const out = new Map<string, Hex>();
    for (const l of await this.encryptedLogs("ChannelKeyRegistered", electionId)) {
      const trustee = l.args.trustee as Address;
      const key = l.args.encapsulationKey as Hex;
      const stored = await this.read<Hex>(ee, EncryptedElectionAbi, "channelKeyHashOf", [electionId, trustee]);
      if (stored === keccak256(key)) out.set(trustee.toLowerCase(), key);
    }
    return out;
  }

  /**
   * The sealed key bundles posted to the trustee at `recipient` (its index), with the dealer's address and index.
   * The dealer is the account that posted the bundle, so it is authenticated by the chain; open each bundle with
   * openKeyBundle and the context { chainId, contract: encryptedElections, electionId, dealer, recipient }.
   */
  async encryptedElectionKeyBundles(electionId: bigint, recipient: number) {
    const ee = this.deployment.encryptedElections;
    const { keccak256 } = await import("viem");
    const trustees = await this.read<Address[]>(ee, EncryptedElectionAbi, "trusteesOf", [electionId]);
    const out: { dealer: Address; dealerIndex: number; sealed: Hex }[] = [];
    for (const l of await this.encryptedLogs("KeyBundlePosted", electionId)) {
      if (Number(l.args.recipient) !== recipient) continue;
      const dealer = l.args.dealer as Address;
      const sealed = l.args.sealedBundle as Hex;
      const stored = await this.read<Hex>(ee, EncryptedElectionAbi, "keyBundleHashOf", [electionId, dealer, BigInt(recipient)]);
      if (stored !== keccak256(sealed)) continue;
      out.push({ dealer, dealerIndex: trustees.findIndex((t) => t.toLowerCase() === dealer.toLowerCase()), sealed });
    }
    return out;
  }

  /** Calldata, in order, that stores the election's public key on chain for its verifier (organiser or trustee). */
  /** The latest block number. */
  blockNumber(): Promise<bigint> {
    return this.publicClient.getBlockNumber({ cacheTime: 0 }); // viem otherwise reuses a block number for seconds
  }

  /** The contracts holding the election's public key on chain (empty when it is not stored). */
  encryptedElectionKeyChunks(electionId: bigint): Promise<Address[]> {
    return this.read<Address[]>(this.deployment.encryptedElections, EncryptedElectionAbi, "publicKeyChunksOf", [electionId]);
  }

  storePublicKeyCalldatas(electionId: bigint, publicKey: Hex, chunkBytes = 24_000): Hex[] {
    const bytes = pqFromHex(publicKey);
    const out: Hex[] = [];
    for (let i = 0; i * chunkBytes < bytes.length; i++) {
      const chunk = pqHex(bytes.subarray(i * chunkBytes, (i + 1) * chunkBytes));
      out.push(encodeFunctionData({ abi: EncryptedElectionAbi, functionName: "storePublicKeyChunk", args: [electionId, BigInt(i), chunk] }));
    }
    out.push(encodeFunctionData({ abi: EncryptedElectionAbi, functionName: "sealPublicKey", args: [electionId] }));
    return out;
  }

  /** Recomputes the result from the public ballots and partial decryptions and compares it with what was recorded. */
  async verifyEncryptedResult(electionId: bigint) {
    if ((await this.encryptedElection(electionId)).hiddenResult) return this.verifyHiddenResult(electionId);
    const [e, s, partialLogs, setPartialLogs, agreed] = await Promise.all([
      this.encryptedElection(electionId),
      this.encryptedElectionSum(electionId),
      this.encryptedLogs("PartialDecryptionPublished", electionId),
      this.encryptedLogs("SetPartialDecryptionPublished", electionId),
      this.read<Hex>(this.deployment.encryptedElections, EncryptedElectionAbi, "agreedSumHash", [electionId]),
    ]);
    // all trustees (one partial each), or k of m (one partial per set of m - k + 1 trustees)
    const published = [
      ...partialLogs.map((l) => ({ trustee: l.args.trustee as Address, setMask: 0n, share: l.args.share as Hex })),
      ...setPartialLogs.map((l) => ({ trustee: l.args.trustee as Address, setMask: BigInt(l.args.setMask), share: l.args.share as Hex })),
    ];
    const partials = published.map((p) => pqFromHex(p.share));
    const { keccak256 } = await import("viem");
    // the trustees decrypted the sum they committed to; it must be the sum anyone recomputes from the log
    const sumMatchesCommitment = agreed === keccak256(s.sum as Hex);
    if (partials.length !== e.trusteeSets) {
      return { complete: false, partials: partials.length, needed: e.trusteeSets, threshold: e.threshold, trustees: e.trustees.length };
    }
    if (s.proofsChecked === false) throw new Error("load the proof module (initStark) to check the ballots' proofs before verifying the result");
    const partialCheck = await this.checkPartialProofs(electionId, e.scheme.name, s.sum as Hex, published, s.onChainVerifier);
    if (partialCheck.checked === false) throw new Error("load the proof module (initStark) to check the partial decryptions' proofs before verifying the result");
    const r = e.anonymous
      ? (() => {
          const a = pqDecryptAnonymousResult(e.scheme.name, pqFromHex(s.sum), partials, e.castPoints);
          return { ...a, totals: [...a.totals, a.turnout], blankWeight: a.blankPoints };
        })()
      : pqDecryptResult(e.scheme.name, pqFromHex(s.sum), partials, e.castPoints);
    r.problems.push(...partialCheck.problems);
    if (partialCheck.problems.length) r.ok = false;
    const recorded = e.totals.map((x) => BigInt(x));
    return {
      complete: true,
      totals: r.totals,
      blankPoints: r.blankWeight,
      noiseBits: r.noiseBits,
      budgetBits: r.budgetBits,
      checksPassed: r.ok && sumMatchesCommitment,
      problems: r.problems,
      recordedTotals: recorded,
      matchesRecorded: recorded.length === 0 ? null : recorded.every((x, i) => x === r.totals[i]),
      sumMatchesCommitment,
      excludedBallots: s.excluded,
      partialProofsChecked: partialCheck.checked,
    };
  }

  /**
   * Checks the proofs of the published partial decryptions. With an on-chain verifier the contract has already
   * checked them (checked: true). Otherwise, once the organiser has registered key shares for a scheme that carries
   * proofs, every partial must have a `PartialDecryptionProof` whose key share matches the registered hash and whose
   * proof verifies; each one that does not is reported. checked is null when no proofs are expected, and false when
   * the proof module is not loaded.
   */
  private async checkPartialProofs(electionId: bigint, schemeName: string, sum: Hex, published: { trustee: Address; setMask: bigint; share: Hex }[], onChain: boolean) {
    const ee = this.deployment.encryptedElections;
    const problems: string[] = [];
    const registered = await this.read<boolean>(ee, EncryptedElectionAbi, "keySharesRegistered", [electionId]);
    if (!registered || !pqSupportsProofs(pqGetScheme(schemeName))) return { checked: null as boolean | null, problems };
    if (onChain) return { checked: true as boolean | null, problems };
    if (!pqStarkReady()) return { checked: false as boolean | null, problems };
    const { keccak256 } = await import("viem");
    const [proofLogs, trustees, k] = await Promise.all([
      this.encryptedLogs("PartialDecryptionProof", electionId),
      this.read<Address[]>(ee, EncryptedElectionAbi, "trusteesOf", [electionId]),
      this.read<bigint>(ee, EncryptedElectionAbi, "thresholdOf", [electionId]),
    ]);
    const allDecrypt = Number(k) === trustees.length;
    const proofOf = new Map(proofLogs.map((l) => [`${(l.args.trustee as string).toLowerCase()}:${BigInt(l.args.setMask)}:${l.args.shareHash}`, l.args]));
    for (const p of published) {
      const who = `${p.trustee}${p.setMask ? ` for set ${p.setMask}` : ""}`;
      const log = proofOf.get(`${p.trustee.toLowerCase()}:${p.setMask}:${keccak256(p.share)}`);
      if (!log) {
        problems.push(`the partial decryption of ${who} has no proof`);
        continue;
      }
      const keyId = allDecrypt ? BigInt(trustees.findIndex((t) => t.toLowerCase() === p.trustee.toLowerCase())) : p.setMask;
      const registeredHash = await this.read<Hex>(ee, EncryptedElectionAbi, "keyShareHashOf", [electionId, keyId]);
      if (keccak256(log.keyShare as Hex) !== registeredHash) {
        problems.push(`the partial decryption of ${who} is proven against a key share that was not registered`);
        continue;
      }
      const why = pqVerifyPartialProof(schemeName, pqFromHex(log.keyShare as Hex), pqFromHex(sum), pqFromHex(p.share), pqFromHex(log.proof as Hex), electionId, p.trustee, Number(p.setMask));
      if (why !== null) problems.push(`the partial decryption of ${who} is not proven correct: ${why}`);
    }
    return { checked: true as boolean | null, problems };
  }

  castEncryptedBallotCalldata(electionId: bigint, ballot: Hex, proof: Hex = "0x"): Hex {
    return encodeFunctionData({ abi: EncryptedElectionAbi, functionName: "castBallot", args: [electionId, ballot, proof] });
  }

  // ---------------------------------------------------------------- chain contracts

  async gasExemption(account: Address) {
    const [exempt, gasPerBlock, gasPerEpoch, epochLength] = await this.read<[boolean, bigint, bigint, bigint]>(
      this.deployment.gasExemptionRegistry,
      GasExemptionRegistryAbi,
      "exemptionOf",
      [account],
    );
    return { account, exempt, gasPerBlock, gasPerEpoch, epochLength };
  }

  async validators() {
    return this.read<Address[]>(this.deployment.validatorRegistry, ValidatorRegistryAbi, "getValidators");
  }

  // ---------------------------------------------------------------- prepare-to-sign (nothing is signed here)

  /** EIP-712 ballot the voter signs; a relayer then submits it with castVoteBySig, so voting costs the voter nothing. */
  async ballotTypedData(proposalId: bigint, support: number, voter: Address, reason = "") {
    const [domain, nonce] = await Promise.all([this.domainOf(this.deployment.hierarchyVoting, HierarchyVotingAbi), this.read<bigint>(this.deployment.hierarchyVoting, HierarchyVotingAbi, "nonces", [voter])]);
    return {
      domain,
      primaryType: "Ballot" as const,
      types: {
        Ballot: [
          { name: "proposalId", type: "uint256" },
          { name: "support", type: "uint8" },
          { name: "voter", type: "address" },
          { name: "nonce", type: "uint256" },
          { name: "reason", type: "string" },
        ],
      },
      message: { proposalId, support, voter, nonce, reason },
    };
  }

  /** ERC-2771 forward request for any call (election vote, commit, reveal); a relayer submits it to the forwarder. */
  async forwardRequestTypedData(from: Address, to: Address, data: Hex, gas = 500_000n, deadlineSeconds = 3600) {
    const [domain, nonce, block] = await Promise.all([
      this.domainOf(this.deployment.forwarder, ERC2771ForwarderAbi),
      this.read<bigint>(this.deployment.forwarder, ERC2771ForwarderAbi, "nonces", [from]),
      this.publicClient.getBlock(),
    ]);
    const deadline = Number(block.timestamp) + deadlineSeconds;
    return {
      domain,
      primaryType: "ForwardRequest" as const,
      types: {
        ForwardRequest: [
          { name: "from", type: "address" },
          { name: "to", type: "address" },
          { name: "value", type: "uint256" },
          { name: "gas", type: "uint256" },
          { name: "nonce", type: "uint256" },
          { name: "deadline", type: "uint48" },
          { name: "data", type: "bytes" },
        ],
      },
      message: { from, to, value: 0n, gas, nonce, deadline, data },
    };
  }

  electionVoteCalldata(electionId: bigint, candidateIndex: number): Hex {
    return encodeFunctionData({ abi: MultiRoundElectionAbi, functionName: "vote", args: [electionId, BigInt(candidateIndex)] });
  }

  electionCommitCalldata(electionId: bigint, commitment: Hex): Hex {
    return encodeFunctionData({ abi: MultiRoundElectionAbi, functionName: "commit", args: [electionId, commitment] });
  }

  electionRevealCalldata(electionId: bigint, candidateIndex: number, salt: Hex): Hex {
    return encodeFunctionData({ abi: MultiRoundElectionAbi, functionName: "reveal", args: [electionId, BigInt(candidateIndex), salt] });
  }

  async commitmentOf(electionId: bigint, round: number, voter: Address, candidateIndex: number, salt: Hex) {
    return this.read<Hex>(this.deployment.elections, MultiRoundElectionAbi, "commitmentOf", [electionId, round, voter, BigInt(candidateIndex), salt]);
  }

  private async domainOf(address: Address, abi: readonly unknown[]) {
    const d = await this.read<readonly [Hex, string, string, bigint, Address, Hex, readonly bigint[]]>(address, abi, "eip712Domain");
    return { name: d[1], version: d[2], chainId: Number(d[3]), verifyingContract: d[4] };
  }
}

const kindLabels = new Map<string, string>(University.historyKinds.map((k) => [id(k).toLowerCase(), k]));

/** The readable name of a history kind, or the raw id when it is not one of the built-in kinds. */
export function historyKindLabel(kind: Hex): string {
  return kindLabels.get(kind.toLowerCase()) ?? kind;
}

export { hexToString };
