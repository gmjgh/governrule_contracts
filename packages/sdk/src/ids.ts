import { keccak256, toBytes, encodeAbiParameters, type Hex } from "viem";

/** keccak256 of a UTF-8 label, the convention used for unit, action, office and record ids. */
export function id(label: string): Hex {
  return keccak256(toBytes(label));
}

/** Content hash stored in RecordRegistry: keccak256 of the document's bytes. */
export function hashDocument(bytes: Uint8Array): Hex {
  return keccak256(bytes);
}

/** Unit id of the i-th division in the reference university model (UniversityModel.sol). */
export function divisionId(index: number): Hex {
  return keccak256(encodeAbiParameters([{ type: "string" }, { type: "uint256" }], ["unit.division", BigInt(index)]));
}

export const University = {
  units: {
    university: id("unit.university"),
    academicCouncil: id("unit.academic-council"),
    conference: id("unit.labour-collective-conference"),
    supervisoryBoard: id("unit.supervisory-board"),
    studentParliament: id("unit.student-parliament"),
  },
  groups: { academicStaff: 1, otherStaff: 2, student: 3, doctoral: 4, external: 5 },
  actions: {
    approveRegulation: id("action.approve-regulation"),
    approveBudget: id("action.approve-budget"),
    recallRector: id("action.recall-rector"),
    approveDirector: id("action.approve-director"),
  },
  offices: {
    rector: id("office.rector"),
    director: id("office.director"),
    councilChair: id("office.council-chair"),
    studentHead: id("office.student-parliament-head"),
  },
  identityProviders: {
    universitySso: id("identity.university-sso"),
    diia: id("identity.diia"),
    email: id("identity.email"),
    universityKey: id("identity.university-key"),
  },
  /** Kinds of entries in the on-chain HistoryIndex, written by the modules. */
  historyKinds: [
    "record.issued",
    "record.signed",
    "record.revoked",
    "mandate.appointed",
    "mandate.ended",
    "identity.bound",
    "identity.revoked",
    "proposal.created",
    "proposal.executed",
    "vote.cast",
    "election.created",
    "election.voted",
    "election.committed",
    "election.decided",
    "election.failed",
    "treasury.granted",
    "treasury.allowance",
  ],
  records: {
    regulation: id("record.regulation"),
    order: id("record.order"),
    minutes: id("record.minutes"),
    diploma: id("record.diploma"),
    electionResult: id("record.election-result"),
  },
} as const;
