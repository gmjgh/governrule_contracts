import { z } from "zod";
import { getAddress, type Address } from "viem";

const address = z.string().regex(/^0x[0-9a-fA-F]{40}$/).transform((a) => getAddress(a) as Address);

/** Addresses written by script/DeployUniversity.s.sol to deployments/<chainId>.json. */
export const DeploymentSchema = z.object({
  chainId: z.coerce.number(),
  deployedAtBlock: z.coerce.number().default(0),
  moduleRegistry: address,
  forwarder: address,
  orgStructure: address,
  hierarchyVoting: address,
  votingRules: address,
  elections: address,
  records: address,
  mandates: address,
  identity: address,
  history: address,
  treasury: address,
  cryptoSchemes: address,
  encryptedElections: address,
  /** Absent in deployments made before complaints about dealers existed. */
  trusteeComplaints: address.optional(),
  /** Absent in deployments made before anonymous (hidden-weight) elections existed. */
  anonymousBallots: address.optional(),
  gasExemptionRegistry: address,
  validatorRegistry: address,
});

export type Deployment = z.infer<typeof DeploymentSchema>;

export function parseDeployment(json: unknown): Deployment {
  return DeploymentSchema.parse(json);
}
