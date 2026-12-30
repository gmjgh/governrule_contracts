import { createWalletClient, http, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { HierarchyVotingAbi, ERC2771ForwarderAbi, AnonymousBallotsAbi, universitasChain, type UniversitasClient } from "@universitas/sdk";

export interface ForwardRequest {
  from: Address;
  to: Address;
  value: string | bigint;
  gas: string | bigint;
  deadline: number | string;
  data: Hex;
}

/**
 * Submits transactions that people signed in their own wallets, so they pay no gas.
 * Every request is simulated first: the relayer only sends what the contracts would accept,
 * which keeps its gas-exempt quota from being wasted on invalid requests.
 */
export class Relayer {
  private readonly wallet;

  /** @param free send with a zero gas price: on Universitas, only for a gas-exempt relayer within its quota */
  constructor(private readonly client: UniversitasClient, privateKey: Hex, rpcUrl: string, private readonly free = false) {
    this.wallet = createWalletClient({
      account: privateKeyToAccount(privateKey),
      chain: universitasChain(client.deployment.chainId, rpcUrl),
      transport: http(rpcUrl),
    });
  }

  get address(): Address {
    return this.wallet.account.address;
  }

  async relayBallot(input: { proposalId: bigint; support: number; voter: Address; reason: string; signature: Hex }) {
    const { request } = await this.client.publicClient.simulateContract({
      account: this.wallet.account,
      address: this.client.deployment.hierarchyVoting,
      abi: HierarchyVotingAbi,
      functionName: "castVoteBySig",
      args: [input.proposalId, input.support, input.voter, input.reason, input.signature],
    });
    return this.send(request);
  }

  /**
   * Submits an anonymous ballot (spec section 19). Nobody signs it: the proof shows that a registered voter made it,
   * so the relayer is the sender and the chain sees no voter at all.
   */
  async relayAnonymousBallot(input: { electionId: bigint; ballot: Hex; nullifier: Hex; proof: Hex }) {
    const to = this.client.deployment.anonymousBallots;
    if (!to) throw new Error("this deployment has no AnonymousBallots contract");
    const { request } = await this.client.publicClient.simulateContract({
      account: this.wallet.account,
      address: to,
      abi: AnonymousBallotsAbi,
      functionName: "castAnonymousBallot",
      args: [input.electionId, input.ballot, input.nullifier, input.proof],
    });
    return this.send(request);
  }

  /** True when the forwarder would accept this signed request (signature, nonce and deadline). */
  async isValidForward(req: ForwardRequest, signature: Hex) {
    return this.client.publicClient.readContract({
      address: this.client.deployment.forwarder,
      abi: ERC2771ForwarderAbi,
      functionName: "verify",
      args: [{ from: req.from, to: req.to, value: BigInt(req.value), gas: BigInt(req.gas), deadline: Number(req.deadline), data: req.data, signature }],
    });
  }

  async relayForward(req: ForwardRequest, signature: Hex) {
    const args = [
      {
        from: req.from,
        to: req.to,
        value: BigInt(req.value),
        gas: BigInt(req.gas),
        deadline: Number(req.deadline),
        data: req.data,
        signature,
      },
    ] as const;
    const valid = await this.client.publicClient.readContract({
      address: this.client.deployment.forwarder,
      abi: ERC2771ForwarderAbi,
      functionName: "verify",
      args,
    });
    if (!valid) throw new Error("Invalid or expired forward request");
    const { request } = await this.client.publicClient.simulateContract({
      account: this.wallet.account,
      address: this.client.deployment.forwarder,
      abi: ERC2771ForwarderAbi,
      functionName: "execute",
      args,
    });
    return this.send(request);
  }

  private async send(request: unknown) {
    const fees = this.free ? { maxFeePerGas: 0n, maxPriorityFeePerGas: 0n } : {};
    const hash = await this.wallet.writeContract({ ...(request as object), ...fees } as never);
    const receipt = await this.client.publicClient.waitForTransactionReceipt({ hash });
    return { transactionHash: hash, blockNumber: receipt.blockNumber, status: receipt.status };
  }
}
