import { createWalletClient, custom, http, type Address, type WalletClient } from "viem";
import { privateKeyToAccount } from "viem/accounts";

export interface Wallet {
  address: Address;
  client: WalletClient;
  kind: "browser" | "devnet";
}

declare global {
  interface Window {
    ethereum?: { request: (args: { method: string; params?: unknown[] }) => Promise<unknown> };
  }
}

export async function connectBrowserWallet(): Promise<Wallet> {
  if (!window.ethereum) throw new Error("No browser wallet found");
  const client = createWalletClient({ transport: custom(window.ethereum) });
  const [address] = await client.requestAddresses();
  return { address, client, kind: "browser" };
}

/** DEVNET ONLY: anvil's public development keys, offered only when the API reports chain 31337. */
export const DEVNET_ACCOUNTS = [
  { label: "Academic 1 (council)", key: "0x59c6995e998f97a5a0044966f0945389dc9e86dae88c7a8412f4603b6b78690d" },
  { label: "Academic 2 (council)", key: "0x5de4111afa1a4b94908f83103eb1f1706367c2e68ca870fc3fb9a804cdab365a" },
  { label: "Academic 3", key: "0x7c852118294e51e653712a81e05800f419141751be58f605c371e15141b007a6" },
  { label: "Staff 1", key: "0x47e179ec197488593b187f80a00eb0da91f1b9d0b13f8733639f19c30a34926a" },
  { label: "Student 1 (council)", key: "0x8b3a350cf5c34c9194ca85829a2df0ec3153be0318b5e2d3348e872092edffba" },
  { label: "Student 2", key: "0x92db14e403b83dfe3df233f83dfa3a0d7096f21ca9b0d6d6b8d88b2b4ec1564e" },
] as const;

export function devnetWallet(key: `0x${string}`, rpcUrl = "http://127.0.0.1:8545"): Wallet {
  const account = privateKeyToAccount(key);
  return { address: account.address, client: createWalletClient({ account, transport: http(rpcUrl) }), kind: "devnet" };
}

type TypedField = { name: string; type: string };
interface TypedData {
  domain: Record<string, unknown>;
  types: Record<string, TypedField[]>;
  primaryType: string;
  message: Record<string, unknown>;
}

/** Signs EIP-712 data returned by the API (numbers arrive as decimal strings and are converted back). */
export async function signTyped(wallet: Wallet, typed: TypedData): Promise<`0x${string}`> {
  const fields = typed.types[typed.primaryType];
  const message: Record<string, unknown> = {};
  for (const f of fields) {
    const v = typed.message[f.name];
    message[f.name] = /^u?int/.test(f.type) ? BigInt(v as string) : v;
  }
  const sign = wallet.client.signTypedData as (args: unknown) => Promise<`0x${string}`>;
  return sign({
    account: wallet.client.account ?? wallet.address,
    domain: typed.domain,
    types: typed.types,
    primaryType: typed.primaryType,
    message,
  });
}
