import { createHmac, randomBytes, createHash } from "node:crypto";
import { SignJWT, jwtVerify, EncryptJWT, jwtDecrypt, createRemoteJWKSet } from "jose";
import { createWalletClient, encodeAbiParameters, keccak256, http, type Address, type Hex } from "viem";
import { privateKeyToAccount } from "viem/accounts";
import { parseSiweMessage, validateSiweMessage } from "viem/siwe";
import { IdentityRegistryAbi, University, universitasChain, type UniversitasClient } from "@universitas/sdk";

/**
 * Sign-in without a user database. Two steps:
 *  1. The person proves an identity with a provider (university SSO via OpenID Connect, an email link, or Diia).
 *     The API answers with a short-lived signed "identity ticket".
 *  2. The person signs a Sign-In with Ethereum message with their wallet. The API checks both and records on chain
 *     that this account belongs to a verified identity, storing only a salted commitment (no personal data).
 * All state travels in signed or encrypted tokens. The only thing kept in memory is the list of tokens already used,
 * so that a ticket, an email link or a sign-in nonce works once (several API instances would need to share it).
 */

export type ProviderName = "university-sso" | "email" | "diia";

export interface AuthConfig {
  secret: string; // AUTH_SECRET, at least 32 characters
  publicUrl: string; // where this API is reachable, for redirects and SIWE domain checks
  webUrl: string; // where to send the person after sign-in
  verifierPrivateKey?: Hex; // holds IDENTITY_VERIFIER_ROLE
  oidc?: { issuer: string; clientId: string; clientSecret: string; scope?: string };
  email?: { allowedDomains: string[]; send: (to: string, link: string) => Promise<void> };
}

const PROVIDER_IDS: Record<ProviderName, Hex> = {
  "university-sso": University.identityProviders.universitySso,
  email: University.identityProviders.email,
  diia: University.identityProviders.diia,
};

/** Remembers single-use tokens until they expire. */
class SpentTokens {
  private readonly spent = new Map<string, number>(); // id -> expiry (ms)
  private nextSweep = 0;
  has(id: string) {
    return this.spent.has(id);
  }
  use(id: string, expiresAtMs: number) {
    const now = Date.now();
    if (now >= this.nextSweep) {
      // drop expired entries at most once a minute, not on every call
      for (const [k, exp] of this.spent) if (exp < now) this.spent.delete(k);
      this.nextSweep = now + 60_000;
    }
    if (this.spent.has(id)) throw new Error("this sign-in link or ticket was already used");
    this.spent.set(id, expiresAtMs);
  }
}

/** One person, one address: lower case, and a "+tag" in the local part is dropped. */
export function normaliseEmail(email: string) {
  const [local, domain] = email.trim().toLowerCase().split("@");
  if (!local || !domain) throw new Error("not an email address");
  return `${local.split("+")[0]}@${domain}`;
}

export class Auth {
  private readonly key: Uint8Array;
  private readonly spent = new SpentTokens();
  private discovery?: { authorization_endpoint: string; token_endpoint: string; jwks_uri: string; issuer: string };

  constructor(private readonly config: AuthConfig, private readonly client: UniversitasClient, private readonly rpcUrl: string) {
    if (config.secret.length < 32) throw new Error("AUTH_SECRET must be at least 32 characters");
    this.key = createHash("sha256").update(config.secret).digest();
  }

  // ---------------------------------------------------------------- tickets and nonces

  async issueTicket(provider: ProviderName, subject: string) {
    return new SignJWT({ provider, subject }).setProtectedHeader({ alg: "HS256" }).setJti(randomBytes(16).toString("hex")).setIssuedAt().setExpirationTime("15m").setAudience("identity-ticket").sign(this.key);
  }

  async readTicket(ticket: string, consume = false): Promise<{ provider: ProviderName; subject: string }> {
    const { payload } = await jwtVerify(ticket, this.key, { audience: "identity-ticket" });
    if (consume) this.spent.use(`ticket:${payload.jti}`, (payload.exp ?? 0) * 1000);
    return { provider: payload.provider as ProviderName, subject: payload.subject as string };
  }

  /** Stateless nonce for Sign-In with Ethereum: random part plus a MAC, valid for 10 minutes. */
  nonce(): string {
    const body = `${randomBytes(8).toString("hex")}${Math.floor(Date.now() / 1000).toString(16)}`;
    return body + this.mac(body).slice(0, 16);
  }

  private checkNonce(nonce: string) {
    const body = nonce.slice(0, -16);
    if (this.mac(body).slice(0, 16) !== nonce.slice(-16)) throw new Error("bad nonce");
    const issued = parseInt(body.slice(16), 16);
    if (Date.now() / 1000 - issued > 600) throw new Error("nonce expired");
    if (this.spent.has(`nonce:${nonce}`)) throw new Error("this sign-in link or ticket was already used");
    return () => this.spent.use(`nonce:${nonce}`, (issued + 600) * 1000);
  }

  private mac(value: string) {
    return createHmac("sha256", this.key).update(value).digest("hex");
  }

  // ---------------------------------------------------------------- university SSO (OpenID Connect)

  private async oidcMeta() {
    if (!this.config.oidc) throw new Error("university SSO is not configured (OIDC_ISSUER, OIDC_CLIENT_ID, OIDC_CLIENT_SECRET)");
    if (!this.discovery) {
      const res = await fetch(`${this.config.oidc.issuer.replace(/\/$/, "")}/.well-known/openid-configuration`);
      this.discovery = (await res.json()) as typeof this.discovery;
    }
    return { oidc: this.config.oidc, meta: this.discovery! };
  }

  /**
   * Authorisation URL with PKCE. The verifier and nonce travel encrypted in `state`, together with the hash of a
   * random browser value that the caller sets as a cookie: the callback accepts the state only from that browser,
   * which stops someone from signing a victim in to the attacker's own identity (login CSRF).
   */
  async oidcStart() {
    const { oidc, meta } = await this.oidcMeta();
    const verifier = randomBytes(32).toString("base64url");
    const nonce = randomBytes(16).toString("base64url");
    const browser = randomBytes(24).toString("base64url");
    const state = await new EncryptJWT({ verifier, nonce, browser: this.mac(`browser|${browser}`) }).setProtectedHeader({ alg: "dir", enc: "A256GCM" }).setJti(randomBytes(12).toString("hex")).setExpirationTime("10m").encrypt(this.key);
    const url = new URL(meta.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: "code",
      client_id: oidc.clientId,
      redirect_uri: `${this.config.publicUrl}/auth/oidc/callback`,
      scope: oidc.scope ?? "openid email profile",
      state,
      nonce,
      code_challenge: createHash("sha256").update(verifier).digest("base64url"),
      code_challenge_method: "S256",
    }).toString();
    return { url: url.toString(), browser };
  }

  async oidcCallback(code: string, state: string, browser: string | undefined) {
    const { oidc, meta } = await this.oidcMeta();
    const { payload: st } = await jwtDecrypt(state, this.key);
    if (!browser || st.browser !== this.mac(`browser|${browser}`)) throw new Error("sign-in was started in another browser");
    this.spent.use(`state:${st.jti}`, (st.exp ?? 0) * 1000);
    const res = await fetch(meta.token_endpoint, {
      method: "POST",
      headers: { "content-type": "application/x-www-form-urlencoded" },
      body: new URLSearchParams({
        grant_type: "authorization_code",
        code,
        redirect_uri: `${this.config.publicUrl}/auth/oidc/callback`,
        client_id: oidc.clientId,
        client_secret: oidc.clientSecret,
        code_verifier: st.verifier as string,
      }),
    });
    const tokens = (await res.json()) as { id_token?: string; error?: string };
    if (!tokens.id_token) throw new Error(`token exchange failed: ${tokens.error ?? res.status}`);
    const { payload } = await jwtVerify(tokens.id_token, createRemoteJWKSet(new URL(meta.jwks_uri)), { issuer: meta.issuer, audience: oidc.clientId });
    if (payload.nonce !== st.nonce) throw new Error("nonce mismatch");
    return this.issueTicket("university-sso", `${meta.issuer}|${payload.sub}`);
  }

  // ---------------------------------------------------------------- email link (no passwords stored)

  async emailStart(email: string) {
    if (!this.config.email) throw new Error("email sign-in is not configured (SMTP_URL, EMAIL_DOMAINS)");
    const normal = normaliseEmail(email);
    const domain = normal.split("@")[1];
    if (!this.config.email.allowedDomains.includes(domain)) throw new Error("this email domain is not allowed");
    const token = await new SignJWT({ email: normal }).setProtectedHeader({ alg: "HS256" }).setJti(randomBytes(16).toString("hex")).setExpirationTime("15m").setAudience("email-link").sign(this.key);
    // the link goes to the normalised address, so clicking it proves control of the mailbox the identity is for
    await this.config.email.send(normal, `${this.config.webUrl}/?email_token=${token}`);
  }

  async emailVerify(token: string) {
    const { payload } = await jwtVerify(token, this.key, { audience: "email-link" });
    this.spent.use(`email:${payload.jti}`, (payload.exp ?? 0) * 1000);
    return this.issueTicket("email", normaliseEmail(payload.email as string));
  }

  // ---------------------------------------------------------------- Diia

  async diiaStart(): Promise<string> {
    throw new Error(
      "Diia sign-in needs the university to be registered as a Diia partner; once it has credentials, add the Diia adapter here.",
    );
  }

  // ---------------------------------------------------------------- binding

  /** Salt derived from the server secret, so the same identity always gets the same commitment. */
  commitment(provider: ProviderName, subject: string): Hex {
    const providerId = PROVIDER_IDS[provider];
    const salt = `0x${this.mac(`${provider}|${subject}`)}` as Hex;
    return keccak256(encodeAbiParameters([{ type: "bytes32" }, { type: "bytes32" }, { type: "string" }], [salt, providerId, subject]));
  }

  async bind(input: { ticket: string; message: string; signature: Hex }) {
    if (!this.config.verifierPrivateKey) throw new Error("identity verifier key not configured (VERIFIER_PRIVATE_KEY)");
    const siwe = parseSiweMessage(input.message);
    const host = new URL(this.config.publicUrl).host;
    if (!siwe.nonce || !siwe.address) throw new Error("malformed sign-in message");
    const useNonce = this.checkNonce(siwe.nonce);
    if (!validateSiweMessage({ message: siwe, domain: host, nonce: siwe.nonce })) throw new Error("sign-in message is not for this site or has expired");
    if (siwe.chainId !== this.client.deployment.chainId) throw new Error("wrong chain in sign-in message");
    const ok = await this.client.publicClient.verifySiweMessage({ message: input.message, signature: input.signature, domain: host });
    if (!ok) throw new Error("wallet signature does not match");
    // only now, with a valid wallet signature, use up the nonce and the ticket (a bad attempt must not burn them)
    useNonce();
    const { provider, subject } = await this.readTicket(input.ticket, true);

    const account = siwe.address as Address;
    const wallet = createWalletClient({
      account: privateKeyToAccount(this.config.verifierPrivateKey),
      chain: universitasChain(this.client.deployment.chainId, this.rpcUrl),
      transport: http(this.rpcUrl),
    });
    const hash = await wallet.writeContract({
      address: this.client.deployment.identity,
      abi: IdentityRegistryAbi,
      functionName: "bind",
      args: [account, PROVIDER_IDS[provider], this.commitment(provider, subject)],
    });
    await this.client.publicClient.waitForTransactionReceipt({ hash });
    const session = await new SignJWT({ account, provider }).setProtectedHeader({ alg: "HS256" }).setSubject(account).setExpirationTime("12h").setAudience("session").sign(this.key);
    return { account, provider, transactionHash: hash, session };
  }

  async readSession(token: string) {
    const { payload } = await jwtVerify(token, this.key, { audience: "session" });
    return { account: payload.sub as Address, provider: payload.provider as ProviderName };
  }
}
