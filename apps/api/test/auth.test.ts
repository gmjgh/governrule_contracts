// Sign-in flows on the devnet: an email link and a fake university OpenID Connect provider, then wallet binding.
import { createServer } from "node:http";
import { describe, expect, it } from "vitest";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { privateKeyToAccount } from "viem/accounts";
import { createSiweMessage } from "viem/siwe";
import { loadConfig } from "../src/config.js";
import { createApp } from "../src/app.js";
import { normaliseEmail } from "../src/auth.js";

const rpc = process.env.DEVNET_RPC;
const suite = rpc ? describe : describe.skip;
const ADMIN = "0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80"; // anvil key, devnet only

async function fakeOidc() {
  const { publicKey, privateKey } = await generateKeyPair("RS256");
  const jwk = { ...(await exportJWK(publicKey)), kid: "k1", alg: "RS256", use: "sig" };
  let issuer = "";
  let nonce = "";
  const server = createServer(async (req, res) => {
    const url = new URL(req.url!, issuer);
    res.setHeader("content-type", "application/json");
    if (url.pathname === "/.well-known/openid-configuration") {
      res.end(JSON.stringify({ issuer, authorization_endpoint: `${issuer}/authorize`, token_endpoint: `${issuer}/token`, jwks_uri: `${issuer}/jwks` }));
    } else if (url.pathname === "/jwks") {
      res.end(JSON.stringify({ keys: [jwk] }));
    } else if (url.pathname === "/token") {
      const idToken = await new SignJWT({ nonce, email: "teacher@university.example" })
        .setProtectedHeader({ alg: "RS256", kid: "k1" }).setIssuer(issuer).setAudience("universitas").setSubject("staff-42")
        .setIssuedAt().setExpirationTime("5m").sign(privateKey);
      res.end(JSON.stringify({ id_token: idToken, access_token: "x", token_type: "Bearer" }));
    } else res.writeHead(404).end("{}");
  });
  await new Promise<void>((r) => server.listen(0, r));
  issuer = `http://127.0.0.1:${(server.address() as { port: number }).port}`;
  return { server, issuer, setNonce: (n: string) => (nonce = n) };
}

suite("sign-in and identity binding", () => {
  it("email link, then wallet binding records a commitment on chain", async () => {
    const sent: string[] = [];
    const app = createApp(
      loadConfig({
        RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", AUTH_SECRET: "x".repeat(40),
        VERIFIER_PRIVATE_KEY: ADMIN, EMAIL_DOMAINS: "university.example", PUBLIC_URL: "http://localhost:8787",
      } as NodeJS.ProcessEnv),
      { sendEmail: async (_to, link) => void sent.push(link) },
    );
    const post = (path: string, body: unknown) => app.request(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });

    expect((await post("/auth/email/start", { email: "student@gmail.com" })).status).toBe(500);
    expect((await post("/auth/email/start", { email: "student@university.example" })).status).toBe(200);
    const token = new URL(sent[0]).searchParams.get("email_token")!;
    const { ticket } = (await (await post("/auth/email/verify", { token })).json()) as { ticket: string };
    // the email link works once
    expect((await post("/auth/email/verify", { token })).status).toBe(500);

    const wallet = privateKeyToAccount("0x2a871d0798f97d79848a013d4936a73bf4cc922c825d33c1cf7073dff6d409c6");
    const { nonce, chainId, domain } = (await (await app.request("/auth/nonce")).json()) as any;
    const message = createSiweMessage({ address: wallet.address, chainId, domain, nonce, uri: "http://localhost:8787", version: "1" });
    const signature = await wallet.signMessage({ message });
    const res = await post("/auth/bind", { ticket, message, signature });
    const body = (await res.json()) as any;
    expect(res.status).toBe(200);
    expect(body.session).toBeTruthy();

    const status = (await (await app.request(`/accounts/${wallet.address}/identity`)).json()) as any;
    expect(status.verified).toBe(true);
    expect(status.bindings[0].provider).toBe("email");

    // A replayed ticket with someone else's signature fails.
    const other = privateKeyToAccount("0xdbda1821b80551c9d65939329250298aa3472ba22feea921c0cf5d620ea67b97");
    const bad = await post("/auth/bind", { ticket, message, signature: await other.signMessage({ message }) });
    expect(bad.status).toBe(500);
    // and the ticket itself is used up, even with a fresh, valid signature
    const again = await (await app.request("/auth/nonce")).json() as any;
    const m2 = createSiweMessage({ address: wallet.address, chainId, domain, nonce: again.nonce, uri: "http://localhost:8787", version: "1" });
    expect((await post("/auth/bind", { ticket, message: m2, signature: await wallet.signMessage({ message: m2 }) })).status).toBe(500);
  });

  it("normalises email addresses so plus-addressing gives no second identity", () => {
    expect(normaliseEmail("Student+Two@University.Example")).toBe("student@university.example");
  });

  it("university SSO through OpenID Connect with PKCE", async () => {
    const idp = await fakeOidc();
    const app = createApp(
      loadConfig({
        RPC_URL: rpc, DEPLOYMENT_FILE: "../../deployments/31337.json", AUTH_SECRET: "y".repeat(40),
        OIDC_ISSUER: idp.issuer, OIDC_CLIENT_ID: "universitas", OIDC_CLIENT_SECRET: "s",
      } as NodeJS.ProcessEnv),
    );
    const start = await app.request("/auth/oidc/start");
    const authorize = new URL(start.headers.get("location")!);
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    idp.setNonce(authorize.searchParams.get("nonce")!);
    const callback = `/auth/oidc/callback?code=abc&state=${encodeURIComponent(authorize.searchParams.get("state")!)}`;
    // without the cookie set by /auth/oidc/start (another browser) the state is refused
    expect((await app.request(callback)).status).toBe(500);
    const cookie = start.headers.get("set-cookie")!.split(";")[0];
    const cb = await app.request(callback, { headers: { cookie } });
    expect(cb.status).toBe(302);
    expect(cb.headers.get("location")).toContain("#ticket=");
    idp.server.close();
  });
});
