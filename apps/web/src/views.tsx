import type React from "react";
import { useEffect, useState } from "react";
import { keccak256, encodeAbiParameters, toHex, formatEther } from "viem";
import { api, post, BASE } from "./api";
import { t, kindName, historyKinds, type Lang } from "./i18n";
import { signTyped, type Wallet } from "./wallet";
import { castBallot, castProvenBallot, getScheme, hex as toHexBytes, fromHex, initStark, supportsProofs } from "@universitas/pqballot";
import starkUrl from "@universitas/pqballot/wasm/pqballot-stark.wasm?url";
import { AnonymousElection } from "./anonymous";

let starkLoading: Promise<void> | null = null;

const short = (a?: string) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : "");
const pct = (part: string | number, whole: string | number) =>
  BigInt(whole) === 0n ? "0%" : `${(Number((BigInt(part) * 10000n) / BigInt(whole)) / 100).toFixed(2)}%`;
const date = (s: string | number) => new Date(Number(s) * 1000).toLocaleString();

function useLoad<T>(path: string, deps: unknown[] = []) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const reload = () => api<T>(path).then(setData).catch((e) => setError(String(e.message ?? e)));
  useEffect(() => {
    reload();
  }, deps);
  return { data, error, reload };
}

export function Organisation({ lang }: { lang: Lang }) {
  const { data, error } = useLoad<{ items: any[] }>("/units?limit=100");
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p>…</p>;
  const byParent = new Map<string, any[]>();
  for (const u of data.items) byParent.set(u.parent, [...(byParent.get(u.parent) ?? []), u]);
  const root = "0x" + "0".repeat(64);
  const render = (parent: string, depth: number): React.ReactElement[] =>
    (byParent.get(parent) ?? []).flatMap((u) => [
      <li key={u.id} style={{ marginLeft: depth * 18 }}>
        <strong>{u.name}</strong> <span className="muted">{u.kindName} · {u.memberCount} {t(lang, "members")}</span>
      </li>,
      ...render(u.id, depth + 1),
    ]);
  return <ul className="tree">{render(root, 0)}</ul>;
}

export function Proposals({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const { data, error, reload } = useLoad<{ items: any[] }>("/proposals");
  const [status, setStatus] = useState<string>("");
  async function vote(id: string, support: number) {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    try {
      setStatus("…");
      const typed = await api(`/typed-data/ballot?proposalId=${id}&support=${support}&voter=${wallet.address}`);
      const signature = await signTyped(wallet, typed);
      const tx = await post("/relay/ballot", { proposalId: id, support, voter: wallet.address, reason: "", signature });
      setStatus(`✓ ${short(tx.transactionHash)}`);
      reload();
    } catch (e: any) {
      setStatus(e.message);
    }
  }
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p>…</p>;
  return (
    <div>
      <p className="muted">{t(lang, "signHint")}</p>
      {status && <p className="status">{status}</p>}
      {data.items.map((p) => (
        <div className="card" key={p.id}>
          <h3>#{p.id} {p.description}</h3>
          <p className="muted">
            {t(lang, "state")}: {p.state} · {date(p.voteStart)} – {date(p.voteEnd)}
          </p>
          <p>
            {t(lang, "voteFor")}: {p.forVotes} · {t(lang, "voteAgainst")}: {p.againstVotes} · {t(lang, "abstain")}: {p.abstainVotes} · quorum {p.quorumVotes}
          </p>
          {p.state === "Active" && (
            <div className="row">
              <button onClick={() => vote(p.id, 1)}>{t(lang, "voteFor")}</button>
              <button onClick={() => vote(p.id, 0)}>{t(lang, "voteAgainst")}</button>
              <button onClick={() => vote(p.id, 2)}>{t(lang, "abstain")}</button>
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export function Elections({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const { data, error, reload } = useLoad<{ items: any[] }>("/elections");
  const [status, setStatus] = useState("");
  async function relay(path: string) {
    const typed = await api(path);
    const signature = await signTyped(wallet!, typed);
    return post("/relay/forward", { request: typed.message, signature });
  }
  // Secret ballot (commit-reveal): the choice and salt stay in this browser until the reveal window.
  async function commit(e: any, candidateIndex: number) {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    try {
      setStatus("…");
      const salt = toHex(crypto.getRandomValues(new Uint8Array(32)));
      const commitment = keccak256(
        encodeAbiParameters(
          [{ type: "uint256" }, { type: "uint8" }, { type: "address" }, { type: "uint256" }, { type: "bytes32" }],
          [BigInt(e.id), e.round, wallet.address, BigInt(candidateIndex), salt],
        ),
      );
      localStorage.setItem(`ballot:${e.id}:${e.round}:${wallet.address}`, JSON.stringify({ candidateIndex, salt }));
      const tx = await relay(`/typed-data/election-commit?electionId=${e.id}&commitment=${commitment}&voter=${wallet.address}`);
      setStatus(`✓ ${t(lang, "committed")} ${short(tx.transactionHash)}`);
      reload();
    } catch (err: any) {
      setStatus(err.message);
    }
  }
  async function reveal(e: any) {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    const saved = localStorage.getItem(`ballot:${e.id}:${e.round}:${wallet.address}`);
    if (!saved) return setStatus(t(lang, "noSavedBallot"));
    try {
      const { candidateIndex, salt } = JSON.parse(saved);
      const tx = await relay(`/typed-data/election-reveal?electionId=${e.id}&candidateIndex=${candidateIndex}&salt=${salt}&voter=${wallet.address}`);
      setStatus(`✓ ${t(lang, "revealed")} ${short(tx.transactionHash)}`);
      reload();
    } catch (err: any) {
      setStatus(err.message);
    }
  }
  async function vote(electionId: string, candidateIndex: number) {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    try {
      setStatus("…");
      const typed = await api(`/typed-data/election-vote?electionId=${electionId}&candidateIndex=${candidateIndex}&voter=${wallet.address}`);
      const signature = await signTyped(wallet, typed);
      const tx = await post("/relay/forward", { request: typed.message, signature });
      setStatus(`✓ ${short(tx.transactionHash)}`);
      reload();
    } catch (e: any) {
      setStatus(e.message);
    }
  }
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p>…</p>;
  return (
    <div>
      {status && <p className="status">{status}</p>}
      {data.items.map((e) => e.anonymous ? (
        <AnonymousElection key={e.id} e={e} lang={lang} wallet={wallet} onChange={reload} />
      ) : (
        <div className="card" key={e.id}>
          <h3>{e.title}</h3>
          <p className="muted">
            {e.status} · {t(lang, "round")} {e.round} · {t(lang, "turnout")} {pct(e.turnoutWeight, e.eligibleWeight)}
            {e.status === "Decided" && ` · ${t(lang, "winner")} ${short(e.winner)}`}
          </p>
          {Number(e.config.mode) === 1 && <p className="muted">{t(lang, "secretBallot")}</p>}
          {e.candidates.map((c: any) => (
            <div className="row" key={c.index}>
              <span className="grow">{short(c.address)} · {pct(c.votes, e.eligibleWeight)}</span>
              {e.status === "Active" && (Number(e.config.mode) === 1
                ? <button onClick={() => commit(e, c.index)}>{t(lang, "voteCandidate")}</button>
                : <button onClick={() => vote(e.id, c.index)}>{t(lang, "voteCandidate")}</button>)}
            </div>
          ))}
          {e.status === "Active" && Number(e.config.mode) === 1 && (
            <button onClick={() => reveal(e)}>{t(lang, "reveal")}</button>
          )}
        </div>
      ))}
    </div>
  );
}

export function EncryptedElections({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const { data, error, reload } = useLoad<{ items: any[] }>("/encrypted-elections");
  const [status, setStatus] = useState("");
  const [checks, setChecks] = useState<Record<string, any>>({});
  async function vote(e: any, choice: number) {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    try {
      setStatus(t(lang, "encrypting"));
      const key = await api(`/encrypted-elections/${e.id}/public-key`).catch(() => null);
      if (!key) return setStatus(t(lang, "noKeyYet"));
      await new Promise((r) => setTimeout(r, 30)); // let the status message paint before the heavy work
      const scheme = getScheme(e.scheme.name);
      let ballot: string;
      let proof = "0x";
      if (supportsProofs(scheme)) {
        // the proof module (about 1 MB) loads on first use; the proof shows the ballot is valid without revealing it
        starkLoading ??= initStark(fetch(starkUrl));
        await starkLoading;
        const proven = castProvenBallot(scheme.id, fromHex(key.publicKey), choice, BigInt(e.id), wallet.address);
        ballot = toHexBytes(proven.ballot);
        proof = toHexBytes(proven.proof);
      } else {
        ballot = toHexBytes(castBallot(scheme, fromHex(key.publicKey), e.candidates.length, choice));
      }
      const typed = await post("/typed-data/encrypted-ballot", { electionId: e.id, voter: wallet.address, ballot, proof });
      const signature = await signTyped(wallet, typed);
      const tx = await post("/relay/forward", { request: typed.message, signature });
      setStatus(`✓ ${t(lang, "ballotSent")} ${short(tx.transactionHash)}`);
      reload();
    } catch (err: any) {
      setStatus(err.message);
    }
  }
  async function check(id: string) {
    try {
      setChecks({ ...checks, [id]: await api(`/encrypted-elections/${id}/verify`) });
    } catch (err: any) {
      setStatus(err.message);
    }
  }
  if (error) return <p className="error">{error}</p>;
  if (!data || data.items.length === 0) return null;
  return (
    <div>
      <h2>{t(lang, "encrypted")}</h2>
      <p className="muted">{t(lang, "encryptedHint")}</p>
      {status && <p className="status">{status}</p>}
      {data.items.map((e) => (
        <div className="card" key={e.id}>
          <h3>{e.title}</h3>
          <p className="muted">
            {t(lang, "phase")}: {e.phase} · {t(lang, "turnout")}: {pct(e.castWeight, e.eligibleWeight)} · {e.voterCount} {t(lang, "ballotsCast")} · {t(lang, "scheme")}: {e.scheme.name} ({e.scheme.status})
          </p>
          {e.candidates.map((c: string, i: number) => (
            <div className="row" key={c}>
              <span className="grow">
                {short(c)}
                {e.totals.length > 0 && ` · ${pct(e.totals[i], e.castPoints)}`}
                {e.winner === c && ` · ${t(lang, "winner")}`}
              </span>
              {e.phase === "Voting" && <button onClick={() => vote(e, i)}>{t(lang, "voteCandidate")}</button>}
            </div>
          ))}
          {e.partialsPublished === (e.trusteeSets ?? e.trustees.length) && (
            <div className="row">
              <button onClick={() => check(e.id)}>{t(lang, "verifyResult")}</button>
              {checks[e.id] && <span>{checks[e.id].checksPassed && checks[e.id].matchesRecorded !== false ? t(lang, "resultMatches") : t(lang, "resultDiffers")}</span>}
            </div>
          )}
        </div>
      ))}
    </div>
  );
}

export function Verify({ lang }: { lang: Lang }) {
  const [result, setResult] = useState<any[] | null>(null);
  const [hash, setHash] = useState("");
  async function onFile(file: File) {
    const h = keccak256(new Uint8Array(await file.arrayBuffer()));
    setHash(h);
    setResult(await api(`/verify/${h}`));
  }
  return (
    <div>
      <p>{t(lang, "chooseFile")}</p>
      <input type="file" onChange={(e) => e.target.files?.[0] && onFile(e.target.files[0])} />
      {hash && <p className="mono">{hash}</p>}
      {result && result.length === 0 && <p>{t(lang, "notRegistered")}</p>}
      {result?.map((r) => (
        <div className="card" key={r.record.id}>
          <h3>✓ {t(lang, "registered")} #{r.record.id} {r.record.revoked && "(revoked)"}</h3>
          <p className="muted">{date(r.record.issuedAt)} · issuer {short(r.record.issuer)} · block {r.proof?.blockNumber}</p>
          <p className="mono">tx {r.proof?.transactionHash}</p>
        </div>
      ))}
    </div>
  );
}

export function Chat({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const [messages, setMessages] = useState<{ role: "user" | "assistant"; content: string }[]>([]);
  const [actions, setActions] = useState<any[]>([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  async function send() {
    if (!input.trim()) return;
    const next = [...messages, { role: "user" as const, content: input }];
    setMessages(next);
    setInput("");
    setBusy(true);
    try {
      const res = await post("/chat", { messages: next, account: wallet?.address });
      setMessages([...next, { role: "assistant", content: res.reply }]);
      setActions(res.actions);
    } catch (e: any) {
      setMessages([...next, { role: "assistant", content: `⚠ ${e.message}` }]);
    } finally {
      setBusy(false);
    }
  }
  async function approve(action: any) {
    if (!wallet) return;
    const req = action.request;
    const signature = await signTyped(wallet, req.typedData);
    const body =
      req.submit.endpoint === "/relay/ballot"
        ? { ...req.typedData.message, support: Number(req.typedData.message.support), signature }
        : { request: req.typedData.message, signature };
    const tx = await post(req.submit.endpoint, body);
    setActions(actions.filter((a) => a !== action));
    setMessages((m) => [...m, { role: "assistant", content: `✓ ${action.summary}: ${short(tx.transactionHash)}` }]);
  }
  return (
    <div className="chat">
      {messages.map((m, i) => (
        <div key={i} className={`bubble ${m.role}`}>{m.content}</div>
      ))}
      {actions.map((a, i) => (
        <div key={i} className="card confirm">
          <strong>{a.summary}</strong>
          <pre>{JSON.stringify(a.request.typedData.message, null, 2)}</pre>
          <button disabled={!wallet} onClick={() => approve(a)}>{wallet ? t(lang, "approve") : t(lang, "needsWallet")}</button>
        </div>
      ))}
      <div className="row">
        <input className="grow" value={input} placeholder={t(lang, "ask")} onChange={(e) => setInput(e.target.value)} onKeyDown={(e) => e.key === "Enter" && send()} />
        <button disabled={busy} onClick={send}>{t(lang, "send")}</button>
      </div>
    </div>
  );
}

export function SignIn({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const [email, setEmail] = useState("");
  const [ticket, setTicket] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  const [identity, setIdentity] = useState<any>(null);
  useEffect(() => {
    const hash = new URLSearchParams(window.location.hash.slice(1));
    const query = new URLSearchParams(window.location.search);
    if (hash.get("ticket")) setTicket(hash.get("ticket"));
    const emailToken = query.get("email_token");
    if (emailToken) post("/auth/email/verify", { token: emailToken }).then((r) => setTicket(r.ticket)).catch((e) => setStatus(e.message));
  }, []);
  useEffect(() => {
    if (wallet) api(`/accounts/${wallet.address}/identity`).then(setIdentity).catch(() => setIdentity(null));
  }, [wallet, status]);
  async function bind() {
    if (!wallet || !ticket) return;
    try {
      const { nonce, chainId, domain } = await api("/auth/nonce");
      const { createSiweMessage } = await import("viem/siwe");
      const base = (import.meta.env.VITE_API_URL as string | undefined) ?? "http://localhost:8787";
      const message = createSiweMessage({ address: wallet.address, chainId, domain, nonce, uri: base, version: "1" });
      const signature = await wallet.client.signMessage({ account: wallet.client.account ?? wallet.address, message });
      const res = await post("/auth/bind", { ticket, message, signature });
      setStatus(`✓ ${res.provider}`);
      setTicket(null);
    } catch (e: any) {
      setStatus(e.message);
    }
  }
  const base = (import.meta.env.VITE_API_URL as string | undefined) ?? "http://localhost:8787";
  return (
    <div>
      {identity && (
        <p className="status">
          {identity.verified ? "✓ " + t(lang, "verified") : t(lang, "notVerified")} {identity.bindings.map((b: any) => b.provider).join(", ")}
        </p>
      )}
      <div className="card">
        <h3>1. {t(lang, "proveIdentity")}</h3>
        <div className="row">
          <a href={`${base}/auth/oidc/start`}><button>{t(lang, "universitySso")}</button></a>
          <a href={`${base}/auth/diia/start`}><button>Дія</button></a>
        </div>
        <div className="row">
          <input className="grow" type="email" value={email} placeholder="name@university" onChange={(e) => setEmail(e.target.value)} />
          <button onClick={() => post("/auth/email/start", { email }).then(() => setStatus(t(lang, "checkEmail"))).catch((e) => setStatus(e.message))}>
            {t(lang, "emailLink")}
          </button>
        </div>
      </div>
      <div className="card">
        <h3>2. {t(lang, "linkWallet")}</h3>
        <button disabled={!wallet || !ticket} onClick={bind}>{t(lang, "linkWallet")}</button>
        {!ticket && <p className="muted">{t(lang, "needTicket")}</p>}
      </div>
      {status && <p className="status">{status}</p>}
    </div>
  );
}

const ucr = (wei: string | number | bigint) => `${Number(formatEther(BigInt(wei))).toLocaleString(undefined, { maximumFractionDigits: 2 })} uCR`;

export function History({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const [by, setBy] = useState<"account" | "unit" | "kind">("account");
  const [value, setValue] = useState(wallet?.address ?? "");
  const [entries, setEntries] = useState<any[] | null>(null);
  const [total, setTotal] = useState(0);
  const [error, setError] = useState("");
  const units = useLoad<{ items: any[] }>("/units?limit=100");
  useEffect(() => {
    if (wallet && by === "account" && !value) setValue(wallet.address);
  }, [wallet]);
  const unitName = (id: string) => units.data?.items.find((u) => u.id === id)?.name;
  async function load(offset = 0) {
    if (!value) return;
    try {
      setError("");
      const r = await api(`/history/${by}/${encodeURIComponent(value)}?offset=${offset}&limit=20`);
      setTotal(Number(r.total));
      setEntries(offset === 0 ? r.entries : [...(entries ?? []), ...r.entries]);
    } catch (e: any) {
      setError(e.message);
    }
  }
  return (
    <div>
      <p className="muted">{t(lang, "historyHint")}</p>
      <div className="row">
        <span>{t(lang, "historyBy")}</span>
        <select
          value={by}
          onChange={(e) => {
            const next = e.target.value as typeof by;
            setBy(next);
            setEntries(null);
            setValue(next === "account" ? (wallet?.address ?? "") : next === "kind" ? "record.issued" : (units.data?.items[0]?.id ?? ""));
          }}
        >
          <option value="account">{t(lang, "byAccount")}</option>
          <option value="unit">{t(lang, "byUnit")}</option>
          <option value="kind">{t(lang, "byKind")}</option>
        </select>
        {by === "account" && <input className="grow mono" value={value} placeholder="0x…" onChange={(e) => setValue(e.target.value.trim())} />}
        {by === "unit" && (
          <select className="grow" value={value} onChange={(e) => setValue(e.target.value)}>
            {units.data?.items.map((u) => (
              <option key={u.id} value={u.id}>{u.name}</option>
            ))}
          </select>
        )}
        {by === "kind" && (
          <select className="grow" value={value} onChange={(e) => setValue(e.target.value)}>
            {Object.keys(historyKinds).map((k) => (
              <option key={k} value={k}>{kindName(lang, k)}</option>
            ))}
          </select>
        )}
        <button onClick={() => load(0)}>{t(lang, "show")}</button>
      </div>
      {error && <p className="error">{error}</p>}
      {entries && entries.length === 0 && <p className="muted">{t(lang, "noHistory")}</p>}
      {entries && entries.length > 0 && (
        <table className="table">
          <tbody>
            {entries.map((e) => (
              <tr key={e.id}>
                <td>{date(e.timestamp)}</td>
                <td><strong>{kindName(lang, e.kind)}</strong></td>
                <td className="mono">#{BigInt(e.ref).toString()}{unitName(e.extra) ? ` · ${unitName(e.extra)}` : ""}</td>
                <td className="muted">{t(lang, "block")} {e.blockNumber} · {short(e.module)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
      {entries && entries.length < total && <button onClick={() => load(entries.length)}>{t(lang, "more")}</button>}
    </div>
  );
}

export function Treasury({ lang, wallet }: { lang: Lang; wallet: Wallet | null }) {
  const { data, error, reload } = useLoad<any>("/treasury");
  const [canClaim, setCanClaim] = useState<boolean | null>(null);
  const [mine, setMine] = useState<string | null>(null);
  const [status, setStatus] = useState("");
  async function refreshMine() {
    if (!wallet) return;
    const a = await api(`/accounts/${wallet.address}/allowance`);
    setCanClaim(Boolean(a.canClaim));
    const rpc = (import.meta.env.VITE_RPC_URL as string | undefined) ?? "http://127.0.0.1:8545";
    const res = await fetch(rpc, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ jsonrpc: "2.0", id: 1, method: "eth_getBalance", params: [wallet.address, "latest"] }) })
      .then((r) => r.json())
      .catch(() => null);
    setMine(res?.result ? BigInt(res.result).toString() : null);
  }
  useEffect(() => {
    refreshMine().catch(() => undefined);
  }, [wallet]);
  async function claim() {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    try {
      setStatus("…");
      const prepared = await api(`/typed-data/allowance-claim?account=${wallet.address}`);
      if (prepared.kind !== "signature_request") return setStatus(t(lang, "cannotClaim"));
      const signature = await signTyped(wallet, prepared.typedData);
      const tx = await post("/relay/forward", { request: prepared.typedData.message, signature });
      setStatus(`✓ ${t(lang, "claimedOk")} ${short(tx.transactionHash)}`);
      reload();
      refreshMine();
    } catch (e: any) {
      setStatus(e.message);
    }
  }
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p>…</p>;
  const a = data.allowance;
  const left = BigInt(a.budgetPerPeriod) - BigInt(a.claimedThisPeriod);
  return (
    <div>
      <div className="stats">
        <div className="card"><div className="muted">{t(lang, "balance")}</div><div className="big">{ucr(data.balance)}</div></div>
        <div className="card"><div className="muted">{t(lang, "granted")}</div><div className="big">{ucr(data.totalGranted)}</div></div>
        <div className="card"><div className="muted">{t(lang, "claimed")}</div><div className="big">{ucr(data.totalClaimed)}</div></div>
      </div>
      <div className="card">
        <h3>{t(lang, "allowance")}</h3>
        <p className="muted">{t(lang, "allowanceHint")}</p>
        <p>
          {ucr(a.amountPerPeriod)} {t(lang, "perPeriod")} · {Number(a.periodSeconds) / 86400} {t(lang, "periodDays")} · {t(lang, "budgetLeft")}: {ucr(left > 0n ? left : 0n)}
        </p>
        {wallet && mine !== null && <p>{t(lang, "yourBalance")}: {ucr(mine)}</p>}
        <button disabled={!wallet || canClaim === false || !a.enabled} onClick={claim}>{t(lang, "claim")}</button>
        {wallet && canClaim === false && <p className="muted">{t(lang, "cannotClaim")}</p>}
        {!wallet && <p className="muted">{t(lang, "needsWallet")}</p>}
        {status && <p className="status">{status}</p>}
      </div>
      <p className="muted">{t(lang, "grantsHint")}</p>
    </div>
  );
}

export function Anchors({ lang }: { lang: Lang }) {
  const { data, error } = useLoad<{ configured: boolean; items: any[] }>("/anchors");
  if (error) return <p className="error">{error}</p>;
  if (!data) return <p>…</p>;
  return (
    <div>
      <p className="muted">{t(lang, "anchorsHint")}</p>
      {data.items.length === 0 && <p className="muted">{t(lang, "noAnchors")}</p>}
      {data.items.map((x) => (
        <div className="card" key={x.statementFile}>
          <h3>{t(lang, "block")} {x.blockNumber}</h3>
          <pre className="mono">{x.statement}</pre>
          <div className="row">
            <a href={`${BASE}/anchors/${x.statementFile}`}>{t(lang, "statement")}</a>
            {x.proofFile && <a href={`${BASE}/anchors/${x.proofFile}`}>{t(lang, "proof")}</a>}
          </div>
        </div>
      ))}
    </div>
  );
}
