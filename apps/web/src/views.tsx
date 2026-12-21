import type React from "react";
import { useEffect, useState } from "react";
import { keccak256 } from "viem";
import { api, post } from "./api";
import { t, type Lang } from "./i18n";
import { signTyped, type Wallet } from "./wallet";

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
      {data.items.map((e) => (
        <div className="card" key={e.id}>
          <h3>{e.title}</h3>
          <p className="muted">
            {e.status} · {t(lang, "round")} {e.round} · {t(lang, "turnout")} {pct(e.turnoutWeight, e.eligibleWeight)}
            {e.status === "Decided" && ` · ${t(lang, "winner")} ${short(e.winner)}`}
          </p>
          {e.candidates.map((c: any) => (
            <div className="row" key={c.index}>
              <span className="grow">{short(c.address)} · {pct(c.votes, e.eligibleWeight)}</span>
              {e.status === "Active" && <button onClick={() => vote(e.id, c.index)}>{t(lang, "voteCandidate")}</button>}
            </div>
          ))}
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
