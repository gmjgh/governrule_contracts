// Anonymous elections (spec sections 19 and 20): a voter registers once before voting opens, then votes from the
// browser with a proof that hides who they are and how much their vote weighs. With a hidden result, only the
// outcome is published.
import { useEffect, useState } from "react";
import { anonymousLeaf, anonymousNullifier, anonymousSeedFromSignature, castAnonymousBallot, fromHex, hex, initStark } from "@universitas/pqballot";
import starkUrl from "@universitas/pqballot/wasm/pqballot-stark.wasm?url";
import { api, post } from "./api";
import { t, type Lang } from "./i18n";
import { signTyped, type Wallet } from "./wallet";

let starkLoading: Promise<void> | null = null;
const loadStark = () => (starkLoading ??= initStark(fetch(starkUrl)));
const short = (a?: string) => (a ? `${a.slice(0, 6)}…${a.slice(-4)}` : "");
const paint = () => new Promise((r) => setTimeout(r, 30)); // let a status message show before heavy work

/** Keys derived in this page session, so that a voter signs once per election. Never stored. */
const seeds = new Map<string, Uint8Array>();

async function votingKey(wallet: Wallet, electionId: string): Promise<Uint8Array> {
  const k = `${wallet.address}:${electionId}`;
  const known = seeds.get(k);
  if (known) return known;
  const typed = await api(`/typed-data/anonymous-voting-key/${electionId}`);
  typed.domain = { ...typed.domain, chainId: Number(typed.domain.chainId) };
  const signature = await signTyped(wallet, typed);
  const seed = anonymousSeedFromSignature(signature, BigInt(electionId));
  seeds.set(k, seed);
  return seed;
}

type Outcome = { kind: string; winner?: number; a?: number; b?: number } | null;

function outcomeText(lang: Lang, e: any): string | null {
  if (e.status === "Decided") return `${t(lang, "winner")}: ${short(e.winner)}`;
  if (e.status === "Disputed") return t(lang, "outcomeDisputed");
  if (e.status === "Failed") {
    const reason: Record<string, string> = {
      LowTurnout: t(lang, "outcomeLowTurnout"),
      Tie: t(lang, "outcomeTie"),
      NoVotes: t(lang, "outcomeNoVotes"),
      DecryptionTimeout: t(lang, "outcomeTimeout"),
    };
    return reason[e.failReason] ?? e.failReason;
  }
  return null;
}

export function AnonymousElection({ e, lang, wallet, onChange }: { e: any; lang: Lang; wallet: Wallet | null; onChange: () => void }) {
  const [classes, setClasses] = useState<{ size: number; points: string }[]>([]);
  const [registered, setRegistered] = useState<boolean | null>(null);
  const [status, setStatus] = useState("");
  const [busy, setBusy] = useState(false);
  const [votedFor, setVotedFor] = useState<number | null | undefined>(undefined);
  const [check, setCheck] = useState<any>(null);

  useEffect(() => {
    api(`/encrypted-elections/${e.id}/anonymous`).then((s) => setClasses(s.classes)).catch(() => setClasses([]));
  }, [e.id, e.voterCount]);
  useEffect(() => {
    setRegistered(null);
    if (!wallet) return;
    // who registered is public on chain, so asking about one's own registration reveals nothing new
    api(`/encrypted-elections/${e.id}/anonymous/registrations/${wallet.address}`).then(() => setRegistered(true)).catch(() => setRegistered(false));
  }, [e.id, wallet?.address]);

  async function run(f: () => Promise<void>) {
    if (!wallet) return setStatus(t(lang, "needsWallet"));
    setBusy(true);
    try {
      await f();
    } catch (err: any) {
      setStatus(err.message ?? String(err));
    } finally {
      setBusy(false);
    }
  }

  const register = () =>
    run(async () => {
      setStatus(t(lang, "anonDeriving"));
      await loadStark();
      const seed = await votingKey(wallet!, e.id);
      const typed = await post("/typed-data/anonymous-registration", { electionId: e.id, voter: wallet!.address, leaf: anonymousLeaf(seed) });
      const signature = await signTyped(wallet!, typed);
      await post("/relay/forward", { request: typed.message, signature });
      setRegistered(true);
      setStatus(`✓ ${t(lang, "anonRegisteredNow")}`);
      onChange();
    });

  const vote = (choice: number | null) =>
    run(async () => {
      setStatus(t(lang, "anonDeriving"));
      await loadStark();
      const seed = await votingKey(wallet!, e.id);
      const key = await api(`/encrypted-elections/${e.id}/public-key`).catch(() => null);
      if (!key) return setStatus(t(lang, "noKeyYet"));
      // fetch every class's leaves and find our own here, so the server does not learn which class we are in
      const all: string[][] = (await api(`/encrypted-elections/${e.id}/anonymous/leaves`)).classes;
      const mine = anonymousLeaf(seed).toLowerCase();
      const classIndex = all.findIndex((l) => l.some((x) => x.toLowerCase() === mine));
      if (classIndex < 0) return setStatus(t(lang, "anonNotRegistered"));
      const nullifier = anonymousNullifier(seed, BigInt(e.id));
      const s = (await api(`/encrypted-elections/${e.id}/anonymous/ballot-statement/${nullifier}`)).statement;
      setStatus(t(lang, "anonProving"));
      await paint();
      const statement = { roots: s.roots, points: s.points.map(BigInt), candidates: s.candidates, seq: s.seq };
      const b = castAnonymousBallot(e.scheme.name, fromHex(key.publicKey), choice, BigInt(e.id), seed, classIndex, all[classIndex], statement);
      const tx = await post("/relay/anonymous-ballot", { electionId: e.id, ballot: hex(b.ballot), nullifier: b.nullifier, proof: hex(b.proof) });
      setVotedFor(choice);
      setStatus(`✓ ${t(lang, "anonSent")} ${short(tx.transactionHash)}`);
      onChange();
    });

  async function verify() {
    try {
      setStatus(t(lang, "checking"));
      setCheck(await api(`/encrypted-elections/${e.id}/verify`));
      setStatus("");
    } catch (err: any) {
      setStatus(err.message);
    }
  }

  const outcome = outcomeText(lang, e);
  const proven: Outcome = check?.outcome ?? null;
  return (
    <div className="card">
      <h3>
        {e.title} <span className="badge">{t(lang, "anonBadge")}</span>
        {e.hiddenResult && <span className="badge">{t(lang, "hiddenBadge")}</span>}
      </h3>
      <p className="muted">
        {t(lang, "phase")}: {e.phase} · {t(lang, "anonRegisteredCount")}: {classes.reduce((n, c) => n + c.size, 0)} · {t(lang, "scheme")}: {e.scheme.name}
      </p>
      <p className="muted">{e.hiddenResult ? t(lang, "hiddenResultHint") : t(lang, "anonHint")}</p>
      {classes.length > 0 && (
        <p className="muted">
          {t(lang, "anonClasses")}: {classes.map((c) => `${c.size} × ${c.points}`).join(", ")}
        </p>
      )}

      {e.phase === "NotStarted" && (
        <div className="row">
          {registered ? (
            <span>✓ {t(lang, "anonRegistered")}</span>
          ) : (
            <>
              <span className="grow">{t(lang, "anonRegisterHint")}</span>
              <button disabled={busy || !wallet} onClick={register}>{t(lang, "anonRegister")}</button>
            </>
          )}
        </div>
      )}

      {e.phase === "Voting" && registered === false && <p>{t(lang, "anonNotRegistered")}</p>}
      {e.candidates.map((c: string, i: number) => (
        <div className="row" key={c}>
          <span className="grow">
            {short(c)}
            {!e.hiddenResult && e.totals.length > 0 && ` · ${e.totals[i]}`}
            {e.winner === c && ` · ${t(lang, "winner")}`}
            {votedFor === i && ` · ${t(lang, "anonYourVote")}`}
          </span>
          {e.phase === "Voting" && registered && (
            <button disabled={busy} onClick={() => vote(i)}>{t(lang, "voteCandidate")}</button>
          )}
        </div>
      ))}
      {e.phase === "Voting" && registered && (
        <div className="row">
          <span className="grow muted">{t(lang, "anonChangeHint")}</span>
          <button disabled={busy} onClick={() => vote(null)}>{t(lang, "anonBlank")}</button>
        </div>
      )}

      {outcome && (
        <div className="row">
          <strong className="grow">{t(lang, "outcome")}: {outcome}</strong>
          <button onClick={verify}>{t(lang, "verifyResult")}</button>
        </div>
      )}
      {check && (
        <p>
          {check.checksPassed ? `✓ ${t(lang, "resultMatches")}` : `⚠ ${t(lang, "resultDiffers")}`}
          {e.hiddenResult && proven && ` · ${t(lang, "provenOutcome")}: ${proven.kind}${proven.winner !== undefined ? ` ${short(e.candidates[proven.winner])}` : ""}`}
          {check.problems?.length > 0 && <span className="muted"> · {check.problems.join("; ")}</span>}
        </p>
      )}
      {status && <p className="status">{status}</p>}
    </div>
  );
}
