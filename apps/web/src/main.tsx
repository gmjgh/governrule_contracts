import { StrictMode, useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import { api } from "./api";
import { t, type Lang } from "./i18n";
import { connectBrowserWallet, devnetWallet, DEVNET_ACCOUNTS, type Wallet } from "./wallet";
import { Anchors, Chat, Elections, EncryptedElections, History, Organisation, Proposals, SignIn, Treasury, Verify } from "./views";
import "./style.css";
import { initWasm } from "@universitas/pqballot";
import wasmUrl from "@universitas/pqballot/wasm/pqballot.wasm?url";

// Ballot encryption runs in WebAssembly when it loads (about 25 times faster); otherwise in plain TypeScript.
initWasm(fetch(wasmUrl)).catch((e) => console.warn("WebAssembly ballot encryption unavailable, using TypeScript", e));

const tabs = ["org", "proposals", "elections", "history", "treasury", "verify", "anchors", "chat", "signin"] as const;
type Tab = (typeof tabs)[number];

function App() {
  const [lang, setLang] = useState<Lang>("uk");
  const [tab, setTab] = useState<Tab>("proposals");
  const [wallet, setWallet] = useState<Wallet | null>(null);
  const [chainId, setChainId] = useState<number | null>(null);
  useEffect(() => {
    api("/health").then((h) => setChainId(Number(h.chainId))).catch(() => setChainId(null));
  }, []);
  return (
    <div className="app">
      <header>
        <h1>{t(lang, "title")}</h1>
        <nav>
          {tabs.map((k) => (
            <button key={k} className={tab === k ? "active" : ""} onClick={() => setTab(k)}>
              {t(lang, k)}
            </button>
          ))}
        </nav>
        <div className="row">
          <select value={lang} onChange={(e) => setLang(e.target.value as Lang)}>
            <option value="uk">UA</option>
            <option value="en">EN</option>
          </select>
          {wallet ? (
            <span className="mono">{t(lang, "connected")}: {wallet.address.slice(0, 8)}…</span>
          ) : (
            <>
              <button onClick={() => connectBrowserWallet().then(setWallet).catch((e) => alert(e.message))}>{t(lang, "connect")}</button>
              {chainId === 31337 && (
                <select defaultValue="" onChange={(e) => e.target.value && setWallet(devnetWallet(e.target.value as `0x${string}`))}>
                  <option value="">devnet account…</option>
                  {DEVNET_ACCOUNTS.map((a) => (
                    <option key={a.key} value={a.key}>{a.label}</option>
                  ))}
                </select>
              )}
            </>
          )}
        </div>
      </header>
      <main>
        {tab === "org" && <Organisation lang={lang} />}
        {tab === "proposals" && <Proposals lang={lang} wallet={wallet} />}
        {tab === "elections" && (
          <>
            <Elections lang={lang} wallet={wallet} />
            <EncryptedElections lang={lang} wallet={wallet} />
          </>
        )}
        {tab === "history" && <History lang={lang} wallet={wallet} />}
        {tab === "treasury" && <Treasury lang={lang} wallet={wallet} />}
        {tab === "verify" && <Verify lang={lang} />}
        {tab === "anchors" && <Anchors lang={lang} />}
        {tab === "chat" && <Chat lang={lang} wallet={wallet} />}
        {tab === "signin" && <SignIn lang={lang} wallet={wallet} />}
      </main>
    </div>
  );
}

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    <App />
  </StrictMode>,
);
