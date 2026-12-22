// Measures the encrypted ballot for the thesis: key generation, encryption, ballot size, tally and decryption.
// Usage: npm run bench -w @universitas/pqballot [-- [--wasm] <scheme id or short name> ...]
// The large tally reuses a few ciphertexts many times, which makes the noise grow linearly instead of like a
// square root: the reported noise is a conservative upper bound.
import { castBallot, decryptResult, encryptedSum, getScheme, hybridSchemes, initWasm, schemes, type BallotScheme } from "./index.js";

const short: Record<string, BallotScheme> = {
  n2048: schemes.n2048,
  n4096: schemes.n4096,
  hybrid: hybridSchemes.n4096n2048,
  dev: schemes.dev,
};

// A rector election: 800 academics share 75%, 400 other staff 10%, 8,000 students 15% (P = 10^6 points).
const electorate = [
  { group: "academic", count: 800, weight: 750_000n / 800n },
  { group: "staff", count: 400, weight: 100_000n / 400n },
  { group: "student", count: 8_000, weight: 150_000n / 8_000n },
];

const time = <T>(f: () => T): [T, number] => {
  const t0 = performance.now();
  const r = f();
  return [r, performance.now() - t0];
};

function run(scheme: BallotScheme) {
  const candidates = 4;
  const trustees = 3;
  const setup = scheme.newSetup();
  const [keys, keygenMs] = time(() => Array.from({ length: trustees }, () => scheme.keygenShare(setup, candidates)));
  const pk = scheme.combinePublicShares(keys.map((k) => k.public));
  const sample = 4;
  const [ballots, encMs] = time(() => Array.from({ length: sample }, (_, i) => castBallot(scheme, pk, candidates, i % candidates)));
  const voters = electorate.flatMap((g) => Array.from({ length: g.count }, (_, i) => ({ weight: g.weight, ballot: ballots[i % sample] })));
  const [sum, tallyMs] = time(() => encryptedSum(scheme.id, voters));
  const [partials, partialMs] = time(() => keys.map((k) => scheme.partialDecrypt(k.secret, sum)));
  const cast = voters.reduce((s, v) => s + v.weight, 0n);
  const [result, combineMs] = time(() => decryptResult(scheme.id, sum, partials, cast));
  return {
    scheme: scheme.id,
    backend: useWasm ? "wasm" : "typescript",
    voters: voters.length,
    trustees,
    candidates,
    keygenSecondsPerTrustee: +(keygenMs / trustees / 1000).toFixed(2),
    encryptSecondsPerBallot: +(encMs / sample / 1000).toFixed(2),
    ballotKiB: +(ballots[0].length / 1024).toFixed(1),
    publicKeyKiB: +(pk.length / 1024).toFixed(1),
    tallySeconds: +(tallyMs / 1000).toFixed(1),
    partialDecryptSecondsPerTrustee: +(partialMs / trustees / 1000).toFixed(2),
    combineMs: +combineMs.toFixed(1),
    noiseBits: result.noiseBits,
    budgetBits: result.budgetBits,
    resultOk: result.ok,
  };
}

const args = process.argv.slice(2);
const useWasm = args.includes("--wasm");
if (useWasm) await initWasm();
const wanted = args.filter((a) => a !== "--wasm");
const list = wanted.length ? wanted.map((w) => short[w] ?? getScheme(w)) : [schemes.n2048, schemes.n4096, hybridSchemes.n4096n2048];
const rows = list.map((s) => {
  const r = run(s);
  console.log(JSON.stringify(r));
  return r;
});
console.log(`\nBackend: ${useWasm ? "WebAssembly" : "TypeScript"}`);
console.log("\n| Scheme | Keygen per trustee (s) | Encrypt per ballot (s) | Ballot (KiB) | Tally of 9,200 (s) | Noise / budget (bits) |");
console.log("|---|---|---|---|---|---|");
for (const r of rows) console.log(`| ${r.scheme} | ${r.keygenSecondsPerTrustee} | ${r.encryptSecondsPerBallot} | ${r.ballotKiB} | ${r.tallySeconds} | ${r.noiseBits} / ${r.budgetBits} |`);
