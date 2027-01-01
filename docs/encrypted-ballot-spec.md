# Weighted encrypted ballot: working specification (draft 0.2)

Status: a working prototype of the encryption, tally, decryption and crypto agility exists (section 12), and a
zero-knowledge validity proof for ballots (section 13). Hiding the voter and the voter's group (sections 5 and 6) is built as anonymous weighted ballots (section 19). Parameters marked TBD
must be checked with a lattice security estimator before real use.

## 1. Goal

A secret ballot for elections where voters belong to groups with fixed shares of the total weight (for example 75%
academic staff, 10% other staff, 15% students) such that:

1. **Ballot secrecy:** nobody learns how a voter voted, *or which group the voter belongs to*, from the ballot.
2. **Weighted tally:** the published result is the weighted total per candidate and the weighted turnout.
3. **Public verifiability:** anyone can check from the chain that every counted ballot was valid, that nobody voted
   twice, and that the result is the decryption of the sum of the counted ballots.
4. **Post-quantum security:** secrecy and verifiability rest on lattice and hash assumptions only, because ballots stay
   on the chain forever ("collect now, decrypt later").

Out of scope for v1: receipt-freeness and coercion resistance (see section 9).

## 2. Setting

- Groups `g = 1..G`, quota `q_g` in basis points with `sum q_g = 10000`, eligible head-count `n_g` at the snapshot
  block. These numbers are public.
- Integer weight per voter: `w_g = floor(q_g * P / n_g)` for a precision `P` (TBD, for example `P = 10^6`). The
  rounding loss per group is below `P/10000` of one basis point times `n_g`, and is published with the result.
- Candidates `c = 0..K-1`.
- Trustees `T_1..T_m` with a decryption threshold `k` (for example 3 of 5: the election commission, the student
  parliament, the trade union, an external observer, the chain operator).

## 3. Primitives

| Purpose | Primitive | Post-quantum basis |
| --- | --- | --- |
| Ballot encryption | Regev-style LWE public-key encryption, additively homomorphic | unstructured LWE |
| Key generation and decryption | Threshold LWE: Shamir shares of the secret key, partial decryptions with noise flooding | unstructured LWE |
| Validity proofs | STARK over a small prime field (for example BabyBear or Mersenne-31) | hash functions |
| Hash inside proofs | Poseidon2 (or Rescue) over the STARK field | hash functions |
| Voter keys and transactions | hybrid ECDSA + ML-DSA, SLH-DSA fallback (chain level) | lattices and hashes |

Unstructured LWE is chosen over module or ring LWE on purpose: recent cryptanalysis lowers long-term confidence in
structured lattices while raising it for unstructured ones. The cost is larger ciphertexts, which an election can
afford.

## 4. Encoding

One ciphertext per ballot. The plaintext packs the candidate and the turnout into base-`B` digits:

```
m = w_g * B^c + w_g * B^K
```

Digit `c` carries the vote, digit `K` carries the voter's weight for turnout. `B` must exceed the largest possible
sum of weights (`B > P` is enough, since all weights sum to at most `P`), and the plaintext modulus `t` must exceed
`B^(K+1)`. For a rector election with `K <= 5` and `P = 10^6`, `t` is about `2^120`; if that is too large for the
chosen `q`, split into one ciphertext per candidate digit (TBD).

## 5. Election flow

1. **Setup.** Trustees run distributed key generation and publish the joint public key `pk = (A, b = A s + e)` and
   commitments to their shares. The election contract stores `pk`'s hash and the public weight table `w_1..w_G`.
2. **Registration.** Each voter creates a secret `s_v` on their own device. After sign-in (university SSO or Diia),
   the registrar adds the leaf `L_v = H(s_v, g_v)` to one Merkle tree of all eligible voters. The registrar learns
   which person owns which leaf, but the vote proof never reveals the leaf, so it cannot link a ballot to a person.
3. **Voting.** The voter submits `(ct, nullifier, proof)` through the relayer, where
   `nullifier = H(s_v, electionId)` and `proof` is a STARK for the statement in section 6.
4. **Tallying.** The contract checks the proof (precompile on Universitas), rejects a repeated nullifier, and adds
   `ct` to the running sum component-wise modulo `q`.
5. **Decryption.** After voting closes, at least `k` trustees publish partial decryptions of the sum with proofs of
   correct decryption. Anyone combines them to obtain `M = sum m`, reads the digits (per-candidate totals and
   turnout) and checks the statute rules (turnout above 50% of eligible weight, round-one majority, runoff).

## 6. Statement proved by each voter

Public inputs: Merkle root `R`, election id, `pk`, weight table `w`, `ct`, `nullifier`.
Private inputs: `s_v`, group `g`, Merkle path, candidate `c`, encryption randomness `r`, errors `e1, e2`.

The voter proves that:

1. `H(s_v, g)` is a leaf under `R` (membership without revealing which leaf or which group);
2. `nullifier = H(s_v, electionId)`;
3. `0 <= c < K`;
4. `ct = (A^T r + e1, b^T r + e2 + floor(q/t) * m)` with `m = w[g] * B^c + w[g] * B^K`;
5. `r`, `e1`, `e2` are within their noise bounds (range checks).

Because `g` is private and `w[g]` is looked up inside the proof, the ballot says nothing about the voter's group.

## 7. Parameters (TBD, to be fixed with a lattice estimator)

| Parameter | Candidate | Note |
| --- | --- | --- |
| LWE dimension `n` | 1024 to 2048 | target at least 128-bit post-quantum security |
| Modulus `q` | about 2^64, or a product of STARK-friendly primes | must allow noise of `N` summed ballots plus flooding |
| Error distribution | centered binomial | easy to range-check in the proof |
| Maximum voters `N` | 10,000 per election | bounds noise growth: `N * B_e + B_flood < q / (2t)` |
| Ciphertext size | `(n + 1) * log2(q)` bits, about 8 to 16 KB | calldata only; the chain stores the running sum |

## 8. Contract interface (sketch)

```solidity
interface IEncryptedElection {
    function registerLeaf(uint256 electionId, bytes32 leaf) external;          // registrar only, before the snapshot
    function castBallot(uint256 electionId, bytes calldata ct, bytes32 nullifier, bytes calldata proof) external;
    function publishPartialDecryption(uint256 electionId, bytes calldata share, bytes calldata proof) external; // trustees
    function finalize(uint256 electionId, uint256[] calldata totals, uint256 turnout) external; // checked against shares
    function encryptedSum(uint256 electionId) external view returns (bytes memory);
}
```

## 9. Known limits and extensions

- **Receipts.** A voter can prove how they voted by revealing `r` and `c`, which allows vote buying. A MACI-style
  key-change mechanism (voters may re-vote with a new key, only the last vote counts) is the planned extension.
- **Tiny groups.** If a group has very few members and the totals leave little doubt, the result itself can reveal
  their votes. This is inherent in publishing totals and should be stated to the electorate.
- **Trustee collusion.** `k` colluding trustees can decrypt individual ballots. Choose trustees from bodies with
  opposing interests, and publish who they are.
- **Device trust.** A compromised phone can vote for the person. Out of scope for the protocol.

## 10. Evaluation plan

- Proof generation time on a mid-range phone and a laptop.
- Proof size and verification cost (gas) with and without a verification precompile.
- Tally and decryption time for 1,000, 5,000 and 10,000 ballots.
- Security estimate per parameter set (lattice estimator output in an appendix).
- Comparison with an unweighted ballot (Semaphore-style), with a per-group tally (option 1), and with a coordinator
  tally (MACI-style).

## 11. Open questions for the author

1. One ciphertext with packed digits, or one ciphertext per candidate?
2. Which STARK prover: candidates are Plonky3, Stwo and Winterfell (check maintenance and licences).
3. Trustee set and threshold for the reference university.
4. Do we publish per-group turnout (it reveals less than per-group votes, but still something)?

## 12. Prototype (December 2026)

Code: `packages/pqballot` (TypeScript library), `contracts/crypto/CryptoSchemeRegistry.sol`,
`contracts/crypto/IBallotVerifier.sol`, `contracts/elections/EncryptedElection.sol`, tests in
`test/EncryptedElection.t.sol`, `packages/pqballot/test` and `apps/api/test/encrypted.test.ts` (a full election on the
devnet: key generation, encrypted votes through the relayer, decryption, result, independent check).

### 12.1 What it does

- **Encryption:** unstructured LWE in matrix form (Lindner-Peikert). `A` (n x n) comes from a public 32-byte seed through
  SHAKE128, so it is never stored. One ciphertext carries all `K` candidate slots: `c1 = rA + e1` (n elements) and
  `c2 = rB + e2 + floor(q/t) m` (K elements). This answers open question 1: one ciphertext with K slots, no packed digits.
- **Ballot:** a one-hot vector over the candidates (all zeros is a blank ballot), wrapped in an envelope that names the
  scheme: `pack(["UVB1", schemeName, ciphertext])`. The contract reads the scheme name and refuses a ballot whose scheme
  is not the election's.
- **Weighted tally:** anyone computes `sum_v w_v * ct_v` from the ballots in the chain's event log, with
  `w_v = floor(weight_v * P / eligibleWeight)` points and `P = 10^6`. The contract stores only each voter's latest ballot
  hash and points; a voter may re-vote and only the last ballot counts.
- **Decryption:** every trustee holds a share `S_i` of the secret; the public key is `B = sum_i (A S_i + E_i)`. After
  voting closes each trustee recomputes the encrypted sum from the log on its own node and commits to its hash
  (`commitEncryptedSum`); only when every commitment agrees does any trustee publish `c1 S_i` plus Gaussian flooding
  noise (section 13.5), and anyone combines them. Every trustee then submits the totals; when all agree the result is
  final, any disagreement marks the election as disputed.
- **Key confirmation:** before the first ballot every trustee confirms on chain that the key hash fixed at creation
  is the hash of the joint key built from all trustees' public shares (`confirmPublicKey`), so the organiser alone
  cannot substitute a key whose secret it knows.
- **Checks without proofs:** totals cannot exceed the points cast, and decryption reports how much of the noise budget
  is used, which catches accidental or random tampering with a partial decryption (not a deliberate shift).
- **All moduli are primes with `q = 1 (mod t)`**, so sums that wrap around `t` decode cleanly. The hybrid scheme needs
  this, because its random shares wrap.

### 12.2 Replacing the encryption (crypto agility)

1. **Every ballot names its scheme**, and the library looks schemes up in a registry (`registerScheme`, `getScheme`).
   A new scheme is a class implementing `BallotScheme` (key share generation, combining, encryption, weighted tally,
   partial decryption, combination). Nothing else changes.
2. **On chain, `CryptoSchemeRegistry`** lists the accepted schemes with the keccak256 of their canonical parameters, a
   specification link and an optional proof verifier. Governance (a vote) adds a scheme, marks one `Deprecated`
   (running elections finish, no new ones) or `Broken` (no more ballots at once, and it cannot be revived). An election
   pins its scheme when it is created, so a running election never changes under the voters.
3. **A broken scheme mid-election:** the organiser cancels the election and runs it again on a new scheme.
4. **Proofs arrive the same way:** `setVerifier` attaches an `IBallotVerifier` (for example a STARK verifier using a
   Universitas precompile) to a scheme; from then on the contract checks a proof with every ballot.
5. **Hybrid by default (defence in depth):** `HybridScheme(A, B)` splits each vote into two random shares
   `m = m1 + m2 (mod t)` and encrypts `m1` under scheme A and `m2` under scheme B. Each share alone is uniformly random,
   so reading a vote needs breaking both. This is the answer to "collect now, decrypt later": published ballots can
   never be re-encrypted, so the protection for later attacks must be in them from the start. The two parts can be
   different assumptions; today both are LWE with independent keys and parameters
   (`hybrid(lwe-regev-v1:n4096-q100+lwe-regev-v1:n2048-q54)`). A second, non-lattice additive scheme would make the
   hybrid stronger and is an open research question.
6. A test checks that the parameter hashes the deploy script registers on chain are exactly the ones the library
   computes, so client and chain cannot drift apart.

### 12.3 Parameter sets

| Scheme | n | q | t | Secret / error | Flooding | Status |
| --- | --- | --- | --- | --- | --- | --- |
| `lwe-regev-v1:dev-n128` | 128 | 2^61 - 2^21 + 1 | 2^20 | CBD(1) / CBD(2) | 2^30 | tests only, no security |
| `lwe-regev-v1:n2048-q54` | 2048 | 2^54 - 2^24 + 1 | 2^20 | CBD(1) / CBD(21), sigma 3.2 | 2^26 | candidate; flooding has only a few bits of slack |
| `lwe-regev-v1:n4096-q100` | 4096 | 2^100 - 2^20 + 1 | 2^20 | CBD(1) / CBD(21) | 2^64 | candidate default |

The n and log q pairs follow the Homomorphic Encryption Standard (2018) tables for about 128-bit security with small
secrets (n = 4096, log q <= 101 against quantum attacks). Those tables are for ring LWE; plain LWE with the same
numbers is at least as hard, but the exact level with these distributions must be confirmed with the lattice
estimator (TBD).

### 12.4 Measurements (Node.js 22, plain TypeScript with BigInt, one core)

Rector-election electorate: 800 academics (75%), 400 other staff (10%), 8,000 students (15%), 9,200 ballots, 4
candidates, 3 trustees. The tally reuses 4 ciphertexts, which makes the noise grow linearly: the noise figures are a
conservative upper bound.

| Scheme | Key share per trustee | Encrypt one ballot | Ballot size | Public key | Tally of 9,200 | Noise / budget (bits) |
| --- | --- | --- | --- | --- | --- | --- |
| n2048-q54 | 3.6 s | 1.5 s | 14 KiB | 56 KiB | 6.9 s | 28 / 33 |
| n4096-q100 | 28.7 s | 11.8 s | 52 KiB | 208 KiB | 37.2 s | 65 / 79 |
| hybrid n4096 + n2048 | 29.9 s | 11.9 s | 66 KiB | 264 KiB | 45.2 s | 29 / 33 |

Partial decryption takes about 10 ms per trustee. On chain, a 66 KiB hybrid ballot costs 0.9 to 2.1 million gas of
execution (mostly log data; the figure differs between the local and CI Foundry versions and must be measured on the
Besu network) plus about 1.1 million for calldata, so 10 to 15 ballots fit in a 30-million-gas block.

**Reading:** the arithmetic is right and the noise budget holds, but 12 s per ballot in a browser is too slow. The
cost is n^2 small multiplications with BigInt.

**WebAssembly (`crates/pqballot-wasm`).** The same scheme in Rust with native u128 arithmetic, compiled to a 47 KiB
WebAssembly module. Byte formats are identical, so keys, ballots and decryptions mix with the TypeScript code (tested
both ways). `initWasm()` switches every LWE scheme to it; the web app and the API load it at start.

| Scheme (WebAssembly) | Key share per trustee | Encrypt one ballot | Tally of 9,200 | Noise / budget (bits) |
| --- | --- | --- | --- | --- |
| n2048-q54 | 0.47 s | 0.11 s | 1.0 s | 27 / 33 |
| n4096-q100 | 2.3 s | 0.46 s | 3.1 s | 66 / 79 |
| hybrid n4096 + n2048 | 3.1 s | 0.88 s | 4.3 s | 27 / 33 |

That is 13 to 26 times faster than plain TypeScript. Most of what remains is SHAKE128 expanding the rows of `A`
(about 110 MB of output per n4096 ballot); a phone should still stay within a few seconds, to be measured.

### 12.5 Not built yet, and what each gap allows today

| Gap | What a dishonest party could do in the prototype | Planned fix |
| --- | --- | --- |
| No ballot validity proof for schemes outside Goldilocks (the default hybrid) | A voter could encrypt a non-one-hot vector: shift votes (+k for one candidate, -k for another), which passes the "totals <= points cast" check, or, as the last voter, cancel everyone else's ballots so that the decrypted total reveals one target voter's choice | use `n4096-goldilocks`, whose ballots carry proofs (section 13); proofs for the hybrid are open |
| Weight is public | Fixed in December 2026 for elections created as anonymous (section 19): the ballot names neither the voter nor the class; public-weight elections still show both | none |
| No proof of correct partial decryption | A trustee could shift the result by a whole number of votes | a proof that `d_i = c1 S_i + flood` for the committed `S_i` |
| n-of-n trustees | Fixed in December 2026 by k-of-m trustees (section 14); an election can still choose all of them | none |
| Small electorates | The tally noise grows with the voters' weights, so a committee of three leaves the flooding only about 8 bits above it (section 13.5) | a lower `precision` for small electorates, or threshold decryption without published partials |
| Receipts | A voter who keeps the randomness can prove their vote | MACI-style key change; re-voting already exists |
| Malformed ballots without a verifier | Fixed after review 4: any eligible voter could cast bytes that do not decode and so block the tally for everyone; the tally now skips and reports ballots that do not decode for the election's scheme and candidate count | none needed beyond on-chain proofs |
| Decryption oracle | Fixed after review 4: a server could hand trustees one voter's ballot instead of the sum, and their partials would reveal that vote; trustees now compute the sum themselves and commit to its hash before decrypting | proofs of correct partial decryption bound to the agreed hash |
| Organiser chooses the key | Fixed after review 4: trustees must confirm the key hash before voting starts | trustees publish their public shares on chain and the contract checks the hash of their combination |

## 13. Ballot validity proof (December 2026)

Code: `crates/pqballot-stark` (Rust, Plonky3 0.8), compiled to `packages/pqballot/wasm/pqballot-stark.wasm`, used
through `castProvenBallot` and `verifyBallotProof` in `@universitas/pqballot`.

### 13.1 Statement

Public: the election's public key `(seed of A, B)`, the ciphertext `(c1, c2)`, the election id, the voter's address,
and a commitment `h`. Secret: `r`, `e1`, `e2`, `m` and the commitment randomness `rho`. The proof shows that

1. every `r_i` and `rho_i` is in {-1, 0, 1}, every error coefficient in [-31, 31] (the scheme samples [-21, 21]);
2. every `m_l` is 0 or 1 and at most one is 1 (one candidate, or blank);
3. `h = G u` for the vector `u = (r, e1, e2, m, rho)` and a fixed public random matrix `G` (64 rows);
4. for three challenges `alpha_1, alpha_2, alpha_3` derived by hashing the parameters, the public key, `h`, the
   ciphertext, the election and the voter:
   `sum_j alpha^j c_j = sum_i r_i v_i(alpha) + sum_j alpha^j x_j`, with `v_i(alpha) = sum_j M_ij alpha^j`,
   `M = [A | B]` and `x = [e1 | e2 + Delta m]`.

Because `h` binds the witness (an Ajtai commitment is binding for short vectors under SIS) before the challenges
exist, a ciphertext that is not the encryption of the committed `m` passes check 4 for at most `n + K` values of
each alpha, out of 2^64; with three alphas the chance is below 2^-156 per attempt (two gave 2^-104, which a prover
could grind by re-randomising `h`; the second review pointed this out). `rho` (4,096 ternary entries) makes `h`
statistically hiding by the leftover hash lemma, which needs the collision entropy of `rho`, not its Shannon entropy:
CBD(1) has collision entropy -log2(1/16 + 1/4 + 1/16) = 1.415 bits per entry, so 5,796 bits against a 4,096-bit `h`
plus a 256-bit margin.

The verifier fixes the trace height from the parameters and rejects any other. Plonky3 reads the height from the
proof and accepts any multiple of the periodic columns' length, so without this check a prover could submit a
trace several times taller: the public columns would repeat, and the witness would become the sum of the copies,
with every bound multiplied (the independent review found this; a test now builds such a proof and checks that it
is refused).

### 13.2 Why this shape

The encryption is an n x n matrix product. Proving it entry by entry needs about n^2 = 16.7 million constraints for
n = 4096, which is too slow on a phone. Check 4 replaces it with one random linear combination: the prover and the
verifier each compute the `v_i(alpha)` (n^2 multiplications, outside the proof), and the proof only sums
`r_i v_i(alpha)` over n rows. The trace has 2n + 2K + 4096 rows (16,384 for n = 4096) and 76 columns.

For this to work the encryption has to live in the STARK field, so the proven schemes use the Goldilocks prime
`q = 2^64 - 2^32 + 1` (`lwe-regev-v1:n4096-goldilocks`; it is also 1 mod 2^20, as the tally needs). n = 4096 with
log q = 64 is well inside the HE Standard's 128-bit bound. The cost is less room for noise flooding than with
log q = 100 (section 13.5).

The proof system is a univariate STARK with Plonky3's hiding FRI and Merkle commitments, so it is zero-knowledge;
the prover seeds both sources of masking randomness with 256-bit secrets. Challenges live in the degree-5 extension
of Goldilocks (320 bits). FRI uses blowup 8, 56 queries and 20 bits of query grinding. Plonky3's own calculator
(`security::security_report` test) gives 128 bits of conjectured soundness, capped by Keccak's collision resistance,
and 103 bits proven (list decoding). With the quadratic extension and 40 queries of the first version it gave 107
and 75: the "about 136 bits" stated earlier was wrong.

Binding of `h` rests on SIS/ISIS with 64 rows (plus the three alpha equations) over 2^64 and witness entries up to 31.
With 32 rows the review's core-SVP estimate was about 2^92 classical and 2^83 quantum; 64 rows double the number of
equations an attacker must satisfy. The exact figure still needs the lattice estimator (section 13.6).

### 13.3 Measurements (one core)

| n | Prove (native) | Verify (native) | Prove (WebAssembly) | Verify (WebAssembly) | Proof | Ballot |
| --- | --- | --- | --- | --- | --- | --- |
| 1024 | 2.2 s | 0.04 s | | | 277 KiB | 8 KiB |
| 4096 | 5.0 s | 0.48 s (0.15 s with A in memory) | to re-measure | to re-measure | 297 KiB | 32 KiB |

The stronger parameters (64-row commitment, degree-5 extension, 56 queries) roughly doubled proving time and proof
size compared with the first version (2.9 s and 154 KiB at n = 4096).

Verification is dominated by expanding A from its seed (about 134 MB of SHAKE128 output for n = 4096). A node that
keeps A in memory for an election (128 MiB) should verify in about 0.1 s; to be measured.

### 13.4 Where the proof is checked

- **Consensus, on Universitas:** the Besu fork has a ballot-proof precompile at `0xBA11` that calls the same Rust
  verifier through JNA. `StarkBallotVerifier` calls it, and `EncryptedElection.castBallot` refuses a ballot whose
  proof fails. The verifier needs the public key, which is too large for storage slots, so organisers or trustees
  store it once per election as contract code (`storePublicKeyChunk`, `sealPublicKey`, checked against the hash
  fixed at creation, at most 96 chunks), and the precompile reads it from those contracts in the world state. An
  election keeps the verifier its scheme had when it was created.
- **What the chain's check refuses:** any parameter set other than n4096-goldilocks, keys not built on the common
  reference string (the matrix A is derived from a fixed label per parameter set, so every validator keeps it in
  memory), zero or more than 64 candidates, inputs of the wrong size and proofs of the wrong shape, all before the
  heavy work. The second review showed that without this a caller could choose n and make every validator work for
  minutes on one call.
- **Chains without the precompile (the anvil devnet):** the proof goes into a `BallotProof` event, and the SDK's tally
  checks every counted ballot's proof and leaves out ballots without a valid one (tested: a voter who re-votes
  directly with an unproven ballot is left out). Trustees must load the proof module to tally.
- **Relayer:** the API also refuses to relay a ballot without a valid proof, before paying for it.
- **Cost:** about 0.15 s of CPU per ballot on each validator with A in memory (0.5 s without; about 0.2 s with 64
  candidates). The precompile charges 9,000,000 gas plus 8 per input byte plus 60,000 per key chunk, about 60 million
  gas per second of verification. A proven ballot transaction with 2 candidates uses about 19 million gas (the relayer
  asks for a limit of about 25 million): about 12 million for the precompile, 5 million of calldata (EIP-7623's floor
  is lower here and does not apply) and the rest for execution and logs. The example genesis uses a 100 million gas limit: about three ballots per 2-second block,
  roughly 5,000 an hour. The relayer account must be exempt with a per-block quota above one ballot.
- **One matrix A for all elections.** The chain's check accepts only keys built on a common reference string (A is
  derived from a fixed label and the parameters), so validators can keep A in memory. This is sound for LWE (many
  secrets with one public A is standard, and nobody chose A), but the lattice never changes: any expensive
  preprocessing an attacker does against A is paid once and reused against every key and ballot for the life of the
  system, which is why Kyber and FrodoKEM derive A per key. Rotating A means registering a new scheme (a new label),
  which the scheme registry already supports; a rotation every few years is a reasonable policy to state.

### 13.5 Noise-flooding margin and the choice of Goldilocks (decision of 22 December 2026, corrected after review)

**Decision:** keep `q = 2^64 - 2^32 + 1` with flooding bounded by 2^40, and justify the small margin with a
Rényi-divergence argument instead of the statistical-distance argument. The independent review corrected the
first version of this section; the figures below are the corrected ones.

**The setting.** Each trustee publishes `d_i = c1 S_i + f_i` once. The textbook "noise flooding" proof asks that
`d_i` be statistically indistinguishable from a value that does not depend on `S_i`, which needs `f_i` to exceed the
tally noise `e` it hides by about 2^40. That proof is written for many decryptions under one key. Our protocol uses
each key once: fresh key shares per election, and one partial decryption per trustee, of the encrypted total. The
contract enforces one partial per trustee per election (`AlreadyPublished`); the library's `decryptOnce` refuses a
second, different decryption with the same share and can destroy it, but the trustee software has to use it, and
nothing on chain stops a trustee from reusing a key share in another election.

**The flooding.** `f_i` is a rounded Gaussian with standard deviation `sigma = 2^37` (`floodBits - 3`), cut at
`2^40 = 8 sigma`. The cut changes the distribution by less than 2^-49 per value, which is added to the bounds below
as a statistical-distance term; the Rényi bound is for the uncut Gaussian (a cut distribution has infinite
divergence from a shifted one, so the cut must be handled this way).

**The margin assumes honest noise, and a coordinated group can shrink it.** The proof bounds each voter's own
noise (|e| <= 31, ternary r), not how the noise of many ballots adds up. Honest noise is random and adds like a
random walk; colluding voters who all pick e1 = +31 make it add coherently. For the rector-election weights the
tally noise can then reach about 2^31, so `sigma / |e|` falls to about 2^6 and `R_2` to about 1.004, a statistical
distance near 0.04 by Pinsker: no meaningful decisional bound. Even uncoordinated voters at the maximum noise are
about 2^2.8 noisier than honest ones. The worst case the proof allows is the one to plan for, which is a further
reason to adopt the multi-party decryption below; a tighter error range in the proof (for example |e| <= 21, the
sampler's own bound) helps a little.

**For honest voters, the margin depends on the electorate.** The tally noise is the weighted sum of the ballots' noise, about
`359 * sqrt(sum of the squared points)`. For the rector-election example its standard deviation is about 2^23, so
`sigma / |e|` is about 2^12 to 2^14 (not 2^15 as first stated: the earlier figure used 2^40 as the width). For a
committee of three voters, whose points are large, the margin falls to about 2^8. Small electorates should use a
lower `precision` (fewer points per voter, so less tally noise) or the multi-party decryption below.

**The Rényi-divergence argument.** Rényi divergence replaces statistical distance in lattice security proofs
(Bai, Langlois, Lepoint, Stehlé and Steinfeld, ASIACRYPT 2015) and underlies threshold LWE schemes with small
flooding for a bounded number of decryptions (for example Boudgoust and Scholl, ASIACRYPT 2023). For a shift `e`
and Gaussian flooding with standard deviation `sigma`, `R_2(e + D_sigma || D_sigma) = exp(e^2 / sigma^2)`. With
`sigma / |e| ~ 2^12` per value, K slots, T trustees and one decryption per key:

    R_2 ~ exp(K * T * 2^-24) = 1 + about 2^-20.4   (K = 4, T = 3)

What this gives, stated carefully:

- **Search problems** (recover a key share, decrypt a single ballot): with Rényi divergence of order `a`,
  `P_real <= (R_a * P_ideal)^(1 - 1/a)`. Order 2 gives `P_ideal >= P_real^2 / R_2`, a square root; but `R_a` for a
  Gaussian shift is `exp(a e^2 / (2 sigma^2))`, still close to 1 for large orders (about 1.0007 at `a = 2^10` with
  honest noise), so the exponent `1 - 1/a` is close to 1 and almost no security is lost. The first version of this
  section said the square root halves the bit security; that was the order-2 bound only, and too pessimistic.
- **Decisional privacy** (telling which way someone voted): this argument does not give a strong bound. Pinsker's
  inequality turns `R_2` into a statistical distance of about `sqrt(ln R_2 / 2)`, roughly 2^-10.7 per election,
  which is weak. Ballot privacy against an adversary who sees the partial decryptions therefore rests on the
  information bound below and on single use of keys, not on this argument.
- **It assumes the tally noise is bounded,** which needs every counted ballot to be proven valid (sections 13.1 and
  13.4): an unproven ballot can carry arbitrary noise.

**What one partial decryption can leak at most.** One published value per slot gives at most about
`log2(q / 2^40) = 24` bits about a secret column of 4,096 ternary entries (about 6,500 bits of entropy), far from
enough to recover a key share.

**The clean fix, if the committee requires a statistical margin.** Threshold decryption without published partials:
the trustees round the result jointly in a small multi-party computation, so no `d_i` is ever public. It keeps
Goldilocks and removes the flooding question altogether.

**Why Goldilocks, as a real-world optimisation.**

- **Native arithmetic:** values fit a 64-bit register, and the special form `2^64 - 2^32 + 1` makes reduction a few
  shifts and additions. That suits phones and WebAssembly, which have fast 64-bit integers.
- **The proof field is the encryption field:** the validity proof does the LWE arithmetic natively. A modulus near
  2^100 would need non-native arithmetic inside the proof, with many more constraints per operation.
- **Smaller ballots:** 8 bytes per element instead of 13, so an n = 4096 ballot is 32 KiB instead of 52 KiB (measured).
- **Mature tooling:** Goldilocks is the field of Plonky2 and Plonky3 and of several production zero-knowledge
  systems, so optimised and reviewed implementations exist.
- **Security headroom where it matters most:** n = 4096 with log q = 64 is far inside the HE Standard's bound for
  128-bit security, so the LWE problem has a wide margin; the narrow margin is only in flooding.

The default scheme for elections without proofs is now the hybrid `n4096-q100 + n4096-goldilocks`. The earlier
default paired n4096-q100 with n2048-q54, whose flooding was no larger than the tally noise; n2048-q54 is kept only
for benchmarks.

### 13.6 Still open

- Private weights and eligibility (Merkle membership and nullifier inside the same proof), for the group hiding of
  sections 5 and 6.
- Proofs for the hybrid scheme: both shares, under two keys, summing to a one-hot vector.
- Proof of correct partial decryption for trustees: done, section 15.
- The SIS parameters of the commitment (64 rows over Goldilocks for vectors of length 16,384 with entries up to 31)
  need the same lattice-estimator check as the encryption.
- The proof binds the election id but not the contract or chain id; two EncryptedElection deployments with the same
  election ids would accept each other's proofs.
- Multi-party decryption without published partials (section 13.5).

## 14. k-of-m trustees (December 2026)

*Section 15.2 replaced the uniform additive pieces described in 14.2 by one short key per set, so that each set's
partial decryption can be proven and a dealer who sends a wrong piece can be named. The set structure, the contract
rules and the reasons for avoiding Shamir sharing below still hold.*

Code: `packages/pqballot/src/threshold.ts`; contract `EncryptedElection` (`Config.threshold`,
`publishSetPartialDecryption`); test `apps/api/test/encrypted.test.ts` runs a 2-of-3 election to the end with one
trustee absent.

### 14.1 Why not Shamir

Shamir sharing of the secret over Z_q reconstructs `c1 S = sum_j lambda_j (c1 s_j)` with Lagrange coefficients
`lambda_j` that are arbitrary elements of Z_q. The flooding noise in each partial is multiplied by `lambda_j` too, so
the sum is noise of size q, and decryption fails. The usual fix multiplies everything by `Delta = m!` to make the
coefficients integers; that still multiplies the noise by up to about `(m!)^2`, which the Goldilocks parameters
(about 43 bits of decryption margin, 40 of them flooding) cannot absorb.

### 14.2 Replicated additive sharing

For each set T of `m - k + 1` trustees (there are `C(m, k - 1)` of them), every trustee i splits its key share
`S_i` into additive pieces `S_i = sum_T S_i^T` over Z_q, all but one uniformly random, and sends `S_i^T` to every
member of T. Trustee j keeps, for each set it is in, `R_T = sum_i S_i^T`; then `S = sum_T R_T`.

- **Any k trustees decrypt:** every set has `m - k + 1` members, so it cannot avoid all of k trustees. For each
  set, one present member (the lowest-numbered) publishes `d_T = c1 R_T + f_T`; adding the `d_T` gives `c1 S` plus
  `C(m, k - 1)` flooding terms, and decryption is the same as before.
- **Fewer than k learn nothing:** k - 1 trustees miss exactly one set (the other `m - k + 1`), and that set's
  pieces are uniformly random given everything else they hold, so `S` stays hidden.
- **Each piece is used once:** the contract accepts one partial per set (`setPartialHashOf`), so the single-use
  premise of the flooding argument (section 13.5) holds per set; a second partial with fresh noise could be
  averaged with the first.
- **Transport:** the pieces travel sealed through the chain (section 16).

### 14.3 Contract rules

- `threshold` k (0 means all m), `m <= 16`, `C(m, k - 1) <= 64`.
- Every one of the m trustees confirms the key before voting, as before (absence matters only at decryption).
- After voting, k agreeing sum commitments are needed before any partial; one disagreeing commitment disputes.
- `publishSetPartialDecryption(electionId, setMask, share)`: the caller must be in the set, the set must have
  `m - k + 1` members, and each set is published once. The result needs one partial per set and k agreeing totals.

### 14.4 Measured (TypeScript, one core, n = 4096 over Goldilocks, 2 candidates, one ballot)

| k of m | Sets | Noise bits (budget 43) | Data each dealer sends | Summing per trustee | All partials |
| --- | --- | --- | --- | --- | --- |
| 2 of 3 | 3 | 37 | 128 KiB | 29 ms | 4.4 s |
| 3 of 5 | 10 | 40 | 194 KiB | 153 ms | 4.1 s |
| 4 of 7 | 35 | 40 | 266 KiB | 652 ms | 4.0 s |
| 5 of 7 | 35 | 39 | 200 KiB | 454 ms | 4.8 s |

Each extra set adds one flooding term, so the noise grows as the square root of the number of sets. With a full
tally the ballots' own noise adds to it. Since the seventh review the contract allows at most 6 sets (section 15.3),
so of these rows only 2 of 3 is still allowed; the library still handles up to 64 for schemes without proofs.

### 14.5 Still open

- **No verifiable sharing:** done in section 15.2: every piece is now a short key share with a public half, and a
  holder who receives a piece that does not fit it can name the dealer.
- **Re-sharing:** replacing a trustee means dealing again before the election starts.
- **Partials are not proven correct:** done in section 15.

## 15. Proof of correct partial decryption (December 2026)

Code: `crates/pqballot-stark/src/partial.rs` (Rust), `provePartialDecryption` and `verifyPartialProof` in
`@universitas/pqballot`; contract `EncryptedElection` (`registerKeyShares`, `publishProvenPartialDecryption`) with
`StarkBallotVerifier.verifyPartial`; the Besu precompile at `0xBA12`. Tests: `partial::tests` (Rust),
`test/partial-proof.test.ts`, the contract suite, and the API's devnet elections with all trustees and with 2 of 3.

### 15.1 Statement

Public: the key share's public half `B = A S + E` (registered before voting), the agreed encrypted sum `(c1, c2)`,
the published partial `d`, the election, the trustee's address and the set (0 when every trustee decrypts).
Secret: `S`, `E`, the flooding noise `f` and the commitment randomness `rho`. For every slot l the proof shows:

1. every `S_jl` is ternary and every `E_il` is in [-31, 31];
2. `f_l` is written with 8 signed base-32 digits, so `|f_l| <= 2^40 - 1` (the sampler now cuts strictly below 2^40);
3. for three challenges alpha, `sum_i alpha^(o_l + i) B_il + alpha^(o_l + n) d_l = sum_j S_jl alpha^(o_l) v_j(alpha)
   + sum_i alpha^(o_l + i) E_il + alpha^(o_l + n) f_l`, with `v_j(alpha) = sum_i alpha^i A_ij + alpha^n c1_j` and
   `o_l = l (n + 1)`.

It uses the ballot proof's AIR unchanged (section 13): the same row kinds, running sums and Ajtai commitment `h = G u`
that fixes the witness before the alphas are drawn from `h` and every public input. Only the periodic columns differ.
Two slots go into one proof part (32,768 rows at n = 4096); more candidates mean more parts.

**Why B fixes S.** Point 3 only says that some short `(S, E)` gives `B`. With A square and S ternary, a second pair
`(S', E')` would make `A (S - S')` short, a short vector in a lattice of A that LWE rules out; so the proven partial
is the decryption with exactly the key share the trustees confirmed. This is why the shares must be short, and why
section 15.2 changed the sharing for k-of-m trustees: a uniform piece `R` has no short public half, and with a square
A any `R' = A^-1 (B - E')` would fit `B`.

### 15.2 One short key per set

For k-of-m trustees each set T of m - k + 1 trustees now has an ordinary key share `(R_T, B_T = A R_T + E_T)`,
generated by its lowest-numbered member and sent to the other members. The election key is `sum_T B_T`, so the
secret is `sum_T R_T`.

- **Any k decrypt:** each set has a present member, who publishes `c1 R_T + f_T` with a proof against `B_T`.
- **k - 1 learn nothing:** they miss at least one set entirely, and that set's dealer is honest by definition (it is
  a member), so `R_T` is protected by LWE behind `B_T`.
- **A wrong piece is caught and attributed:** each member checks `B_T - A R_T` is small (`checkKeyShare`, in
  WebAssembly or TypeScript) and `combineThresholdBundles` throws `BadDealerError` naming the dealer. The recipient
  can then prove it to everyone: section 17.
- **Cost:** the joint secret is a sum of up to C(m, k-1) ternary keys, like an n-of-n election with that many
  trustees; the measured noise stays within the budget (section 14.4 for the flooding part, which dominates).

### 15.3 What the proof leaves open: bounded noise

A proof bounds every `f` but lets the trustee choose it. A trustee who publishes s partials can therefore move every
decrypted slot by up to `s * (2^40 - 1)`, in the direction it likes. Decryption with Goldilocks has `Delta/2 = 2^43`.
A forged result has to land close to another multiple of Delta, or it shows as large noise. Two rules make that
impossible within the bound:

- ~~A trustee may be in at most 6 sets~~ (the first version of this rule). The seventh review (January 1, 2027)
  showed that it bounds one trustee but not a group: k - 1 trustees, who cannot decrypt, are members of every set but
  one, so with 21 sets (6 of 7) three trustees published 15 partials at the bound and moved a total by one point, and
  one trustee alone could push the noise out of range so that no result could be proven (section 20.6).
- **An election has at most 6 partials in all** (`MAX_SETS = 6`; C(m, k - 1) <= 6). Whoever publishes them, every
  slot then moves by less than `6 * 2^40`, and the ballots' own noise stays below `1.6 * 2^40` (section 20.5), so the
  noise is always below `2^43 - 2^12`, under half a point: rounding gives the true total whatever the trustees do, and
  an honest result always fits. Allowed: n of n and 2 of n up to 6 trustees, and 3 of 4. Refused: 3 of 5, 4 of 5 and
  anything larger. More trustees would need a smaller flooding bound per partial (less margin for the key shares,
  section 13.5) or a smaller plaintext modulus (smaller totals).
- **The tally refuses a result whose noise reaches the budget** (`decryptResult`). For schemes without partial
  proofs it still refuses noise within one bit of the budget, as a sign of tampering.

### 15.4 Measurements (one core, n = 4096, chain parameters, A in memory)

| Candidates | Prove | Verify | Proof |
| --- | --- | --- | --- |
| 2 | 10.1 s | 0.21 s | 311 KiB |
| 8 | 38.3 s | 0.78 s | 1,260 KiB |

Proving is linear in the number of parts (two candidates each). It runs once per trustee (or set) per election, on
the trustee's computer, so 64 candidates would take about 5 minutes.

### 15.5 Where the proof is checked

- **On Universitas:** `publishProvenPartialDecryption` passes the key share, the sum and the proof to the scheme's
  verifier, which calls the precompile at `0xBA12` (the address after the ballot-proof precompile). The contract first
  checks the key share against the registered hash and the sum against the agreed hash, and refuses unproven
  partials. Gas: 4,000,000 plus 32 per input byte, about 17 million for two candidates, plus about 7 million for the
  calldata.
- **On chains without the precompile:** the proof and the key share go into `PartialDecryptionProof`, and
  `verifyEncryptedResult` checks every published partial (`partialProofsChecked`); a partial without a valid proof
  is reported and the check fails.
- **Before voting:** the organiser registers the key shares' hashes (`registerKeyShares`), once and before any
  trustee confirms the key; trustees confirm only after checking that the joint key is the sum of exactly those
  shares.

### 15.6 Still open

- The 2^40 noise bound and the 6-sets rule rest on the Goldilocks margin; a lattice-estimator run should confirm the
  parameters together (sections 13.6 and 7).
- Key shares travel to the members of a set through the chain, sealed with ML-KEM and AES-GCM: section 16.
- A member who reveals its set's key share publicly breaks that set, as any trustee who leaks its share would.
- Partial proofs for the hybrid scheme, as for its ballots.

## 16. Private channel for trustees' key shares (December 2026)

Code: `packages/pqballot/src/channel.ts` (`newChannelKeys`, `sealKeyBundle`, `openKeyBundle`); contract
`EncryptedElection` (`registerChannelKey`, `postKeyBundle`); SDK `encryptedElectionChannelKeys`,
`encryptedElectionKeyBundles`. Tests: `test/channel.test.ts`, the contract suite, and the API's 2-of-3 devnet
elections, which now deal every key share through the chain.

**Flow.** Before any trustee confirms the key, each trustee makes a fresh ML-KEM-768 key pair for the election and
registers the 1,184-byte encapsulation key. Each dealer seals the bundle for every member of the sets it deals and
posts it with `postKeyBundle` from its own account (once per recipient). Each recipient reads its bundles from the
log, opens them and checks every key share against its public half (section 15.2). It keeps its 64-byte channel
seed until it has confirmed the election's key, because a complaint about a dealer reveals it (section 17), and then
destroys it.

**Construction.** ML-KEM-768 (FIPS 203) gives a fresh 32-byte secret per bundle; HKDF-SHA256 with the KEM
ciphertext as salt and the context as info gives the AES-256-GCM key; GCM encrypts the bundle with a random 12-byte
nonce and the context as associated data. The context is the chain id, the contract, the election and the dealer's
and recipient's indexes, so a bundle cannot be replayed to another trustee, election or deployment. ML-KEM's
implicit rejection means a wrong key yields a wrong secret, which GCM then refuses.

**Why on chain.** The log gives every trustee the same copy, keeps the record of who dealt what (needed to name a bad
dealer), and authenticates the sender by its account. That signature is ECDSA and so not post-quantum, but it only
has to resist forgery until the key is confirmed, days later; confidentiality, which has to last as long as ballot
secrecy, rests on ML-KEM alone. A sealed bundle with six key shares at n = 4096 and 2 candidates is about 50 KiB.

**Still open.** A trustee whose decapsulation key leaks later exposes the shares sealed to it; deleting it after
the shares are checked limits that window, and the shares themselves are also destroyed once the result is final.

## 17. Complaints about dealers (December 2026)

Code: `packages/pqballot/src/complaint.ts` (`judgeDealing`, `complaintSets`); `crates/pqballot-stark/src/complaint.rs`
(the same judge for the chain); contracts `TrusteeComplaints` and `EncryptedElection.failSetup`; Universitas precompile
`0xBA13`; SDK `complainAboutDealerCalldata`, `dealingComplaints`. Tests: `test/complaint.test.ts` and
`test/complaint-vector.test.ts` in the package, the Rust crate's tests, `test/TrusteeComplaints.t.sol`, the API's
devnet test (a bad dealer and a false complaint, both named), and the Besu precompile test.

**The problem.** Section 14.2 lets a member see that a dealer sent it a wrong share, but only the member: a bare claim
would let a dishonest trustee blame an honest dealer, and an honest member could not prove anything to the others.

**The complaint.** The member (the recipient) reveals its channel seed for the election, the 64 bytes `d || z` that
ML-KEM-768 key generation is deterministic in (FIPS 203, KeyGen_internal). Everything else is already on chain or
registered there by hash: the recipient's encapsulation key, the sealed bundle the dealer posted from its own account,
and the hash of every set's public share. From the seed anyone can:

1. rebuild the recipient's keys and check that the encapsulation key is the registered one (else the complaint is
   refused, not judged: a wrong seed proves nothing);
2. open the sealed bundle as the recipient would (ML-KEM decapsulation, HKDF-SHA256, AES-256-GCM with the context of
   section 16);
3. check the bundle: format `UVTD2`, the election's m and k, the dealer's own index, and exactly one share for each set
   the dealer deals to the recipient (those whose lowest member is the dealer and which contain the recipient);
4. check each share against its set's registered public share: `|B - A S| <= eta_e` with `S` in `[-eta_s, eta_s]`.
   The range check on `S` is new in `keyShareError`/`key_share_error` too: a share with large entries might fit `B`
   but could never be proven in a partial decryption (section 15.1).

Any failure in steps 2 to 4 names the dealer: the bundle is the dealer's statement, signed by its account, and a
genuine seed opens what was really sent. If every check passes, the complainer is named. There is no third outcome
for a judged complaint.

**Why the setup always ends.** The seed opens every bundle sealed to the complainer, so after a complaint the shares of
all its sets are public. The election cannot go on safely whatever the verdict, so `TrusteeComplaints` calls
`failSetup`, which fails the election with reason `BadDealer`, `FalseComplaint` or (below) `DealingDisputed`, and records
`faultyTrusteeOf`. The organisation then sets up a new election without the trustee at fault. A complaint is only
possible while the complainer has not confirmed the key, so it can never stop an election once voting has started
(voting waits for every confirmation).

**Where it is judged.** On Universitas, `StarkBallotVerifier.judgeDealing` calls the precompile at `0xBA13`, which runs
`complaint::judge_chain` (chain parameters only, public shares on the CRS). Without a judge, as on a test chain, the
election fails as `DealingDisputed` and the `DealingComplaint` event carries the evidence: `dealingComplaints` in the
SDK runs the TypeScript judge on it and names the trustee. The two judges give the same verdicts on the committed
vectors (`testdata/complaint`).

**Cost (one core, n = 4096, chain parameters, A in memory).** 0.2 s for two sets of two candidates (146 KiB of input,
about 12.7 million gas), 0.3 s for two sets of eight (578 KiB, about 26.5 million gas). The gas is 8,000,000 plus 32 per
byte, about 60 to 80 million gas a second. An election has at most 6 sets (section 15.3), so the largest complaint, six
sets of eight candidates, comes to about 90 million gas with its calldata: under the 100 million gas block limit, but
not by much.

**Still open.** A dealer who posts no bundle at all is a liveness failure, not a judged fault: the organiser cancels
and sets up again. A public share that does not decode is refused rather than blamed on its dealer, because the
organiser registers the hashes.

## 18. Measured on four validators (December 2026)

On the 4-validator Universitas network (docs/network-benchmark.md), a proven ballot at n = 4096 with 2 candidates took
7 to 9 s to prove, about 5 s from relaying to inclusion and about 19.8 million gas; a proven partial decryption took
about 15 s to prove and 25.7 million gas. The pool's transaction size limit has to be raised from Besu's 128 KiB
(`--tx-pool-max-tx-bytes=4194304`), or no proof reaches the precompiles. Two proven ballots fit a relayer's default
60 million gas block quota, so a large election needs a quota raised by decision for its duration, and each voter's
ballot and proof are about 333 KB of calldata that every validator stores.

## 19. Anonymous weighted ballots (December 2026)

Code: `crates/pqballot-stark/src/anon.rs` (the proof), `contracts/elections/AnonymousBallots.sol` (registration,
trees, casting), `contracts/libraries/Poseidon2Goldilocks.sol` (generated by `scripts/gen-poseidon2-sol.py`),
`packages/pqballot/src/anon.ts`, the SDK's `anonymousStatement`, `anonymousClassLeaves` and `anonymousElectionSum`,
the API's `/relay/anonymous-ballot`, and the Besu precompiles at `0xBA14` (proof) and `0xBA15` (Poseidon2). Tests:
`anon.rs` (8, among them 6 dishonest provers), `test/AnonymousBallots.t.sol` (9), `packages/pqballot/test/anon.test.ts`
and `apps/api/test/encrypted-anonymous.test.ts` (a whole election on the devnet through the relayer).

### 19.1 What changes against section 5

1. **Classes, not groups.** A voter's weight becomes points as before, `floor(weight * P / eligibleWeight)`. All voters
   with the same points form one weight class (at most 8 per election; the reference university has 3). The contract
   reads the weight from the snapshot itself, so nobody can register a voter in the wrong class, and each class's size
   and points are public: anyone can check them against the electorate.
2. **Registration.** Before voting starts, each eligible voter registers one leaf `Poseidon2(s, LEAF)`, where the
   32-byte secret `s` is derived from a signature the voter's wallet makes over a fixed message, so it can be
   recomputed on any device. The contract inserts the leaf into its class's Merkle tree (depth 16, up to 65,536 voters
   per class). The registration is public and names the voter; nothing later links it to a ballot.
3. **The ballot names no voter.** Anyone may submit it (in practice the relayer, which then is the sender). It carries
   a nullifier `Poseidon2(s, election, NULLIFIER)`: one ballot per voter, and a ballot with a nullifier already used
   replaces the earlier one, so re-voting still works.
4. **The weight is inside.** The key has one slot more than there are candidates. A ballot encrypts the class's points
   `W` on the chosen candidate (or nowhere, for a blank ballot) and `W` on the last slot, the turnout. The tally adds
   ballots with weight 1. The decrypted last slot is the turnout in points, which the quorum rule uses
   (`turnout * 10000 >= P * turnoutBps`; because of rounding down this is slightly stricter than the weight rule).
5. **The result.** Trustees submit the candidates' totals and the turnout. The contract checks that the totals add up
   to no more than the turnout, and the turnout to no more than the points of all registered voters.

### 19.2 Statement

Public: everything of section 13.1 with the voter replaced by the nullifier, plus the election's classes: each class
tree's root and points, the number of candidates, and `seq`, the number of ballots the chain already holds for this
nullifier (section 19.6; both go into the statement digest, so a proof fits only one position). Secret: the witness of section 13.1, the secret `s`, the class `g`, the Merkle path and the
leaf's position. The proof shows, besides 13.1 with `m` in `{0, W}` for the candidates and `m = W` for the turnout:

1. the class selector is one-hot over the 8 class rows, `W` equals the selected class's points, and the root computed
   from `Poseidon2(s, LEAF)` along the path equals the selected class's root;
2. the nullifier is `Poseidon2(s, election, NULLIFIER)` with the same `s` (both permutations read `s` from rows that a
   running sum ties together);
3. at most one candidate slot holds `W`.

The class selector is in the committed witness `u`, so it is bound before the challenges like the rest.

### 19.3 How Poseidon2 fits in the trace

Poseidon2 has width 8 over Goldilocks with Plonky3's round constants (8 full and 22 partial rounds, x^7). One round
per row: 2 + 16 permutations of 32 rows each (the nullifier, the leaf, then one per tree level), 576 rows of the
16,384. Two auxiliary columns per lane hold `(s + rc)^3` and `(s + rc)^7`, so every constraint stays at degree 3 and
the FRI parameters of section 13.2 are unchanged. The trace grows from 76 to 116 columns; Plonky3's calculator gives
the same 128 bits conjectured and 103 bits proven. A Merkle compression is the first half of the permutation of
(left, right), with no domain tag; the leaf and nullifier permutations fix their other lanes to tags and zeros.

### 19.4 Measured (one core, n = 4096, chain parameters)

| | Public-weight ballot (section 13) | Anonymous ballot |
| --- | --- | --- |
| Prove, native | 5.1 to 5.4 s | 6.2 to 6.3 s |
| Prove, WebAssembly (Node 22) | about 9 s | 12.8 s |
| Verify, chain (A in memory) | 0.13 s | 0.13 s |
| Proof | 294 to 297 KiB | 314 to 315 KiB |
| Ballot | 32 KiB | 32 KiB (one more slot) |

Registration costs about 520,000 gas where the chain has no Poseidon2 precompile (16 Poseidon2 compressions at about
32,000 gas each in Solidity); on Universitas the precompile at `0xBA15` charges 600 gas per compression. The tally
noise improves: the sum is no longer weighted, so its noise grows with the number of ballots, not with their weights
(section 13.5's worry about small committees goes away for anonymous elections).

On the 4-validator Universitas network (December 31, 2026, both precompiles live; details in
`docs/network-benchmark.md`) an anonymous election of 4 voters in 3 classes was decided with the expected totals and
turnout. Registration cost 0.30 to 0.68 million gas (more for a class's first voter, who starts its tree), an
anonymous ballot 19.7 to 19.8 million gas (the same as a public-weight proven ballot), and each proven partial
decryption 44.2 million gas for the three slots. The relayer's quota (60 million gas per block, 2 billion per epoch)
therefore lets through about 3 anonymous ballots per block and about 100 per epoch: an election with thousands of
anonymous voters needs a quota of its own, decided by vote, of about 20 million gas per expected ballot.

### 19.5 What it does not hide, and what stays open

- **Who registered** is public, as is each class's size. That is the point (anyone can check the classes), but a
  class of one voter is no secret: whoever registered alone in a class is known to have that class.
- **The totals reveal counts per class.** Every decrypted total is a sum of public class points, so it can usually
  be split back into how many voters of each class it holds: with the rector example's points (300,000, 33,333 and
  37,500; classes of 2, 3 and 4) all 60 possible turnouts are different sums. The turnout therefore tells how many of
  each class voted, and each candidate's total how each class voted. In a class of one the voter's choice is then
  known. Hidden weights hide who cast which ballot while voting runs and keep the classes out of every ballot, but
  they do not hide the result per class. An election created with a hidden result (section 20) publishes only
  the outcome, which closes this for everyone but the trustees.
- **The network and the API.** The relayer sees the address that sends it a ballot, and an API that serves a device
  its own registration or its own class's leaves learns that device's account and class. A device should fetch
  every class's leaves (`GET /encrypted-elections/:id/anonymous/leaves`) and find its own leaf there, and send its
  ballot later, through another connection, or through a mix network.
- **Re-votes are visible per nullifier**: `ballotsCastWith` shows how often each (anonymous) nullifier has voted.
- **Duplicate leaves** are accepted, so one leaf may sit in two classes; class sizes then overstate the number of
  people, but no one gains a vote or weight. A uniqueness check would let an attacker register a victim's leaf
  first and lock them out.
- **Receipts** (section 9) remain: a voter who keeps the encryption randomness can still prove their vote.
- **Stuffing.** A ballot needs a registered leaf, and each eligible address registers once, so the number of ballots
  cannot exceed the number of registrations; weights cannot be inflated because the class's points are public and
  checked inside the proof.
- **Open:** the lattice estimator for the commitment (as in section 13.6), a phone measurement, and a relayer API
  that checks ballot proofs without expanding the key's matrix on every request (today each check costs a full
  verification, so a flood of well-formed ballots can keep the API busy).

### 19.6 Fixes from the sixth review (January 1, 2027)

A reviewer with no part in the design read `anon.rs`, the contracts, the TypeScript and the two precompiles. It
found the circuit, Poseidon2 and the Fiat-Shamir binding sound, and these faults, all fixed:

- **Replay over a re-vote (high).** A ballot's proof bound nothing that changes during voting, so anyone could copy
  a voter's first ballot from the log and submit it again after their re-vote, or twenty times to use up their
  re-votes. The statement now ends with the number of candidates and `seq`, the number of ballots the chain already
  holds for the ballot's nullifier; the contract passes the current count, so an older ballot no longer verifies.
  A voter reads `ballotStatementOf(electionId, nullifier)` just before proving.
- **Chains without a verifier (high).** There anyone may log anything under any nullifier. The tally now counts,
  per nullifier, the latest ballot whose own proof (the one logged in the same transaction) verifies for the
  position it was cast at, so junk logged later does not remove a vote. Junk can still use up a nullifier's
  re-votes there, so anonymous elections belong on chains with the verifier, as Universitas has.
- **Classes in arrival order (medium).** The first eight points values to register took the classes, and a voter
  with a ninth could never vote while still counting in the quorum. An organiser now fixes the classes when
  creating the election (`classPoints`), and points outside them cannot register; an empty list keeps the old
  behaviour for tests.
- **Key without a turnout slot (low).** The candidate count is in the statement and the proof requires one key
  slot per candidate plus the turnout.
- **Seed signature (low).** The seed now comes from an EIP-712 signature bound to the chain, the contract and the
  election, shown by wallets as structured data; the wallet must sign deterministically.
- **Prover panics (low).** The prover's C interface catches malformed input instead of aborting.

### 19.7 Allowances for large elections

An anonymous or proven ballot costs about 20 million gas, so the relayer's ordinary quota (60 million per block, 2
billion per 7,200-block epoch) passes only about 100 of them every four hours. `GasExemptionRegistry.grantAllowance`
gives one account a one-off budget of free gas for a time window, with an optional per-block cap, by a vote of the
registry's owner (the governance executor). The Universitas client draws a free transaction's gas limit from the
allowance only when the account's ordinary quota refuses it (or the account is not exempt at all), and lowers what
is left in the registry's own storage, so every validator agrees. `UniversitasClient.electionAllowanceGas` sizes
the grant: 9,200 anonymous voters, 10 % re-votes and a 20 % margin need about 251 billion gas, which is about 84
minutes of whole 100-million-gas blocks (2,506 blocks at 2 s), or about 2 hours 20 minutes at a 60-million cap per
block. On the 4-validator network a relayer with no exemption ran a whole anonymous election on an allowance alone; the
chain drew 81.9 million gas from it for four registrations and four ballots (`docs/network-benchmark.md`).

## 20. Hidden results (January 2027)

Section 19.5 showed that exact totals in an anonymous election can usually be split back into how many voters of
each class voted and how each class voted. An election created with `hiddenResult = true`
(`AnonymousBallots.createAnonymousElection`) publishes none of the totals: the chain records only the **outcome**,
one of

| code | outcome | fields |
|---|---|---|
| 0 | decided | the winner's index |
| 1 | low turnout | none (the quorum was not met) |
| 2 | tie | the two lowest tied indexes, a < b |
| 3 | no votes | none (the quorum was met but every candidate has 0) |

decided by the same rules as `EncryptedElection._decide`: low turnout first, then no votes, then a tie if the
largest total appears twice.

### 20.1 How

1. **Committed partials.** Each trustee (or each set, section 14) computes its partial decryption `d = c1 S + f` as
   before but does not publish it. It publishes Poseidon2 commitments, one per chunk of two slots:
   `C = Poseidon2(d_a, d_b, salt_0, salt_1, "PART", election, keyId, chunk)[0..4]`, with fresh 64-bit salts, and a
   STARK (`HiddenPartialAir`, crates/pqballot-stark/src/hidden.rs) that extends the partial-decryption proof of
   section 15: the public share satisfies `B = A S + E` with the registered key share, the trace rebuilds
   `d = c1 S + f` with `|f| < 2^40` in running sums, and one Poseidon2 permutation per chunk shows the commitment
   opens to that `d`. Precompile 0xBA16 checks it (`publishHiddenPartial`).
2. **Sealed openings.** The trustee seals its opening (the partial and the salts) to every other trustee with the
   private channel of section 16 (ML-KEM-768, AES-256-GCM, a separate label `universitas-hidden-opening-v1`), and
   posts it in the same transaction. Only trustees can open it.
3. **The outcome proof.** Anyone holding every opening (in practice any trustee) proves the outcome with a second
   STARK (`TallyAir`). It takes the openings as witness and:
   - recomputes every commitment and checks it equals the published one;
   - for each slot sums the partials over the sets and writes `c2 - Σ d = T·Δ + ν` with `T` in 20 bits and
     `-2^43 <= ν < 2^43` (a 44-bit decomposition), so `T` is the slot's total (section 20.5);
   - checks the outcome with range and zero checks whose coefficients the verifier builds from the claimed outcome:
     the quorum (`turnout · 10,000 ≥ precision · turnoutBps`, or its failure), the turnout not above the cast points,
     no candidate above the turnout, the winner strictly above every other candidate (or the tie, or all zero).
   The public values are a digest of the statement: the outcome, cast points, precision, quorum and every partial's
   key id and commitments in publication order, exactly as `AnonymousBallots.outcomeStatementOf` builds it. So a
   proof for one election, set of partials or outcome does not verify for another. Precompile 0xBA17 checks it
   (`submitHiddenOutcome`), and the contract then calls `EncryptedElection.decideHidden`.
4. **Without an on-chain verifier** (other chains) both proofs go into the log, and the election is decided only when
   k trustees submit the same outcome; `verifyHiddenResult` in the SDK (and `GET /encrypted-elections/:id/verify`)
   checks every proof from the log.

### 20.2 Who learns what

- **Voters, the public, validators, the API:** the outcome only. Not the totals, not the turnout, not a margin.
- **Every trustee** receives every opening and so can compute the exact totals alone. ~~This adds no new trust~~:
  the seventh review pointed out that before, the totals needed k trustees together (all of them when k = m), and
  exact totals show how each class voted (section 19.5). So one trustee now learns that. Sealing the openings only to
  one designated prover narrows it to that prover; hiding the totals from every trustee needs the outcome computed
  under encryption (multi-party computation among the trustees), which is further work.
- **The quorum** is public as a yes or no, and the cast points (registered voters' points) stay public as before.

### 20.3 Measured (this machine, n = 4096, chain parameters, `hidden-vector bench`)

| Candidates | Committed partial: prove | verify | proof | Outcome: prove | verify | proof |
|---|---|---|---|---|---|---|
| 2 | 13.95 s | 0.30 s | 634 KiB | 0.64 s | < 0.01 s | 223 KiB |
| 4 | 22.84 s | 0.50 s | 958 KiB | 0.73 s | < 0.01 s | 224 KiB |

A committed partial costs about twice the public one of section 15 (the Poseidon2 rows and the wider trace). The
outcome proof is small and fast because its trace has only a few hundred rows; its size is mostly the FRI queries.
Gas is priced per input byte (32 gas a byte plus 4 million), as the partial-proof precompile. On the four-validator
network (January 1, 2027; docs/network-benchmark.md) a hidden-result election of 4 voters was decided with only the
outcome recorded: each committed partial cost about 45 million gas and 35 s to prove in WebAssembly, and the
outcome proof 19.3 million gas and 0.21 s.

### 20.4 Limits and open points

- The outcome needs every set's partial: a missing trustee set still fails the election, as in section 14.
- A trustee who refuses to seal its opening to the others, or seals garbage, blocks the outcome proof while its
  commitment stands. Its opening can be checked against its commitment by the other trustees, so it is caught, but
  the contract cannot tell; a complaint like section 17's for openings is further work.
- Without an on-chain verifier, trustees who submit different outcomes leave the election Disputed
  (`decideHidden` with code 4), as `submitResult` does for public results.

### 20.5 Why no group of trustees can move or block a total

For one slot, `v = c2 - Σ d_i = T·Δ + e_b - Σ f_i`, where `e_b` is the ballots' own noise and `f_i` the flooding noise
of partial i, which its proof bounds by `|f_i| < 2^40` but lets its publisher choose.

- **The ballots' noise.** A proven ballot has `r` in {-1, 0, 1} and errors up to 31 (section 13), and each set's key
  share has `S` in {-1, 0, 1} and `|E| <= 31`. One ballot therefore adds at most `|r·E| + |e1·S| + |e2| <=
  2·n·31·s + 31 < 2^20.6` per unit of weight, with `n = 2^12` and `s <= 6` sets. The weights of a public election add
  up to less than `t = 2^20`, and an anonymous election counts fewer than `2^20` ballots (each carries at least one
  point of a turnout below `2^20`). So `|e_b| < 1.6 · 2^40`.
- **The partials.** With at most 6 partials, `|Σ f_i| < 6 · 2^40` however they are chosen.
- So `|e_b - Σ f_i| < 7.6 · 2^40 < 2^43 - 2^12`, which is under half of `Δ = 2^44 - 2^12`.

The outcome proof accepts `ν` in `[-2^43, 2^43)`, so the true `T` always fits (no one can block the proof), and
another `T' = T ± 1` would need `|e_b - Σ f_i| >= Δ - 2^43 = 2^43 - 2^12`, which cannot happen (no one can move a
total). The public path rounds to the nearest multiple of `Δ` and is sound for the same reason.

### 20.6 Fixes from the seventh review (January 1, 2027)

A separate reviewer checked the two proofs, the contracts and the precompiles, and built proofs of concept.

- **High: trustees below the threshold could move a total by one point.** With 6 of 7 trustees (21 sets), three
  trustees published 15 partials with their flooding noise at the bound and proved a wrong winner. Fixed by capping an
  election at 6 partials in all (section 15.3) and widening the outcome proof's noise window to half a point
  (section 20.5). A regression test pushes all 6 partials to the bound and still proves the true winner.
- **Medium: one trustee could make the outcome unprovable**, with all its proofs valid, by pushing the noise past
  the old `2^42` window. Fixed by the same two changes.
- **Medium: every trustee learns the totals**; section 20.2 now says so.
- **Medium: without a verifier, a disagreement was outvoted, and the SDK reported success.** The contract now marks
  the election Disputed, and `verifyHiddenResult` requires every counted outcome to be proven and the chain's
  decision to match it.
- **Low: a tie could name any two tied candidates.** The proof now requires the two lowest tied indexes.
- **Low: a hidden election could be created with a verifier that cannot check hidden results.** Creation now
  requires `supportsHiddenResults()`.

Found sound: the unique decoding of totals, the range checks in Goldilocks, the outcome rules against `_decide`,
every column and transition of both proofs, the statement digest, the binding and hiding of the commitments, zero
knowledge of both proofs, the contract's phase and permission checks, and the precompiles' input parsing and caching.

