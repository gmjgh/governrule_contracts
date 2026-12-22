# Weighted encrypted ballot: working specification (draft 0.2)

Status: a working prototype of the encryption, tally, decryption and crypto agility exists (section 12), and a
zero-knowledge validity proof for ballots (section 13). Hiding the voter's group (sections 5 and 6) is not built yet. Parameters marked TBD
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
  voting closes each trustee publishes `c1 S_i` plus uniform flooding noise; anyone combines them. Every trustee then
  submits the totals; when all agree the result is final, any disagreement marks the election as disputed.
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
| No ballot validity proof (closed for the Goldilocks schemes, section 13) | A voter could encrypt a non-one-hot vector, for example extra weight for one candidate and negative for another. The "totals <= points cast" check catches some, not all | the relayer now requires the proof; next, check it in consensus through a Besu precompile and `setVerifier` |
| Weight is public | The voter's address and weight, hence their group, are visible (not their choice) | the Merkle-leaf registration and private weight of sections 5 and 6 |
| No proof of correct partial decryption | A trustee could shift the result by a whole number of votes | a proof that `d_i = c1 S_i + flood` for the committed `S_i` |
| n-of-n trustees | One trustee missing blocks the result (the election then fails after the decryption deadline) | k-of-m threshold, for example Shamir shares with cleared denominators |
| Flooding of n2048 | Only a few bits of statistical hiding of each trustee's share | use n4096 as the default, or a larger q |
| Receipts | A voter who keeps the randomness can prove their vote | MACI-style key change; re-voting already exists |

## 13. Ballot validity proof (December 2026)

Code: `crates/pqballot-stark` (Rust, Plonky3 0.8), compiled to `packages/pqballot/wasm/pqballot-stark.wasm`, used
through `castProvenBallot` and `verifyBallotProof` in `@universitas/pqballot`.

### 13.1 Statement

Public: the election's public key `(seed of A, B)`, the ciphertext `(c1, c2)`, the election id, the voter's address,
and a commitment `h`. Secret: `r`, `e1`, `e2`, `m` and the commitment randomness `rho`. The proof shows that

1. every `r_i` and `rho_i` is in {-1, 0, 1}, every error coefficient in [-31, 31] (the scheme samples [-21, 21]);
2. every `m_l` is 0 or 1 and at most one is 1 (one candidate, or blank);
3. `h = G u` for the vector `u = (r, e1, e2, m, rho)` and a fixed public random matrix `G` (32 rows);
4. for two challenges `alpha_1, alpha_2` derived by hashing `h`, the ciphertext, the election and the voter:
   `sum_j alpha^j c_j = sum_i r_i v_i(alpha) + sum_j alpha^j x_j`, with `v_i(alpha) = sum_j M_ij alpha^j`,
   `M = [A | B]` and `x = [e1 | e2 + Delta m]`.

Because `h` binds the witness (an Ajtai commitment is binding for short vectors under SIS) before the challenges
exist, a ciphertext that is not the encryption of the committed `m` passes check 4 for at most `n + K` values of
each alpha, out of 2^64; with two alphas the chance is below 2^-104. `rho` (2,048 ternary entries, about 3,000 bits
of entropy against a 2,048-bit `h`) makes `h` statistically hiding by the leftover hash lemma.

### 13.2 Why this shape

The encryption is an n x n matrix product. Proving it entry by entry needs about n^2 = 16.7 million constraints for
n = 4096, which is too slow on a phone. Check 4 replaces it with one random linear combination: the prover and the
verifier each compute the `v_i(alpha)` (n^2 multiplications, outside the proof), and the proof only sums
`r_i v_i(alpha)` over n rows. The trace has 2n + 2K + 2048 rows (16,384 for n = 4096) and 43 columns.

For this to work the encryption has to live in the STARK field, so the proven schemes use the Goldilocks prime
`q = 2^64 - 2^32 + 1` (`lwe-regev-v1:n4096-goldilocks`; it is also 1 mod 2^20, as the tally needs). n = 4096 with
log q = 64 is well inside the HE Standard's 128-bit bound. The cost is less room for noise flooding than with
log q = 100: about 15 bits of slack, which section 12.5 already flags.

The proof system is a univariate STARK with Plonky3's hiding FRI and Merkle commitments, so it is zero-knowledge.
FRI uses blowup 8, 40 queries and 16 bits of grinding (about 136 bits of conjectured soundness).

### 13.3 Measurements (one core)

| n | Prove (native) | Verify (native) | Prove (WebAssembly) | Verify (WebAssembly) | Proof | Ballot |
| --- | --- | --- | --- | --- | --- | --- |
| 1024 | 1.2 s | 0.04 s | | | 148 KiB | 8 KiB |
| 2048 | 1.3 s | 0.10 s | | | 145 KiB | 16 KiB |
| 4096 | 2.9 s | 0.45 s | 4.9 s | 0.72 s | 154 KiB | 32 KiB |

Verification is dominated by expanding A from its seed (about 134 MB of SHAKE128 output for n = 4096). A node that
keeps A in memory for an election (128 MiB) should verify in about 0.1 s; to be measured.

### 13.4 Where the proof is checked today

- **Relayer:** the API refuses to relay a ballot of a proof-capable scheme without a valid proof, before paying for
  it (tested: a missing proof and a proof made for another voter are both refused).
- **Consensus (next):** a Besu precompile that calls the same Rust verifier through JNA, and an `IBallotVerifier`
  contract that calls the precompile, attached to the scheme with `CryptoSchemeRegistry.setVerifier`. Until then a
  voter who sends a transaction directly, not through the relayer, could skip the proof.
- **Size:** a 154 KiB proof costs about 2.5 million gas of calldata. That is acceptable on Universitas, where the
  relayer is gas-exempt, but it limits a block to about ten ballots at 30 million gas; raising the block gas limit
  or keeping proofs out of calldata (checked by validators, stored elsewhere) is an open design choice.

### 13.5 Noise-flooding margin and the choice of Goldilocks (decision, 22 December 2026)

**Decision:** keep `q = 2^64 - 2^32 + 1` with flooding of 2^40, which leaves about 15 bits between the flooding and the
tally noise, and justify it with a Rényi-divergence argument instead of the statistical-distance argument.

**The textbook argument and why it is too strict here.** Each trustee publishes `d_i = c1 S_i + f_i`. The usual
"noise flooding" proof asks that `d_i` be statistically indistinguishable from a value that does not depend on
`S_i`, which needs the flooding `f_i` to exceed the noise it hides by about 2^lambda, with lambda = 40 or more. That
proof is written for an adversary who may ask for many decryptions under the same key. Our protocol never allows
that:

- every election has fresh key shares, generated by the trustees for that election only;
- each trustee publishes exactly one partial decryption per key, of the encrypted total;
- the shares are destroyed after the result is final.

**The Rényi-divergence argument.** Rényi divergence replaces statistical distance in lattice security proofs
(Bai, Langlois, Lepoint, Stehlé and Steinfeld, ASIACRYPT 2015), and it is the basis of threshold LWE schemes with
small flooding for a bounded number of decryptions (for example Boudgoust and Scholl, ASIACRYPT 2023). For a shift
`e` and Gaussian flooding of width `sigma`, the order-2 divergence is `R_2(e + D_sigma || D_sigma) = exp(2 pi e^2 / sigma^2)`.
With `sigma / |e| ~ 2^15` per slot, and K slots, T trustees and Q decryptions per key,

    R_2 ~ exp(2 pi * K * T * Q * 2^-30) = 1 + about 2^-24   (K = 4, T = 3, Q = 1)

By the probability-preservation property, any event of probability `epsilon` in the real protocol has probability at
least `epsilon^2 / R_2` in an ideal protocol where the partial decryptions reveal nothing about `S_i`. So an attack
that recovers a key or decrypts a ballot with probability `epsilon` in the real protocol succeeds with probability
at least about `epsilon^2` in the ideal one. The cost of the small margin is a square root on the success
probability of search attacks (key recovery, decrypting a ballot), which a 128-bit parameter set absorbs. It does
not cover decisional notions under many decryptions, which our single-use keys exclude.

**What one partial decryption can leak at most.** Independently of the proof, one published value per slot gives
at most about log2(q / 2^40) = 24 bits about a secret column of 4,096 ternary entries (about 6,500 bits of entropy).
That is far from enough to recover a key share and decrypt individual ballots.

**To do for the argument to apply as written:** sample the flooding from a (rounded) discrete Gaussian instead of the
uniform distribution used now, because the Rényi bound above is for Gaussian flooding, and enforce single use of key
shares in the trustee software.

**Why Goldilocks, as a real-world optimisation.**

- **Native arithmetic:** values fit a 64-bit register, and the special form `2^64 - 2^32 + 1` makes reduction a few
  shifts and additions. That suits phones and WebAssembly, which have fast 64-bit integers.
- **The proof field is the encryption field:** the validity proof does the LWE arithmetic natively. A modulus near
  2^100 would need non-native arithmetic inside the proof, with many more constraints per operation.
- **Smaller ballots:** 8 bytes per element instead of 13, so an n = 4096 ballot is 32 KiB instead of 52 KiB (measured).
- **Mature tooling:** Goldilocks is the field of Plonky2 and Plonky3 and of several production zero-knowledge
  systems, so optimised and reviewed implementations exist.
- **Security headroom where it matters most:** n = 4096 with log q = 64 is far inside the HE Standard's bound for
  128-bit security (log q up to about 100 against quantum attacks), so the LWE problem itself has a wide margin;
  the narrow margin is only in flooding, which the argument above covers.

If a reviewer requires the statistical-distance margin anyway, the fix that keeps Goldilocks is threshold decryption
without published partials: the trustees round the result jointly in a small multi-party computation.

### 13.6 Still open

- Private weights and eligibility (Merkle membership and nullifier inside the same proof), for the group hiding of
  sections 5 and 6.
- Proofs for the hybrid scheme: both shares, under two keys, summing to a one-hot vector.
- Proof of correct partial decryption for trustees.
- The SIS parameters of the commitment (32 rows over Goldilocks for vectors of length 16,384 with entries up to 31)
  need the same lattice-estimator check as the encryption.
