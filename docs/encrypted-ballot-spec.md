# Weighted encrypted ballot: working specification (draft 0.2)

Status: a working prototype of the encryption, tally, decryption and crypto agility exists (section 12). The
zero-knowledge proofs of sections 6 and the hiding of the voter's group are not built yet. Parameters marked TBD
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
| No ballot validity proof | A voter could encrypt a non-one-hot vector, for example extra weight for one candidate and negative for another. The "totals <= points cast" check catches some, not all | STARK for section 6, attached with `setVerifier` |
| Weight is public | The voter's address and weight, hence their group, are visible (not their choice) | the Merkle-leaf registration and private weight of sections 5 and 6 |
| No proof of correct partial decryption | A trustee could shift the result by a whole number of votes | a proof that `d_i = c1 S_i + flood` for the committed `S_i` |
| n-of-n trustees | One trustee missing blocks the result (the election then fails after the decryption deadline) | k-of-m threshold, for example Shamir shares with cleared denominators |
| Flooding of n2048 | Only a few bits of statistical hiding of each trustee's share | use n4096 as the default, or a larger q |
| Receipts | A voter who keeps the randomness can prove their vote | MACI-style key change; re-voting already exists |
