# Weighted encrypted ballot: working specification (draft 0.1)

Status: design draft for review by the author. Nothing here is implemented yet. Parameters marked TBD must be fixed
and checked with a lattice security estimator before any code is written.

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
