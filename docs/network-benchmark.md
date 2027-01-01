# Universitas on four validators (December 2026)

Where: the `universitas-network` workflow in the Besu fork (`gmjgh/besu`, branch `universitas/gas-exemption`,
`universitas/network`). It builds the fork, starts four QBFT validators as processes on one GitHub runner (4 cores,
2-second blocks, the genesis in `universitas/qbftConfigFile.json`), deploys this repository with
`DeployUniversity` and `SeedDemo people()`, and runs `apps/bench` (relayed votes) and
`apps/api/bench/encrypted-network.ts` (a proven encrypted election), then stops validators.

Limits of the setup: all four validators share one machine, so there is no network delay between them and they
compete for the same 4 cores; a campus network adds latency, a real deployment adds machines. The figures below are
from the run of 28 December 2026 (commit `cba7645` of the fork, `257fe45` of this repository); the run before it
gave the same picture (1,000 votes in 13.5 s, recovery in 71 s).

## Relayed votes at a zero gas price

1,000 voters sign `castVoteBySig`; the gas-exempt relayer sends them at a zero gas price with a gas limit of 320,000
each (its quota counts gas limits: 60,000,000 per block, 2,000,000,000 per 7,200-block epoch).

| Measure | Value |
| --- | --- |
| Votes included | 1,000 of 1,000 |
| Gas per vote | 295,774 (with the history index write) |
| Votes per block | at most 187 = 60,000,000 / 320,000, the relayer's block quota |
| Blocks | 8 (6 with votes) |
| From the last signature to the last vote in a block | 17.2 s (58 votes a second); 13.5 s in the run before |
| Delay from sending to inclusion | 6 s median, 11 s at the 95th percentile |
| Block interval during the run | 2.1 s mean, 3 s at most |

The quota, not the chain, sets the pace: a block holds 100,000,000 gas, and the relayer may use 60,000,000 of it.
Per epoch the quota allows 6,250 votes at this gas limit, so a rector election with 9,200 voters needs two epochs
(about 8 hours) or a decision that raises the relayer's epoch quota for the election.

## A proven encrypted election (n = 4096 over Goldilocks, 2 candidates, 3 trustees)

Every ballot carries a STARK proof checked by the precompile at `0xBA11`; every partial decryption a proof checked at
`0xBA12`. Proving ran in WebAssembly on one core of the runner.

| Step | Time | Gas | Size |
| --- | --- | --- | --- |
| Prove a ballot (voter's device) | 7.3 to 9.2 s | | ballot 32,849 B, proof about 300 KB |
| Relay a proven ballot until it is in a block | 5.0 s | 19.7 to 19.9 million | |
| Store the public key for the verifier (4 transactions) | | 14.7 million in all | |
| Publish the public key in the log | | 2.6 million | |
| Prove a partial decryption (trustee) | 14.5 to 15.1 s | | proof about 321 KB |
| Publish a proven partial decryption | | 25.6 to 25.7 million | |

The election was decided with totals 325,000 and 350,000 points, as `/verify` recomputed from the chain. Besu's
default limit of 128 KiB per pooled transaction refused every proven ballot in the first run; the validators now run
with `--tx-pool-max-tx-bytes=4194304`.

## An anonymous election (hidden voter weights, spec section 19; December 31, 2026)

Four voters registered in three weight classes through the relayer, with the Poseidon2 precompile at `0xBA15`
hashing their tree paths; each anonymous ballot's proof was checked by the precompile at `0xBA14` and each partial
decryption's at `0xBA12`. Proving ran in WebAssembly on one core of the runner.

| Step | Time | Gas | Size |
| --- | --- | --- | --- |
| Register a voter (relayed) | | 0.30 to 0.68 million | |
| Prove an anonymous ballot (voter's device) | 10.5 to 11.7 s | | ballot 32,857 B, proof about 320 KB |
| Relay an anonymous ballot until it is in a block | 5.2 to 5.4 s | 19.7 to 19.8 million | |
| Publish a proven partial decryption (3 slots) | | 44.2 million | |

The election was decided with totals 325,000 and 350,000 points and a turnout of 675,000, as `/verify` recomputed
from the chain. At about 20 million gas a ballot, the relayer's quota allows about 3 anonymous ballots per block and
about 100 per epoch, so a large anonymous election needs its own quota: 9,200 voters would need about 184 billion gas,
which is about an hour of full 100-million-gas blocks (1,840 blocks at 2 s).

On January 1, 2027 the same election ran again after the sixth review's fixes, relayed this time by an account that
is **not** gas-exempt and holds only an allowance of 250 million gas granted through
`GasExemptionRegistry.grantAllowance` (spec section 19.7). Every registration and ballot went through for free:
the chain drew 81,877,416 gas from the allowance (four registrations at a 1.2 million limit and four ballots at about
19.3 million each) and left 168,122,584. The election was decided with the same totals; ballots cost 19.7 to 19.8
million gas and proved in 9.4 to 11.5 s.

## An anonymous election with a hidden result (spec section 20; January 1, 2027, run 53144962948)

The same four voters in three classes, with `hiddenResult = true`, relayed on a fresh allowance of 250 million
gas by the same relayer that is not gas-exempt. The chain recorded only the outcome: **Decided, candidate 1**, and
no totals. Both trustees' committed partials and the outcome proof were checked in consensus by precompiles 0xBA16
and 0xBA17.

| Step | Gas | Proof | Proving (Node.js, WebAssembly) |
| --- | --- | --- | --- |
| Committed partial decryption, per trustee | 44.8 and 45.1 million | 633 and 639 KiB | 34.3 and 35.2 s |
| Outcome proof | 19.3 million | 225 KiB | 0.21 s |
| Anonymous ballot, each (for comparison) | 19.6 to 19.8 million | 313 to 319 KiB | 11.8 to 13.2 s |

A committed partial costs about the same gas as a public proven one in section 19's run (44.2 million), because
both are priced by input size; it takes about twice as long to prove. Sealing a trustee's opening to the other
trustee added 1.2 KiB. The election drew 81.8 million gas from the allowance, the same as the public-result one,
since the decryption steps were sent by the trustees themselves.

## Validators stopping

| Situation | Blocks in 30 s |
| --- | --- |
| All four running | 15 (2-second blocks) |
| One validator stopped | 9: rounds that the stopped validator should propose wait for the round timeout |
| Two stopped (no quorum of 3) | 0 |
| Both started again | blocks resume after 72 s (round-change timeouts grow while there is no quorum) |

So four validators tolerate one fault at about 60 % of the block rate, and stop safely without a quorum.
