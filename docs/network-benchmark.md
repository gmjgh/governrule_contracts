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

## Validators stopping

| Situation | Blocks in 30 s |
| --- | --- |
| All four running | 15 (2-second blocks) |
| One validator stopped | 9: rounds that the stopped validator should propose wait for the round timeout |
| Two stopped (no quorum of 3) | 0 |
| Both started again | blocks resume after 72 s (round-change timeouts grow while there is no quorum) |

So four validators tolerate one fault at about 60 % of the block rate, and stop safely without a quorum.
