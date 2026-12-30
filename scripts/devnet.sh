#!/usr/bin/env bash
# Local development chain: anvil + the university deployment + demo data.
# DEVNET ONLY: uses anvil's public development keys.
set -euo pipefail
cd "$(dirname "$0")/.."
PORT="${PORT:-8545}"
RPC="http://127.0.0.1:${PORT}"
ADMIN_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80

ANVIL_ARGS=(--port "$PORT" --chain-id 31337 --silent)
[[ -n "${BLOCK_TIME:-}" ]] && ANVIL_ARGS+=(--block-time "$BLOCK_TIME")
# Universitas blocks allow 100M gas; a proven partial decryption at n = 4096 needs more than anvil's default 30M.
ANVIL_ARGS+=(--gas-limit "${GAS_LIMIT:-100000000}")
# BASE_FEE=0 makes blocks fee-free like Universitas, so the relayer can send at a zero gas price.
[[ -n "${BASE_FEE:-}" ]] && ANVIL_ARGS+=(--block-base-fee-per-gas "$BASE_FEE")
anvil "${ANVIL_ARGS[@]}" &
ANVIL_PID=$!
trap 'kill $ANVIL_PID 2>/dev/null || true' EXIT
for _ in $(seq 1 50); do cast block-number --rpc-url "$RPC" >/dev/null 2>&1 && break; sleep 0.2; done

forge script --offline script/DeployUniversity.s.sol --rpc-url "$RPC" --broadcast --gas-estimate-multiplier 200 --private-key "$ADMIN_KEY" >/dev/null
forge script --offline script/SeedDemo.s.sol --sig "people()" --rpc-url "$RPC" --broadcast --gas-estimate-multiplier 200 >/dev/null
forge script --offline script/SeedDemo.s.sol --sig "activity()" --rpc-url "$RPC" --broadcast --gas-estimate-multiplier 200 >/dev/null
echo "devnet ready at $RPC, deployment in deployments/31337.json"

if [[ "${1:-}" == "--keep" ]]; then wait $ANVIL_PID; fi
