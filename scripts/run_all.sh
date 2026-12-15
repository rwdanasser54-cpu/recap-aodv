#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

mkdir -p secrets state logs results

# Generate local 32-byte HMAC key if missing (secrets/ is gitignored).
if [[ ! -f secrets/hmac.key ]]; then
    if command -v openssl >/dev/null 2>&1; then
        openssl rand 32 > secrets/hmac.key
        chmod 600 secrets/hmac.key
    else
        echo "Error: openssl is required to generate secrets/hmac.key" >&2
        exit 1
    fi
fi

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

PIDS=()
cleanup() {
    for pid in "${PIDS[@]:-}"; do
        if kill -0 "$pid" 2>/dev/null; then
            kill "$pid" 2>/dev/null || true
        fi
    done
    wait 2>/dev/null || true
}
trap cleanup EXIT INT TERM

for node in A B C D E; do
    ./build/recap_node "config/node_${node}.json" > "logs/${node}.out" 2>&1 &
    PIDS+=("$!")
done

echo "RECAP-AODV nodes A..E running (PIDs: ${PIDS[*]}). Press Ctrl+C to stop."
wait
