#!/bin/bash
# Writes <out> (default exports/), what the wasm runner needs to play this kit's traces live:
#   commit                              the commit the files were built from, `-dirty` if the kit had changes
#   circuits/transfer.json              the compiled circuit (ABI and ACIR only), as noir_js and bb.js take it
#   vk/transfer.vk                      its verification key for the EVM target (`bb write_vk -t evm`)
#   contracts/<name>.json               ABI and deployed bytecode of the contracts a step calls
#   deployment.json                     both chains' addresses and the operator account, for `Run::resume`
#   state/<scenario>/<chain id>.json    each chain after the scenario's setup (`anvil_dumpState`)
#
# Each committed trace gets two fresh anvil chains with the harness's chain ids, genesis
# time and block interval (tests/e2e_traces.rs), the forge deploy script on each, and then
# the setup transactions the trace recorded, sent again on their chain from the same
# accounts; each must land with its recorded hash. That rebuilds the chains the recording
# left before its first move, with no Rust build and no proving.
#
# Requires nargo 1.0.0, bb 6.0.0 (override with BB=/path/to/bb), node, and forge, anvil and
# cast 1.8.4, the release the traces were recorded with: another release dumps other
# system-contract storage.
#
#   scripts/export.sh [out]
set -euo pipefail

BB="${BB:-bb}"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUT="$(realpath -m "${1:-$ROOT/exports}")"
cd "$ROOT"

nargo --version | grep -q '^nargo version = 1.0.0$' || { echo "nargo 1.0.0 required" >&2; exit 1; }
[ "$("$BB" --version)" = "6.0.0" ] || { echo "bb 6.0.0 required" >&2; exit 1; }
forge --version | grep -qx 'forge Version: 1.8.4' || { echo "forge 1.8.4 required" >&2; exit 1; }

rm -rf "$OUT"
mkdir -p "$OUT/circuits" "$OUT/vk" "$OUT/contracts" "$OUT/state"
echo "$(git rev-parse HEAD)$(git diff --quiet HEAD -- . || echo -dirty)" > "$OUT/commit"

# The builds and deploys below run in a copy of the kit, so they leave the kit as it was: forge
# rewrites soldeer.lock and foundry.toml's remappings, and writes dependencies and build output.
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
tar -C "$ROOT" --exclude=./target --exclude=./circuits/target --exclude=./dependencies --exclude=./exports \
    --exclude=./contracts/out --exclude=./contracts/cache --exclude=./contracts/broadcast -cf - . | tar -xf - -C "$WORK"
ROOT="$WORK"
cd "$ROOT"

nargo compile --workspace
# The debug symbols and file map carry local paths, and the wasm runner reads neither.
node -e 'const c = require(process.argv[1]); process.stdout.write(JSON.stringify({ noir_version: c.noir_version, hash: c.hash, abi: c.abi, bytecode: c.bytecode }))' \
    "$ROOT/target/transfer.json" > "$OUT/circuits/transfer.json"
"$BB" write_vk -b target/transfer.json -o "$OUT/vk/transfer" -t evm
mv "$OUT/vk/transfer/vk" "$OUT/vk/transfer.vk"
rm -r "$OUT/vk/transfer"

# solc 0.8.36 built the recorded bytecode; a newer 0.8 would change it.
export FOUNDRY_SOLC_VERSION=0.8.36
forge soldeer install
forge build

GENESIS="$(sed -n 's/^pub const GENESIS_TIMESTAMP: u64 = \(.*\);$/\1/p' core/src/scenario.rs | tr -d _)"
CHAINS="$(sed -n 's/^pub const CHAIN_[AB]: u64 = \(.*\);$/\1/p' core/src/scenario.rs)"
# Anvil's first default account deploys, plays the TEE and sends every call.
OPERATOR=0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
# Deploy.s.sol writes the addresses back into this config; it sits where forge may write.
export DEPLOY_CONFIG="$ROOT/.export-deploy.toml"
ANVILS=
cleanup() {
    [ -z "$ANVILS" ] || kill $ANVILS 2>/dev/null || true
    rm -f "$DEPLOY_CONFIG" "$OUT"/anvil-*.log "$OUT"/deploy-*.toml
    rm -rf "$WORK"
}
trap cleanup EXIT

address() { sed -n "s/^$2 = \"\(.*\)\"$/\1/p" "$OUT/deploy-$1.toml" | tr 'A-F' 'a-f'; }

for trace in traces/*.jsonl; do
    for chain in $CHAINS; do
        anvil --port 0 --chain-id "$chain" --timestamp "$GENESIS" > "$OUT/anvil-$chain.log" &
        ANVILS="$ANVILS $!"
        until rpc="$(sed -n 's/^Listening on \(.*\)$/http:\/\/\1/p' "$OUT/anvil-$chain.log")" && [ -n "$rpc" ]; do sleep 0.1; done
        declare "RPC_$chain=$rpc"
        cast rpc --rpc-url "$rpc" anvil_setBlockTimestampInterval 1 > /dev/null

        printf '[%s]\nendpoint_url = "%s"\n\n[%s.address]\ntee_address = "%s"\n\n[%s.bool]\nuse_mock_verifier = false\n' \
            "$chain" "$rpc" "$chain" "$OPERATOR" "$chain" > "$DEPLOY_CONFIG"
        # One transaction per block, so the deploy takes the same blocks on every run.
        forge script contracts/script/Deploy.s.sol --rpc-url "$rpc" --broadcast --sender "$OPERATOR" --unlocked --slow > /dev/null
        mv "$DEPLOY_CONFIG" "$OUT/deploy-$chain.toml"
    done

    node -e '
        const steps = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean).map(JSON.parse);
        for (const s of steps.slice(1).filter((s) => s.phase === "setup"))
            for (const a of s.artifacts) if (a.kind === "tx") console.log(a.chain_id, a.from, a.to, a.input, a.outcome.hash);
    ' "$trace" | while read -r chain from to input hash; do
        rpc="RPC_$chain"
        sent="$(cast send --rpc-url "${!rpc}" --unlocked --from "$from" "$to" --data "$input" --json | node -pe 'JSON.parse(require("fs").readFileSync(0)).transactionHash')"
        [ "$sent" = "$hash" ] || { echo "$trace: recorded $hash, replayed as $sent" >&2; exit 1; }
    done

    # The wasm runner loads the accounts; the block and transaction history is most of the dump.
    scenario="$(head -1 "$trace" | node -pe 'JSON.parse(require("fs").readFileSync(0)).scenario')"
    mkdir -p "$OUT/state/$scenario"
    for chain in $CHAINS; do
        rpc="RPC_$chain"
        cast rpc --rpc-url "${!rpc}" anvil_dumpState | node -e '
            const dump = JSON.parse(require("fs").readFileSync(0));
            const { block, accounts, best_block_number } = JSON.parse(require("zlib").gunzipSync(Buffer.from(dump.slice(2), "hex")));
            process.stdout.write(JSON.stringify({ block, accounts, best_block_number }));
        ' > "$OUT/state/$scenario/$chain.json"
    done

    # The code is the same on both chains; it is read from the first.
    set -- $CHAINS
    rpc="RPC_$1"
    for pair in PrivateUTXO:private_utxo_address TeeLock:tee_lock_address; do
        node -e 'process.stdout.write(JSON.stringify({ abi: require(process.argv[1]).abi, deployedBytecode: process.argv[2] }))' \
            "$ROOT/contracts/out/${pair%%:*}.sol/${pair%%:*}.json" "$(cast code --rpc-url "${!rpc}" "$(address "$1" "${pair#*:}")")" \
            > "$OUT/contracts/${pair%%:*}.json"
    done
    printf '{\n  "chain_a": {\n    "private_utxo": "%s",\n    "tee_lock": "%s"\n  },\n  "chain_b": {\n    "private_utxo": "%s",\n    "tee_lock": "%s"\n  },\n  "operator": "%s"\n}' \
        "$(address "$1" private_utxo_address)" "$(address "$1" tee_lock_address)" \
        "$(address "$2" private_utxo_address)" "$(address "$2" tee_lock_address)" \
        "$(echo "$OPERATOR" | tr 'A-F' 'a-f')" > "$OUT/deployment.json"

    kill $ANVILS
    wait $ANVILS 2>/dev/null || true
    ANVILS=
done
