#!/bin/bash
# Writes <out> (default exports/), what the wasm runner needs to play this kit's traces live:
#   commit                    the commit the files were built from, `-dirty` if the kit had changes
#   circuits/<circuit>.json   compiled circuits (ABI and ACIR only), as noir_js and bb.js take them
#   vk/<circuit>.vk           verification keys for the EVM target (`bb write_vk -t evm`)
#   contracts/<name>.json     ABI and linked deployed bytecode of the contracts a step calls
#   deployment.json           their addresses and the operator account, for `Run::resume`
#   state/<scenario>.json     the chain after each scenario's setup (`anvil_dumpState`)
#
# Each committed trace gets a fresh anvil chain with the harness's genesis time and block
# interval (tests/common/mod.rs), the forge deploy script, and then the setup transactions
# the trace recorded, sent again from the same accounts; each must land with its recorded
# hash. That rebuilds the chain the recording left before its first move, with no Rust
# build and no proving.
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
for circuit in claim withdraw; do
    # The debug symbols and file map carry local paths, and the wasm runner reads neither.
    node -e 'const c = require(process.argv[1]); process.stdout.write(JSON.stringify({ noir_version: c.noir_version, hash: c.hash, abi: c.abi, bytecode: c.bytecode }))' \
        "$ROOT/target/rdr_$circuit.json" > "$OUT/circuits/$circuit.json"
    "$BB" write_vk -b "target/rdr_$circuit.json" -o "$OUT/vk/$circuit" -t evm
    mv "$OUT/vk/$circuit/vk" "$OUT/vk/$circuit.vk"
    rm -r "$OUT/vk/$circuit"
done

# solc 0.8.36 built the recorded bytecode; a newer 0.8 would change it.
export FOUNDRY_SOLC_VERSION=0.8.36
forge soldeer install
forge build

GENESIS="$(sed -n 's/^pub const GENESIS_TIMESTAMP: u64 = \(.*\);$/\1/p' core/src/scenario.rs | tr -d _)"
# Anvil account 0 deploys, governs and operates the registry; anvil account 7 is the
# funder's residual destination (`RESIDUAL_DESTINATION` in core/src/run.rs).
DEPLOYER_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
OPERATOR=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
RESIDUAL_DESTINATION=0x14dc79964da2c08b23698b3d3cc7ca32193d9955
CONTRACTS="ClaimContract ShieldedPool Registry RoundFactory Multisig MockERC20"
ANVIL=
cleanup() {
    [ -z "$ANVIL" ] || kill "$ANVIL" 2>/dev/null || true
    rm -f "$OUT/anvil.log" "$OUT/deploy.log"
    rm -rf "$WORK"
}
trap cleanup EXIT

# The address the deploy script logged as `<name>:` in its summary.
address() { sed -n "s/^ *$1: *\(0x[0-9a-fA-F]*\)$/\1/p" "$OUT/deploy.log" | tail -1 | tr 'A-F' 'a-f'; }

for trace in traces/*.jsonl; do
    anvil --port 0 --timestamp "$GENESIS" > "$OUT/anvil.log" &
    ANVIL=$!
    until RPC="$(sed -n 's/^Listening on \(.*\)$/http:\/\/\1/p' "$OUT/anvil.log")" && [ -n "$RPC" ]; do sleep 0.1; done
    cast rpc --rpc-url "$RPC" anvil_setBlockTimestampInterval 1 > /dev/null

    # One transaction per block, so the deploy takes the same blocks on every run. Config
    # resolves every chain's variables eagerly, so the other chains' get placeholders.
    USE_MOCK_VERIFIER=false GOVERNANCE="$OPERATOR" OPERATOR_KEY="$OPERATOR" \
        FUNDER_RESIDUAL_DESTINATION="$RESIDUAL_DESTINATION" SEPOLIA_RPC_URL=http://localhost:8545 \
        CLAIM_VERIFIER_ADDRESS=0x0000000000000000000000000000000000000000 \
        WITHDRAW_VERIFIER_ADDRESS=0x0000000000000000000000000000000000000000 \
        forge script contracts/script/Deploy.s.sol:Deploy --rpc-url "$RPC" --broadcast --slow \
        --private-key "$DEPLOYER_KEY" > "$OUT/deploy.log"

    node -e '
        const steps = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean).map(JSON.parse);
        for (const s of steps.slice(1).filter((s) => s.phase === "setup"))
            for (const a of s.artifacts) if (a.kind === "tx") console.log(a.from, a.to, a.input, a.outcome.hash);
    ' "$trace" | while read -r from to input hash; do
        sent="$(cast send --rpc-url "$RPC" --unlocked --from "$from" "$to" --data "$input" --json | node -pe 'JSON.parse(require("fs").readFileSync(0)).transactionHash')"
        [ "$sent" = "$hash" ] || { echo "$trace: recorded $hash, replayed as $sent" >&2; exit 1; }
    done

    # The wasm runner loads the accounts; the block and transaction history is most of the dump.
    scenario="$(head -1 "$trace" | node -pe 'JSON.parse(require("fs").readFileSync(0)).scenario')"
    cast rpc --rpc-url "$RPC" anvil_dumpState | node -e '
        const dump = JSON.parse(require("fs").readFileSync(0));
        const { block, accounts, best_block_number } = JSON.parse(require("zlib").gunzipSync(Buffer.from(dump.slice(2), "hex")));
        process.stdout.write(JSON.stringify({ block, accounts, best_block_number }));
    ' > "$OUT/state/$scenario.json"

    for name in $CONTRACTS; do
        node -e 'process.stdout.write(JSON.stringify({ abi: require(process.argv[1]).abi, deployedBytecode: process.argv[2] }))' \
            "$ROOT/contracts/out/$name.sol/$name.json" "$(cast code --rpc-url "$RPC" "$(address "$name")")" \
            > "$OUT/contracts/$name.json"
    done
    printf '{\n  "registry": "%s",\n  "multisig": "%s",\n  "pool": "%s",\n  "claim_contract": "%s",\n  "factory": "%s",\n  "token": "%s",\n  "operator": "%s"\n}' \
        "$(address Registry)" "$(address Multisig)" "$(address ShieldedPool)" "$(address ClaimContract)" \
        "$(address RoundFactory)" "$(address MockERC20)" "$OPERATOR" > "$OUT/deployment.json"

    kill "$ANVIL"
    wait "$ANVIL" 2>/dev/null || true
    ANVIL=
done
