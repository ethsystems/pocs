#!/bin/bash
# Writes <out> (default exports/), what the wasm runner needs to play this kit's traces live:
#   commit                    the commit the files were built from, `-dirty` if the kit had changes
#   circuits/<circuit>.json   compiled circuits (ABI and ACIR only), as noir_js and bb.js take them
#   vk/<circuit>.vk           verification keys for the EVM target (`bb write_vk -t evm`)
#   contracts/<name>.json     ABI and deployed bytecode of the contracts a step calls
#   deployment.json           their addresses, the agent's and the relayer's, for `Run::resume`
#   state/<scenario>.json     the chain after each story's seed (`anvil_dumpState`)
#
# Each committed trace gets a fresh anvil chain as `Harness::start` builds it
# (tests/common/mod.rs): `START_TIMESTAMP`, the osaka hardfork, blocks a second apart and
# `DeployLocal.s.sol` with the agent's claim key hash and register key, which the seed's
# transfer proof carries as public inputs. Then the seed's transactions the trace recorded
# are sent again from the same accounts; each must land with its recorded hash. That
# rebuilds the chain the recording left before its first move, with no Rust build and no
# proving.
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

(cd circuits && nargo compile --workspace)
for circuit in deposit transfer withdraw; do
    # The debug symbols and file map carry local paths, and the wasm runner reads neither.
    node -e 'const c = require(process.argv[1]); process.stdout.write(JSON.stringify({ noir_version: c.noir_version, hash: c.hash, abi: c.abi, bytecode: c.bytecode }))' \
        "$ROOT/circuits/target/sn_$circuit.json" > "$OUT/circuits/$circuit.json"
    "$BB" write_vk -b "circuits/target/sn_$circuit.json" -o "$OUT/vk/$circuit" -t evm
    mv "$OUT/vk/$circuit/vk" "$OUT/vk/$circuit.vk"
    rm -r "$OUT/vk/$circuit"
done

# solc 0.8.36 built the recorded bytecode; a newer 0.8 would change it.
export FOUNDRY_SOLC_VERSION=0.8.36
forge soldeer install
forge build

START="$(sed -n 's/^pub const START_TIMESTAMP: u64 = \(.*\);$/\1/p' core/src/fund.rs | tr -d _)"
AGENT=0xf39fd6e51aad88f6f4ce6ab8827279cfffb92266
RELAYER=0x70997970c51812dc3a010c7d01b50e0d17dc79c8
AGENT_KEY=0xac0974bec39a17e36ba4a6b4d238ff944bacb478cbed5efcae784d7bf4f2ff80
ZERO=0x0000000000000000000000000000000000000000
ANVIL=
cleanup() {
    [ -z "$ANVIL" ] || kill "$ANVIL" 2>/dev/null || true
    rm -f "$OUT/anvil.log" "$OUT/deploy.log"
    rm -rf "$WORK"
}
trap cleanup EXIT

# The deploy script logs each address as `<Contract>: <address>`.
address() { sed -n "s/^ *$1: \(0x[0-9a-fA-F]\{40\}\)$/\1/p" "$OUT/deploy.log" | head -1 | tr 'A-F' 'a-f'; }

for trace in traces/*.jsonl; do
    # The agent's claim key hash and register key, from the seed's transfer proof.
    read -r claim_key_hash register_key_x register_key_y < <(node -e '
        const [header, ...steps] = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean).map(JSON.parse);
        const names = header.circuits.find((c) => c.id === "transfer").public_inputs;
        const proof = steps.filter((s) => s.phase === "setup").flatMap((s) => s.artifacts).find((a) => a.kind === "proof" && a.circuit === "transfer");
        const input = (name) => proof.public_inputs[names.indexOf(name)];
        console.log(input("claim_key_hash"), BigInt(input("register_key_x")).toString(), BigInt(input("register_key_y")).toString());
    ' "$trace")

    anvil --port 0 --chain-id 31337 --timestamp "$START" --hardfork osaka > "$OUT/anvil.log" &
    ANVIL=$!
    until RPC="$(sed -n 's/^Listening on \(.*\)$/http:\/\/\1/p' "$OUT/anvil.log")" && [ -n "$RPC" ]; do sleep 0.1; done
    cast rpc --rpc-url "$RPC" anvil_setBlockTimestampInterval 1 > /dev/null

    # One transaction per block, so the deploy takes the same blocks on every run.
    FOUNDRY_PROFILE=deploy USE_MOCK_VERIFIER=false POOL_ADMIN_EXEMPT=true TOKEN=$ZERO \
        TIMELOCK_CONTROLLER=$AGENT GUARDIAN=$AGENT TRANSFER_AGENT=$AGENT CLAIM_KEY_HASH="$claim_key_hash" \
        REGISTER_KEY_X="$register_key_x" REGISTER_KEY_Y="$register_key_y" DEPOSIT_VERIFIER_ADDRESS=$ZERO \
        TRANSFER_VERIFIER_ADDRESS=$ZERO WITHDRAW_VERIFIER_ADDRESS=$ZERO \
        forge script contracts/script/DeployLocal.s.sol:DeployLocal --rpc-url "$RPC" --private-key "$AGENT_KEY" \
        --broadcast --slow > "$OUT/deploy.log" 2>&1

    # Only the seed's proof-carrying transactions record their input. The rest are rebuilt
    # as the core builds them (core/src/run.rs, `Move::Seed`) from what the trace records:
    # the attested owners, expiry and generation from `AttestationAdded`, the mint from its
    # `Transfer`, and the agent's unlimited approval of the pool its deposit calls.
    node -e '
        const steps = require("fs").readFileSync(process.argv[1], "utf8").split("\n").filter(Boolean).map(JSON.parse);
        const txs = steps.slice(1).filter((s) => s.phase === "setup").flatMap((s) => s.artifacts).filter((a) => a.kind === "tx");
        const minted = txs.find((t) => t.method === "mint").events[0].args;
        const call = (t) => {
            if (t.input) return [t.input];
            const args = t.events?.[0]?.args;
            switch (t.method) {
                case "addAttestations": return ["addAttestations(bytes32[],uint64,uint64)", `[${t.events.map((e) => e.args.owner)}]`, args.expiresAt, args.generation];
                case "setAllowlisted": return ["setAllowlisted(address,bool)", minted.to, "true"];
                case "mint": return ["mint(address,uint256)", args.to, args.value];
                case "approve": return ["approve(address,uint256)", txs.find((t) => t.method === "deposit").to, (2n ** 256n - 1n).toString()];
            }
            throw new Error(`no input recorded for ${t.method}`);
        };
        for (const t of txs) console.log(t.from, t.to, t.outcome.hash, ...call(t));
    ' "$trace" | while read -r from to hash call; do
        # shellcheck disable=SC2086
        [ "${call#0x}" != "$call" ] && input="$call" || input="$(cast calldata $call)"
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

    for name in ShieldedPool AttestationRegistry MockFundToken; do
        node -e 'process.stdout.write(JSON.stringify({ abi: require(process.argv[1]).abi, deployedBytecode: process.argv[2] }))' \
            "$ROOT/contracts/out/$name.sol/$name.json" "$(cast code --rpc-url "$RPC" "$(address "$name")")" \
            > "$OUT/contracts/$name.json"
    done
    printf '{\n  "pool": "%s",\n  "registry": "%s",\n  "token": "%s",\n  "chain_id": 31337,\n  "agent": "%s",\n  "relayer": "%s",\n  "mock_proofs": false\n}' \
        "$(address ShieldedPool)" "$(address AttestationRegistry)" "$(address MockFundToken)" "$AGENT" "$RELAYER" > "$OUT/deployment.json"

    kill "$ANVIL"
    wait "$ANVIL" 2>/dev/null || true
    ANVIL=
done
