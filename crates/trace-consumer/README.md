# trace-consumer

The Consumer side of [trace-recorder's SPEC.md](../trace-recorder/SPEC.md), compiled to wasm. It exports two functions to JS:

- `check(jsonl)` runs Sections 4.2 and 4.3, and throws a message naming the broken rule.
- `open(kem, tag, secret, aad, ciphertext, slot?, context?)` returns a sealed note's plaintext bytes, or `undefined`. A note with `slot` and `context` is a sealring suite v2 envelope.

sealring fixes the domain tag at compile time, so `open` knows only the tags in `src/lib.rs`. A PoC that seals under a new tag adds it there. `tests/committed_traces.rs` runs `check` natively over every committed trace, so this opener opens what each PoC sealed.

## Build

```sh
cargo build --target wasm32-unknown-unknown --release
cargo install wasm-bindgen-cli --version 0.2.130 --locked   # the wasm-bindgen version in Cargo.lock
wasm-bindgen --target web --remove-name-section --remove-producers-section --out-dir target/pkg target/wasm32-unknown-unknown/release/trace_consumer.wasm
```
