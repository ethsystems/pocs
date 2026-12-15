# Demo Trace Format, Version 2

## 1. Introduction

A proof of concept (PoC) shows its privacy properties only to a reader who runs its tests and reads their output. A recorded run lets a reader see the same thing without running the PoC: what each party did, what each observer learned, and what each wallet held after each step.

This document specifies that record, the Trace. A Trace is a JSON Lines file. It carries the transactions, proofs and encrypted notes of one run, a privacy matrix for each step, and the keys that open the notes. It also carries Plain Copy, which tells each step to a reader who does not know the protocol, such as a fund manager, a transfer agent or a compliance officer. The Consumer renders the Trace and runs no protocol computation of its own.

### 1.1 Scope

This document specifies the file format, the validation rules, and how a Consumer opens a sealed note. It does not specify how a Consumer presents a Trace or how a PoC hooks recording into its code.

## 2. Conventions and Terminology

The key words "MUST", "MUST NOT", "REQUIRED", "SHALL", "SHALL NOT", "SHOULD", "SHOULD NOT", "RECOMMENDED", "NOT RECOMMENDED", "MAY", and "OPTIONAL" in this document are to be interpreted as described in BCP 14 [RFC2119] [RFC8174] when, and only when, they appear in all capitals, as shown here.

- **Trace**: one JSON Lines file that records one run of one PoC scenario.
- **Header**: the first line of a Trace. It declares everything the Steps refer to.
- **Step**: one later line of a Trace. It records one action by one Persona.
- **Persona**: a party in the scenario, such as a payer, a payee or an auditor.
- **Observer**: a column of the privacy matrix, such as the public or a regulator.
- **Field**: a row of the privacy matrix, such as the sender or the amount.
- **Cell**: what one Observer learns about one Field in one Step.
- **Artifact**: a transaction, proof, note, message or state snapshot that a Step records.
- **Plain Copy**: a Step's title, description and per-Observer sentences, written for a reader who does not know the protocol.
- **Setup Step**: a Step that prepares the scenario once, such as deploying contracts or onboarding a cohort, rather than an act the scenario demonstrates.
- **Flow Step**: any Step that is not a Setup Step.
- **Term**: a protocol word that Plain Copy cannot avoid, declared with what it means.
- **Note**: an encrypted payload addressed to a Persona.
- **Producer**: the program that writes a Trace, a PoC scenario linked against `trace-recorder`.
- **Chapter**: a run of consecutive Flow Steps that a Consumer presents as one stage of the story.
- **Consumer**: a program that reads a Trace, validates it, opens its Notes and presents it.

## 3. Architecture

| Participant | Role | Operator |
|---|---|---|
| Producer | Runs a scenario against a chain and writes a Trace | PoC test, run by hand; or the PoC's core, compiled to wasm |
| Consumer | Validates a Trace, opens its Notes and presents it | Not specified |

The chain is a local development chain, an in-memory chain that a wasm runner starts from a recorded starting state, or a public testnet. The Header's `chains` tell them apart by chain id (Section 5.2).

The Producer is trusted to record what the run did and to classify each Cell honestly. The Consumer can check three claims without that trust: that each sealed Note opens under its declared key, that each confidential balance that lists Notes equals their sum, and that each verified proof travelled in the calldata of a confirmed transaction. It cannot check a Cell's level, and it does not re-verify proofs. The transaction that ran the on-chain verifier is the evidence for a proof.

A Trace is public. `pocs-private` syncs to the public `ethsystems/pocs` repository after seven days.

## 4. Protocol Operations

### 4.1 Recording

1. The Producer builds the Header before the first action.
2. After each action, the Producer appends one Step. The Step records the Artifacts of the action, a Cell for every Observer and Field pair, and the balances of every Persona after the action.
3. A call that the node rejects before it is mined is recorded as a `reject` Step with a `rejected` transaction. A call that is mined and then reverts is recorded as a `reject` Step with a `reverted` transaction, which has a hash and a block (Section 5.5).
4. At the end of the run, the Producer validates the Trace against Section 4.2, opens every Note and checks every balance as Section 4.3 says, and writes it to `<poc>/traces/<scenario>.jsonl`. The Producer MUST NOT write a Trace that fails a check. Compiled to wasm, the Producer resumes a committed Trace after its Setup Steps and hands the Consumer each Step as it records it; it writes no Trace. The Header stays as recorded, so its `title`, `summary` and Chapter copy describe the recorded run, also when the reader changes an amount.
5. The Producer sets `mock_proofs` when the run used mock proofs, and SHOULD NOT write such a Trace where Traces are published.
6. The Producer SHOULD give every Step Plain Copy, mark each Setup Step, and declare each Term its Plain Copy uses (Section 5.7).

### 4.2 Validation

The Producer and the Consumer MUST both reject a Trace that breaks any of these rules. `trace-recorder` reports a broken rule by its number.

1. The Header is the first non-blank line and appears exactly once.
2. Every `actor`, `roles` value and message `from` and `to` names a declared Persona. Every `roles` key names a declared Observer. Every `action` is a core action (Section 5.4) or is declared in `actions`.
3. Artifact ids are unique across the Trace.
4. Every transaction names a declared chain.
5. Every Note's `recipient` is a declared Persona, and every Note has exactly one of `sealed` and `opened`. A sealed Note names a declared domain and layout, and a key its `recipient` holds, and has both `slot` and `context` or neither. An opened Note's `plaintext` is a JSON object and its `decrypted_by` is a declared Persona.
6. Every Step's `observations` cover exactly the declared Observers, and each Observer covers exactly the declared Fields.
7. A Cell has a non-empty `evidence` list exactly when its level is not `n/a`.
8. Every `evidence` and `carried_by` value names an Artifact recorded in the same Step or an earlier one, and `carried_by` names a transaction or a message. A proof's `verified_by` names a `confirmed` transaction in any Step, and that transaction's `input` contains the proof's `bytes`.
9. Every Step's `wallets` cover exactly the declared Personas. Every balance names a declared asset and has a decimal `amount`.
10. Every Note a balance lists is a recorded Note with an amount, addressed to the balance's Persona. Only a `confidential` balance lists Notes, and no Note appears twice among a Step's balances. A sealed Note's `fixed` layout has an integer field named `amount`; under a `json` layout the Consumer checks the `amount` member on opening. An opened Note has a decimal string `amount` in `plaintext`.
11. Every hex value is lowercase, `0x`-prefixed and of even length.
12. The Header has `schema` 2, unique ids within each list, unique `term` values in `terms`, within each Persona's keys and within each `fixed` layout's fields, no declared action that is already core, unique chain ids, assets and contracts on declared chains, no contract address declared twice on one chain, and `fixed` layout fields that end within `len`.
13. Every proof whose `circuit` the Header declares in `circuits` has one public input per declared name.
14. Every Setup Step precedes every Flow Step. Either every Step has `plain` or none does. A `plain` has a non-blank `title` and `body`, a non-blank `label` and `command` where present, and every `sees` key names a declared Observer and maps to a non-blank sentence.
15. When the Header has `chapters`, no Chapter is empty, and their `steps`, joined in order, are exactly the indices of the Flow Steps in ascending order.

Unknown members are errors in every object this document defines. A value typed `any` or `object` is not checked.

### 4.3 Opening a Note

To open a sealed Note, the Consumer:

1. Looks up the domain named by `sealed.domain`, and the key named by `sealed.key` among the keys of the Note's `recipient`.
2. Calls sealring [sealring] with that key, the domain's `kem` and `tag`, `sealed.aad` and `sealed.ciphertext`: `open` (suite v1) when the Note has no `slot`, and otherwise `open_slot` (suite v2) with `sealed.slot` and `sealed.context` as well.
3. MUST treat a failure to open, a `fixed` plaintext whose length is not `len`, or a `json` plaintext that is not a JSON object, as an invalid Trace.
4. Reads the fields from the plaintext as its layout's codec defines (Section 5.6).

For each confidential balance that lists Notes, the Consumer SHOULD check that their amounts sum to the balance's `amount`. A Consumer SHOULD run both checks before it presents a Trace, so that it rejects a broken Trace rather than shows it.

## 5. Data Formats

### 5.1 File

A Trace is UTF-8 JSON Lines [JSONL]. Each non-blank line is one JSON object [RFC8259] with a `type` member: `"header"` on the first line and `"step"` on every other line. Steps appear in run order, and a Step's position is its index.

In the layouts below, `?` marks an optional member, `hex` is a hex string (rule 11), an Artifact id is an integer, and `amount` is a base-unit integer as a decimal string, because a 256-bit integer does not fit a JSON number. An optional list defaults to empty.

### 5.2 Header

```
Header:
    schema         integer      # 2
    poc            string       # repository path of the PoC
    scenario       string       # the file stem
    title          string
    summary        string
    simplifications? [string]   # what the run simplifies, in words
    mock_proofs?   bool         # default false
    source         string       # the producing test, relative to poc
    map            Map
    chains         [Chain]
    assets         [Asset]
    contracts?     [Contract]
    personas       [Persona]
    observers      [Observer]   # matrix columns
    fields         [Field]      # matrix rows
    actions?       [{id, label}]
    circuits?      [Circuit]
    note_domains?  [NoteDomain] # Section 5.6
    note_layouts?  [NoteLayout] # Section 5.6
    terms?         [Term]       # Section 5.7
    chapters?      [Chapter]    # Section 5.7

Map:       use_case, approach: string; patterns: [string]   # ethsystems/map slugs [map]
Chain:     chain_id: integer; name: string
Asset:     id, symbol: string; decimals: integer; chain_id: integer; address: hex
Contract:  chain_id: integer; address: hex; label: string
Persona:   id, label, role: string; address?: hex; owner_pubkey?: hex; keys?: [Key]
Key:       id: string; secret: hex; opens: string
Observer:  id, label: string; role: "public" | "counterparty" | "regulator" | "operator" | "issuer" | "other"
Field:     id, label: string
Circuit:   id: string; public_inputs: [string]   # the names, in order
```

A Trace is meant to be read without its PoC, so `simplifications` lists in words what the run does differently from the PoC's specification, for example a role that one account plays for several parties, a smaller committee, a local chain or a near-empty pool. `mock_proofs` is true when no proof in the Trace would pass a real verifier. A Consumer SHOULD show both before the first Step. `circuits` names each circuit's public inputs, so that a Consumer can label them.

`contracts` names the contracts the run calls, such as "Shielded pool" or "Attestation registry". A Consumer SHOULD show a declared contract by its `label`, and MAY fall back to its address for a contract the Header does not declare.

`owner_pubkey` is the Persona's in-protocol identifier; the Consumer names the Persona wherever a decrypted field equals it. A Key is a secret that opens Notes, and `opens` says which in words. Key ids are scoped to their Persona. Side-by-side views align Observers across PoCs by `role`. A Trace SHOULD use the Field ids `sender`, `recipient`, `amount`, `asset`, `linkage` and `policy_state` where they apply.

### 5.3 Step

```
Step:
    actor         string                          # Persona id
    action        string
    title         string                          # what happened, in protocol terms
    phase?        "setup" | "flow"                # default "flow"
    plain?        Plain                           # Section 5.7
    roles?        {Observer id: Persona id}       # who plays an Observer here
    artifacts     [Artifact]                      # Section 5.5
    observations  {Observer id: {Field id: Cell}}
    wallets       {Persona id: [Balance]}         # after the Step

Cell:     level: Level; why: string; evidence?: [Artifact id]
Balance:  asset: string; kind: "confidential" | "public"; amount: amount; notes?: [Note id]
```

| Level | Meaning |
|---|---|
| `hidden` | The Observer cannot learn the Field |
| `visible` | The Field is public, or the Observer is given it |
| `key-gated` | The Observer learns the Field only with a key it holds |
| `inferable` | The Field is not shown, but the Observer can derive it |
| `n/a` | The Step has no such Field |

### 5.4 Actions

The core actions are `onboard`, `deposit`, `transfer`, `receive`, `withdraw`, `disclose`, `swap`, `redeem`, `prove`, `submit` and `reject`. A Step MAY use them undeclared. Any other action MUST be declared in `actions`.

### 5.5 Artifacts

Every Artifact has a `kind` and an integer `id`.

```
tx:       chain_id: integer; from, to: hex; method: string; outcome: Outcome; events?: [{name, args: {string: string}}]; input?: hex
Outcome:  {status: "confirmed", hash: hex, block_number, gas_used: integer}
        | {status: "rejected", revert: string}               # never mined, so no hash
        | {status: "reverted", hash: hex, block_number, gas_used: integer, revert: string}
proof:    system, circuit: string; public_inputs: [hex]; bytes: hex; precomputed: bool; verified_by?: tx id
note:     label: string; recipient: Persona id; carried_by: tx or message id; element: integer; and exactly one of
            sealed:  {domain, layout, key: string; aad, ciphertext: hex; slot?: integer; context?: hex}   # key: a recipient key id
            opened:  {plaintext: object; decrypted_by: Persona id}
message:  channel: string; from, to: Persona id; body: any
state:    label: string; data: any
```

`input` is the transaction's calldata. A transaction that a proof's `verified_by` names MUST carry it. A `reverted` transaction published its calldata although its effects were undone. `verified_by` MAY name a transaction in a later Step, so that a `prove` Step can precede its `submit` Step. `element` is the Note's position within what carried it. A Producer uses `opened` only for a Note that no key in the Header opens, such as one held by a threshold key service; the plaintext is then the Producer's claim. `precomputed` is true for a proof the run did not generate.

A sealring envelope's first byte is its suite. A suite v1 envelope has one reader. A suite v2 envelope has several, each in its own slot, and binds a run-time `context`, such as a zone's id. Neither is in the envelope, so a suite v2 Note gives the recipient's `slot` and that `context`.

### 5.6 Note Domains and Layouts

```
NoteDomain:   id: string; kem: "k256" | "x25519" | "grumpkin"; tag: string
NoteLayout:   id, label: string; codec: "json" | {fixed: {len: integer; fields: [LayoutField]}}
LayoutField:  name: string; offset: integer; type: "bytes32" | "address" | "u64" | "u128" | "u256"; labels?: {hex: string}
```

`tag` is the sealring domain tag. sealring fixes it at compile time, so the Consumer's decryptor MUST already know every tag a Trace names; a new tag needs a Consumer release. A `fixed` plaintext is exactly `len` bytes. `bytes32` and `address` take 32 bytes, an address left-padded with zeros; `u64`, `u128` and `u256` take 8, 16 and 32 bytes, big-endian. `labels` names sentinel values by their hex encoding. A `json` plaintext is a UTF-8 JSON object, read by member name; a Note a balance lists has an `amount` member, a decimal string or a `0x` hex string.

### 5.7 Plain Copy

A Trace has two readers: one who knows the protocol and one who knows the business it serves. `title`, the Cells and the Artifacts serve the first. Plain Copy serves the second, and replaces none of them.

```
Plain:    title, body: string; label?, command?: string; sees?: {Observer id: string}
Term:     term, means: string
Chapter:  id, title, preview, recap: string; steps: [integer]   # Flow Step indices
```

- `plain.title` names the business event, not the protocol operation: "Investors pass eligibility checks", not "Operator attests a cohort of 10 keys". It MUST NOT use a verb that implies an event the Step does not record, such as "join" for a Step that registers investors who have not yet subscribed.
- `plain.body` says in one or two sentences what happened and why the design does it that way, for example that subscriptions are batched so that no one can match an amount to an investor. It SHOULD NOT contain addresses, hashes, method names or other hex.
- `plain.label` names the Step in a word or two, for a progress bar: "Pay", "Freeze".
- `plain.command` is what the actor does, as an imperative for a button: "Sign the petition", "Freeze Bob's holding". A Consumer that lets the reader act as the actor labels the action with it.
- `plain.sees` says, per Observer, what that Observer can and cannot learn, in the reader's words: "The public sees one deposit of 600 into the fund's account, but not who it is for." Each sentence MUST agree with that Observer's Cells. A Consumer builds a sentence from the Cells for an Observer that `sees` omits.
- `terms` defines each protocol word the copy keeps, such as "shielded pool: one account that holds the fund's shares for every investor who chose privacy". A Consumer SHOULD explain a Term where it first appears.
- An Observer's `label` is read beside Plain Copy, so it SHOULD name the audience as the reader would: "The public", not "Chain observer".

A Setup Step happens once, before the scenario: deploying contracts, onboarding a cohort, funding accounts. It is part of the record, so the Producer records it like any other Step and marks it with `phase: "setup"`. A Consumer SHOULD show the Flow Steps as the scenario, and present the Setup Steps as one "happens once" stage that the reader can open.

A Chapter groups the Flow Steps that tell one stage of the story, such as subscribing or redeeming. `preview` says in a sentence what the Chapter is about to show, and `recap` what it showed; both follow the rules for `plain.body`. A Consumer that has `chapters` SHOULD show a Chapter's `preview` before its first Step and its `recap` after its last. Without `chapters`, each Flow Step is its own stage.

A Consumer SHOULD present a Trace with Plain Copy first. Before the first Step, it shows the Header's `title` and `summary` and the Flow Steps numbered by `plain.title`. At each Step, it shows `plain.title`, `plain.body` and `plain.sees`, with `title`, the matrix and the Artifacts one level down.

## 6. Security Considerations

### 6.1 Threat Model

- Anyone can read every Trace, including its keys.
- A Producer can contain a bug that records a wrong Cell or a wrong balance.
- A Trace can be edited by hand after it is recorded, for example in a pull request.
- The Consumer can parse the Trace on the reader's machine.

### 6.2 Properties

- **Note integrity.** A sealed Note that opens under its key was encrypted to that key with that `aad`, and a suite v2 Note in that slot with that `context`, and its ciphertext has not changed since, under the security of the sealring key encapsulation mechanism and authenticated encryption. Opening does not identify who encrypted it.
- **Balance consistency.** A confidential balance that lists Notes and passes Section 4.3 equals the sum of Notes the Trace actually carries.

Neither property holds for an opened Note, which the Consumer takes on trust.

### 6.3 Per-Operation Analysis

- **Recording.** Keys in a Trace are disclosed by design. A Producer MUST use throwaway keys generated for the demo and MUST NOT record a key that protects anything else. Personas, addresses and amounts SHOULD be generic.
- **Validation.** Rules 2, 6 and 9 stop a Trace that omits an Observer, a Field or a Persona, which would otherwise render as a matrix or wallet that looks complete and is not. Rule 8 stops evidence that points at an Artifact the Step has not produced yet, and ties each verified proof to the calldata of a confirmed transaction, so that a proof cannot cite a mint or a refused call as its evidence. Rule 10 stops a wallet that counts a Note twice, or counts another Persona's Note.
- **Presentation.** Every string in a Trace is untrusted, Plain Copy and Terms included. The Consumer MUST render strings as text and MUST NOT evaluate them as HTML or code.

### 6.4 Known Limitations

- A Cell's level is the Producer's claim. No rule checks that a `hidden` Field is in fact hidden.
- Plain Copy is the Producer's claim too. No rule checks that a `sees` sentence agrees with its Cells, or that `plain.title` describes what the Artifacts show. A claim the copy makes, such as "transfers only reach eligible investors", is backed only where some Trace records the refusal that proves it.
- The Consumer does not re-verify proofs. It shows the verifier transaction instead, and rule 8 checks only that the proof travelled in its calldata.
- A Trace recorded on a local or in-page chain has transaction hashes that no public explorer knows. The Consumer SHOULD link an explorer only for chain ids it knows are public, such as a testnet's.

## 7. References

### 7.1 Normative References

- **[RFC2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997, <https://www.rfc-editor.org/info/rfc2119>.
- **[RFC8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017, <https://www.rfc-editor.org/info/rfc8174>.
- **[RFC8259]** Bray, T., Ed., "The JavaScript Object Notation (JSON) Data Interchange Format", STD 90, RFC 8259, December 2017, <https://www.rfc-editor.org/info/rfc8259>.
- **[JSONL]** "JSON Lines", <https://jsonlines.org>.
- **[sealring]** sealring, version 0.4, <https://crates.io/crates/sealring>. Its suite v1 is the wire format of version 0.3.

### 7.2 Informative References

- **[map]** EthSystems, "ethsystems/map", <https://github.com/ethsystems/map>.
